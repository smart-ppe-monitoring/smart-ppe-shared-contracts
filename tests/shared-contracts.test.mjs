import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  isPrivateOrReservedIp,
  isPrivateOrReservedHost,
  isPublicHttpUrl,
  resolveAndValidateDns,
  resolveSafeRedirectChain,
  createJwksKeyResolver,
  defaultJwksResolver,
  validateSatelliteAccessTokenClaims,
  isTokenRevoked,
  registerRevocationRedisProvider,
  normalizeIp,
  paginationQuerySchema,
  calculatePaginationSkip,
  isUuid,
  renderTemplateString,
  sanitizeBasicHtml,
  isSafeEvidenceUrl,
  routeKeySchema,
  EVENT_BUS_CONSTANTS,
  GATEWAY_ROUTES,
  GATEWAY_HEADERS,
  MEDIA_LIMITS,
  CAMERA_STATUS,
  BROKER_TOPICS,
  KAFKA_TOPICS,
  KAFKA_CONSUMER_GROUPS,
  PERMISSIONS,
  DEFAULT_CAMERA_CONFIG,
  DEFAULT_SAFETY_CONFIG,
  DEFAULT_SYSTEM_CONFIGS,
  ppeViolationDetectedPayloadSchema,
  parseSharedMaintenancePayload,
  evaluateMaintenanceRequest,
  isMaintenanceIpInWhitelist,
} from "../dist/index.js";

describe("@smart-ppe/common Shared Contracts Test Suite", () => {
  describe("url.helper SSRF fail-closed & IPv6 bypass protection", () => {
    it("defaults allowPrivate to false even outside NODE_ENV=production", async () => {
      const prevEnv = process.env.NODE_ENV;
      process.env.NODE_ENV = "development";
      try {
        assert.equal(isPublicHttpUrl("http://127.0.0.1:8080/hook"), false);
        assert.equal(isPublicHttpUrl("http://localhost:9000"), false);
        assert.equal(isPublicHttpUrl("http://169.254.169.254/latest/meta-data"), false);
        assert.equal(isPublicHttpUrl("https://hooks.example.com/webhook"), true);
        assert.equal(
          isPublicHttpUrl("http://localhost:9000", { allowPrivate: true }),
          true,
        );

        const dnsRes = await resolveAndValidateDns("api.example.com", {
          dnsLookup: async () => [{ address: "10.0.0.5", family: 4 }],
        });
        assert.equal(dnsRes.isValid, false);
      } finally {
        process.env.NODE_ENV = prevEnv;
      }
    });

    it("blocks IPv6 transition, compressed, expanded, and bracketed loopback/private addresses", () => {
      const bypassVectors = [
        "[::1]",
        "::1",
        "0000:0000:0000:0000:0000:0000:0000:0001",
        "0000:0000:0000:0000:0000:0000:0000:0000",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::ffff:0:127.0.0.1",
        "::ffff:0:a9fe:a9fe",
        "64:ff9b::127.0.0.1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::10.0.0.1",
        "2002:7f00:0001::",
        "2002:c0a8:0101::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "fec0::1",
      ];

      for (const ip of bypassVectors) {
        assert.equal(
          isPrivateOrReservedIp(ip),
          true,
          `Must detect ${ip} as private/reserved`,
        );
      }

      assert.equal(isPrivateOrReservedIp("2001::1"), true);
      assert.equal(isPrivateOrReservedIp("2001:2::1"), true);
      assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);
      assert.equal(isPrivateOrReservedIp("2001:4860:4860::8888"), false);
      assert.equal(isPrivateOrReservedIp("2606:4700:4700::1111"), false);
      assert.equal(isPrivateOrReservedHost("[::ffff:0:127.0.0.1]"), true);
    });

    it("rejects circular redirects and private redirect hops in resolveSafeRedirectChain", async () => {
      const loopRes = await resolveSafeRedirectChain("https://example.com/a", {
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        httpFetcher: async (url) => ({
          status: 302,
          headers: {
            location: url.endsWith("/a")
              ? "https://example.com/b"
              : "https://example.com/a",
          },
        }),
      });
      assert.equal(loopRes.isValid, false);
      assert.match(loopRes.reason || "", /Circular redirect/i);

      const ssrfRedirect = await resolveSafeRedirectChain("https://example.com/start", {
        dnsLookup: async (host) =>
          host === "example.com"
            ? [{ address: "93.184.216.34", family: 4 }]
            : [{ address: "127.0.0.1", family: 4 }],
        httpFetcher: async () => ({
          status: 302,
          headers: { location: "http://127.0.0.1:8080/internal" },
        }),
      });
      assert.equal(ssrfRedirect.isValid, false);
    });
  });

  describe("jwks.helper runtime fetching, caching & claim validation", () => {
    it("fetches JWKS over HTTP, caches by kid, refreshes on key rotation, and validates claims", async () => {
      const pair1 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const pair2 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const jwk1 = { ...pair1.publicKey.export({ format: "jwk" }), kid: "k1", use: "sig", alg: "RS256" };
      const jwk2 = { ...pair2.publicKey.export({ format: "jwk" }), kid: "k2", use: "sig", alg: "RS256" };

      let activeKeys = [jwk1];
      let requestCount = 0;

      const server = http.createServer((_req, res) => {
        requestCount++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ keys: activeKeys }));
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();
      const jwksUri = `http://127.0.0.1:${port}/.well-known/jwks.json`;

      try {
        const resolver = createJwksKeyResolver({
          jwksUri,
          refreshCooldownMs: 0,
        });

        const pem1 = await resolver.resolveKey("k1");
        assert.match(pem1, /BEGIN PUBLIC KEY/);
        assert.equal(requestCount, 1);

        // Cached in RAM -> no second network call
        const pem1Cached = await resolver.resolveKey("k1");
        assert.equal(pem1Cached, pem1);
        assert.equal(requestCount, 1);

        // Simulate key rotation
        activeKeys = [jwk1, jwk2];
        const pem2 = await resolver.resolveKey("k2", { forceRefresh: true });
        assert.match(pem2, /BEGIN PUBLIC KEY/);
        assert.notEqual(pem2, pem1);
        assert.equal(requestCount, 2);

        // Unknown kid negative-cached
        await assert.rejects(() => resolver.resolveKey("unknown-kid"));
        const countAfterUnknown = requestCount;
        await assert.rejects(() => resolver.resolveKey("unknown-kid"));
        assert.equal(requestCount, countAfterUnknown);
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }

      assert.equal(validateSatelliteAccessTokenClaims({ purpose: "ACCESS" }).valid, true);
      assert.deepEqual(validateSatelliteAccessTokenClaims({}), {
        valid: false,
        statusCode: 401,
        message: "Token không có quyền truy cập API nghiệp vụ",
      });
      assert.equal(
        validateSatelliteAccessTokenClaims({ purpose: "ACCESS", type: "TEMP" }).statusCode,
        401,
      );
      assert.equal(
        validateSatelliteAccessTokenClaims({ purpose: "ACCESS", mustChangePassword: true }).statusCode,
        403,
      );
      assert.equal(
        validateSatelliteAccessTokenClaims({ purpose: "SSE_STREAM_TICKET" }, { isStreamPath: true }).valid,
        true,
      );
    });
  });

  describe("Synced constants and Kafka schemas", () => {
    it("exports active Kafka topics and rejects unused legacy Kafka topic constants", () => {
      assert.equal(CAMERA_STATUS.DEGRADED, "DEGRADED");
      assert.equal(EVENT_BUS_CONSTANTS.IDENTITY_QUEUE_NAME, "events-identity-queue");
      assert.equal(KAFKA_CONSUMER_GROUPS.CAMERA_SERVICE, "ppe-camera-consumer-group");
      assert.equal(KAFKA_TOPICS.PPE_SITE_DELETED, "ppe.site.deleted");
      assert.equal(KAFKA_TOPICS.PPE_ZONE_DELETED, "ppe.zone.deleted");
      assert.equal(KAFKA_TOPICS.PPE_INCIDENT_CREATED, "ppe.incident.created");
      assert.equal(PERMISSIONS.AUDIT_LOG_EXPORT, "AUDIT_LOG_EXPORT");
      assert.equal(PERMISSIONS.PPE_BROKER_PUBLISH, "PPE_BROKER_PUBLISH");
      assert.equal(PERMISSIONS.PPE_RELIABILITY_MANAGE, "PPE_RELIABILITY_MANAGE");

      assert.equal("NOTIFICATION_DISPATCH" in KAFKA_TOPICS, false);
      assert.equal("PPE_CAMERA_STATUS_CHANGED" in KAFKA_TOPICS, false);
      assert.equal("PPE_SITE_ALERT_TRIGGERED" in KAFKA_TOPICS, false);
      assert.equal("PPE_CAMERA_STATUS_CHANGED" in BROKER_TOPICS, false);
      assert.equal("PPE_SITE_ALERT_TRIGGERED" in BROKER_TOPICS, false);
    });

    it("deduplicates DEFAULT_CAMERA_CONFIG/DEFAULT_SAFETY_CONFIG and removes template placeholders", () => {
      assert.equal("CAPTURE_FPS" in DEFAULT_CAMERA_CONFIG, false);
      assert.equal("CONFIDENCE_THRESHOLD" in DEFAULT_SAFETY_CONFIG, false);
      assert.equal(DEFAULT_CAMERA_CONFIG.captureFps, 10);
      assert.equal(DEFAULT_SAFETY_CONFIG.confidenceThreshold, 0.8);

      const serialized = JSON.stringify(DEFAULT_SYSTEM_CONFIGS);
      assert.equal(serialized.includes("Backend Template Platform"), false);
      assert.equal(serialized.includes("support@example.com"), false);
      assert.equal(serialized.includes("Smart PPE Monitoring"), true);
    });
  });

  describe("GRP-P2-03 Shared Contracts Hardening", () => {
    it("emits dist/types/express.d.ts alongside ApiResponse<T> types", () => {
      const distExpressDts = path.resolve(process.cwd(), "dist/types/express.d.ts");
      const distApiRespDts = path.resolve(process.cwd(), "dist/types/api-response.type.d.ts");
      assert.equal(fs.existsSync(distExpressDts), true);
      assert.equal(fs.existsSync(distApiRespDts), true);
    });

    it("normalizes expanded IPv4-mapped IPv6 addresses to IPv4", () => {
      assert.equal(normalizeIp("0:0:0:0:0:ffff:7f00:1"), "127.0.0.1");
      assert.equal(normalizeIp("0000:0000:0000:0000:0000:ffff:127.0.0.1"), "127.0.0.1");
      assert.equal(normalizeIp("::ffff:7f00:1"), "127.0.0.1");
      assert.equal(normalizeIp("::ffff:127.0.0.1"), "127.0.0.1");
      assert.equal(normalizeIp("0:0:0:0:0:0:0:1"), "::1");
    });

    it("handles empty ?page=&limit=&order= query params in paginationQuerySchema", () => {
      const parsed = paginationQuerySchema.parse({
        page: "",
        limit: "",
        order: "",
      });
      assert.equal(parsed.page, 1);
      assert.equal(parsed.limit, 20);
      assert.equal(parsed.order, "desc");
    });

    it("exports PPE GATEWAY_ROUTES, INTERNAL_SERVICE_TOKEN, aligns media limits, and rejects empty kafka codes", () => {
      assert.equal(GATEWAY_HEADERS.INTERNAL_SERVICE_TOKEN, "x-internal-service-token");
      assert.equal(GATEWAY_ROUTES.SITES, "/api/v1/sites");
      assert.equal(GATEWAY_ROUTES.INCIDENTS, "/api/v1/incidents");
      assert.equal(GATEWAY_ROUTES.AI_LIVE, "/api/live");
      assert.equal(MEDIA_LIMITS.MAX_FILE_SIZE_BYTES, 15 * 1024 * 1024);
      assert.equal(MEDIA_LIMITS.MAX_IMAGE_FILE_SIZE_BYTES, 15 * 1024 * 1024);
      assert.equal(MEDIA_LIMITS.MAX_PRESIGNED_UPLOAD_BYTES, 100 * 1024 * 1024);

      const emptyCamCode = ppeViolationDetectedPayloadSchema.safeParse({
        cameraCode: "",
        timestamp: new Date().toISOString(),
        evidence: { snapshotUrl: "https://cdn.example.com/snap.jpg" },
        violations: [{ violationType: "NO_HELMET", severity: "HIGH", confidence: 0.9 }],
      });
      assert.equal(emptyCamCode.success, false);
    });
  });

  describe("Issue #4: JWKS cooldown/negativeCache hardening, localhost redirect & common sync", () => {
    it("enforces refreshCooldownMs on unknown kid / forceRefresh storms and supports 3-arg & defaultJwksResolver", async () => {
      const { publicKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      });
      const jwk = crypto.createPublicKey(publicKey).export({ format: "jwk" });
      jwk.kid = "k1";
      jwk.use = "sig";
      jwk.alg = "RS256";

      let requestCount = 0;
      const server = http.createServer((_req, res) => {
        requestCount++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ keys: [jwk] }));
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();
      const jwksUri = `http://127.0.0.1:${port}/.well-known/jwks.json`;

      try {
        const resolver = createJwksKeyResolver({
          jwksUri,
          refreshCooldownMs: 10_000,
          negativeCacheTtlMs: 30_000,
        });

        const pem1 = await resolver.resolveKey("k1");
        assert.match(pem1, /BEGIN PUBLIC KEY/);
        assert.equal(requestCount, 1);

        // Simulated forged-JWT flood with random unseen kids (normal, forceRefresh option, and satellite 3-arg overload)
        for (let i = 0; i < 25; i++) {
          await assert.rejects(() => resolver.resolveKey(`forged-kid-${i}`));
          await assert.rejects(() =>
            resolver.resolveKey(`forged-force-${i}`, { forceRefresh: true }),
          );
          await assert.rejects(() =>
            resolver.resolveKey(jwksUri, `forged-pos-${i}`, true),
          );
        }

        // Cooldown must prevent ANY additional outbound HTTP JWKS fetches during cooldown window
        assert.equal(requestCount, 1);

        // Bound negativeCache size to MAX_NEGATIVE_CACHE_ENTRIES (200)
        for (let i = 0; i < 250; i++) {
          await assert.rejects(() => resolver.resolveKey(`flood-neg-${i}`));
        }
        assert.equal(requestCount, 1);
        assert.ok(
          resolver.getCacheStats().negativeCacheSize <= 200,
          `Expected negativeCacheSize <= 200, got ${resolver.getCacheStats().negativeCacheSize}`,
        );

        // Exported defaultJwksResolver supports satellite 3-arg calling convention
        defaultJwksResolver.clearCache();
        const satPem = await defaultJwksResolver.resolveKey(jwksUri, "k1");
        assert.equal(satPem, pem1);
        assert.equal(requestCount, 2);
        defaultJwksResolver.clearCache();
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    });

    it("resolves localhost numerically in resolveSafeRedirectChain with allowPrivate: true (real socket)", async () => {
      const server = http.createServer((req, res) => {
        if (req.url === "/start") {
          const addr = server.address();
          res.writeHead(302, {
            Location: `http://localhost:${addr.port}/final`,
          });
          res.end();
          return;
        }
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();

      try {
        const res = await resolveSafeRedirectChain(
          `http://localhost:${port}/start`,
          { allowPrivate: true },
        );
        assert.equal(res.isValid, true, res.reason);
        assert.equal(res.redirectCount, 1);
        assert.equal(res.finalUrl, `http://localhost:${port}/final`);
        assert.ok(
          res.ips.some((ip) => ip === "127.0.0.1" || ip === "::1"),
          `Expected numeric loopback IP in ${JSON.stringify(res.ips)}`,
        );
        assert.equal(res.ips.includes("localhost"), false);

        // Fail-closed by default when allowPrivate is not set
        const blocked = await resolveSafeRedirectChain(
          `http://localhost:${port}/start`,
        );
        assert.equal(blocked.isValid, false);
      } finally {
        await new Promise((resolve) => server.close(resolve));
      }
    });

    it("evaluates READ_ONLY safe methods vs writes and dynamic bypass rules consistently", () => {
      const readOnlyState = parseSharedMaintenancePayload(
        JSON.stringify({
          enabled: true,
          status: "READ_ONLY",
          bypassRoles: ["ADMIN", "SAFETY_MANAGER"],
          bypassPermissions: ["MAINTENANCE_BYPASS"],
          bypassIps: ["10.20.0.0/16", "::ffff:192.168.10.50"],
        }),
      );
      assert.ok(readOnlyState);
      assert.equal(readOnlyState.status, "READ_ONLY");

      const officerGet = evaluateMaintenanceRequest(readOnlyState, {
        method: "GET",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_OFFICER", permissions: [] },
      });
      assert.equal(officerGet.blocked, false);
      assert.equal(officerGet.canBypass, false);
      assert.equal(officerGet.reason, "READ_ONLY_SAFE_METHOD");

      const officerHead = evaluateMaintenanceRequest(readOnlyState, {
        method: "HEAD",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_OFFICER", permissions: [] },
      });
      assert.equal(officerHead.blocked, false);

      const officerPost = evaluateMaintenanceRequest(readOnlyState, {
        method: "POST",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_OFFICER", permissions: [] },
      });
      assert.equal(officerPost.blocked, true);
      assert.equal(officerPost.canBypass, false);
      assert.equal(officerPost.reason, "READ_ONLY_WRITE_BLOCKED");

      const managerPost = evaluateMaintenanceRequest(readOnlyState, {
        method: "POST",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_MANAGER", permissions: [] },
      });
      assert.equal(managerPost.blocked, false);
      assert.equal(managerPost.canBypass, true);
      assert.equal(managerPost.reason, "ROLE_BYPASS");

      const cidrIpPost = evaluateMaintenanceRequest(readOnlyState, {
        method: "DELETE",
        clientIp: "::ffff:10.20.4.9",
        user: null,
      });
      assert.equal(cidrIpPost.blocked, false);
      assert.equal(cidrIpPost.canBypass, true);
      assert.equal(cidrIpPost.reason, "IP_WHITELIST_BYPASS");

      assert.equal(
        isMaintenanceIpInWhitelist("192.168.10.50", ["::ffff:192.168.10.50"]),
        true,
      );

      const fullMaintState = parseSharedMaintenancePayload({
        enabled: true,
        status: "MAINTENANCE",
        bypassRoles: ["ADMIN"],
        bypassPermissions: ["MAINTENANCE_BYPASS"],
        bypassIps: [],
      });
      const officerMaintGet = evaluateMaintenanceRequest(fullMaintState, {
        method: "GET",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_OFFICER", permissions: ["INCIDENT_READ"] },
      });
      assert.equal(officerMaintGet.blocked, true);
      assert.equal(officerMaintGet.reason, "MAINTENANCE_BLOCKED");

      // API keys cannot inherit role bypass and must hold bypass permission on BOTH user and apiKey
      const adminApiKeyBlocked = evaluateMaintenanceRequest(fullMaintState, {
        method: "GET",
        clientIp: "203.0.113.5",
        user: { role: "ADMIN", permissions: [] },
        apiKey: { permissions: ["PPE_SITE_READ"] },
      });
      assert.equal(adminApiKeyBlocked.blocked, true);

      const bypassApiKeyAllowed = evaluateMaintenanceRequest(fullMaintState, {
        method: "POST",
        clientIp: "203.0.113.5",
        user: { role: "SAFETY_OFFICER", permissions: ["MAINTENANCE_BYPASS"] },
        apiKey: { permissions: ["MAINTENANCE_BYPASS"] },
      });
      assert.equal(bypassApiKeyAllowed.blocked, false);
      assert.equal(bypassApiKeyAllowed.reason, "PERMISSION_BYPASS");

      // IPv6 CIDR matching
      assert.equal(
        isMaintenanceIpInWhitelist("2001:db8:abcd::42", ["2001:db8::/32"]),
        true,
      );
      assert.equal(
        isMaintenanceIpInWhitelist("2001:db9::1", ["2001:db8::/32"]),
        false,
      );
    });

    it("passes scripts/sync-common.mjs --check across satellite services", () => {
      const syncScript = path.resolve(process.cwd(), "scripts/sync-common.mjs");
      assert.equal(fs.existsSync(syncScript), true);
      execFileSync(process.execPath, [syncScript, "--check"], { stdio: "pipe" });
    });
  });

  describe("Mục 10 Contract & Security Hardening", () => {
    it("sanitizes slash-delimited handlers, style tags, unquoted/entity javascript URIs and prevents prototype leaks", () => {
      assert.equal(
        renderTemplateString("Hi {{constructor}} {{toString}} {{name}}", { name: "An" }),
        "Hi   An",
      );

      const dirty =
        '<style>body{display:none}</style><img/onerror=alert(1) src="x"><a href=javascript:alert(1)>x</a><a href="&#106;avascript:alert(2)">y</a>';
      const cleaned = sanitizeBasicHtml(dirty);
      assert.equal(/<style/i.test(cleaned), false);
      assert.equal(/onerror/i.test(cleaned), false);
      assert.equal(/javascript:/i.test(cleaned), false);
    });

    it("rejects 36-hyphen fake UUIDs, trailing-dot SSRF hosts, credentialed URLs and caps pagination", () => {
      assert.equal(isUuid("------------------------------------"), false);
      assert.equal(isUuid("01950000-0000-7000-8000-000000000001"), true);
      assert.equal(isPrivateOrReservedHost("localhost."), true);
      assert.equal(isPublicHttpUrl("https://user:pass@example.com/a"), false);
      assert.equal(isSafeEvidenceUrl("/api/v1/evidences/12345678/download"), true);
      assert.equal(isSafeEvidenceUrl("//evil.com/x"), false);

      const capped = calculatePaginationSkip(999_999_999, 500);
      assert.equal(capped.page, 1_000_000);
      assert.equal(capped.limit, 100);
      assert.equal(capped.skip, 999_999 * 100);
      assert.equal(routeKeySchema.safeParse("app.__proto__").success, false);
    });

    it("checks Redis token revocation via explicit client and registered provider", async () => {
      const mockRedis = {
        mget: async () => [String(2000), null],
      };
      assert.equal(await isTokenRevoked({ userId: "u1", iat: 1999 }, mockRedis), true);
      assert.equal(await isTokenRevoked({ userId: "u1", iat: 2000 }, mockRedis), false);

      registerRevocationRedisProvider(() => mockRedis);
      try {
        assert.equal(await isTokenRevoked({ userId: "u1", iat: 1500 }), true);
      } finally {
        registerRevocationRedisProvider(null);
      }
    });
  });
});
