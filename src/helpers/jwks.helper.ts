import crypto from "node:crypto";

export interface JwkKeyEntry {
  kty?: string;
  kid?: string;
  use?: string;
  alg?: string;
  n?: string;
  e?: string;
  [key: string]: unknown;
}

export interface JwksResolverOptions {
  jwksUri?: string;
  staticPublicKey?: string;
  cacheTtlMs?: number;
  negativeCacheTtlMs?: number;
  refreshCooldownMs?: number;
  timeoutMs?: number;
}

interface CachedPemEntry {
  pem: string;
  expiresAt: number;
}

const DEFAULT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_NEGATIVE_TTL_MS = 30_000;
const DEFAULT_REFRESH_COOLDOWN_MS = 10_000;
const DEFAULT_TIMEOUT_MS = 5_000;
const MAX_CACHE_ENTRIES = 100;

export function jwkToPem(jwk: JwkKeyEntry): string {
  const keyObj = crypto.createPublicKey({
    key: jwk as any,
    format: "jwk",
  });
  return keyObj.export({ type: "spki", format: "pem" }).toString();
}

export function createJwksKeyResolver(options: JwksResolverOptions = {}) {
  const keyCache = new Map<string, CachedPemEntry>();
  const negativeCache = new Map<string, number>();
  let lastFetchTime = 0;
  let inflightPromise: Promise<void> | null = null;

  const cacheTtlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const negativeTtlMs = options.negativeCacheTtlMs ?? DEFAULT_NEGATIVE_TTL_MS;
  const refreshCooldownMs = options.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  function pruneCache() {
    if (keyCache.size < MAX_CACHE_ENTRIES) return;
    const now = Date.now();
    for (const [k, v] of keyCache.entries()) {
      if (v.expiresAt <= now) keyCache.delete(k);
    }
    if (keyCache.size >= MAX_CACHE_ENTRIES) {
      const oldest = keyCache.keys().next().value;
      if (oldest) keyCache.delete(oldest);
    }
  }

  async function fetchAllKeys(uri: string): Promise<void> {
    if (inflightPromise) return inflightPromise;

    inflightPromise = (async () => {
      lastFetchTime = Date.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetch(uri, {
          headers: { accept: "application/json" },
          signal: controller.signal,
        });
        if (!res.ok) {
          throw new Error(`JWKS HTTP ${res.status}`);
        }
        const body = (await res.json()) as { keys?: JwkKeyEntry[] };
        const keys = Array.isArray(body?.keys) ? body.keys : [];
        const expiresAt = Date.now() + cacheTtlMs;

        for (const jwk of keys) {
          if (jwk?.kty === "RSA" && jwk.kid) {
            const pem = jwkToPem(jwk);
            pruneCache();
            keyCache.set(jwk.kid, { pem, expiresAt });
            negativeCache.delete(jwk.kid);
          }
        }
        if (keys.length > 0 && keys[0]?.kty === "RSA") {
          const defaultPem = jwkToPem(keys[0]);
          keyCache.set("__default__", { pem: defaultPem, expiresAt });
        }
      } finally {
        clearTimeout(timer);
      }
    })().finally(() => {
      inflightPromise = null;
    });

    return inflightPromise;
  }

  async function resolveKey(
    kid?: string,
    overrideOpts?: { jwksUri?: string; staticPublicKey?: string; forceRefresh?: boolean },
  ): Promise<string> {
    const jwksUri = overrideOpts?.jwksUri ?? options.jwksUri ?? "";
    const staticPublicKey = overrideOpts?.staticPublicKey ?? options.staticPublicKey ?? "";
    const forceRefresh = Boolean(overrideOpts?.forceRefresh);

    const cacheKey = kid || "__default__";
    const cached = keyCache.get(cacheKey);
    if (!forceRefresh && cached && cached.expiresAt > Date.now()) {
      return cached.pem;
    }

    if (!forceRefresh && staticPublicKey && (!jwksUri || !kid)) {
      return staticPublicKey;
    }

    if (jwksUri) {
      const negExp = kid ? negativeCache.get(kid) : undefined;
      if (negExp && negExp > Date.now() && !forceRefresh) {
        if (staticPublicKey) return staticPublicKey;
        throw new Error(`Key ID '${kid}' is temporarily negative-cached`);
      }

      const cooldownActive = Date.now() - lastFetchTime < refreshCooldownMs;
      if (forceRefresh && cooldownActive && cached) {
        return cached.pem;
      }

      try {
        if (!cooldownActive || !cached || forceRefresh) {
          await fetchAllKeys(jwksUri);
        }
        const updated = keyCache.get(cacheKey);
        if (updated) return updated.pem;
        if (kid) {
          negativeCache.set(kid, Date.now() + negativeTtlMs);
        }
      } catch (err) {
        if (cached) return cached.pem;
        if (staticPublicKey) return staticPublicKey;
        throw err;
      }
    }

    if (staticPublicKey) {
      return staticPublicKey;
    }

    throw new Error(`Unable to resolve public key${kid ? ` for kid '${kid}'` : ""}`);
  }

  function clearCache(): void {
    keyCache.clear();
    negativeCache.clear();
    lastFetchTime = 0;
    inflightPromise = null;
  }

  return { resolveKey, clearCache };
}

export interface AccessTokenClaimCheckOptions {
  isStreamPath?: boolean;
}

export type ClaimValidationOutcome =
  | { valid: true }
  | { valid: false; statusCode: 401 | 403; message: string };

export function validateSatelliteAccessTokenClaims(
  payload: Record<string, any> | null | undefined,
  options: AccessTokenClaimCheckOptions = {},
): ClaimValidationOutcome {
  if (!payload || typeof payload !== "object") {
    return { valid: false, statusCode: 401, message: "Token không hợp lệ" };
  }

  const isStreamPath = Boolean(options.isStreamPath);
  const purpose = payload.purpose;

  if (
    payload.type === "TEMP" ||
    purpose === "2FA_VERIFICATION" ||
    !purpose ||
    (purpose !== "ACCESS" && !(isStreamPath && purpose === "SSE_STREAM_TICKET"))
  ) {
    return {
      valid: false,
      statusCode: 401,
      message: "Token không có quyền truy cập API nghiệp vụ",
    };
  }

  if (payload.mustChangePassword === true || payload.mustChangePassword === "true") {
    return {
      valid: false,
      statusCode: 403,
      message: "Bạn bắt buộc phải đổi mật khẩu trước khi thực hiện các thao tác khác trên hệ thống",
    };
  }

  return { valid: true };
}
