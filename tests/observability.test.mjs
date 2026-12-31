import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  GATEWAY_HEADERS,
  runWithTraceContext,
  getTraceId,
  getTraceContext,
  getOrCreateTraceId,
  extractTraceIdFromHeaders,
  buildTraceHeaders,
  attachTraceIdToPayload,
  extractTraceIdFromPayload,
  isValidTraceId,
  redactSensitiveData,
  sanitizeLogUrl,
  createStructuredLogger,
  normalizeMetricRoute,
  createServiceMetrics,
} from "../dist/index.js";

describe("Observability helpers (Trace ID, JSON Logger, Metrics)", () => {
  it("exposes GATEWAY_HEADERS.TRACE_ID", () => {
    assert.equal(GATEWAY_HEADERS.TRACE_ID, "x-trace-id");
    assert.equal(GATEWAY_HEADERS.REQUEST_ID, "x-request-id");
  });

  it("propagates trace context across async awaits via AsyncLocalStorage", async () => {
    assert.equal(getTraceId(), undefined);
    const tid = "01950000-0000-7000-8000-00000000abcd";
    await runWithTraceContext({ traceId: tid, source: "kafka" }, async () => {
      assert.equal(getTraceId(), tid);
      assert.equal(getTraceContext()?.source, "kafka");
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(getTraceId(), tid);
      const headers = buildTraceHeaders({ "x-custom": "1" });
      assert.equal(headers["x-trace-id"], tid);
      assert.equal(headers["x-request-id"], tid);
      assert.equal(headers["x-custom"], "1");
    });
    assert.equal(getTraceId(), undefined);
    assert.equal(isValidTraceId(getOrCreateTraceId()), true);
  });

  it("extracts trace ID from HTTP/Kafka headers and rejects CRLF injection", () => {
    assert.equal(
      extractTraceIdFromHeaders({ "X-Trace-Id": "trace-123" }),
      "trace-123",
    );
    assert.equal(
      extractTraceIdFromHeaders({ "x-request-id": ["req-456"] }),
      "req-456",
    );
    assert.equal(
      extractTraceIdFromHeaders({ "x-trace-id": Buffer.from("kafka-789") }),
      "kafka-789",
    );
    assert.equal(
      extractTraceIdFromHeaders({
        "x-trace-id": "bad\r\ninjected",
        "x-request-id": "fallback-ok",
      }),
      "fallback-ok",
    );
    assert.equal(extractTraceIdFromHeaders({ "x-trace-id": "bad value!" }), undefined);
  });

  it("attaches and extracts _traceId on outbox payloads safely", () => {
    const tid = "trace-outbox-001";
    const payload = runWithTraceContext({ traceId: tid }, () =>
      attachTraceIdToPayload({ incidentId: "inc-1" }),
    );
    assert.equal(payload._traceId, tid);
    assert.equal(extractTraceIdFromPayload(payload), tid);
    assert.equal(extractTraceIdFromPayload({ payload: { _traceId: "nested-1" } }), "nested-1");
    assert.equal(extractTraceIdFromPayload("not-an-object"), undefined);
  });

  it("redacts sensitive fields, query params, and circular refs in structured logger", () => {
    const circular = { name: "ok", password: "super-secret-value" };
    circular.self = circular;
    const redacted = redactSensitiveData({
      user: "alice",
      nested: {
        accessToken: "jwt-123",
        api_key: "key-123",
        authorization: "Bearer secret",
        url: "https://example.com/stream?token=abc123&mode=live",
      },
      circular,
    });
    assert.equal(redacted.user, "alice");
    assert.equal(redacted.nested.accessToken, "[REDACTED]");
    assert.equal(redacted.nested.api_key, "[REDACTED]");
    assert.equal(redacted.nested.authorization, "[REDACTED]");
    assert.equal(redacted.nested.url, "https://example.com/stream?token=[REDACTED]&mode=live");
    assert.equal(redacted.circular.password, "[REDACTED]");
    assert.equal(redacted.circular.self, "[Circular]");
    assert.equal(sanitizeLogUrl("/api/stream?ticket=xyz&foo=1"), "/api/stream?ticket=[REDACTED]&foo=1");

    const chunks = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    const prevLevel = process.env.LOG_LEVEL;
    process.env.LOG_LEVEL = "info";
    process.stdout.write = (chunk) => {
      chunks.push(String(chunk));
      return true;
    };
    try {
      const logger = createStructuredLogger("test-svc");
      runWithTraceContext({ traceId: "log-trace-1", source: "http" }, () => {
        logger.info("hello", { secret: "hide-me", ok: 42 });
      });
    } finally {
      process.stdout.write = origWrite;
      if (prevLevel === undefined) delete process.env.LOG_LEVEL;
      else process.env.LOG_LEVEL = prevLevel;
    }
    assert.equal(chunks.length, 1);
    const parsed = JSON.parse(chunks[0]);
    assert.equal(parsed.service, "test-svc");
    assert.equal(parsed.traceId, "log-trace-1");
    assert.equal(parsed.secret, "[REDACTED]");
    assert.equal(parsed.ok, 42);
  });

  it("normalizes metric routes and exposes Prometheus RED metrics", async () => {
    assert.equal(
      normalizeMetricRoute({
        originalUrl: "/api/v1/incidents/01950000-0000-7000-8000-000000000001/evidences/123?foo=bar",
      }),
      "/api/v1/incidents/:uuid/evidences/:id",
    );
    assert.equal(
      normalizeMetricRoute({ baseUrl: "/api/v1/sites", route: { path: "/:id" } }),
      "/api/v1/sites/:id",
    );

    const metrics = createServiceMetrics("unit-test-svc", { collectDefault: false });
    metrics.httpRequestsTotal.inc({ method: "GET", route: "/health", status_code: "200" });
    const text = await metrics.registry.metrics();
    assert.match(text, /http_requests_total\{method="GET",route="\/health",status_code="200",service="unit-test-svc"\} 1/);
  });
});
