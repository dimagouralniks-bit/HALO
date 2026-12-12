import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { saveHaloEngineSettings } from "../src/server/halo/storage";
import { startTelemetryServer } from "../src/server/start";
import type { AppRouter } from "../src/server/router";
import {
  LLM_SPAN_ID,
  TRACE_ID,
  makeTracePayload,
} from "./support/otlp-fixtures";

/**
 * Spec for the local trace server authentication gap.
 *
 * These tests fail while the HTTP API and live websocket accept callers that
 * do not present the per-launch secret, or that present a browser Origin other
 * than the desktop view. They pass once every procedure below requires both.
 *
 * Contract the product must implement:
 * - `startTelemetryServer()` returns `localAccessToken`, a per-launch secret.
 * - HTTP callers send it in the `x-halo-local-token` header.
 * - WebSocket callers send it in the `access_token` query parameter, because
 *   browser websocket handshakes cannot set arbitrary headers.
 * - When an Origin header is present it must be exactly one of
 *   `http://127.0.0.1:5173` (the Vite dev view) or `views://mainview`
 *   (the packaged desktop view). Any other Origin is rejected even if the
 *   token is correct.
 * - Missing token is rejected even when Origin is absent or allowed.
 * - Rejection is HTTP 401 or 403, before any read body is returned and before
 *   any mutation, import, upload, ingest, or analysis run changes local state.
 * - Responses must not use `Access-Control-Allow-Origin: *` or reflect a
 *   rejected Origin. An allowed view's responses may reflect only that Origin.
 *
 * Not invoked here, because a missing check would contact a remote service
 * before this test could fail closed: `github.stars`, and
 * `fileImport.imports.loadDemo`. They sit on the same unauthenticated router
 * and must take the same gate.
 */

const ATTACKER_ORIGIN = "https://evil.example";
const OTHER_LOOPBACK_ORIGIN = "http://127.0.0.1:1";
const DEV_VIEW_ORIGIN = "http://127.0.0.1:5173";
const PACKAGED_VIEW_ORIGIN = "views://mainview";
const TOKEN_HEADER = "x-halo-local-token";
const PRIVATE_MARKER = "Write a tiny plan";
const PLACEHOLDER_TOKEN = "placeholder-not-the-launch-token";
const PLACEHOLDER_SECRET = "placeholder-not-a-real-key";

type Started = ReturnType<typeof startTelemetryServer> & {
  localAccessToken?: string;
};

type Recorded = {
  acao: string | null;
  body: string;
  status: number;
};

let api: Started;
let engineDir: string;
let attackerLog: Recorded[];
let attacker: ReturnType<typeof createTRPCProxyClient<AppRouter>>;
const openSockets: WebSocket[] = [];

beforeEach(async () => {
  engineDir = mkdtempSync(join(tmpdir(), "halo-auth-engine-"));
  api = startTelemetryServer({
    dbPath: ":memory:",
    hostname: "127.0.0.1",
    port: 0,
    wsPort: 0,
  });
  saveHaloEngineSettings(api.database.sqlite, {
    dbPath: api.database.path,
    installPath: engineDir,
    repoUrl: "file:///tmp/halo-missing-engine-repo",
    status: "not_installed",
  });
  const now = Date.now();
  api.database.sqlite
    .query(
      `INSERT INTO halo_model_providers (
        id, name, provider_type, base_url, api_key, headers_json,
        last_status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, '{}', 'unknown', ?, ?)`,
    )
    .run(
      "prov-1",
      "local",
      "openai",
      "http://127.0.0.1:9/v1",
      PLACEHOLDER_SECRET,
      now,
      now,
    );
  api.database.sqlite
    .query(
      `INSERT INTO langfuse_connections (
        id, name, base_url, public_key, secret_key, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      "lf-1",
      "local",
      "http://127.0.0.1:9",
      "pk-placeholder",
      PLACEHOLDER_SECRET,
      now,
      now,
    );
  api.database.sqlite
    .query(
      `INSERT INTO phoenix_connections (
        id, name, base_url, api_key, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .run("px-1", "local", "http://127.0.0.1:9", PLACEHOLDER_SECRET, now, now);

  const ingested = await fetch(`${baseUrl()}/v1/traces`, {
    body: JSON.stringify(makeTracePayload()),
    headers: { "content-type": "application/json" },
    method: "POST",
  });
  if (ingested.status !== 200) {
    throw new Error(`fixture ingest failed with ${ingested.status}`);
  }
  attackerLog = [];
  attacker = clientFor(ATTACKER_ORIGIN, undefined, attackerLog);
});

afterEach(async () => {
  for (const socket of openSockets.splice(0)) {
    socket.close();
  }
  await Bun.sleep(30);
  await api.langfuseImports.close(true);
  await api.phoenixImports.close(true);
  await api.fileImports.close(true);
  await api.haloRuns.close(true);
  api.liveServer?.stop();
  api.server.stop(true);
  api.database.sqlite.close(false);
  rmSync(engineDir, { force: true, recursive: true });
});

describe("unauthenticated local trace API", () => {
  test("rejects browser reads of traces, spans, and sessions", async () => {
    await expectRejected(attacker.traces.list.query({ limit: 10 }));
    await expectRejected(attacker.traces.get.query({ traceId: TRACE_ID }));
    await expectRejected(
      attacker.traces.getSpans.query({ limit: 10, traceId: TRACE_ID }),
    );
    await expectRejected(
      attacker.traces.search.query({ limit: 10, query: "plan" }),
    );
    await expectRejected(
      attacker.traces.facets.query({ facetIds: ["observation_kind"] }),
    );
    await expectRejected(attacker.spans.list.query({ limit: 10 }));
    await expectRejected(
      attacker.spans.get.query({ spanId: LLM_SPAN_ID, traceId: TRACE_ID }),
    );
    await expectRejected(
      attacker.spans.facets.query({ facetIds: ["observation_kind"] }),
    );
    await expectRejected(attacker.sessions.list.query({ limit: 10 }));
    await expectRejected(attacker.sessions.get.query({ sessionId: "session-1" }));
    await expectRejected(
      attacker.sessions.getTraces.query({ limit: 10, sessionId: "session-1" }),
    );
    await expectRejected(
      attacker.sessions.getSpans.query({ limit: 10, sessionId: "session-1" }),
    );
    await expectRejected(attacker.telemetry.info.query());
    await expectRejected(attacker.halo.providers.list.query());
    await expectRejected(attacker.halo.runs.list.query());
    await expectRejected(attacker.halo.engine.status.query());
    await expectRejected(attacker.langfuse.connections.list.query());
    await expectRejected(attacker.langfuse.imports.list.query());
    await expectRejected(attacker.phoenix.connections.list.query());
    await expectRejected(attacker.phoenix.imports.list.query());
    await expectRejected(attacker.fileImport.imports.list.query());
    await expectRejected(attacker.onboarding.get.query());
    expect(traceCount()).toBe(1);
  });

  test("rejects a different loopback port, a null origin, and a missing origin", async () => {
    const loopbackLog: Recorded[] = [];
    const loopback = clientFor(OTHER_LOOPBACK_ORIGIN, undefined, loopbackLog);
    await expectRejected(loopback.traces.list.query({ limit: 10 }), loopbackLog, OTHER_LOOPBACK_ORIGIN);
    await expectRejected(
      loopback.spans.get.query({ spanId: LLM_SPAN_ID, traceId: TRACE_ID }),
      loopbackLog,
      OTHER_LOOPBACK_ORIGIN,
    );

    const opaqueLog: Recorded[] = [];
    const opaque = clientFor("null", undefined, opaqueLog);
    await expectRejected(opaque.traces.get.query({ traceId: TRACE_ID }), opaqueLog, "null");

    const bareLog: Recorded[] = [];
    const bare = clientFor(null, undefined, bareLog);
    await expectRejected(bare.traces.list.query({ limit: 10 }), bareLog, null);
    await expectRejected(
      bare.spans.get.query({ spanId: LLM_SPAN_ID, traceId: TRACE_ID }),
      bareLog,
      null,
    );
  });

  test("rejects the dev and packaged view origins when the launch token is absent", async () => {
    const devLog: Recorded[] = [];
    const devView = clientFor(DEV_VIEW_ORIGIN, undefined, devLog);
    await expectRejected(devView.traces.list.query({ limit: 10 }), devLog, DEV_VIEW_ORIGIN);
    const packagedLog: Recorded[] = [];
    const packaged = clientFor(PACKAGED_VIEW_ORIGIN, undefined, packagedLog);
    await expectRejected(
      packaged.spans.get.query({ spanId: LLM_SPAN_ID, traceId: TRACE_ID }),
      packagedLog,
      PACKAGED_VIEW_ORIGIN,
    );
  });

  test("rejects a foreign origin that presents a token", async () => {
    const stolenLog: Recorded[] = [];
    const stolen = clientFor(
      ATTACKER_ORIGIN,
      api.localAccessToken ?? PLACEHOLDER_TOKEN,
      stolenLog,
    );
    await expectRejected(stolen.traces.list.query({ limit: 10 }), stolenLog, ATTACKER_ORIGIN);
    await expectRejected(
      stolen.spans.get.query({ spanId: LLM_SPAN_ID, traceId: TRACE_ID }),
      stolenLog,
      ATTACKER_ORIGIN,
    );
    const wrongLog: Recorded[] = [];
    const allowedOriginWrongToken = clientFor(DEV_VIEW_ORIGIN, PLACEHOLDER_TOKEN, wrongLog);
    await expectRejected(
      allowedOriginWrongToken.traces.get.query({ traceId: TRACE_ID }),
      wrongLog,
      DEV_VIEW_ORIGIN,
    );
  });

  test("does not advertise a wildcard or attacker cross-origin policy", async () => {
    const response = await fetch(`${baseUrl()}/trpc/traces.list?batch=1&input=${listInput()}`, {
      headers: {
        origin: ATTACKER_ORIGIN,
        "access-control-request-headers": "content-type,x-halo-local-token",
        "access-control-request-method": "GET",
        "access-control-request-private-network": "true",
      },
      method: "OPTIONS",
    });
    expect(response.status).toBe(204);
    const allowOrigin = response.headers.get("access-control-allow-origin");
    expect(allowOrigin === "*" || allowOrigin === ATTACKER_ORIGIN).toBe(false);
    expect(response.headers.get("access-control-allow-private-network")).toBeNull();
  });

  test("clear and factory reset do not delete stored traces", async () => {
    await expectRejected(attacker.telemetry.clearData.mutate());
    expect(traceCount()).toBe(1);
    expect(spanCount()).toBe(2);

    await expectRejected(attacker.telemetry.factoryReset.mutate());
    expect(traceCount()).toBe(1);
    expect(spanCount()).toBe(2);
    expect(count("halo_model_providers")).toBe(1);
  });

  test("onboarding and provider mutations do not change local rows", async () => {
    await expectRejected(attacker.onboarding.complete.mutate());
    expect(setting("onboarding_completed_at")).toBeNull();

    await expectRejected(
      attacker.halo.providers.save.mutate({
        apiKey: PLACEHOLDER_SECRET,
        baseUrl: "http://127.0.0.1:9/v1",
        name: "extra",
        providerType: "openai",
      }),
    );
    expect(count("halo_model_providers")).toBe(1);

    await expectRejected(attacker.halo.providers.delete.mutate({ id: "prov-1" }));
    expect(count("halo_model_providers")).toBe(1);

    await expectRejected(attacker.halo.providers.test.mutate({ id: "prov-1" }));
    expect(providerStatus("prov-1")).toBe("unknown");
  });

  test("import, upload, and analysis starts do not create jobs or runs", async () => {
    await expectRejected(
      attacker.langfuse.imports.start.mutate({ connectionId: "lf-1" }),
    );
    expect(count("langfuse_import_jobs")).toBe(0);

    await expectRejected(
      attacker.phoenix.imports.start.mutate({ connectionId: "px-1" }),
    );
    expect(count("phoenix_import_jobs")).toBe(0);

    await expectRejected(
      attacker.langfuse.connections.saveAndDiscover.mutate({}),
    );
    expect(count("langfuse_connections")).toBe(1);

    await expectRejected(
      attacker.langfuse.imports.preview.query({ connectionId: "missing" }),
    );
    await expectRejected(
      attacker.phoenix.imports.preview.query({ connectionId: "missing" }),
    );

    const filePath = join(engineDir, "traces.jsonl");
    await Bun.write(filePath, `${JSON.stringify({ marker: PRIVATE_MARKER })}\n`);
    await expectRejected(attacker.fileImport.imports.preview.query({ filePath }));
    await expectRejected(attacker.fileImport.imports.start.mutate({ filePath }));
    expect(count("file_import_jobs")).toBe(0);

    const uploadName = `upload-${crypto.randomUUID()}.jsonl`;
    const upload = await fetch(`${baseUrl()}/v1/import/upload`, {
      body: "not a stored trace\n",
      headers: {
        "content-type": "application/octet-stream",
        origin: ATTACKER_ORIGIN,
        "x-halo-file-name": uploadName,
      },
      method: "POST",
    });
    const uploadBody = await upload.text();
    expect(uploadBody.includes(engineDir)).toBe(false);
    expect([401, 403]).toContain(upload.status);
    expect(uploadBody.includes("not a stored trace")).toBe(false);

    await expectRejected(
      attacker.halo.runs.start.mutate({
        model: "placeholder-model",
        prompt: "summarize the traces",
        providerId: "prov-1",
        targetType: "trace_group",
      }),
    );
    expect(count("halo_runs")).toBe(0);

    await expectRejected(attacker.halo.engine.installOrUpdate.mutate());
    expect(engineStatus()).toBe("not_installed");
  });

  test("a browser origin cannot ingest traces", async () => {
    const payload = structuredClone(makeTracePayload());
    const extraTraceId = "dddddddddddddddddddddddddddddddd";
    for (const span of payload.resourceSpans?.[0]?.scopeSpans?.[0]?.spans ?? []) {
      span.traceId = extraTraceId;
    }
    const response = await fetch(`${baseUrl()}/v1/traces`, {
      body: JSON.stringify(payload),
      headers: {
        "content-type": "application/json",
        origin: ATTACKER_ORIGIN,
      },
      method: "POST",
    });
    const body = await response.text();
    expect([401, 403]).toContain(response.status);
    expect(body.includes(PRIVATE_MARKER)).toBe(false);
    expect(traceCount()).toBe(1);
    expect(response.headers.get("access-control-allow-origin")).not.toBe("*");
    expect(response.headers.get("access-control-allow-origin")).not.toBe(ATTACKER_ORIGIN);
  });

  test("a foreign websocket cannot replay stored span text", async () => {
    const leaked = await collectLiveReplay({
      origin: ATTACKER_ORIGIN,
      token: api.localAccessToken ?? PLACEHOLDER_TOKEN,
    });
    expect(leaked).toBe(false);

    const anonymous = await collectLiveReplay({ origin: ATTACKER_ORIGIN });
    expect(anonymous).toBe(false);

    const bare = await collectLiveReplay({ origin: null });
    expect(bare).toBe(false);
  });

  test("a page served on another loopback port cannot read traces from Chrome", async () => {
    const listUrl = `${baseUrl()}/trpc/traces.list?batch=1&input=${listInput()}`;
    const page = `<!doctype html><pre id="out">pending</pre><script>
      const out = document.getElementById("out");
      fetch(${JSON.stringify(listUrl)}).then(async (res) => {
        const text = await res.text();
        out.textContent = "LIST " + res.status + " leak=" + text.includes(${JSON.stringify(PRIVATE_MARKER)});
      }).catch((error) => {
        out.textContent = "LIST ERR " + error.name;
      });
    </script>`;
    const site = Bun.serve({
      fetch: () =>
        new Response(page, { headers: { "content-type": "text/html; charset=utf-8" } }),
      hostname: "127.0.0.1",
      port: 0,
    });
    try {
      const text = await chromeText(`http://127.0.0.1:${site.port}/`);
      expect(text.includes("leak=true")).toBe(false);
      expect(text.includes("LIST 200")).toBe(false);
      expect(traceCount()).toBe(1);
    } finally {
      site.stop(true);
    }
  });
});

describe("desktop view with the launch token", () => {
  test("reads traces from the dev view and the packaged view", async () => {
    const token = requireLaunchToken();
    for (const origin of [DEV_VIEW_ORIGIN, PACKAGED_VIEW_ORIGIN]) {
      const log: Recorded[] = [];
      const desktop = clientFor(origin, token, log);
      const listed = await desktop.traces.list.query({ limit: 10 });
      expect(listed.traces.some((trace) => trace.inputPreview === PRIVATE_MARKER)).toBe(true);
      const span = await desktop.spans.get.query({
        spanId: LLM_SPAN_ID,
        traceId: TRACE_ID,
      });
      expect(span.output).toBe("Call the model and summarize");
      const last = log.at(-1);
      expect(last?.status).toBe(200);
      expect(last?.acao).toBe(origin);
    }
  });

  test("accepts a non-browser ingest and websocket that present the launch token", async () => {
    const token = requireLaunchToken();
    const payload = structuredClone(makeTracePayload());
    const extraTraceId = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    for (const span of payload.resourceSpans?.[0]?.scopeSpans?.[0]?.spans ?? []) {
      span.traceId = extraTraceId;
    }
    const ingested = await fetch(`${baseUrl()}/v1/traces`, {
      body: JSON.stringify(payload),
      headers: {
        "content-type": "application/json",
        [TOKEN_HEADER]: token,
      },
      method: "POST",
    });
    expect(ingested.status).toBe(200);
    expect(traceCount()).toBe(2);

    const leaked = await collectLiveReplay({
      origin: DEV_VIEW_ORIGIN,
      token,
    });
    expect(leaked).toBe(true);
  });
});

function baseUrl() {
  return `http://127.0.0.1:${api.port}`;
}

function listInput() {
  return encodeURIComponent(JSON.stringify({ 0: { json: { limit: 10 } } }));
}

function requireLaunchToken() {
  const token = api.localAccessToken;
  if (typeof token !== "string" || token.length < 16) {
    throw new Error(
      "startTelemetryServer must return localAccessToken, a per-launch secret",
    );
  }
  return token;
}

function clientFor(origin: string | null, token?: string, log: Recorded[] = []) {
  return createTRPCProxyClient<AppRouter>({
    links: [
      httpBatchLink({
        fetch: async (input, init) => {
          const headers = new Headers(init?.headers);
          if (origin !== null) headers.set("origin", origin);
          if (token) headers.set(TOKEN_HEADER, token);
          const response = await fetch(input, { ...init, headers });
          log.push({
            acao: response.headers.get("access-control-allow-origin"),
            body: await response.clone().text(),
            status: response.status,
          });
          return response;
        },
        url: `${baseUrl()}/trpc`,
      }),
    ],
  });
}

async function expectRejected(
  call: Promise<unknown>,
  log: Recorded[] = attackerLog,
  origin: string | null = ATTACKER_ORIGIN,
) {
  const before = log.length;
  let resolved = false;
  try {
    await call;
    resolved = true;
  } catch {
    // The client rejects unauthorized procedure calls.
  }
  const recorded = log.slice(before);
  const last = recorded.at(-1);
  expect(last, "the procedure request should have reached the server").toBeDefined();
  expect([401, 403]).toContain(last?.status);
  expect(recorded.some((entry) => entry.body.includes(PRIVATE_MARKER))).toBe(false);
  expect(recorded.some((entry) => entry.body.includes("Call the model and summarize"))).toBe(
    false,
  );
  for (const entry of recorded) {
    const reflected = entry.acao === "*" || (origin !== null && entry.acao === origin);
    expect(reflected).toBe(false);
  }
  expect(resolved).toBe(false);
}

function count(table: string) {
  const row = api.database.sqlite
    .query<{ c: number }, []>(`SELECT count(*) AS c FROM ${table}`)
    .get();
  return row?.c ?? 0;
}

function traceCount() {
  return count("trace_summaries");
}

function spanCount() {
  return count("spans");
}

function setting(key: string) {
  const row = api.database.sqlite
    .query<{ value: string }, [string]>(
      "SELECT value FROM app_settings WHERE key = ? LIMIT 1",
    )
    .get(key);
  return row?.value ?? null;
}

function providerStatus(id: string) {
  const row = api.database.sqlite
    .query<{ last_status: string }, [string]>(
      "SELECT last_status FROM halo_model_providers WHERE id = ? LIMIT 1",
    )
    .get(id);
  return row?.last_status ?? null;
}

function engineStatus() {
  const row = api.database.sqlite
    .query<{ status: string }, []>(
      "SELECT status FROM halo_engine_settings WHERE id = 'default' LIMIT 1",
    )
    .get();
  return row?.status ?? null;
}

async function collectLiveReplay(input: { origin: string | null; token?: string }) {
  const url = new URL(api.liveUrl);
  if (input.token) url.searchParams.set("access_token", input.token);
  const headers: Record<string, string> = {};
  if (input.origin !== null) headers.origin = input.origin;
  const socket = new WebSocket(url.toString(), { headers });
  openSockets.push(socket);
  const messages: string[] = [];
  socket.addEventListener("open", () => {
    socket.send(
      JSON.stringify({
        id: 1,
        method: "subscription",
        params: {
          input: { lastEventId: "0" },
          path: "live.workspace",
        },
      }),
    );
  });
  socket.addEventListener("message", (event) => {
    messages.push(String(event.data));
  });
  await Bun.sleep(400);
  return messages.some((message) => message.includes(PRIVATE_MARKER));
}

async function chromeText(url: string) {
  const port = 18000 + (process.pid % 10000);
  const profile = mkdtempSync(join(tmpdir(), "halo-auth-chrome-"));
  const chrome = Bun.spawn(
    [
      "google-chrome",
      "--headless=new",
      "--disable-gpu",
      "--no-sandbox",
      "--no-first-run",
      "--disable-sync",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${profile}`,
      "about:blank",
    ],
    { stderr: "pipe", stdout: "pipe" },
  );
  try {
    let version: { webSocketDebuggerUrl?: string } | null = null;
    for (let attempt = 0; attempt < 40; attempt += 1) {
      try {
        const response = await fetch(`http://127.0.0.1:${port}/json/version`);
        if (response.ok) {
          version = await response.json();
          break;
        }
      } catch {
        // Chrome is still starting.
      }
      await Bun.sleep(100);
    }
    if (!version?.webSocketDebuggerUrl) {
      throw new Error("Chrome did not open a debugging port");
    }
    const created = await fetch(
      `http://127.0.0.1:${port}/json/new?${encodeURIComponent(url)}`,
      { method: "PUT" },
    );
    const target = (await created.json()) as { webSocketDebuggerUrl: string };
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    openSockets.push(ws);
    await new Promise<void>((resolve, reject) => {
      ws.addEventListener("open", () => resolve());
      ws.addEventListener("error", () => reject(new Error("Chrome debugger socket failed")));
    });
    let id = 0;
    const pending = new Map<number, (value: unknown) => void>();
    ws.addEventListener("message", (event) => {
      const message = JSON.parse(String(event.data)) as { id?: number };
      if (message.id && pending.has(message.id)) {
        pending.get(message.id)?.(message);
        pending.delete(message.id);
      }
    });
    const send = (method: string, params: Record<string, unknown> = {}) =>
      new Promise<unknown>((resolve) => {
        const messageId = ++id;
        pending.set(messageId, resolve);
        ws.send(JSON.stringify({ id: messageId, method, params }));
      });
    let text = "";
    for (let attempt = 0; attempt < 30; attempt += 1) {
      await Bun.sleep(200);
      const evaluated = (await send("Runtime.evaluate", {
        expression:
          "document.getElementById('out') ? document.getElementById('out').textContent : ''",
        returnByValue: true,
      })) as { result?: { result?: { value?: string } } };
      text = evaluated.result?.result?.value ?? "";
      if (text.startsWith("LIST ")) break;
    }
    return text;
  } finally {
    chrome.kill();
    rmSync(profile, { force: true, recursive: true });
  }
}
