import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import WebSocket from "ws";
import { basicAuthHeader } from "../src/server/langfuse/client";
import {
  getLangfuseConnection,
  saveLangfuseConnection,
} from "../src/server/langfuse/storage";
import { saveHaloProvider } from "../src/server/halo/storage";
import {
  getPhoenixConnection,
  savePhoenixConnection,
} from "../src/server/phoenix/storage";
import type { AppRouter } from "../src/server/router";
import { startTelemetryServer } from "../src/server/start";
import { getTrace, ingestTelemetry } from "../src/server/telemetry/storage";
import { makeTracePayload, TRACE_ID } from "./support/otlp-fixtures";

/**
 * Spec for the local desktop API.
 *
 * A page from another origin, with no desktop session token, must not read
 * stored traces, wipe the database, read local files, or cause a stored
 * Langfuse, Phoenix, or model-provider credential to be sent. The desktop
 * client itself proves itself with the token `startTelemetryServer` exposes
 * as `localToken` (Authorization: Bearer). That client must still fail when
 * it changes a Langfuse or Phoenix base URL without submitting the secret
 * again, and the stored secret must not be sent to the new host.
 *
 * Not invoked here, because doing so starts a repository clone or a remote
 * download before the credential is used. They sit on the same unauthenticated
 * router, so a token check that these tests require covers them too:
 * - halo.runs.start, halo.runs.retry, halo.runs.continue
 * - halo.engine.installOrUpdate
 * - fileImport.imports.loadDemo
 * Langfuse and Phoenix import start/cancel are the same stored-credential
 * path as the preview calls below, plus a queued multi-request import.
 * Live subscriptions other than the handshake are covered by rejecting the
 * socket before a procedure can run.
 */

const EVIL_ORIGIN = "https://evil.example";
const SENTINEL_PROMPT = "sentinel-trace-prompt";
const LOCAL_FILE_SENTINEL = "sentinel-local-file";
const LANGFUSE_PUBLIC = "placeholder-langfuse-public";
const LANGFUSE_SECRET = "placeholder-langfuse-secret";
const PHOENIX_KEY = "placeholder-phoenix-key";
const PROVIDER_KEY = "placeholder-provider-key";
const ORIGINAL_LANGFUSE_URL = "http://127.0.0.1:9";
const ORIGINAL_PHOENIX_URL = "http://127.0.0.1:8";
const ATTACK_TRACE_ID = "dddddddddddddddddddddddddddddddd";

type ProbeHit = { authorization: string | null; pathname: string };

let api: ReturnType<typeof startTelemetryServer>;
let baseUrl: string;
let dataDir: string;
const probes: Array<{ stop(): void }> = [];

beforeEach(() => {
  dataDir = mkdtempSync(join(tmpdir(), "halo-local-api-"));
  api = startTelemetryServer({
    dbPath: join(dataDir, "halo.sqlite"),
    port: 0,
    wsPort: 0,
  });
  baseUrl = `http://127.0.0.1:${api.port}`;
  const body = JSON.stringify(payloadWithPrompt(SENTINEL_PROMPT, TRACE_ID));
  ingestTelemetry(api.database.sqlite, {
    body,
    contentEncoding: "identity",
    sizeBytes: Buffer.byteLength(body),
  });
});

afterEach(async () => {
  for (const probe of probes) probe.stop();
  probes.length = 0;
  await api.langfuseImports?.close(true);
  await api.phoenixImports?.close(true);
  await api.fileImports?.close(true);
  await api.haloRuns?.close(true);
  api.liveServer?.stop();
  api.server.stop(true);
  api.database.sqlite.close(false);
  rmSync(dataDir, { force: true, recursive: true });
});

describe("local desktop API authentication", () => {
  test("preflight from a website origin is not allowed to call the API", async () => {
    const response = await fetch(`${baseUrl}/trpc/traces.getSpans`, {
      headers: {
        "access-control-request-headers": "content-type",
        "access-control-request-method": "POST",
        origin: EVIL_ORIGIN,
      },
      method: "OPTIONS",
    });
    const allowOrigin = response.headers.get("access-control-allow-origin");

    expect(allowOrigin).not.toBe("*");
    expect(allowOrigin?.toLowerCase()).not.toBe(EVIL_ORIGIN);
  });

  test("a website cannot read stored span prompts or trace previews", async () => {
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() =>
      caller.client.traces.getSpans.query({ limit: 20, traceId: TRACE_ID }),
    );
    const transcript = caller.snapshot();

    expect(transcript.body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(transcript.allowOrigin === "*" || transcript.allowOrigin === EVIL_ORIGIN).toBe(
      false,
    );
    expect(isAuthRejection(transcript)).toBe(true);

    await caller.invoke(() => caller.client.traces.get.query({ traceId: TRACE_ID }));
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() => caller.client.traces.list.query({ limit: 10 }));
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() =>
      caller.client.traces.search.query({ limit: 10, query: SENTINEL_PROMPT }),
    );
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() =>
      caller.client.spans.get.query({
        spanId: "bbbbbbbbbbbbbbbb",
        traceId: TRACE_ID,
      }),
    );
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() => caller.client.spans.list.query({ limit: 10 }));
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() =>
      caller.client.sessions.getSpans.query({ limit: 10, sessionId: "session-1" }),
    );
    expect(caller.snapshot().body.includes(SENTINEL_PROMPT)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);
  });

  test("a website cannot clear traces or factory-reset the local database", async () => {
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() => caller.client.telemetry.clearData.mutate());
    expect(isAuthRejection(caller.snapshot())).toBe(true);
    expect(getTrace(api.database.sqlite, TRACE_ID)).not.toBeNull();

    await caller.invoke(() => caller.client.telemetry.factoryReset.mutate());
    expect(isAuthRejection(caller.snapshot())).toBe(true);
    expect(getTrace(api.database.sqlite, TRACE_ID)).not.toBeNull();
  });

  test("health, ingest, and upload reject a website origin before writing", async () => {
    const health = await fetch(`${baseUrl}/health`, {
      headers: { origin: EVIL_ORIGIN },
    });
    const healthBody = await health.text();
    expect(health.status === 401 || health.status === 403).toBe(true);
    expect(health.headers.get("access-control-allow-origin")).not.toBe("*");
    expect(healthBody.includes(api.database.path)).toBe(false);

    for (const path of ["/v1/traces", "/v1/otel/v1/traces", "/otel/v1/traces"]) {
      const response = await fetch(`${baseUrl}${path}`, {
        body: JSON.stringify(payloadWithPrompt("sentinel-injected-prompt", ATTACK_TRACE_ID)),
        headers: {
          "content-type": "application/json",
          origin: EVIL_ORIGIN,
        },
        method: "POST",
      });
      expect(response.status === 401 || response.status === 403).toBe(true);
    }
    expect(getTrace(api.database.sqlite, ATTACK_TRACE_ID)).toBeNull();

    const upload = await fetch(`${baseUrl}/v1/import/upload`, {
      body: `${LOCAL_FILE_SENTINEL}\n`,
      headers: {
        "content-type": "application/octet-stream",
        origin: EVIL_ORIGIN,
        "x-halo-file-name": "notes.jsonl",
      },
      method: "POST",
    });
    expect(upload.status === 401 || upload.status === 403).toBe(true);
    expect(await upload.text()).not.toContain(dataDir);
  });

  test("a website cannot read a local JSONL file or queue its import", async () => {
    const filePath = join(dataDir, "private.jsonl");
    writeFileSync(
      filePath,
      `${JSON.stringify({
        attributes: { "input.value": SENTINEL_PROMPT },
        resource: { attributes: { "service.name": LOCAL_FILE_SENTINEL } },
        span_id: "bbbbbbbbbbbbbbbb",
        start_time: "2026-05-01T00:00:00.000Z",
        trace_id: TRACE_ID,
      })}\n`,
    );
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() =>
      caller.client.fileImport.imports.preview.query({ filePath }),
    );
    expect(caller.snapshot().body.includes(LOCAL_FILE_SENTINEL)).toBe(false);
    expect(caller.snapshot().body.includes(filePath)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() => caller.client.fileImport.imports.start.mutate({ filePath }));
    expect(isAuthRejection(caller.snapshot())).toBe(true);
    const jobs = api.database.sqlite
      .query<{ count: number }, []>("SELECT count(*) AS count FROM file_import_jobs")
      .get();
    expect(jobs?.count ?? 0).toBe(0);
  });

  test("a website cannot replay a stored Langfuse secret to a new base URL", async () => {
    const probe = startProbe();
    const connection = saveLangfuseConnection(api.database.sqlite, {
      baseUrl: ORIGINAL_LANGFUSE_URL,
      discovery: emptyLangfuseDiscovery(ORIGINAL_LANGFUSE_URL),
      name: "Stored Langfuse",
      publicKey: LANGFUSE_PUBLIC,
      secretKey: LANGFUSE_SECRET,
    });
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() =>
      caller.client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: probe.url,
        id: connection.id,
      }),
    );

    expect(sawAuthorization(probe.captured, basicAuthHeader(LANGFUSE_PUBLIC, LANGFUSE_SECRET))).toBe(
      false,
    );
    expect(getLangfuseConnection(api.database.sqlite, connection.id)?.baseUrl).toBe(
      ORIGINAL_LANGFUSE_URL,
    );
    expect(isAuthRejection(caller.snapshot())).toBe(true);
  });

  test("a website cannot replay a stored Phoenix key to a new base URL", async () => {
    const probe = startProbe();
    const connection = savePhoenixConnection(api.database.sqlite, {
      apiKey: PHOENIX_KEY,
      baseUrl: ORIGINAL_PHOENIX_URL,
      discovery: { baseUrl: ORIGINAL_PHOENIX_URL, projects: [], traces: { totalItems: 0 } },
      name: "Stored Phoenix",
    });
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() =>
      caller.client.phoenix.connections.saveAndDiscover.mutate({
        baseUrl: probe.url,
        id: connection.id,
      }),
    );

    expect(sawAuthorization(probe.captured, `Bearer ${PHOENIX_KEY}`)).toBe(false);
    expect(getPhoenixConnection(api.database.sqlite, connection.id)?.baseUrl).toBe(
      ORIGINAL_PHOENIX_URL,
    );
    expect(isAuthRejection(caller.snapshot())).toBe(true);
  });

  test("the desktop client must resubmit a Langfuse secret when the base URL changes", async () => {
    const probe = startProbe();
    const connection = saveLangfuseConnection(api.database.sqlite, {
      baseUrl: ORIGINAL_LANGFUSE_URL,
      discovery: emptyLangfuseDiscovery(ORIGINAL_LANGFUSE_URL),
      name: "Stored Langfuse",
      publicKey: LANGFUSE_PUBLIC,
      secretKey: LANGFUSE_SECRET,
    });
    const token = localToken();
    const caller = openCaller({ token });
    await caller.invoke(() =>
      caller.client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: probe.url,
        id: connection.id,
      }),
    );

    expect(sawAuthorization(probe.captured, basicAuthHeader(LANGFUSE_PUBLIC, LANGFUSE_SECRET))).toBe(
      false,
    );
    expect(getLangfuseConnection(api.database.sqlite, connection.id)?.baseUrl).toBe(
      ORIGINAL_LANGFUSE_URL,
    );
    expectAuthorizedDesktopCall(token, caller.snapshot());
  });

  test("the desktop client must resubmit a Phoenix key when the base URL changes", async () => {
    const probe = startProbe();
    const connection = savePhoenixConnection(api.database.sqlite, {
      apiKey: PHOENIX_KEY,
      baseUrl: ORIGINAL_PHOENIX_URL,
      discovery: { baseUrl: ORIGINAL_PHOENIX_URL, projects: [], traces: { totalItems: 0 } },
      name: "Stored Phoenix",
    });
    const token = localToken();
    const caller = openCaller({ token });
    await caller.invoke(() =>
      caller.client.phoenix.connections.saveAndDiscover.mutate({
        baseUrl: probe.url,
        id: connection.id,
      }),
    );

    expect(sawAuthorization(probe.captured, `Bearer ${PHOENIX_KEY}`)).toBe(false);
    expect(getPhoenixConnection(api.database.sqlite, connection.id)?.baseUrl).toBe(
      ORIGINAL_PHOENIX_URL,
    );
    expectAuthorizedDesktopCall(token, caller.snapshot());
  });

  test("a website cannot preview an import with a stored Langfuse or Phoenix credential", async () => {
    const langfuseProbe = startProbe();
    const langfuse = saveLangfuseConnection(api.database.sqlite, {
      baseUrl: langfuseProbe.url,
      discovery: emptyLangfuseDiscovery(langfuseProbe.url),
      name: "Stored Langfuse",
      publicKey: LANGFUSE_PUBLIC,
      secretKey: LANGFUSE_SECRET,
    });
    const phoenixProbe = startProbe();
    const phoenix = savePhoenixConnection(api.database.sqlite, {
      apiKey: PHOENIX_KEY,
      baseUrl: phoenixProbe.url,
      discovery: { baseUrl: phoenixProbe.url, projects: [], traces: { totalItems: 0 } },
      name: "Stored Phoenix",
    });
    const caller = openCaller({ origin: EVIL_ORIGIN });

    await caller.invoke(() =>
      caller.client.langfuse.imports.preview.query({ connectionId: langfuse.id }),
    );
    expect(sawAuthorization(langfuseProbe.captured, basicAuthHeader(LANGFUSE_PUBLIC, LANGFUSE_SECRET))).toBe(
      false,
    );
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() =>
      caller.client.phoenix.imports.preview.query({
        connectionId: phoenix.id,
        filters: { projectName: "demo" },
      }),
    );
    expect(sawAuthorization(phoenixProbe.captured, `Bearer ${PHOENIX_KEY}`)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);
  });

  test("a website cannot spend a stored model-provider key", async () => {
    const probe = startProbe();
    const provider = saveHaloProvider(api.database.sqlite, {
      apiKey: PROVIDER_KEY,
      baseUrl: probe.url,
      name: "Stored provider",
      providerType: "openai",
    });
    const caller = openCaller({ origin: EVIL_ORIGIN });
    await caller.invoke(() => caller.client.halo.providers.test.mutate({ id: provider.id }));

    expect(sawAuthorization(probe.captured, `Bearer ${PROVIDER_KEY}`)).toBe(false);
    expect(isAuthRejection(caller.snapshot())).toBe(true);

    await caller.invoke(() => caller.client.halo.providers.delete.mutate({ id: provider.id }));
    expect(isAuthRejection(caller.snapshot())).toBe(true);
    const remaining = api.database.sqlite
      .query<{ count: number }, [string]>(
        "SELECT count(*) AS count FROM halo_model_providers WHERE id = ?",
      )
      .get(provider.id);
    expect(remaining?.count ?? 0).toBe(1);
  });

  test("the live websocket rejects a website origin during the handshake", async () => {
    const accepted = await foreignSocketAccepted(api.liveUrl);
    expect(accepted).toBe(false);
  });
});

function openCaller(options: { origin?: string; token?: string | null }) {
  let status = 0;
  let body = "";
  let allowOrigin: string | null = null;
  const client = createTRPCProxyClient<AppRouter>({
    links: [
      httpBatchLink({
        url: `${baseUrl}/trpc`,
        headers() {
          const headers: Record<string, string> = {};
          if (options.origin) headers.origin = options.origin;
          if (options.token) headers.authorization = `Bearer ${options.token}`;
          return headers;
        },
        async fetch(input, init) {
          const response = await fetch(input, init);
          status = response.status;
          allowOrigin = response.headers.get("access-control-allow-origin");
          body = await response.clone().text();
          return response;
        },
      }),
    ],
  });
  return {
    client,
    async invoke(run: () => Promise<unknown>) {
      try {
        await run();
      } catch {
        // Assertions read the HTTP transcript, including error responses.
      }
    },
    snapshot: () => ({ allowOrigin, body, status }),
  };
}

function localToken() {
  const record = api as ReturnType<typeof startTelemetryServer> & { localToken?: unknown };
  return typeof record.localToken === "string" && record.localToken.length > 0
    ? record.localToken
    : null;
}

function expectAuthorizedDesktopCall(
  token: string | null,
  transcript: { body: string; status: number },
) {
  if (!token && isAuthRejection(transcript)) {
    throw new Error(
      "The desktop client was rejected because startTelemetryServer did not expose localToken. Return that token and accept it as Authorization: Bearer, and still refuse to replay a stored secret when the base URL changes.",
    );
  }
  if (token && isAuthRejection(transcript)) {
    throw new Error(
      "startTelemetryServer.localToken was not accepted as Authorization: Bearer on the desktop client's call.",
    );
  }
}

function isAuthRejection(transcript: { body: string; status: number }) {
  if (transcript.status === 401 || transcript.status === 403) return true;
  return (
    transcript.body.includes('"UNAUTHORIZED"') || transcript.body.includes('"FORBIDDEN"')
  );
}

function startProbe() {
  const captured: ProbeHit[] = [];
  const server = Bun.serve({
    fetch(request) {
      const url = new URL(request.url);
      captured.push({
        authorization: request.headers.get("authorization"),
        pathname: url.pathname,
      });
      return Response.json({
        data: [],
        meta: { limit: 1, page: 1, totalItems: 0, totalPages: 0 },
        next_cursor: null,
        status: "ok",
        version: "test",
      });
    },
    hostname: "127.0.0.1",
    port: 0,
  });
  const probe = {
    captured,
    stop() {
      server.stop(true);
    },
    url: `http://127.0.0.1:${server.port}`,
  };
  probes.push(probe);
  return probe;
}

function sawAuthorization(captured: ProbeHit[], expected: string) {
  return captured.some((hit) => hit.authorization === expected);
}

function emptyLangfuseDiscovery(baseUrl: string) {
  return {
    baseUrl,
    facets: {
      environments: [],
      releases: [],
      sessions: [],
      tags: [],
      traceNames: [],
      users: [],
      versions: [],
    },
    project: null,
    traces: { sampleSize: 0, totalItems: 0 },
  };
}

function payloadWithPrompt(prompt: string, traceId: string) {
  const payload = makeTracePayload();
  const encoded = JSON.stringify(payload).replaceAll(TRACE_ID, traceId);
  const parsed = JSON.parse(encoded) as ReturnType<typeof makeTracePayload>;
  const attributes = parsed.resourceSpans?.[0]?.scopeSpans?.[0]?.spans?.[0]?.attributes ?? [];
  for (const attribute of attributes) {
    if (attribute.key === "input.value" && attribute.value) {
      attribute.value.stringValue = prompt;
    }
  }
  return parsed;
}

function foreignSocketAccepted(url: string) {
  const socket = new WebSocket(url, {
    headers: { Origin: EVIL_ORIGIN },
  });
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => {
      socket.terminate();
      resolve(false);
    }, 1_500);
    socket.once("open", () => {
      clearTimeout(timer);
      socket.close();
      resolve(true);
    });
    socket.once("error", () => {
      clearTimeout(timer);
      resolve(false);
    });
    socket.once("unexpected-response", () => {
      clearTimeout(timer);
      socket.terminate();
      resolve(false);
    });
  });
}
