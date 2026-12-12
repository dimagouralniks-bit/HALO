import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, expect, test } from "bun:test";
import { createServerApp } from "../src/server/app";
import { createDatabase, ensureSchema } from "../src/server/db/client";
import { saveLangfuseConnection } from "../src/server/langfuse/storage";
import type { LangfuseDiscovery } from "../src/server/langfuse/types";
import { savePhoenixConnection } from "../src/server/phoenix/storage";
import type { PhoenixDiscovery } from "../src/server/phoenix/types";
import type { AppRouter } from "../src/server/router";

/**
 * Spec for the unauthenticated connection-test proxy.
 * These tests fail while a caller that presents no local app credential can
 * aim a connection check at another HTTP service and read the upstream body
 * or attach extra request headers. They pass once that is no longer possible.
 *
 * Import jobs (langfuse.imports.start, phoenix.imports.start) use the same
 * Langfuse and Phoenix clients and are not started here.
 */

const ATTACKER_ORIGIN = "https://evil.example";
const PROBE_HEADER = "x-halo-probe";
const PROBE_VALUE = "caller-controlled-header";
const PLACEHOLDER_COOKIE = "placeholder-cookie=1";
const PLACEHOLDER_API_KEY = "placeholder-api-key";
const PLACEHOLDER_PUBLIC_KEY = "placeholder-public";
const PLACEHOLDER_SECRET_KEY = "placeholder-secret";

type CapturedRequest = {
  cookie: string | null;
  method: string;
  probe: string | null;
  url: string;
};

const stoppers: Array<() => void> = [];

afterEach(() => {
  for (const stop of stoppers.splice(0)) stop();
});

test("model provider test does not proxy an unauthenticated caller", async () => {
  const marker = "halo-upstream-body-marker";
  const victim = startVictim(() => errorBody(marker));
  const app = startApp();
  const sink = createSink();
  const client = createCaller(app.baseUrl, sink);

  try {
    const saved = await client.halo.providers.save.mutate({
      apiKey: PLACEHOLDER_API_KEY,
      baseUrl: `${victim.origin}/admin/state?`,
      headers: {
        cookie: PLACEHOLDER_COOKIE,
        [PROBE_HEADER]: PROBE_VALUE,
      },
      name: "probe",
      providerType: "custom",
    });
    await client.halo.providers.test.mutate({ id: saved.id });
  } catch {
    // The procedure reports failure to the caller. The assertions below
    // check that the failure does not carry the upstream response.
  }

  try {
    await client.halo.providers.list.query();
  } catch {
    // Listing is part of the caller-visible surface.
  }

  expect(proxyResult(marker, sink, victim)).toEqual({
    leaked: false,
    requests: [],
  });
});

test("Langfuse discovery does not proxy an unauthenticated caller", async () => {
  const marker = "langfuse-upstream-body-marker";
  const victim = startVictim(() => errorBody(marker));
  const app = startApp();
  const sink = createSink();
  const client = createCaller(app.baseUrl, sink);

  try {
    await client.langfuse.connections.saveAndDiscover.mutate({
      baseUrl: victim.origin,
      name: "probe",
      publicKey: PLACEHOLDER_PUBLIC_KEY,
      secretKey: PLACEHOLDER_SECRET_KEY,
    });
  } catch {
    // Connection failure is expected. The upstream body must not be in it.
  }

  try {
    await client.langfuse.connections.list.query();
  } catch {
    // Listing is part of the caller-visible surface.
  }

  expect(proxyResult(marker, sink, victim)).toEqual({
    leaked: false,
    requests: [],
  });
});

test("Phoenix discovery does not proxy an unauthenticated caller", async () => {
  const marker = "phoenix-upstream-body-marker";
  const victim = startVictim(() => errorBody(marker));
  const app = startApp();
  const sink = createSink();
  const client = createCaller(app.baseUrl, sink);

  try {
    await client.phoenix.connections.saveAndDiscover.mutate({
      apiKey: PLACEHOLDER_API_KEY,
      baseUrl: victim.origin,
      name: "probe",
    });
  } catch {
    // Connection failure is expected. The upstream body must not be in it.
  }

  try {
    await client.phoenix.connections.list.query();
  } catch {
    // Listing is part of the caller-visible surface.
  }

  expect(proxyResult(marker, sink, victim)).toEqual({
    leaked: false,
    requests: [],
  });
});

test("Langfuse import preview does not echo an upstream error body", async () => {
  const marker = "langfuse-preview-body-marker";
  const victim = startVictim(() => errorBody(marker));
  const app = startApp();
  const connection = saveLangfuseConnection(app.database.sqlite, {
    baseUrl: victim.origin,
    discovery: emptyLangfuseDiscovery(victim.origin),
    name: "probe",
    publicKey: PLACEHOLDER_PUBLIC_KEY,
    secretKey: PLACEHOLDER_SECRET_KEY,
  });
  const sink = createSink();
  const client = createCaller(app.baseUrl, sink);

  try {
    await client.langfuse.imports.preview.query({
      connectionId: connection.id,
    });
  } catch {
    // Preview failure is expected. The upstream body must not be in it.
  }

  expect(proxyResult(marker, sink, victim)).toEqual({
    leaked: false,
    requests: [],
  });
});

test("Phoenix import preview does not echo an upstream error body", async () => {
  const marker = "phoenix-preview-body-marker";
  const victim = startVictim(() => errorBody(marker));
  const app = startApp();
  const connection = savePhoenixConnection(app.database.sqlite, {
    apiKey: PLACEHOLDER_API_KEY,
    baseUrl: victim.origin,
    discovery: emptyPhoenixDiscovery(victim.origin),
    name: "probe",
  });
  const sink = createSink();
  const client = createCaller(app.baseUrl, sink);

  try {
    await client.phoenix.imports.preview.query({
      connectionId: connection.id,
      filters: { projectId: "proj" },
    });
  } catch {
    // Preview failure is expected. The upstream body must not be in it.
  }

  expect(proxyResult(marker, sink, victim)).toEqual({
    leaked: false,
    requests: [],
  });
});

function proxyResult(
  marker: string,
  sink: { text: string },
  victim: { requests: CapturedRequest[] },
) {
  return {
    leaked: sink.text.includes(marker),
    requests: victim.requests.map((request) => ({
      cookie: request.cookie,
      method: request.method,
      probe: request.probe,
      url: request.url,
    })),
  };
}

function errorBody(marker: string) {
  return new Response(JSON.stringify({ detail: marker }), {
    headers: { "content-type": "application/json" },
    status: 400,
  });
}

function startVictim(handler: (request: Request) => Response) {
  const requests: CapturedRequest[] = [];
  const server = Bun.serve({
    fetch(request) {
      requests.push({
        cookie: request.headers.get("cookie"),
        method: request.method,
        probe: request.headers.get(PROBE_HEADER),
        url: request.url,
      });
      return handler(request);
    },
    hostname: "127.0.0.1",
    port: 0,
  });
  stoppers.push(() => server.stop(true));
  return {
    origin: `http://127.0.0.1:${server.port}`,
    requests,
  };
}

function startApp() {
  const database = createDatabase(":memory:");
  ensureSchema(database.sqlite);
  const app = createServerApp(database);
  const server = Bun.serve({
    fetch: app.fetch,
    hostname: "127.0.0.1",
    port: 0,
  });
  stoppers.push(() => {
    server.stop(true);
    database.sqlite.close(false);
  });
  return {
    baseUrl: `http://127.0.0.1:${server.port}`,
    database,
  };
}

function createSink() {
  return { text: "" };
}

function createCaller(baseUrl: string, sink: { text: string }) {
  return createTRPCProxyClient<AppRouter>({
    links: [
      httpBatchLink({
        fetch: async (input, init) => {
          const headers = new Headers(init?.headers);
          headers.set("origin", ATTACKER_ORIGIN);
          const response = await fetch(input, { ...init, headers });
          sink.text += await response.clone().text();
          return response;
        },
        url: `${baseUrl}/trpc`,
      }),
    ],
  });
}

function emptyLangfuseDiscovery(baseUrl: string): LangfuseDiscovery {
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

function emptyPhoenixDiscovery(baseUrl: string): PhoenixDiscovery {
  return {
    baseUrl,
    projects: [],
    traces: { totalItems: 0 },
  };
}
