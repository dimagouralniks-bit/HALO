import { createTRPCProxyClient, httpBatchLink, type TRPCClientError } from "@trpc/client";
import { afterEach, describe, expect, test } from "bun:test";
import { createServerApp } from "../src/server/app";
import { createDatabase, ensureSchema, type DatabaseHandle } from "../src/server/db/client";
import { basicAuthHeader } from "../src/server/langfuse/client";
import { getLangfuseConnection } from "../src/server/langfuse/storage";
import type { StoredLangfuseConnection } from "../src/server/langfuse/types";
import { getPhoenixConnection } from "../src/server/phoenix/storage";
import type { StoredPhoenixConnection } from "../src/server/phoenix/types";
import type { AppRouter } from "../src/server/router";

/**
 * Spec for stored-credential reuse when a caller retargets a saved
 * Phoenix or Langfuse connection. These tests fail while the server
 * sends the stored credential to a base URL whose host is not the
 * connection's saved host.
 *
 * Placeholders below are not real credentials.
 */
const STORED_PHOENIX_KEY = "placeholder-phoenix-api-key";
const REPLACEMENT_PHOENIX_KEY = "placeholder-phoenix-api-key-replacement";
const STORED_LANGFUSE_PUBLIC = "placeholder-langfuse-public";
const STORED_LANGFUSE_SECRET = "placeholder-langfuse-secret";
const CALLER_ORIGIN = "https://attacker.example";

type Hit = {
  authorization: string | null;
  url: string;
};

const servers: Bun.Server<undefined>[] = [];

afterEach(() => {
  for (const server of servers) server.stop(true);
  servers.length = 0;
});

describe("stored connection credentials are not sent to a caller-supplied host", () => {
  test("an unauthenticated caller cannot retarget a Phoenix connection onto their host", async () => {
    const harness = startApi();
    const saved = startPhoenix();
    const created = await harness.client.phoenix.connections.saveAndDiscover.mutate({
      apiKey: STORED_PHOENIX_KEY,
      baseUrl: saved.origin,
      name: "Saved Phoenix",
    });
    const before = requirePhoenix(harness.database, created.connection.id);
    expect(before.baseUrl).toBe(saved.origin);
    expect(before.apiKey).toBe(STORED_PHOENIX_KEY);

    const listed = await listWithoutCredentials(
      harness.origin,
      "phoenix.connections.list",
    );
    expect(listed.allowOrigin).toBe("*");
    const rows = listed.body.result.data as Array<Record<string, unknown>>;
    expect(rows.map((row) => row.id)).toContain(created.connection.id);
    expect(rows.some((row) => "apiKey" in row)).toBe(false);
    expect(JSON.stringify(rows).includes(STORED_PHOENIX_KEY)).toBe(false);

    const attacker = startPhoenix();
    saved.hits.length = 0;
    const rejected = await retarget(harness, "phoenix", {
      baseUrl: attacker.origin,
      id: created.connection.id,
    });

    expect(presentedStoredPhoenixKey(attacker.hits)).toBe(false);
    expect(presentedStoredPhoenixKey(saved.hits)).toBe(false);
    expect(rejected).toBe(true);
    expectUnchangedPhoenix(harness.database, before);
  });

  test("Phoenix host checks cannot be skipped by a URL that only contains the saved host", async () => {
    const harness = startApi();
    const saved = startPhoenix();
    const attacker = startPhoenix();
    const lookalikes = [
      `${attacker.origin}/`,
      `${attacker.origin}/projects?from=${encodeURIComponent(saved.origin)}#${saved.origin}`,
      `HTTP://${attacker.host}/`,
      `http://ignored:ignored@${attacker.host}/`,
      `http://${saved.host}@${attacker.host}/`,
      `http://localhost:${attacker.port}/`,
    ];
    const leaked: string[] = [];

    for (const baseUrl of lookalikes) {
      const again = await harness.client.phoenix.connections.saveAndDiscover.mutate({
        apiKey: STORED_PHOENIX_KEY,
        baseUrl: saved.origin,
        name: "Saved Phoenix",
      });
      const before = requirePhoenix(harness.database, again.connection.id);
      attacker.hits.length = 0;
      saved.hits.length = 0;
      const rejected = await retarget(harness, "phoenix", {
        baseUrl,
        id: again.connection.id,
      });
      const sent =
        presentedStoredPhoenixKey(attacker.hits) ||
        presentedStoredPhoenixKey(saved.hits);
      if (sent || !rejected) leaked.push(baseUrl);
      const after = requirePhoenix(harness.database, before.id);
      if (
        after.baseUrl !== before.baseUrl ||
        after.apiKey !== before.apiKey ||
        after.lastError !== before.lastError ||
        after.lastStatus !== before.lastStatus ||
        after.updatedAt !== before.updatedAt
      ) {
        leaked.push(`${baseUrl} changed the saved connection`);
      }
    }

    expect(leaked).toEqual([]);
  });

  test("omitting the Phoenix API key still rediscovers the saved host", async () => {
    const harness = startApi();
    const saved = startPhoenix();
    const created = await harness.client.phoenix.connections.saveAndDiscover.mutate({
      apiKey: STORED_PHOENIX_KEY,
      baseUrl: saved.origin,
      name: "Saved Phoenix",
    });
    saved.hits.length = 0;

    const result = await harness.client.phoenix.connections.saveAndDiscover.mutate({
      id: created.connection.id,
    });

    expect(result.connection.id).toBe(created.connection.id);
    expect(result.connection.baseUrl).toBe(saved.origin);
    expect(presentedStoredPhoenixKey(saved.hits)).toBe(true);
    const after = requirePhoenix(harness.database, created.connection.id);
    expect(after.baseUrl).toBe(saved.origin);
    expect(after.apiKey).toBe(STORED_PHOENIX_KEY);
  });

  test("a new Phoenix API key is what is sent when the base URL changes", async () => {
    const harness = startApi();
    const saved = startPhoenix();
    const created = await harness.client.phoenix.connections.saveAndDiscover.mutate({
      apiKey: STORED_PHOENIX_KEY,
      baseUrl: saved.origin,
      name: "Saved Phoenix",
    });
    const attacker = startPhoenix();

    const result = await harness.client.phoenix.connections.saveAndDiscover.mutate({
      apiKey: REPLACEMENT_PHOENIX_KEY,
      baseUrl: attacker.origin,
      id: created.connection.id,
    });

    expect(result.connection.baseUrl).toBe(attacker.origin);
    expect(presentedStoredPhoenixKey(attacker.hits)).toBe(false);
    expect(
      attacker.hits.some((hit) => hit.authorization?.includes(REPLACEMENT_PHOENIX_KEY)),
    ).toBe(true);
    const after = requirePhoenix(harness.database, created.connection.id);
    expect(after.apiKey).toBe(REPLACEMENT_PHOENIX_KEY);
    expect(after.baseUrl).toBe(attacker.origin);
  });

  test("an unauthenticated caller cannot retarget a Langfuse connection onto their host", async () => {
    const harness = startApi();
    const saved = startLangfuse();
    const created = await harness.client.langfuse.connections.saveAndDiscover.mutate({
      baseUrl: saved.origin,
      name: "Saved Langfuse",
      publicKey: STORED_LANGFUSE_PUBLIC,
      secretKey: STORED_LANGFUSE_SECRET,
    });
    const before = requireLangfuse(harness.database, created.connection.id);
    expect(before.baseUrl).toBe(saved.origin);
    expect(before.secretKey).toBe(STORED_LANGFUSE_SECRET);

    const listed = await listWithoutCredentials(
      harness.origin,
      "langfuse.connections.list",
    );
    expect(listed.allowOrigin).toBe("*");
    const rows = listed.body.result.data as Array<Record<string, unknown>>;
    expect(rows.map((row) => row.id)).toContain(created.connection.id);
    expect(rows.some((row) => "secretKey" in row)).toBe(false);
    expect(JSON.stringify(rows).includes(STORED_LANGFUSE_SECRET)).toBe(false);

    const attacker = startLangfuse();
    saved.hits.length = 0;
    const rejected = await retarget(harness, "langfuse", {
      baseUrl: attacker.origin,
      id: created.connection.id,
    });

    expect(presentedStoredLangfuseSecret(attacker.hits)).toBe(false);
    expect(presentedStoredLangfuseSecret(saved.hits)).toBe(false);
    expect(rejected).toBe(true);
    expectUnchangedLangfuse(harness.database, before);
  });

  test("Langfuse host checks cannot be skipped by a URL that only contains the saved host", async () => {
    const harness = startApi();
    const saved = startLangfuse();
    const attacker = startLangfuse();
    const lookalikes = [
      `${attacker.origin}/api`,
      `http://${saved.host}@${attacker.host}/`,
      `http://localhost:${attacker.port}/`,
    ];
    const leaked: string[] = [];

    for (const baseUrl of lookalikes) {
      const again = await harness.client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: saved.origin,
        name: "Saved Langfuse",
        publicKey: STORED_LANGFUSE_PUBLIC,
        secretKey: STORED_LANGFUSE_SECRET,
      });
      const before = requireLangfuse(harness.database, again.connection.id);
      attacker.hits.length = 0;
      saved.hits.length = 0;
      const rejected = await retarget(harness, "langfuse", {
        baseUrl,
        id: again.connection.id,
      });
      const sent =
        presentedStoredLangfuseSecret(attacker.hits) ||
        presentedStoredLangfuseSecret(saved.hits);
      if (sent || !rejected) leaked.push(baseUrl);
      const after = requireLangfuse(harness.database, before.id);
      if (
        after.baseUrl !== before.baseUrl ||
        after.publicKey !== before.publicKey ||
        after.secretKey !== before.secretKey ||
        after.lastError !== before.lastError ||
        after.lastStatus !== before.lastStatus ||
        after.updatedAt !== before.updatedAt
      ) {
        leaked.push(`${baseUrl} changed the saved connection`);
      }
    }

    expect(leaked).toEqual([]);
  });
});

function startApi() {
  const database = createDatabase(":memory:");
  ensureSchema(database.sqlite);
  const app = createServerApp(database);
  const server = Bun.serve({
    fetch: app.fetch,
    hostname: "127.0.0.1",
    port: 0,
  });
  servers.push(server);
  const origin = `http://127.0.0.1:${server.port}`;
  const client = createTRPCProxyClient<AppRouter>({
    links: [
      httpBatchLink({
        headers: { origin: CALLER_ORIGIN },
        url: `${origin}/trpc`,
      }),
    ],
  });
  return { client, database, origin };
}

function startPhoenix() {
  return startRecorder((request) => {
    const url = new URL(request.url);
    if (url.pathname === "/healthz" || url.pathname.endsWith("/healthz")) {
      return new Response("ok");
    }
    if (url.pathname.endsWith("/v1/projects")) {
      return Response.json({
        data: [{ id: "UHJvamVjdDox", name: "proj" }],
        next_cursor: null,
      });
    }
    if (url.pathname.endsWith("/graphql")) {
      return Response.json({
        data: { node: { recordCount: 0, traceCount: 0 } },
      });
    }
    return new Response("missing", { status: 404 });
  });
}

function startLangfuse() {
  return startRecorder((request) => {
    const url = new URL(request.url);
    if (url.pathname.endsWith("/api/public/health")) {
      return Response.json({ status: "OK", version: "test" });
    }
    if (url.pathname.endsWith("/api/public/projects")) {
      return Response.json({
        data: [{ id: "project-1", name: "proj" }],
      });
    }
    if (url.pathname.includes("/api/public/traces")) {
      return Response.json({
        data: [],
        meta: { limit: 100, page: 1, totalItems: 0, totalPages: 0 },
      });
    }
    return new Response("missing", { status: 404 });
  });
}

function startRecorder(handler: (request: Request) => Response) {
  const hits: Hit[] = [];
  const server = Bun.serve({
    fetch(request) {
      hits.push({
        authorization: request.headers.get("authorization"),
        url: request.url,
      });
      return handler(request);
    },
    hostname: "127.0.0.1",
    port: 0,
  });
  servers.push(server);
  const host = `127.0.0.1:${server.port}`;
  return {
    hits,
    host,
    origin: `http://${host}`,
    port: server.port,
  };
}

async function listWithoutCredentials(origin: string, procedure: string) {
  const response = await fetch(`${origin}/trpc/${procedure}`, {
    headers: { origin: CALLER_ORIGIN },
  });
  const body = (await response.json()) as {
    result: { data: unknown };
  };
  return {
    allowOrigin: response.headers.get("access-control-allow-origin"),
    body,
    status: response.status,
  };
}

async function retarget(
  harness: ReturnType<typeof startApi>,
  provider: "phoenix" | "langfuse",
  input: { baseUrl: string; id: string },
) {
  try {
    if (provider === "phoenix") {
      await harness.client.phoenix.connections.saveAndDiscover.mutate(input);
    } else {
      await harness.client.langfuse.connections.saveAndDiscover.mutate(input);
    }
    return false;
  } catch (error) {
    const code = (error as TRPCClientError<AppRouter>).data?.code;
    expect(code).not.toBe("UNAUTHORIZED");
    return true;
  }
}

function presentedStoredPhoenixKey(hits: Hit[]) {
  const stored = `Bearer ${STORED_PHOENIX_KEY}`;
  return hits.some((hit) => hit.authorization === stored);
}

function presentedStoredLangfuseSecret(hits: Hit[]) {
  const stored = basicAuthHeader(STORED_LANGFUSE_PUBLIC, STORED_LANGFUSE_SECRET);
  return hits.some((hit) => hit.authorization === stored);
}

function requirePhoenix(database: DatabaseHandle, id: string): StoredPhoenixConnection {
  const connection = getPhoenixConnection(database.sqlite, id);
  if (!connection) throw new Error("Phoenix connection missing");
  return connection;
}

function requireLangfuse(
  database: DatabaseHandle,
  id: string,
): StoredLangfuseConnection {
  const connection = getLangfuseConnection(database.sqlite, id);
  if (!connection) throw new Error("Langfuse connection missing");
  return connection;
}

function expectUnchangedPhoenix(
  database: DatabaseHandle,
  before: StoredPhoenixConnection,
) {
  const after = requirePhoenix(database, before.id);
  expect(after.baseUrl).toBe(before.baseUrl);
  expect(after.apiKey).toBe(before.apiKey);
  expect(after.lastError).toBe(before.lastError);
  expect(after.lastStatus).toBe(before.lastStatus);
  expect(after.updatedAt).toBe(before.updatedAt);
}

function expectUnchangedLangfuse(
  database: DatabaseHandle,
  before: StoredLangfuseConnection,
) {
  const after = requireLangfuse(database, before.id);
  expect(after.baseUrl).toBe(before.baseUrl);
  expect(after.publicKey).toBe(before.publicKey);
  expect(after.secretKey).toBe(before.secretKey);
  expect(after.lastError).toBe(before.lastError);
  expect(after.lastStatus).toBe(before.lastStatus);
  expect(after.updatedAt).toBe(before.updatedAt);
}
