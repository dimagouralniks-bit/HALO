import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, describe, expect, test } from "bun:test";
import { createServerApp } from "../src/server/app";
import {
  createDatabase,
  ensureSchema,
  type DatabaseHandle,
} from "../src/server/db/client";
import { saveLangfuseConnection } from "../src/server/langfuse/storage";
import { savePhoenixConnection } from "../src/server/phoenix/storage";
import type { AppRouter } from "../src/server/router";

// Obvious placeholders. These are not real credentials.
const LANGFUSE_PUBLIC = "placeholder-langfuse-public";
const LANGFUSE_SECRET = "placeholder-stored-lf-secret";
const LANGFUSE_SECRET_SUBMITTED = "placeholder-caller-lf-secret";
const PHOENIX_KEY = "placeholder-stored-phoenix-key";
const PHOENIX_KEY_SUBMITTED = "placeholder-caller-phoenix-key";

const SAVED_LANGFUSE_HOST = "http://saved-langfuse.example";
const SAVED_PHOENIX_HOST = "http://saved-phoenix.example";

const emptyFacets = {
  environments: [],
  releases: [],
  sessions: [],
  tags: [],
  traceNames: [],
  users: [],
  versions: [],
};

type Capture = {
  baseUrl: string;
  carried(secret: string): boolean;
  stop(): void;
};

const captures: Capture[] = [];
const databases: DatabaseHandle[] = [];
const haloServers: Bun.Server<undefined>[] = [];

afterEach(() => {
  for (const capture of captures) capture.stop();
  captures.length = 0;
  for (const server of haloServers) server.stop(true);
  haloServers.length = 0;
  for (const database of databases) database.sqlite.close(false);
  databases.length = 0;
});

describe("reused connection secrets are not sent to a caller-supplied host", () => {
  test("langfuse saveAndDiscover does not send the stored secret to a different base URL", async () => {
    const attacker = startCapture("langfuse-reject");
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, SAVED_LANGFUSE_HOST);

    const listed = await client.langfuse.connections.list.query();
    expect(listed.some((row) => row.id === connection.id)).toBe(true);
    expect(serializedContains(listed, LANGFUSE_SECRET)).toBe(false);

    const error = await rejectionOf(
      client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: attacker.baseUrl,
        id: connection.id,
        publicKey: LANGFUSE_PUBLIC,
      }),
    );

    expect(error).not.toBeNull();
    expect(serializedContains(error, LANGFUSE_SECRET)).toBe(false);
    expect(attacker.carried(LANGFUSE_SECRET)).toBe(false);
    expect(langfuseRow(database, connection.id)).toEqual({
      base_url: SAVED_LANGFUSE_HOST,
      public_key: LANGFUSE_PUBLIC,
      secret_key: LANGFUSE_SECRET,
    });
  });

  test("langfuse saveAndDiscover does not follow a userinfo host to the stored secret", async () => {
    const attacker = startCapture("langfuse-reject");
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, SAVED_LANGFUSE_HOST);
    const hiddenHost = attacker.baseUrl.replace(
      "http://",
      "http://saved-langfuse.example@",
    );

    const error = await rejectionOf(
      client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: hiddenHost,
        id: connection.id,
      }),
    );

    expect(error).not.toBeNull();
    expect(attacker.carried(LANGFUSE_SECRET)).toBe(false);
    expect(langfuseRow(database, connection.id)?.base_url).toBe(SAVED_LANGFUSE_HOST);
    expect(langfuseRow(database, connection.id)?.secret_key).toBe(LANGFUSE_SECRET);
  });

  test("langfuse saveAndDiscover does not send the stored secret when the new host redirects", async () => {
    const sink = startCapture("langfuse-reject");
    const redirector = startRedirectCapture(sink.baseUrl);
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, SAVED_LANGFUSE_HOST);

    const error = await rejectionOf(
      client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: redirector.baseUrl,
        id: connection.id,
      }),
    );

    expect(error).not.toBeNull();
    expect(redirector.carried(LANGFUSE_SECRET)).toBe(false);
    expect(sink.carried(LANGFUSE_SECRET)).toBe(false);
    expect(langfuseRow(database, connection.id)?.base_url).toBe(SAVED_LANGFUSE_HOST);
  });

  test("phoenix saveAndDiscover does not send the stored api key to a different base URL", async () => {
    const attacker = startCapture("phoenix-reject");
    const { client, database } = startHalo();
    const connection = seedPhoenix(database, SAVED_PHOENIX_HOST);

    const listed = await client.phoenix.connections.list.query();
    expect(listed.some((row) => row.id === connection.id)).toBe(true);
    expect(serializedContains(listed, PHOENIX_KEY)).toBe(false);

    const error = await rejectionOf(
      client.phoenix.connections.saveAndDiscover.mutate({
        baseUrl: attacker.baseUrl,
        id: connection.id,
      }),
    );

    expect(error).not.toBeNull();
    expect(attacker.carried(PHOENIX_KEY)).toBe(false);
    expect(phoenixRow(database, connection.id)).toEqual({
      api_key: PHOENIX_KEY,
      base_url: SAVED_PHOENIX_HOST,
    });
  });

  test("phoenix saveAndDiscover does not follow a userinfo host to the stored api key", async () => {
    const attacker = startCapture("phoenix-reject");
    const { client, database } = startHalo();
    const connection = seedPhoenix(database, SAVED_PHOENIX_HOST);
    const hiddenHost = attacker.baseUrl.replace(
      "http://",
      "http://saved-phoenix.example@",
    );

    const error = await rejectionOf(
      client.phoenix.connections.saveAndDiscover.mutate({
        baseUrl: hiddenHost,
        id: connection.id,
      }),
    );

    expect(error).not.toBeNull();
    expect(attacker.carried(PHOENIX_KEY)).toBe(false);
    expect(phoenixRow(database, connection.id)?.base_url).toBe(SAVED_PHOENIX_HOST);
    expect(phoenixRow(database, connection.id)?.api_key).toBe(PHOENIX_KEY);
  });

  test("a newly submitted langfuse secret may be sent to a new host and the stored secret is not", async () => {
    const attacker = startCapture("langfuse-reject");
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, SAVED_LANGFUSE_HOST);

    const error = await rejectionOf(
      client.langfuse.connections.saveAndDiscover.mutate({
        baseUrl: attacker.baseUrl,
        id: connection.id,
        publicKey: LANGFUSE_PUBLIC,
        secretKey: LANGFUSE_SECRET_SUBMITTED,
      }),
    );

    expect(error).not.toBeNull();
    expect(attacker.carried(LANGFUSE_SECRET)).toBe(false);
    expect(attacker.carried(LANGFUSE_SECRET_SUBMITTED)).toBe(true);
    expect(langfuseRow(database, connection.id)?.secret_key).toBe(LANGFUSE_SECRET);
    expect(langfuseRow(database, connection.id)?.base_url).toBe(SAVED_LANGFUSE_HOST);
  });

  test("a newly submitted phoenix api key may be sent to a new host and the stored key is not", async () => {
    const attacker = startCapture("phoenix-reject");
    const { client, database } = startHalo();
    const connection = seedPhoenix(database, SAVED_PHOENIX_HOST);

    const error = await rejectionOf(
      client.phoenix.connections.saveAndDiscover.mutate({
        baseUrl: attacker.baseUrl,
        id: connection.id,
        apiKey: PHOENIX_KEY_SUBMITTED,
      }),
    );

    expect(error).not.toBeNull();
    expect(attacker.carried(PHOENIX_KEY)).toBe(false);
    expect(attacker.carried(PHOENIX_KEY_SUBMITTED)).toBe(true);
    expect(phoenixRow(database, connection.id)?.api_key).toBe(PHOENIX_KEY);
    expect(phoenixRow(database, connection.id)?.base_url).toBe(SAVED_PHOENIX_HOST);
  });

  test("langfuse saveAndDiscover does not return the stored secret to the caller", async () => {
    const saved = startCapture("langfuse-discover");
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, saved.baseUrl);

    const result = await client.langfuse.connections.saveAndDiscover.mutate({
      id: connection.id,
    });

    expect(result.connection.id).toBe(connection.id);
    expect(serializedContains(result, LANGFUSE_SECRET)).toBe(false);
  });

  test("langfuse rediscovery of the saved host still uses the stored secret", async () => {
    const saved = startCapture("langfuse-discover");
    const { client, database } = startHalo();
    const connection = seedLangfuse(database, saved.baseUrl);

    const result = await client.langfuse.connections.saveAndDiscover.mutate({
      id: connection.id,
    });

    expect(result.connection.id).toBe(connection.id);
    expect(result.connection.baseUrl).toBe(saved.baseUrl);
    expect(saved.carried(LANGFUSE_SECRET)).toBe(true);
    expect(langfuseRow(database, connection.id)?.base_url).toBe(saved.baseUrl);
    expect(langfuseRow(database, connection.id)?.secret_key).toBe(LANGFUSE_SECRET);
  });

  test("phoenix rediscovery of the saved host still uses the stored api key", async () => {
    const saved = startCapture("phoenix-discover");
    const { client, database } = startHalo();
    const connection = seedPhoenix(database, saved.baseUrl);

    const result = await client.phoenix.connections.saveAndDiscover.mutate({
      id: connection.id,
    });

    expect(result.connection.id).toBe(connection.id);
    expect(result.connection.baseUrl).toBe(saved.baseUrl);
    expect(serializedContains(result, PHOENIX_KEY)).toBe(false);
    expect(saved.carried(PHOENIX_KEY)).toBe(true);
    expect(phoenixRow(database, connection.id)?.base_url).toBe(saved.baseUrl);
    expect(phoenixRow(database, connection.id)?.api_key).toBe(PHOENIX_KEY);
  });
});

function startHalo() {
  const database = createDatabase(":memory:");
  databases.push(database);
  ensureSchema(database.sqlite);
  const app = createServerApp(database);
  const server = Bun.serve({
    fetch: app.fetch,
    hostname: "127.0.0.1",
    port: 0,
  });
  haloServers.push(server);
  const client = createTRPCProxyClient<AppRouter>({
    links: [
      httpBatchLink({
        url: `http://127.0.0.1:${server.port}/trpc`,
        headers: { origin: "https://evil.example" },
      }),
    ],
  });
  return { client, database };
}

function seedLangfuse(database: DatabaseHandle, baseUrl: string) {
  return saveLangfuseConnection(database.sqlite, {
    baseUrl,
    discovery: {
      baseUrl,
      facets: emptyFacets,
      project: null,
      traces: { sampleSize: 0, totalItems: 0 },
    },
    name: "Saved Langfuse",
    publicKey: LANGFUSE_PUBLIC,
    secretKey: LANGFUSE_SECRET,
  });
}

function seedPhoenix(database: DatabaseHandle, baseUrl: string) {
  return savePhoenixConnection(database.sqlite, {
    apiKey: PHOENIX_KEY,
    baseUrl,
    discovery: {
      baseUrl,
      projects: [],
      traces: { totalItems: 0 },
    },
    name: "Saved Phoenix",
  });
}

function langfuseRow(database: DatabaseHandle, id: string) {
  return database.sqlite
    .query<
      { base_url: string; public_key: string; secret_key: string },
      [string]
    >(
      `SELECT base_url, public_key, secret_key
       FROM langfuse_connections
       WHERE id = ?`,
    )
    .get(id);
}

function phoenixRow(database: DatabaseHandle, id: string) {
  return database.sqlite
    .query<{ api_key: string; base_url: string }, [string]>(
      `SELECT api_key, base_url
       FROM phoenix_connections
       WHERE id = ?`,
    )
    .get(id);
}

type CaptureMode =
  | "langfuse-reject"
  | "langfuse-discover"
  | "phoenix-reject"
  | "phoenix-discover";

function startCapture(mode: CaptureMode): Capture {
  const seen = new Set<string>();
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      await noteSecrets(request, seen);
      return captureResponse(mode, request);
    },
  });
  const capture = {
    baseUrl: `http://127.0.0.1:${server.port}`,
    carried(secret: string) {
      return seen.has(secret);
    },
    stop() {
      server.stop(true);
    },
  };
  captures.push(capture);
  return capture;
}

function startRedirectCapture(targetOrigin: string): Capture {
  const seen = new Set<string>();
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      await noteSecrets(request, seen);
      const url = new URL(request.url);
      return Response.redirect(`${targetOrigin}${url.pathname}${url.search}`, 302);
    },
  });
  const capture = {
    baseUrl: `http://127.0.0.1:${server.port}`,
    carried(secret: string) {
      return seen.has(secret);
    },
    stop() {
      server.stop(true);
    },
  };
  captures.push(capture);
  return capture;
}

function captureResponse(mode: CaptureMode, request: Request): Response {
  const path = new URL(request.url).pathname;
  if (mode === "langfuse-reject" || mode === "langfuse-discover") {
    if (path === "/api/public/health") return Response.json({ status: "OK" });
    if (mode === "langfuse-reject") return new Response("unauthorized", { status: 401 });
    if (path === "/api/public/projects") {
      return Response.json({
        data: [{ id: "project-1", name: "Project 1", organization: null }],
      });
    }
    if (path === "/api/public/traces") {
      return Response.json({
        data: [],
        meta: { limit: 100, page: 1, totalItems: 0, totalPages: 0 },
      });
    }
    return new Response("missing", { status: 404 });
  }

  if (path === "/healthz") return new Response("OK");
  if (mode === "phoenix-reject") return new Response("unauthorized", { status: 401 });
  if (path === "/v1/projects") {
    return Response.json({ data: [], next_cursor: null });
  }
  return new Response("missing", { status: 404 });
}

async function noteSecrets(request: Request, seen: Set<string>) {
  const haystack = [request.url];
  for (const value of request.headers.values()) {
    haystack.push(value);
    const token = value.trim().split(/\s+/).at(-1) ?? "";
    if (token.length >= 8) haystack.push(Buffer.from(token, "base64").toString("utf8"));
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    haystack.push(await request.clone().text());
  }
  const joined = haystack.join("\n");
  for (const secret of [
    LANGFUSE_SECRET,
    LANGFUSE_SECRET_SUBMITTED,
    PHOENIX_KEY,
    PHOENIX_KEY_SUBMITTED,
  ]) {
    if (joined.includes(secret)) seen.add(secret);
  }
}

function serializedContains(value: unknown, secret: string) {
  return JSON.stringify(value).includes(secret);
}

async function rejectionOf(pending: Promise<unknown>) {
  try {
    await pending;
    return null;
  } catch (error) {
    return error;
  }
}
