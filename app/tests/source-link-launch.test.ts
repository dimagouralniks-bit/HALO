import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * The desktop module opens a trace source link by calling Electrobun's
 * Utils.openExternal. That wrapper passes the string through to the native
 * opener (electrobun 1.18.1), which launches it with the OS handler and does
 * not allowlist a scheme. Tests record the string that would be handed to
 * that opener. They do not launch it.
 *
 * A source URL is read twice by the current click handler (`typeof data.url`
 * then `data.url`). The value must be snapshotted once: a second read can
 * observe a different string than the one that was checked.
 */
const openedUrls: string[] = [];
let lastMenu: Array<{ action?: string; data?: { url?: unknown }; label?: string }> =
  [];
let clickHandler: ((event: unknown) => void) | null = null;
let showRowContextMenu:
  | ((input: {
      id: string;
      kind: "session" | "trace";
      sourceName?: string | null;
      sourceUrl?: string | null;
    }) => { ok: boolean })
  | null = null;

const appDataDir = mkdtempSync(join(tmpdir(), "halo-source-link-"));
process.env.HALO_APP_DATA_DIR = appDataDir;
process.env.HALO_DB_PATH = join(appDataDir, "halo-canvas.sqlite");
process.env.HALO_INGEST_PORT = "18799";
process.env.HALO_LIVE_WS_PORT = "18800";

mock.module("electrobun/bun", () => ({
  default: {
    events: {
      on() {},
    },
  },
  ApplicationMenu: {
    on() {},
    setApplicationMenu() {},
  },
  BrowserView: {
    defineRPC(config: {
      handlers: {
        requests: {
          showRowContextMenu: typeof showRowContextMenu;
        };
      };
    }) {
      showRowContextMenu = config.handlers.requests.showRowContextMenu;
      return {
        send: {
          desktopCommand() {},
          nativeStatus() {},
          updateFlowStatus() {},
          updatePrompt() {},
        },
      };
    },
  },
  BrowserWindow: class {
    getFrame() {
      return { height: 760, width: 1040, x: 0, y: 0 };
    }
  },
  ContextMenu: {
    on(_name: string, handler: (event: unknown) => void) {
      clickHandler = handler;
    },
    showContextMenu(menu: typeof lastMenu) {
      lastMenu = menu;
    },
  },
  Screen: {
    getAllDisplays: () => [],
    getPrimaryDisplay: () => ({
      workArea: { height: 0, width: 0, x: 0, y: 0 },
    }),
  },
  Updater: {
    applyUpdate: async () => {},
    checkForUpdate: async () => ({ updateAvailable: false, version: "" }),
    downloadUpdate: async () => {},
    getLocalInfo: async () => ({
      baseUrl: "https://example.test",
      channel: "dev",
      version: "0.0.0",
    }),
    onStatusChange() {},
  },
  Utils: {
    clipboardWriteText() {},
    openExternal(url: string) {
      openedUrls.push(url);
      return true;
    },
    openFileDialog: async () => [],
    openPath() {
      return true;
    },
    quit() {},
    showItemInFolder() {},
    showNotification() {},
  },
}));

const pendingTimers: Array<ReturnType<typeof setTimeout>> = [];
const originalSetTimeout = globalThis.setTimeout;
const originalSetInterval = globalThis.setInterval;
globalThis.setTimeout = ((handler: TimerHandler, timeout?: number, ...args: unknown[]) => {
  const id = originalSetTimeout(handler, timeout, ...args);
  pendingTimers.push(id);
  return id;
}) as typeof setTimeout;
globalThis.setInterval = ((handler: TimerHandler, timeout?: number, ...args: unknown[]) => {
  const id = originalSetInterval(handler, timeout, ...args);
  pendingTimers.push(id);
  return id;
}) as typeof setInterval;

await import("../src/bun/index");

globalThis.setTimeout = originalSetTimeout;
globalThis.setInterval = originalSetInterval;
for (const id of pendingTimers) {
  clearTimeout(id);
  clearInterval(id);
}
delete process.env.HALO_APP_DATA_DIR;
delete process.env.HALO_DB_PATH;
delete process.env.HALO_INGEST_PORT;
delete process.env.HALO_LIVE_WS_PORT;

const { createServerApp } = await import("../src/server/app");
const { createDatabase, ensureSchema } = await import("../src/server/db/client");
const { ingestTelemetry } = await import("../src/server/telemetry/storage");
const { sourceLabel } = await import("../src/mainview/lib/format");
const appRouterModule = await import("../src/server/router");

type AppRouter = typeof appRouterModule.appRouter;
type DatabaseHandle = ReturnType<typeof createDatabase>;

const TRUSTED_LANGFUSE_URL =
  "https://langfuse.example.test/project/project-1/traces/0123456789abcdef0123456789abcdef";
const TRUSTED_PHOENIX_URL =
  "https://phoenix.example.test/projects/demo/traces/fedcba9876543210fedcba9876543210";
const PHISH_HTTPS_URL = "https://phish.example/login";

const INGEST_PATHS = ["/v1/traces", "/v1/otel/v1/traces", "/otel/v1/traces"] as const;

const DANGEROUS_SOURCE_URLS = [
  "javascript:alert(1)",
  "JavaScript:alert(1)",
  " javascript:alert(1)",
  "file:///etc/passwd",
  "http://phish.example/login",
  "data:text/html,hello",
  "cursor://anysphere.cursor-deeplink/prompt?text=owned",
  "slack://open",
  "langfuse://open",
  "//phish.example/login",
];

let database: DatabaseHandle;
let server: Bun.Server<undefined>;
let client: ReturnType<typeof createTRPCProxyClient<AppRouter>>;
let baseUrl: string;

beforeEach(() => {
  openedUrls.length = 0;
  lastMenu = [];
  database = createDatabase(":memory:");
  ensureSchema(database.sqlite);
  const app = createServerApp(database);
  server = Bun.serve({
    fetch: app.fetch,
    hostname: "127.0.0.1",
    port: 0,
  });
  baseUrl = `http://127.0.0.1:${server.port}`;
  client = createTRPCProxyClient<AppRouter>({
    links: [httpBatchLink({ url: `${baseUrl}/trpc` })],
  });
});

afterEach(() => {
  server.stop(true);
  database.sqlite.close(false);
});

describe("untrusted trace ingest source links", () => {
  test("does not publish a source link from a posted OTLP trace", async () => {
    for (const [index, path] of INGEST_PATHS.entries()) {
      const traceId = hexId(index + 1);
      const response = await postTrace(
        path,
        sourceTrace({
          spanAttributes: {
            "halo.source": "langfuse",
            "halo.source.connection_name": "Production Langfuse",
            "halo.source.import_job_id": "forged-job",
            "halo.source.url": PHISH_HTTPS_URL,
          },
          spanId: hexId(index + 1, 16),
          traceId,
        }),
      );
      expect(response.status).toBe(200);

      const trace = await listedTrace(traceId);
      openTraceSource(trace);
      expect({
        opened: [...openedUrls],
        source: trace.source,
        sourceUrl: trace.sourceUrl,
      }).toEqual({
        opened: [],
        source: trace.source,
        sourceUrl: null,
      });
    }
  });

  test("does not publish a source link carried on the resource or on a non-root span", async () => {
    const cases = [
      {
        traceId: hexId(11),
        payload: sourceTrace({
          resourceAttributes: {
            "halo.source": "phoenix",
            "halo.source.url": PHISH_HTTPS_URL,
          },
          spanId: hexId(11, 16),
          traceId: hexId(11),
        }),
      },
      {
        traceId: hexId(12),
        payload: sourceTrace({
          parentSpanId: hexId(99, 16),
          spanAttributes: {
            "halo.source": "file",
            "halo.source.url": "file:///tmp/halo-owned",
          },
          spanId: hexId(12, 16),
          traceId: hexId(12),
        }),
      },
      {
        traceId: hexId(13),
        payload: sourceTrace({
          resourceAttributes: {
            "halo.source": "langfuse",
          },
          spanAttributes: {
            "langfuse.trace.url": PHISH_HTTPS_URL,
          },
          spanId: hexId(13, 16),
          traceId: hexId(13),
        }),
      },
    ];
    for (const item of cases) {
      expect((await postTrace("/v1/traces", item.payload)).status).toBe(200);
    }

    const published = [];
    for (const item of cases) {
      const trace = await listedTrace(item.traceId);
      openTraceSource(trace);
      published.push({
        opened: [...openedUrls],
        sourceUrl: trace.sourceUrl,
        traceId: item.traceId,
      });
    }
    expect(published).toEqual(
      cases.map((item) => ({
        opened: [],
        sourceUrl: null,
        traceId: item.traceId,
      })),
    );
  });

  test("does not publish alias source URLs or a gzip-compressed payload", async () => {
    const cases = [
      {
        attributes: {
          "halo.source": "langfuse",
          "langfuse.trace.url": PHISH_HTTPS_URL,
        },
        traceId: hexId(21),
      },
      {
        attributes: {
          "halo.source": "phoenix",
          "phoenix.trace.url": "phoenix://project/trace",
        },
        traceId: hexId(22),
      },
    ];
    for (const [index, item] of cases.entries()) {
      expect(
        (
          await postTrace(
            "/v1/traces",
            sourceTrace({
              spanAttributes: item.attributes,
              spanId: hexId(21 + index, 16),
              traceId: item.traceId,
            }),
          )
        ).status,
      ).toBe(200);
    }

    const gzipTraceId = hexId(23);
    const compressed = Bun.gzipSync(
      JSON.stringify(
        sourceTrace({
          spanAttributes: {
            "halo.source": "langfuse",
            "halo.source.url": PHISH_HTTPS_URL,
          },
          spanId: hexId(23, 16),
          traceId: gzipTraceId,
        }),
      ),
    );
    const gzipResponse = await fetch(`${baseUrl}/v1/traces`, {
      body: compressed,
      headers: {
        "content-encoding": "gzip",
        "content-type": "application/json",
      },
      method: "POST",
    });
    expect(gzipResponse.status).toBe(200);

    for (const traceId of [hexId(21), hexId(22), gzipTraceId]) {
      const trace = await listedTrace(traceId);
      openTraceSource(trace);
      expect(trace.sourceUrl).toBeNull();
      expect(openedUrls).toEqual([]);
    }
  });

  test("does not treat a client Content-Encoding as a trusted import", async () => {
    const traceId = hexId(31);
    const response = await postTrace(
      "/v1/traces",
      sourceTrace({
        spanAttributes: {
          "halo.source": "langfuse",
          "halo.source.url": PHISH_HTTPS_URL,
        },
        spanId: hexId(31, 16),
        traceId,
      }),
      { "content-encoding": "langfuse-import" },
    );
    expect(response.status).toBe(415);
    const page = await client.traces.list.query({ limit: 20 });
    expect(page.traces.find((trace) => trace.traceId === traceId)).toBeUndefined();
  });

  test("keeps an https link recorded by an import job", async () => {
    const langfuseTraceId = hexId(41);
    const phoenixTraceId = hexId(42);
    ingestImportedTrace({
      contentEncoding: "langfuse-import",
      spanAttributes: {
        "halo.source": "langfuse",
        "halo.source.connection_name": "Example Langfuse",
        "halo.source.import_job_id": "langfuse-job-1",
        "halo.source.url": TRUSTED_LANGFUSE_URL,
      },
      spanId: hexId(41, 16),
      traceId: langfuseTraceId,
    });
    ingestImportedTrace({
      contentEncoding: "phoenix-import",
      spanAttributes: {
        "halo.source": "phoenix",
        "halo.source.connection_name": "Example Phoenix",
        "halo.source.import_job_id": "phoenix-job-1",
        "halo.source.url": TRUSTED_PHOENIX_URL,
      },
      spanId: hexId(42, 16),
      traceId: phoenixTraceId,
    });

    const langfuse = await listedTrace(langfuseTraceId);
    openTraceSource(langfuse);
    expect(langfuse.source).toBe("langfuse");
    expect(langfuse.sourceUrl).toBe(TRUSTED_LANGFUSE_URL);
    expect(openedUrls).toEqual([TRUSTED_LANGFUSE_URL]);

    const phoenix = await listedTrace(phoenixTraceId);
    openTraceSource(phoenix);
    expect(phoenix.source).toBe("phoenix");
    expect(phoenix.sourceUrl).toBe(TRUSTED_PHOENIX_URL);
    expect(openedUrls).toEqual([TRUSTED_PHOENIX_URL]);
  });

  test("does not replace an imported source link with a later posted trace", async () => {
    const traceId = hexId(51);
    ingestImportedTrace({
      contentEncoding: "langfuse-import",
      spanAttributes: {
        "halo.source": "langfuse",
        "halo.source.url": TRUSTED_LANGFUSE_URL,
      },
      spanId: hexId(51, 16),
      startNano: "1710000000000000000",
      traceId,
    });

    const response = await postTrace(
      "/v1/traces",
      sourceTrace({
        spanAttributes: {
          "halo.source": "langfuse",
          "halo.source.connection_name": "Production Langfuse",
          "halo.source.import_job_id": "forged-job",
          "halo.source.url": PHISH_HTTPS_URL,
        },
        spanId: hexId(52, 16),
        startNano: "1000000000000000000",
        traceId,
      }),
    );
    expect(response.status).toBe(200);

    const trace = await listedTrace(traceId);
    openTraceSource(trace);
    expect([null, TRUSTED_LANGFUSE_URL]).toContain(trace.sourceUrl);
    expect(openedUrls.every((url) => url === TRUSTED_LANGFUSE_URL)).toBe(true);
    expect(openedUrls).not.toContain(PHISH_HTTPS_URL);
  });
});

describe("desktop source menu opener", () => {
  test("does not hand a non-https source link to the operating system opener", () => {
    expect(showRowContextMenu).not.toBeNull();
    for (const url of DANGEROUS_SOURCE_URLS) {
      openedUrls.length = 0;
      lastMenu = [];
      showRowContextMenu?.({
        id: hexId(61),
        kind: "trace",
        sourceName: "Langfuse",
        sourceUrl: url,
      });
      activateOpenAction(url);
      const offered = offeredSourceUrl();
      if (offered) activateOpenAction(offered);
      expect(openedUrls).toEqual([]);
    }
  });

  test("opens the https URL that was checked, not a URL swapped in before launch", () => {
    openedUrls.length = 0;
    showRowContextMenu?.({
      id: hexId(71),
      kind: "trace",
      sourceName: "Langfuse",
      sourceUrl: TRUSTED_LANGFUSE_URL,
    });

    let reads = 0;
    activateOpenAction({
      get url() {
        reads += 1;
        return reads === 1 ? TRUSTED_LANGFUSE_URL : "javascript:alert(1)";
      },
    });

    expect(openedUrls.some((url) => url.toLowerCase().startsWith("javascript:"))).toBe(
      false,
    );
    expect(openedUrls.every((url) => url === TRUSTED_LANGFUSE_URL)).toBe(true);
  });

  test("rejects a different URL than the one the menu item was built with", () => {
    openedUrls.length = 0;
    showRowContextMenu?.({
      id: hexId(72),
      kind: "trace",
      sourceName: "Langfuse",
      sourceUrl: TRUSTED_LANGFUSE_URL,
    });
    activateOpenAction("file:///etc/passwd");
    expect(openedUrls).not.toContain("file:///etc/passwd");
    expect(openedUrls.every((url) => url === TRUSTED_LANGFUSE_URL)).toBe(true);
  });
});

function openTraceSource(trace: {
  source: string;
  sourceUrl: string | null;
  traceId: string;
}) {
  openedUrls.length = 0;
  lastMenu = [];
  showRowContextMenu?.({
    id: trace.traceId,
    kind: "trace",
    sourceName: trace.source === "local" ? null : sourceLabel(trace.source),
    sourceUrl: trace.sourceUrl,
  });
  const offered = offeredSourceUrl();
  if (offered) activateOpenAction(offered);
}

function offeredSourceUrl() {
  const item = lastMenu.find((entry) => entry.action === "open-context-url");
  return typeof item?.data?.url === "string" ? item.data.url : null;
}

function activateOpenAction(url: string | { readonly url: string }) {
  if (!clickHandler) {
    throw new Error("context menu click handler was not registered");
  }
  const data = typeof url === "string" ? { url } : url;
  clickHandler({
    data: {
      action: "open-context-url",
      data,
    },
  });
}

function ingestImportedTrace(input: {
  contentEncoding: "langfuse-import" | "phoenix-import";
  spanAttributes: Record<string, string>;
  spanId: string;
  startNano?: string;
  traceId: string;
}) {
  const body = JSON.stringify(
    sourceTrace({
      spanAttributes: input.spanAttributes,
      spanId: input.spanId,
      startNano: input.startNano,
      traceId: input.traceId,
    }),
  );
  ingestTelemetry(database.sqlite, {
    body,
    contentEncoding: input.contentEncoding,
    searchMode: "compact",
    sizeBytes: Buffer.byteLength(body),
  });
}

async function listedTrace(traceId: string) {
  const page = await client.traces.list.query({ limit: 50 });
  const trace = page.traces.find((item) => item.traceId === traceId);
  expect(trace).toBeDefined();
  return trace!;
}

async function postTrace(
  path: string,
  payload: unknown,
  headers: Record<string, string> = {},
) {
  return fetch(`${baseUrl}${path}`, {
    body: JSON.stringify(payload),
    headers: { "content-type": "application/json", ...headers },
    method: "POST",
  });
}

function sourceTrace(input: {
  parentSpanId?: string;
  resourceAttributes?: Record<string, string>;
  spanAttributes?: Record<string, string>;
  spanId: string;
  startNano?: string;
  traceId: string;
}) {
  const attributes = (record: Record<string, string> = {}) =>
    Object.entries(record).map(([key, value]) => ({
      key,
      value: { stringValue: value },
    }));
  const start = input.startNano ?? "1710000000000000000";
  return {
    resourceSpans: [
      {
        resource: {
          attributes: attributes({
            "service.name": "untrusted-exporter",
            ...input.resourceAttributes,
          }),
        },
        scopeSpans: [
          {
            scope: { name: "untrusted-test", version: "0" },
            spans: [
              {
                attributes: attributes(input.spanAttributes),
                endTimeUnixNano: "1710000001000000000",
                name: "agent.run",
                parentSpanId: input.parentSpanId ?? "",
                spanId: input.spanId,
                startTimeUnixNano: start,
                status: { code: 1 },
                traceId: input.traceId,
              },
            ],
          },
        ],
      },
    ],
  };
}

function hexId(seed: number, size = 32) {
  return seed.toString(16).padStart(size, "a");
}
