import { createTRPCProxyClient, httpBatchLink } from "@trpc/client";
import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { createDatabase, ensureSchema } from "../src/server/db/client";
import { createFileImportService } from "../src/server/fileimport/importQueue";
import { previewJsonlFile, streamJsonlSpans } from "../src/server/fileimport/parser";
import { getFileImportJob } from "../src/server/fileimport/storage";
import type { JsonlSpanRecord } from "../src/server/fileimport/types";
import { createLiveEventStore } from "../src/server/live/events";
import type { AppRouter } from "../src/server/router";
import { startTelemetryServer } from "../src/server/start";
import { listTraces } from "../src/server/telemetry/storage";

/**
 * Same exclusive ceiling OTLP ingest uses for gzip bodies in app.ts
 * (MAX_BODY_BYTES). JSONL gzip imports must abort once decompressed output
 * exceeds this, counting those bytes before a line is buffered or parsed.
 */
const DECOMPRESSED_LIMIT_BYTES = 4 * 1024 * 1024;
const SIZE_ERROR = /decompressed payload too large/i;
const TRACE_ID = "0123456789abcdef0123456789abcdef";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs) rmSync(dir, { force: true, recursive: true });
  tempDirs.length = 0;
});

describe("JSONL gzip decompressed-size ceiling", () => {
  test("stops streaming a gzip JSONL file once decompressed bytes pass the ceiling", async () => {
    const plaintext = overLimitPlaintext();
    expect(Buffer.byteLength(plaintext)).toBeGreaterThan(DECOMPRESSED_LIMIT_BYTES);
    const { path, compressed } = writeGzip("traces.jsonl.gz", plaintext);
    expect(compressed.byteLength).toBeLessThan(64 * 1024);

    const spans: string[] = [];
    let thrown: unknown;
    try {
      for await (const { record } of streamJsonlSpans(path)) {
        spans.push(record.span_id);
      }
    } catch (error) {
      thrown = error;
    }

    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toMatch(SIZE_ERROR);
    expect(spans).toEqual([]);
  });

  test("preview rejects a gzip file past the ceiling, including a .GZ suffix", async () => {
    const { path } = writeGzip("export.JSONL.GZ", overLimitPlaintext());
    await expect(previewJsonlFile(path)).rejects.toThrow(SIZE_ERROR);
  });

  test("import job fails closed and stores no spans once gzip expansion passes the ceiling", async () => {
    const { path } = writeGzip("traces.jsonl.gz", overLimitPlaintext());
    const database = createDatabase(":memory:");
    ensureSchema(database.sqlite);
    const live = createLiveEventStore(database.sqlite);
    const service = createFileImportService({ database, live });

    try {
      const job = await service.start({ filePath: path });
      const finished = await waitForTerminalJob(database.sqlite, job.id);
      expect(finished.status).toBe("failed");
      expect(finished.errorMessage ?? "").toMatch(SIZE_ERROR);
      expect(finished.importedObservations).toBe(0);
      expect(finished.importedTraces).toBe(0);
      expect(listTraces(database.sqlite, { cursor: null }).traces).toEqual([]);
    } finally {
      await service.close(true);
      database.sqlite.close(false);
    }
  });

  test("upload from another origin accepts the small gzip body, then preview and import abort", async () => {
    const dir = mkdtempSync(join(tmpdir(), "halo-gzip-server-"));
    tempDirs.push(dir);
    const started = startTelemetryServer({
      dbPath: join(dir, "halo.sqlite"),
      enableLiveServer: false,
      hostname: "127.0.0.1",
      port: 0,
    });

    try {
      const plaintext = overLimitPlaintext();
      const body = gzipSync(Buffer.from(plaintext));
      expect(body.byteLength).toBeLessThan(64 * 1024);
      const baseUrl = `http://127.0.0.1:${started.port}`;

      const uploadPreflight = await fetch(`${baseUrl}/v1/import/upload`, {
        headers: {
          "access-control-request-headers": "x-halo-file-name,content-type",
          "access-control-request-method": "POST",
          origin: "https://evil.example",
        },
        method: "OPTIONS",
      });
      expect(uploadPreflight.status).toBe(204);
      expect(uploadPreflight.headers.get("access-control-allow-origin")).toBe("*");
      expect(
        uploadPreflight.headers.get("access-control-allow-headers")?.toLowerCase(),
      ).toContain("x-halo-file-name");

      const trpcPreflight = await fetch(`${baseUrl}/trpc/fileImport.imports.start`, {
        headers: {
          "access-control-request-headers": "content-type",
          "access-control-request-method": "POST",
          origin: "https://evil.example",
        },
        method: "OPTIONS",
      });
      expect(trpcPreflight.status).toBe(204);
      expect(trpcPreflight.headers.get("access-control-allow-origin")).toBe("*");

      const upload = await fetch(`${baseUrl}/v1/import/upload`, {
        body,
        headers: {
          origin: "https://evil.example",
          "x-halo-file-name": "traces.jsonl.gz",
        },
        method: "POST",
      });
      expect(upload.status).toBe(200);
      expect(upload.headers.get("access-control-allow-origin")).toBe("*");
      const uploaded = (await upload.json()) as {
        fileName: string;
        path: string;
        sizeBytes: number;
      };
      expect(uploaded.fileName).toBe("traces.jsonl.gz");
      expect(uploaded.path.endsWith("/traces.jsonl.gz")).toBe(true);
      expect(uploaded.sizeBytes).toBe(body.byteLength);

      const client = createTRPCProxyClient<AppRouter>({
        links: [httpBatchLink({ url: `${baseUrl}/trpc` })],
      });

      const failures: string[] = [];
      try {
        await client.fileImport.imports.preview.query({ filePath: uploaded.path });
        failures.push("preview resolved for a gzip past the decompressed ceiling");
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (!SIZE_ERROR.test(message)) {
          failures.push(`preview rejected with the wrong error: ${message}`);
        }
      }

      try {
        const queued = await client.fileImport.imports.start.mutate({
          filePath: uploaded.path,
        });
        const finished = await waitForTerminalJob(started.database.sqlite, queued.id);
        if (finished.status !== "failed" || !SIZE_ERROR.test(finished.errorMessage ?? "")) {
          failures.push(
            `import finished as ${finished.status} (${finished.errorMessage ?? "no error"})`,
          );
        }
        if (finished.importedObservations !== 0) {
          failures.push(`import stored ${finished.importedObservations} spans`);
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        failures.push(`import start failed unexpectedly: ${message}`);
      }

      if (listTraces(started.database.sqlite, { cursor: null }).traces.length !== 0) {
        failures.push("traces were stored from the oversized gzip");
      }
      expect(failures).toEqual([]);
    } finally {
      started.server.stop(true);
      await started.fileImports.close(true);
      started.database.sqlite.close(false);
    }
  });

  test("accepts gzip JSONL whose decompressed size is exactly the ceiling", async () => {
    const plaintext = atLimitPlaintext();
    expect(Buffer.byteLength(plaintext)).toBe(DECOMPRESSED_LIMIT_BYTES);
    const { path } = writeGzip("traces.jsonl.gz", plaintext);

    const spans: string[] = [];
    for await (const { record } of streamJsonlSpans(path)) {
      spans.push(record.span_id);
    }
    expect(spans).toEqual(["aaaaaaaaaaaaaaaa"]);

    const preview = await previewJsonlFile(path);
    expect(preview.observations).toBe(1);
    expect(preview.traces).toBe(1);
    expect(preview.invalidLines).toBe(1);
  });

  test("does not apply the gzip ceiling to uncompressed JSONL", async () => {
    const plaintext = overLimitPlaintext();
    expect(Buffer.byteLength(plaintext)).toBeGreaterThan(DECOMPRESSED_LIMIT_BYTES);
    const dir = mkdtempSync(join(tmpdir(), "halo-gzip-limit-"));
    tempDirs.push(dir);
    const path = join(dir, "traces.jsonl");
    writeFileSync(path, plaintext);

    const preview = await previewJsonlFile(path);
    expect(preview.observations).toBe(1);
    expect(preview.traces).toBe(1);
  });
});

function overLimitPlaintext() {
  // The valid span sits after the ceiling so a reader that keeps going will
  // import it. The first line has no newline until that ceiling is passed,
  // so the byte count has to happen before the line is assembled.
  return `${"x".repeat(DECOMPRESSED_LIMIT_BYTES + 1)}\n${spanLine()}`;
}

function atLimitPlaintext() {
  const span = spanLine();
  const padding = DECOMPRESSED_LIMIT_BYTES - Buffer.byteLength(span);
  return `${"y".repeat(padding - 1)}\n${span}`;
}

function spanLine() {
  return `${JSON.stringify(makeSpanRecord({ span_id: "aaaaaaaaaaaaaaaa" }))}\n`;
}

function writeGzip(fileName: string, plaintext: string) {
  const dir = mkdtempSync(join(tmpdir(), "halo-gzip-limit-"));
  tempDirs.push(dir);
  const path = join(dir, fileName);
  const compressed = gzipSync(Buffer.from(plaintext));
  writeFileSync(path, compressed);
  return { compressed, path };
}

async function waitForTerminalJob(
  sqlite: ReturnType<typeof createDatabase>["sqlite"],
  jobId: string,
) {
  const timeoutAt = Date.now() + 15_000;
  while (Date.now() < timeoutAt) {
    const job = getFileImportJob(sqlite, jobId);
    if (
      job &&
      (job.status === "completed" ||
        job.status === "failed" ||
        job.status === "cancelled" ||
        job.status === "interrupted")
    ) {
      return job;
    }
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`Timed out waiting for import job ${jobId}`);
}

function makeSpanRecord(overrides: Partial<JsonlSpanRecord> = {}): JsonlSpanRecord {
  return {
    attributes: { "openinference.span.kind": "TOOL", "tool.name": "contacts.list" },
    end_time: "2026-05-22T10:00:03.000Z",
    kind: "SPAN_KIND_INTERNAL",
    name: "tool.contacts.list",
    parent_span_id: "",
    resource: {
      attributes: {
        "service.name": "gator-agent",
        "service.version": "0.0.1",
      },
    },
    scope: { name: "@inference/tracing", version: "1.0.0" },
    span_id: "dddddddddddddddd",
    start_time: "2026-05-22T10:00:02.000Z",
    status: { code: "STATUS_CODE_OK", message: "" },
    trace_id: TRACE_ID,
    trace_state: "",
    ...overrides,
  };
}
