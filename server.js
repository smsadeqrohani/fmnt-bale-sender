import "dotenv/config";
import express from "express";
import multer from "multer";
import crypto from "crypto";
import fs from "fs";
import path from "path";
import https from "https";
import { PassThrough } from "stream";
import FormData from "form-data";
import { spawn } from "child_process";

const app = express();

app.use(express.json({ limit: "256kb" }));

function getEnv(name) {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

const AUTH_USERS = new Map([
  // TODO: replace these with your own credentials
 
  ["sadeq", "Sadeq@3101"]
]);

const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

function base64urlEncode(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function base64urlDecodeToString(s) {
  const padLen = (4 - (s.length % 4)) % 4;
  const padded = s.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat(padLen);
  return Buffer.from(padded, "base64").toString("utf8");
}

function signSession(payloadObj) {
  const payloadJson = JSON.stringify(payloadObj);
  const payloadB64 = base64urlEncode(payloadJson);
  const sig = crypto.createHmac("sha256", sessionSecret).update(payloadB64).digest();
  return `${payloadB64}.${base64urlEncode(sig)}`;
}

function verifySession(token) {
  if (!token || typeof token !== "string") return { ok: false, reason: "missing_token" };
  const [payloadB64, sigB64] = token.split(".");
  if (!payloadB64 || !sigB64) return { ok: false, reason: "bad_format" };

  const expectedSig = crypto.createHmac("sha256", sessionSecret).update(payloadB64).digest();
  const actualSig = Buffer.from(
    (sigB64 + "===").slice(0, sigB64.length + (4 - (sigB64.length % 4)) % 4).replaceAll("-", "+").replaceAll("_", "/"),
    "base64"
  );
  if (actualSig.length !== expectedSig.length || !crypto.timingSafeEqual(actualSig, expectedSig)) {
    return { ok: false, reason: "bad_signature" };
  }

  let payload;
  try {
    payload = JSON.parse(base64urlDecodeToString(payloadB64));
  } catch {
    return { ok: false, reason: "bad_payload" };
  }

  const { u, exp } = payload ?? {};
  if (!u || !exp) return { ok: false, reason: "missing_fields" };
  if (Date.now() > Number(exp)) return { ok: false, reason: "expired" };
  return { ok: true, user: String(u), exp: Number(exp) };
}

function getTokenFromReq(req) {
  const auth = req.headers.authorization || "";
  if (auth.startsWith("Bearer ")) return auth.slice("Bearer ".length).trim();
  const x = req.headers["x-session-token"];
  if (typeof x === "string" && x.trim()) return x.trim();
  // For SSE/EventSource (can't set Authorization header), allow token in query string.
  const qt = req.query?.token;
  if (typeof qt === "string" && qt.trim()) return qt.trim();
  return "";
}

const ALLOW_PATHS = new Set(["/api/login", "/api/me", "/health"]);

// Auth is enforced on API routes only.
// UI pages are served normally; they handle redirect-to-login client-side using localStorage.
app.use((req, res, next) => {
  const path = req.path || "/";
  if (ALLOW_PATHS.has(path)) return next();
  if (!path.startsWith("/api/")) return next();

  const token = getTokenFromReq(req);
  const v = verifySession(token);
  if (v.ok) {
    req.user = v.user;
    return next();
  }
  return res.status(401).json({ ok: false, error: "Unauthorized", reason: v.reason });
});

app.get("/health", (req, res) => res.json({ ok: true }));

async function checkSafirReachability({ apiAccessKey, timeoutMs = 3500 } = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  const started = Date.now();
  try {
    // We use upload_file endpoint because it's in your critical path.
    // A POST without body should return a non-2xx, but still proves connectivity.
    const res = await fetch("https://safir.bale.ai/api/v3/upload_file", {
      method: "POST",
      headers: apiAccessKey ? { "api-access-key": apiAccessKey } : undefined,
      signal: ctrl.signal
    });
    const ms = Date.now() - started;
    return {
      ok: true,
      reachable: true,
      http_status: res.status,
      latency_ms: ms
    };
  } catch (err) {
    const ms = Date.now() - started;
    return {
      ok: false,
      reachable: false,
      latency_ms: ms,
      error: err?.name === "AbortError" ? `timeout_after_${timeoutMs}ms` : err?.message || "fetch_failed"
    };
  } finally {
    clearTimeout(t);
  }
}

app.get("/api/health", async (req, res) => {
  try {
    const apiAccessKey = process.env.BALE_API_ACCESS_KEY;
    const safir = await checkSafirReachability({ apiAccessKey });
    res.json({
      ok: true,
      server_time: new Date().toISOString(),
      safir
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: err?.message || "health_failed" });
  }
});

app.post("/api/login", (req, res) => {
  const username = (req.body?.username ?? "").toString().trim();
  const password = (req.body?.password ?? "").toString();

  if (!username || !password) {
    return res.status(400).json({ ok: false, error: "Required: username, password" });
  }
  const expected = AUTH_USERS.get(username);
  if (!expected || expected !== password) {
    return res.status(401).json({ ok: false, error: "Invalid credentials" });
  }

  const exp = Date.now() + SESSION_TTL_MS;
  const token = signSession({ u: username, exp });
  res.json({ ok: true, token, exp, user: username });
});

app.get("/api/me", (req, res) => {
  const token = getTokenFromReq(req);
  const v = verifySession(token);
  if (!v.ok) return res.status(401).json({ ok: false, error: "Unauthorized", reason: v.reason });
  res.json({ ok: true, user: v.user, exp: v.exp });
});

app.use(express.static("public"));
app.use("/vazirmatn", express.static("Vazirmatn"));

const uploadDir = path.join(process.cwd(), ".tmp-uploads");
fs.mkdirSync(uploadDir, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, uploadDir),
    filename: (_req, file, cb) => {
      const safe = (file.originalname || "upload.bin").replaceAll(/[^\p{L}\p{N}._-]+/gu, "_");
      cb(null, `${crypto.randomUUID()}_${safe}`);
    }
  }),
  limits: {
    // Safir doc: max 500MB
    fileSize: 500 * 1024 * 1024
  }
});

function isRetryableNetworkError(code) {
  return code === "ECONNRESET" || code === "ETIMEDOUT" || code === "EPIPE";
}

// In-memory bulk job tracker (best-effort; resets on server restart)
const bulkJobs = new Map();
const BULK_JOB_RETENTION_MS = 10 * 60_000; // keep results for late subscribers

function emitJob(jobId, msg) {
  const job = bulkJobs.get(jobId);
  if (!job) return;
  job.last = msg;
  if (msg?.type === "done" || msg?.type === "error") {
    job.finishedAt = Date.now();
  }
  for (const res of job.clients) {
    try {
      res.write(`data: ${JSON.stringify(msg)}\n\n`);
    } catch {}
  }
}

function closeJob(jobId) {
  const job = bulkJobs.get(jobId);
  if (!job) return;
  for (const res of job.clients) {
    try {
      res.end();
    } catch {}
  }
  job.clients.clear();
}

app.get("/api/bulk-events/:jobId", (req, res) => {
  const jobId = String(req.params.jobId || "").trim();
  const job = bulkJobs.get(jobId);
  if (!job) return res.status(404).json({ ok: false, error: "job_not_found" });

  res.writeHead(200, {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive"
  });

  job.clients.add(res);
  // send last known state immediately
  if (job.last) {
    res.write(`data: ${JSON.stringify(job.last)}\n\n`);
  } else {
    res.write(`data: ${JSON.stringify({ type: "stage", value: "connected" })}\n\n`);
  }

  // If job already finished, end the stream quickly (so UI doesn't sit at 0 forever).
  if (job.finishedAt) {
    setTimeout(() => {
      try {
        res.end();
      } catch {}
    }, 250);
    return;
  }

  const ping = setInterval(() => {
    try {
      res.write(`data: ${JSON.stringify({ type: "ping", t: Date.now() })}\n\n`);
    } catch {}
  }, 15_000);

  req.on("close", () => {
    clearInterval(ping);
    job.clients.delete(res);
  });
});

app.post("/api/send", async (req, res) => {
  try {
    const { phone_number, text } = req.body ?? {};

    if (!phone_number || !text) {
      return res.status(400).json({
        ok: false,
        error: "Required: phone_number, text"
      });
    }

    const apiAccessKey = getEnv("BALE_API_ACCESS_KEY");
    const botId = Number(getEnv("BALE_BOT_ID"));
    if (!Number.isFinite(botId) || botId <= 0) {
      throw new Error("Invalid BALE_BOT_ID (must be a positive number)");
    }

    const upstreamRes = await fetch("https://safir.bale.ai/api/v3/send_message", {
      method: "POST",
      headers: {
        "api-access-key": apiAccessKey,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        bot_id: botId,
        phone_number: String(phone_number),
        message_data: {
          message: {
            text: String(text)
          }
        }
      })
    });

    const contentType = upstreamRes.headers.get("content-type") || "";
    const payload = contentType.includes("application/json")
      ? await upstreamRes.json()
      : await upstreamRes.text();

    res.status(upstreamRes.status).json({
      ok: upstreamRes.ok,
      status: upstreamRes.status,
      upstream: payload
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      error: err?.message || "Unexpected error"
    });
  }
});

app.post("/api/send-media", upload.single("file"), async (req, res) => {
  const tmpPath = req.file?.path;
  try {
    const phone_number = (req.body?.phone_number ?? "").toString().trim();
    const caption = (req.body?.caption ?? "").toString();
    const file = req.file;

    if (!phone_number || !file) {
      return res.status(400).json({
        ok: false,
        error: "Required: phone_number, file"
      });
    }

    const apiAccessKey = getEnv("BALE_API_ACCESS_KEY");
    const botId = Number(getEnv("BALE_BOT_ID"));
    if (!Number.isFinite(botId) || botId <= 0) {
      throw new Error("Invalid BALE_BOT_ID (must be a positive number)");
    }

    console.log(
      `[send-media] start phone=${phone_number} file=${file.originalname || "upload.bin"} size=${file.size ?? "?"}B`
    );
    try {
      await fs.promises.stat(file.path);
    } catch {
      return res.status(500).json({
        ok: false,
        stage: "local_file",
        error: "Uploaded file is missing on server disk"
      });
    }

    let up = null;
    for (let attempt = 1; attempt <= 3; attempt++) {
      console.log(`[send-media] upload attempt ${attempt}/3`);
      up = await uploadToSafir({ apiAccessKey, file, logPrefix: "upload" });
      if (up.ok && up.file_id) break;
      const code = up?.upstream?.code || "";
      console.warn(`[send-media] upload attempt ${attempt} failed status=${up?.status} code=${code}`);
      if (!isRetryableNetworkError(code)) break;
      await sleep(750 * attempt);
    }
    const fileId = up.file_id;
    if (!up.ok || !fileId) {
      console.warn(`[send-media] upload failed status=${up.status}`);
      return res.status(up.status || 500).json({
        ok: false,
        stage: "upload_file",
        status: up.status,
        upstream: up.upstream,
        meta: up.meta
      });
    }
    console.log(`[send-media] uploaded file_id=${fileId} -> sending`);

    const sendRes = await fetchWithTimeout(
      "https://safir.bale.ai/api/v3/send_message",
      {
        method: "POST",
        headers: {
          "api-access-key": apiAccessKey,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          request_id: crypto.randomUUID(),
          bot_id: botId,
          phone_number,
          message_data: {
            message: {
              text: caption,
              file_id: fileId
            }
          }
        })
      },
      30_000
    );

    const sendContentType = sendRes.headers.get("content-type") || "";
    const sendPayload = sendContentType.includes("application/json") ? await sendRes.json() : await sendRes.text();

    console.log(`[send-media] send done http=${sendRes.status} ok=${sendRes.ok}`);
    res.status(sendRes.status).json({
      ok: sendRes.ok,
      status: sendRes.status,
      file_id: fileId,
      upstream: sendPayload
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      stage: "unexpected",
      error: err?.message || "Unexpected error",
      cause: err?.cause?.message || err?.cause || null
    });
  } finally {
    if (tmpPath) {
      fs.promises.unlink(tmpPath).catch(() => {});
    }
  }
});

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function parseCsv(text) {
  // Minimal CSV parser (supports quoted fields, commas, CRLF).
  const rows = [];
  let row = [];
  let field = "";
  let i = 0;
  let inQuotes = false;

  while (i < text.length) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        const next = text[i + 1];
        if (next === '"') {
          field += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      field += ch;
      i += 1;
      continue;
    }

    if (ch === '"') {
      inQuotes = true;
      i += 1;
      continue;
    }
    if (ch === ",") {
      row.push(field);
      field = "";
      i += 1;
      continue;
    }
    if (ch === "\n") {
      row.push(field);
      field = "";
      const isEmptyRow = row.every((c) => !String(c ?? "").trim());
      if (!isEmptyRow) rows.push(row);
      row = [];
      i += 1;
      continue;
    }
    if (ch === "\r") {
      // ignore CR; the following \n will close the row (or this is last char)
      i += 1;
      continue;
    }

    field += ch;
    i += 1;
  }

  row.push(field);
  const isEmptyRow = row.every((c) => !String(c ?? "").trim());
  if (!isEmptyRow) rows.push(row);
  return rows;
}

function normalizePhone(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  const digits = s.replaceAll(/[^\d]+/g, "");
  if (!digits) return "";
  if (digits.startsWith("0") && digits.length === 11 && digits[1] === "9") return `98${digits.slice(1)}`;
  if (digits.startsWith("9") && digits.length === 10) return `98${digits}`;
  return digits;
}

function pickPhoneColumnIndex(headerRow) {
  const norm = (x) => String(x ?? "").trim().toLowerCase().replaceAll(/\s+/g, "");
  const keys = new Set([
    "phone",
    "phonenumber",
    "phone_number",
    "mobile",
    "mobile_number",
    "mobilenumber",
    "msisdn",
    "number",
    "tel",
    "telephone",
    "شماره",
    "شمارهتماس",
    "موبایل",
    "موبايل",
    "تلفن"
  ]);
  for (let i = 0; i < headerRow.length; i++) {
    if (keys.has(norm(headerRow[i]))) return i;
  }
  return 0;
}

function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return `${v}B`;
  const kb = v / 1024;
  if (kb < 1024) return `${kb.toFixed(1)}KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)}MB`;
  const gb = mb / 1024;
  return `${gb.toFixed(2)}GB`;
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: ctrl.signal });
  } finally {
    clearTimeout(t);
  }
}

async function uploadToSafir({ apiAccessKey, file, logPrefix = "upload", onProgress }) {
  const meta = {
    filename: file.originalname || path.basename(file.path),
    mimetype: file.mimetype || "",
    size: file.size ?? null,
    content_length: null
  };

  try {
    // Use curl (same as official docs) for highest compatibility with Safir.
    // This avoids subtle streaming/chunking issues in Node HTTPS clients.
    const url = "https://safir.bale.ai/api/v3/upload_file";

    const args = [
      "--location",
      "--silent",
      "--show-error",
      "--write-out",
      "\n__HTTP_STATUS__:%{http_code}\n",
      "--header",
      `api-access-key: ${apiAccessKey}`,
      "--form",
      `file=@${file.path}`,
      url
    ];

    const startedAt = Date.now();
    let lastLogAt = 0;
    const logTick = async () => {
      try {
        const st = await fs.promises.stat(file.path);
        meta.size = st.size;
      } catch {}
      const now = Date.now();
      if (now - lastLogAt >= 1000) {
        lastLogAt = now;
        console.log(`[${logPrefix}] upload via curl... elapsed=${Math.round((now - startedAt) / 1000)}s`);
      }
    };
    const tickTimer = setInterval(logTick, 1000);
    tickTimer.unref?.();

    const { stdout, stderr } = await new Promise((resolve, reject) => {
      const child = spawn("curl", args, { stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      let err = "";

      const killT = setTimeout(() => {
        child.kill("SIGKILL");
      }, 20 * 60_000);
      killT.unref?.();

      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (err += d));
      child.on("error", (e) => {
        clearTimeout(killT);
        reject(e);
      });
      child.on("close", (code) => {
        clearTimeout(killT);
        resolve({ code: code ?? 1, stdout: out, stderr: err });
      });
    }).finally(() => clearInterval(tickTimer));

    const marker = "\n__HTTP_STATUS__:";
    const idx = stdout.lastIndexOf(marker);
    let body = stdout;
    let status = 0;
    if (idx >= 0) {
      body = stdout.slice(0, idx);
      const tail = stdout.slice(idx + marker.length).trim();
      status = Number.parseInt(tail, 10) || 0;
    }

    let upstream = body.trim();
    if (upstream && upstream.startsWith("{")) {
      try {
        upstream = JSON.parse(upstream);
      } catch {}
    }

    if (stderr?.trim()) {
      console.log(`[${logPrefix}] curl stderr: ${stderr.trim().slice(0, 400)}`);
    }

    const fileId = upstream?.file_id;
    return { ok: status >= 200 && status < 300, status, file_id: fileId || null, upstream, meta };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      file_id: null,
      upstream: {
        error: err?.message || "fetch_failed",
        name: err?.name || "",
        cause: err?.cause?.message || err?.cause || null,
        code: err?.cause?.code || err?.code || null
      },
      meta
    };
  }
}

async function sendWithFileId({ apiAccessKey, botId, phone_number, caption, fileId }) {
  const sendRes = await fetchWithTimeout(
    "https://safir.bale.ai/api/v3/send_message",
    {
    method: "POST",
    headers: {
      "api-access-key": apiAccessKey,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      request_id: crypto.randomUUID(),
      bot_id: botId,
      phone_number,
      message_data: {
        message: {
          text: caption,
          file_id: fileId
        }
      }
    })
    },
    30_000
  );
  const sendContentType = sendRes.headers.get("content-type") || "";
  const sendPayload = sendContentType.includes("application/json") ? await sendRes.json() : await sendRes.text();
  return { ok: sendRes.ok, status: sendRes.status, upstream: sendPayload };
}

app.post("/api/send-bulk-media", upload.fields([{ name: "file", maxCount: 1 }, { name: "csv", maxCount: 1 }]), async (req, res) => {
  const tmpMediaPath = req.files?.file?.[0]?.path;
  const tmpCsvPath = req.files?.csv?.[0]?.path;

  try {
    const caption = (req.body?.caption ?? "").toString();
    const delayMsRaw = (req.body?.delay_ms ?? "").toString().trim();
    const delayMs = delayMsRaw ? Math.max(0, Math.min(30_000, Number.parseInt(delayMsRaw, 10) || 0)) : 250;

    const mediaFile = req.files?.file?.[0];
    const csvFile = req.files?.csv?.[0];

    if (!mediaFile || !csvFile) {
      return res.status(400).json({
        ok: false,
        error: "Required: file, csv (multipart/form-data)"
      });
    }

    const apiAccessKey = getEnv("BALE_API_ACCESS_KEY");
    const botId = Number(getEnv("BALE_BOT_ID"));
    if (!Number.isFinite(botId) || botId <= 0) {
      throw new Error("Invalid BALE_BOT_ID (must be a positive number)");
    }

    const csvText = await fs.promises.readFile(csvFile.path, "utf8");
    const rows = parseCsv(csvText);
    if (rows.length < 2) {
      return res.status(400).json({
        ok: false,
        error: "CSV must have a header row + at least 1 data row"
      });
    }

    const phoneCol = pickPhoneColumnIndex(rows[0] || []);
    const phones = [];
    for (let r = 1; r < rows.length; r++) {
      const v = rows[r]?.[phoneCol];
      const p = normalizePhone(v);
      if (p) phones.push(p);
    }
    const uniquePhones = [...new Set(phones)];
    if (uniquePhones.length === 0) {
      return res.status(400).json({
        ok: false,
        error: "No valid phone numbers found in CSV (after header row)"
      });
    }

    const jobId = crypto.randomUUID();
    bulkJobs.set(jobId, {
      id: jobId,
      createdAt: Date.now(),
      clients: new Set(),
      last: { type: "stage", value: "queued" }
    });

    emitJob(jobId, { type: "stage", value: "queued" });
    res.json({ ok: true, job_id: jobId, total: uniquePhones.length });

    // Process in background (so UI won't "hang")
    (async () => {
      const startedAt = Date.now();
      emitJob(jobId, { type: "stage", value: "uploading_to_safir" });
      console.log(
        `[bulk] starting job=${jobId} total=${uniquePhones.length} delay_ms=${delayMs} file=${mediaFile.originalname || "upload.bin"} size=${mediaFile.size ?? "?"}B`
      );

      let up = null;
      for (let attempt = 1; attempt <= 3; attempt++) {
        up = await uploadToSafir({
          apiAccessKey,
          file: mediaFile,
          logPrefix: "bulk",
          onProgress: ({ pct, sent, total, waiting_response, response_headers, http }) => {
            if (pct == null) return;
            emitJob(jobId, { type: "upload_safir", pct, sent, total });
            if (waiting_response) emitJob(jobId, { type: "stage", value: "waiting_safir_response" });
            if (response_headers) emitJob(jobId, { type: "stage", value: `safir_upload_http_${http || 0}` });
          }
        });
        if (up.ok && up.file_id) break;
        const code = up?.upstream?.code || "";
        console.warn(`[bulk] upload attempt ${attempt} failed job=${jobId} status=${up?.status} code=${code}`);
        if (!["ECONNRESET", "ETIMEDOUT"].includes(code)) break;
        await sleep(750 * attempt);
      }

      if (!up?.ok || !up.file_id) {
        emitJob(jobId, { type: "error", stage: "upload_file", status: up?.status || 0, upstream: up?.upstream, meta: up?.meta });
        closeJob(jobId);
        setTimeout(() => bulkJobs.delete(jobId), BULK_JOB_RETENTION_MS).unref?.();
        if (tmpMediaPath) fs.promises.unlink(tmpMediaPath).catch(() => {});
        if (tmpCsvPath) fs.promises.unlink(tmpCsvPath).catch(() => {});
        return;
      }

      const fileId = up.file_id;
      emitJob(jobId, { type: "stage", value: "sending" });
      console.log(`[bulk] job=${jobId} uploaded once file_id=${fileId}`);

      let okCount = 0;
      let failCount = 0;
      const failures = [];

      for (let i = 0; i < uniquePhones.length; i++) {
        const phone_number = uniquePhones[i];
        const iterStart = Date.now();
        const result = await sendWithFileId({ apiAccessKey, botId, phone_number, caption, fileId });
        const iterMs = Date.now() - iterStart;

        if (result.ok) okCount += 1;
        else {
          failCount += 1;
          if (failures.length < 50) failures.push({ i: i + 1, phone_number, status: result.status, upstream: result.upstream });
        }

        const elapsedMs = Date.now() - startedAt;
        const done = i + 1;
        const total = uniquePhones.length;
        const pct = total ? Math.round((done / total) * 100) : 0;
        emitJob(jobId, { type: "send_progress", done, total, pct, ok: okCount, fail: failCount, iter_ms: iterMs });

        const tag = result.ok ? "ok" : "fail";
        const statusStr = typeof result.status === "number" ? result.status : "—";
        console.log(`[bulk] job=${jobId} ${tag} ${done}/${total} (${pct}%) phone=${phone_number} http=${statusStr} iter=${iterMs}ms ok=${okCount} fail=${failCount}`);

        if (delayMs > 0 && i < uniquePhones.length - 1) await sleep(delayMs);
      }

      const finishedMs = Date.now() - startedAt;
      const result = {
        ok: failCount === 0,
        total: uniquePhones.length,
        ok_count: okCount,
        fail_count: failCount,
        file_id: fileId,
        elapsed_ms: finishedMs,
        failures
      };
      emitJob(jobId, { type: "done", ok: result.ok, result });
      closeJob(jobId);
      setTimeout(() => bulkJobs.delete(jobId), BULK_JOB_RETENTION_MS).unref?.();
      console.log(`[bulk] job=${jobId} finished ok=${result.ok} total=${result.total} ok=${okCount} fail=${failCount} elapsed=${finishedMs}ms`);

      if (tmpMediaPath) fs.promises.unlink(tmpMediaPath).catch(() => {});
      if (tmpCsvPath) fs.promises.unlink(tmpCsvPath).catch(() => {});
    })().catch((err) => {
      emitJob(jobId, { type: "error", stage: "unexpected", error: err?.message || "Unexpected error" });
      closeJob(jobId);
      setTimeout(() => bulkJobs.delete(jobId), BULK_JOB_RETENTION_MS).unref?.();
      if (tmpMediaPath) fs.promises.unlink(tmpMediaPath).catch(() => {});
      if (tmpCsvPath) fs.promises.unlink(tmpCsvPath).catch(() => {});
    });
  } catch (err) {
    res.status(500).json({
      ok: false,
      error: err?.message || "Unexpected error"
    });
  }
});

const port = Number(process.env.PORT || 5179);
app.listen(port, () => {
  if (!process.env.SESSION_SECRET) {
    console.warn("SESSION_SECRET is not set; sessions will reset on server restart.");
  }
  console.log(`Server running on http://localhost:${port}`);

  // Periodic Safir reachability log for debugging production/mobile issues.
  setInterval(async () => {
    const safir = await checkSafirReachability({ apiAccessKey: process.env.BALE_API_ACCESS_KEY, timeoutMs: 3500 });
    if (safir.reachable) {
      console.log(`[health] safir reachable (${safir.http_status}) in ${safir.latency_ms}ms`);
    } else {
      console.warn(`[health] safir UNREACHABLE after ${safir.latency_ms}ms (${safir.error})`);
    }
  }, 60_000).unref?.();
});

