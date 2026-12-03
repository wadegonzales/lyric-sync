import "dotenv/config";
import express from "express";
import multer from "multer";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import OpenAI, { toFile } from "openai";
import { createClient } from "@supabase/supabase-js";

const app = express();
const openai = new OpenAI(); // reads OPENAI_API_KEY
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));

// --- Protection: file size + type, and a per-IP rate limit ---------------
const MAX_MB = 25;
const ALLOWED_EXT = [".mp3", ".wav", ".m4a", ".ogg", ".flac", ".webm", ".mp4"];
const MIME = { ".mp3": "audio/mpeg", ".wav": "audio/wav", ".m4a": "audio/mp4", ".ogg": "audio/ogg",
               ".flac": "audio/flac", ".webm": "audio/webm", ".mp4": "audio/mp4" };
const RATE_MAX = 20, RATE_WINDOW_MS = 10 * 60 * 1000;
const MAX_SONGS = +process.env.MAX_SONGS || 200;

const upload = multer({
  dest: os.tmpdir(),
  limits: { fileSize: MAX_MB * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = file.mimetype.startsWith("audio/") ||
               ALLOWED_EXT.includes(path.extname(file.originalname).toLowerCase());
    cb(ok ? null : new Error("Only audio files are allowed (MP3, WAV, M4A, OGG, FLAC)."), ok);
  },
});

const hits = new Map();
function rateLimit(req, res, next) {
  const now = Date.now();
  const recent = (hits.get(req.ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (recent.length >= RATE_MAX)
    return res.status(429).json({ error: "Too many uploads. Please try again in a few minutes." });
  recent.push(now);
  hits.set(req.ip, recent);
  next();
}

// Everything under /api (and /audio) needs your ACCESS_KEY, so the site is private to you
const KEY = process.env.ACCESS_KEY || "";
const fails = new Map();
function auth(req, res, next) {
  if (!KEY) return useSb ? res.status(503).json({ error: "Set ACCESS_KEY on the server first." }) : next();
  const now = Date.now();
  const recent = (fails.get(req.ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (recent.length >= 10) return res.status(429).json({ error: "Too many wrong passwords. Try again later." });
  const given = Buffer.from(String(req.get("x-access-key") || req.query.k || ""));
  const want = Buffer.from(KEY);
  if (given.length === want.length && crypto.timingSafeEqual(given, want)) return next();
  recent.push(now);
  fails.set(req.ip, recent);
  res.status(401).json({ error: "Wrong password." });
}

// --- Library storage: Supabase when configured, otherwise ./library on disk
const ID_RE = /^[a-f0-9]{16}$/;
// Forgiving about copy-paste slips: strips quotes, spaces, trailing slashes and stray label text
const SB_URL = (process.env.SUPABASE_URL || "").trim().replace(/^["']|["']$/g, "").replace(/\/+$/, "");
const rawKey = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const SB_KEY = (rawKey.match(/eyJ[\w-]+\.[\w-]+\.[\w-]+/) || rawKey.match(/sb_secret_[\w-]+/) || [rawKey.replace(/^["']|["']$/g, "")])[0];
const useSb = !!(SB_URL && SB_KEY);
function keyInfo() {                                  // describes the key without revealing it
  const info = { url: SB_URL, keyLength: SB_KEY.length };
  if (SB_KEY.startsWith("sb_secret_")) info.keyType = "new-style secret key";
  else if (SB_KEY.startsWith("sb_publishable_")) info.keyType = "PUBLISHABLE key: wrong, use the secret key";
  else {
    try {
      const p = JSON.parse(Buffer.from(SB_KEY.split(".")[1], "base64url").toString());
      info.keyType = `legacy JWT key, role = ${p.role}`;
      info.keyProject = p.ref;
      info.urlProject = new URL(SB_URL).hostname.split(".")[0];
      info.sameProject = p.ref === info.urlProject;
    } catch { info.keyType = "NOT A VALID KEY: it should start with eyJ... or sb_secret_..."; }
  }
  return info;
}
let store;

if (useSb) {
  const sb = createClient(SB_URL, SB_KEY,
    { auth: { persistSession: false } });
  const bucket = sb.storage.from("songs");
  const withUrl = async (s) => {                       // private bucket: hand out a signed link that expires in 6 hours
    if (!s) return s;
    const { data, error } = await bucket.createSignedUrl(s.id + s.ext, 6 * 3600);
    if (error) throw error;
    return { ...s, audio: data.signedUrl };
  };
  const ok = ({ error }) => { if (error) throw error; };
  store = {
    async list() {
      const { data, error } = await sb.from("songs").select("id,title,line_count,created").order("created", { ascending: false });
      if (error) throw error;
      return data.map((r) => ({ id: r.id, title: r.title, lines: r.line_count, created: r.created }));
    },
    async get(id) {
      const { data, error } = await sb.from("songs").select("*").eq("id", id).maybeSingle();
      if (error) throw error;
      return withUrl(data);
    },
    async count() {
      const { count, error } = await sb.from("songs").select("id", { count: "exact", head: true });
      if (error) throw error;
      return count;
    },
    async put(song, tmp) {
      ok(await bucket.upload(song.id + song.ext, fs.readFileSync(tmp), { contentType: MIME[song.ext], upsert: true }));
      ok(await sb.from("songs").upsert({ ...song, line_count: song.lines.length }));
    },
    async probe() {                                   // used by /api/storage-check
      const n = "_check.mp3";
      ok(await bucket.upload(n, Buffer.from("ok"), { contentType: "audio/mpeg", upsert: true }));
      await bucket.remove([n]);
    },
    async update(id, lines) { ok(await sb.from("songs").update({ lines, line_count: lines.length }).eq("id", id)); },
    async remove(s) { await bucket.remove([s.id + s.ext]); await sb.from("songs").delete().eq("id", s.id); },
  };
} else {
  const LIB = path.join(process.cwd(), "library");
  fs.mkdirSync(LIB, { recursive: true });
  const jsonPath = (id) => path.join(LIB, id + ".json");
  const read = (id) => { try { return JSON.parse(fs.readFileSync(jsonPath(id), "utf8")); } catch { return null; } };
  store = {
    async list() {
      return fs.readdirSync(LIB).filter((f) => f.endsWith(".json")).map((f) => read(f.slice(0, -5))).filter(Boolean)
        .map((s) => ({ id: s.id, title: s.title, lines: s.lines.length, created: s.created }))
        .sort((a, b) => b.created - a.created);
    },
    async get(id) { const s = read(id); return s && { ...s, audio: "/audio/" + id }; },
    async count() { return fs.readdirSync(LIB).filter((f) => f.endsWith(".json")).length; },
    async put(song, tmp) {
      fs.copyFileSync(tmp, path.join(LIB, song.id + song.ext));
      fs.writeFileSync(jsonPath(song.id), JSON.stringify(song));
    },
    async update(id, lines) { const s = read(id); s.lines = lines; fs.writeFileSync(jsonPath(id), JSON.stringify(s)); },
    async remove(s) { fs.rmSync(path.join(LIB, s.id + s.ext), { force: true }); fs.rmSync(jsonPath(s.id), { force: true }); },
  };
  app.get("/audio/:id", auth, validId, (req, res) => {          // local mode only: stream with seeking
    const s = read(req.params.id);
    s ? res.sendFile(path.join(LIB, s.id + s.ext)) : res.status(404).end();
  });
}

const hashFile = (p) => new Promise((done, fail) => {
  const h = crypto.createHash("sha256");
  fs.createReadStream(p).on("data", (d) => h.update(d))
    .on("end", () => done(h.digest("hex").slice(0, 16))).on("error", fail);
});
function validId(req, res, next) {
  ID_RE.test(req.params.id) ? next() : res.status(400).json({ error: "Bad id." });
}
const wrap = (fn) => (req, res, next) =>
  fn(req, res, next).catch((err) => { console.error(err); res.status(500).json({ error: err.message || "Server error." }); });

app.use(express.static("public"));

app.use("/api", auth);
app.get("/api/ping", (req, res) => res.json({ ok: true }));
// Open  https://your-site/api/storage-check?k=YOUR_PASSWORD  to test Supabase without spending any API credit
app.get("/api/storage-check", wrap(async (req, res) => {
  if (!useSb) return res.json({ mode: "local disk", ok: true });
  const out = { mode: "Supabase", key: keyInfo() };
  try { await store.count(); out.table = "ok"; } catch (e) { out.table = e.message || String(e); }
  try { await store.probe(); out.bucket = "ok"; } catch (e) { out.bucket = e.message || String(e); }
  res.json(out);
}));
app.get("/api/library", wrap(async (req, res) => res.json(await store.list())));

app.get("/api/library/:id", validId, wrap(async (req, res) => {
  const s = await store.get(req.params.id);
  s ? res.json(s) : res.status(404).json({ error: "Not found." });
}));

app.put("/api/library/:id", validId, wrap(async (req, res) => {
  if (!(await store.get(req.params.id)) || !Array.isArray(req.body.lines))
    return res.status(400).json({ error: "Bad request." });
  await store.update(req.params.id, req.body.lines.map((l) => ({
    start: +l.start, end: +l.end, text: String(l.text),
    ...(Array.isArray(l.words) ? { words: l.words } : {}),
  })));
  res.json({ ok: true });
}));

app.delete("/api/library/:id", validId, wrap(async (req, res) => {
  const s = await store.get(req.params.id);
  if (s) await store.remove(s);
  res.json({ ok: true });
}));

// --- Transcribe (skips OpenAI entirely if this exact file is already saved)
app.post("/api/transcribe", rateLimit, upload.single("audio"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No audio file uploaded." });
  const tmp = req.file.path;
  try {
    const id = await hashFile(tmp);
    const cached = await store.get(id);
    if (cached) return res.json({ ...cached, saved: true, cached: true });

    const file = await toFile(fs.createReadStream(tmp), req.file.originalname);
    const result = await openai.audio.transcriptions.create({
      file,
      model: "whisper-1",
      response_format: "verbose_json",
      timestamp_granularities: ["segment", "word"],
      // language: "en",
    });

    const words = result.words || [];
    let wi = 0;
    const lines = result.segments.map((s) => {
      const ws = [];
      while (wi < words.length && words[wi].start < s.end - 0.001) {
        ws.push({ w: words[wi].word.trim(), s: words[wi].start, e: words[wi].end });
        wi++;
      }
      return { start: s.start, end: s.end, text: s.text.trim(), words: ws };
    });

    const e = path.extname(req.file.originalname).toLowerCase();
    const song = {
      id, lines, language: result.language, created: Date.now(),
      title: path.parse(req.file.originalname).name,
      ext: ALLOWED_EXT.includes(e) ? e : ".mp3",
    };
    let saved = false, saveError;
    if (req.body.save === "1") {
      try {
        if ((await store.count()) >= MAX_SONGS) throw new Error(`Library is full (${MAX_SONGS} songs).`);
        await store.put(song, tmp);
        saved = true;
      } catch (e) {                                   // never throw away lyrics you already paid for
        console.error("Save failed:", e);
        saveError = e.message || String(e);
      }
    }
    res.json({ ...song, saved, saveError });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Transcription failed." });
  } finally {
    fs.unlink(tmp, () => {});
  }
});

app.use((err, req, res, next) => {
  const tooBig = err.code === "LIMIT_FILE_SIZE";
  res.status(tooBig ? 413 : 400).json({ error: tooBig ? `File is over ${MAX_MB} MB.` : err.message });
});

if (useSb) console.log("Supabase key check:", JSON.stringify(keyInfo()));
app.listen(process.env.PORT || 3000, () =>
  console.log(`Lyric Sync running on http://localhost:${process.env.PORT || 3000} (library: ${useSb ? "Supabase" : "local disk"})`)
);
