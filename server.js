import "dotenv/config";
import express from "express";
import multer from "multer";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import OpenAI, { toFile } from "openai";
import { spawn } from "node:child_process";
import { createClient } from "@supabase/supabase-js";

const app = express();
const openai = new OpenAI(); // reads OPENAI_API_KEY
app.set("trust proxy", 1);
app.use(express.json({ limit: "4mb" }));

// --- Security headers: stop other sites framing this one, stop type guessing, keep the referrer short
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), geolocation=(), payment=()");
  res.setHeader("Content-Security-Policy", "frame-ancestors 'self'; object-src 'none'; base-uri 'self'");
  if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=15552000");
  next();
});

// --- Browser errors: the page reports its own crashes here so they show up in the Render logs
const errHits = new Map();
app.post("/api/client-error", express.json({ limit: "4kb", type: () => true }), (req, res) => {
  const now = Date.now(), recent = (errHits.get(req.ip) || []).filter((t) => now - t < 600000);
  if (recent.length < 20) {
    recent.push(now); errHits.set(req.ip, recent);
    const b = req.body || {}, c = (v, n) => String(v || "").replace(/[\r\n]+/g, " ").slice(0, n);
    console.warn("[client-error]", c(b.m, 300), "|", c(b.src, 200) + ":" + (+b.ln || 0), "|", c(b.page, 80), "|", c(b.ua, 160));
  }
  if (errHits.size > 2000) errHits.clear();
  res.status(204).end();
});

// --- Protection: file size + type, and a per-IP rate limit ---------------
const MAX_MB = +process.env.MAX_UPLOAD_MB || 150;             // big files are shrunk on the server (see shrinkAudio)
const WHISPER_MB = 24;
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

// --- Big files: shrink to mono MP3 with ffmpeg, and feed Whisper in pieces under its 25 MB limit
let FFMPEG = process.env.FFMPEG_PATH || "";
if (!FFMPEG) { try { FFMPEG = (await import("ffmpeg-static")).default || ""; } catch { FFMPEG = ""; } }
const runFfmpeg = (args) => new Promise((done) => {
  if (!FFMPEG) return done({ code: -1, err: "ffmpeg is not installed" });
  let err = ""; const p = spawn(FFMPEG, ["-hide_banner", "-nostdin", ...args]);
  p.stderr.on("data", (d) => { err += d; if (err.length > 20000) err = err.slice(-10000); });
  p.on("error", (e) => done({ code: -1, err: String(e.message || e) }));
  p.on("close", (code) => done({ code, err }));
});
async function audioSeconds(file) {
  const { err } = await runFfmpeg(["-i", file]);                 // no output file: prints the stream info, then exits with an error
  const m = /Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/.exec(err);
  return m ? +m[1] * 3600 + +m[2] * 60 + +m[3] : 0;
}
async function shrinkAudio(src) {                               // -> { file, kbps, secs }
  const secs = await audioSeconds(src);
  const kbps = secs ? Math.max(32, Math.min(96, Math.floor((22.5e6 * 8) / secs / 1000))) : 56;
  const out = src + ".small.mp3";
  const r = await runFfmpeg(["-y", "-i", src, "-vn", "-map_metadata", "-1", "-ac", "1", "-ar", kbps >= 48 ? "32000" : "24000", "-c:a", "libmp3lame", "-b:a", kbps + "k", out]);
  if (r.code !== 0) { fs.rm(out, () => {}); throw new Error("Could not compress that file. Is it a valid audio file?"); }
  return { file: out, kbps, secs: secs || 0 };
}
async function splitAudio(src, kbps) {                          // pieces of about 20 MB each
  const seg = Math.max(300, Math.floor((20e6 * 8) / (kbps * 1000)));
  const base = src + ".part";
  const r = await runFfmpeg(["-y", "-i", src, "-f", "segment", "-segment_time", String(seg), "-c", "copy", "-reset_timestamps", "1", base + "%03d.mp3"]);
  if (r.code !== 0) throw new Error("Could not split that file for transcription.");
  const dir = path.dirname(src), pre = path.basename(base);
  const parts = fs.readdirSync(dir).filter((f) => f.startsWith(pre)).sort().map((f) => path.join(dir, f));
  return { parts, seg };
}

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

// Everything under /api (and private /audio) needs your ACCESS_KEY. Only /api/demo, /healthz and the page itself are open.
const KEY = process.env.ACCESS_KEY || "";
const fails = new Map();
// Admin = knows the password (or runs locally with no ACCESS_KEY). Everyone else is a guest: YouTube search/play only, nothing saved.
function keyOk(req) {
  if (!KEY) return !useSb;
  const given = Buffer.from(String(req.get("x-access-key") || req.query.k || ""));
  const want = Buffer.from(KEY);
  return given.length === want.length && crypto.timingSafeEqual(given, want);
}
// Share links: a signed token per song, so a link or QR code can play one private song without the password.
const SHARE_SECRET = KEY || "lyricode-dev";
const shareTok = (id, uid = "") => crypto.createHmac("sha256", SHARE_SECRET).update("share:" + (uid ? uid + ":" : "") + id).digest("base64url").slice(0, 22);
const shareOk = (id, t, uid = "") => { const a = Buffer.from(String(t || "")), b = Buffer.from(shareTok(id, uid)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
// Admin switch: may guests see and play your whole library and playlists? (default yes; off = guests only see starred demo songs)
let settingsCache = null;
async function getSet() {
  if (!settingsCache) {
    let o = {};
    try { o = (await store.getSettings()) || {}; } catch {}
    settingsCache = { guestLibrary: o.guestLibrary !== false };
  }
  return settingsCache;
}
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

const listRow = (r) => ({ id: r.id, title: r.title, artist: r.artist || "", cover: r.cover || "", demo: !!r.demo,
                          source: r.source || "", yt: r.yt || "", lines: r.line_count ?? (r.lines ? r.lines.length : 0), created: r.created });
let store;

if (useSb) {
  const sb = createClient(SB_URL, SB_KEY, { auth: { persistSession: false } });
  const bucket = sb.storage.from("songs");
  const withUrl = async (s) => {                      // private bucket: hand out a signed link that expires in 6 hours
    if (!s) return s;
    if (s.yt) return { ...s, audio: "" };             // YouTube songs have no audio file
    const { data, error } = await bucket.createSignedUrl(s.id + s.ext, 6 * 3600);
    if (error) throw error;
    return { ...s, audio: data.signedUrl };
  };
  const ok = ({ error }) => { if (error) throw error; };
  const COLS = "id,title,artist,cover,demo,source,yt,line_count,created";
  const BASE = "id,title,line_count,created";                  // columns every version of the table has
  const EXTRA = ["artist", "cover", "source", "demo", "yt"];         // added later by supabase-setup.sql
  const missingCol = (e) => !!e && (e.code === "42703" || e.code === "PGRST204" || /does not exist|schema cache/i.test(e.message || ""));
  const stripExtra = (o) => Object.fromEntries(Object.entries(o).filter(([k]) => !EXTRA.includes(k)));
  const write = async (fn, row) => {                           // if the new columns are missing, save without them
    store.legacy = false;
    let r = await fn(row);
    if (missingCol(r.error)) {
      const slim = stripExtra(row);
      if (!Object.keys(slim).length) throw new Error("Run the updated supabase-setup.sql in Supabase first. It adds the columns this needs.");
      store.legacy = true;
      r = await fn(slim);
    }
    ok(r);
  };
  store = {
    legacy: false,
    async list(demoOnly) {
      let q = sb.from("songs").select(COLS).order("created", { ascending: false });
      if (demoOnly) q = q.eq("demo", true);
      let { data, error } = await q;
      if (missingCol(error)) {                                 // old table: still show every song
        store.legacy = true;
        if (demoOnly) return [];
        ({ data, error } = await sb.from("songs").select(BASE).order("created", { ascending: false }));
      } else if (!error) store.legacy = false;
      if (error) throw error;
      return data.map(listRow);
    },
    async get(id) {
      const { data, error } = await sb.from("songs").select("*").eq("id", id).maybeSingle();
      if (error) throw error;
      return withUrl(data);
    },
    async all() {
      const { data, error } = await sb.from("songs").select("*").order("created", { ascending: false });
      if (error) throw error;
      return data;
    },
    async count() {
      const { count, error } = await sb.from("songs").select("id", { count: "exact", head: true });
      if (error) throw error;
      return count;
    },
    async put(song, tmp) {
      ok(await bucket.upload(song.id + song.ext, fs.readFileSync(tmp), { contentType: MIME[song.ext], upsert: true }));
      await write((r) => sb.from("songs").upsert(r), { ...song, line_count: song.lines.length });
    },
    async putMeta(song) {                             // YouTube songs: lyrics only, no audio file
      const { error } = await sb.from("songs").select("yt").limit(1);
      if (error) throw new Error("Run the updated supabase-setup.sql in Supabase first. It adds the YouTube column.");
      await write((r) => sb.from("songs").upsert(r), { ...song, line_count: song.lines.length });
    },
    async patch(id, obj) {
      const row = { ...obj };
      if (row.lines) row.line_count = row.lines.length;
      await write((r) => sb.from("songs").update(r).eq("id", id), row);
    },
    async remove(s) { try { await bucket.remove(["_chords_" + s.id + ".json"]); } catch {} if (!s.yt) await bucket.remove([s.id + s.ext]); await sb.from("songs").delete().eq("id", s.id); },
    async getPlaylists() {                            // saved playlists live in one small file inside the bucket
      const { data, error } = await bucket.download("_playlists.json");
      if (error || !data) return [];
      try { return JSON.parse(await data.text()); } catch { return []; }
    },
    async putPlaylists(list) {
      ok(await bucket.upload("_playlists.json", Buffer.from(JSON.stringify(list)), { contentType: "application/json", upsert: true }));
    },
    async getChords(id) {                              // detected chords live next to the song in the bucket
      const { data, error } = await bucket.download("_chords_" + id + ".json");
      if (error || !data) return null;
      try { return JSON.parse(await data.text()); } catch { return null; }
    },
    async putChords(id, o) {
      ok(await bucket.upload("_chords_" + id + ".json", Buffer.from(JSON.stringify(o)), { contentType: "application/json", upsert: true }));
    },
    async getSettings() {
      const { data, error } = await bucket.download("_settings.json");
      if (error || !data) return {};
      try { return JSON.parse(await data.text()); } catch { return {}; }
    },
    async putSettings(o) {
      ok(await bucket.upload("_settings.json", Buffer.from(JSON.stringify(o)), { contentType: "application/json", upsert: true }));
    },
    async blobGet(n) {                                // small JSON files (accounts)
      const { data, error } = await bucket.download(n);
      if (error || !data) return null;
      try { return JSON.parse(await data.text()); } catch { return null; }
    },
    async blobPut(n, o) { ok(await bucket.upload(n, Buffer.from(JSON.stringify(o)), { contentType: "application/json", upsert: true })); },
    async blobCount(prefix) {
      const { data } = await bucket.list("", { limit: 1000, search: prefix });
      return (data || []).filter((f) => f.name.startsWith(prefix)).length;
    },
    async blobList(prefix) {
      const { data } = await bucket.list("", { limit: 1000, search: prefix });
      return (data || []).map((f) => f.name).filter((n) => n.startsWith(prefix));
    },
    async blobDel(names) { await bucket.remove(names); },
    async probe() {                                   // used by /api/storage-check
      const n = "_check.mp3";
      ok(await bucket.upload(n, Buffer.from("ok"), { contentType: "audio/mpeg", upsert: true }));
      await bucket.remove([n]);
    },
    async columnsOk() {                               // used by /api/storage-check
      const { error } = await sb.from("songs").select(EXTRA.join(",")).limit(1);
      return error ? (error.message || String(error)) : "ok";
    },
  };
} else {
  const LIB = path.join(process.cwd(), "library");
  fs.mkdirSync(LIB, { recursive: true });
  const jsonPath = (id) => path.join(LIB, id + ".json");
  const read = (id) => { try { return JSON.parse(fs.readFileSync(jsonPath(id), "utf8")); } catch { return null; } };
  const readAll = () => fs.readdirSync(LIB).filter((f) => f.endsWith(".json")).map((f) => read(f.slice(0, -5))).filter(Boolean);
  store = {
    async list(demoOnly) {
      return readAll().filter((s) => !demoOnly || s.demo).map(listRow).sort((a, b) => b.created - a.created);
    },
    async get(id) { const s = read(id); return s && { ...s, audio: s.yt ? "" : "/audio/" + id }; },
    async all() { return readAll(); },
    async count() { return readAll().length; },
    async put(song, tmp) {
      fs.copyFileSync(tmp, path.join(LIB, song.id + song.ext));
      fs.writeFileSync(jsonPath(song.id), JSON.stringify(song));
    },
    async putMeta(song) { fs.writeFileSync(jsonPath(song.id), JSON.stringify(song)); },
    async patch(id, obj) { const s = read(id); fs.writeFileSync(jsonPath(id), JSON.stringify({ ...s, ...obj })); },
    async remove(s) { fs.rmSync(path.join(LIB, s.id + ".chords"), { force: true }); fs.rmSync(path.join(LIB, s.id + s.ext), { force: true }); fs.rmSync(jsonPath(s.id), { force: true }); },
    async getPlaylists() { try { return JSON.parse(fs.readFileSync(path.join(LIB, "playlists.dat"), "utf8")); } catch { return []; } },
    async putPlaylists(list) { fs.writeFileSync(path.join(LIB, "playlists.dat"), JSON.stringify(list)); },
    async getChords(id) { try { return JSON.parse(fs.readFileSync(path.join(LIB, id + ".chords"), "utf8")); } catch { return null; } },
    async putChords(id, o) { fs.writeFileSync(path.join(LIB, id + ".chords"), JSON.stringify(o)); },
    async getSettings() { try { return JSON.parse(fs.readFileSync(path.join(LIB, "settings.dat"), "utf8")); } catch { return {}; } },
    async putSettings(o) { fs.writeFileSync(path.join(LIB, "settings.dat"), JSON.stringify(o)); },
    async blobGet(n) { try { return JSON.parse(fs.readFileSync(path.join(LIB, n.replace(/\.json$/, ".dat")), "utf8")); } catch { return null; } },
    async blobPut(n, o) { fs.writeFileSync(path.join(LIB, n.replace(/\.json$/, ".dat")), JSON.stringify(o)); },
    async blobCount(prefix) { return fs.readdirSync(LIB).filter((f) => f.startsWith(prefix)).length; },
    async blobList(prefix) { return fs.readdirSync(LIB).filter((f) => f.startsWith(prefix)).map((f) => f.replace(/\.dat$/, ".json")); },
    async blobDel(names) { names.forEach((n) => { try { fs.unlinkSync(path.join(LIB, n.replace(/\.json$/, ".dat"))); } catch {} }); },
  };
  app.get("/audio/:id", validId, async (req, res) => {          // local mode only: stream with seeking
    const s = await store.get(req.params.id);
    if (!s) return res.status(404).end();
    const send = () => res.sendFile(path.join(LIB, s.id + s.ext));
    (s.demo || shareOk(s.id, req.query.t) || (await getSet()).guestLibrary) ? send() : auth(req, res, send);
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

// --- Synced lyrics from LRCLIB (free), used before spending any OpenAI credit
export function parseLrc(txt, total) {
  const ents = [];
  for (const raw of String(txt).split(/\r?\n/)) {
    const stamps = [...raw.matchAll(/\[(\d+):(\d+(?:\.\d+)?)\]/g)];
    if (!stamps.length) continue;
    const body = raw.replace(/\[[^\]]*\]/g, ""), text = body.replace(/<\d+:\d+(?:\.\d+)?>/g, "").replace(/\s+/g, " ").trim();
    // enhanced LRC: <mm:ss.xx> before each word gives the real word timing (sung word by word)
    let words = null;
    if (/<\d+:\d+(?:\.\d+)?>/.test(body)) {
      const parts = [...body.matchAll(/<(\d+):(\d+(?:\.\d+)?)>([^<]*)/g)].map((m) => ({ t: +m[1] * 60 + +m[2], w: m[3] }));
      const ws = [];
      parts.forEach((p, k) => p.w.split(/\s+/).filter(Boolean).forEach((w, j, arr) => {
        const nx = parts[k + 1], e = nx ? nx.t : p.t + 0.6;
        const span = (e - p.t) / arr.length;                 // several words under one stamp share its time
        ws.push({ w, s: p.t + span * j, e: p.t + span * (j + 1) });
      }));
      if (ws.length && ws.length === text.split(/\s+/).filter(Boolean).length) words = ws;
    }
    for (const m of stamps) ents.push({ t: +m[1] * 60 + +m[2], text, words: stamps.length === 1 ? words : null });
  }
  ents.sort((a, b) => a.t - b.t);
  const lines = [];
  ents.forEach((e, i) => {
    if (!e.text) return;                               // empty stamps mark where the singing stops
    const nx = ents[i + 1], guess = e.t + e.text.length * 0.085 + 0.8;
    const end = Math.min(nx ? nx.t : total || guess, guess);
    if (e.words) lines.push({ start: e.t, end: Math.max(e.words[e.words.length - 1].e, e.t + 0.5), text: e.text, words: e.words });
    else lines.push({ start: e.t, end: Math.max(end, e.t + 0.5), text: e.text });
  });
  return lines.length ? lines : null;
}
async function lrclib(artist, title, duration) {
  if (!title) return null;
  const q = new URLSearchParams({ track_name: title });
  if (artist) q.set("artist_name", artist);
  const r = await fetch("https://lrclib.net/api/search?" + q, {
    headers: { "User-Agent": "Lyricode/1.0 (https://github.com/wadegonzales/lyric-sync)" },
    signal: AbortSignal.timeout(8000),
  });
  if (!r.ok) return null;
  const hit = (await r.json()).find((x) => x.syncedLyrics && (!duration || Math.abs((x.duration || 0) - duration) <= 3));
  return hit ? parseLrc(hit.syncedLyrics, hit.duration) : null;
}

const withChords = async (s, st = store) => (s && !s.yt ? { ...s, chords: await st.getChords(s.id).catch(() => null) } : s);

// --- Open routes (no password): health ping, the demo page and demo songs
app.get("/healthz", (req, res) => res.type("text").send("ok"));
app.get("/demo", (req, res) => res.sendFile(path.join(process.cwd(), "public", "index.html")));
app.get("/api/demo", wrap(async (req, res) => res.json(await store.list(true))));
app.get("/api/demo/:id", validId, wrap(async (req, res) => {
  const s = await store.get(req.params.id);
  s && s.demo ? res.json(await withChords(s)) : res.status(404).json({ error: "Not found." });
}));

app.use(express.static("public"));

// --- Guests can search/play YouTube and open a shared song. Everything else needs your password (admin).
const OPEN_API = [/^\/hits$/, /^\/yt-channel$/, /^\/yt-channel\/UC[\w-]{22}\/songs$/, /^\/related$/, /^\/thumb\/[\w-]{11}$/, /^\/yt-search$/, /^\/spotify\/(search|find|artist|match|link|config|song)$/, /^\/yt-find$/, /^\/yt-playlist\/[\w-]{10,50}$/, /^\/youtube$/, /^\/shared\/[a-f0-9]{16}$/, /^\/guest\/(library|playlists)$/, /^\/guest\/song\/[a-f0-9]{16}$/];
// --- Accounts: username + password. Each account has its own library, playlists, settings and Spotify login, kept in small JSON files next to the songs.
const USER_SECRET = process.env.USER_SECRET || KEY || (useSb ? "" : "lyricode-dev");
const SIGNUPS_ON = process.env.SIGNUPS !== "off", MAX_USERS = +process.env.MAX_USERS || 200, MAX_USER_SONGS = +process.env.MAX_USER_SONGS || 150;
const NAME_RE = /^[a-z0-9_]{3,20}$/;
const uidOf = (name) => crypto.createHash("sha256").update("u:" + name).digest("hex").slice(0, 16);
const ucache = new Map(), ulocks = new Map();
const withLock = (uid, fn) => { const prev = ulocks.get(uid) || Promise.resolve(); const next = prev.then(fn, fn); ulocks.set(uid, next.catch(() => {})); return next; };
async function loadUser(uid) {
  if (ucache.has(uid)) return ucache.get(uid);
  const p = await store.blobGet("_user_" + uid + ".json");
  if (!p) return null;
  const sg = await store.blobGet("_usongs_" + uid + ".json");
  const u = { p, songs: sg && Array.isArray(sg.songs) ? sg.songs : [] };
  ucache.set(uid, u);
  if (ucache.size > 300) ucache.delete(ucache.keys().next().value);
  return u;
}
const saveP = (uid, u) => store.blobPut("_user_" + uid + ".json", u.p);
const saveS = (uid, u) => store.blobPut("_usongs_" + uid + ".json", { songs: u.songs });
const scryptP = (pw, salt) => new Promise((ok2, no) => crypto.scrypt(String(pw), salt, 32, (e, k) => (e ? no(e) : ok2(k))));
const tokSig = (uid, exp, h8) => crypto.createHmac("sha256", USER_SECRET).update("u:" + uid + "." + exp + "." + h8).digest("base64url").slice(0, 32);
const mkTok = (uid, u) => { const exp = Date.now() + 60 * 86400000; return uid + "." + exp + "." + tokSig(uid, exp, u.p.hash.slice(0, 8)); };
async function userOf(req) {                                  // who is this, from the x-user-token header (null if nobody valid)
  if (!USER_SECRET) return null;
  const m = String(req.get("x-user-token") || "").match(/^([a-f0-9]{16})\.(\d{10,14})\.([\w-]{32})$/);
  if (!m || +m[2] < Date.now()) return null;
  const u = await loadUser(m[1]);
  if (!u) return null;
  const a = Buffer.from(m[3]), b = Buffer.from(tokSig(m[1], m[2], u.p.hash.slice(0, 8)));
  return a.length === b.length && crypto.timingSafeEqual(a, b) ? { uid: m[1], u } : null;
}
function userStore({ uid, u }) {                              // same shape as the main store, but for one account (no audio files: YouTube and Spotify songs only)
  const find = (id) => u.songs.findIndex((x) => x.id === id);
  return {
    legacy: false,
    async list() { return u.songs.map(listRow).sort((a, b) => b.created - a.created); },
    async get(id) { const s = u.songs[find(id)]; return s ? { ...s, audio: "" } : null; },
    async all() { return u.songs; },
    async count() { return u.songs.length; },
    putMeta: (song) => withLock(uid, async () => { if (find(song.id) < 0) { u.songs.push(song); await saveS(uid, u); } }),
    patch: (id, obj) => withLock(uid, async () => { const i = find(id); if (i >= 0) { u.songs[i] = { ...u.songs[i], ...obj }; await saveS(uid, u); } }),
    remove: (s) => withLock(uid, async () => { const i = find(s.id); if (i >= 0) { u.songs.splice(i, 1); await saveS(uid, u); } }),
    async getPlaylists() { return u.p.playlists || []; },
    putPlaylists: (list) => withLock(uid, async () => { u.p.playlists = list; await saveP(uid, u); }),
    async getChords() { return null; },
    async putChords() {},
  };
}
const isAdmin = (req) => keyOk(req);
const S = (req) => (!keyOk(req) && req.usr ? userStore(req.usr) : store);        // the store this request should use
const capFor = (req) => (!keyOk(req) && req.usr ? MAX_USER_SONGS : MAX_SONGS);
const whoKey = (req) => (!keyOk(req) && req.usr ? req.usr.uid : "admin");
const tries = new Map();                                      // sign-up / login throttling
function throttle(k, max, ms) {
  const now = Date.now(), r = (tries.get(k) || []).filter((t) => now - t < ms);
  if (r.length >= max) return false;
  r.push(now); tries.set(k, r);
  if (tries.size > 2000) tries.delete(tries.keys().next().value);
  return true;
}
const userDay = new Map();                                    // YouTube searches per account per day
const USER_DAILY = +process.env.USER_SEARCHES_PER_DAY || 150;
function budget(req, res, cost = 1) {                         // admin: free. account: own daily number. guest: shared daily number.
  if (keyOk(req)) return true;
  const day = new Date().toISOString().slice(0, 10);
  if (req.usr) {
    const k = req.usr.uid + day, n = userDay.get(k) || 0;
    if (n + cost > USER_DAILY) { res.status(429).json({ error: "Your searches are used up for today. Paste a YouTube link instead, or try again tomorrow." }); return false; }
    userDay.set(k, n + cost); if (userDay.size > 3000) userDay.delete(userDay.keys().next().value); return true;
  }
  if (day !== guestDay) { guestDay = day; guestN = 0; }
  if (guestN + cost > GUEST_DAILY) { res.status(429).json({ error: "Guest searches are used up for today. Paste a YouTube link instead, or try again tomorrow." }); return false; }
  guestN += cost; return true;
}
const USER_API = [/^\/ping$/, /^\/chat(\/(people|admin|[a-f0-9]{16})(\/(read|block))?)?$/, /^\/library(\/[a-f0-9]{16})?$/, /^\/playlists$/, /^\/share\/[a-f0-9]{16}$/, /^\/handoff$/, /^\/export$/, /^\/spotify\/save$/];
OPEN_API.push(/^\/me(\/\w+)?$/);
OPEN_API.push(/^\/assistant$/);
OPEN_API.push(/^\/(features|similar|links|art|translate|recognize)$/);
app.use("/api", wrap(async (req, res, next) => {
  req.usr = req.get("x-user-token") ? await userOf(req) : null;
  if (OPEN_API.some((r) => r.test(req.path))) return next();
  if (req.usr && !keyOk(req)) return USER_API.some((r) => r.test(req.path)) ? next() : res.status(403).json({ error: "That is for the admin only." });
  auth(req, res, next);
}));
const cleanPrefs = (o) => {
  const out = {};
  if (o && typeof o === "object") for (const [k, v] of Object.entries(o).slice(0, 60)) if (/^ls-[a-z0-9-]{1,24}$/.test(k) && typeof v === "string" && v.length <= 12000) out[k] = v;
  return out;
};
const me = (u) => ({ name: u.p.name, prefs: u.p.prefs || {}, sp: u.p.sp || "" });
app.post("/api/me/signup", wrap(async (req, res) => {
  if (!USER_SECRET) return res.status(503).json({ error: "Accounts are not set up on this server (set ACCESS_KEY)." });
  if (!SIGNUPS_ON) return res.status(403).json({ error: "Sign ups are closed right now." });
  if (!throttle("su" + req.ip, 5, 3600000)) return res.status(429).json({ error: "Too many new accounts from this connection. Try again later." });
  const name = String((req.body && req.body.username) || "").trim().toLowerCase(), pw = String((req.body && req.body.password) || "");
  if (!NAME_RE.test(name)) return res.status(400).json({ error: "Username: 3 to 20 letters, numbers or underscores." });
  if (RESERVED.has(name)) return res.status(409).json({ error: "That username is taken." });
  if (pw.length < 8 || pw.length > 100) return res.status(400).json({ error: "Password: at least 8 characters." });
  const uid = uidOf(name);
  if (await loadUser(uid)) return res.status(409).json({ error: "That username is taken." });
  if ((await store.blobCount("_user_")) >= MAX_USERS) return res.status(403).json({ error: "Sign ups are full right now." });
  const salt = crypto.randomBytes(16), hash = (await scryptP(pw, salt)).toString("hex");
  const p = { v: 1, name, salt: salt.toString("hex"), hash, created: Date.now(), playlists: [], prefs: {}, sp: "" };
  await store.blobPut("_user_" + uid + ".json", p);
  const u = { p, songs: [] }; ucache.set(uid, u);
  if (dir) { dir.push({ id: uid, name }); dir.sort((a, b) => a.name.localeCompare(b.name)); }
  res.json({ token: mkTok(uid, u), ...me(u) });
}));
app.post("/api/me/login", wrap(async (req, res) => {
  if (!USER_SECRET) return res.status(503).json({ error: "Accounts are not set up on this server (set ACCESS_KEY)." });
  const name = String((req.body && req.body.username) || "").trim().toLowerCase(), pw = String((req.body && req.body.password) || "");
  if (!throttle("li" + req.ip, 12, 900000) || !throttle("ln" + name, 12, 900000)) return res.status(429).json({ error: "Too many tries. Wait a few minutes." });
  const u = NAME_RE.test(name) ? await loadUser(uidOf(name)) : null;
  const got = await scryptP(pw.slice(0, 100), u ? Buffer.from(u.p.salt, "hex") : Buffer.alloc(16));
  const good = u && got.length === Buffer.from(u.p.hash, "hex").length && crypto.timingSafeEqual(got, Buffer.from(u.p.hash, "hex"));
  if (!good) return res.status(401).json({ error: "Wrong username or password." });
  await withLock(uidOf(name), async () => { u.p.last = Date.now(); u.p.logins = (u.p.logins || 0) + 1; await saveP(uidOf(name), u); });
  res.json({ token: mkTok(uidOf(name), u), ...me(u) });
}));
app.get("/api/me", wrap(async (req, res) => {
  if (!req.usr) return res.status(401).json({ error: "Please sign in." });
  const { uid, u } = req.usr;
  if (Date.now() - (u.p.last || 0) > 3600000) withLock(uid, async () => { u.p.last = Date.now(); await saveP(uid, u); }).catch(() => {});     // "last seen", at most once an hour
  res.json(me(u));
}));
// Admin only: who has an account
app.get("/api/admin/users", wrap(async (req, res) => {
  if (!keyOk(req)) return res.status(403).json({ error: "That is for the admin only." });
  const names = (await store.blobList("_user_")).filter((n) => /^_user_[a-f0-9]{16}\.json$/.test(n)), out = [];
  for (let i = 0; i < names.length; i += 8) {
    await Promise.all(names.slice(i, i + 8).map(async (n) => {
      const uid = n.slice(6, 22), p = await store.blobGet(n);
      if (!p) return;
      const sg = await store.blobGet("_usongs_" + uid + ".json");
      out.push({ name: p.name, ai: botUsed(uid), created: p.created || 0, last: p.last || 0, logins: p.logins || 0, songs: sg && Array.isArray(sg.songs) ? sg.songs.length : 0, playlists: (p.playlists || []).length, spotify: !!p.sp });
    }));
  }
  out.sort((a, b) => (b.last || b.created) - (a.last || a.created));
  res.json({ users: out, max: MAX_USERS, signups: SIGNUPS_ON, aiToday: botTotalDay === new Date().toISOString().slice(0, 10) ? botTotal : 0, aiLimit: BOT_DAILY });
}));
app.delete("/api/admin/users/:name", wrap(async (req, res) => {
  if (!keyOk(req)) return res.status(403).json({ error: "That is for the admin only." });
  const name = String(req.params.name || "").toLowerCase();
  if (!NAME_RE.test(name)) return res.status(400).json({ error: "Bad name." });
  const uid = uidOf(name);
  if (!(await store.blobGet("_user_" + uid + ".json"))) return res.status(404).json({ error: "No such account." });
  await store.blobDel(["_user_" + uid + ".json", "_usongs_" + uid + ".json", "_chidx_" + uid + ".json"]);
  ucache.delete(uid); handoffs.delete(uid); icache.delete(uid); if (dir) dir = dir.filter((x) => x.id !== uid);
  res.json({ ok: true });
}));
app.put("/api/me/prefs", wrap(async (req, res) => {          // the Customize settings, theme, font, view and so on, so they follow the account
  if (!req.usr) return res.status(401).json({ error: "Please sign in." });
  const { uid, u } = req.usr;
  await withLock(uid, async () => { u.p.prefs = cleanPrefs(req.body && req.body.prefs); await saveP(uid, u); });
  res.json({ ok: true });
}));
app.put("/api/me/sp", wrap(async (req, res) => {             // the Spotify login for this account
  if (!req.usr) return res.status(401).json({ error: "Please sign in." });
  const { uid, u } = req.usr, v = req.body && req.body.sp;
  if (typeof v !== "string" || v.length > 4000) return res.status(400).json({ error: "Bad data." });
  await withLock(uid, async () => { u.p.sp = v; await saveP(uid, u); });
  res.json({ ok: true });
}));
app.post("/api/me/password", wrap(async (req, res) => {
  if (!req.usr) return res.status(401).json({ error: "Please sign in." });
  const { uid, u } = req.usr, b = req.body || {}, np = String(b.next || "");
  if (!throttle("pw" + uid, 10, 900000)) return res.status(429).json({ error: "Too many tries. Wait a few minutes." });
  const got = await scryptP(String(b.old || "").slice(0, 100), Buffer.from(u.p.salt, "hex")), want = Buffer.from(u.p.hash, "hex");
  if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return res.status(401).json({ error: "Your current password is not right." });
  if (np.length < 8 || np.length > 100) return res.status(400).json({ error: "New password: at least 8 characters." });
  const salt = crypto.randomBytes(16);
  await withLock(uid, async () => { u.p.salt = salt.toString("hex"); u.p.hash = (await scryptP(np, salt)).toString("hex"); await saveP(uid, u); });
  res.json({ token: mkTok(uid, u) });
}));
app.get("/api/shared/:id", validId, wrap(async (req, res) => {
  const su = ID_RE.test(req.query.u || "") ? req.query.u : "";
  if (!shareOk(req.params.id, req.query.t, su)) return res.status(403).json({ error: "This share link is not valid." });
  const st = su ? (await loadUser(su)) && userStore({ uid: su, u: await loadUser(su) }) : store;
  const s = st ? await st.get(req.params.id) : null;
  s ? res.json(await withChords(s, st)) : res.status(404).json({ error: "That song is no longer available." });
}));
app.post("/api/share/:id", validId, wrap(async (req, res) => {
  if (!(await S(req).get(req.params.id))) return res.status(404).json({ error: "Not found." });
  const mine = !keyOk(req) && req.usr ? req.usr.uid : "";
  res.json({ token: shareTok(req.params.id, mine), ...(mine ? { u: mine } : {}) });
}));
const cleanItem = (x) => ({
  id: ID_RE.test(x && x.id) ? x.id : "",
  vid: YT_ID.test(x && x.vid) ? x.vid : "",
  sp: /^[A-Za-z0-9]{22}$/.test((x && x.sp) || "") ? x.sp : "",
  title: String((x && x.title) || "").slice(0, 200), artist: String((x && x.artist) || "").slice(0, 200),
  cover: /^https:\/\/[^\s]{1,300}$/.test((x && x.cover) || "") ? x.cover : "",
});
// Guest views (read only): the library, one song, and the playlists, when the admin switch allows it
app.get("/api/guest/library", wrap(async (req, res) => res.json(await store.list(!(await getSet()).guestLibrary))));
app.get("/api/guest/song/:id", validId, wrap(async (req, res) => {
  const g = await getSet(), s = await store.get(req.params.id);
  s && (g.guestLibrary || s.demo) ? res.json(await withChords(s)) : res.status(404).json({ error: "Not found." });
}));
app.get("/api/guest/playlists", wrap(async (req, res) => res.json((await getSet()).guestLibrary ? await store.getPlaylists() : [])));
app.get("/api/settings", wrap(async (req, res) => res.json(await getSet())));
app.put("/api/settings", wrap(async (req, res) => {
  const g = await getSet();
  if (typeof (req.body && req.body.guestLibrary) === "boolean") g.guestLibrary = req.body.guestLibrary;
  await store.putSettings(g);
  res.json(g);
}));
app.get("/api/playlists", wrap(async (req, res) => res.json(await S(req).getPlaylists())));
app.put("/api/playlists", wrap(async (req, res) => {
  const src = Array.isArray(req.body && req.body.playlists) ? req.body.playlists.slice(0, 100) : null;
  if (!src) return res.status(400).json({ error: "Bad playlists." });
  const list = src.map((p, i) => ({
    id: typeof (p && p.id) === "string" && /^[\w-]{1,24}$/.test(p.id) ? p.id : crypto.randomBytes(6).toString("hex"),
    name: String((p && p.name) || "Playlist " + (i + 1)).trim().slice(0, 80) || "Playlist",
    created: +(p && p.created) || Date.now(),
    items: (Array.isArray(p && p.items) ? p.items : []).slice(0, 300).map(cleanItem).filter((x) => x.id || x.vid || x.sp),
  }));
  await S(req).putPlaylists(list);
  res.json({ ok: true });
}));
// --- Messages: accounts (and the admin, shown as the owner) can message each other and send songs and playlists.
//     One small JSON file per conversation (the last 500 messages) and one inbox file per person.
const ADMIN_ID = "admin", ADMIN_NAME = (process.env.ADMIN_NAME || "lyricode").toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 20) || "lyricode";
const RESERVED = new Set(["admin", "lyricode", "owner", "support", ADMIN_NAME]);
const chatMe = (req) => (keyOk(req) ? { id: ADMIN_ID, name: ADMIN_NAME, owner: true } : req.usr ? { id: req.usr.uid, name: req.usr.u.p.name } : null);
const convKey = (a, b) => [a, b].sort().join("_");
const ccache = new Map(), icache = new Map();
async function convGet(k) {
  if (ccache.has(k)) return ccache.get(k);
  const c = (await store.blobGet("_chat_" + k + ".json")) || { msgs: [] };
  if (!Array.isArray(c.msgs)) c.msgs = [];
  ccache.set(k, c); if (ccache.size > 200) ccache.delete(ccache.keys().next().value);
  return c;
}
async function inboxGet(id) {
  if (icache.has(id)) return icache.get(id);
  const b = (await store.blobGet("_chidx_" + id + ".json")) || {};
  const ib = { convs: b.convs && typeof b.convs === "object" ? b.convs : {}, blocked: Array.isArray(b.blocked) ? b.blocked : [] };
  icache.set(id, ib); if (icache.size > 400) icache.delete(icache.keys().next().value);
  return ib;
}
const inboxPut = (id, ib) => store.blobPut("_chidx_" + id + ".json", ib);
let dir = null, dirAt = 0;                                    // everyone's username, for "new message" search
async function directory() {
  if (dir && Date.now() - dirAt < 600000) return dir;
  const names = (await store.blobList("_user_")).filter((n) => /^_user_[a-f0-9]{16}\.json$/.test(n)), out = [];
  for (let i = 0; i < names.length; i += 10) await Promise.all(names.slice(i, i + 10).map(async (n) => { const uid = n.slice(6, 22), u = await loadUser(uid); if (u) out.push({ id: uid, name: u.p.name }); }));
  dir = out.sort((a, b) => a.name.localeCompare(b.name)); dirAt = Date.now();
  return dir;
}
async function personOf(id) {                                 // { id, name, owner } for an account id or the admin, or null
  if (id === ADMIN_ID) return { id, name: ADMIN_NAME, owner: true };
  if (!ID_RE.test(id)) return null;
  const u = await loadUser(id);
  return u ? { id, name: u.p.name } : null;
}
const sent = new Map();                                       // message throttling per sender
function chatThrottle(id) {
  const now = Date.now(), r = (sent.get(id) || []).filter((t) => now - t < 86400000);
  if (r.filter((t) => now - t < 60000).length >= 20 || r.length >= 600) return false;
  r.push(now); sent.set(id, r); if (sent.size > 2000) sent.delete(sent.keys().next().value);
  return true;
}
const chatItem = (x) => { const c = cleanItem(x); if (c.id && x && typeof x.t === "string" && /^[\w-]{8,64}$/.test(x.t)) { c.t = x.t; if (ID_RE.test(x.u || "")) c.u = x.u; } return c; };   // library songs travel with a share link
function cleanMsg(b, from) {                                  // text, a song, or a playlist (a copy of it: the sender keeps editing their own)
  const m = { id: crypto.randomBytes(6).toString("hex"), from, ts: Date.now() };
  const text = String((b && b.text) || "").replace(/\r/g, "").trim().slice(0, 1000);
  if (text) m.text = text;
  if (b && b.song && typeof b.song === "object") { const s = chatItem(b.song); if (s.id || s.vid || s.sp) m.song = s; }
  if (b && b.playlist && typeof b.playlist === "object") {
    const items = (Array.isArray(b.playlist.items) ? b.playlist.items : []).slice(0, 300).map(chatItem).filter((x) => x.id || x.vid || x.sp);
    if (items.length) m.playlist = { name: String(b.playlist.name || "Playlist").trim().slice(0, 80) || "Playlist", items };
  }
  return m.text || m.song || m.playlist ? m : null;
}
const preview = (m) => (m.text ? m.text.slice(0, 80) : m.playlist ? "♫ Playlist: " + m.playlist.name : m.song ? "♪ " + (m.song.title || "A song") : "");
// people to message: search by username
app.get("/api/chat/people", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in to send messages." });
  const q = String(req.query.q || "").trim().toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 20);
  const all = [{ id: ADMIN_ID, name: ADMIN_NAME, owner: true }, ...(await directory())].filter((p) => p.id !== me2.id);
  res.json((q ? all.filter((p) => p.name.includes(q)).sort((a, b) => (b.name.startsWith(q) ? 1 : 0) - (a.name.startsWith(q) ? 1 : 0)) : all).slice(0, 20));
}));
// my conversations, newest first, with unread counts
app.get("/api/chat", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in to send messages." });
  const ib = await inboxGet(me2.id);
  const list = Object.entries(ib.convs).map(([id, c]) => ({ id, name: c.name, owner: id === ADMIN_ID, last: c.last || "", ts: c.ts || 0, unread: c.unread || 0, blocked: ib.blocked.includes(id) }));
  res.json({ me: me2, convs: list.sort((a, b) => b.ts - a.ts), unread: list.reduce((n, c) => n + (c.blocked ? 0 : c.unread), 0) });
}));
// one conversation (only newer messages with ?after=)
app.get("/api/chat/:who", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in to send messages." });
  const other = await personOf(String(req.params.who)); if (!other || other.id === me2.id) return res.status(404).json({ error: "No such person." });
  const c = await convGet(convKey(me2.id, other.id)), after = +req.query.after || 0;
  const ib = await inboxGet(me2.id);
  res.json({ with: other, blocked: ib.blocked.includes(other.id), msgs: after ? c.msgs.filter((m) => m.ts > after) : c.msgs.slice(-150) });
}));
app.post("/api/chat/:who", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in to send messages." });
  const other = await personOf(String(req.params.who)); if (!other || other.id === me2.id) return res.status(404).json({ error: "No such person." });
  if (!chatThrottle(me2.id)) return res.status(429).json({ error: "You're sending messages very fast. Wait a moment." });
  const m = cleanMsg(req.body, me2.id); if (!m) return res.status(400).json({ error: "Write a message, or pick a song or playlist to send." });
  const [mine, theirs] = await Promise.all([inboxGet(me2.id), inboxGet(other.id)]);
  if (theirs.blocked.includes(me2.id)) return res.status(403).json({ error: "You can't message this person." });
  if (mine.blocked.includes(other.id)) return res.status(403).json({ error: "You blocked this person. Unblock them to send a message." });
  const k = convKey(me2.id, other.id);
  await withLock("c" + k, async () => { const c = await convGet(k); c.msgs.push(m); if (c.msgs.length > 500) c.msgs.splice(0, c.msgs.length - 500); await store.blobPut("_chat_" + k + ".json", c); });
  const pv = preview(m);
  await withLock("i" + me2.id, async () => { const ib = await inboxGet(me2.id); ib.convs[other.id] = { name: other.name, last: "You: " + pv, ts: m.ts, unread: 0 }; await inboxPut(me2.id, ib); });
  await withLock("i" + other.id, async () => { const ib = await inboxGet(other.id); const o = ib.convs[me2.id] || {}; ib.convs[me2.id] = { name: me2.name, last: pv, ts: m.ts, unread: (o.unread || 0) + 1 }; await inboxPut(other.id, ib); });
  res.json(m);
}));
app.post("/api/chat/:who/read", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in." });
  const id = String(req.params.who);
  await withLock("i" + me2.id, async () => { const ib = await inboxGet(me2.id); if (ib.convs[id] && ib.convs[id].unread) { ib.convs[id].unread = 0; await inboxPut(me2.id, ib); } });
  res.json({ ok: true });
}));
app.post("/api/chat/:who/block", wrap(async (req, res) => {
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in." });
  const id = String(req.params.who), on = !(req.body && req.body.block === false);
  if (!(await personOf(id))) return res.status(404).json({ error: "No such person." });
  await withLock("i" + me2.id, async () => { const ib = await inboxGet(me2.id); ib.blocked = ib.blocked.filter((x) => x !== id); if (on) ib.blocked.push(id); if (ib.convs[id]) ib.convs[id].unread = 0; await inboxPut(me2.id, ib); });
  res.json({ ok: true, blocked: on });
}));
app.delete("/api/chat/:who", wrap(async (req, res) => {        // remove a conversation from my list (the other person keeps theirs)
  const me2 = chatMe(req); if (!me2) return res.status(401).json({ error: "Sign in." });
  const id = String(req.params.who);
  await withLock("i" + me2.id, async () => { const ib = await inboxGet(me2.id); delete ib.convs[id]; await inboxPut(me2.id, ib); });
  res.json({ ok: true });
}));
// --- Continue on another device: the admin's "now playing" (song, position, queue), kept in memory.
const handoffs = new Map();
app.get("/api/handoff", (req, res) => res.json({ now: Date.now(), h: handoffs.get(whoKey(req)) || null }));
app.put("/api/handoff", (req, res) => {
  const b = req.body || {}, s = b.song || {};
  const str = (v, n) => String(v == null ? "" : v).slice(0, n);
  const ent = (e) => ({ id: /^[a-f0-9]{16}$/.test(e && e.id) ? e.id : null, title: str(e && e.title, 200), artist: str(e && e.artist, 200), cover: str(e && e.cover, 400),
    yt: /^[\w-]{11}$/.test(e && e.yt) ? e.yt : "", vid: /^[\w-]{11}$/.test(e && e.vid) ? e.vid : "", pend: !!(e && e.pend), lazy: str(e && e.lazy, 140) });
  if (!(s.id || s.yt || s.vid)) return res.status(400).json({ error: "No song." });
  const handoff = { dev: str(b.dev, 40), name: str(b.name, 40), song: ent(s), t: Math.max(0, +b.t || 0), playing: !!b.playing, ts: Date.now(),
    queue: (Array.isArray(b.queue) ? b.queue : []).slice(0, 60).map(ent), qPos: Math.max(0, Math.min(59, +b.qPos || 0)) };
  handoffs.set(whoKey(req), handoff); if (handoffs.size > 500) handoffs.delete(handoffs.keys().next().value);
  res.json({ ok: true, ts: handoff.ts });
});
app.get("/api/ping", (req, res) => res.json({ ok: true }));
// Open  https://your-site/api/storage-check?k=YOUR_PASSWORD  to test Supabase without spending any API credit
app.get("/api/storage-check", wrap(async (req, res) => {
  if (!useSb) return res.json({ mode: "local disk", ok: true });
  const out = { mode: "Supabase", key: keyInfo() };
  try { await store.count(); out.table = "ok"; } catch (e) { out.table = e.message || String(e); }
  try { await store.probe(); out.bucket = "ok"; } catch (e) { out.bucket = e.message || String(e); }
  try {
    out.columns = await store.columnsOk();
    if (out.columns !== "ok") out.fix = "Run the updated supabase-setup.sql in the Supabase SQL Editor. Your songs are not lost.";
  } catch (e) { out.columns = e.message || String(e); }
  res.json(out);
}));

app.get("/api/library", wrap(async (req, res) => {
  const st = S(req), list = await st.list();
  if (st.legacy) res.set("x-library-setup", "old");      // the page shows a one-time hint
  res.json(list);
}));
app.get("/api/export", wrap(async (req, res) => {      // lyrics backup (not the audio files)
  res.setHeader("Content-Disposition", 'attachment; filename="lyricode-backup.json"');
  res.json(await S(req).all());
}));

app.get("/api/library/:id", validId, wrap(async (req, res) => {
  const st = S(req), s = await st.get(req.params.id);
  s ? res.json(await withChords(s, st)) : res.status(404).json({ error: "Not found." });
}));
// Chords detected in the browser from the audio file, saved so they only have to be worked out once
const CHORD_RE = /^[A-G][#b]?(m|7|maj7|m7|sus2|sus4)?$/;
// --- Artist channels: find a channel for the search, its top songs, and related songs (Deezer's free API, no key) ---
const normName = (t) => String(t || "").toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "")
  .replace(/\b(official|vevo|music|topic|channel|tv)\b/g, " ").replace(/[^\p{L}\p{N}]+/gu, " ").trim();
const chanMatches = (q, title) => { const a = normName(q), b = normName(title); return !!a && !!b && (a.includes(b) || (a.length >= 3 && b.includes(a))); };
const chCache = new Map();
const cached = (k, ttl) => { const h = chCache.get(k); return h && Date.now() - h.t < ttl ? h.v : null; };
const keep = (k, v) => { chCache.set(k, { t: Date.now(), v }); if (chCache.size > 300) chCache.delete(chCache.keys().next().value); return v; };
function ytGate(req, res, cost = 1) {                          // same per-IP limit and guest daily budget as the video search
  const now = Date.now(), recent = (ytHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 30) { res.status(429).json({ error: "Too many searches. Wait a minute." }); return false; }
  recent.push(now); ytHits.set(req.ip, recent);
  return budget(req, res, cost);
}
async function ytApi(path, params) {
  const u = new URL("https://www.googleapis.com/youtube/v3/" + path);
  Object.entries({ ...params, key: process.env.YOUTUBE_API_KEY }).forEach(([k, v]) => u.searchParams.set(k, v));
  const r = await fetch(u, { signal: AbortSignal.timeout(8000) }), d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const why = d.error && d.error.errors && d.error.errors[0] && d.error.errors[0].reason;
    const e = new Error(why === "quotaExceeded" ? "Today's free YouTube search quota is used up. It resets daily." : "YouTube search failed (" + (why || r.status) + ").");
    e.status = why === "quotaExceeded" ? 429 : 502; throw e;
  }
  return d;
}
app.get("/api/yt-channel", wrap(async (req, res) => {
  if (!process.env.YOUTUBE_API_KEY) return res.json({ channel: null });
  const q = String(req.query.q || "").trim().slice(0, 80);
  if (q.length < 2 || q.split(/\s+/).length > 6) return res.json({ channel: null });
  const k = "c:" + q.toLowerCase(), hit = cached(k, 6 * 3600000);
  if (hit) return res.json(hit);
  if (!ytGate(req, res, 1)) return;
  try {
    const d = await ytApi("search", { part: "snippet", type: "channel", maxResults: "3", q });
    const c = (d.items || []).find((i) => i.id && i.id.channelId && chanMatches(q, i.snippet.channelTitle || i.snippet.title));
    res.json(keep(k, { channel: c ? { id: c.id.channelId, title: unent(c.snippet.channelTitle || c.snippet.title),
      thumb: (c.snippet.thumbnails.medium || c.snippet.thumbnails.default || {}).url || "" } : null }));
  } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
}));
// YouTube artists (channels) and playlists for the search page
app.get("/api/yt-find", wrap(async (req, res) => {
  if (!process.env.YOUTUBE_API_KEY) return res.status(501).json({ error: "YouTube search is not set up yet.", setup: true });
  const type = req.query.type === "playlist" ? "playlist" : "channel", q = String(req.query.q || "").trim().slice(0, 100);
  if (q.length < 2) return res.json([]);
  const k = "f" + type[0] + ":" + q.toLowerCase(), hit = cached(k, 6 * 3600000);
  if (hit) return res.json(hit);
  if (!ytGate(req, res, 1)) return;
  try {
    const d = await ytApi("search", { part: "snippet", type, maxResults: "8", q });
    const th = (i) => (i.snippet.thumbnails.medium || i.snippet.thumbnails.default || {}).url || "";
    res.json(keep(k, (d.items || []).map((i) => type === "channel"
      ? (i.id && i.id.channelId ? { id: i.id.channelId, title: unent(i.snippet.channelTitle || i.snippet.title), thumb: th(i) } : null)
      : (i.id && i.id.playlistId ? { id: i.id.playlistId, title: unent(i.snippet.title), channel: unent(i.snippet.channelTitle), thumb: th(i) } : null)).filter(Boolean)));
  } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
}));
app.get("/api/yt-playlist/:id", wrap(async (req, res) => {
  if (!process.env.YOUTUBE_API_KEY) return res.status(501).json({ error: "YouTube search is not set up yet.", setup: true });
  const k = "pl:" + req.params.id, hit = cached(k, 6 * 3600000);
  if (hit) return res.json(hit);
  if (!ytGate(req, res, 1)) return;
  try {
    const d = await ytApi("playlistItems", { part: "snippet", playlistId: req.params.id, maxResults: "50" });
    res.json(keep(k, (d.items || []).filter((i) => i.snippet && i.snippet.resourceId && i.snippet.resourceId.videoId && !/^(private|deleted) video$/i.test(i.snippet.title || "")).map((i) => ({
      id: i.snippet.resourceId.videoId, title: unent(i.snippet.title), channel: unent(i.snippet.videoOwnerChannelTitle || i.snippet.channelTitle || "").replace(/ - Topic$/, ""),
      thumb: (i.snippet.thumbnails && (i.snippet.thumbnails.medium || i.snippet.thumbnails.default) || {}).url || `https://i.ytimg.com/vi/${i.snippet.resourceId.videoId}/mqdefault.jpg`,
    }))));
  } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
}));
app.get("/api/yt-channel/:id/songs", wrap(async (req, res) => {
  if (!process.env.YOUTUBE_API_KEY) return res.status(501).json({ error: "YouTube search is not set up yet." });
  const k = "s:" + req.params.id, hit = cached(k, 24 * 3600000);
  if (hit) return res.json(hit);
  if (!ytGate(req, res, 1)) return;
  try {
    const d = await ytApi("search", { part: "snippet", type: "video", channelId: req.params.id, order: "viewCount", maxResults: "20", videoEmbeddable: "true" });
    res.json(keep(k, (d.items || []).filter((i) => i.id && i.id.videoId).map((i) => ({
      id: i.id.videoId, title: unent(i.snippet.title), channel: unent(i.snippet.channelTitle),
      thumb: (i.snippet.thumbnails.medium || i.snippet.thumbnails.default || {}).url || `https://i.ytimg.com/vi/${i.id.videoId}/mqdefault.jpg`,
    }))));
  } catch (e) { res.status(e.status || 502).json({ error: e.message }); }
}));
app.get("/api/related", wrap(async (req, res) => {
  const name = String(req.query.artist || "").trim().slice(0, 80);
  if (name.length < 2) return res.json([]);
  const k = "r:" + name.toLowerCase(), hit = cached(k, 24 * 3600000);
  if (hit) return res.json(hit);
  const now = Date.now(), recent = (ytHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 30) return res.status(429).json({ error: "Too many searches. Wait a minute." });
  recent.push(now); ytHits.set(req.ip, recent);
  const dz = async (p) => { const r = await fetch("https://api.deezer.com/" + p, { signal: AbortSignal.timeout(6000) }); return r.json(); };
  try {
    const a = ((await dz("search/artist?limit=3&q=" + encodeURIComponent(name))).data || []).find((x) => chanMatches(name, x.name) || chanMatches(x.name, name));
    if (!a) return res.json(keep(k, []));
    const rel = ((await dz(`artist/${a.id}/related?limit=8`)).data || []).slice(0, 8);
    const tops = await Promise.all(rel.map(async (r) => ((await dz(`artist/${r.id}/top?limit=3`).catch(() => ({}))).data || [])
      .map((t) => ({ title: String(t.title_short || t.title || "").slice(0, 120), artist: r.name, cover: (t.album && t.album.cover_medium) || r.picture_medium || "" }))));
    const out = [];                                            // one song per related artist first, then the rest, so it stays varied
    for (let i = 0; i < 3; i++) tops.forEach((t) => { if (t[i] && t[i].title) out.push(t[i]); });
    res.json(keep(k, out.slice(0, 18)));
  } catch { res.status(502).json({ error: "Couldn't load related songs right now." }); }
}));

// Suggestions for the queue drawer: today's top hits, or an artist's own top songs (Deezer, free, no key)
app.get("/api/hits", wrap(async (req, res) => {
  const type = req.query.type === "artist" ? "artist" : "top", name = String(req.query.artist || "").trim().slice(0, 80);
  if (type === "artist" && name.length < 2) return res.json([]);
  const k = "h:" + type + ":" + (type === "artist" ? name.toLowerCase() : ""), hit = cached(k, type === "top" ? 6 * 3600000 : 24 * 3600000);
  if (hit) return res.json(hit);
  const now = Date.now(), recent = (ytHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 30) return res.status(429).json({ error: "Too many searches. Wait a minute." });
  recent.push(now); ytHits.set(req.ip, recent);
  const dz = async (p) => { const r = await fetch("https://api.deezer.com/" + p, { signal: AbortSignal.timeout(6000) }); return r.json(); };
  const pick = (t, who) => ({ title: String(t.title_short || t.title || "").slice(0, 120), artist: String(who || (t.artist && t.artist.name) || "").slice(0, 80), cover: (t.album && t.album.cover_medium) || "" });
  try {
    let out;
    if (type === "top") out = ((await dz("chart/0/tracks?limit=30")).data || []).map((t) => pick(t));
    else {
      const a = ((await dz("search/artist?limit=3&q=" + encodeURIComponent(name))).data || []).find((x) => chanMatches(name, x.name) || chanMatches(x.name, name));
      out = a ? ((await dz(`artist/${a.id}/top?limit=20`)).data || []).map((t) => pick(t, a.name)) : [];
    }
    res.json(keep(k, out.filter((t) => t.title && t.artist)));
  } catch { res.status(502).json({ error: "Couldn't load suggestions right now." }); }
}));

// Read chords + lyrics out of screenshots of a chord sheet (admin only). The page lines the result up with the song's own lyric timing.
const SHEET_PROMPT = `You read screenshots of guitar chord sheets (lyrics with chord names written above the words).
Return ONLY JSON: {"key": "" or the key if the sheet states one (like "Am"), "lines": [{"text": "...", "chords": [{"name": "Am", "word": 0}]}]}
Rules:
- One entry per lyric line, top to bottom, across all images in the order given. "text" is the lyric line only, without the chords.
- "word" is the zero-based index of the lyric word the chord is written above. If a chord sits between two words, use the word after it. If it is past the last word, use the last word.
- A line of only chords (intro, instrumental, interlude, e.g. "Intro: C G Am F") has "text": "" and its chords in playing order, each with "word": 0.
- Copy chord names exactly as written (Am7, F#m, Cadd9, D/F#, Bbmaj7). Do not invent or fix chords.
- Skip section labels like [Chorus] or Verse 2, capo notes, tab, chord diagrams, ads, buttons and page chrome.
- If a section is marked as repeated (x2) just return it once.`;
const TAB_PROMPT = `You read screenshots of guitar tablature. Copy the tab exactly as plain text, keeping every 6-line block (strings e, B, G, D, A, E from top to bottom), the bar lines "|" and all fret numbers and symbols (h p b r / \\ ~ x) in their original column positions. Start each line with its string letter, like e|--0--1--|. Skip lyrics, chord names, headings and anything that is not tab. Leave a blank line between blocks. Output only the tab text, nothing else.`;
app.post("/api/tabsheet/read", wrap(async (req, res) => {
  const imgs = Array.isArray(req.body && req.body.images) ? req.body.images.slice(0, 4) : [];
  if (!imgs.length || !imgs.every((u) => typeof u === "string" && /^data:image\/(jpeg|png|webp);base64,/.test(u)))
    return res.status(400).json({ error: "Send up to 4 screenshots (JPG, PNG or WebP)." });
  try {
    const r = await openai.chat.completions.create({
      model: process.env.VISION_MODEL || "gpt-4o", temperature: 0, max_tokens: 4096,
      messages: [{ role: "system", content: TAB_PROMPT },
        { role: "user", content: [{ type: "text", text: "Here are the screenshots of the tab." }, ...imgs.map((u) => ({ type: "image_url", image_url: { url: u, detail: "high" } }))] }],
    });
    res.json({ text: String(r.choices[0].message.content || "").replace(/```[a-z]*/g, "").slice(0, 30000) });
  } catch (e) {
    console.error("tabsheet:", e && e.message);
    res.status(502).json({ error: "I couldn't read those screenshots right now. Check the OpenAI key and spending limit, then try again." });
  }
}));
app.post("/api/chordsheet/read", wrap(async (req, res) => {
  const imgs = Array.isArray(req.body && req.body.images) ? req.body.images.slice(0, 4) : [];
  if (!imgs.length || !imgs.every((u) => typeof u === "string" && /^data:image\/(jpeg|png|webp);base64,/.test(u)))
    return res.status(400).json({ error: "Send up to 4 screenshots (JPG, PNG or WebP)." });
  let out;
  try {
    const r = await openai.chat.completions.create({
      model: process.env.VISION_MODEL || "gpt-4o", temperature: 0, max_tokens: 4096, response_format: { type: "json_object" },
      messages: [{ role: "system", content: SHEET_PROMPT },
        { role: "user", content: [{ type: "text", text: "Here are the screenshots of the chord sheet." }, ...imgs.map((u) => ({ type: "image_url", image_url: { url: u, detail: "high" } }))] }],
    });
    out = JSON.parse(r.choices[0].message.content || "{}");
  } catch (e) {
    console.error("chordsheet:", e && e.message);
    return res.status(502).json({ error: "I couldn't read those screenshots right now. Check the OpenAI key and spending limit, then try again." });
  }
  const lines = (Array.isArray(out.lines) ? out.lines : []).slice(0, 400).map((l) => ({
    text: String((l && l.text) || "").slice(0, 300),
    chords: (Array.isArray(l && l.chords) ? l.chords : []).slice(0, 24).map((c) => ({ name: String((c && c.name) || "").slice(0, 14), word: Math.max(0, Math.min(80, parseInt(c && c.word, 10) || 0)) })).filter((c) => c.name),
  })).filter((l) => l.text.trim() || l.chords.length);
  res.json({ lines, key: String(out.key || "").slice(0, 4) });
}));

// YouTube thumbnails through our own origin, so the page can read their colours (the browser blocks that on a foreign image)
app.get("/api/thumb/:vid", wrap(async (req, res) => {
  const vid = req.params.vid;
  if (!/^[\w-]{11}$/.test(vid)) return res.status(404).end();
  const r = await fetch(`https://i.ytimg.com/vi/${vid}/mqdefault.jpg`, { signal: AbortSignal.timeout(8000) }).catch(() => null);
  if (!r || !r.ok) return res.status(404).end();
  res.set({ "Content-Type": "image/jpeg", "Cache-Control": "public, max-age=604800" }).send(Buffer.from(await r.arrayBuffer()));
}));

app.put("/api/chords/:id", validId, wrap(async (req, res) => {
  const s = await store.get(req.params.id);
  if (!s || s.yt) return res.status(404).json({ error: "Not found." });
  const b = req.body || {};
  const prevC = (await store.getChords(req.params.id).catch(() => null)) || {};
  const rowOk = /^[-\dhpbrxs\/\\~()<>.^*=\s]{0,160}$/;
  let sheetTab = prevC.sheetTab || null;                  // the player's own pasted tab (kept when chords are redone)
  if (b.sheetTab === null) sheetTab = null;
  else if (b.sheetTab && Array.isArray(b.sheetTab.b)) {
    const bars = b.sheetTab.b.slice(0, 500).filter((x) => Array.isArray(x) && Array.isArray(x[1]) && x[1].length === 6 && x[1].every((r) => typeof r === "string" && rowOk.test(r)))
      .map((x) => [Number.isFinite(+x[0]) && +x[0] >= 0 ? Math.round(+x[0] * 100) / 100 : -1, x[1]]);
    sheetTab = bars.length ? { v: 1, b: bars } : null;
  }
  const keepSheet = sheetTab ? { sheetTab } : {};
  if (b.clear === true) { await store.putChords(req.params.id, { v: 1, chords: [], key: "", ...keepSheet }); return res.json({ ok: true }); }
  const arr = Array.isArray(b.chords) ? b.chords.slice(0, 4000) : null;
  if (!arr) return res.status(400).json({ error: "Bad chords." });
  const chords = arr.filter((c) => Array.isArray(c) && Number.isFinite(+c[0]) && Number.isFinite(+c[1]) && CHORD_RE.test(String(c[2])))
    .map((c) => [Math.round(c[0] * 100) / 100, Math.round(c[1] * 100) / 100, String(c[2])]);
  const r2 = (x) => Math.round(x * 100) / 100, ok = (x) => Number.isFinite(+x);
  let tab = null;                                      // plucking / fingerstyle analysis: [start,end,"p"|"s"] sections and [time,midi] single notes
  if (b.tab && Array.isArray(b.tab.s) && Array.isArray(b.tab.n)) {
    tab = { v: 1,
      s: b.tab.s.slice(0, 4000).filter((x) => Array.isArray(x) && ok(x[0]) && ok(x[1]) && (x[2] === "p" || x[2] === "s")).map((x) => [r2(+x[0]), r2(+x[1]), x[2]]),
      n: b.tab.n.slice(0, 12000).filter((x) => Array.isArray(x) && ok(x[0]) && ok(x[1]) && +x[1] >= 28 && +x[1] <= 96).map((x) => [r2(+x[0]), Math.round(+x[1])]) };
  }
  await store.putChords(req.params.id, { v: 1, chords, key: String(b.key || "").slice(0, 4), created: Date.now(), src: b.src === "sheet" ? "sheet" : "auto", ...(tab ? { tab } : {}), ...keepSheet });
  res.json({ ok: true, count: chords.length });
}));

app.put("/api/library/:id", validId, wrap(async (req, res) => {
  const st = S(req);
  if (!(await st.get(req.params.id))) return res.status(404).json({ error: "Not found." });
  const b = req.body || {}, patch = {};
  if (Array.isArray(b.lines)) patch.lines = b.lines.map((l) => ({
    start: +l.start, end: +l.end, text: String(l.text),
    ...(Array.isArray(l.words) ? { words: l.words } : {}),
  }));
  if (typeof b.title === "string" && b.title.trim()) patch.title = b.title.trim().slice(0, 200);
  if (typeof b.artist === "string") patch.artist = b.artist.trim().slice(0, 200);
  if (typeof b.demo === "boolean") patch.demo = b.demo;
  if (!Object.keys(patch).length) return res.status(400).json({ error: "Nothing to update." });
  await st.patch(req.params.id, patch);
  res.json({ ok: true, partial: !!st.legacy && ("artist" in patch || "demo" in patch) });   // partial = the new columns are missing
}));

app.delete("/api/library", wrap(async (req, res) => {      // clear the whole library
  const st = S(req), list = await st.list();
  const ids = req.body && Array.isArray(req.body.ids) ? new Set(req.body.ids.map(String)) : null;   // no ids = everything
  let n = 0;
  for (const x of list) {
    if (ids && !ids.has(String(x.id))) continue;
    const full = await st.get(x.id); if (full) { await st.remove(full); n++; }
  }
  res.json({ ok: true, removed: n });
}));

app.delete("/api/library/:id", validId, wrap(async (req, res) => {
  const st = S(req), s = await st.get(req.params.id);
  if (s) await st.remove(s);
  res.json({ ok: true });
}));


// --- YouTube links: lyrics from LRCLIB (or pasted by you), played with the official embedded player
const YT_ID = /^[\w-]{11}$/;
function ytId(u) {
  try {
    const x = new URL(String(u).trim().startsWith("http") ? String(u).trim() : "https://" + String(u).trim());
    const h = x.hostname.replace(/^(www|m|music)\./, "");
    let id = "";
    if (h === "youtu.be") id = x.pathname.slice(1).split("/")[0];
    else if (h === "youtube.com" || h === "youtube-nocookie.com")
      id = x.searchParams.get("v") || (x.pathname.match(/^\/(?:shorts|embed|live|v)\/([\w-]{11})/) || [])[1] || "";
    return YT_ID.test(id) ? id : "";
  } catch { return ""; }
}
function cleanYt(raw, author) {
  const t = String(raw).replace(/\s*[\(\[【][^\)\]】]*(official|lyrics?|audio|video|mv|m\/v|hd|hq|4k|visuali[sz]er|remaster(ed)?|live)[^\)\]】]*[\)\]】]/gi, "")
    .replace(/\s*\|.*$/, "").replace(/\s{2,}/g, " ").trim();
  const m = t.match(/^(.+?)\s+[-–—]\s+(.+)$/);
  const by = String(author || "").replace(/\s*(-\s*Topic|VEVO|Official)$/i, "").trim();
  return m ? { artist: m[1].trim(), title: m[2].trim() } : { artist: by, title: t };
}
async function lrclibAny(artist, title, secs) {
  const base = (p) => fetch("https://lrclib.net/api/search?" + new URLSearchParams(p), {
    headers: { "User-Agent": "Lyricode/1.0 (https://github.com/wadegonzales/lyric-sync)" }, signal: AbortSignal.timeout(8000) })
    .then((r) => (r.ok ? r.json() : [])).catch(() => []);
  const bare = title.replace(/\s*[\(\[]?\s*(ft\.?|feat\.?|featuring)\s[^\)\]]*[\)\]]?/i, "").trim();
  const tries = [{ track_name: title, ...(artist ? { artist_name: artist } : {}) }, { q: `${artist} ${bare}`.trim() }, { track_name: bare }];
  for (const p of tries) {
    const all = (await base(p)).filter((x) => x.syncedLyrics);
    const hit = secs > 0 ? all.sort((x, y) => Math.abs((x.duration || 0) - secs) - Math.abs((y.duration || 0) - secs))[0] : all[0];
    if (hit) { const l = parseLrc(hit.syncedLyrics, hit.duration); if (l) return l; }
  }
  return null;
}
// Captions that the uploader or community wrote (not YouTube's auto-generated ones, which are too error-prone for lyrics)
async function ytCaptions(vid) {
  const UA = { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124 Safari/537.36", "Accept-Language": "en-US,en;q=0.9", Cookie: "CONSENT=YES+1" };
  const page = await fetch("https://www.youtube.com/watch?v=" + vid + "&hl=en", { headers: UA, signal: AbortSignal.timeout(9000) }).then((r) => (r.ok ? r.text() : ""));
  const m = page.match(/"captionTracks":(\[.*?\])(?=,"audioTracks"|,"translationLanguages"|,"defaultAudioTrackIndex")/);
  if (!m) return null;
  let tracks; try { tracks = JSON.parse(m[1]); } catch { return null; }
  const manual = tracks.filter((t) => t.kind !== "asr" && t.baseUrl);
  if (!manual.length) return null;
  const pick = manual.find((t) => /^en/i.test(t.languageCode)) || manual[0];
  const u = new URL(pick.baseUrl.replace(/\\u0026/g, "&")); u.searchParams.set("fmt", "json3");
  if (!/(^|\.)youtube\.com$/.test(u.hostname)) return null;
  const j = await fetch(u, { headers: UA, signal: AbortSignal.timeout(9000) }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  if (!j || !Array.isArray(j.events)) return null;
  const lines = [];
  for (const e of j.events) {
    if (!e.segs || e.tStartMs == null) continue;
    const text = e.segs.map((s) => s.utf8 || "").join("").replace(/\s+/g, " ").trim();
    if (!text || /^[\[\(♪♫\s]*(music|instrumental|applause|laughter|silence)?[\]\)♪♫\s]*$/i.test(text)) continue;
    const start = e.tStartMs / 1000, end = start + (e.dDurationMs || 2500) / 1000;
    if (lines.length && lines[lines.length - 1].text === text && start - lines[lines.length - 1].end < 0.5) { lines[lines.length - 1].end = end; continue; }
    lines.push({ start, end, text: text.slice(0, 300) });
  }
  for (let i = 0; i < lines.length - 1; i++) if (lines[i].end > lines[i + 1].start) lines[i].end = lines[i + 1].start;
  return lines.length >= 6 ? { lines: lines.slice(0, 400), lang: pick.languageCode || "" } : null;   // fewer than 6 lines is likely subtitles, not a song
}
const guestHits = new Map();
app.post("/api/youtube", wrap(async (req, res) => {
  const admin = keyOk(req), mine = !admin && !!req.usr, st = S(req), canSave = admin || mine;
  if (!canSave) {                                               // guests: lyrics lookup only, 60 songs per 10 minutes per person
    const now = Date.now(), recent = (guestHits.get(req.ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
    if (recent.length >= 60) return res.status(429).json({ error: "Slow down a little. Try again in a few minutes." });
    recent.push(now); guestHits.set(req.ip, recent);
  }
  const b = req.body || {}, vid = ytId(b.url);
  if (!vid) return res.status(400).json({ error: "That does not look like a YouTube link." });
  const id = crypto.createHash("sha256").update("yt:" + vid).digest("hex").slice(0, 16);
  const cached = await st.get(id);
  if (cached) return res.json({ ...cached, saved: canSave, cached: true });

  let info;
  try {
    const r = await fetch("https://www.youtube.com/oembed?format=json&url=" + encodeURIComponent("https://www.youtube.com/watch?v=" + vid), { signal: AbortSignal.timeout(8000) });
    if (!r.ok) return res.status(400).json({ error: "YouTube would not share that video (it may be private, removed or age-restricted)." });
    info = await r.json();
  } catch { return res.status(502).json({ error: "Could not reach YouTube just now. Try again." }); }
  const g = cleanYt(info.title || "", info.author_name || "");
  const artist = String(b.artist || g.artist).trim().slice(0, 200), title = String(b.title || g.title).trim().slice(0, 200) || "YouTube video";

  let lines = null, source = "";
  if (Array.isArray(b.lines)) {                                 // lyrics you pasted yourself
    lines = b.lines.slice(0, 400).map((l) => ({ start: +l.start || 0, end: +l.end || 0, text: String(l.text || "").trim().slice(0, 300) })).filter((l) => l.text);
    if (!lines.length) return res.status(400).json({ error: "No lyrics to save." });
    source = "manual";
  } else {
    try { lines = await lrclibAny(artist, title, +b.secs || 0); if (lines) source = "lrclib"; } catch (err) { console.error("LRCLIB lookup failed:", err.message); }
    if (!lines) {                                               // nothing online: try the video's own written captions
      try { const c = await ytCaptions(vid); if (c) { lines = c.lines; source = "captions"; } } catch (err) { console.error("Captions lookup failed:", err.message); }
    }
  }
  const cover = `https://i.ytimg.com/vi/${vid}/mqdefault.jpg`;
  if (!lines) return res.json({ needsLyrics: true, yt: vid, title, artist, cover });

  const song = { id, lines, language: "", created: Date.now(), title, artist, cover, source, demo: false, ext: "", yt: vid };
  let saved = false, saveError;
  if (canSave && b.save !== "0") {
    try {
      if ((await st.count()) >= capFor(req)) throw new Error(`Library is full (${capFor(req)} songs).`);
      await st.putMeta(song); saved = true;
    } catch (err) { console.error("Save failed:", err); saveError = err.message || String(err); }
  }
  res.json({ ...song, audio: "", saved, saveError });
}));


// --- Search YouTube from the search bar (needs a free YOUTUBE_API_KEY; the key never leaves the server)
const ytCache = new Map();
const ytHits = new Map();
let guestDay = "", guestN = 0;
const GUEST_DAILY = +process.env.GUEST_SEARCHES_PER_DAY || 60;
const unent = (t) => String(t).replace(/&(#x?[0-9a-f]+|amp|lt|gt|quot|apos);/gi, (m, e) => {
  const k = e.toLowerCase();
  if (k === "amp") return "&"; if (k === "lt") return "<"; if (k === "gt") return ">"; if (k === "quot") return '"'; if (k === "apos") return "'";
  const n = k[1] === "x" ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10);
  return Number.isFinite(n) ? String.fromCodePoint(n) : m;
});
// --- Spotify (search + links only; the sound always comes from YouTube). Needs SPOTIFY_ID and SPOTIFY_SECRET from a free developer app.
let spTok = { v: "", exp: 0 };
async function spToken() {
  if (spTok.v && Date.now() < spTok.exp - 30000) return spTok.v;
  const id = process.env.SPOTIFY_ID, sec = process.env.SPOTIFY_SECRET;
  if (!id || !sec) { const e = new Error("Spotify is not set up yet. Add SPOTIFY_ID and SPOTIFY_SECRET in Render."); e.status = 501; e.setup = true; throw e; }
  const r = await fetch("https://accounts.spotify.com/api/token", { method: "POST", signal: AbortSignal.timeout(8000),
    headers: { Authorization: "Basic " + Buffer.from(id + ":" + sec).toString("base64"), "Content-Type": "application/x-www-form-urlencoded" }, body: "grant_type=client_credentials" });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.access_token) { const e = new Error("Spotify refused the keys (" + (d.error_description || d.error || r.status) + "). Check SPOTIFY_ID and SPOTIFY_SECRET."); e.status = 502; throw e; }
  spTok = { v: d.access_token, exp: Date.now() + (d.expires_in || 3600) * 1000 };
  return spTok.v;
}
async function spApi(path) {
  const go = async () => fetch("https://api.spotify.com/v1" + path, { headers: { Authorization: "Bearer " + (await spToken()) }, signal: AbortSignal.timeout(9000) });
  let r = await go();
  if (r.status === 401) { spTok = { v: "", exp: 0 }; r = await go(); }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const e = new Error(r.status === 429 ? "Spotify says too many requests. Try again in a minute."
      : r.status === 404 || r.status === 403 ? "Spotify would not share that (private or Spotify-made playlists are blocked for apps)."
      : "Spotify request failed (" + r.status + ")."); e.status = r.status === 429 ? 429 : r.status === 404 || r.status === 403 ? 404 : 502; throw e;
  }
  return d;
}
const spTrack = (t, cover) => t && t.id ? ({
  id: t.id, title: t.name, artist: (t.artists || []).map((a) => a.name).join(", "), album: (t.album && t.album.name) || "",
  cover: cover || ((t.album && t.album.images && (t.album.images[1] || t.album.images[0])) || {}).url || "", ms: t.duration_ms || 0,
}) : null;
const spHits = new Map(), spCache = new Map();
const spGate = (req, res) => {
  const now = Date.now(), recent = (spHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 40) { res.status(429).json({ error: "Too many searches. Wait a minute." }); return false; }
  recent.push(now); spHits.set(req.ip, recent); return true;
};
const spFail = (res, e) => res.status(e.status || 502).json({ error: e.message || "Spotify failed.", ...(e.setup ? { setup: true } : {}) });
app.get("/api/spotify/config", (req, res) => res.json({ clientId: process.env.SPOTIFY_ID || "" }));
// synced lyrics for a Spotify track, found by its exact artist, title and length (the sound itself plays inside Spotify)
app.post("/api/spotify/song", wrap(async (req, res) => {
  if (!spGate(req, res)) return;
  const b = req.body || {}, title = String(b.title || "").trim().slice(0, 200), artist = String(b.artist || "").split(",")[0].trim().slice(0, 200), secs = Math.max(0, +b.secs || 0);
  if (!title) return res.status(400).json({ error: "Missing song title." });
  const key = "l:" + (artist + "|" + title + "|" + Math.round(secs)).toLowerCase(), hit = spCache.get(key);
  if (hit && Date.now() - hit.t < 6 * 3600000) return res.json(hit.v);
  let lines = null;
  try { lines = await lrclibAny(artist, title, secs); } catch (err) { console.error("LRCLIB lookup failed:", err.message); }
  const out = { lines: lines || null, source: lines ? "lrclib" : "" };
  if (lines) { spCache.set(key, { t: Date.now(), v: out }); if (spCache.size > 300) spCache.delete(spCache.keys().next().value); }
  res.json(out);
}));
// admin only: remember a Spotify song (title, cover and its synced lyrics) in your library. The sound still plays inside Spotify.
app.post("/api/spotify/save", wrap(async (req, res) => {
  const b = req.body || {}, tid = String(b.id || "");
  if (!/^[A-Za-z0-9]{22}$/.test(tid)) return res.status(400).json({ error: "Bad Spotify id." });
  const lines = Array.isArray(b.lines) ? b.lines.slice(0, 400).map((l) => ({ start: +l.start || 0, end: +l.end || 0, text: String(l.text || "").trim().slice(0, 300) })).filter((l) => l.text) : [];
  if (!lines.length) return res.status(400).json({ error: "No lyrics to save." });
  const id = crypto.createHash("sha256").update("sp:" + tid).digest("hex").slice(0, 16);
  const st = S(req);
  if (await st.get(id)) return res.json({ id, saved: true, exists: true });
  if ((await st.count()) >= capFor(req)) return res.status(400).json({ error: `Library is full (${capFor(req)} songs).` });
  const song = { id, lines, language: "", created: Date.now(), title: String(b.title || "Spotify song").slice(0, 200), artist: String(b.artist || "").slice(0, 200),
    cover: /^https:\/\//.test(b.cover || "") ? String(b.cover).slice(0, 400) : "", source: "lrclib", demo: false, ext: "", yt: "sp:" + tid };
  try { await st.putMeta(song); res.json({ id, saved: true }); } catch (err) { res.status(500).json({ error: err.message || "Could not save." }); }
}));
app.get("/api/spotify/search", wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 120);
  if (q.length < 2) return res.json([]);
  if (!process.env.SPOTIFY_ID || !process.env.SPOTIFY_SECRET) return res.status(501).json({ error: "Spotify is not set up yet.", setup: true });
  if (!spGate(req, res)) return;
  const k = "s:" + q.toLowerCase(), hit = spCache.get(k);
  if (hit && Date.now() - hit.t < 10 * 60000) return res.json(hit.v);
  try {
    const d = await spApi("/search?" + new URLSearchParams({ q, type: "track", limit: "8" }));
    const out = ((d.tracks && d.tracks.items) || []).map((t) => spTrack(t)).filter(Boolean);
    spCache.set(k, { t: Date.now(), v: out }); if (spCache.size > 300) spCache.delete(spCache.keys().next().value);
    res.json(out);
  } catch (e) { spFail(res, e); }
}));
// search with everything: songs, artists, albums, playlists
app.get("/api/spotify/find", wrap(async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 120), empty = { tracks: [], artists: [], albums: [], playlists: [] };
  if (q.length < 2) return res.json(empty);
  if (!process.env.SPOTIFY_ID || !process.env.SPOTIFY_SECRET) return res.status(501).json({ error: "Spotify is not set up yet.", setup: true });
  if (!spGate(req, res)) return;
  const k = "f:" + q.toLowerCase(), hit = spCache.get(k);
  if (hit && Date.now() - hit.t < 10 * 60000) return res.json(hit.v);
  const img = (a, i = 1) => ((a || [])[i] || (a || [])[0] || {}).url || "";
  try {
    let d;
    try { d = await spApi("/search?" + new URLSearchParams({ q, type: "track,artist,album,playlist", limit: "8" })); }
    catch (e0) {
      if (e0.status === 429 || e0.status === 501) throw e0;
      // the all-in-one search was refused: ask for each kind on its own and use whatever comes back
      const kinds = ["track", "artist", "album", "playlist"];
      const got = await Promise.allSettled(kinds.map((t) => spApi("/search?" + new URLSearchParams({ q, type: t, limit: "8" }))));
      if (got.every((x) => x.status === "rejected")) throw e0;
      d = {}; got.forEach((x) => { if (x.status === "fulfilled") Object.assign(d, x.value); });
    }
    const out = {
      tracks: ((d.tracks && d.tracks.items) || []).map((t) => spTrack(t)).filter(Boolean),
      artists: ((d.artists && d.artists.items) || []).filter(Boolean).map((a) => ({ id: a.id, name: a.name, cover: img(a.images), followers: (a.followers && a.followers.total) || 0 })),
      albums: ((d.albums && d.albums.items) || []).filter(Boolean).map((a) => ({ id: a.id, name: a.name, artist: (a.artists || []).map((x) => x.name).join(", "), cover: img(a.images), year: String(a.release_date || "").slice(0, 4), type: a.album_type || "album" })),
      playlists: ((d.playlists && d.playlists.items) || []).filter(Boolean).map((p) => ({ id: p.id, name: p.name, owner: (p.owner && p.owner.display_name) || "", cover: img(p.images) })),
    };
    spCache.set(k, { t: Date.now(), v: out }); if (spCache.size > 300) spCache.delete(spCache.keys().next().value);
    res.json(out);
  } catch (e) { spFail(res, e); }
}));
// an artist's songs (found by search) and releases
app.get("/api/spotify/artist", wrap(async (req, res) => {
  const id = String(req.query.id || ""), name = String(req.query.name || "").trim().slice(0, 100);
  if (!/^[A-Za-z0-9]{22}$/.test(id) || !name) return res.status(400).json({ error: "Bad artist." });
  if (!process.env.SPOTIFY_ID || !process.env.SPOTIFY_SECRET) return res.status(501).json({ error: "Spotify is not set up yet.", setup: true });
  if (!spGate(req, res)) return;
  const k = "a:" + id, hit = spCache.get(k);
  if (hit && Date.now() - hit.t < 30 * 60000) return res.json(hit.v);
  const img = (a) => ((a || [])[1] || (a || [])[0] || {}).url || "";
  try {
    const [tr, al] = await Promise.all([
      spApi("/search?" + new URLSearchParams({ q: 'artist:"' + name.replace(/"/g, "") + '"', type: "track", limit: "10" })).catch(() => ({})),
      spApi("/artists/" + id + "/albums?" + new URLSearchParams({ include_groups: "album,single", limit: "10" })).catch(() => ({})),
    ]);
    const tracks = ((tr.tracks && tr.tracks.items) || []).filter((t) => (t.artists || []).some((a) => a.id === id)).map((t) => spTrack(t)).filter(Boolean);
    const albums = ((al && al.items) || []).map((a) => ({ id: a.id, name: a.name, artist: (a.artists || []).map((x) => x.name).join(", "), cover: img(a.images), year: String(a.release_date || "").slice(0, 4), type: a.album_type || "album" }));
    const out = { name, tracks, albums };
    spCache.set(k, { t: Date.now(), v: out }); if (spCache.size > 300) spCache.delete(spCache.keys().next().value);
    res.json(out);
  } catch (e) { spFail(res, e); }
}));
app.get("/api/spotify/link", wrap(async (req, res) => {
  const raw = String(req.query.url || "").trim().slice(0, 300);
  const m = raw.match(/open\.spotify\.com\/(?:intl-[a-z]+\/)?(track|album|playlist)\/([A-Za-z0-9]{22})/) || raw.match(/^spotify:(track|album|playlist):([A-Za-z0-9]{22})$/);
  if (!m) return res.status(400).json({ error: "That does not look like a Spotify song, album or playlist link." });
  if (!process.env.SPOTIFY_ID || !process.env.SPOTIFY_SECRET) return res.status(501).json({ error: "Spotify is not set up yet.", setup: true });
  if (!spGate(req, res)) return;
  const [, kind, id] = m;
  try {
    if (kind === "track") { const t = spTrack(await spApi("/tracks/" + id)); return res.json({ kind, name: t ? t.title : "", tracks: t ? [t] : [] }); }
    if (kind === "album") {
      const a = await spApi("/albums/" + id), cover = ((a.images || [])[1] || (a.images || [])[0] || {}).url || "";
      const tracks = ((a.tracks && a.tracks.items) || []).map((t) => spTrack({ ...t, album: a }, cover)).filter(Boolean);
      return res.json({ kind, name: a.name, tracks: tracks.slice(0, 100) });
    }
    const pl = await spApi("/playlists/" + id);
    const arr = (pl.items && pl.items.items) || (pl.tracks && pl.tracks.items) || [];
    const tracks = arr.map((i) => spTrack(i && (i.item || i.track))).filter(Boolean);
    if (!tracks.length) return res.status(404).json({ error: "Spotify only shares the songs of playlists that belong to your own Spotify account. Log in with Spotify (the Spotify button) and open it from there." });
    return res.json({ kind, name: pl.name, tracks: tracks.slice(0, 100) });
  } catch (e) { spFail(res, e); }
}));
const isoSecs = (d) => { const m = String(d || "").match(/^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$/); return m ? (+m[1] || 0) * 3600 + (+m[2] || 0) * 60 + (+m[3] || 0) : 0; };
const BAD_VER = /\b(live|cover|remix|karaoke|instrumental|sped ?up|slowed|reverb|8d|nightcore|reaction|tutorial|lesson|mashup|acoustic|piano version)\b/i;
app.get("/api/spotify/match", wrap(async (req, res) => {
  if (!process.env.YOUTUBE_API_KEY) return res.status(501).json({ error: "YouTube search is not set up yet. Add YOUTUBE_API_KEY in Render.", setup: true });
  const title = String(req.query.title || "").trim().slice(0, 160), artist = String(req.query.artist || "").trim().slice(0, 160), secs = Math.max(0, +req.query.secs || 0), pref = req.query.pref === "audio" ? "audio" : "video";
  if (!title) return res.status(400).json({ error: "Missing song title." });
  const key = "m:" + pref + (artist + "|" + title + "|" + Math.round(secs)).toLowerCase(), hit = spCache.get(key);
  if (hit && Date.now() - hit.t < 6 * 3600000) return res.json(hit.v);
  if (!ytGate(req, res, 1)) return;
  try {
    const q = (artist.split(",")[0] + " " + title + (pref === "video" ? " official music video" : "")).trim();
    let items = (await ytApi("search", { part: "snippet", type: "video", maxResults: "6", videoEmbeddable: "true", videoCategoryId: "10", q })).items || [];
    if (!items.length) items = (await ytApi("search", { part: "snippet", type: "video", maxResults: "6", videoEmbeddable: "true", q })).items || [];
    items = items.filter((i) => i.id && i.id.videoId);
    if (!items.length) return res.status(404).json({ error: "Not found on YouTube." });
    const det = await ytApi("videos", { part: "contentDetails", id: items.map((i) => i.id.videoId).join(",") });
    const dur = new Map((det.items || []).map((v) => [v.id, isoSecs(v.contentDetails && v.contentDetails.duration)]));
    const a1 = normName(artist.split(",")[0]);
    const scored = items.map((i) => {
      const t = unent(i.snippet.title), ch = unent(i.snippet.channelTitle), d = dur.get(i.id.videoId) || 0;
      let sc = secs && d ? Math.min(90, Math.abs(d - secs)) : 25;
      if (BAD_VER.test(t + " " + ch) && !BAD_VER.test(title)) sc += 40;
      if (pref === "video") {                                   // the real music video, not the audio-only upload
        if (/official\s*(music\s*)?video|official\s*mv\b|\bm\/?v\b/i.test(t)) sc -= 14;
        if (/- topic$/i.test(ch)) sc += 8; else if (a1 && normName(ch).includes(a1)) sc -= 8;
        if (/\b(audio|lyrics?|visuali[sz]er)\b/i.test(t)) sc += 10;
      } else {
        if (/- topic$/i.test(ch)) sc -= 12; else if (a1 && normName(ch).includes(a1)) sc -= 8;
        if (/\blyrics?\b/i.test(t)) sc += 4;
      }
      return { sc, d, id: i.id.videoId, title: t, channel: ch, thumb: (i.snippet.thumbnails.medium || i.snippet.thumbnails.default || {}).url || `https://i.ytimg.com/vi/${i.id.videoId}/mqdefault.jpg` };
    }).sort((x, y) => x.sc - y.sc);
    const b = scored[0], out = { id: b.id, title: b.title, channel: b.channel, thumb: b.thumb, secs: b.d, delta: secs && b.d ? Math.round(b.d - secs) : null };
    spCache.set(key, { t: Date.now(), v: out });
    res.json(out);
  } catch (e) { res.status(e.status || 502).json({ error: e.message || "Could not match it on YouTube." }); }
}));
app.get("/api/yt-search", wrap(async (req, res) => {
  const key = process.env.YOUTUBE_API_KEY;
  if (!key) return res.status(501).json({ error: "YouTube search is not set up yet. Add YOUTUBE_API_KEY in Render.", setup: true });
  const q = String(req.query.q || "").trim().slice(0, 120);
  if (q.length < 2) return res.json([]);
  const now = Date.now(), recent = (ytHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (recent.length >= 20) return res.status(429).json({ error: "Too many searches. Wait a minute." });
  recent.push(now); ytHits.set(req.ip, recent);
  const hit = ytCache.get(q.toLowerCase());
  if (hit && now - hit.t < 6 * 3600000) return res.json(hit.v);       // searches are kept for 6 hours: each new one costs YouTube quota
  if (!budget(req, res)) return;                                // guests share a daily budget, accounts get their own, so nobody uses up your YouTube quota
  const ask = async (music, qq) => {
    const u = new URL("https://www.googleapis.com/youtube/v3/search");
    Object.entries({ part: "snippet", type: "video", maxResults: "8", videoEmbeddable: "true", q: qq || q, key, ...(music ? { videoCategoryId: "10" } : {}) })
      .forEach(([k, v]) => u.searchParams.set(k, v));
    const r = await fetch(u, { signal: AbortSignal.timeout(8000) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) {
      const why = d.error && d.error.errors && d.error.errors[0] && d.error.errors[0].reason;
      const e = new Error(why === "quotaExceeded" ? "Today's free YouTube search quota is used up. It resets daily." : "YouTube search failed (" + (why || r.status) + ").");
      e.status = why === "quotaExceeded" ? 429 : 502; throw e;
    }
    return (d.items || []).filter((i) => i.id && i.id.videoId).map((i) => ({
      id: i.id.videoId, title: unent(i.snippet.title), channel: unent(i.snippet.channelTitle),
      thumb: (i.snippet.thumbnails.medium || i.snippet.thumbnails.default || {}).url || `https://i.ytimg.com/vi/${i.id.videoId}/mqdefault.jpg`,
    }));
  };
  try {
    let out = await ask(true);
    if (!out.length) out = await ask(false);
    const isMv = (x) => /music\s*video|official\s*(video|mv)|\bm\/?v\b|\(official\)/i.test(x.title);
    if (out.length && !out.some(isMv) && !/music video/i.test(q)) {      // only audio uploads came back: also look for the real music video
      try {
        const mv = (await ask(true, q + " official music video")).filter(isMv);
        const seen = new Set(), merged = [];
        [...out.slice(0, 3), ...mv.slice(0, 4), ...out.slice(3), ...mv.slice(4)].forEach((x) => { if (!seen.has(x.id)) { seen.add(x.id); merged.push(x); } });
        out = merged.slice(0, 10);
      } catch {}
    }
    ytCache.set(q.toLowerCase(), { t: now, v: out });
    if (ytCache.size > 800) ytCache.delete(ytCache.keys().next().value);
    res.json(out);
  } catch (e) { res.status(e.status || 502).json({ error: e.message || "YouTube search failed." }); }
}));

// --- Transcribe: library first, then LRCLIB, then Whisper (skips every paid step if already saved)
app.post("/api/transcribe", rateLimit, upload.single("audio"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No audio file uploaded." });
  const tmp = req.file.path, b = req.body || {}, extra = [];
  try {
    const id = ID_RE.test(b.origHash || "") ? b.origHash : await hashFile(tmp);
    const cached = await store.get(id);
    if (cached) return res.json({ ...cached, saved: true, cached: true });

    const e = path.extname(req.file.originalname).toLowerCase();
    const title = String(b.title || path.parse(req.file.originalname).name).trim().slice(0, 200);
    const artist = String(b.artist || "").trim().slice(0, 200);
    let lines = null, source = "", language = "";
    const work = { file: tmp, name: req.file.originalname, size: req.file.size, kbps: 0 };   // what we keep and transcribe: the upload, or its small copy
    let compressed = false;
    if (req.file.size > WHISPER_MB * 1024 * 1024) {
      if (!FFMPEG) return res.status(501).json({ error: "NOFFMPEG" });
      const sm = await shrinkAudio(tmp);
      extra.push(sm.file); compressed = true;
      Object.assign(work, { file: sm.file, name: "song.mp3", size: fs.statSync(sm.file).size, kbps: sm.kbps });
    }

    if (b.lookup === "1") {
      try { lines = await lrclib(artist, title, +b.duration || 0); if (lines) source = "lrclib"; }
      catch (err) { console.error("LRCLIB lookup failed:", err.message); }
    }
    if (!lines) {
      const whisper = async (p, name, offset) => {
        const file = await toFile(fs.createReadStream(p), name);
        const result = await openai.audio.transcriptions.create({
          file, model: "whisper-1", response_format: "verbose_json", timestamp_granularities: ["segment", "word"],
          ...(b.language ? { language: String(b.language).slice(0, 5) } : {}),
          ...(artist || title ? { prompt: [artist, title].filter(Boolean).join(" - ") } : {}),
        });
        const words = result.words || [];
        let wi = 0;
        const ls = result.segments.map((s) => {
          const ws = [];
          while (wi < words.length && words[wi].start < s.end - 0.001) {
            ws.push({ w: words[wi].word.trim(), s: words[wi].start + offset, e: words[wi].end + offset });
            wi++;
          }
          return { start: s.start + offset, end: s.end + offset, text: s.text.trim(), words: ws };
        });
        return { ls, language: result.language };
      };
      if (work.size <= WHISPER_MB * 1024 * 1024) {
        const r = await whisper(work.file, work.name, 0);
        lines = r.ls; language = r.language;
      } else {                                                      // still too big for one Whisper call: transcribe in pieces and join them
        const { parts, seg } = await splitAudio(work.file, work.kbps);
        extra.push(...parts);
        lines = [];
        for (let i = 0; i < parts.length; i++) {
          const r = await whisper(parts[i], "part" + i + ".mp3", i * seg);
          lines.push(...r.ls); if (!language) language = r.language;
        }
      }
      source = "whisper";
    }

    const cover = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(b.cover || "") && b.cover.length < 60000 ? b.cover : "";
    const song = { id, lines, language, created: Date.now(), title, artist, cover, source, demo: false,
                   ext: compressed ? ".mp3" : ALLOWED_EXT.includes(e) ? e : ".mp3" };
    let saved = false, saveError;
    if (b.save === "1") {
      try {
        if ((await store.count()) >= MAX_SONGS) throw new Error(`Library is full (${MAX_SONGS} songs).`);
        await store.put(song, work.file);
        saved = true;
      } catch (err) {                                 // never throw away lyrics you already paid for
        console.error("Save failed:", err);
        saveError = err.message || String(err);
      }
    }
    res.json({ ...song, saved, saveError, compressed });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || "Transcription failed." });
  } finally {
    fs.unlink(tmp, () => {});
    for (const f of extra) fs.unlink(f, () => {});
  }
});

app.use((err, req, res, next) => {
  const tooBig = err.code === "LIMIT_FILE_SIZE";
  res.status(tooBig ? 413 : 400).json({ error: tooBig ? `File is over ${MAX_MB} MB.` : err.message });
});

if (useSb) console.log("Supabase key check:", JSON.stringify(keyInfo()));
// --- Extra music services. Each one switches on when its key is set on Render; without a key the feature hides itself.
//   LASTFM_KEY   similar songs (queue suggestions + autoplay when the queue runs out)
//   DEEPL_KEY    lyric translation (falls back to OpenAI when there is no DeepL key)
//   AUDD_TOKEN   "what's this song?" (listen through the mic)
//   SENTRY_LOADER  Sentry loader script URL for crash reports
//   Odesli (song.link) and iTunes artwork need no key.
const LASTFM_KEY = process.env.LASTFM_KEY || "", DEEPL_KEY = process.env.DEEPL_KEY || "", AUDD_TOKEN = process.env.AUDD_TOKEN || "";
const SENTRY_LOADER = /^https:\/\/js\.sentry-cdn\.com\/[\w]+\.min\.js$/.test(process.env.SENTRY_LOADER || "") ? process.env.SENTRY_LOADER : "";
const xCache = new Map();
const xGet = (k, ttl) => { const h = xCache.get(k); return h && Date.now() - h.t < ttl ? h.v : undefined; };
const xPut = (k, v) => { xCache.set(k, { t: Date.now(), v }); if (xCache.size > 1500) xCache.delete(xCache.keys().next().value); return v; };
const xHits = new Map();
function xLimit(req, res, max = 40) {                          // per-IP, per-minute guard for the outside services
  const now = Date.now(), r = (xHits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (r.length >= max) { res.status(429).json({ error: "Too many requests. Wait a minute." }); return false; }
  r.push(now); xHits.set(req.ip, r); if (xHits.size > 3000) xHits.clear(); return true;
}
const memberOnly = (req, res) => { if (keyOk(req) || req.usr) return true; res.status(403).json({ error: "Sign in to use this." }); return false; };
const cleanTitle = (t) => String(t || "").replace(/\s*[\(\[][^\)\]]*[\)\]]/g, "").replace(/\s*-\s*(official|lyrics?|audio|video|mv|hd|4k).*$/i, "").replace(/\s+(ft|feat)\.?\s.*$/i, "").trim().slice(0, 120);
const cleanArtist = (a) => String(a || "").replace(/\s*-\s*topic$/i, "").replace(/vevo$/i, "").trim().slice(0, 80);

app.get("/api/features", (req, res) => res.json({
  similar: !!LASTFM_KEY, translate: !!(DEEPL_KEY || process.env.OPENAI_API_KEY), recognize: !!AUDD_TOKEN, links: true, art: true, sentry: SENTRY_LOADER,
}));

// Similar songs from Last.fm (track.getSimilar, then the artist's similar artists as a fallback)
app.get("/api/similar", wrap(async (req, res) => {
  if (!LASTFM_KEY) return res.status(501).json({ error: "Similar songs aren't set up on this site." });
  const artist = cleanArtist(req.query.artist), title = cleanTitle(req.query.title);
  if (artist.length < 1 || title.length < 1) return res.json([]);
  const k = "sim:" + artist.toLowerCase() + "|" + title.toLowerCase(), hit = xGet(k, 24 * 3600000);
  if (hit) return res.json(hit);
  if (!xLimit(req, res)) return;
  const lf = async (q) => (await fetch("https://ws.audioscrobbler.com/2.0/?" + new URLSearchParams({ ...q, api_key: LASTFM_KEY, format: "json" }), {
    headers: { "User-Agent": "Lyricode/1.0" }, signal: AbortSignal.timeout(7000) })).json();
  try {
    let out = ((await lf({ method: "track.getsimilar", artist, track: title, autocorrect: "1", limit: "25" })).similartracks?.track || [])
      .map((t) => ({ title: String(t.name || "").slice(0, 120), artist: String(t.artist?.name || "").slice(0, 80) }));
    if (out.length < 5) {                                    // not enough listening data for this track: use similar artists' top songs
      const arts = ((await lf({ method: "artist.getsimilar", artist, autocorrect: "1", limit: "8" })).similarartists?.artist || []).slice(0, 8);
      const tops = await Promise.all(arts.map((a) => lf({ method: "artist.gettoptracks", artist: a.name, limit: "2" }).then((d) => d.toptracks?.track || []).catch(() => [])));
      tops.flat().forEach((t) => out.push({ title: String(t.name || "").slice(0, 120), artist: String(t.artist?.name || "").slice(0, 80) }));
    }
    const seen = new Set(), me = (artist + "|" + title).toLowerCase();
    out = out.filter((t) => { const key = (t.artist + "|" + t.title).toLowerCase(); if (!t.title || !t.artist || key === me || seen.has(key)) return false; seen.add(key); return true; }).slice(0, 20);
    res.json(xPut(k, out));
  } catch { res.status(502).json({ error: "Couldn't load similar songs right now." }); }
}));

// Cross-platform links (Odesli / song.link): one link that opens in Spotify, Apple Music, YouTube Music, Deezer, Tidal…
app.get("/api/links", wrap(async (req, res) => {
  const url = String(req.query.url || "");
  if (!/^https:\/\/(open\.spotify\.com\/track\/[A-Za-z0-9]{22}|www\.youtube\.com\/watch\?v=[\w-]{11}|music\.youtube\.com\/watch\?v=[\w-]{11})$/.test(url)) return res.status(400).json({ error: "Unsupported link." });
  const k = "ln:" + url, hit = xGet(k, 7 * 24 * 3600000);
  if (hit !== undefined) return hit ? res.json(hit) : res.status(404).json({ error: "No match on other apps." });
  if (!xLimit(req, res, 10)) return;
  try {
    const q = new URLSearchParams({ url, userCountry: "PH" }); if (process.env.ODESLI_KEY) q.set("key", process.env.ODESLI_KEY);
    const r = await fetch("https://api.song.link/v1-alpha.1/links?" + q, { signal: AbortSignal.timeout(8000) });
    if (r.status === 429) return res.status(429).json({ error: "Too many link lookups. Try again in a minute." });
    if (!r.ok) { xPut(k, null); return res.status(404).json({ error: "No match on other apps." }); }
    const d = await r.json(), names = { spotify: "Spotify", appleMusic: "Apple Music", youtubeMusic: "YouTube Music", youtube: "YouTube", deezer: "Deezer", tidal: "Tidal", amazonMusic: "Amazon Music", soundcloud: "SoundCloud" };
    const apps = Object.entries(d.linksByPlatform || {}).filter(([p]) => names[p]).map(([p, v]) => ({ name: names[p], url: String(v.url || "") })).filter((x) => /^https:\/\//.test(x.url));
    res.json(xPut(k, { page: /^https:\/\/song\.link\//.test(d.pageUrl || "") ? d.pageUrl : "", apps }));
  } catch { res.status(502).json({ error: "Couldn't reach song.link." }); }
}));

// Big album artwork from the iTunes Search API (free, no key): sharper covers for YouTube songs
app.get("/api/art", wrap(async (req, res) => {
  const artist = cleanArtist(req.query.artist), title = cleanTitle(req.query.title);
  if (!artist || !title) return res.json({ cover: "" });
  const k = "art:" + artist.toLowerCase() + "|" + title.toLowerCase(), hit = xGet(k, 7 * 24 * 3600000);
  if (hit !== undefined) return res.json({ cover: hit });
  if (!xLimit(req, res)) return;
  try {
    const r = await fetch("https://itunes.apple.com/search?" + new URLSearchParams({ term: artist + " " + title, media: "music", entity: "song", limit: "5" }), { signal: AbortSignal.timeout(6000) });
    const list = (await r.json()).results || [], norm = (x) => String(x || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
    const a = norm(artist), t = norm(title);
    const m = list.find((x) => { const xa = norm(x.artistName), xt = norm(x.trackName); return (xa.includes(a) || a.includes(xa)) && (xt.includes(t) || t.includes(xt)); });
    const cover = m && /^https:\/\/[\w.-]+\.mzstatic\.com\//.test(m.artworkUrl100 || "") ? m.artworkUrl100.replace(/\/\d+x\d+bb\./, "/1000x1000bb.") : "";
    res.json({ cover: xPut(k, cover) });
  } catch { res.json({ cover: "" }); }
}));

// Lyric translation: DeepL when DEEPL_KEY is set, otherwise OpenAI. Signed-in only; each song+language is translated once and kept.
const TR_LANGS = { "EN-US": "English", ES: "Spanish", JA: "Japanese", KO: "Korean", ZH: "Chinese (simplified)", ID: "Indonesian", FR: "French", DE: "German", "PT-BR": "Portuguese", IT: "Italian" };
const trDay = new Map();
app.post("/api/translate", wrap(async (req, res) => {
  if (!memberOnly(req, res)) return;
  const to = String((req.body || {}).to || ""), lines = (Array.isArray((req.body || {}).lines) ? req.body.lines : []).slice(0, 220).map((l) => String(l || "").slice(0, 300));
  if (!TR_LANGS[to]) return res.status(400).json({ error: "Pick a language." });
  if (!lines.some((l) => l.trim())) return res.json({ lines: [] });
  if (lines.join("\n").length > 12000) return res.status(413).json({ error: "These lyrics are too long to translate." });
  const k = "tr:" + to + ":" + crypto.createHash("sha1").update(lines.join("\n")).digest("hex"), hit = xGet(k, 30 * 24 * 3600000);
  if (hit) return res.json({ lines: hit });
  if (!keyOk(req)) {
    const d = req.usr.uid + new Date().toISOString().slice(0, 10), n = trDay.get(d) || 0;
    if (n >= 30) return res.status(429).json({ error: "That's all the translations for today." });
    trDay.set(d, n + 1); if (trDay.size > 3000) trDay.clear();
  }
  try {
    let out;
    if (DEEPL_KEY) {
      const host = DEEPL_KEY.endsWith(":fx") ? "https://api-free.deepl.com" : "https://api.deepl.com";
      const r = await fetch(host + "/v2/translate", { method: "POST", headers: { Authorization: "DeepL-Auth-Key " + DEEPL_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({ text: lines.map((l) => l || " "), target_lang: to }), signal: AbortSignal.timeout(20000) });
      if (r.status === 456) return res.status(429).json({ error: "The free translation allowance is used up for this month." });
      if (!r.ok) throw new Error("DeepL " + r.status);
      out = ((await r.json()).translations || []).map((t) => String(t.text || "").trim());
    } else {
      const r = await openai.chat.completions.create({ model: BOT_MODEL, max_completion_tokens: 6000, response_format: { type: "json_object" },
        messages: [{ role: "system", content: `Translate song lyrics into ${TR_LANGS[to]}. Keep the meaning and feeling; keep it singable but natural. Return JSON {"lines":[...]} with exactly one translated line per input line, in the same order. Empty input lines stay empty.` },
          { role: "user", content: JSON.stringify(lines) }] });
      out = (JSON.parse(r.choices[0].message.content || "{}").lines || []).map((x) => String(x || "").slice(0, 400));
    }
    if (out.length !== lines.length) throw new Error("line count " + out.length + "/" + lines.length);
    res.json({ lines: xPut(k, out) });
  } catch (e) { console.warn("translate:", e.message); res.status(502).json({ error: "Couldn't translate this song right now." }); }
}));

// "What's this song?": a few seconds from the mic, identified by AudD. Signed-in only (each lookup costs money).
const recUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 2 * 1024 * 1024 } });
const recDay = new Map();
app.post("/api/recognize", recUpload.single("audio"), wrap(async (req, res) => {
  if (!AUDD_TOKEN) return res.status(501).json({ error: "Song recognition isn't set up on this site." });
  if (!memberOnly(req, res)) return;
  if (!req.file || !req.file.buffer.length) return res.status(400).json({ error: "No sound was recorded." });
  if (!keyOk(req)) {
    const d = req.usr.uid + new Date().toISOString().slice(0, 10), n = recDay.get(d) || 0;
    if (n >= 20) return res.status(429).json({ error: "That's all the song lookups for today." });
    recDay.set(d, n + 1); if (recDay.size > 3000) recDay.clear();
  }
  try {
    const f = new FormData();
    f.append("api_token", AUDD_TOKEN); f.append("return", "spotify");
    f.append("file", new Blob([req.file.buffer], { type: req.file.mimetype || "audio/webm" }), "clip");
    const r = await fetch("https://api.audd.io/", { method: "POST", body: f, signal: AbortSignal.timeout(20000) });
    const d = await r.json();
    if (d.status !== "success") { console.warn("recognize:", d.error && d.error.error_message); return res.status(502).json({ error: "Couldn't identify the song right now." }); }
    if (!d.result) return res.json({ found: false });
    const x = d.result;
    res.json({ found: true, title: String(x.title || "").slice(0, 120), artist: String(x.artist || "").slice(0, 80),
      sp: /^[A-Za-z0-9]{22}$/.test(x.spotify?.id || "") ? x.spotify.id : "" });
  } catch (e) { console.warn("recognize:", e.message); res.status(502).json({ error: "Couldn't identify the song right now." }); }
}));

// --- Assistant: the little chat in the corner. Simple commands ("next", "play X") are handled in the browser for free;
// only free-form requests ("play something for a rainy night") come here. Admin and signed-in accounts only, with a daily limit.
const BOT_MODEL = process.env.ASSISTANT_MODEL || "gpt-5.6-luna";
const BOT_DAILY = +process.env.ASSISTANT_PER_DAY || 40;
const BOT_GUEST_DAILY = process.env.ASSISTANT_GUEST_PER_DAY != null ? +process.env.ASSISTANT_GUEST_PER_DAY || 0 : 8;   // guests (not signed in) get a few questions a day per connection; 0 turns it off
const botDay = new Map();
let botTotal = 0, botTotalDay = "", botEffortOk = true;
const botUsed = (uid) => botDay.get(uid + new Date().toISOString().slice(0, 10)) || 0;
const BOT_DO = new Set(["play", "queue", "list", "pick", "playlist", "library", "next", "prev", "pause", "resume", "volume", "shuffle", "theme", "style", "visual", "background", "lyrics"]);
const BOT_VALUES = {
  theme: ["cinematic", "album", "lite", "glass", "dark", "void", "light"],
  style: ["line", "type", "word", "karaoke"],
  visual: ["off", "aurora", "orb", "mist", "horizon", "veil", "thin", "hall", "classic", "polar", "fall", "wavy"],
  background: ["cover", "flow", "video", "none", "plain"],
  lyrics: ["show", "hide"],
  shuffle: ["on", "off"],
};
const BOT_PROMPT = `You are the assistant inside Lyricode, a music player that shows synced lyrics. Your name is Lyricode Bot.
Help the user play music and use the app, and also talk with them about anything else they ask.
Answer with ONE JSON object only:
{"reply": "<friendly reply, no markdown>", "actions": [ ... ]}
Keep music and app replies to 1-2 sentences. For other questions (general knowledge, school work, advice, jokes, small talk, coding, anything) answer them properly and helpfully in plain text, up to about 5 sentences, with no actions. Do not refuse just because a question is not about music. Still decline anything harmful or unsafe, politely.
Actions (0 to 6 of them, run in order):
- {"do":"play","q":"<artist - song>"}   play one specific song now
- {"do":"queue","q":"<artist - song>"}  add one specific song to the queue
- {"do":"pick","title":"<short heading>","songs":["Artist - Title", ...]}  offer 4 to 10 songs as a checklist the user ticks before anything plays. USE THIS for mood, genre, activity or "songs like X" requests instead of play+queue.
- {"do":"playlist","q":"<one of the user's playlist names>"}  play one of the user's own playlists (only names listed below)
- {"do":"library","value":"play|shuffle"}  play the user's saved library
- {"do":"list","q":"<artist name>"}  show a checklist of that artist's popular songs so the user can tick the ones they want (use this when they ask to see, list or choose songs by an artist; reply with a short line and no other actions)
- {"do":"next"} {"do":"prev"} {"do":"pause"} {"do":"resume"}
- {"do":"volume","value":0-100}
- {"do":"shuffle","value":"on|off"}
- {"do":"theme","value":"cinematic|album|lite|glass"}  (Midnight Cinema, Cover Glow, Featherlight, Liquid Glass)
- {"do":"style","value":"line|type|word|karaoke"}  (lyric style: Line by line, Fast typing, Word glow, Word synced)
- {"do":"visual","value":"off|aurora|orb|mist|horizon|veil|thin|hall|classic|polar|fall|wavy"}  (sound visual; classic = full-screen spectrum, hall = frequency hallway)
- {"do":"background","value":"cover|flow|video|none|plain"}  (flow = moving colours from the cover, plain = flat almost-black like Spotify)
- {"do":"lyrics","value":"show|hide"}
For a mood, genre, activity or "songs like X" request: choose real, well-known songs that fit and use "pick". Only use "play" when the user names a specific song or clearly says to just play something.
Always name songs as "Artist - Title". Never invent songs. If the user just chats or asks something unrelated, answer it and use no actions.
WHO MADE THIS: if asked who made, created, built, designed, developed or owns Lyricode, this site, this app, this system or you (the bot), answer that it was made by Harvey Wade Gonzales ("Wade", also known as LokiShikun), an IT graduate and designer from Cebu, Philippines. You can add one short detail from the section below.

ABOUT LYRICODE (use this to answer questions about the site; keep answers short):
- Lyricode was designed and built by Harvey Wade B. Gonzales ("Wade"), from Cebu, Philippines. He has a BS in Information Technology from Asian College of Technology (2026).
- His skills: graphic and multimedia design, UI/UX design, web development, programming, IT support and computer troubleshooting. He was part of the multimedia team of the College of Computer Studies at Asian College of Technology, doing graphic design, web development and UI/UX.
- His creative name is LokiShikun: Instagram @lokishikun, GitHub wadegonzales, portfolio on Behance: behance.net/gallery/251664297/Wade-Portfolio
- He is open to entry-level jobs (web development, UI/UX, multimedia, IT support), freelance work and collaborations.
- If someone finds a bug, has an idea, or wants to work with Wade, point them to Instagram @lokishikun or his Behance portfolio. Do not give out any phone number, email or home address.
- The look is his personal style: cinematic dark minimalism, with a terminal-style font.
- Built with: Node.js and Express, plain HTML/CSS/JavaScript (no framework), Supabase for storage, hosted on Render. Lyrics come from LRCLIB, YouTube captions, or OpenAI Whisper for uploaded songs. Music plays from YouTube or Spotify.
HOW TO USE IT:
- Play: search in the search bar (songs, artists, albums, playlists from Spotify and YouTube), paste a YouTube or Spotify link, or drop an audio file to have its lyrics transcribed.
- Spotify: press "Connect to Spotify". Playing inside the app needs Spotify Premium; without it the same song plays from YouTube.
- The orb at the top opens the menus. Right-click (or long-press) a song or playlist for options like play next, add to queue, add to playlist.
- Player: lyric styles (Line by line, Fast typing, Word glow, Word synced), themes, backgrounds (album cover, music video, none), sound visuals, queue, shuffle and repeat, mini player, recently played, playlists.
- Extras in the player: chords (C), guitar tabs, edit lyrics (E), tap to sync the timing, download the .lrc file, save a lyric card as an image, share a link and QR code.
- Keyboard: Space play/pause, J back 10 s, L forward 10 s, M mute, F fullscreen.
- Accounts: sign up free to get your own library, playlists, settings and Spotify login on every device. Guests can search and play, but nothing is saved.
- It can be installed like an app from the browser (Add to Home Screen on iPhone).
Never make up features that are not listed here; if unsure, say so.`;
app.post("/api/assistant", wrap(async (req, res) => {
  const admin = keyOk(req);
  if (!process.env.OPENAI_API_KEY) return res.status(501).json({ error: "The assistant isn't set up on this site." });
  if (!admin && !req.usr) {
    if (!BOT_GUEST_DAILY) return res.status(403).json({ error: "Sign in to chat with the assistant." });
    const k = "g" + req.ip + new Date().toISOString().slice(0, 10), n = botDay.get(k) || 0;
    if (n >= BOT_GUEST_DAILY) return res.status(429).json({ error: "That's all I can answer for guests today. Sign up free to keep chatting. Simple commands like “play Blinding Lights” or “next” still work." });
    botDay.set(k, n + 1); if (botDay.size > 3000) botDay.delete(botDay.keys().next().value);
  } else if (!admin) {
    const k = req.usr.uid + new Date().toISOString().slice(0, 10), n = botDay.get(k) || 0;
    if (n >= BOT_DAILY) return res.status(429).json({ error: "That's all the assistant can do for you today. Simple commands like “play Blinding Lights” or “next” still work." });
    botDay.set(k, n + 1); if (botDay.size > 3000) botDay.delete(botDay.keys().next().value);
  }
  const b = req.body || {}, msg = String(b.msg || "").slice(0, 500).trim();
  if (!msg) return res.status(400).json({ error: "Say something first." });
  const hist = (Array.isArray(b.hist) ? b.hist : []).slice(-8)
    .map((h) => ({ role: h && h.r === "bot" ? "assistant" : "user", content: String((h && h.t) || "").slice(0, 400) })).filter((h) => h.content);
  const now = b.now && b.now.title ? `Now playing: ${String(b.now.artist || "").slice(0, 80)} - ${String(b.now.title).slice(0, 120)}${b.now.paused ? " (paused)" : ""}.` : "Nothing is playing.";
  const lib = b.lib || {}, pls = (Array.isArray(lib.playlists) ? lib.playlists : []).slice(0, 30).map((x) => String(x || "").slice(0, 40)).filter(Boolean);
  const src = ["all", "sp", "yt", "lib"].includes(b.src) ? b.src : "all";
  const libList = src === "lib" && Array.isArray(lib.list) ? lib.list.slice(0, 150).map((x) => String(x || "").slice(0, 100)).filter(Boolean) : [];
  const ctx = now + ` The user's library has ${Math.max(0, Math.min(99999, +lib.songs || 0))} saved songs.` + (pls.length ? ` Their playlists: ${pls.map((x) => JSON.stringify(x)).join(", ")}.` : " They have no playlists.")
    + (src === "lib" ? ` The user chose to play ONLY from their own library. Only pick songs from this list: ${libList.join("; ") || "(empty)"}.` : src === "sp" ? " The user chose to search Spotify." : src === "yt" ? " The user chose to search YouTube (covers, live versions and remixes are fine)." : "");
  // the same mood request ("chill songs for studying") gets the same answer for a few hours, at no cost
  const ck = /\b(this|that|it|again|more|another|them|those|these|my|playing)\b/i.test(msg) || hist.length > 2 || src === "lib" ? "" : "ab:" + src + ":" + msg.toLowerCase().replace(/[^a-z0-9 ]+/g, " ").replace(/\s+/g, " ").trim();
  const ch = ck && xGet(ck, 3 * 3600000);
  let out, t0 = Date.now();
  if (ch) out = ch;
  else {
    const ask = (effort) => openai.chat.completions.create({
      model: BOT_MODEL, max_completion_tokens: 1200, response_format: { type: "json_object" }, ...(effort ? { reasoning_effort: effort } : {}),
      messages: [{ role: "system", content: BOT_PROMPT }, ...hist, { role: "user", content: ctx + "\n\nUser: " + msg }],
    });
    let r, effort = process.env.ASSISTANT_EFFORT === "none" || !botEffortOk ? "" : (process.env.ASSISTANT_EFFORT || "low");
    for (let tries = 0; ; tries++) {
      try { r = await ask(effort); break; }
      catch (e) {
        if (effort && e.status === 400 && /reasoning/i.test(e.message || "")) { effort = ""; botEffortOk = false; continue; }   // this model doesn't take the setting
        if (tries < 1 && (!e.status || e.status >= 500 || e.status === 429)) { await new Promise((w) => setTimeout(w, 900)); continue; }
        console.warn("assistant:", e.status || "", e.message);
        return res.status(502).json({ error: "The assistant couldn't answer right now.", retry: true });
      }
    }
    try { out = JSON.parse(r.choices[0].message.content || "{}"); } catch { out = {}; }
    const u = r.usage || {};
    console.log(`[assistant] ${Date.now() - t0}ms tokens=${u.total_tokens || "?"} user=${req.usr ? req.usr.name : "admin"}`);
    { const d = new Date().toISOString().slice(0, 10); if (botTotalDay !== d) { botTotalDay = d; botTotal = 0; } botTotal++; }
  }
  const actions = (Array.isArray(out.actions) ? out.actions : []).slice(0, 6).map((a) => {
    if (!a || !BOT_DO.has(a.do)) return null;
    if (a.do === "play" || a.do === "queue" || a.do === "list") { const q = String(a.q || "").slice(0, 120).trim(); return q ? { do: a.do, q } : null; }
    if (a.do === "pick") {
      const songs = (Array.isArray(a.songs) ? a.songs : []).map((x) => String(x || "").slice(0, 120).trim()).filter(Boolean).slice(0, 10);
      return songs.length ? { do: "pick", title: String(a.title || "").slice(0, 60), songs } : null;
    }
    if (a.do === "playlist") { const q = String(a.q || "").slice(0, 60).trim(); return q ? { do: "playlist", q } : null; }
    if (a.do === "library") return { do: "library", value: a.value === "shuffle" ? "shuffle" : "play" };
    if (a.do === "volume") { const v = Math.round(+a.value); return v >= 0 && v <= 100 ? { do: "volume", value: v } : null; }
    if (BOT_VALUES[a.do]) { const v = String(a.value || "").toLowerCase(); return BOT_VALUES[a.do].includes(v) ? { do: a.do, value: v } : null; }
    return { do: a.do };
  }).filter(Boolean);
  if (ck && !ch && actions.some((a) => a.do === "pick" || a.do === "list")) xPut(ck, out);
  res.json({ reply: String(out.reply || "").slice(0, 400) || "Done.", actions });
}));

app.listen(process.env.PORT || 3000, () =>
  console.log(`Lyricode running on http://localhost:${process.env.PORT || 3000} (library: ${useSb ? "Supabase" : "local disk"})`)
);
