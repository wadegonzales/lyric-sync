import "dotenv/config";
import express from "express";
import multer from "multer";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import OpenAI, { toFile } from "openai";

const app = express();
const openai = new OpenAI(); // reads OPENAI_API_KEY from .env
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }));

// PUBLIC_MODE=1 (set it on the hosting site) turns the shared library off:
// no saving, editing or deleting, so visitors can't touch each other's songs.
const PUBLIC = process.env.PUBLIC_MODE === "1";
app.get("/api/config", (req, res) => res.json({ public: PUBLIC }));

// --- Protection: file size + type, and a per-IP rate limit ---------------
const MAX_MB = 25;
const ALLOWED_EXT = [".mp3", ".wav", ".m4a", ".ogg", ".flac", ".webm", ".mp4"];
const RATE_MAX = 5, RATE_WINDOW_MS = 10 * 60 * 1000;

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

// --- Library: saved songs live in ./library (audio + lyrics JSON) --------
const LIB = path.join(process.cwd(), "library");
fs.mkdirSync(LIB, { recursive: true });
const ID_RE = /^[a-f0-9]{16}$/;
const jsonPath = (id) => path.join(LIB, id + ".json");
const readSong = (id) => {
  try { return JSON.parse(fs.readFileSync(jsonPath(id), "utf8")); } catch { return null; }
};
const hashFile = (p) => new Promise((ok, no) => {
  const h = crypto.createHash("sha256");
  fs.createReadStream(p).on("data", (d) => h.update(d))
    .on("end", () => ok(h.digest("hex").slice(0, 16))).on("error", no);
});
const validId = (req, res, next) =>
  ID_RE.test(req.params.id) ? next() : res.status(400).json({ error: "Bad id." });

app.use(express.static("public"));

app.get("/api/library", (req, res) => {
  const list = fs.readdirSync(LIB).filter((f) => f.endsWith(".json"))
    .map((f) => readSong(f.slice(0, -5)))
    .filter(Boolean)
    .map((s) => ({ id: s.id, title: s.title, lines: s.lines.length, created: s.created }))
    .sort((a, b) => b.created - a.created);
  res.json(list);
});

app.get("/api/library/:id", validId, (req, res) => {
  const s = readSong(req.params.id);
  s ? res.json(s) : res.status(404).json({ error: "Not found." });
});

app.get("/audio/:id", validId, (req, res) => {
  const s = readSong(req.params.id);
  if (!s) return res.status(404).end();
  res.sendFile(path.join(LIB, s.id + s.ext)); // supports seeking (range requests)
});

app.put("/api/library/:id", validId, (req, res) => {   // saves line edits
  if (PUBLIC) return res.status(403).json({ error: "Disabled on the public site." });
  const s = readSong(req.params.id);
  if (!s || !Array.isArray(req.body.lines)) return res.status(400).json({ error: "Bad request." });
  s.lines = req.body.lines.map((l) => ({
    start: +l.start, end: +l.end, text: String(l.text),
    ...(Array.isArray(l.words) ? { words: l.words } : {}),
  }));
  fs.writeFileSync(jsonPath(s.id), JSON.stringify(s));
  res.json({ ok: true });
});

app.delete("/api/library/:id", validId, (req, res) => {
  if (PUBLIC) return res.status(403).json({ error: "Disabled on the public site." });
  const s = readSong(req.params.id);
  if (s) { fs.rmSync(path.join(LIB, s.id + s.ext), { force: true }); fs.rmSync(jsonPath(s.id), { force: true }); }
  res.json({ ok: true });
});

// --- Transcribe (skips OpenAI entirely if this exact file is already saved)
app.post("/api/transcribe", rateLimit, upload.single("audio"), async (req, res) => {
  if (!req.file) return res.status(400).json({ error: "No audio file uploaded." });
  const tmp = req.file.path;
  try {
    const id = await hashFile(tmp);
    const cached = readSong(id);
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
    let saved = false;
    if (req.body.save === "1" && !PUBLIC) {
      fs.copyFileSync(tmp, path.join(LIB, id + song.ext));
      fs.writeFileSync(jsonPath(id), JSON.stringify(song));
      saved = true;
    }
    res.json({ ...song, saved });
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

app.listen(process.env.PORT || 3000, () =>
  console.log(`Lyric Sync running on http://localhost:${process.env.PORT || 3000}`)
);
