// Smoke test: starts the server, opens the site in a headless browser and checks the main flows.
// Spotify and YouTube are faked, so no API keys are needed.
// Run: npm i --no-save playwright && npx playwright install chromium && node tests/smoke.mjs
import { spawn } from "node:child_process";
import { join } from "node:path";
import { chromium } from "playwright";

const PORT = 3990, URL = `http://localhost:${PORT}/`;
const srv = spawn(process.execPath, [join(process.cwd(), "server.js")], {
  cwd: process.cwd(), env: { ...process.env, PORT: String(PORT), ACCESS_KEY: "", OPENAI_API_KEY: "test", SUPABASE_URL: "", SUPABASE_KEY: "" }, stdio: ["ignore", "pipe", "pipe"],
});
let log = ""; srv.stdout.on("data", (d) => (log += d)); srv.stderr.on("data", (d) => (log += d));

const fails = [];
const check = (ok, what) => { console.log((ok ? "  ok   " : "  FAIL ") + what); if (!ok) fails.push(what); };
const img = "data:image/gif;base64,R0lGODlhAQABAAAAACwAAAAAAQABAAA=";

async function waitUp() {
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(URL + "api/ping")).status < 500) return; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("Server did not start.\n" + log);
}

let browser;
try {
  await waitUp();
  check((await fetch(URL)).headers.get("x-content-type-options") === "nosniff", "security headers are sent");
  const fx = await (await fetch(URL + "api/features")).json();
  check(typeof fx.similar === "boolean" && fx.links === true, "feature switches are reported");
  check((await fetch(URL + "api/links?url=https://evil.example")).status === 400, "song.link proxy only accepts Spotify/YouTube links");

  browser = await chromium.launch();
  for (const [name, viewport] of [["desktop", { width: 1280, height: 800 }], ["phone", { width: 390, height: 844 }]]) {
    console.log(name);
    const ctx = await browser.newContext({ viewport, serviceWorkers: "block" });
    const pg = await ctx.newPage(), errors = [];
    pg.on("pageerror", (e) => errors.push(e.message));
    await pg.route("**/api/spotify/find**", (r) => r.fulfill({ json: {
      tracks: [{ id: "t".repeat(22), title: "Spotify Song", artist: "Artist X", album: "A", ms: 200000, cover: img }],
      artists: [{ id: "a".repeat(22), name: "Artist X", followers: 100, cover: img }],
      albums: [{ id: "b".repeat(22), name: "Album One", artist: "Artist X", year: 2020, cover: img }],
      playlists: [{ id: "c".repeat(22), name: "Best of X", owner: "me", cover: img }] } }));
    await pg.route("**/api/yt-search**", (r) => r.fulfill({ json: [{ id: "dQw4w9WgXcQ", title: "YT Video", channel: "Chan", thumb: img }] }));
    await pg.route("**/api/yt-channel**", (r) => r.fulfill({ json: {} }));
    await pg.route("**/api/yt-find**", (r) => r.fulfill({ json: [] }));
    await pg.route("**/api/youtube", (r) => {
      const b = JSON.parse(r.request().postData() || "{}"), v = (b.url.match(/v=([\w-]{11})/) || [])[1];
      r.fulfill({ json: { title: "Song " + v, artist: "Art", cover: "", yt: v, lines: [{ start: 0, end: 4, text: "hello" }], source: "lrclib" } });
    });

    await pg.goto(URL); await pg.waitForTimeout(1500);
    if (await pg.isVisible("#pickAdmin")) { await pg.click("#pickAdmin"); await pg.fill("#pw", "x"); await pg.keyboard.press("Enter"); await pg.waitForTimeout(1500); }
    check(await pg.isVisible("#ytUrl"), "home page shows the search bar");

    await pg.click("#ytUrl"); await pg.waitForTimeout(600);
    check(await pg.evaluate(() => document.body.classList.contains("sfocus")), "clicking search focuses it and blurs the page");
    await pg.type("#ytUrl", "artist x", { delay: 15 }); await pg.waitForTimeout(2500);
    const tabs = await pg.evaluate(() => [...document.querySelectorAll("#srTabs button")].map((b) => b.textContent));
    check(tabs.length === 5, "results have All / Songs / Artists / Albums / Playlists tabs");
    check(await pg.evaluate(() => [...document.querySelectorAll("#srBody .item b")].some((b) => b.textContent === "Spotify Song")), "Spotify results show");

    await pg.evaluate(() => qAddEntry({ pend: true, id: null, vid: "bbbbbbbbbbb", yt: "", title: "Queued B", artist: "x", cover: "" }, false));
    await pg.evaluate(() => handleYT("https://www.youtube.com/watch?v=aaaaaaaaaaa")); await pg.waitForTimeout(800);
    check(await pg.evaluate(() => queue.some((e) => e.title === "Queued B")), "playing a new song keeps what was queued");
    await pg.evaluate(() => playNext()); await pg.waitForTimeout(800);
    check(await pg.evaluate(() => curSong.title === "Song bbbbbbbbbbb"), "next plays the queued song");

    await pg.evaluate(() => setQ(true)); await pg.waitForTimeout(600);
    await pg.mouse.click(5, Math.round(viewport.height / 2)); await pg.waitForTimeout(600);
    check(await pg.evaluate(() => !$("qDlg").classList.contains("on")), "clicking outside the queue closes it");

    // the assistant understands simple commands without the server
    await pg.click("#botBtn"); await pg.fill("#botIn", "volume 30"); await pg.keyboard.press("Enter"); await pg.waitForTimeout(600);
    check(await pg.evaluate(() => Math.round(vol * 100) === 30), "assistant: “volume 30” sets the volume");
    await pg.click("#botX");

    // a refresh with Spotify songs in "Recently played" must still start the page
    await pg.evaluate(() => localStorage.setItem("ls-recent", JSON.stringify([{ id: "", vid: "", sp: "1234567890123456789012", title: "Sp", artist: "A", cover: "" }])));
    await pg.reload(); await pg.waitForTimeout(2500);
    check(await pg.evaluate(() => !!$("sbIc").innerHTML && !$("rcHd").hidden), "page starts after a refresh with Spotify songs in Recently played");

    check(errors.length === 0, "no page errors" + (errors.length ? ": " + errors.join(" | ") : ""));
    await ctx.close();
  }
} catch (e) {
  fails.push(e.message); console.error(e);
} finally {
  if (browser) await browser.close();
  srv.kill();
}
console.log(fails.length ? `\n${fails.length} check(s) failed.` : "\nAll checks passed.");
process.exit(fails.length ? 1 : 0);
