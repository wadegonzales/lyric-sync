# Lyricode

**Synced lyrics for any song, written out line by line as it plays.**
Search YouTube or Spotify, paste a link, or drop your own audio file, and Lyricode shows the lyrics in time with the music, styled like code.

Live site: _add your Render URL here_ · Designed and built by **Harvey Wade Gonzales** ([@lokishikun](https://instagram.com/lokishikun))

> _Add a short screen recording here (search → play → lyrics), e.g. `docs/demo.gif`._

## What it does

- **One search for everything.** Your library, Spotify and YouTube in one panel, with tabs for songs, artists, albums and playlists.
- **Synced lyrics.** Found from LRCLIB, taken from YouTube captions, or transcribed from an uploaded file with OpenAI Whisper.
- **Plays from Spotify or YouTube.** With Spotify Premium connected it plays in Spotify; otherwise it finds the same song on YouTube.
- **Lyric styles.** Including a word-synced mode that lights up each word as it is sung.
- **Backgrounds and sound visuals.** Album-cover blends, the music video, or calm visuals that react to the sound.
- **Queue, playlists and "Recently played"**, with right-click menus, drag to reorder and a mini player.
- **Accounts.** Each person gets their own library, playlists, settings and Spotify login, synced across devices.
- **Similar songs and autoplay** (Last.fm), **lyric translation** (DeepL), **"What's this song?"** (AudD), **share links for any music app** (song.link), **sharp album art** (iTunes).
- **Installable** as an app on phones and desktops (PWA).

## Design

The look follows my personal brand: cinematic dark minimalism. A terminal-style type system (JetBrains Mono), glass panels, soft grain and blur, and six themes from Pitch Black to Daybreak.

## Built with

| Part | Tech |
| --- | --- |
| Front end | One HTML file, vanilla JavaScript and CSS (no framework) |
| Server | Node.js and Express |
| Storage | Supabase (database and private file storage) |
| Lyrics | LRCLIB, YouTube captions, OpenAI Whisper |
| Music | YouTube Data API and embedded player, Spotify Web API and Web Playback SDK (PKCE login) |
| Hosting | Render |

API keys stay on the server; the browser never sees them.

## Run it locally

```bash
npm install
OPENAI_API_KEY=... YOUTUBE_API_KEY=... SPOTIFY_ID=... SPOTIFY_SECRET=... npm start
```

Open http://localhost:3000. Without Supabase settings, songs are stored in a local `library` folder. Extra services (each switches on when its key is set): `LASTFM_KEY` (similar songs and autoplay), `DEEPL_KEY` (lyric translation; falls back to OpenAI), `AUDD_TOKEN` ("What's this song?"), `SENTRY_LOADER` (crash reports), `ODESLI_KEY` (optional, higher song.link limits). Album art from iTunes and share links from song.link work without a key.

Optional settings: `ACCESS_KEY` (admin password, also signs account logins), `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SIGNUPS`, `MAX_USERS`, `MAX_USER_SONGS`, `USER_SEARCHES_PER_DAY`.

## Tests

`tests/smoke.mjs` starts the server and checks the main flows (search, queue, player) in a headless browser on desktop and phone sizes, with Spotify and YouTube faked. It runs on GitHub Actions on every push.

```bash
npm i --no-save playwright && npx playwright install chromium
npm test
```
