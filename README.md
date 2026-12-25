# SURAKSHA-X — Payment, Scam Triage & Complaint Database

A web dashboard to analyze **UPI payment links**, **UTR/RRN numbers**, and **SMS/WhatsApp scam messages** — with **Google Gemini AI**, **live URL threat intelligence**, **CSV/JSON/TXT importing**, and a **real Backend API + Persistent Database** for complaint registration.

## Architecture

- **Frontend (Static — host on Netlify):** `index.html`, `styles.css`, `app.js`, `data.js`, `parser.js`, `integrations.js`, `complaints.js`
- **Backend API + Database (Node.js/Express):** `server.js`, `db.js`, `schema.sql`, `package.json`, `.env.example`
  - **Local Zero-Setup Mode:** Leave `DATABASE_URL` blank → complaints & transactions automatically save to `data/suraksha-db.json` (atomic file writes, no SQL install required).
  - **Production PostgreSQL Mode:** Set `DATABASE_URL` (from **Supabase**, **Neon**, **Render**, or **Railway**) → tables (`complaints`, `transactions`) are created automatically!

## API Endpoints

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/health` | Public | Server health, DB type (`postgres` / `local-file`), API key flags |
| `POST` | `/api/complaints` | **Public** | Register a new complaint into the database |
| `GET` | `/api/complaints` | Admin (`ADMIN_TOKEN` if set) | List/filter registered complaints |
| `PATCH` | `/api/complaints/:id` | Admin (`ADMIN_TOKEN` if set) | Update status / priority |
| `DELETE` | `/api/complaints/:id` | Admin (`ADMIN_TOKEN` if set) | Delete a complaint |
| `GET/POST/PATCH/DELETE` | `/api/transactions` | Admin (`ADMIN_TOKEN` if set) | Sync analyzed transactions |
| `POST` | `/api/ai-analyze` | Public (rate-limited) | Gemini AI scam analysis (key hidden on server) |
| `POST` | `/api/threat-check` | Public (rate-limited) | Google Safe Browsing / URLhaus / VirusTotal URL checks |

> **Privacy Note:** When deploying publicly, **always set `ADMIN_TOKEN`** so any visitor can register a complaint (`POST /api/complaints`) while strangers cannot read victims' names, phone numbers, or UTRs (`GET /api/complaints`).

## Local Setup (2 Minutes, Requires Node.js LTS)

```powershell
npm install
copy .env.example .env
# (Optional) paste GEMINI_API_KEY / DATABASE_URL / ADMIN_TOKEN inside .env
npm start
```

1. Server runs at `http://localhost:8787` (check `http://localhost:8787/api/health`).
2. Open **SURAKSHA-X** (`http://127.0.0.1:5500/index.html`) → **AI & Real Data** tab.
3. Set **Backend API & Database URL** to `http://localhost:8787` → click **Save Settings** → **Test & Sync DB**.
4. Register a complaint in **Complaints → + New Request** — check `data/suraksha-db.json` (or your PostgreSQL table) and refresh the page: your complaint stays saved!

## Free Production Deployment (`suraksha-x.netlify.app` + Free Postgres)

1. **Create Free PostgreSQL Database:**
   - Sign up at **Supabase** (https://supabase.com/) or **Neon** (https://neon.tech/) → create a free project → copy the PostgreSQL `DATABASE_URL` connection string. *(Optional: run `schema.sql` in the SQL Editor; `server.js` also auto-creates the tables on startup.)*
2. **Deploy Backend (`server.js` + `db.js` + `package.json`):**
   - Push to a GitHub repo (`.gitignore` already excludes `.env`, `data/`, `node_modules/`, `.venv/`).
   - Deploy on **Render** (https://render.com/) or **Railway** (https://railway.app/) as a Node Web Service (`npm install`, start command: `npm start`).
   - Add Environment Variables:
     - `DATABASE_URL=<your supabase/neon url>`
     - `ALLOWED_ORIGIN=https://suraksha-x.netlify.app`
     - `ADMIN_TOKEN=<strong random password>`
     - `GEMINI_API_KEY=<your key>`
3. **Connect Frontend (Netlify):**
   - Redeploy **only** the static frontend files (`index.html`, `styles.css`, `app.js`, `data.js`, `parser.js`, `integrations.js`, `complaints.js`) to Netlify — do NOT upload `.env`, `.env.example`, `server.js`, `db.js`, or `data/`.
   - Open `https://suraksha-x.netlify.app` → **AI & Real Data** → enter your Render/Railway backend URL (e.g. `https://suraksha-x-api.onrender.com`) and save!
   - *(Tip: Once you confirm your backend URL, you can set it as the default `proxyUrl` in `integrations.js` so every visitor's complaint automatically hits your database without typing the URL.)*
