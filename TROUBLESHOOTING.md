# 🐛 Troubleshooting

**"Cannot reach backend" / frontend shows "Reconnecting..."**
- Make sure `python run.py` is running in `backend/`.
- Backend must be on `http://127.0.0.1:8000` — the frontend is hardcoded to this
  URL (`frontend/src/api.js`) on purpose, to avoid `localhost`/`127.0.0.1` mismatches.
- The frontend never crashes when the backend is down — it polls every 5s and
  shows Connected / Reconnecting automatically once the backend comes back.

**`attacker.py` says "Cannot reach backend"**
- Start the backend first, or pass `--target http://<host>:8000` if you're
  pointing at a different machine.

**"Why doesn't curl/browsing the API directly from my terminal show up anywhere?"**
- That traffic is from `127.0.0.1`, which is completely excluded from the
  platform by design (see README) — no logging, no detection, nowhere in the
  UI. Use `attacker.py` to generate visible traffic; it tags itself with a
  simulated non-local IP automatically.

**My own IP got blocked and now nothing works**
- For any IP, go to **Response Center** and click **Unblock**, or
  `curl -X POST http://127.0.0.1:8000/unblock/<ip>` with a valid token.
  127.0.0.1/localhost can never be blocked in the first place — it's excluded
  from detection entirely.

**Dashboard shows constant false "endpoint scan" alerts while just clicking around**
- Localhost traffic (the dashboard polling its own backend) is never analyzed
  at all. If you're running a remote analyst dashboard against a different
  machine (External Machine Mode), its own requests are still exempt as long
  as they carry a valid session token.

**Intermittent "Failed to fetch" / pages randomly breaking / backend seems unavailable**
- This was caused by SQLite lock contention under concurrent polling. The
  database now runs in WAL mode with a 10s busy timeout, and localhost
  traffic (the single biggest source of write volume) is excluded from
  logging entirely. If it still happens: check the backend terminal for a
  `[BLACKHAWK] WARNING` or `ERROR` log line — the backend logs and recovers
  from transient errors instead of crashing, so a brief retry (the frontend
  re-polls every 1-3s) should resolve it.

**`npm: command not found`**
- Install Node.js LTS from https://nodejs.org.

**`pip: command not found`**
- Use `pip3 install -r requirements.txt`, or `python3 -m pip install -r requirements.txt`.

**CORS errors in the browser console**
- Frontend must run on port 5173 (the default for `npm run dev`); backend must
  be reachable at `127.0.0.1:8000`. Both are already configured for each other.

**Old `blackhawk.db` from a previous version**
- No action needed — `init_db()` runs a safe migration on every startup
  (`ALTER TABLE ... ADD COLUMN` guarded by `PRAGMA table_info`), so older
  databases keep working with the new columns added automatically.
- To fully reset instead: delete `backend/blackhawk.db` (and any
  `blackhawk.db-wal` / `blackhawk.db-shm` files — normal WAL-mode side files,
  safe to delete alongside the main database) and restart the backend.

**Settings changes don't seem to apply**
- Detection thresholds and the auto-response toggle take effect on the *next*
  incoming request — no restart needed. Number fields save on blur (click
  elsewhere after typing); the toggle saves immediately.

**Replay Lab / Incident Detail show no data**
- Run `attacker.py` first — every page is driven entirely by real captured
  traffic; there is no seed/demo data.

**Python version**
- Requires Python 3.8+. Check with `python --version` or `python3 --version`.
