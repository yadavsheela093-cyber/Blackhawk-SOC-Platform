# Upgrade Summary

## Round 2 — Critical Fixes (localhost exclusion, stability, reports/replay/settings)

**127.0.0.1 is now fully excluded, not just "never blocked."** Previously,
localhost traffic still generated alerts/incidents/metrics (labeled "Internal
Test Session"); the dashboard's own polling could also still flood Network
Activity with thousands of rows. Now the middleware filters `127.0.0.1`/`::1`/
`localhost` out at the very top of the pipeline — zero logging, zero
detection, zero metrics, zero UI presence, anywhere. The `LOCAL_FLOOD` rule,
`local_test_mode` setting, and `is_local` incident flag were removed entirely
since they're no longer reachable. Because of this, **`attacker.py` now tags
its own traffic with a default simulated IP (`10.20.30.40`)** automatically —
without this, even running it locally would produce zero visible results.
Use `--real-ip-mode` for a genuine external-machine LAN demo, or
`--source-ip`/`--simulate-source-ip` to pick a different simulated IP. The
obsolete `--mode localflood` was removed (the rule it tested no longer runs).

**Backend stability.** The most likely cause of "failed to fetch" / pages
randomly breaking was SQLite lock contention: every poll from every open
dashboard page was a write to the same file, with no WAL mode or busy
timeout, so concurrent access under load could stall or error out. Fixed:
- `PRAGMA journal_mode=WAL` + `PRAGMA busy_timeout=10000` on every connection.
- A global exception handler returns clean JSON for any unexpected error
  instead of a raw traceback, and logs it via Python's `logging` module
  instead of failing silently or crashing the request.
- IP-block/rate-limit checks fail **open** on a transient DB error instead of
  dropping the request.
- Excluding all localhost traffic from logging (above) removes by far the
  largest source of write volume, since dashboard polling vastly outnumbers
  actual attack traffic.
- Verified under load: 200 concurrent requests fired in parallel alongside a
  live `attacker.py --mode all` run all returned `200`, with zero errors in
  the backend log.

**Reports / Replay Lab / Settings reliability.** These pages were mostly
failing as a downstream symptom of the same DB contention above, which the
WAL fix resolves. Additionally: every export button (`Reports`, per-incident
exports in `Reports` and `IncidentDetail`) now wraps its download in a
try/catch and surfaces a clear success/failure message instead of failing
silently — previously a failed download gave no visible feedback at all.

---

This upgrade preserves every working piece of the original BLACKHAWK project
(FastAPI + React + SQLite + REST + polling, login, detection, incidents,
blocking, audit log, reporting, `attacker.py`) and extends it into a connected
SOC investigation platform. No infrastructure was added — still just FastAPI,
React, SQLite, REST, and polling.

## Fixed
- **127.0.0.1 alert flooding.** A single `attacker.py` flood used to insert
  one alert row per request. Now: a burst-aggregation throttle allows at most
  one new alert row per (IP, rule) per 10 seconds — repeats update the
  existing row's count/timestamps instead of inserting new ones.
- **Dashboard lockout.** Auto-blocking used to be able to block `127.0.0.1`,
  which is also where the dashboard's own browser requests originate.
  Authenticated analyst sessions (valid Bearer token) are now exempt from
  blocking, rate limiting, and detection entirely. Separately, `127.0.0.1`/
  `localhost` is *never* permanently blocked at all — the response engine
  falls back to a temporary rate limit ("Internal Test Session") instead.
- **False-positive endpoint-scan alerts from normal UI navigation.** Same
  root cause/fix as above — dashboard polling no longer counts as scan traffic.

## Added — Detection & Response Engine
- A genuine **threat-scoring engine** (0–100, additive, fully rule-based):
  rule weights (SQLi +40, Brute Force +30, Endpoint Scan +20, Flood +25,
  Local Flood +15) plus behavioral bonuses (repeated activity +10, prior
  incident on this IP +15, multiple rules fired at once +15).
- A **tiered, non-hardcoded response policy** keyed to that score (log only →
  alert → elevated monitoring → automatic rate limit → automatic block),
  evaluated once per request instead of "if SQLi then always block."
- Configurable detection thresholds and response toggles, stored in a new
  `settings` table and editable from the new **Settings** page.
- Per-request `threat_score` and `latency_ms`, and a `location` (Local/
  External) field, surfacing the new "Network Activity" columns.
- IOC extraction, executive summaries, recommended next actions, and
  related-incident correlation on every incident.

## Added — Pages
- **IncidentDetail** — full SOC investigation screen (executive summary,
  timeline, IOC panel, related logs, response history, notes, status
  controls, markdown/JSON export).
- **Response Center** — manual block/unblock/rate-limit forms plus live lists
  of active blocks/rate limits and recent response actions.
- **Replay Lab** — chronological event timeline (request → rule → alert →
  response) with play/pause/step/skip controls and optional live tracking.
- **Reports** — system statistics plus a per-incident report library with
  Markdown/JSON export.
- **Settings** — detection thresholds, auto-response toggle, localhost
  testing-mode toggle, system info.
- **Network Activity** (renamed from Logs) — filters by IP/incident/attack
  type, plus Threat Score, Location, Detection, Incident, Response, and
  latency columns.
- Dashboard now shows a live threat-level banner (🟢/🟡/🟠/🔴), requests/min,
  average response time, and "latest analyst action / automatic response /
  investigation" panels — all computed from real data, never invented.

## Added — attacker.py
- `--target` (point at any host:port, e.g. an external machine on the LAN —
  no backend changes required).
- `--rate` / `--duration` / `--delay` / `--threads` / `--verbose`.
- `--simulate-source-ip` / `--source-ip` (spec-aligned aliases of the
  existing `--fake-ip`/`--simulate-ip`).
- New `suspicious` mode: 404 enumeration, an invalid HTTP method, an
  oversized payload, a very long URL, and a suspicious User-Agent.
- As always, the script only ever sends HTTP requests — it never tells the
  backend what attack type, score, or severity to assign.

## API stability
All original endpoints (`/login`, `/health`, `/logs`, `/alerts`,
`/incidents`, `/blocked-ips`, `/unblock/{ip}`, `/incidents/{id}/close`,
`/report`, `/audit-log`) still work exactly as before, with additive fields
only. New endpoints extend functionality without breaking old clients:
`/incidents/{id}`, `/incidents/{id}/status`, `/incidents/{id}/notes`,
`/incidents/{id}/export`, `/response/block`, `/response/rate-limit`,
`/response/rate-limit/{ip}/remove`, `/rate-limits`, `/replay`,
`/report/export`, `/settings`.

## Testing performed
Backend was run end-to-end against `attacker.py` for every mode (bruteforce,
sqli, scan, flood, suspicious) and verified via the API: correct incident
grouping and alert-burst throttling; threat scores escalating an IP from
"alert raised" → "elevated monitoring" → "auto rate-limited" → "auto blocked"
as behavior worsens; `127.0.0.1` producing zero log rows, alerts, incidents,
or report entries under any load (including direct `curl` traffic and probing
random nonexistent paths from the local terminal); the `auto_response_enabled`
setting taking effect immediately; incident detail/export/notes/status,
response center actions, replay timelines, and report exports all returning
correct data; 200 concurrent requests fired in parallel with a live attack
run, all returning `200` with zero backend errors. The frontend was built
with `npm run build` with no errors.
