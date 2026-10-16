# BLACKHAWK SOC Platform

A realistic Security Operations Center (SOC) platform for demonstrating security detection, incident response, and threat analysis workflows. Built as a college project with genuine detection logic, real HTTP attack simulation, and professional SOC tooling.

---

## Quick Start

### 1. Backend
```bash
cd backend
pip install -r requirements.txt
python run.py
# Runs at http://127.0.0.1:8000
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
# Opens at http://localhost:5173
```

### 3. Launch an Attack
```bash
# From project root
pip install requests
python attacker.py --mode all
```

### Login
- **admin** / `admin123` (admin role)
- **analyst** / `analyst123` (analyst role)

---

## Feature Overview

### Pages
| Page | Description |
|------|-------------|
| Dashboard | Live threat level, active incidents, recent alerts, attack breakdown |
| Network Activity | All HTTP request logs with filtering and IP drilldown |
| Alerts | Deduplicated alert feed with severity and threat scores |
| Incidents | Full incident management with status workflow |
| Threat Map | Geographic attack origin visualization (last 24h) |
| Heatmap | Attack frequency heatmaps — hourly, DoW, by type, by endpoint |
| Response Center | Block, rate limit, watchlist, quarantine, temp block |
| Replay Lab | Per-IP timeline replay of attack sequences |
| Reports | System-wide statistics + per-incident PDF/Markdown/JSON export |
| Audit Log | Full action log for compliance |
| Settings | Detection thresholds, auto-response toggle |

### Detection Engine
Detects four attack types with configurable thresholds:
- **SQL Injection** — regex pattern matching against 9 SQLi signatures
- **Brute Force** — failed login count over rolling 2-minute window
- **Endpoint Scan** — unique endpoint count + 4xx error rate analysis
- **Request Flood** — burst (10s) and sustained (60s) rate detection

### Response Actions
| Action | Effect |
|--------|--------|
| Block IP | Permanent block — all requests return 403 |
| Temp Block | Auto-expires after N seconds |
| Rate Limit | N requests per window — excess returns 429 |
| Watchlist | Flags IP for elevated monitoring (MONITOR/ELEVATED/CRITICAL) |
| Quarantine | Isolation flag with audit trail |
| Escalate | Marks incident INVESTIGATING, logs to audit trail |
| Preserve Evidence | Snapshots log/alert counts to audit trail |
| Generate IOC | Creates structured IOC record and logs it |
| Auto-Block | Automatic at threat score ≥ 81 |
| Auto-Rate-Limit | Automatic at threat score 61-80 |

### PDF Export
- **Full report**: `/report/export/pdf` — statistics, breakdown tables, top IPs/endpoints
- **Per-incident**: `/incidents/{id}/export/pdf` — executive summary, IOC, timeline, evidence, response history, recommendations

### attacker.py Modes
```bash
# Basic modes
python attacker.py --mode all
python attacker.py --mode bruteforce --count 20
python attacker.py --mode sqli
python attacker.py --mode scan --count 30 --delay 0.1
python attacker.py --mode flood --rate 20 --duration 5
python attacker.py --mode suspicious

# Advanced options
python attacker.py --mode flood --threads 4 --burst      # Burst mode
python attacker.py --mode flood --slow --count 20         # Slow/covert
python attacker.py --mode all --continuous --cycles 3     # Repeat 3x
python attacker.py --mode all --random-ua                 # Random user agents
python attacker.py --profile aggressive                   # Preset: high volume
python attacker.py --profile stealth                      # Preset: low/slow
python attacker.py --profile recon                        # Preset: enumeration
python attacker.py --profile injection                    # Preset: SQLi+brute
python attacker.py --profile flood_only                   # Preset: pure flood

# Source IP simulation (default: 10.20.30.40)
python attacker.py --source-ip 203.0.113.7 --mode sqli
python attacker.py --target http://192.168.1.50:8000 --real-ip-mode

# Known demo IPs with geo data (appear on Threat Map)
# 10.20.30.40  (default)
# 203.0.113.7  (US West Coast)
# 198.51.100.1 (Germany)
# 192.0.2.1    (Japan)
```

### Blocked IP Behavior
When an IP is blocked:
- All requests return **HTTP 403 Forbidden**
- `attacker.py` prints `[BLOCKED] — CONNECTION REFUSED BY BLACKHAWK`
- Rate-limited IPs get **HTTP 429 Too Many Requests**
- `attacker.py` prints `[RATE LIMITED] — REQUEST REJECTED`

### UI Features
- **Dark / Light mode** — toggle in top bar, persists across sessions
- **Notifications** — real-time bell icon for auto-blocks, new incidents, status changes
- **Live polling** — all pages auto-refresh every 2-3 seconds

---

## Architecture

```
BLACKHAWK/
├── backend/
│   ├── main.py          # FastAPI backend — all endpoints, detection engine, PDF
│   └── run.py           # Startup wrapper
├── frontend/
│   └── src/
│       ├── pages/       # One component per page
│       ├── components/  # Layout (sidebar, notifications, theme), Badges
│       ├── api.js       # Typed API client
│       └── index.css    # CSS variables, dark/light themes
├── attacker.py          # Attack simulation script
└── README.md
```

### Tech Stack
- **Backend**: Python 3.10+, FastAPI, SQLite (WAL mode), reportlab (PDF)
- **Frontend**: React 18, Vite, plain JS/CSS (no component library)
- **Attacker**: Python 3, requests, concurrent.futures

---

## SOC Workflow

```
attacker.py sends HTTP requests
        ↓
Middleware captures every request
        ↓
Detection engine evaluates rules (SQLi / BF / Scan / Flood)
        ↓
Threat score computed (0–100)
        ↓
Alert created → Incident opened/updated
        ↓
Auto-response selected by tier:
  81–100 → AUTO_BLOCK (IP blocked, incident CONTAINED)
  61–80  → AUTO_RATE_LIMIT
  41–60  → MONITORING_INCREASED
  21–40  → ALERT_RAISED
        ↓
Notification pushed → Dashboard updates
        ↓
Analyst reviews → Manual actions → Export PDF report
```

---

## Troubleshooting

See `TROUBLESHOOTING.md` for common issues.
