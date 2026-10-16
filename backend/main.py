import sqlite3
import time
import hashlib
import secrets
import re
import logging
import io
import threading
from datetime import datetime, timedelta
from contextlib import contextmanager
from urllib.parse import unquote
from typing import Optional
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
import uvicorn

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors as rl_colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
    from reportlab.lib.enums import TA_LEFT, TA_CENTER
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

logging.basicConfig(level=logging.WARNING, format="%(asctime)s [BLACKHAWK] %(levelname)s: %(message)s")
logger = logging.getLogger("blackhawk")

# ─── APP INIT ────────────────────────────────────────────────────────────────
app = FastAPI(title="BLACKHAWK SOC")
DB_PATH = "blackhawk.db"
START_TIME = time.time()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled error on {request.method} {request.url.path}: {exc!r}")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error — the request failed but the backend is still running."},
    )

# Endpoints that skip DETECTION but NOT block/rate-limit enforcement.
# Blocked IPs are rejected on ALL endpoints with no exceptions.
SKIP_DETECTION = {"/health"}
LOCAL_IPS = {"127.0.0.1", "::1", "localhost"}

# Detection windows (seconds)
WINDOW_BURST  = 10
WINDOW_SHORT  = 30
WINDOW_LONG   = 120
ALERT_THROTTLE = 15   # max 1 new alert row per (ip, attack_type) per N seconds

ALLOWED_STATUSES = {"OPEN", "INVESTIGATING", "CONTAINED", "CLOSED", "FALSE_POSITIVE"}

# ─── THREAT SCORING ──────────────────────────────────────────────────────────
# Base weights per rule. Additive, capped at 100.
THREAT_WEIGHTS = {
    "SQL_INJECTION":  55,   # High-confidence payload — should rate-limit immediately
    "BRUTE_FORCE":    25,   # Needs volume to confirm — lower per-event, history raises it
    "ENDPOINT_SCAN":  18,
    "REQUEST_FLOOD":  22,
    "XSS_ATTEMPT":    40,   # Explicit payload — treat like SQLi
    "SUSPICIOUS_UA":  12,
}
REPEATED_BEHAVIOR_BONUS  = 15   # IP has prior alerts — escalate faster
PREVIOUS_INCIDENT_BONUS  = 20   # IP has prior incident — strong escalation
MULTI_RULE_BONUS         = 12   # >1 distinct rule fired — corroborating evidence

# Response tiers (evaluated against aggregate threat score per request)
#  0-20  Informational → log only
# 21-40  Low           → alert raised
# 41-60  Medium        → elevated monitoring, incident created
# 61-80  High          → auto rate-limit
# 81-100 Critical      → auto block
RESPONSE_TIER_MONITOR    = 41
RESPONSE_TIER_RATE_LIMIT = 61
RESPONSE_TIER_BLOCK      = 81

DEFAULT_SETTINGS = {
    "auto_response_enabled":   "true",
    "brute_force_threshold":   "5",
    "scan_threshold":          "8",
    "flood_burst_threshold":   "20",
    "flood_sustained_threshold": "50",
    "poll_interval_ms":        "2000",
}

NEXT_ACTIONS = {
    "BRUTE_FORCE": [
        "Block the source IP if not already contained",
        "Force a password reset for the targeted account",
        "Enable multi-factor authentication on the account",
        "Review login audit trail for the account",
    ],
    "SQL_INJECTION": [
        "Block the source IP immediately",
        "Review and patch the vulnerable endpoint",
        "Audit the database for unauthorised changes",
        "Rotate database credentials if compromise is suspected",
    ],
    "ENDPOINT_SCAN": [
        "Monitor the IP for follow-up exploitation attempts",
        "Verify no sensitive endpoints are publicly exposed",
        "Consider rate-limiting the source IP",
    ],
    "REQUEST_FLOOD": [
        "Rate-limit or block the source IP",
        "Verify service availability and load",
        "Check for distributed sources indicating a coordinated attack",
    ],
    "XSS_ATTEMPT": [
        "Block the source IP immediately",
        "Review the targeted endpoint for reflected/stored XSS vulnerabilities",
        "Sanitise all user input at the injection point",
        "Implement a Content Security Policy header",
    ],
    "SUSPICIOUS_UA": [
        "Monitor the IP for follow-up exploitation",
        "Consider rate-limiting if scanning continues",
        "Review logs for associated malicious payloads",
    ],
}
DEFAULT_NEXT_ACTIONS = ["Review related logs", "Confirm whether this activity is expected"]

# ─── XSS SIGNATURES ─────────────────────────────────────────────────────────
XSS_PATTERNS = [
    r"<\s*script[\s>]",
    r"javascript\s*:",
    r"on(?:load|error|click|focus|blur|mouse\w+|key\w+|change|submit|reset)\s*=",
    r"<\s*iframe[\s>]",
    r"document\s*\.\s*cookie",
    r"document\s*\.\s*write\s*\(",
    r"window\s*\.\s*location",
    r"eval\s*\(",
    r"&#[x0-9a-fA-F]+;",
    r"expression\s*\(",
    r"vbscript\s*:",
    r"data\s*:\s*text/html",
    r"<\s*svg[^>]*on\w+\s*=",
    r"<\s*body[^>]*on\w+\s*=",
]

SUSPICIOUS_UA_PATTERNS = [
    r"sqlmap", r"nikto", r"nmap", r"masscan", r"nessus", r"openvas",
    r"metasploit", r"burpsuite", r"hydra", r"medusa", r"acunetix",
    r"appscan", r"w3af", r"grabber", r"skipfish", r"wpscan",
    r"dirbuster", r"gobuster", r"ffuf", r"nuclei",
]

# ─── SQL INJECTION SIGNATURES ────────────────────────────────────────────────
# Ordered from most specific (lowest false-positive risk) to broadest.
# Each pattern is tested against the upper-cased, URL-decoded payload.
SQL_PATTERNS = [
    # Classic tautology / auth bypass
    r"'\s*(OR|AND)\s+['\d]",                        # ' OR '1 / ' OR 1
    r'"\s*(OR|AND)\s+["0-9]',                       # " OR "1
    r"(OR|AND)\s+1\s*=\s*1",                        # OR 1=1
    r"(OR|AND)\s+[\w]+\s*=\s*[\w]+\s*(--|#|/\*)",  # OR x=x --
    # DDL / DML injection
    r";\s*(DROP|TRUNCATE|ALTER)\s+(TABLE|DATABASE|INDEX)",
    r"INSERT\s+INTO\s+\w+",
    r"DELETE\s+FROM\s+\w+",
    r"UPDATE\s+\w+\s+SET\s+",
    # Data exfiltration
    r"UNION\s+(ALL\s+)?SELECT",
    r"SELECT\s+.{0,40}\s+FROM\s+",
    # Stacked / terminated queries
    r";\s*-{2}",                                     # ; --
    r"/\*.*\*/",                                     # /* comment */
    r"#\s*$",                                        # trailing #
    # Time-based blind
    r"(SLEEP|BENCHMARK|WAITFOR\s+DELAY)\s*\(",
    r"PG_SLEEP\s*\(",
    # Error-based / OOB
    r"EXTRACTVALUE\s*\(",
    r"UPDATEXML\s*\(",
    r"LOAD_FILE\s*\(",
    r"INTO\s+(OUT|DUMP)FILE",
    # Stored procs / OS commands
    r"EXEC\s*\(",
    r"EXECUTE\s*\(",
    r"xp_cmdshell",
    r"xp_\w+",
    r"sp_\w+executesql",
    # Hex / char encoding evasion
    r"0x[0-9A-F]{4,}",                              # hex literals
    r"CHAR\s*\(\s*\d+",                             # CHAR(39) etc.
    r"CONCAT\s*\(\s*CHAR",
]

# ─── DB HELPERS ───────────────────────────────────────────────────────────────
@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def ensure_column(conn, table, col, decl):
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if col not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")

def get_settings_dict(conn):
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    merged = dict(DEFAULT_SETTINGS)
    merged.update({r["key"]: r["value"] for r in rows})
    typed = {}
    for k, v in merged.items():
        if v in ("true", "false"):
            typed[k] = (v == "true")
        else:
            try:
                typed[k] = int(v)
            except (TypeError, ValueError):
                typed[k] = v
    return typed

def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'analyst'
            );
            CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                method TEXT NOT NULL,
                payload TEXT,
                status_code INTEGER,
                user_agent TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                reason TEXT NOT NULL,
                incident_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                status TEXT DEFAULT 'OPEN',
                alert_count INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                blocked_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                detail TEXT
            );
            CREATE TABLE IF NOT EXISTS rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT UNIQUE NOT NULL,
                max_per_window INTEGER NOT NULL,
                window_seconds INTEGER NOT NULL,
                limited_until TEXT NOT NULL,
                created_at TEXT NOT NULL,
                created_by TEXT,
                reason TEXT
            );
            CREATE TABLE IF NOT EXISTS incident_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)
        # Schema migrations
        ensure_column(conn, "request_logs", "rule_triggered", "TEXT")
        ensure_column(conn, "request_logs", "incident_id",    "INTEGER")
        ensure_column(conn, "request_logs", "response_taken", "TEXT DEFAULT 'NONE'")
        ensure_column(conn, "request_logs", "threat_score",   "INTEGER DEFAULT 0")
        ensure_column(conn, "request_logs", "latency_ms",     "INTEGER")

        ensure_column(conn, "alerts", "count",       "INTEGER DEFAULT 1")
        ensure_column(conn, "alerts", "first_seen",  "TEXT")
        ensure_column(conn, "alerts", "last_seen",   "TEXT")
        ensure_column(conn, "alerts", "threat_score","INTEGER DEFAULT 0")

        ensure_column(conn, "incidents", "severity_score", "INTEGER DEFAULT 30")
        ensure_column(conn, "incidents", "request_count",  "INTEGER DEFAULT 1")
        ensure_column(conn, "incidents", "first_seen",     "TEXT")
        ensure_column(conn, "incidents", "last_seen",      "TEXT")
        ensure_column(conn, "incidents", "summary",        "TEXT")
        ensure_column(conn, "incidents", "elevated",       "INTEGER DEFAULT 0")

        ensure_column(conn, "blocked_ips", "blocked_by", "TEXT")
        ensure_column(conn, "audit_log",   "ip",         "TEXT")
        ensure_column(conn, "audit_log",   "incident_id","INTEGER")

        conn.execute("UPDATE incidents SET first_seen=created_at WHERE first_seen IS NULL")
        conn.execute("UPDATE incidents SET last_seen=updated_at  WHERE last_seen IS NULL")
        conn.execute("UPDATE incidents SET status='OPEN' WHERE status='ACTIVE'")

        for username, password, role in [
            ("admin",   "admin123",   "admin"),
            ("analyst", "analyst123", "analyst"),
        ]:
            ph = hashlib.sha256(password.encode()).hexdigest()
            conn.execute(
                "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?,?,?)",
                (username, ph, role),
            )
    print("Database initialized")

# ─── AUTH HELPERS ─────────────────────────────────────────────────────────────
def get_current_user(authorization: Optional[str] = None):
    if not authorization:
        return None
    token = authorization.replace("Bearer ", "")
    with get_db() as conn:
        row = conn.execute("SELECT username FROM tokens WHERE token=?", (token,)).fetchone()
        return row["username"] if row else None

def require_auth(authorization: Optional[str] = Header(None)):
    user = get_current_user(authorization)
    if not user:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return user

def client_ip(request: Request) -> str:
    ip = request.headers.get("X-Forwarded-For", request.client.host if request.client else "unknown")
    return ip.split(",")[0].strip()

# ─── NOTIFICATIONS ───────────────────────────────────────────────────────────
_notif_lock = threading.Lock()
_notifications: list[dict] = []
_notif_seq = 0

def _push_notif(type_: str, title: str, detail: str, severity: str = "INFO",
                incident_id=None, ip=None):
    global _notif_seq
    with _notif_lock:
        _notif_seq += 1
        _notifications.append({
            "id": _notif_seq, "type": type_, "title": title, "detail": detail,
            "severity": severity, "incident_id": incident_id, "ip": ip,
            "timestamp": datetime.utcnow().isoformat(), "read": False,
        })
        if len(_notifications) > 100:
            _notifications.pop(0)

@app.get("/notifications")
def get_notifications(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with _notif_lock:
        return list(reversed(_notifications))

@app.post("/notifications/mark-read")
async def mark_notifications_read(request: Request, authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        body = {}
    ids = body.get("ids")
    with _notif_lock:
        for n in _notifications:
            if ids is None or n["id"] in ids:
                n["read"] = True
    return {"message": "Marked read"}

@app.delete("/notifications")
def clear_notifications(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with _notif_lock:
        _notifications.clear()
    return {"message": "Cleared"}

# ─── DETECTION ENGINE ─────────────────────────────────────────────────────────

def detect_sqli(text: str) -> tuple[bool, str]:
    """
    Returns (is_sqli, matched_pattern).
    Tests raw text AND URL-decoded variant to catch encoded payloads.
    """
    if not text:
        return False, ""
    for candidate in {text, unquote(text)}:
        upper = candidate.upper()
        for pat in SQL_PATTERNS:
            m = re.search(pat, upper)
            if m:
                return True, m.group(0)
    return False, ""

def count_logs(conn, ip, since, endpoint=None, status=None):
    q = "SELECT COUNT(*) c FROM request_logs WHERE ip=? AND timestamp>?"
    params = [ip, since]
    if endpoint:
        q += " AND endpoint=?"
        params.append(endpoint)
    if status is not None:
        q += " AND status_code=?"
        params.append(status)
    return conn.execute(q, params).fetchone()["c"]

def count_distinct_endpoints(conn, ip, since):
    return conn.execute(
        "SELECT COUNT(DISTINCT endpoint) c FROM request_logs WHERE ip=? AND timestamp>?",
        (ip, since),
    ).fetchone()["c"]

def evaluate_rules(conn, ip, endpoint, payload, status_code, user_agent, now, settings):
    """
    Pure behavioural detection. No knowledge of attacker modes, labels, or profiles.
    Detection depends ONLY on HTTP requests, payloads, headers, response codes,
    request frequency, endpoint diversity, and historical patterns.

    SUPPRESSION PRINCIPLES:
    ─────────────────────────────────────────────────────────────
    1. PAYLOAD ATTACKS (SQLi, XSS) on /login produce 401s as a side-effect.
       Those 401s must NOT generate an independent BRUTE_FORCE incident unless
       clean credential-stuffing history exists independent of payload attacks.

    2. ENDPOINT_SCAN volume explains high request counts. FLOOD must be
       suppressed when scan is the stronger explanation for the same volume.

    3. BRUTE_FORCE volume (many /login hits) can look like a flood on /login.
       If the high volume is concentrated on /login with 401s, it is BF, not FLOOD.
       FLOOD requires volume across general endpoints, not just /login.

    4. XSS payloads suppress BRUTE_FORCE for the same reason as SQLi:
       the 401 is a payload side-effect, not credential stuffing.
    ─────────────────────────────────────────────────────────────
    """
    candidates = []
    t_burst = (now - timedelta(seconds=WINDOW_BURST)).isoformat()
    t_long  = (now - timedelta(seconds=WINDOW_LONG)).isoformat()
    brute_threshold            = settings["brute_force_threshold"]
    scan_threshold             = settings["scan_threshold"]
    flood_burst_threshold      = settings["flood_burst_threshold"]
    flood_sustained_threshold  = settings["flood_sustained_threshold"]

    # ── Rule 1: SQL Injection ────────────────────────────────────────────────
    sqli_detected, sqli_match = detect_sqli(payload)
    if sqli_detected:
        candidates.append((
            "SQL_INJECTION", "CRITICAL",
            f"SQL injection signature matched ({sqli_match[:30]!r}) in {method_of(endpoint)}",
            1.0,
        ))

    # ── Rule 2: XSS ──────────────────────────────────────────────────────────
    xss_detected, xss_match = detect_xss(payload)
    if xss_detected:
        candidates.append((
            "XSS_ATTEMPT", "HIGH",
            f"XSS pattern detected ({xss_match!r}) in request to {endpoint}",
            0.9,
        ))

    # ── Rule 3: Brute Force ──────────────────────────────────────────────────
    # Evidence required: repeated /login 401s above threshold.
    #
    # SUPPRESSION — payload attacks masquerading as credential failures:
    #   SQLi and XSS payloads sent to /login return 401 as a natural side-effect
    #   (the login credentials inside the payload are invalid). These 401s are NOT
    #   evidence of credential stuffing. We suppress BF when payload attacks are
    #   the dominant explanation for the 401s.
    #
    #   We look at the CLEAN 401 count — 401s from requests that did NOT trigger
    #   a payload rule. Only if clean failures exceed the threshold independently
    #   do we raise a separate BRUTE_FORCE incident.
    if endpoint == "/login" and status_code == 401:
        # Total 401s from this IP in the window
        total_login_failures = count_logs(conn, ip, t_long, endpoint="/login", status=401)

        # 401s from requests that carried NO payload attack (clean credential failures)
        clean_failures = conn.execute(
            """SELECT COUNT(*) c FROM request_logs
               WHERE ip=? AND timestamp>? AND endpoint='/login' AND status_code=401
               AND (rule_triggered IS NULL OR rule_triggered='')""",
            (ip, t_long),
        ).fetchone()["c"]

        # Payload-sourced 401s (SQLi or XSS carried the request)
        payload_failures = total_login_failures - clean_failures

        # Current request carries a payload → this 401 is a side-effect
        current_is_payload = sqli_detected or xss_detected

        if not current_is_payload and clean_failures >= brute_threshold:
            # Clean credential stuffing: no payload involved
            login_total = max(1, count_logs(conn, ip, t_long, endpoint="/login"))
            ratio = clean_failures / login_total
            sev   = "CRITICAL" if clean_failures >= brute_threshold * 2 else "HIGH"
            conf  = min(1.0, clean_failures / (brute_threshold * 2))
            candidates.append((
                "BRUTE_FORCE", sev,
                f"{clean_failures} failed login attempts in {WINDOW_LONG}s "
                f"(failure ratio {ratio:.0%}) — credential stuffing pattern",
                conf,
            ))
        elif not current_is_payload and clean_failures > 0 and payload_failures > 0                 and clean_failures >= brute_threshold:
            # Mixed: some payload-based and some clean failures — genuine hybrid
            candidates.append((
                "BRUTE_FORCE", "HIGH",
                f"{clean_failures} clean credential failures alongside active payload attack — hybrid pattern",
                0.7,
            ))
        # else: all 401s explained by payload attacks → BF suppressed

    # ── Rule 4: Endpoint Scanning ─────────────────────────────────────────────
    unique_eps  = count_distinct_endpoints(conn, ip, t_long)
    total_count = max(1, count_logs(conn, ip, t_long))
    error_count = conn.execute(
        "SELECT COUNT(*) c FROM request_logs "
        "WHERE ip=? AND timestamp>? AND status_code>=400 AND status_code<500",
        (ip, t_long),
    ).fetchone()["c"]
    error_ratio = error_count / total_count

    scan_detected = False
    if unique_eps >= scan_threshold:
        if error_ratio >= 0.5 or unique_eps >= scan_threshold * 2:
            sev  = "HIGH" if unique_eps >= scan_threshold * 2 else "MEDIUM"
            conf = min(1.0, unique_eps / (scan_threshold * 2))
            candidates.append((
                "ENDPOINT_SCAN", sev,
                f"{unique_eps} unique endpoints probed in {WINDOW_LONG}s — "
                f"{error_count} error responses ({error_ratio:.0%} error rate)",
                conf,
            ))
            scan_detected = True
        elif unique_eps >= scan_threshold * 3:
            candidates.append((
                "ENDPOINT_SCAN", "MEDIUM",
                f"{unique_eps} unique endpoints in {WINDOW_LONG}s (high diversity)",
                0.5,
            ))
            scan_detected = True

    # ── Rule 5: Request Flooding ──────────────────────────────────────────────
    # SUPPRESSION CASES — volume explained by other behaviour:
    #
    # A. ENDPOINT_SCAN already detected → high request count is scan volume.
    #    A scanner hitting 30 endpoints in 10s looks like a flood but is a scan.
    #
    # B. Request volume is concentrated on /login with 401s → this is BRUTE_FORCE
    #    volume, not general flooding. Flood requires broad endpoint distribution.
    #
    # Only flag FLOOD when volume is genuinely unexplained by scan or BF.

    bf_detected    = any(c[0] == "BRUTE_FORCE" for c in candidates)
    burst_count    = count_logs(conn, ip, t_burst)
    sustained      = count_logs(conn, ip, (now - timedelta(minutes=1)).isoformat())

    # What fraction of recent traffic is on /login? High = BF explaining the volume.
    login_burst    = count_logs(conn, ip, t_burst, endpoint="/login")
    login_fraction = login_burst / max(1, burst_count)

    # What fraction of recent traffic hits diverse endpoints? High = scan explaining volume.
    unique_burst_eps = conn.execute(
        "SELECT COUNT(DISTINCT endpoint) c FROM request_logs WHERE ip=? AND timestamp>?",
        (ip, t_burst),
    ).fetchone()["c"]
    scan_fraction = unique_burst_eps / max(1, burst_count)

    if not scan_detected and not bf_detected:
        # Pure volume flood: not explained by scan or BF
        if burst_count >= flood_burst_threshold:
            candidates.append((
                "REQUEST_FLOOD", "HIGH",
                f"Burst: {burst_count} requests in {WINDOW_BURST}s across "
                f"{unique_burst_eps} endpoint(s) — volume spike",
                min(1.0, burst_count / (flood_burst_threshold * 2)),
            ))
        elif sustained >= flood_sustained_threshold:
            candidates.append((
                "REQUEST_FLOOD", "HIGH",
                f"Sustained flood: {sustained} requests in 60s",
                min(1.0, sustained / (flood_sustained_threshold * 2)),
            ))
    elif scan_detected and burst_count >= flood_burst_threshold * 3:
        # Extreme volume even after accounting for scanning — genuine combined attack
        candidates.append((
            "REQUEST_FLOOD", "HIGH",
            f"Extreme volume: {burst_count} req/{WINDOW_BURST}s during active scan — "
            f"possible DDoS+scan combination",
            0.6,
        ))
    elif bf_detected and login_fraction < 0.5 and burst_count >= flood_burst_threshold:
        # BF is active but less than half of traffic is on /login — flood is also present
        candidates.append((
            "REQUEST_FLOOD", "HIGH",
            f"Flood alongside BF: {burst_count} req/{WINDOW_BURST}s, "
            f"only {login_fraction:.0%} on /login — non-login flood component present",
            0.65,
        ))

    # ── Rule 6: Suspicious Scanner User-Agent ─────────────────────────────────
    # Suppress when a stronger payload rule already fires (UA is secondary evidence
    # and would not normally justify a separate incident alongside SQLi/XSS).
    ua_suspicious, ua_match = detect_suspicious_ua(user_agent)
    payload_attack = sqli_detected or xss_detected
    if ua_suspicious and not payload_attack:
        candidates.append((
            "SUSPICIOUS_UA", "MEDIUM",
            f"Known scanner/exploit-tool User-Agent: {ua_match!r}",
            0.8,
        ))

    return candidates

def detect_xss(text: str) -> tuple[bool, str]:
    if not text:
        return False, ""
    for candidate in {text, unquote(text)}:
        for pat in XSS_PATTERNS:
            m = re.search(pat, candidate, re.IGNORECASE)
            if m:
                return True, m.group(0)[:40]
    return False, ""

def detect_suspicious_ua(ua: str) -> tuple[bool, str]:
    if not ua:
        return False, ""
    lower = ua.lower()
    for pat in SUSPICIOUS_UA_PATTERNS:
        m = re.search(pat, lower)
        if m:
            return True, m.group(0)
    return False, ""

def method_of(endpoint: str) -> str:
    return f"request to {endpoint}"

def compute_threat_score(conn, ip, candidates, now):
    """
    Additive threat score (0-100), weighted by rule confidence.
    History bonuses apply only when the IP has prior activity.
    """
    if not candidates:
        return 0
    score = sum(int(THREAT_WEIGHTS.get(t, 20) * conf) for t, _, _, conf in candidates)
    # Recent alerts from this IP (last 10 min) — use Python-side cutoff to avoid
    # SQLite datetime() vs isoformat() 'T' separator comparison issues
    recent_cutoff = (now - timedelta(minutes=10)).isoformat()
    recent_alert_count = conn.execute(
        "SELECT COUNT(*) c FROM alerts WHERE ip=? AND timestamp > ?", (ip, recent_cutoff)
    ).fetchone()["c"]
    if recent_alert_count >= 1:
        score += REPEATED_BEHAVIOR_BONUS
    if recent_alert_count >= 3:
        score += REPEATED_BEHAVIOR_BONUS  # Double bonus for persistent repeat attacks
    if conn.execute(
        "SELECT 1 FROM incidents WHERE ip=? LIMIT 1", (ip,)
    ).fetchone():
        score += PREVIOUS_INCIDENT_BONUS
    if len(candidates) > 1:
        score += MULTI_RULE_BONUS
    return min(100, score)

def threat_score_label(score):
    if score >= RESPONSE_TIER_BLOCK:      return "CRITICAL"
    if score >= RESPONSE_TIER_RATE_LIMIT: return "HIGH"
    if score >= RESPONSE_TIER_MONITOR:    return "MEDIUM"
    if score >= 21:                       return "LOW"
    return "INFORMATIONAL"

def commit_detections(conn, ip, candidates, now, settings):
    """
    Writes alerts and incidents to the DB, then selects a single coordinated
    response action based on the aggregate threat score.
    Returns (rule_triggered_csv, primary_incident_id, response_taken, threat_score).
    """
    if not candidates:
        return None, None, "NONE", 0

    iso = now.isoformat()
    rules_fired = []
    primary_incident_id = None
    incident_ids = []
    group_cutoff    = (now - timedelta(minutes=10)).isoformat()
    throttle_cutoff = (now - timedelta(seconds=ALERT_THROTTLE)).isoformat()

    threat_score = compute_threat_score(conn, ip, candidates, now)

    for attack_type, severity, reason, confidence in candidates:
        rules_fired.append(attack_type)

        recent_alert = conn.execute(
            "SELECT * FROM alerts WHERE ip=? AND attack_type=? AND timestamp>? ORDER BY id DESC LIMIT 1",
            (ip, attack_type, throttle_cutoff),
        ).fetchone()

        incident = conn.execute(
            "SELECT * FROM incidents WHERE ip=? AND attack_type=? "
            "AND status NOT IN ('CLOSED','FALSE_POSITIVE') AND updated_at>?",
            (ip, attack_type, group_cutoff),
        ).fetchone()

        if incident:
            inc_id = incident["id"]
            new_alert_count   = incident["alert_count"] + (0 if recent_alert else 1)
            new_request_count = (incident["request_count"] or 0) + 1
            peak_score        = max(incident["severity_score"] or 0, threat_score)
            conn.execute(
                "UPDATE incidents SET updated_at=?, last_seen=?, alert_count=?, "
                "request_count=?, severity_score=? WHERE id=?",
                (iso, iso, new_alert_count, new_request_count, peak_score, inc_id),
            )
        else:
            conn.execute(
                "INSERT INTO incidents (created_at,updated_at,ip,attack_type,status,alert_count,"
                "severity_score,request_count,first_seen,last_seen,summary) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (iso, iso, ip, attack_type, "OPEN", 1, threat_score, 1, iso, iso, reason),
            )
            inc_id = conn.execute("SELECT last_insert_rowid() id").fetchone()["id"]
            _push_notif(
                type_="INCIDENT",
                title=f"New Incident: {attack_type.replace('_', ' ').title()} from {ip}",
                detail=reason,
                severity=severity,
                incident_id=inc_id,
                ip=ip,
            )

        if recent_alert:
            conn.execute(
                "UPDATE alerts SET count=count+1, last_seen=?, reason=?, severity=?, threat_score=? WHERE id=?",
                (iso, reason, severity, threat_score, recent_alert["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO alerts (timestamp,ip,attack_type,severity,reason,incident_id,"
                "count,first_seen,last_seen,threat_score) VALUES (?,?,?,?,?,?,1,?,?,?)",
                (iso, ip, attack_type, severity, reason, inc_id, iso, iso, threat_score),
            )

        incident_ids.append(inc_id)
        if primary_incident_id is None:
            primary_incident_id = inc_id

    # ── ONE coordinated response per request, based on aggregate score ───────
    response_taken  = "NONE"
    response_reason = None
    unique_incidents = sorted(set(incident_ids))

    if settings["auto_response_enabled"] and threat_score >= 21:
        if threat_score >= RESPONSE_TIER_BLOCK:
            already_blocked = conn.execute("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,)).fetchone()
            if not already_blocked:
                conn.execute(
                    "INSERT OR IGNORE INTO blocked_ips (ip, reason, blocked_at, blocked_by) VALUES (?,?,?,?)",
                    (ip, f"Auto-blocked: threat score {threat_score}", iso, "SYSTEM"),
                )
            response_taken  = "AUTO_BLOCKED"
            response_reason = f"Threat score {threat_score} exceeded block threshold ({RESPONSE_TIER_BLOCK}+)."
            for inc_id in unique_incidents:
                conn.execute(
                    "UPDATE incidents SET status='CONTAINED' WHERE id=? AND status='OPEN'", (inc_id,)
                )
        elif threat_score >= RESPONSE_TIER_RATE_LIMIT:
            until = (now + timedelta(seconds=180)).isoformat()
            conn.execute(
                "INSERT INTO rate_limits (ip,max_per_window,window_seconds,limited_until,"
                "created_at,created_by,reason) VALUES (?,?,?,?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET max_per_window=excluded.max_per_window,"
                "window_seconds=excluded.window_seconds, limited_until=excluded.limited_until,"
                "created_at=excluded.created_at, created_by=excluded.created_by, reason=excluded.reason",
                (ip, 5, 10, until, iso, "SYSTEM", f"Auto rate-limited — threat score {threat_score}"),
            )
            response_taken  = "AUTO_RATE_LIMITED"
            response_reason = f"Threat score {threat_score} reached rate-limit threshold."
        elif threat_score >= RESPONSE_TIER_MONITOR:
            response_taken  = "MONITORING_INCREASED"
            response_reason = f"Threat score {threat_score}: incident flagged for analyst review."
            for inc_id in unique_incidents:
                conn.execute("UPDATE incidents SET elevated=1 WHERE id=?", (inc_id,))
        else:
            response_taken  = "ALERT_RAISED"
            response_reason = f"Threat score {threat_score}: alert raised, no containment required yet."

        for inc_id in unique_incidents:
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
                (iso, "SYSTEM", response_taken, response_reason, ip, inc_id),
            )
        _sev_map = {"AUTO_BLOCKED": "CRITICAL", "AUTO_RATE_LIMITED": "HIGH",
                    "MONITORING_INCREASED": "MEDIUM", "ALERT_RAISED": "LOW"}
        _titles  = {
            "AUTO_BLOCKED":        f"IP Blocked: {ip}",
            "AUTO_RATE_LIMITED":   f"Rate Limited: {ip}",
            "MONITORING_INCREASED":f"Elevated Monitoring: {ip}",
            "ALERT_RAISED":        f"Alert Raised: {ip}",
        }
        _push_notif(
            type_="RESPONSE",
            title=_titles.get(response_taken, response_taken),
            detail=response_reason,
            severity=_sev_map.get(response_taken, "INFO"),
            incident_id=primary_incident_id,
            ip=ip,
        )

    return ",".join(sorted(set(rules_fired))), primary_incident_id, response_taken, threat_score


# ─── REPORTING HELPERS ────────────────────────────────────────────────────────
def human_duration(start_iso, end_iso):
    try:
        s = datetime.fromisoformat(start_iso)
        e = datetime.fromisoformat(end_iso)
        secs = max(0, int((e - s).total_seconds()))
    except Exception:
        return "an unknown duration"
    if secs < 60:
        return f"{secs}s"
    m, s = divmod(secs, 60)
    if m < 60:
        return f"{m}m {s}s"
    h, m = divmod(m, 60)
    return f"{h}h {m}m"

def build_ioc(inc, logs_rows):
    rule_set = set()
    for r in logs_rows:
        if r["rule_triggered"]:
            for tok in r["rule_triggered"].split(","):
                if tok:
                    rule_set.add(tok)
    triggered_rules = sorted(rule_set)
    target_endpoints = sorted(set(r["endpoint"] for r in logs_rows)) or [inc["ip"]]
    return {
        "observed_ip": inc["ip"],
        "attack_type": inc["attack_type"],
        "target_endpoints": target_endpoints,
        "request_count": inc["request_count"] or len(logs_rows) or 1,
        "first_seen": inc["first_seen"] or inc["created_at"],
        "last_seen": inc["last_seen"] or inc["updated_at"],
        "triggered_rules": triggered_rules or [inc["attack_type"]],
    }

def executive_summary(inc, ioc):
    dur = human_duration(ioc["first_seen"], ioc["last_seen"])
    targets = ", ".join(ioc["target_endpoints"][:3])
    return (
        f"{inc['attack_type'].replace('_', ' ').title()} activity detected from {inc['ip']} "
        f"targeting {targets}. {inc['alert_count']} alert(s) recorded across "
        f"{ioc['request_count']} request(s) over {dur}. Current status: {inc['status']}."
    )

def render_incident_markdown(d):
    lines = [
        f"# Incident #{d['id']} — {d['attack_type'].replace('_', ' ').title()}",
        "",
        f"**Status:** {d['status']}",
        f"**Severity Score:** {d['severity_score']}/100",
        f"**Source IP:** {d['ip']}",
        f"**First Seen:** {d['first_seen']}",
        f"**Last Seen:** {d['last_seen']}",
        f"**Alert Count:** {d['alert_count']}",
        f"**Request Count:** {d['ioc']['request_count']}",
        "",
        "## Executive Summary",
        d["executive_summary"],
        "",
        "## Triggered Rules",
    ]
    lines += [f"- {r}" for r in d["triggered_rules"]] or ["- none"]
    lines += ["", "## IOC Details",
               f"- Observed IP: {d['ioc']['observed_ip']}",
               f"- Target Endpoints: {', '.join(d['ioc']['target_endpoints'])}",
               "", "## Timeline"]
    lines += [f"- `{t['timestamp']}` [{t['type']}] {t['label']} — {t.get('detail', '')}" for t in d["timeline"]] or ["- no events"]
    lines += ["", "## Response History"]
    lines += [f"- `{r['timestamp']}` {r['action']} by {r['actor']}: {r['detail']}" for r in d["response_history"]] or ["- no response actions yet"]
    lines += ["", "## Recommended Next Actions"]
    lines += [f"- {a}" for a in d["recommended_actions"]]
    return "\n".join(lines)

# ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
@app.middleware("http")
async def logging_middleware(request: Request, call_next):
    ip = client_ip(request)

    # 127.0.0.1 / ::1 / localhost is completely excluded from security
    # analysis: no logging, no detection, no blocking, no rate limiting, no
    # metrics. This is the analyst's own machine talking to its own backend
    # (the dashboard itself, or a developer poking around) — it is never
    # "traffic entering the platform" and must never appear anywhere in the
    # UI. Only attacker.py's simulated traffic (which uses a non-local source
    # IP by default — see attacker.py) is ever analyzed or displayed. This
    # also removes the dashboard's own constant polling from the database
    # entirely, which is the dominant source of write load and was the main
    # cause of intermittent "failed to fetch" errors under concurrent use.
    if ip in LOCAL_IPS:
        return await call_next(request)

    endpoint = request.url.path
    method = request.method
    now = datetime.utcnow()
    ts = now.isoformat()
    start_perf = time.perf_counter()

    # An authenticated analyst session (valid Bearer token) from a non-local
    # IP — e.g. a remote dashboard in the External Machine Mode setup — is
    # also exempt from blocking, rate limiting, and detection, so its own
    # polling can never trigger a false-positive scan/flood alert. It is
    # still logged to Network Activity like any other non-local traffic.
    trusted = endpoint != "/login" and bool(get_current_user(request.headers.get("authorization")))

    # Block/rate-limit enforcement runs for ALL non-local endpoints (no exceptions).
    # A blocked IP is rejected immediately, before any logging or detection.
    if not trusted:
        try:
            # Clean up expired temporary blocks (tagged with [TEMP until <iso>] in reason)
            with get_db() as conn:
                temp_blocks = conn.execute(
                    "SELECT ip, reason FROM blocked_ips WHERE reason LIKE '[TEMP until%'"
                ).fetchall()
                for tb in temp_blocks:
                    try:
                        expiry_str = tb["reason"].split("[TEMP until ")[1].split("]")[0]
                        if expiry_str < ts:
                            conn.execute("DELETE FROM blocked_ips WHERE ip=?", (tb["ip"],))
                            conn.execute(
                                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
                                (ts, "SYSTEM", "TEMP_BLOCK_EXPIRED", f"Temporary block on {tb['ip']} expired", tb["ip"]),
                            )
                            _push_notif("STATUS_CHANGE", f"Temp Block Expired: {tb['ip']}",
                                        "Temporary block has expired, IP is now unblocked.", "INFO", ip=tb["ip"])
                    except Exception:
                        pass
        except Exception:
            pass

        try:
            with get_db() as conn:
                blocked = conn.execute("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,)).fetchone()
            if blocked:
                # Return 403 immediately. Do NOT log, alert, or create incidents for blocked IPs.
                # The attacker gets a wall of silence — no traffic reaches the application layer.
                logger.debug(f"Blocked IP {ip} rejected on {endpoint}")
                return JSONResponse({"detail": "Forbidden - IP Blocked"}, status_code=403)

            with get_db() as conn:
                rl = conn.execute("SELECT * FROM rate_limits WHERE ip=? AND limited_until>?", (ip, ts)).fetchone()
            if rl:
                with get_db() as conn:
                    recent = count_logs(conn, ip, (now - timedelta(seconds=rl["window_seconds"])).isoformat())
                if recent >= rl["max_per_window"]:
                    with get_db() as conn:
                        conn.execute(
                            "INSERT INTO request_logs (timestamp,ip,endpoint,method,payload,status_code,user_agent,rule_triggered,incident_id,response_taken,latency_ms) "
                            "VALUES (?,?,?,?,?,?,?,NULL,NULL,'RATE_LIMITED',?)",
                            (ts, ip, endpoint, method, None, 429, request.headers.get("user-agent"), int((time.perf_counter() - start_perf) * 1000)),
                        )
                    return JSONResponse({"detail": "Rate Limited"}, status_code=429)
        except Exception as e:
            # Fail OPEN on a transient DB hiccup rather than dropping the
            # request — a slow/locked database should degrade gracefully,
            # never take the whole backend down.
            logger.warning(f"Enforcement check failed for {ip} {endpoint}, allowing request through: {e!r}")

    payload = None
    try:
        body = await request.body()
        if body:
            payload = body.decode("utf-8", errors="replace")[:500]
    except Exception:
        pass

    response = await call_next(request)
    status_code = response.status_code
    latency_ms = int((time.perf_counter() - start_perf) * 1000)

    full_payload = (payload or "") + " " + str(request.url.query or "")
    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO request_logs (timestamp,ip,endpoint,method,payload,status_code,user_agent,rule_triggered,incident_id,response_taken,latency_ms) "
                "VALUES (?,?,?,?,?,?,?,NULL,NULL,'NONE',?)",
                (ts, ip, endpoint, method, payload, status_code, request.headers.get("user-agent"), latency_ms),
            )
            log_id = cur.lastrowid

            if not trusted and endpoint not in SKIP_DETECTION:
                try:
                    settings = get_settings_dict(conn)
                    candidates = evaluate_rules(conn, ip, endpoint, full_payload, status_code, request.headers.get("user-agent", ""), now, settings)
                    rule_csv, inc_id, resp_taken, t_score = commit_detections(conn, ip, candidates, now, settings)
                    if rule_csv:
                        conn.execute(
                            "UPDATE request_logs SET rule_triggered=?, incident_id=?, response_taken=?, threat_score=? WHERE id=?",
                            (rule_csv, inc_id, resp_taken, t_score, log_id),
                        )
                except Exception as e:
                    logger.warning(f"Detection engine error for {ip} {endpoint}: {e!r}")
    except Exception as e:
        # Logging itself should never be able to take the response down.
        logger.warning(f"Request logging failed for {ip} {endpoint}: {e!r}")

    return response

# ─── CORE ENDPOINTS (preserved) ───────────────────────────────────────────────
@app.get("/health")
def health():
    uptime_secs = int(time.time() - START_TIME)
    h, rem = divmod(uptime_secs, 3600)
    m, s = divmod(rem, 60)
    with get_db() as conn:
        total_requests = conn.execute("SELECT COUNT(*) c FROM request_logs").fetchone()["c"]
    return {
        "status": "ok",
        "database": "connected",
        "uptime": f"{h:02d}:{m:02d}:{s:02d}",
        "detection_engine": "active",
        "requests_processed": total_requests,
        "version": "2.0",
        "polling_status": "active",
    }

@app.post("/login")
async def login(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    username = body.get("username", "")
    password = body.get("password", "")
    ph = hashlib.sha256(password.encode()).hexdigest()
    ip = client_ip(request)

    with get_db() as conn:
        user = conn.execute(
            "SELECT username, role FROM users WHERE username=? AND password_hash=?",
            (username, ph),
        ).fetchone()

    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = secrets.token_hex(32)
    with get_db() as conn:
        conn.execute(
            "INSERT INTO tokens (token, username, created_at) VALUES (?,?,?)",
            (token, username, time.time()),
        )
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (datetime.utcnow().isoformat(), username, "LOGIN", "Successful login", ip),
        )

    return {"token": token, "username": username, "role": user["role"]}

@app.get("/logs")
def get_logs(
    limit: int = 200,
    ip: Optional[str] = None,
    incident_id: Optional[int] = None,
    attack_type: Optional[str] = None,
    authorization: Optional[str] = Header(None),
):
    require_auth(authorization)
    q = "SELECT * FROM request_logs WHERE 1=1"
    params = []
    if ip:
        q += " AND ip=?"
        params.append(ip)
    if incident_id:
        q += " AND incident_id=?"
        params.append(incident_id)
    if attack_type:
        q += " AND rule_triggered LIKE ?"
        params.append(f"%{attack_type}%")
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_db() as conn:
        rows = conn.execute(q, params).fetchall()
    return [dict(r) for r in rows]

@app.get("/alerts")
def get_alerts(limit: int = 100, ip: Optional[str] = None, authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    q = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if ip:
        q += " AND ip=?"
        params.append(ip)
    q += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_db() as conn:
        rows = conn.execute(q, params).fetchall()
    return [dict(r) for r in rows]

@app.get("/incidents")
def get_incidents(status: Optional[str] = None, authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    q = "SELECT * FROM incidents"
    params = []
    if status:
        q += " WHERE status=?"
        params.append(status.upper())
    q += " ORDER BY id DESC"
    with get_db() as conn:
        rows = conn.execute(q, params).fetchall()
    return [dict(r) for r in rows]

@app.get("/incidents/{incident_id}")
def get_incident_detail(incident_id: int, authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with get_db() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        inc = dict(inc)
        alerts_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM alerts WHERE incident_id=? ORDER BY id ASC", (incident_id,)
        ).fetchall()]
        logs_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM request_logs WHERE incident_id=? ORDER BY id ASC LIMIT 300", (incident_id,)
        ).fetchall()]
        response_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM audit_log WHERE incident_id=? ORDER BY id ASC", (incident_id,)
        ).fetchall()]
        notes_rows = [dict(r) for r in conn.execute(
            "SELECT * FROM incident_notes WHERE incident_id=? ORDER BY id ASC", (incident_id,)
        ).fetchall()]
        related = [dict(r) for r in conn.execute(
            "SELECT id, attack_type, status, severity_score, created_at FROM incidents WHERE ip=? AND id!=? ORDER BY id DESC LIMIT 10",
            (inc["ip"], incident_id),
        ).fetchall()]

    ioc = build_ioc(inc, logs_rows)

    timeline = []
    for a in alerts_rows:
        timeline.append({"timestamp": a["timestamp"], "type": "ALERT", "label": f"{a['attack_type']} · {a['severity']}", "detail": a["reason"]})
    for r in response_rows:
        timeline.append({"timestamp": r["timestamp"], "type": "RESPONSE", "label": r["action"], "detail": r["detail"], "actor": r["actor"]})
    for n in notes_rows:
        timeline.append({"timestamp": n["created_at"], "type": "NOTE", "label": f"Note by {n['author']}", "detail": n["note"]})
    timeline.sort(key=lambda e: e["timestamp"])

    summary = executive_summary(inc, ioc)
    recommended = NEXT_ACTIONS.get(inc["attack_type"], DEFAULT_NEXT_ACTIONS)

    return {
        **inc,
        "executive_summary": summary,
        "ioc": ioc,
        "timeline": timeline,
        "triggered_rules": ioc["triggered_rules"],
        "related_alerts": alerts_rows,
        "related_logs": logs_rows,
        "response_history": response_rows,
        "notes": notes_rows,
        "related_incidents": related,
        "recommended_actions": recommended,
    }

@app.post("/incidents/{incident_id}/status")
async def set_incident_status(incident_id: int, request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        body = {}
    status = (body.get("status") or "").upper()
    note = body.get("note")
    if status not in ALLOWED_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid status. Allowed: {sorted(ALLOWED_STATUSES)}")

    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.execute("UPDATE incidents SET status=?, updated_at=? WHERE id=?", (status, ts, incident_id))
        detail = f"Incident #{incident_id} set to {status}" + (f" — {note}" if note else "")
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
            (ts, user, "STATUS_CHANGE", detail, inc["ip"], incident_id),
        )
    _sev_map = {"CLOSED": "INFO", "FALSE_POSITIVE": "INFO", "CONTAINED": "MEDIUM", "INVESTIGATING": "HIGH", "OPEN": "HIGH"}
    _push_notif(
        type_="STATUS_CHANGE",
        title=f"Incident #{incident_id} → {status}",
        detail=detail,
        severity=_sev_map.get(status, "INFO"),
        incident_id=incident_id,
        ip=inc["ip"] if inc else None,
    )
    return {"message": f"Incident {incident_id} set to {status}"}

@app.post("/incidents/{incident_id}/close")
async def close_incident(incident_id: int, authorization: Optional[str] = Header(None)):
    # Legacy alias preserved for backward compatibility
    user = require_auth(authorization)
    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.execute("UPDATE incidents SET status='CLOSED', updated_at=? WHERE id=?", (ts, incident_id))
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
            (ts, user, "STATUS_CHANGE", f"Closed incident #{incident_id}", inc["ip"], incident_id),
        )
    return {"message": f"Incident {incident_id} closed"}

@app.post("/incidents/{incident_id}/notes")
async def add_incident_note(incident_id: int, request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    note = (body.get("note") or "").strip()
    if not note:
        raise HTTPException(status_code=400, detail="note is required")
    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        inc = conn.execute("SELECT id, ip FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not inc:
            raise HTTPException(status_code=404, detail="Incident not found")
        conn.execute(
            "INSERT INTO incident_notes (incident_id,author,note,created_at) VALUES (?,?,?,?)",
            (incident_id, user, note, ts),
        )
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
            (ts, user, "NOTE_ADDED", note[:200], inc["ip"], incident_id),
        )
    return {"message": "Note added"}

@app.get("/incidents/{incident_id}/export")
def export_incident(incident_id: int, format: str = "json", authorization: Optional[str] = Header(None)):
    detail = get_incident_detail(incident_id, authorization)
    if format == "markdown":
        md = render_incident_markdown(detail)
        return Response(content=md, media_type="text/markdown",
                         headers={"Content-Disposition": f"attachment; filename=incident_{incident_id}.md"})
    return JSONResponse(content=detail,
                         headers={"Content-Disposition": f"attachment; filename=incident_{incident_id}.json"})

# ─── RESPONSE CENTER ──────────────────────────────────────────────────────────
@app.get("/blocked-ips")
def get_blocked_ips(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM blocked_ips ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/response/block")
async def manual_block(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    ip = (body.get("ip") or "").strip()
    reason = body.get("reason") or "Manually blocked by analyst"
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blocked_ips (ip,reason,blocked_at,blocked_by) VALUES (?,?,?,?)",
            (ip, reason, ts, user),
        )
        conn.execute(
            "UPDATE incidents SET status='CONTAINED', updated_at=? WHERE ip=? AND status NOT IN ('CLOSED','FALSE_POSITIVE')",
            (ts, ip),
        )
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (ts, user, "BLOCK", f"Manually blocked {ip}: {reason}", ip),
        )
    return {"message": f"IP {ip} blocked"}

@app.post("/unblock/{ip}")
def unblock_ip(ip: str, authorization: Optional[str] = Header(None)):
    # Preserved original route
    user = require_auth(authorization)
    with get_db() as conn:
        result = conn.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="IP not found in block list")
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (datetime.utcnow().isoformat(), user, "UNBLOCK", f"Unblocked IP: {ip}", ip),
        )
    return {"message": f"IP {ip} unblocked"}

@app.get("/rate-limits")
def get_rate_limits(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM rate_limits ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]

@app.post("/response/rate-limit")
async def rate_limit_ip(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    ip = (body.get("ip") or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    max_per_window = int(body.get("max_per_window", 5))
    window_seconds = int(body.get("window_seconds", 10))
    duration_seconds = int(body.get("duration_seconds", 300))
    reason = body.get("reason") or "Rate limited by analyst"
    ts = datetime.utcnow().isoformat()
    limited_until = (datetime.utcnow() + timedelta(seconds=duration_seconds)).isoformat()
    with get_db() as conn:
        conn.execute(
            """INSERT INTO rate_limits (ip,max_per_window,window_seconds,limited_until,created_at,created_by,reason)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET max_per_window=excluded.max_per_window,
                   window_seconds=excluded.window_seconds, limited_until=excluded.limited_until,
                   created_at=excluded.created_at, created_by=excluded.created_by, reason=excluded.reason""",
            (ip, max_per_window, window_seconds, limited_until, ts, user, reason),
        )
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (ts, user, "RATE_LIMIT", f"Rate limited {ip}: max {max_per_window} requests / {window_seconds}s for {duration_seconds}s", ip),
        )
    return {"message": f"IP {ip} rate limited"}

@app.post("/response/rate-limit/{ip}/remove")
def remove_rate_limit(ip: str, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    with get_db() as conn:
        result = conn.execute("DELETE FROM rate_limits WHERE ip=?", (ip,))
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Rate limit not found")
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (datetime.utcnow().isoformat(), user, "RATE_LIMIT_REMOVE", f"Removed rate limit for {ip}", ip),
        )
    return {"message": f"Rate limit removed for {ip}"}

# ─── REPLAY LAB ───────────────────────────────────────────────────────────────
@app.get("/replay")
def replay(ip: Optional[str] = None, incident_id: Optional[int] = None, limit: int = 500,
           authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    if not ip and not incident_id:
        raise HTTPException(status_code=400, detail="Provide ip or incident_id")
    if ip in LOCAL_IPS:
        # Localhost is excluded from the platform entirely — never show it in
        # Replay Lab even if an unrelated audit entry (e.g. an analyst LOGIN)
        # happens to share that IP.
        return {"ip": ip, "incident_id": incident_id, "event_count": 0, "events": []}

    with get_db() as conn:
        if incident_id and not ip:
            inc = conn.execute("SELECT ip FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            ip = inc["ip"]
        logs = conn.execute("SELECT * FROM request_logs WHERE ip=? ORDER BY id ASC LIMIT ?", (ip, limit)).fetchall()
        alerts_rows = conn.execute("SELECT * FROM alerts WHERE ip=? ORDER BY id ASC", (ip,)).fetchall()
        audit_rows = conn.execute("SELECT * FROM audit_log WHERE ip=? ORDER BY id ASC", (ip,)).fetchall()

    events = []
    for r in logs:
        detail = f"HTTP {r['status_code']}"
        if r["rule_triggered"]:
            detail += f" · rule: {r['rule_triggered']}"
        events.append({"timestamp": r["timestamp"], "type": "REQUEST", "label": f"{r['method']} {r['endpoint']}",
                       "detail": detail, "ref_id": r["id"], "incident_id": r["incident_id"]})
    for a in alerts_rows:
        events.append({"timestamp": a["timestamp"], "type": "ALERT", "label": f"{a['attack_type']} ({a['severity']})",
                       "detail": a["reason"], "ref_id": a["id"], "incident_id": a["incident_id"]})
    for au in audit_rows:
        # When replaying a specific incident, only show audit entries linked to that incident
        # or with no incident_id (IP-level actions). Exclude entries from other incidents
        # to prevent timeline pollution from unrelated events on the same IP.
        if incident_id and au["incident_id"] and au["incident_id"] != incident_id:
            continue
        events.append({"timestamp": au["timestamp"], "type": "RESPONSE", "label": au["action"],
                       "detail": au["detail"], "ref_id": au["id"], "incident_id": au["incident_id"]})

    events.sort(key=lambda e: e["timestamp"])
    return {"ip": ip, "incident_id": incident_id, "event_count": len(events), "events": events}

# ─── REPORTING ────────────────────────────────────────────────────────────────
@app.get("/report")
def get_report(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    now_iso = datetime.utcnow().isoformat()
    with get_db() as conn:
        total_requests = conn.execute("SELECT COUNT(*) c FROM request_logs").fetchone()["c"]
        total_alerts = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        total_incidents = conn.execute("SELECT COUNT(*) c FROM incidents").fetchone()["c"]
        blocked_count = conn.execute("SELECT COUNT(*) c FROM blocked_ips").fetchone()["c"]
        rate_limited_count = conn.execute("SELECT COUNT(*) c FROM rate_limits WHERE limited_until>?", (now_iso,)).fetchone()["c"]

        open_incidents = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status='OPEN'").fetchone()["c"]
        investigating_incidents = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status='INVESTIGATING'").fetchone()["c"]
        contained_incidents = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status='CONTAINED'").fetchone()["c"]
        closed_incidents = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status='CLOSED'").fetchone()["c"]
        false_positive_count = conn.execute("SELECT COUNT(*) c FROM incidents WHERE status='FALSE_POSITIVE'").fetchone()["c"]

        attack_breakdown = conn.execute(
            "SELECT attack_type, COUNT(*) as count, MAX(severity) as max_severity FROM alerts GROUP BY attack_type"
        ).fetchall()
        top_ips = conn.execute(
            "SELECT ip, COUNT(*) as count FROM request_logs GROUP BY ip ORDER BY count DESC LIMIT 10"
        ).fetchall()
        top_endpoints = conn.execute(
            "SELECT endpoint, COUNT(*) as count FROM request_logs GROUP BY endpoint ORDER BY count DESC LIMIT 10"
        ).fetchall()

        critical_alerts = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='CRITICAL'").fetchone()["c"]
        high_alerts = conn.execute("SELECT COUNT(*) c FROM alerts WHERE severity='HIGH'").fetchone()["c"]
        block_actions = conn.execute("SELECT COUNT(*) c FROM audit_log WHERE action IN ('BLOCK','AUTO_BLOCK','AUTO_BLOCKED')").fetchone()["c"]
        unblock_actions = conn.execute("SELECT COUNT(*) c FROM audit_log WHERE action='UNBLOCK'").fetchone()["c"]

        minute_ago = (datetime.utcnow() - timedelta(minutes=1)).isoformat()
        requests_per_minute = conn.execute("SELECT COUNT(*) c FROM request_logs WHERE timestamp>?", (minute_ago,)).fetchone()["c"]
        avg_latency_row = conn.execute(
            "SELECT AVG(latency_ms) a FROM (SELECT latency_ms FROM request_logs WHERE latency_ms IS NOT NULL ORDER BY id DESC LIMIT 200)"
        ).fetchone()
        avg_latency_ms = round(avg_latency_row["a"], 1) if avg_latency_row and avg_latency_row["a"] is not None else None

        # CRITICAL only for truly active (OPEN/INVESTIGATING) high-severity incidents
        # CONTAINED = attacker blocked, no longer an active threat
        active_critical = conn.execute(
            "SELECT COUNT(*) c FROM incidents WHERE status IN ('OPEN','INVESTIGATING') AND severity_score>=81"
        ).fetchone()["c"]
        active_open = conn.execute(
            "SELECT COUNT(*) c FROM incidents WHERE status IN ('OPEN','INVESTIGATING')"
        ).fetchone()["c"]
        active_contained = conn.execute(
            "SELECT COUNT(*) c FROM incidents WHERE status='CONTAINED'"
        ).fetchone()["c"]
        if active_critical > 0:
            threat_level = "CRITICAL"
        elif active_open >= 3:
            threat_level = "MULTIPLE_INCIDENTS"
        elif active_open >= 1:
            threat_level = "SUSPICIOUS"
        elif active_contained > 0:
            threat_level = "CONTAINED"
        else:
            threat_level = "NORMAL"

        latest_analyst_action = conn.execute(
            "SELECT * FROM audit_log WHERE actor!='SYSTEM' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        latest_automatic_response = conn.execute(
            "SELECT * FROM audit_log WHERE actor='SYSTEM' AND action IN "
            "('AUTO_BLOCK','AUTO_RATE_LIMITED','AUTO_BLOCKED','MONITORING_INCREASED','ALERT_RAISED') ORDER BY id DESC LIMIT 1"
        ).fetchone()
        latest_investigation = conn.execute(
            "SELECT id, ip, attack_type, status, severity_score, updated_at FROM incidents WHERE status='INVESTIGATING' ORDER BY updated_at DESC LIMIT 1"
        ).fetchone()

    return {
        "total_requests": total_requests,
        "total_alerts": total_alerts,
        "total_incidents": total_incidents,
        "blocked_ip_count": blocked_count,
        "rate_limited_count": rate_limited_count,
        "open_incidents": open_incidents,
        "investigating_incidents": investigating_incidents,
        "contained_incidents": contained_incidents,
        "closed_incidents": closed_incidents,
        "false_positive_count": false_positive_count,
        "critical_alerts": critical_alerts,
        "high_alerts": high_alerts,
        "block_actions": block_actions,
        "unblock_actions": unblock_actions,
        "attack_breakdown": [dict(r) for r in attack_breakdown],
        "top_ips": [dict(r) for r in top_ips],
        "top_endpoints": [dict(r) for r in top_endpoints],
        "requests_per_minute": requests_per_minute,
        "avg_latency_ms": avg_latency_ms,
        "threat_level": threat_level,
        "latest_analyst_action": dict(latest_analyst_action) if latest_analyst_action else None,
        "latest_automatic_response": dict(latest_automatic_response) if latest_automatic_response else None,
        "latest_investigation": dict(latest_investigation) if latest_investigation else None,
    }

@app.get("/report/export")
def export_report(format: str = "json", authorization: Optional[str] = Header(None)):
    rep = get_report(authorization)
    if format == "markdown":
        lines = [
            "# BLACKHAWK SOC — Threat Report",
            f"_Generated: {(datetime.utcnow() + timedelta(hours=5, minutes=30)).strftime('%Y-%m-%d %H:%M:%S')} IST_",
            "",
            "## Summary Statistics",
            f"- Total Requests: {rep['total_requests']}",
            f"- Total Alerts: {rep['total_alerts']}",
            f"- Total Incidents: {rep['total_incidents']}",
            f"- Open: {rep['open_incidents']} · Investigating: {rep['investigating_incidents']} · "
            f"Contained: {rep['contained_incidents']} · Closed: {rep['closed_incidents']} · "
            f"False Positive: {rep['false_positive_count']}",
            f"- Blocked IPs: {rep['blocked_ip_count']} · Rate Limited IPs: {rep['rate_limited_count']}",
            f"- Critical Alerts: {rep['critical_alerts']} · High Alerts: {rep['high_alerts']}",
            "",
            "## Attack Type Breakdown",
        ]
        lines += [f"- {a['attack_type']}: {a['count']} (max severity {a['max_severity']})" for a in rep["attack_breakdown"]] or ["- none"]
        lines += ["", "## Top Source IPs"]
        lines += [f"- {i['ip']}: {i['count']} requests" for i in rep["top_ips"]] or ["- none"]
        lines += ["", "## Top Targeted Endpoints"]
        lines += [f"- {e['endpoint']}: {e['count']} requests" for e in rep["top_endpoints"]] or ["- none"]
        lines += ["", "## Response Statistics",
                  f"- Block actions: {rep['block_actions']}",
                  f"- Unblock actions: {rep['unblock_actions']}"]
        md = "\n".join(lines)
        return Response(content=md, media_type="text/markdown",
                         headers={"Content-Disposition": "attachment; filename=blackhawk_report.md"})
    return JSONResponse(content=rep, headers={"Content-Disposition": "attachment; filename=blackhawk_report.json"})

@app.get("/audit-log")
def get_audit_log(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return [dict(r) for r in rows]

# ─── SETTINGS ─────────────────────────────────────────────────────────────────
@app.get("/settings")
def get_settings_endpoint(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with get_db() as conn:
        return get_settings_dict(conn)

@app.post("/settings")
async def update_settings(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    allowed_keys = set(DEFAULT_SETTINGS.keys())
    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        changed = []
        for k, v in body.items():
            if k not in allowed_keys:
                continue
            sval = "true" if v is True else "false" if v is False else str(v)
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (k, sval, ts),
            )
            changed.append(k)
        if changed:
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
                (ts, user, "SETTINGS_UPDATE", f"Updated settings: {', '.join(changed)}", None),
            )
        result = get_settings_dict(conn)
    return result

# ─── NOTIFICATIONS SYSTEM ────────────────────────────────────────────────────
# In-memory ring buffer of SOC notifications (max 100). Cleared on restart.
# Events are added by backend operations (auto-block, new incident, resolution).
import threading
_notif_lock = threading.Lock()
_notifications: list[dict] = []
_notif_seq = 0

def _push_notif(type_: str, title: str, detail: str, severity: str = "INFO", incident_id=None, ip=None):
    global _notif_seq
    with _notif_lock:
        _notif_seq += 1
        _notifications.append({
            "id": _notif_seq,
            "type": type_,
            "title": title,
            "detail": detail,
            "severity": severity,
            "incident_id": incident_id,
            "ip": ip,
            "timestamp": datetime.utcnow().isoformat(),
            "read": False,
        })
        if len(_notifications) > 100:
            _notifications.pop(0)

@app.get("/notifications")
def get_notifications(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with _notif_lock:
        return list(reversed(_notifications))

@app.post("/notifications/mark-read")
async def mark_notifications_read(request: Request, authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        body = {}
    ids = body.get("ids")  # None = mark all read
    with _notif_lock:
        for n in _notifications:
            if ids is None or n["id"] in ids:
                n["read"] = True
    return {"message": "Marked read"}

@app.delete("/notifications")
def clear_notifications(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    with _notif_lock:
        _notifications.clear()
    return {"message": "Cleared"}

# ─── EXTENDED RESPONSE ACTIONS ───────────────────────────────────────────────

WATCHLIST: dict[str, dict] = {}   # ip -> {reason, added_at, added_by, level}
QUARANTINE: dict[str, dict] = {}  # ip -> {reason, added_at, added_by}

@app.get("/watchlist")
def get_watchlist(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    return list(WATCHLIST.values())

@app.post("/response/watchlist")
async def add_to_watchlist(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    ip = (body.get("ip") or "").strip()
    reason = body.get("reason") or "Added to watchlist"
    level = body.get("level") or "MONITOR"  # MONITOR | ELEVATED | CRITICAL
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    ts = datetime.utcnow().isoformat()
    WATCHLIST[ip] = {"ip": ip, "reason": reason, "level": level, "added_at": ts, "added_by": user}
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (ts, user, "WATCHLIST_ADD", f"Added {ip} to watchlist [{level}]: {reason}", ip),
        )
    return {"message": f"IP {ip} added to watchlist at level {level}"}

@app.post("/response/watchlist/{ip}/remove")
def remove_from_watchlist(ip: str, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    if ip not in WATCHLIST:
        raise HTTPException(status_code=404, detail="IP not in watchlist")
    WATCHLIST.pop(ip)
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (datetime.utcnow().isoformat(), user, "WATCHLIST_REMOVE", f"Removed {ip} from watchlist", ip),
        )
    return {"message": f"IP {ip} removed from watchlist"}

@app.get("/quarantine")
def get_quarantine(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    return list(QUARANTINE.values())

@app.post("/response/quarantine")
async def add_to_quarantine(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    ip = (body.get("ip") or "").strip()
    reason = body.get("reason") or "Quarantined for investigation"
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    ts = datetime.utcnow().isoformat()
    QUARANTINE[ip] = {"ip": ip, "reason": reason, "added_at": ts, "added_by": user}
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (ts, user, "QUARANTINE", f"Quarantined {ip}: {reason}", ip),
        )
    return {"message": f"IP {ip} quarantined"}

@app.post("/response/quarantine/{ip}/remove")
def remove_from_quarantine(ip: str, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    if ip not in QUARANTINE:
        raise HTTPException(status_code=404, detail="IP not in quarantine")
    QUARANTINE.pop(ip)
    with get_db() as conn:
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (datetime.utcnow().isoformat(), user, "QUARANTINE_REMOVE", f"Released {ip} from quarantine", ip),
        )
    return {"message": f"IP {ip} released from quarantine"}

@app.post("/response/escalate")
async def escalate_incident(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    incident_id = body.get("incident_id")
    note = body.get("note") or "Escalated to senior analyst"
    ts = datetime.utcnow().isoformat()
    with get_db() as conn:
        if incident_id:
            inc = conn.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if not inc:
                raise HTTPException(status_code=404, detail="Incident not found")
            conn.execute("UPDATE incidents SET status='INVESTIGATING', updated_at=? WHERE id=?", (ts, incident_id))
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
                (ts, user, "ESCALATE", note, inc["ip"], incident_id),
            )
        else:
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
                (ts, user, "ESCALATE", note, None),
            )
    return {"message": "Escalated successfully"}

@app.post("/response/preserve-evidence")
async def preserve_evidence(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    incident_id = body.get("incident_id")
    ip = (body.get("ip") or "").strip()
    ts = datetime.utcnow().isoformat()
    # Snapshot relevant logs to the audit trail as evidence preservation record
    with get_db() as conn:
        if incident_id:
            log_count = conn.execute("SELECT COUNT(*) c FROM request_logs WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            alert_count = conn.execute("SELECT COUNT(*) c FROM alerts WHERE incident_id=?", (incident_id,)).fetchone()["c"]
            inc = conn.execute("SELECT ip FROM incidents WHERE id=?", (incident_id,)).fetchone()
            ev_ip = inc["ip"] if inc else ip
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
                (ts, user, "EVIDENCE_PRESERVED",
                 f"Evidence snapshot: {log_count} request logs, {alert_count} alerts preserved for incident #{incident_id}",
                 ev_ip, incident_id),
            )
        elif ip:
            log_count = conn.execute("SELECT COUNT(*) c FROM request_logs WHERE ip=?", (ip,)).fetchone()["c"]
            conn.execute(
                "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
                (ts, user, "EVIDENCE_PRESERVED", f"Evidence snapshot: {log_count} logs preserved for IP {ip}", ip),
            )
        else:
            raise HTTPException(status_code=400, detail="incident_id or ip required")
    return {"message": "Evidence preserved and logged to audit trail"}

@app.post("/response/temp-block")
async def temp_block_ip(request: Request, authorization: Optional[str] = Header(None)):
    """Temporary block: block the IP for a set duration, then auto-expire (tracked via rate_limits expiry)."""
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    ip = (body.get("ip") or "").strip()
    duration_seconds = int(body.get("duration_seconds") or 300)
    reason = body.get("reason") or f"Temporarily blocked for {duration_seconds}s"
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    ts = datetime.utcnow().isoformat()
    expires = (datetime.utcnow() + timedelta(seconds=duration_seconds)).isoformat()
    with get_db() as conn:
        # Add to blocked_ips with an expiry tracked in the reason field
        conn.execute(
            "INSERT OR REPLACE INTO blocked_ips (ip,reason,blocked_at,blocked_by) VALUES (?,?,?,?)",
            (ip, f"[TEMP until {expires}] {reason}", ts, user),
        )
        # Also set a rate limit to auto-clean post-block
        conn.execute(
            """INSERT INTO rate_limits (ip,max_per_window,window_seconds,limited_until,created_at,created_by,reason)
               VALUES (?,0,1,?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET limited_until=excluded.limited_until, reason=excluded.reason""",
            (ip, expires, ts, user, f"Temp block expires {expires}"),
        )
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,NULL)",
            (ts, user, "TEMP_BLOCK", f"Temporarily blocked {ip} for {duration_seconds}s (expires {expires})", ip),
        )
    return {"message": f"IP {ip} temporarily blocked for {duration_seconds}s", "expires": expires}

@app.post("/response/generate-ioc")
async def generate_ioc_report(request: Request, authorization: Optional[str] = Header(None)):
    user = require_auth(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")
    incident_id = body.get("incident_id")
    if not incident_id:
        raise HTTPException(status_code=400, detail="incident_id required")
    detail = get_incident_detail(incident_id, authorization)
    ts = datetime.utcnow().isoformat()
    ioc_data = detail.get("ioc", {})
    ioc_summary = (
        f"IOC generated for incident #{incident_id}: "
        f"IP={ioc_data.get('observed_ip')}, "
        f"type={ioc_data.get('attack_type')}, "
        f"endpoints={','.join(ioc_data.get('target_endpoints', [])[:5])}, "
        f"first_seen={ioc_data.get('first_seen')}"
    )
    with get_db() as conn:
        inc = conn.execute("SELECT ip FROM incidents WHERE id=?", (incident_id,)).fetchone()
        conn.execute(
            "INSERT INTO audit_log (timestamp,actor,action,detail,ip,incident_id) VALUES (?,?,?,?,?,?)",
            (ts, user, "IOC_GENERATED", ioc_summary, inc["ip"] if inc else None, incident_id),
        )
    return {"message": "IOC generated and logged", "ioc": ioc_data}

# ─── THREAT MAP DATA ──────────────────────────────────────────────────────────

# RFC 5737 / RFC 1918 demo ranges mapped to realistic geo for demonstrations.
# These cover every IP emitted by attacker.py in its default configuration.
# Includes continent for display and filtering on the threat map.
DEMO_IP_GEO = {
    # RFC 1918 private ranges — map to plausible internal/intranet locations
    "10.20.30.40":  {"city": "Mumbai",        "country": "IN", "lat": 19.0760,  "lon": 72.8777,  "region": "South Asia",    "continent": "Asia"},
    "10.0.0.1":     {"city": "Delhi",          "country": "IN", "lat": 28.6139,  "lon": 77.2090,  "region": "South Asia",    "continent": "Asia"},
    "192.168.1.10": {"city": "Bangalore",      "country": "IN", "lat": 12.9716,  "lon": 77.5946,  "region": "South Asia",    "continent": "Asia"},
    "192.168.0.1":  {"city": "Chennai",        "country": "IN", "lat": 13.0827,  "lon": 80.2707,  "region": "South Asia",    "continent": "Asia"},
    # RFC 5737 TEST-NET-1 (192.0.2.0/24) — mapped to Asia-Pacific for demo variety
    "192.0.2.1":    {"city": "Tokyo",          "country": "JP", "lat": 35.6762,  "lon": 139.6503, "region": "East Asia",     "continent": "Asia"},
    "192.0.2.2":    {"city": "Osaka",          "country": "JP", "lat": 34.6937,  "lon": 135.5023, "region": "East Asia",     "continent": "Asia"},
    "192.0.2.50":   {"city": "Beijing",        "country": "CN", "lat": 39.9042,  "lon": 116.4074, "region": "East Asia",     "continent": "Asia"},
    "192.0.2.100":  {"city": "Shanghai",       "country": "CN", "lat": 31.2304,  "lon": 121.4737, "region": "East Asia",     "continent": "Asia"},
    # RFC 5737 TEST-NET-2 (198.51.100.0/24) — mapped to Europe
    "198.51.100.1": {"city": "Berlin",         "country": "DE", "lat": 52.5200,  "lon": 13.4050,  "region": "Central Europe","continent": "Europe"},
    "198.51.100.5": {"city": "London",         "country": "GB", "lat": 51.5074,  "lon": -0.1278,  "region": "Western Europe","continent": "Europe"},
    "198.51.100.10":{"city": "Paris",          "country": "FR", "lat": 48.8566,  "lon": 2.3522,   "region": "Western Europe","continent": "Europe"},
    "198.51.100.20":{"city": "Amsterdam",      "country": "NL", "lat": 52.3676,  "lon": 4.9041,   "region": "Western Europe","continent": "Europe"},
    # RFC 5737 TEST-NET-3 (203.0.113.0/24) — mapped to North America
    "203.0.113.1":  {"city": "Washington DC",  "country": "US", "lat": 38.9072,  "lon": -77.0369, "region": "East Coast US", "continent": "North America"},
    "203.0.113.7":  {"city": "San Francisco",  "country": "US", "lat": 37.3861,  "lon": -122.0839,"region": "West Coast US", "continent": "North America"},
    "203.0.113.10": {"city": "New York",       "country": "US", "lat": 40.7128,  "lon": -74.0060, "region": "East Coast US", "continent": "North America"},
    "203.0.113.25": {"city": "Chicago",        "country": "US", "lat": 41.8781,  "lon": -87.6298, "region": "Midwest US",    "continent": "North America"},
    "203.0.113.50": {"city": "Toronto",        "country": "CA", "lat": 43.6532,  "lon": -79.3832, "region": "North America", "continent": "North America"},
}

@app.get("/threat-map")
def get_threat_map(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    cutoff = (datetime.utcnow() - timedelta(hours=24)).isoformat()
    with get_db() as conn:
        rows = conn.execute(
            """SELECT ip, attack_type, MAX(severity_score) as max_score,
               COUNT(*) as incident_count, MAX(updated_at) as last_seen
               FROM incidents WHERE last_seen > ?
               GROUP BY ip ORDER BY max_score DESC LIMIT 50""",
            (cutoff,),
        ).fetchall()
        blocked_ips_set = {r["ip"] for r in conn.execute("SELECT ip FROM blocked_ips").fetchall()}

    points = []
    for r in rows:
        ip = r["ip"]
        if ip in ("127.0.0.1", "::1", "localhost"):
            continue
        geo = DEMO_IP_GEO.get(ip)
        if not geo:
            # For IPs not in our demo map: show as "Unknown" without fabricating a location
            geo = {"city": "Unknown", "country": "??", "lat": None, "lon": None, "region": "External"}
        points.append({
            "ip": ip,
            "lat": geo["lat"],
            "lon": geo["lon"],
            "city": geo["city"],
            "country": geo["country"],
            "region": geo["region"],
            "continent": geo.get("continent", "Unknown"),
            "attack_type": r["attack_type"],
            "severity_score": r["max_score"] or 0,
            "incident_count": r["incident_count"],
            "last_seen": r["last_seen"],
            "blocked": ip in blocked_ips_set,
            "has_geo": geo["lat"] is not None,
        })

    summary = {
        "total_sources": len(points),
        "geo_located": sum(1 for p in points if p["has_geo"]),
        "blocked": sum(1 for p in points if p["blocked"]),
        "critical_sources": sum(1 for p in points if (p["severity_score"] or 0) >= 81),
    }
    return {"points": points, "summary": summary}

# ─── HEATMAP DATA ────────────────────────────────────────────────────────────

@app.get("/heatmap")
def get_heatmap(authorization: Optional[str] = Header(None)):
    require_auth(authorization)
    now = datetime.utcnow()
    cutoff_24h = (now - timedelta(hours=24)).isoformat()
    cutoff_7d  = (now - timedelta(days=7)).isoformat()

    # IST = UTC+5:30. Shift UTC hour buckets to IST for correct display.
    IST_OFFSET_HOURS = 5
    IST_OFFSET_MINS  = 30

    def utc_hour_to_ist(utc_hour_str):
        """Shift a zero-padded UTC hour string to IST hour (wraps 0-23)."""
        return str((int(utc_hour_str) + IST_OFFSET_HOURS) % 24).zfill(2)

    def utc_hour_min_to_ist_dow(utc_hour_str, utc_dow_str):
        """Return (ist_hour_str, ist_dow_str) accounting for +5:30 crossing midnight."""
        utc_total_mins = int(utc_hour_str) * 60 + IST_OFFSET_MINS
        ist_total_mins = utc_total_mins + IST_OFFSET_HOURS * 60
        day_overflow   = ist_total_mins // (24 * 60)
        ist_hour       = (ist_total_mins % (24 * 60)) // 60
        ist_dow        = (int(utc_dow_str) + day_overflow) % 7
        return str(ist_hour).zfill(2), str(ist_dow)

    with get_db() as conn:
        # 1. Attack frequency by hour-of-day (last 7 days) — fetched in UTC, shifted to IST
        hourly_rows = conn.execute(
            """SELECT strftime('%H', timestamp) as hour, COUNT(*) as count
               FROM request_logs
               WHERE timestamp > ? AND rule_triggered IS NOT NULL AND rule_triggered != ''
               GROUP BY hour ORDER BY hour""",
            (cutoff_7d,),
        ).fetchall()
        hourly = {str(i).zfill(2): 0 for i in range(24)}
        for r in hourly_rows:
            ist_hour = utc_hour_to_ist(r["hour"])
            hourly[ist_hour] = hourly.get(ist_hour, 0) + r["count"]

        # 2. Attack frequency by day-of-week (last 7 days) — shifted to IST day
        dow_rows = conn.execute(
            """SELECT strftime('%w', timestamp) as dow, strftime('%H', timestamp) as hour, COUNT(*) as count
               FROM request_logs
               WHERE timestamp > ? AND rule_triggered IS NOT NULL AND rule_triggered != ''
               GROUP BY dow, hour ORDER BY dow""",
            (cutoff_7d,),
        ).fetchall()
        dow = {"0": 0, "1": 0, "2": 0, "3": 0, "4": 0, "5": 0, "6": 0}
        for r in dow_rows:
            _, ist_dow = utc_hour_min_to_ist_dow(r["hour"], r["dow"])
            dow[ist_dow] = dow.get(ist_dow, 0) + r["count"]

        # 3. Attack type distribution (last 24h)
        type_rows = conn.execute(
            """SELECT attack_type, COUNT(*) as count, MAX(severity_score) as max_sev
               FROM incidents WHERE created_at > ? GROUP BY attack_type ORDER BY count DESC""",
            (cutoff_24h,),
        ).fetchall()

        # 4. Endpoint targeting (last 24h) – top 15 hit endpoints
        endpoint_rows = conn.execute(
            """SELECT endpoint, COUNT(*) as count FROM request_logs
               WHERE timestamp > ? AND rule_triggered IS NOT NULL AND rule_triggered != ''
               GROUP BY endpoint ORDER BY count DESC LIMIT 15""",
            (cutoff_24h,),
        ).fetchall()

        # 5. Severity distribution of incidents (all time)
        sev_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        sev_rows = conn.execute(
            "SELECT severity_score FROM incidents"
        ).fetchall()
        for r in sev_rows:
            s = r["severity_score"] or 0
            if s >= 81: sev_dist["CRITICAL"] += 1
            elif s >= 61: sev_dist["HIGH"] += 1
            elif s >= 41: sev_dist["MEDIUM"] += 1
            else: sev_dist["LOW"] += 1

        # 6. Top source IPs (last 24h)
        ip_rows = conn.execute(
            """SELECT ip, COUNT(*) as count FROM request_logs
               WHERE timestamp > ? AND rule_triggered IS NOT NULL AND rule_triggered != ''
               GROUP BY ip ORDER BY count DESC LIMIT 10""",
            (cutoff_24h,),
        ).fetchall()

        # 7. Request volume last 24h by hour (timeline) — shifted to IST
        timeline_rows_raw = conn.execute(
            """SELECT strftime('%H', timestamp) as hour,
               SUM(CASE WHEN rule_triggered IS NOT NULL AND rule_triggered != '' THEN 1 ELSE 0 END) as attacks,
               COUNT(*) as total
               FROM request_logs WHERE timestamp > ?
               GROUP BY hour ORDER BY hour""",
            (cutoff_24h,),
        ).fetchall()
        # Rebuild with IST-shifted hours
        ist_timeline = {}
        for r in timeline_rows_raw:
            ih = utc_hour_to_ist(r["hour"])
            if ih not in ist_timeline:
                ist_timeline[ih] = {"hour": ih, "attacks": 0, "total": 0}
            ist_timeline[ih]["attacks"] += r["attacks"] or 0
            ist_timeline[ih]["total"]   += r["total"] or 0
        timeline_rows = [ist_timeline[h] for h in sorted(ist_timeline.keys())]

    return {
        "hourly_attack_frequency": [{"hour": k, "count": v} for k, v in sorted(hourly.items())],
        "day_of_week_distribution": [
            {"day": ["Sun","Mon","Tue","Wed","Thu","Fri","Sat"][int(k)], "count": v}
            for k, v in sorted(dow.items())
        ],
        "attack_type_distribution": [dict(r) for r in type_rows],
        "endpoint_targeting": [dict(r) for r in endpoint_rows],
        "severity_distribution": [{"label": k, "count": v} for k, v in sev_dist.items()],
        "top_source_ips": [dict(r) for r in ip_rows],
        "hourly_timeline_24h": timeline_rows,
    }

# ─── PDF EXPORT ───────────────────────────────────────────────────────────────

def _pdf_styles():
    from reportlab.lib import colors
    styles = getSampleStyleSheet()
    BG = colors.HexColor("#0a0e14")
    ACCENT = colors.HexColor("#00c8ff")
    TEXT = colors.HexColor("#c8d6e5")
    DIM = colors.HexColor("#7a8fa8")
    RED = colors.HexColor("#ff3d5a")
    YELLOW = colors.HexColor("#ffb300")
    GREEN = colors.HexColor("#00e676")

    title_style = ParagraphStyle("BHTitle", parent=styles["Title"],
        fontSize=20, textColor=ACCENT, spaceAfter=4, fontName="Helvetica-Bold")
    sub_style = ParagraphStyle("BHSub", parent=styles["Normal"],
        fontSize=10, textColor=DIM, spaceAfter=12)
    h2_style = ParagraphStyle("BHH2", parent=styles["Heading2"],
        fontSize=13, textColor=ACCENT, spaceBefore=14, spaceAfter=6, fontName="Helvetica-Bold")
    body_style = ParagraphStyle("BHBody", parent=styles["Normal"],
        fontSize=9, textColor=TEXT, spaceAfter=4, leading=14)
    mono_style = ParagraphStyle("BHMono", parent=styles["Normal"],
        fontSize=8, textColor=TEXT, fontName="Courier", spaceAfter=2, leading=12)

    return {"title": title_style, "sub": sub_style, "h2": h2_style,
            "body": body_style, "mono": mono_style,
            "ACCENT": ACCENT, "TEXT": TEXT, "DIM": DIM, "RED": RED,
            "YELLOW": YELLOW, "GREEN": GREEN, "BG": BG}

def _pdf_table_style(s):
    from reportlab.lib import colors
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), s["ACCENT"]),
        ("TEXTCOLOR",  (0, 0), (-1, 0), colors.white),
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",   (0, 0), (-1, 0), 8),
        ("ALIGN",      (0, 0), (-1, -1), "LEFT"),
        ("FONTNAME",   (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",   (0, 1), (-1, -1), 8),
        ("TEXTCOLOR",  (0, 1), (-1, -1), s["TEXT"]),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#111820"), colors.HexColor("#0d1520")]),
        ("GRID",       (0, 0), (-1, -1), 0.25, colors.HexColor("#1e2d3d")),
        ("TOPPADDING",  (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",  (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ])

def build_report_pdf(rep) -> bytes:
    """Generate a full SOC report PDF from the /report data."""
    if not PDF_AVAILABLE:
        return b""
    from reportlab.lib import colors
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)
    s = _pdf_styles()
    story = []

    # Header
    story.append(Paragraph("BLACKHAWK SOC — Threat Report", s["title"]))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} (IST: {(datetime.utcnow() + timedelta(hours=5, minutes=30)).strftime('%Y-%m-%d %H:%M:%S')})", s["sub"]))
    story.append(HRFlowable(width="100%", thickness=1, color=s["ACCENT"], spaceAfter=10))

    # Summary stats table
    story.append(Paragraph("Summary Statistics", s["h2"]))
    summary_data = [
        ["Metric", "Value"],
        ["Total Requests Processed", str(rep.get("total_requests", 0))],
        ["Total Alerts",             str(rep.get("total_alerts", 0))],
        ["Total Incidents",          str(rep.get("total_incidents", 0))],
        ["Blocked IPs",              str(rep.get("blocked_ip_count", 0))],
        ["Rate Limited IPs",         str(rep.get("rate_limited_count", 0))],
        ["Critical Alerts",          str(rep.get("critical_alerts", 0))],
        ["High Alerts",              str(rep.get("high_alerts", 0))],
        ["Block Actions",            str(rep.get("block_actions", 0))],
        ["Current Threat Level",     str(rep.get("threat_level", "UNKNOWN"))],
    ]
    t = Table(summary_data, colWidths=[100*mm, 60*mm])
    t.setStyle(_pdf_table_style(s))
    story.append(t)
    story.append(Spacer(1, 8))

    # Incident status breakdown
    story.append(Paragraph("Incident Status Breakdown", s["h2"]))
    inc_data = [
        ["Status", "Count"],
        ["Open",            str(rep.get("open_incidents", 0))],
        ["Investigating",   str(rep.get("investigating_incidents", 0))],
        ["Contained",       str(rep.get("contained_incidents", 0))],
        ["Closed",          str(rep.get("closed_incidents", 0))],
        ["False Positive",  str(rep.get("false_positive_count", 0))],
    ]
    t2 = Table(inc_data, colWidths=[100*mm, 60*mm])
    t2.setStyle(_pdf_table_style(s))
    story.append(t2)
    story.append(Spacer(1, 8))

    # Attack type breakdown
    if rep.get("attack_breakdown"):
        story.append(Paragraph("Attack Type Breakdown", s["h2"]))
        ab_data = [["Attack Type", "Count", "Max Severity"]]
        for a in rep["attack_breakdown"]:
            ab_data.append([a.get("attack_type", ""), str(a.get("count", "")), str(a.get("max_severity", ""))])
        t3 = Table(ab_data, colWidths=[80*mm, 40*mm, 60*mm])
        t3.setStyle(_pdf_table_style(s))
        story.append(t3)
        story.append(Spacer(1, 8))

    # Top source IPs
    if rep.get("top_ips"):
        story.append(Paragraph("Top Source IPs", s["h2"]))
        ip_data = [["Source IP", "Request Count"]]
        for i in rep["top_ips"]:
            ip_data.append([i.get("ip", ""), str(i.get("count", ""))])
        t4 = Table(ip_data, colWidths=[100*mm, 60*mm])
        t4.setStyle(_pdf_table_style(s))
        story.append(t4)
        story.append(Spacer(1, 8))

    # Top endpoints
    if rep.get("top_endpoints"):
        story.append(Paragraph("Top Targeted Endpoints", s["h2"]))
        ep_data = [["Endpoint", "Request Count"]]
        for e in rep["top_endpoints"]:
            ep_data.append([str(e.get("endpoint", ""))[:60], str(e.get("count", ""))])
        t5 = Table(ep_data, colWidths=[120*mm, 40*mm])
        t5.setStyle(_pdf_table_style(s))
        story.append(t5)

    doc.build(story)
    return buf.getvalue()


def build_incident_pdf(d: dict) -> bytes:
    """Generate a detailed incident report PDF."""
    if not PDF_AVAILABLE:
        return b""
    # Import colors at function scope since module-level may not exist
    from reportlab.lib import colors
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)
    s = _pdf_styles()
    story = []

    sev = d.get("severity_score", 0) or 0
    sev_color = s["RED"] if sev >= 81 else (s["YELLOW"] if sev >= 61 else s["ACCENT"])

    story.append(Paragraph(f"Incident #{d['id']} — {d.get('attack_type','').replace('_',' ').title()}", s["title"]))
    story.append(Paragraph(
        f"Status: {d.get('status')}  |  Severity Score: {sev}/100  |  IP: {d.get('ip')}  |  "
        f"Generated: {(datetime.utcnow() + timedelta(hours=5, minutes=30)).strftime('%Y-%m-%d %H:%M IST')}",
        s["sub"]
    ))
    story.append(HRFlowable(width="100%", thickness=1, color=sev_color, spaceAfter=10))

    # Executive summary
    story.append(Paragraph("Executive Summary", s["h2"]))
    story.append(Paragraph(d.get("executive_summary", "—"), s["body"]))
    story.append(Spacer(1, 6))

    # IOC details
    ioc = d.get("ioc", {})
    if ioc:
        story.append(Paragraph("Indicators of Compromise (IOC)", s["h2"]))
        ioc_data = [
            ["Field", "Value"],
            ["Observed IP",       ioc.get("observed_ip", "—")],
            ["Attack Type",       ioc.get("attack_type", "—")],
            ["First Seen",        str(ioc.get("first_seen", "—"))[:19]],
            ["Last Seen",         str(ioc.get("last_seen", "—"))[:19]],
            ["Request Count",     str(ioc.get("request_count", "—"))],
            ["Target Endpoints",  ", ".join(ioc.get("target_endpoints", []))[:80]],
            ["Triggered Rules",   ", ".join(ioc.get("triggered_rules", []))],
        ]
        t_ioc = Table(ioc_data, colWidths=[60*mm, 110*mm])
        t_ioc.setStyle(_pdf_table_style(s))
        story.append(t_ioc)
        story.append(Spacer(1, 8))

    # Timeline
    timeline = d.get("timeline", [])
    if timeline:
        story.append(Paragraph("Investigation Timeline", s["h2"]))
        tl_data = [["Timestamp", "Type", "Event", "Detail"]]
        for e in timeline[:50]:
            ts_str = str(e.get("timestamp", ""))[:19]
            tl_data.append([
                ts_str,
                e.get("type", ""),
                str(e.get("label", ""))[:30],
                str(e.get("detail", ""))[:55],
            ])
        t_tl = Table(tl_data, colWidths=[38*mm, 22*mm, 45*mm, 65*mm])
        t_tl.setStyle(_pdf_table_style(s))
        story.append(t_tl)
        story.append(Spacer(1, 8))

    # Response history
    responses = d.get("response_history", [])
    if responses:
        story.append(Paragraph("Response Actions Taken", s["h2"]))
        r_data = [["Timestamp", "Action", "Actor", "Detail"]]
        for r in responses:
            r_data.append([
                str(r.get("timestamp", ""))[:19],
                r.get("action", ""),
                r.get("actor", ""),
                str(r.get("detail", ""))[:65],
            ])
        t_r = Table(r_data, colWidths=[38*mm, 35*mm, 25*mm, 72*mm])
        t_r.setStyle(_pdf_table_style(s))
        story.append(t_r)
        story.append(Spacer(1, 8))

    # Evidence: related logs (first 30)
    logs = d.get("related_logs", [])
    if logs:
        story.append(Paragraph(f"Request Evidence ({min(len(logs), 30)} of {len(logs)} shown)", s["h2"]))
        log_data = [["Timestamp", "Method", "Endpoint", "Status", "Response"]]
        for lg in logs[:30]:
            log_data.append([
                str(lg.get("timestamp", ""))[:19],
                lg.get("method", ""),
                str(lg.get("endpoint", ""))[:40],
                str(lg.get("status_code", "")),
                str(lg.get("response_taken", ""))[:20],
            ])
        t_lg = Table(log_data, colWidths=[38*mm, 16*mm, 55*mm, 16*mm, 45*mm])
        t_lg.setStyle(_pdf_table_style(s))
        story.append(t_lg)
        story.append(Spacer(1, 8))

    # Recommended next actions
    recommended = d.get("recommended_actions", [])
    if recommended:
        story.append(Paragraph("Recommended Next Actions", s["h2"]))
        for action in recommended:
            story.append(Paragraph(f"• {action}", s["body"]))

    doc.build(story)
    return buf.getvalue()


@app.get("/report/export/pdf")
def export_report_pdf(authorization: Optional[str] = Header(None)):
    if not PDF_AVAILABLE:
        raise HTTPException(status_code=501, detail="PDF export unavailable — install reportlab")
    rep = get_report(authorization)
    # Import colors here since it is used inside build_report_pdf
    from reportlab.lib import colors
    pdf_bytes = build_report_pdf(rep)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=blackhawk_report.pdf"},
    )

@app.get("/incidents/{incident_id}/export/pdf")
def export_incident_pdf(incident_id: int, authorization: Optional[str] = Header(None)):
    if not PDF_AVAILABLE:
        raise HTTPException(status_code=501, detail="PDF export unavailable — install reportlab")
    detail = get_incident_detail(incident_id, authorization)
    from reportlab.lib import colors
    pdf_bytes = build_incident_pdf(detail)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=incident_{incident_id}.pdf"},
    )

# ─── STARTUP ──────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    print("BLACKHAWK backend running at http://127.0.0.1:8000")
    print("CORS enabled")
    print("Ready")
    uvicorn.run(app, host="127.0.0.1", port=8000)
