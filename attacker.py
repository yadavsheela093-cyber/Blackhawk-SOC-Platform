#!/usr/bin/env python3
"""
BLACKHAWK - Attacker Simulation Script
Sends REAL HTTP requests at a BLACKHAWK backend so the detection engine,
incidents, and response actions can be exercised end-to-end. This script
NEVER tells BLACKHAWK what attack is occurring — it only sends HTTP
traffic. The backend alone decides the attack type, threat score, matched
rules, incident, IOC, and response. That separation is intentional: it's
what makes the detections in the dashboard "real" rather than scripted.

IMPORTANT: 127.0.0.1/localhost traffic is completely ignored by the backend
(it's treated as the analyst's own machine, never as "attack traffic"). So
that local demos still produce visible results, this script tags its own
traffic with a simulated, non-local source IP by default (see
DEFAULT_DEMO_IP below) — you don't need to pass any flag for this to work.

BLOCKED IP BEHAVIOR:
When an IP is blocked by BLACKHAWK, requests from that IP return HTTP 403
Forbidden. The script will show [BLOCKED] when this happens — the backend
is actively rejecting the traffic, not just logging it.

Basic usage:
  python attacker.py --mode all
  python attacker.py --mode bruteforce
  python attacker.py --mode sqli
  python attacker.py --mode scan
  python attacker.py --mode flood --rate 20 --duration 5
  python attacker.py --mode suspicious

Advanced usage:
  python attacker.py --mode flood --threads 4 --burst     # Burst mode
  python attacker.py --mode all --continuous --cycles 3   # Repeat 3x
  python attacker.py --mode flood --slow                  # Slow/covert
  python attacker.py --source-ip 203.0.113.7 --mode sqli
  python attacker.py --target http://192.168.1.50:8000 --mode all --real-ip-mode
  python attacker.py --mode all --random-ua               # Random user agents
  python attacker.py --mode scan --count 30 --delay 0.05  # Fast scan
  python attacker.py --profile aggressive                  # Preset profile
  python attacker.py --profile stealth                     # Preset profile
"""
import argparse
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import requests

TARGET = "http://127.0.0.1:8000"
VERBOSE = False
# Default simulated source IP used for local demos so traffic isn't 127.0.0.1
# (which the backend ignores entirely). Override with --source-ip, or use
# --real-ip-mode to send no simulated header at all (e.g. for a genuine
# external-machine demo where the real connecting IP is already non-local).
DEFAULT_DEMO_IP = "10.20.30.40"

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Safari/537.36",
    "sqlmap/1.7-dev (https://sqlmap.org)",
    "Nikto/2.1.6",
    "python-requests/2.31.0",
    "curl/8.1.2",
    "masscan/1.3",
    "Go-http-client/1.1",
    "WPScan v3.8.24 (https://wpscan.com/wordpress-security-scanner)",
    "Nmap Scripting Engine; https://nmap.org/book/nse.html",
]


def log(msg, force=False):
    if VERBOSE or force:
        print(msg)


def status_label(status_code):
    """Return a human label for HTTP status, highlighting blocks."""
    if status_code == 403:
        return "HTTP 403 [BLOCKED — CONNECTION REFUSED BY BLACKHAWK]"
    if status_code == 429:
        return "HTTP 429 [RATE LIMITED — REQUEST REJECTED]"
    if status_code == 401:
        return "HTTP 401 Unauthorized"
    if status_code == 200:
        return "HTTP 200 OK"
    return f"HTTP {status_code}"


def get_headers(fake_ip=None, extra=None, random_ua=False):
    h = {"Content-Type": "application/json"}
    if fake_ip:
        h["X-Forwarded-For"] = fake_ip
    if random_ua:
        h["User-Agent"] = random.choice(USER_AGENTS)
    if extra:
        h.update(extra)
    return h


def check_blocked(response, ip=""):
    """Print a clear message if the request was blocked. Returns True if blocked/limited."""
    if response.status_code == 403:
        print(f"  ✗ [BLOCKED] {ip} — All requests refused (HTTP 403). IP is blocked by BLACKHAWK.")
        return True
    if response.status_code == 429:
        print(f"  ✗ [RATE LIMITED] {ip} — Request rejected (HTTP 429). Attack throttled.")
        return True
    return False


def preflight_check(fake_ip):
    """Quick check before an attack — returns True if IP is already blocked."""
    try:
        r = requests.get(f"{TARGET}/logs", headers=get_headers(fake_ip), timeout=5)
        if r.status_code == 403:
            print(f"  ✗ [BLOCKED] IP {fake_ip} is already blocked by BLACKHAWK.")
            print(f"     No traffic will be sent. Unblock via Response Center to resume attacks.")
            return True
        if r.status_code == 429:
            print(f"  ⚠ [RATE LIMITED] IP {fake_ip} is currently rate limited.")
            return False  # Rate limited but not fully blocked — let the attack proceed (will hit 429s)
    except Exception:
        pass
    return False


# ─── BRUTE FORCE ─────────────────────────────────────────────────────────────
def attack_brute_force(fake_ip=None, delay=None, count=None, random_ua=False):
    print("\n[*] Starting BRUTE FORCE attack...")
    if preflight_check(fake_ip):
        return
    usernames = ["admin", "administrator", "root", "analyst", "sysadmin", "user"]
    passwords = ["wrong1", "password", "123456", "letmein", "qwerty",
                 "admin", "test", "pass", "secret", "hack", "p@ssw0rd", "abc123"]
    if count:
        passwords = (passwords * ((count // len(passwords)) + 1))[:count]
    sent, errors, blocked_count = 0, 0, 0
    for i, pwd in enumerate(passwords):
        user = random.choice(usernames)
        try:
            r = requests.post(f"{TARGET}/login", json={"username": user, "password": pwd},
                               headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
            sent += 1
            if check_blocked(r, fake_ip):
                blocked_count += 1
                if blocked_count >= 3:
                    print("  [!] IP appears to be blocked. Stopping brute force.")
                    break
            else:
                log(f"  Attempt {i + 1}: user='{user}' password='{pwd}' -> {status_label(r.status_code)}", force=True)
        except requests.exceptions.ConnectionError as e:
            errors += 1
            log(f"  Attempt {i + 1}: CONNECTION REFUSED — {e}", force=True)
        except Exception as e:
            errors += 1
            log(f"  Attempt {i + 1}: ERROR - {e}", force=True)
        time.sleep(delay if delay is not None else random.uniform(0.1, 0.35))
    print(f"[+] Brute force complete. {sent} sent, {errors} errors. Check Incidents for BRUTE_FORCE.")


# ─── SQL INJECTION ────────────────────────────────────────────────────────────
def attack_sqli(fake_ip=None, delay=None, random_ua=False):
    print("\n[*] Starting SQL INJECTION attack...")
    if preflight_check(fake_ip):
        return
    payloads = [
        {"username": "' OR 1=1 --", "password": "anything"},
        {"username": "admin'; DROP TABLE users; --", "password": "x"},
        {"username": "' UNION SELECT * FROM users --", "password": "x"},
        {"username": "admin", "password": "' OR '1'='1"},
        {"username": "'; INSERT INTO users VALUES('hacker','hacked','admin'); --", "password": "x"},
        {
            "username": "%27%20OR%201%3D1%20--",
            "password": "x",
        },  # URL-encoded ' OR 1=1 --
        {"username": "admin' AND SLEEP(2)-- -", "password": "x"},
        {"username": "1; SELECT * FROM users WHERE '1'='1", "password": "x"},
        {"username": "' OR EXISTS(SELECT * FROM users WHERE username='admin')--", "password": "x"},
    ]
    sent, errors, blocked_count = 0, 0, 0
    for i, payload in enumerate(payloads):
        try:
            r = requests.post(f"{TARGET}/login", json=payload,
                               headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
            sent += 1
            if check_blocked(r, fake_ip):
                blocked_count += 1
                if blocked_count >= 3:
                    print("  [!] IP appears to be blocked. Stopping SQLi.")
                    break
            else:
                log(f"  Payload {i + 1}: user='{payload['username'][:35]}' -> {status_label(r.status_code)}", force=True)
        except requests.exceptions.ConnectionError as e:
            errors += 1
            log(f"  Payload {i + 1}: CONNECTION REFUSED — {e}", force=True)
        except Exception as e:
            errors += 1
            log(f"  Payload {i + 1}: ERROR - {e}", force=True)
        time.sleep(delay if delay is not None else 0.3)
    print(f"[+] SQL injection complete. {sent} sent, {errors} errors.")


# ─── ENDPOINT SCAN ────────────────────────────────────────────────────────────
def attack_endpoint_scan(fake_ip=None, delay=None, count=None, random_ua=False):
    print("\n[*] Starting ENDPOINT SCAN attack...")
    if preflight_check(fake_ip):
        return
    endpoints = [
        "/admin", "/api/v1/users", "/config", "/backup", "/.env",
        "/api/keys", "/debug", "/internal", "/metrics", "/status",
        "/api/admin", "/wp-admin", "/phpmyadmin", "/shell", "/etc/passwd",
        "/api/v2/users", "/oauth/token", "/graphql", "/swagger", "/api-docs",
        "/.git/config", "/server-status", "/.htaccess", "/robots.txt",
        "/actuator", "/actuator/health", "/actuator/env", "/console",
        "/manager/html", "/jmx-console", "/invoker/JMXInvokerServlet",
        "/cgi-bin/test-cgi", "/cgi-bin/printenv", "/info.php",
    ]
    random.shuffle(endpoints)
    if count:
        endpoints = endpoints[:count]
    # Intentionally NOT a real session token
    headers = get_headers(fake_ip, {"Authorization": "Bearer fake-token-scan"}, random_ua=random_ua)
    sent, errors, blocked_count = 0, 0, 0
    for ep in endpoints:
        try:
            r = requests.get(f"{TARGET}{ep}", headers=headers, timeout=5)
            sent += 1
            if check_blocked(r, fake_ip):
                blocked_count += 1
                if blocked_count >= 3:
                    print("  [!] IP appears to be blocked. Stopping scan.")
                    break
            else:
                log(f"  Probed {ep} -> {status_label(r.status_code)}", force=True)
        except requests.exceptions.ConnectionError as e:
            errors += 1
            log(f"  Probed {ep} -> CONNECTION REFUSED: {e}", force=True)
        except Exception as e:
            errors += 1
            log(f"  Probed {ep} -> ERROR: {e}", force=True)
        time.sleep(delay if delay is not None else 0.1)
    print(f"[+] Endpoint scan complete. {sent} probes, {errors} errors. Check Incidents for ENDPOINT_SCAN.")


# ─── REQUEST FLOOD ────────────────────────────────────────────────────────────
FLOOD_ENDPOINT = "/logs"   # Non-exempt endpoint so block enforcement applies.
                           # /health is excluded from blocking to keep the backend reachable for the dashboard.

def _flood_once(args_tuple):
    target, headers = args_tuple
    try:
        r = requests.get(f"{target}{FLOOD_ENDPOINT}", headers=headers, timeout=5)
        return r.status_code
    except Exception:
        return None


def attack_flood(fake_ip=None, rate=None, duration=None, count=None, threads=1,
                 delay=None, burst=False, slow=False, random_ua=False):
    print("\n[*] Starting REQUEST FLOOD attack...")
    if preflight_check(fake_ip):
        return

    if burst:
        print("  [BURST MODE] Sending requests as fast as possible...")
        total = count or 80
        delay = delay if delay is not None else 0.0
    elif slow:
        print("  [SLOW MODE] Slow/covert flood to evade simple rate limits...")
        total = count or 30
        delay = delay if delay is not None else random.uniform(1.5, 3.0)
    elif rate and duration:
        total = int(rate * duration)
        delay = 1.0 / rate if not delay else delay
    else:
        total = count or 60
        delay = delay if delay is not None else 0.05

    headers = get_headers(fake_ip, random_ua=random_ua)
    blocked_shown = False

    if threads and threads > 1:
        print(f"  Using {threads} concurrent threads, {total} total requests...")
        args_list = [(TARGET, headers)] * total
        # For thread-pool mode, send a small probe batch first to check if blocked
        probe = _flood_once((TARGET, headers))
        if probe == 403:
            print(f"  ✗ [BLOCKED] IP {fake_ip} — backend refused connection (HTTP 403). Attack aborted.")
            return
        if probe == 429:
            print(f"  ✗ [RATE LIMITED] IP {fake_ip} — already rate limited (HTTP 429).")
        with ThreadPoolExecutor(max_workers=threads) as pool:
            results = list(pool.map(_flood_once, args_list))
        sent = sum(1 for r in results if r is not None)
        blocked_count = sum(1 for r in results if r == 403)
        rate_lim_count = sum(1 for r in results if r == 429)
        if blocked_count > 0:
            print(f"  ✗ [BLOCKED] {blocked_count}/{sent} requests refused (HTTP 403) — IP is blocked.")
        elif rate_lim_count > 0:
            print(f"  ✗ [RATE LIMITED] {rate_lim_count}/{sent} requests rejected (HTTP 429).")
        print(f"[+] Flood complete. {sent}/{total} requests sent.")
    else:
        sent = 0
        for i in range(total):
            try:
                r = requests.get(f"{TARGET}{FLOOD_ENDPOINT}", headers=headers, timeout=5)
                sent += 1
                if r.status_code == 403:
                    if not blocked_shown:
                        print(f"  ✗ [BLOCKED] IP {fake_ip} — all requests refused (HTTP 403). Attack stopped.")
                        blocked_shown = True
                    break  # Stop immediately — no point continuing against a wall
                elif r.status_code == 429 and not blocked_shown:
                    print(f"  ✗ [RATE LIMITED] IP {fake_ip} — request rejected (HTTP 429). Throttled.")
                    blocked_shown = True
            except Exception:
                pass
            if i % 10 == 0 and not blocked_shown:
                log(f"  Sent {i + 1}/{total} requests", force=True)
            if delay:
                time.sleep(delay if not slow else random.uniform(delay * 0.7, delay * 1.5))
        if not blocked_shown:
            print(f"[+] Flood complete. {sent}/{total} requests sent.")
        else:
            print(f"[!] Flood terminated early — IP is blocked after {sent} request(s).")


# ─── SUSPICIOUS HTTP BEHAVIOR ─────────────────────────────────────────────────
def attack_xss(fake_ip=None, delay=None, random_ua=False):
    """XSS injection payloads — detected by the engine from payload content."""
    print("\n[*] Starting XSS INJECTION attack...")
    if preflight_check(fake_ip):
        return
    payloads = [
        {"username": "<script>alert('xss')</script>", "password": "test"},
        {"username": "admin", "password": "<img src=x onerror=alert(1)>"},
        {"username": "javascript:alert(document.cookie)", "password": "x"},
        {"username": "<svg onload=alert(1)>", "password": "x"},
        {"username": "<iframe src=javascript:alert(1)>", "password": "x"},
        {"username": "admin<script>document.write(document.cookie)</script>", "password": "x"},
    ]
    sent, errors, blocked_count = 0, 0, 0
    for i, payload in enumerate(payloads):
        try:
            r = requests.post(f"{TARGET}/login", json=payload,
                              headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
            sent += 1
            if check_blocked(r, fake_ip):
                blocked_count += 1
                if blocked_count >= 2:
                    print("  [!] IP blocked. Stopping XSS attack.")
                    break
            else:
                log(f"  XSS payload {i+1} -> {status_label(r.status_code)}", force=True)
        except Exception as e:
            errors += 1
        time.sleep(delay if delay is not None else 0.3)
    print(f"[+] XSS complete. {sent} sent.")


def attack_suspicious(fake_ip=None, delay=None, random_ua=False):
    """
    A grab-bag of low-effort, high-signal probes: repeated 404 enumeration,
    an invalid HTTP method, an oversized payload, a very long URL, and a
    suspicious User-Agent. These mostly feed the existing ENDPOINT_SCAN /
    REQUEST_FLOOD rules with messier, more realistic traffic shapes.
    """
    print("\n[*] Starting SUSPICIOUS HTTP BEHAVIOR probes...")
    if preflight_check(fake_ip):
        return
    sent, errors = 0, 0

    for path in ["/old-admin", "/test123", "/backup.zip", "/db.sql",
                  "/wp-login.php", "/.env.local", "/config.php.bak"]:
        try:
            r = requests.get(f"{TARGET}{path}",
                              headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
            sent += 1
            if check_blocked(r, fake_ip):
                break
        except Exception:
            errors += 1
        time.sleep(delay if delay is not None else 0.1)

    try:
        requests.request("TRACE", f"{TARGET}/alerts",
                          headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
        sent += 1
    except Exception:
        errors += 1

    try:
        requests.post(f"{TARGET}/login",
                       json={"username": "admin", "password": "x" * 5000},
                       headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
        sent += 1
    except Exception:
        errors += 1

    try:
        long_path = "/api/" + "a" * 2000
        requests.get(f"{TARGET}{long_path}",
                      headers=get_headers(fake_ip, random_ua=random_ua), timeout=5)
        sent += 1
    except Exception:
        errors += 1

    try:
        requests.get(f"{TARGET}/status",
                      headers=get_headers(fake_ip, {"User-Agent": "sqlmap/1.7-dev"}, random_ua=False), timeout=5)
        sent += 1
    except Exception:
        errors += 1

    print(f"[+] Suspicious behavior probes complete. {sent} sent, {errors} errors.")


# ─── ATTACK PROFILES ─────────────────────────────────────────────────────────
PROFILES = {
    "aggressive": {
        "desc": "High-volume, fast, multi-vector — designed to trigger multiple rules and auto-block",
        "modes": ["sqli", "flood", "scan", "bruteforce"],
        "flood_kwargs": {"count": 80, "threads": 4, "burst": True},
        "scan_kwargs": {"delay": 0.05},
        "delay": 0.1,
    },
    "stealth": {
        "desc": "Slow, low-volume, randomized — designed to evade rate limits and stay below thresholds",
        "modes": ["scan", "suspicious"],
        "scan_kwargs": {"count": 10, "delay": 1.5},
        "delay": 2.0,
    },
    "recon": {
        "desc": "Passive-style enumeration — endpoint scanning and suspicious probes only",
        "modes": ["scan", "suspicious"],
        "scan_kwargs": {"delay": 0.3},
        "delay": 0.3,
    },
    "injection": {
        "desc": "SQL injection focused — multiple payloads targeting the login endpoint",
        "modes": ["sqli", "bruteforce"],
        "delay": 0.2,
    },
    "flood_only": {
        "desc": "Pure request flood — triggers REQUEST_FLOOD and potentially auto-rate-limit/block",
        "modes": ["flood"],
        "flood_kwargs": {"count": 100, "threads": 2},
        "delay": 0.0,
    },
}


def run_profile(profile_name, fake_ip, args):
    p = PROFILES.get(profile_name)
    if not p:
        print(f"[!] Unknown profile '{profile_name}'. Available: {', '.join(PROFILES)}")
        sys.exit(1)
    print(f"\n[PROFILE: {profile_name.upper()}] {p['desc']}")
    print("=" * 60)
    delay = args.delay if args.delay is not None else p.get("delay")
    for mode in p["modes"]:
        if mode == "sqli":
            attack_sqli(fake_ip, delay=delay, random_ua=args.random_ua)
        elif mode == "bruteforce":
            attack_brute_force(fake_ip, delay=delay, count=args.count, random_ua=args.random_ua)
        elif mode == "scan":
            kw = p.get("scan_kwargs", {})
            attack_endpoint_scan(fake_ip, delay=kw.get("delay", delay), count=kw.get("count", args.count), random_ua=args.random_ua)
        elif mode == "flood":
            kw = p.get("flood_kwargs", {})
            attack_flood(fake_ip, rate=args.rate, duration=args.duration,
                         count=kw.get("count", args.count), threads=kw.get("threads", args.threads),
                         delay=delay, burst=kw.get("burst", args.burst), slow=args.slow, random_ua=args.random_ua)
        elif mode == "suspicious":
            attack_suspicious(fake_ip, delay=delay, random_ua=args.random_ua)


def main():
    global TARGET, VERBOSE

    parser = argparse.ArgumentParser(
        description="BLACKHAWK Attacker Simulation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python attacker.py --mode all
  python attacker.py --mode flood --rate 20 --duration 5
  python attacker.py --mode flood --threads 4 --burst
  python attacker.py --mode flood --slow --count 20
  python attacker.py --mode all --continuous --cycles 3
  python attacker.py --mode scan --count 15 --delay 0.2
  python attacker.py --mode all --random-ua
  python attacker.py --profile aggressive
  python attacker.py --profile stealth
  python attacker.py --source-ip 203.0.113.7 --mode sqli
  python attacker.py --target http://192.168.1.50:8000 --mode all --real-ip-mode
        """
    )

    # Target & identity
    parser.add_argument("--mode", default="all",
                         choices=["all", "bruteforce", "sqli", "xss", "scan", "flood", "suspicious"],
                         help="Attack mode (default: all)")
    parser.add_argument("--profile", default=None,
                         choices=list(PROFILES.keys()),
                         help="Run a named attack profile (overrides --mode)")
    parser.add_argument("--target", default=None,
                         help="Backend base URL (default: http://127.0.0.1:8000)")
    parser.add_argument("--port", type=int, default=None,
                         help="Override backend port (shorthand, combined with --target host)")
    parser.add_argument("--fake-ip", "--simulate-ip", "--simulate-source-ip", "--source-ip",
                         dest="fake_ip", default=None,
                         help=f"Simulated source IP via X-Forwarded-For (default: {DEFAULT_DEMO_IP})")
    parser.add_argument("--real-ip-mode", dest="real_ip_mode", action="store_true", default=False,
                         help="Send no simulated IP header — use real connecting IP (for external-machine LAN demo)")

    # Request tuning
    parser.add_argument("--count", type=int, default=None,
                         help="Request count (flood mode) or endpoint count (scan mode)")
    parser.add_argument("--rate", type=float, default=None,
                         help="Requests/sec for flood mode (use with --duration)")
    parser.add_argument("--duration", type=float, default=None,
                         help="Duration in seconds for flood mode (use with --rate)")
    parser.add_argument("--delay", type=float, default=None,
                         help="Per-request delay (seconds). Overrides mode defaults.")
    parser.add_argument("--random-delay", dest="random_delay", action="store_true",
                         help="Randomize delay ±50%% around --delay value")
    parser.add_argument("--threads", type=int, default=1,
                         help="Concurrent threads for flood mode (default: 1)")

    # Flood modes
    parser.add_argument("--burst", action="store_true",
                         help="Burst flood mode: send as fast as possible (implies threads=4 if not set)")
    parser.add_argument("--slow", action="store_true",
                         help="Slow/covert flood mode: randomized long delays to evade simple rate limits")

    # Repetition
    parser.add_argument("--continuous", action="store_true",
                         help="Repeat attack cycles continuously until Ctrl+C")
    parser.add_argument("--cycles", type=int, default=1,
                         help="Number of attack cycles to run (default: 1; use with --continuous for infinite)")

    # Misc
    parser.add_argument("--random-ua", dest="random_ua", action="store_true",
                         help="Use random User-Agent headers per request")
    parser.add_argument("--verbose", action="store_true",
                         help="Print per-request detail")

    args = parser.parse_args()

    if args.target:
        TARGET = args.target.rstrip("/")
    elif args.port:
        TARGET = f"http://127.0.0.1:{args.port}"
    VERBOSE = args.verbose

    if args.burst and args.threads == 1:
        args.threads = 4

    if args.real_ip_mode:
        fake_ip = None
    elif args.fake_ip:
        fake_ip = args.fake_ip
    else:
        fake_ip = DEFAULT_DEMO_IP

    ip_label = f"(simulated source IP {fake_ip})" if fake_ip else "(using real connecting IP)"
    print(f"BLACKHAWK Attacker — Target: {TARGET} {ip_label}")
    print("=" * 60)
    if args.random_ua:
        print("[*] Random user agents enabled")
    if args.burst:
        print("[*] Burst mode: maximum throughput")
    if args.slow:
        print("[*] Slow mode: randomized long delays")
    if args.continuous:
        print(f"[*] Continuous mode: cycling until Ctrl+C")
    elif args.cycles > 1:
        print(f"[*] Will run {args.cycles} attack cycles")

    try:
        r = requests.get(f"{TARGET}/health", timeout=5)
        print(f"[OK] Backend reachable ({status_label(r.status_code)})")
    except Exception as e:
        print(f"[X] Cannot reach backend at {TARGET}: {e}")
        print("    Start the backend first: cd backend && python run.py")
        sys.exit(1)

    cycle = 0
    try:
        while True:
            cycle += 1
            if args.cycles > 1 or args.continuous:
                print(f"\n{'='*60}\n[CYCLE {cycle}]")
            start = time.time()

            if args.profile:
                run_profile(args.profile, fake_ip, args)
            else:
                mode = args.mode
                delay = args.delay

                if mode in ("all", "bruteforce"):
                    attack_brute_force(fake_ip, delay=delay, count=args.count, random_ua=args.random_ua)
                if mode in ("all", "sqli"):
                    attack_sqli(fake_ip, delay=delay, random_ua=args.random_ua)
                if mode in ("all", "xss"):
                    attack_xss(fake_ip, delay=delay, random_ua=args.random_ua)
                if mode in ("all", "scan"):
                    attack_endpoint_scan(fake_ip, delay=delay, count=args.count, random_ua=args.random_ua)
                if mode in ("all", "flood"):
                    attack_flood(fake_ip, rate=args.rate, duration=args.duration,
                                 count=args.count, threads=args.threads, delay=delay,
                                 burst=args.burst, slow=args.slow, random_ua=args.random_ua)
                if mode in ("all", "suspicious"):
                    attack_suspicious(fake_ip, delay=delay, random_ua=args.random_ua)

            elapsed = time.time() - start
            print(f"\n[OK] Cycle {cycle} complete in {elapsed:.1f}s.")

            if not args.continuous and cycle >= args.cycles:
                break
            if args.continuous:
                print("[*] Waiting 2s before next cycle... (Ctrl+C to stop)")
                time.sleep(2)

    except KeyboardInterrupt:
        print(f"\n[!] Interrupted after {cycle} cycle(s). Check the BLACKHAWK UI for detections.")
        sys.exit(0)

    print(f"\n[OK] Attack simulation complete. Check the BLACKHAWK UI for detections.")


if __name__ == "__main__":
    main()
