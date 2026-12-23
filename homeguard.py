#!/usr/bin/env python3
"""Homeguard: allowlist internet filter and screen hours for one Ubuntu account.

  homeguard agent      root service: hours, firewall, control panel (127.0.0.1:8787)
  homeguard proxy      unprivileged service: the allowlist filter   (127.0.0.1:3128)
  homeguard status | pause | resume | lock | unlock | bonus [MIN]
  homeguard allow SITE | deny SITE | passwd | firewall | init USER
"""
import asyncio, base64, contextlib, datetime as dt, fcntl, getpass, hashlib, hmac
import html, ipaddress, json, os, pwd, re, secrets, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ETC = Path(os.environ.get("HG_ETC", "/etc/homeguard"))
VAR = Path(os.environ.get("HG_VAR", "/var/lib/homeguard"))
PVAR = Path(os.environ.get("HG_PVAR", "/var/lib/homeguard-proxy"))
CONFIG, ALLOW, RULES = ETC / "config.json", ETC / "allow.json", ETC / "rules.nft"
STATE, SEEN = VAR / "state.json", PVAR / "seen.json"
PANEL_PORT, PROXY_PORT, TICK = 8787, 3128, 10
GRACE = 5 * 60  # seconds between locking and ending the session

# "=host" matches exactly that host, "host" also matches its subdomains.
BUNDLES = {
    "wikipedia": ("Wikipedia and Vikidia", ["wikipedia.org", "wikimedia.org", "vikidia.org"]),
    "search": ("Google Search, SafeSearch forced", ["=google.com", "=www.google.com", "=google.fr",
               "=www.google.fr", "=consent.google.com", "gstatic.com"]),
    "school_fr": ("Pronote, EduConnect, Lumni", ["index-education.net", "index-education.com",
                  "education.gouv.fr", "lumni.fr"]),
    "khan": ("Khan Academy", ["khanacademy.org", "kastatic.org", "kasandbox.org"]),
}
# Browser background chatter that would only clutter the blocked list. Keep shared hosts that sites
# need, like fonts.googleapis.com, out of here: hiding them makes a broken site impossible to diagnose.
NOISE = ["mozilla.com", "mozilla.org", "mozilla.net", "firefox.com", "gvt1.com", "gvt2.com",
         "safebrowsing.googleapis.com", "update.googleapis.com", "content-autofill.googleapis.com",
         "optimizationguide-pa.googleapis.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com"]
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")


# ---------- shared helpers ----------
def read_json(path, default):
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, type(default)) else default
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o600):
    tmp = Path(f"{path}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def clean_host(text):
    """Turn 'https://www.Example.com/page' into 'example.com', or raise ValueError."""
    text = str(text).strip().lower()
    host = urlsplit(text if "://" in text else "//" + text).hostname or ""
    host = host.rstrip(".").removeprefix("www.")
    try:
        host = host.encode("idna").decode()
    except UnicodeError:
        host = ""
    if not HOST_RE.match(host) or host in ("co.uk", "gouv.fr", "github.io", "com.fr"):
        raise ValueError("That is not a valid website name")
    return host


def matches(host, rules):
    return any(host == r[1:] if r.startswith("=") else host == r or host.endswith("." + r)
               for r in rules)


def run(*cmd, **kw):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15, **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 1, "", str(e))


# ---------- filter proxy (runs without privileges) ----------
SAFE = {"duckduckgo.com": "safe.duckduckgo.com", "www.duckduckgo.com": "safe.duckduckgo.com",
        "www.bing.com": "strict.bing.com", "bing.com": "strict.bing.com"}
SAFE.update({h: "restrict.youtube.com" for h in (
    "youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
    "youtube.googleapis.com", "www.youtube-nocookie.com")})


def upstream_for(host):
    if re.fullmatch(r"(www\.)?google(\.[a-z]{2,3}){1,2}", host):
        return "forcesafesearch.google.com"
    return SAFE.get(host, host)


async def read_hello(r):
    """Read a TLS ClientHello. Returns the raw bytes and the site name in it ("" if there is none)."""
    raw, msg = b"", b""
    while len(msg) < 4 or len(msg) < 4 + int.from_bytes(msg[1:4], "big"):
        head = await r.readexactly(5)
        size = int.from_bytes(head[3:], "big")
        if head[0] != 22 or not 0 < size <= 16384 or len(raw) > 65536:
            raise ValueError("not a TLS handshake")
        part = await r.readexactly(size)
        raw, msg = raw + head + part, msg + part
        if msg[0] != 1:
            raise ValueError("not a ClientHello")
    return raw, hello_name(msg[4:4 + int.from_bytes(msg[1:4], "big")])


def hello_name(b):
    def take(data, width):  # a length-prefixed field, and what follows it
        end = width + int.from_bytes(data[:width], "big")
        if len(data) < max(width, end):
            raise ValueError("truncated ClientHello")
        return data[width:end], data[end:]
    rest = b[34:]                    # version, random
    for width in (1, 2, 1):          # session id, ciphers, compression
        _, rest = take(rest, width)
    exts = take(rest, 2)[0] if rest else b""
    while exts:
        kind = exts[:2]
        body, exts = take(exts[2:], 2)
        if kind == b"\0\0":          # server_name
            names = take(body, 2)[0]
            if names[:1] != b"\0":
                raise ValueError("bad server name")
            return take(names[1:], 2)[0].decode("ascii").lower()
    return ""


class Proxy:
    def __init__(self):
        self.rules, self.paused, self.stamp = [], True, None
        self.open = {}
        self.seen = read_json(SEEN, {})
        self.dirty = False

    def reload(self):
        try:
            stamp = ALLOW.stat().st_mtime_ns
        except OSError:
            stamp = None
        if stamp == self.stamp and stamp is not None:
            return
        self.stamp = stamp
        data = read_json(ALLOW, {})
        self.rules, self.paused = data.get("rules", []), data.get("paused", True)
        for writer, host in list(self.open.items()):
            if not self.ok(host):
                writer.close()

    def ok(self, host):
        return not self.paused and matches(host, self.rules)

    def note(self, host, asked=False):
        if not HOST_RE.match(host) or (not asked and matches(host, NOISE)):
            return
        e = self.seen.setdefault(host, {"n": 0, "t": 0, "asked": 0})
        e["n"] += 1
        e["t"] = int(time.time())
        if asked:
            e["asked"] = e["t"]
        if len(self.seen) > 200:
            for h in sorted(self.seen, key=lambda h: (self.seen[h]["asked"] > 0, self.seen[h]["t"]))[:50]:
                del self.seen[h]
        self.dirty = True

    async def housekeeping(self):
        while True:
            self.reload()
            if self.dirty:
                self.dirty = False
                write_json(SEEN, self.seen, 0o644)
            await asyncio.sleep(1)

    async def dial(self, host, port):
        infos = await asyncio.get_running_loop().getaddrinfo(upstream_for(host), port, type=1)
        for info in infos:
            ip = info[4][0]
            if not ipaddress.ip_address(ip).is_global and not os.environ.get("HG_TEST"):
                continue
            try:
                return await asyncio.wait_for(asyncio.open_connection(ip, port), 10)
            except (OSError, asyncio.TimeoutError):
                continue
        raise OSError("unreachable")

    @staticmethod
    async def pipe(reader, writer):
        with contextlib.suppress(OSError, asyncio.CancelledError):
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()

    async def reply(self, w, code, body, extra=""):
        data = body.encode()
        w.write((f"HTTP/1.1 {code}\r\nContent-Type: text/html; charset=utf-8\r\n"
                 f"Content-Length: {len(data)}\r\nCache-Control: no-store\r\n"
                 f"Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n"
                 f"{extra}Connection: close\r\n\r\n").encode() + data)
        await w.drain()

    def page(self, msg=""):
        recent = sorted((h for h in self.seen if not matches(h, self.rules)),
                        key=lambda h: -self.seen[h]["t"])[:8]
        rows = "".join(
            f"<li><span>{html.escape(h)}</span>" + ("<em>Asked</em>" if self.seen[h]["asked"] else
            f"<form method=post action=/ask><input type=hidden name=host value='{html.escape(h)}'>"
            "<button>Ask</button></form>") + "</li>" for h in recent)
        state = "<p class=note>The internet is paused right now.</p>" if self.paused else ""
        return KID_PAGE.replace("{{MSG}}", html.escape(msg)).replace("{{STATE}}", state).replace(
            "{{ROWS}}", rows or "<li>Nothing blocked recently.</li>")

    async def local(self, method, path, headers, r, w):
        """The page the limited user sees at http://127.0.0.1:3128/"""
        if method == "POST" and path == "/ask" and headers.get("sec-fetch-site", "same-origin") == "same-origin":
            size = min(int(headers.get("content-length", "0") or 0), 2048)
            form = parse_qs((await asyncio.wait_for(r.readexactly(size), 10)).decode("utf-8", "replace"))
            try:
                self.note(clean_host(form.get("host", [""])[0]), asked=True)
                msg = "Request sent."
            except ValueError as e:
                msg = str(e)
            return await self.reply(w, "200 OK", self.page(msg))
        await self.reply(w, "200 OK", self.page())

    async def handle(self, r, w):
        up = None
        try:
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 30)
            lines = head.decode("latin-1").split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if target.startswith("/"):
                return await self.local(method, target, headers, r, w)
            url = urlsplit("//" + target if method == "CONNECT" else target)
            host = (url.hostname or "").rstrip(".")
            port = url.port or (443 if method == "CONNECT" else 80)
            self.reload()
            if not self.ok(host) or port not in ((443,) if method == "CONNECT" else (80,)) and not os.environ.get("HG_TEST"):
                if not self.paused and not matches(host, self.rules):
                    self.note(host)
                return await self.reply(w, "403 Forbidden", self.page(f"{host} is not on the approved list."))
            ur, up = await self.dial(host, port)
            self.open[w] = host
            if method == "CONNECT":
                w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await w.drain()
                # Shared servers host many sites: hold the connection to the name that was approved.
                hello, name = await asyncio.wait_for(read_hello(r), 30)
                if name != host:
                    if not self.ok(name):
                        self.note(name)
                    return
                up.write(hello)
                await up.drain()
            else:
                path = (url.path or "/") + (f"?{url.query}" if url.query else "")
                drop = ("host", "connection", "proxy-connection", "proxy-authorization", "keep-alive", "upgrade")
                keep = [l for l in lines[1:] if l and l.split(":", 1)[0].strip().lower() not in drop]
                up.write("\r\n".join([f"{method} {path} HTTP/1.1", f"Host: {url.netloc}",
                                      "Connection: close", *keep, "", ""]).encode("latin-1"))
                await up.drain()
            a, b = asyncio.create_task(self.pipe(r, up)), asyncio.create_task(self.pipe(ur, w))
            if method == "CONNECT":
                await asyncio.gather(a, b)
            else:
                await b
                a.cancel()
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            if up is None:
                with contextlib.suppress(OSError):
                    await self.reply(w, "502 Bad Gateway", self.page("That site could not be reached."))
        finally:
            self.open.pop(w, None)
            for x in (w, up):
                if x:
                    x.close()

    async def main(self):
        self.reload()
        server = await asyncio.start_server(self.handle, "127.0.0.1", PROXY_PORT)
        async with server:
            await self.housekeeping()


KID_PAGE = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width">
<title>Ask for a website</title><style>
body{font:17px/1.5 system-ui,sans-serif;background:#f3f6f4;color:#17231d;max-width:34rem;margin:12vh auto;padding:0 1.2rem}
h1{font-size:1.7rem;margin:0 0 .3rem}form{display:flex;gap:.5rem;margin:0}ul{list-style:none;padding:0}
li{display:flex;justify-content:space-between;align-items:center;padding:.55rem 0;border-top:1px solid #cfdad3;gap:1rem}
span{overflow-wrap:anywhere}input{flex:1;min-width:0}input,button{font:inherit;padding:.5rem .8rem;border-radius:8px;border:1px solid #8fa398}
button{background:#1d5c42;color:#fff;border-color:#1d5c42;cursor:pointer}.note{font-weight:600}em{color:#4c6157}</style>
<h1>Ask for a website</h1><p>Only approved websites open on this computer. Need another one? Ask here.</p>
{{STATE}}<p class=note role=status>{{MSG}}</p>
<form method=post action=/ask><input name=host aria-label="Website" placeholder="example.com" required><button>Ask</button></form>
<h2>Blocked recently</h2><ul>{{ROWS}}</ul></html>"""


# ---------- agent (root) ----------
LOCK = threading.RLock()


@contextlib.contextmanager
def store():
    """Exclusive access to config and state, across threads and the CLI."""
    with LOCK, open(VAR / "lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        cfg, st = read_json(CONFIG, {}), read_json(STATE, {})
        if not cfg:
            raise RuntimeError("Homeguard is not configured. Run install.sh first.")
        before = json.dumps([cfg, st])
        today = dt.date.today().isoformat()
        if st.get("date") != today:
            st.update(date=today, used=0, warned=[])
        yield cfg, st
        if json.dumps([cfg, st]) != before:
            write_json(CONFIG, cfg)
            write_json(STATE, st)
        publish(cfg)


def publish(cfg):
    data = {"paused": cfg["paused"], "rules": sorted(set(all_rules(cfg)))}
    if read_json(ALLOW, {}) != data:
        write_json(ALLOW, data, 0o644)


def all_rules(cfg):
    return cfg["sites"] + [r for b in cfg["bundles"] if b in BUNDLES for r in BUNDLES[b][1]]


def minutes(hhmm):
    m = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", str(hhmm))
    if not m:
        raise ValueError("Times look like 09:00")
    return int(m[1]) * 60 + int(m[2])


def time_left(cfg, st, now=None):
    """Minutes left before lock, and why it is locked (or None)."""
    now = now or dt.datetime.now()
    if st.get("locked"):
        return 0, "Locked by you"
    day = cfg["weekend" if now.weekday() >= 5 else "week"]
    cur = now.hour * 60 + now.minute + now.second / 60
    start, end = minutes(day["start"]), minutes(day["end"])
    left, why = end - cur, None
    if cur < start or cur >= end:
        left, why = 0, f"Outside hours ({day['start']} to {day['end']})"
    elif day["cap"]:
        capped = day["cap"] - st.get("used", 0) / 60
        left = min(left, capped)
        if capped <= 0:
            left, why = 0, "Daily limit reached"
    extra = (st.get("until", 0) - now.timestamp()) / 60
    return (extra, None) if extra > left else (left, why)


def kid(cfg):
    return pwd.getpwnam(cfg["user"])


def sessions(user):
    """(id, in the foreground) for each login. LockedHint is ignored: the user can set it themselves."""
    out = []
    for line in run("loginctl", "list-sessions", "--no-legend").stdout.splitlines():
        sid = line.split()[0] if line.split() else ""
        props = dict(l.split("=", 1) for l in run("loginctl", "show-session", sid, "-p", "Name", "-p", "Class",
                     "-p", "Active").stdout.splitlines() if "=" in l)
        if props.get("Name") == user and props.get("Class", "").startswith("user") \
                and not props["Class"].startswith("user-"):
            out.append((sid, props.get("Active") == "yes"))
    return out


def notify(cfg, text):
    p = kid(cfg)
    run("runuser", "-u", p.pw_name, "--", "env", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{p.pw_uid}/bus",
        "notify-send", "-u", "critical", "Computer time", text)


def set_expired(user, expired):
    """An expired account cannot log in or unlock, but its open programs keep running."""
    r = run("chage", "-E", "1" if expired else "-1", user)
    return r.returncode == 0


def firewall(cfg):
    RULES.write_text(f"""table inet homeguard
delete table inet homeguard
table inet homeguard {{
  chain out {{
    type filter hook output priority 0; policy accept;
    meta skuid != {kid(cfg).pw_uid} accept
    tcp dport {PANEL_PORT} reject
    ip daddr 127.0.0.0/8 accept
    ip6 daddr ::1 accept
    meta l4proto tcp reject with tcp reset
    reject
  }}
}}
""")
    return run("nft", "-f", str(RULES))


def firewall_ok():
    return run("nft", "list", "table", "inet", "homeguard").returncode == 0


def tick(last):
    now = time.monotonic()
    with store() as (cfg, st):
        user = cfg["user"]
        live = sessions(user)
        if any(active for _, active in live):
            st["used"] = st.get("used", 0) + min(now - last, TICK * 2)
        left, why = time_left(cfg, st)
        want = left <= 0
        if st.get("expired") is not want and set_expired(user, want):
            st["expired"] = want
        warn, end = None, False
        if want:
            end = time.time() - st.setdefault("locked_since", time.time()) >= GRACE
        else:
            st.pop("locked_since", None)
            due = [m for m in (15, 5, 1) if left <= m]
            if not due:
                st["warned"] = []
            elif min(due) not in st.get("warned", []):
                st["warned"] = due
                warn = (f"The computer locks in about {max(1, round(left))} min. "
                        f"Save your work: programs close {GRACE // 60} min after that.")
    if end and live:  # the lock screen runs as the user, so it cannot be the only barrier
        run("loginctl", "terminate-user", user)
    elif want:
        for sid, _ in live:
            run("loginctl", "lock-session", sid)
    elif warn and live:
        notify(cfg, warn)
    if not firewall_ok():
        firewall(cfg)
    return now


def loop():
    last = time.monotonic()
    while True:
        try:
            last = tick(last)
        except Exception as e:  # keep enforcing whatever happens
            print("tick failed:", repr(e), file=sys.stderr, flush=True)
        time.sleep(TICK)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def check_pw(pw, stored):
    salt = base64.b64decode(stored.split("$")[0])
    return hmac.compare_digest(hash_pw(pw, salt), stored)


def view():
    with store() as (cfg, st):
        left, why = time_left(cfg, st)
        rules, gone = all_rules(cfg), st.get("dismissed", {})
        seen = [dict(host=h, n=int(e["n"]), t=int(e["t"]), asked=bool(e["asked"]))
                for h, e in read_json(SEEN, {}).items()
                if HOST_RE.match(h) and not matches(h, rules) and int(e["t"]) > gone.get(h, 0)]
        out = dict(user=cfg["user"], paused=cfg["paused"], locked=bool(st.get("locked")), left=max(0, round(left)),
                   why=why, used=round(st.get("used", 0) / 60), week=cfg["week"], weekend=cfg["weekend"],
                   sites=sorted(cfg["sites"]), seen=sorted(seen, key=lambda e: (not e["asked"], -e["t"]))[:40],
                   bundles=[dict(id=k, name=v[0], on=k in cfg["bundles"]) for k, v in BUNDLES.items()])
    out["online"] = any(a for _, a in sessions(out["user"]))
    out["health"] = {"Filter": run("systemctl", "is-active", "homeguard-proxy").returncode == 0,
                     "Firewall": firewall_ok()}
    out["clock"] = dt.datetime.now().strftime("%a %H:%M")
    return out


def act(a):
    op = a.get("op")
    with store() as (cfg, st):
        if op == "pause":
            cfg["paused"] = bool(a["on"])
        elif op == "lock":
            st["locked"] = bool(a["on"])
            if a["on"]:
                st["until"] = 0
        elif op == "bonus":
            m = int(a["min"])
            if not 1 <= m <= 240:
                raise ValueError("Between 1 and 240 minutes")
            st["locked"] = False
            left, _ = time_left(cfg, st)
            st["until"] = time.time() + (max(0, left) + m) * 60
        elif op == "allow":
            h = clean_host(a["host"])
            if h not in cfg["sites"]:
                cfg["sites"].append(h)
        elif op == "deny":
            cfg["sites"] = [s for s in cfg["sites"] if s != a["host"]]
        elif op == "dismiss":
            d = st.setdefault("dismissed", {})
            d[str(a["host"])[:253]] = int(time.time())
            for h in sorted(d, key=d.get)[:-300]:
                del d[h]
        elif op == "bundle":
            if a["id"] not in BUNDLES:
                raise ValueError("Unknown bundle")
            cfg["bundles"] = [b for b in cfg["bundles"] if b != a["id"]] + ([a["id"]] if a["on"] else [])
        elif op == "hours":
            new = {}
            for k in ("week", "weekend"):
                d = a[k]
                if minutes(d["start"]) >= minutes(d["end"]):
                    raise ValueError("The end time must be after the start time")
                cap = int(d["cap"] or 0)
                if not 0 <= cap <= 1440:
                    raise ValueError("The daily limit must be 0 to 1440 minutes")
                new[k] = {"start": d["start"], "end": d["end"], "cap": cap}
            cfg.update(new)
        else:
            raise ValueError("Unknown action")


class Panel(BaseHTTPRequestHandler):
    tokens, fails, blocked_until = {}, 0, 0.0
    server_version, sys_version, timeout = "homeguard", "", 20

    def log_message(self, *a):
        pass

    def send(self, code, body, kind="application/json", cookie=None):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(code)
        for k, v in {"Content-Type": kind + "; charset=utf-8", "Content-Length": len(data), "Cache-Control": "no-store",
                     "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                                "script-src 'unsafe-inline'; connect-src 'self'"}.items():
            self.send_header(k, str(v))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)

    def authed(self):
        m = re.search(r"(?:^|;\s*)hg=([\w-]+)", self.headers.get("Cookie", ""))
        return bool(m) and self.tokens.get(m[1], 0) > time.time()

    def do_GET(self):
        if self.path == "/":
            return self.send(200, PANEL, "text/html")
        if self.path == "/api/state":
            return self.send(200, view()) if self.authed() else self.send(401, {"error": "Sign in"})
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        # A custom header cannot be sent cross-site without a CORS preflight, which we never allow.
        if self.headers.get("X-Homeguard") != "1":
            return self.send(403, {"error": "Forbidden"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 16384:
                raise ValueError("Too large")
            data = json.loads(self.rfile.read(size))
            if self.path == "/api/login":
                return self.login(str(data.get("password", ""))[:256])
            if not self.authed():
                return self.send(401, {"error": "Sign in"})
            if self.path != "/api/act":
                return self.send(404, {"error": "Not found"})
            act(data)
            self.send(200, view())
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            self.send(400, {"error": str(e) if type(e) is ValueError else "Bad request"})

    def login(self, pw):
        cls = Panel
        with LOCK:
            if time.time() < cls.blocked_until:
                return self.send(429, {"error": "Too many tries. Wait a minute."})
            if not check_pw(pw, read_json(CONFIG, {}).get("password", "$")):
                cls.fails += 1
                if cls.fails >= 5:
                    cls.fails, cls.blocked_until = 0, time.time() + 60
                return self.send(401, {"error": "Wrong password"})
            cls.fails = 0
            token = secrets.token_urlsafe(32)
            cls.tokens = {t: e for t, e in cls.tokens.items() if e > time.time()} | {token: time.time() + 30 * 86400}
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
        self.send(200, {"ok": True}, cookie=f"hg={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000{secure}")


PANEL = r"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>Homeguard</title><style>
:root{--bg:#f2f5f3;--card:#fff;--ink:#15211b;--dim:#56675e;--line:#d5dfd9;--go:#1d5c42;--on:#fff;--bad:#a8321f;--soft:#e3ede7}
@media(prefers-color-scheme:dark){:root{--bg:#101613;--card:#19211d;--ink:#e6eee9;--dim:#9aada2;--line:#2e3a34;--go:#7cc9a3;--on:#0d1a13;--bad:#f0907d;--soft:#22302a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.45 system-ui,sans-serif}
main{max-width:60rem;margin:auto;padding:1.2rem 1rem 4rem}[hidden]{display:none!important}
h1{font-size:1rem;margin:0;font-weight:600}h2{font-size:1.05rem;margin:0 0 .7rem}
header{display:flex;justify-content:space-between;color:var(--dim);margin-bottom:1rem;gap:1rem}
section{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:1.1rem}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(min(100%,21rem),1fr));align-items:start;margin-top:1rem}
#big{font-size:clamp(2.2rem,9vw,3.4rem);font-weight:650;letter-spacing:-.03em;line-height:1.05;font-variant-numeric:tabular-nums}
#sub{color:var(--dim);margin:.4rem 0 1.1rem}.row{display:flex;gap:.6rem;flex-wrap:wrap}
button,input{font:inherit;color:inherit;border-radius:9px;border:1px solid var(--line);background:transparent;padding:.55rem .85rem;min-height:44px}
button{cursor:pointer;font-weight:550}button:hover{background:var(--soft)}button.go{background:var(--go);color:var(--on);border-color:var(--go)}
button.bad{color:var(--bad)}:focus-visible{outline:3px solid var(--go);outline-offset:2px}
input{min-width:0;width:100%}ul{list-style:none;margin:0;padding:0}
li{display:flex;align-items:center;gap:.5rem;padding:.5rem 0;border-top:1px solid var(--line)}li:first-child{border:0}
li>span{flex:1;overflow-wrap:anywhere}small{color:var(--dim);display:block}.tag{color:var(--go);font-weight:600}
form.add{display:flex;gap:.5rem;margin-bottom:.6rem}.hours{display:grid;grid-template-columns:1fr 1fr;gap:.6rem;margin-bottom:1.1rem}.hours label:last-child{grid-column:1/-1}
.hours b{grid-column:1/-1;font-weight:600}label{color:var(--dim);font-size:.88rem}label input{color:var(--ink);font-size:1rem;margin-top:.2rem}
li label{display:flex;flex:1;align-items:center;gap:.7rem;color:var(--ink);font-size:1rem;min-height:36px}li input{width:1.2rem;height:1.2rem;min-height:0;margin:0;accent-color:var(--go)}
#msg{position:fixed;left:50%;bottom:1.2rem;transform:translateX(-50%);background:var(--ink);color:var(--bg);padding:.6rem 1rem;border-radius:9px;max-width:90vw}
#login{max-width:22rem;margin:18vh auto 0}#login form{display:grid;gap:.7rem}.off{color:var(--bad)}
</style></head><body><main>
<section id=login hidden><h2>Homeguard</h2><form><label>Password<input type=password id=pw autocomplete=current-password required></label><button class=go>Sign in</button></form></section>
<div id=app hidden><header><h1 id=who></h1><span id=health></span></header>
<section><div id=big></div><p id=sub></p><div class=row>
<button class=go id=plus>Give 30 min</button><button id=pause></button><button id=lock></button></div></section>
<div class=grid>
<section><h2>Blocked and requested</h2><ul id=seen></ul></section>
<section><h2>Approved websites</h2><form class=add id=add><input id=host aria-label="Website to approve" placeholder="example.com" required><button class=go>Approve</button></form><ul id=sites></ul></section>
<section><h2>Bundles</h2><ul id=bundles></ul></section>
<section><h2>Hours</h2><form id=hours>
<div class=hours><b>Monday to Friday</b><label>From<input type=time name=week-start required></label><label>To<input type=time name=week-end required></label><label>Limit (min)<input type=number name=week-cap min=0 max=1440></label></div>
<div class=hours><b>Weekend</b><label>From<input type=time name=weekend-start required></label><label>To<input type=time name=weekend-end required></label><label>Limit (min)<input type=number name=weekend-cap min=0 max=1440></label></div>
<p><small>A limit of 0 means no daily limit. Times use that computer's clock.</small></p><button class=go>Save hours</button></form></section>
</div></div></main><div id=msg role=status hidden></div><script>
const $=i=>document.getElementById(i);let S=null,dirty=false,timer;
function say(t){$('msg').textContent=t;$('msg').hidden=false;clearTimeout(timer);timer=setTimeout(()=>$('msg').hidden=true,3500)}
async function api(path,body){
  const r=await fetch(path,body?{method:'POST',headers:{'X-Homeguard':'1','Content-Type':'application/json'},body:JSON.stringify(body)}:{});
  const d=await r.json();if(r.status===401&&path!=='/api/login'){$('app').hidden=true;$('login').hidden=false}
  if(!r.ok)throw Error(d.error);return d}
async function act(body,done){try{S=await api('/api/act',body);draw();if(done)say(done);return true}catch(e){say(e.message);return false}}
async function load(){try{S=await api('/api/state');$('login').hidden=true;$('app').hidden=false;draw()}catch(e){if(S&&!$('app').hidden)say('The computer is not reachable')}}
const dur=m=>m>=60?Math.floor(m/60)+' h '+String(m%60).padStart(2,'0'):m+' min';
function el(t,x,c){const e=document.createElement(t);if(x!=null)e.textContent=x;if(c)e.className=c;return e}
function btn(x,c,f,label){const b=el('button',x,c);b.type='button';b.onclick=f;if(label)b.setAttribute('aria-label',label);return b}
function fill(id,items,empty){$(id).replaceChildren(...(items.length?items:[el('li',empty)]))}
function draw(){
  $('who').textContent=S.user+(S.online?' is on the computer':' is not on the computer');
  const bad=Object.keys(S.health).filter(k=>!S.health[k]);
  $('health').textContent=bad.length?bad.join(' and ')+' not running':'Protection running';$('health').className=bad.length?'off':'';
  $('big').textContent=S.why?'Locked':dur(S.left)+' left';
  $('sub').textContent=(S.why?S.why+'. ':'')+'Used today: '+dur(S.used)+'. '+(S.paused?'Internet is off. ':'')+'Computer clock: '+S.clock+'.';
  $('pause').textContent=S.paused?'Turn internet on':'Turn internet off';$('lock').textContent=S.locked?'Unlock':'Lock now';
  fill('seen',S.seen.map(e=>{const l=el('li'),s=el('span',e.host);
    s.append(e.asked?el('small','Asked for this','tag'):el('small','Tried '+e.n+' times'));
    l.append(s,btn('Approve','go',()=>act({op:'allow',host:e.host},e.host+' approved'),'Approve '+e.host),btn('Hide','',()=>act({op:'dismiss',host:e.host}),'Hide '+e.host));return l}),'Nothing waiting.');
  fill('sites',S.sites.map(h=>{const l=el('li');l.append(el('span',h),btn('Remove','bad',()=>act({op:'deny',host:h},h+' removed'),'Remove '+h));return l}),'No single sites yet. Bundles are separate.');
  fill('bundles',S.bundles.map(b=>{const l=el('li'),a=el('label'),c=el('input');c.type='checkbox';c.checked=b.on;c.onchange=()=>act({op:'bundle',id:b.id,on:c.checked});a.append(c,b.name);l.append(a);return l}),'');
  if(!dirty)for(const k of['week','weekend'])for(const f of['start','end','cap'])$('hours').elements[k+'-'+f].value=S[k][f]}
$('plus').onclick=()=>act({op:'bonus',min:30},'30 minutes added');
$('pause').onclick=()=>act({op:'pause',on:!S.paused});$('lock').onclick=()=>act({op:'lock',on:!S.locked});
$('add').onsubmit=async e=>{e.preventDefault();if(await act({op:'allow',host:$('host').value},'Approved'))$('host').value=''};
$('hours').oninput=()=>dirty=true;
$('hours').onsubmit=async e=>{e.preventDefault();const f=e.target.elements,b={op:'hours'};for(const k of['week','weekend'])b[k]={start:f[k+'-start'].value,end:f[k+'-end'].value,cap:f[k+'-cap'].value||0};if(await act(b,'Hours saved')){dirty=false;draw()}};
$('login').querySelector('form').onsubmit=async e=>{e.preventDefault();try{await api('/api/login',{password:$('pw').value});$('pw').value='';load()}catch(x){say(x.message)}};
load();setInterval(()=>{if(!$('app').hidden&&!document.hidden)load()},15000);
</script></body></html>"""


# ---------- command line ----------
def init(user):
    for d in (ETC, VAR):
        d.mkdir(parents=True, exist_ok=True)
    kid({"user": user})
    password = read_json(CONFIG, {}).get("password") or hash_pw(ask_password())
    with LOCK, open(VAR / "lock", "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        day = {"start": "09:00", "end": "21:00", "cap": 0}
        cfg = {"week": day, "weekend": day, "sites": [], "bundles": ["wikipedia", "search"],
               "paused": False} | read_json(CONFIG, {})
        old = cfg.get("user")
        if old and old != user:  # let the old account back in; its lock state is not the new one's
            set_expired(old, False)
            write_json(STATE, {})
        cfg.update(user=user, password=password)
        write_json(CONFIG, cfg)
        publish(cfg)


def ask_password():
    if os.environ.get("HG_PASSWORD"):
        return os.environ["HG_PASSWORD"]
    while True:
        pw = getpass.getpass("Panel password (10+ characters): ")
        if len(pw) < 10:
            print("Too short.")
        elif pw != getpass.getpass("Again: "):
            print("They do not match.")
        else:
            return pw


def main():
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else "help"), sys.argv[2:]
    if cmd == "proxy":
        return asyncio.run(Proxy().main())
    if cmd == "init":
        return init(args[0])
    if cmd == "passwd":
        pw = hash_pw(ask_password())
        with store() as (cfg, _):
            cfg["password"] = pw
        return print("Changed. Run: sudo systemctl restart homeguard  (signs out every device)")
    if cmd == "firewall":
        r = firewall(read_json(CONFIG, {}))
        if r.returncode:
            sys.exit(r.stderr)
        return
    if cmd == "agent":
        threading.Thread(target=loop, daemon=True).start()
        return ThreadingHTTPServer(("127.0.0.1", PANEL_PORT), Panel).serve_forever()
    ops = {"pause": {"op": "pause", "on": True}, "resume": {"op": "pause", "on": False},
           "lock": {"op": "lock", "on": True}, "unlock": {"op": "lock", "on": False},
           "bonus": {"op": "bonus", "min": args[0] if args else 30}}
    if cmd in ("allow", "deny") and args:
        ops[cmd] = {"op": cmd, "host": args[0]}
    if cmd in ops:
        act(ops[cmd])
    elif cmd != "status":
        return print(__doc__)
    v = view()
    print(f"{v['user']}: {v['why'] or str(v['left']) + ' min left'}, used {v['used']} min, "
          f"internet {'off' if v['paused'] else 'on'}, "
          + ", ".join(f"{k.lower()} {'ok' if ok else 'NOT RUNNING'}" for k, ok in v["health"].items()))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, PermissionError, KeyError) as e:
        sys.exit(f"Error: {e}")
    except KeyboardInterrupt:
        pass
