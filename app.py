import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.environ.get("DATA_FILE", "/data/devices.json")
DEFAULT_BROADCAST = os.environ.get("WOL_BROADCAST", "255.255.255.255").strip()
DEFAULT_PORT = int(os.environ.get("WOL_PORT", "9"))
AUTH_FILE = os.environ.get("AUTH_FILE") or os.path.join(
    os.path.dirname(DATA_FILE) or ".", "auth.json"
)
TOKEN = os.environ.get("WOL_TOKEN", "").strip()
ENV_PASSWORD = os.environ.get("WOL_PASSWORD", "").strip() or TOKEN
HTTP_PORT = int(os.environ.get("PORT", "8080"))
BIND_HOST = os.environ.get("WOL_BIND_HOST", "0.0.0.0").strip() or "0.0.0.0"
REQUIRE_HTTPS = os.environ.get("WOL_REQUIRE_HTTPS", "").strip().lower() in (
    "1", "true", "yes", "on"
)
TRUST_PROXY = os.environ.get("WOL_TRUST_PROXY", "auto").strip().lower()
SESSION_TTL = max(300, int(os.environ.get("WOL_SESSION_HOURS", "168")) * 3600)


def _parse_trusted_networks(value):
    networks = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            pass
    return networks


TRUST_PROXY_NETWORKS = [] if TRUST_PROXY in (
    "auto", "1", "0", "true", "false", "yes", "no", "on", "off"
) else _parse_trusted_networks(TRUST_PROXY)
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW = 900
PBKDF2_ITERATIONS = 120000
COOKIE_NAME = "wol_session"

_lock = threading.Lock()
_auth_lock = threading.Lock()
_stored_auth = None
_sessions = {}
_sessions_lock = threading.Lock()
_login_failures = {}
_login_failures_lock = threading.Lock()


def normalize_mac(value):
    raw = re.sub(r"[^0-9a-fA-F]", "", str(value))
    if len(raw) != 12:
        raise ValueError("MAC 地址格式不正确，应为 AA:BB:CC:DD:EE:FF")
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2)).upper()


def sanitize_device(item):
    if not isinstance(item, dict):
        raise ValueError("设备数据格式不正确")
    name = str(item.get("name", "")).strip() or "未命名设备"
    mac = normalize_mac(item.get("mac", ""))
    broadcast = str(item.get("broadcast", "")).strip() or DEFAULT_BROADCAST
    try:
        port = int(item.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        raise ValueError("端口必须是数字")
    if not 1 <= port <= 65535:
        raise ValueError("端口超出范围")
    device = {"name": name, "mac": mac, "broadcast": broadcast, "port": port}
    ip = str(item.get("ip") or "").strip()
    if ip:
        try:
            device["ip"] = str(ipaddress.IPv4Address(ip))
        except ValueError:
            raise ValueError("IP 地址格式不正确，例如 192.168.0.35")
    return device


def load_devices():
    if not os.path.exists(DATA_FILE):
        return []
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def save_devices(devices):
    parent = os.path.dirname(DATA_FILE) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = DATA_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(devices, f, ensure_ascii=False, indent=2)
    os.replace(tmp, DATA_FILE)


def init_data():
    if os.path.exists(DATA_FILE):
        return
    raw = os.environ.get("WOL_DEVICES", "").strip()
    devices = []
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                devices = [sanitize_device(d) for d in parsed]
        except (json.JSONDecodeError, ValueError):
            pass
    save_devices(devices)


def load_stored_auth():
    try:
        with open(AUTH_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        salt = bytes.fromhex(data["salt"])
        digest = bytes.fromhex(data["hash"])
        iterations = int(data["iterations"])
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None
    if not salt or not digest or iterations <= 0:
        return None
    return {"salt": salt, "hash": digest, "iterations": iterations}


def init_auth():
    global _stored_auth
    _stored_auth = None if ENV_PASSWORD else load_stored_auth()


def password_source():
    if ENV_PASSWORD:
        return "env"
    if _stored_auth is not None:
        return "stored"
    return "none"


def password_configured():
    return password_source() != "none"


def password_matches(candidate):
    candidate = str(candidate)
    if ENV_PASSWORD:
        return hmac.compare_digest(
            candidate.encode("utf-8"), ENV_PASSWORD.encode("utf-8")
        )
    auth = _stored_auth
    if auth is None:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", candidate.encode("utf-8"), auth["salt"], auth["iterations"]
    )
    return hmac.compare_digest(digest, auth["hash"])


def set_password(password):
    global _stored_auth
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )
    record = {
        "version": 1,
        "algorithm": "pbkdf2_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": salt.hex(),
        "hash": digest.hex(),
    }
    with _auth_lock:
        if ENV_PASSWORD or _stored_auth is not None:
            return False
        parent = os.path.dirname(AUTH_FILE) or "."
        os.makedirs(parent, exist_ok=True)
        tmp = AUTH_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(record, f)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, AUTH_FILE)
        _stored_auth = {"salt": salt, "hash": digest, "iterations": PBKDF2_ITERATIONS}
        return True


def _token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session():
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        expired = [k for k, exp in _sessions.items() if exp <= now]
        for k in expired:
            del _sessions[k]
        _sessions[_token_hash(token)] = now + SESSION_TTL
    return token


def session_valid(token):
    if not token:
        return False
    key = _token_hash(token)
    now = time.time()
    with _sessions_lock:
        exp = _sessions.get(key)
        if exp is None:
            return False
        if exp <= now:
            del _sessions[key]
            return False
        return True


def destroy_session(token):
    if token:
        with _sessions_lock:
            _sessions.pop(_token_hash(token), None)


def send_magic_packet(mac, broadcast=None, port=None):
    mac_bytes = bytes.fromhex(normalize_mac(mac).replace(":", ""))
    packet = b"\xff" * 6 + mac_bytes * 16
    broadcast = (str(broadcast).strip() if broadcast else "") or DEFAULT_BROADCAST
    port = int(port) if port else DEFAULT_PORT
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))
    return len(packet)


def ipv4_interfaces():
    ifaces = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for _, name in socket.if_nameindex():
            if name == "lo" or name.startswith(("docker", "br-", "veth")):
                continue
            try:
                req = struct.pack("256s", name[:15].encode())
                ip = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x8915, req)[20:24])
                mask = socket.inet_ntoa(fcntl.ioctl(sock.fileno(), 0x891b, req)[20:24])
            except OSError:
                continue
            ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
            mask_int = struct.unpack("!I", socket.inet_aton(mask))[0]
            prefix = bin(mask_int).count("1")
            if prefix < 22:
                continue
            ifaces.append({
                "name": name,
                "ip": ip,
                "network": socket.inet_ntoa(struct.pack("!I", ip_int & mask_int)),
                "prefix": prefix,
                "size": 1 << (32 - prefix),
            })
    finally:
        sock.close()
    return ifaces


def read_arp_table():
    entries = {}
    try:
        with open("/proc/net/arp", "r", encoding="utf-8") as f:
            lines = f.readlines()[1:]
    except OSError:
        return entries
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, mac = parts[0], parts[3]
        if mac == "00:00:00:00:00:00" or ip == "0.0.0.0":
            continue
        entries[ip] = mac.upper()
    return entries


_HOSTNAME_CACHE_TTL = 600
_HOSTNAME_WORKERS = 16
_dns_slots = threading.BoundedSemaphore(_HOSTNAME_WORKERS)
_hostname_cache = {}
_hostname_cache_lock = threading.Lock()


def _cached_hostname(ip, now):
    with _hostname_cache_lock:
        entry = _hostname_cache.get(ip)
        if entry is None or entry[1] <= now:
            return None
        return entry[0]


def _resolve_hostname(ip):
    name = ""
    try:
        resolved = socket.gethostbyaddr(ip)[0]
        if resolved != ip:
            name = resolved
    except Exception:
        pass
    finally:
        with _hostname_cache_lock:
            _hostname_cache[ip] = (name, time.time() + _HOSTNAME_CACHE_TTL)
        _dns_slots.release()


def reverse_hostnames(ips, timeout=1.2):
    now = time.time()
    found = {}
    pending = []
    for ip in ips:
        cached = _cached_hostname(ip, now)
        if cached is not None:
            if cached:
                found[ip] = cached
        else:
            pending.append(ip)

    threads = []
    for ip in pending:
        if not _dns_slots.acquire(blocking=False):
            break  # 并发解析名额已满，剩余主机下次扫描再查
        t = threading.Thread(target=_resolve_hostname, args=(ip,), daemon=True)
        t.start()
        threads.append((ip, t))

    deadline = time.time() + timeout
    for _, t in threads:
        t.join(max(0.0, deadline - time.time()))
    for ip, t in threads:
        if not t.is_alive():
            name = _cached_hostname(ip, time.time())
            if name:
                found[ip] = name
    return found


def remember_device_ips(hosts):
    ip_by_mac = {}
    for h in hosts:
        mac = str(h.get("mac", "")).upper()
        ip = str(h.get("ip", "")).strip()
        if mac and ip:
            ip_by_mac[mac] = ip
    if not ip_by_mac:
        return
    with _lock:
        devices = load_devices()
        changed = False
        for d in devices:
            ip = ip_by_mac.get(str(d.get("mac", "")).upper())
            if ip and d.get("ip") != ip:
                d["ip"] = ip
                changed = True
        if changed:
            save_devices(devices)


def scan_lan():
    ifaces = ipv4_interfaces()
    own_ips = {itf["ip"] for itf in ifaces}
    networks = []
    targets = []
    seen = set()
    for itf in ifaces:
        networks.append("%s/%d" % (itf["network"], itf["prefix"]))
        base = struct.unpack("!I", socket.inet_aton(itf["network"]))[0]
        for offset in range(1, itf["size"] - 1):
            ip = socket.inet_ntoa(struct.pack("!I", base + offset))
            if ip in own_ips or ip in seen:
                continue
            seen.add(ip)
            targets.append(ip)
    targets = targets[:1024]

    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.setblocking(False)
    try:
        for _ in range(2):
            for ip in targets:
                try:
                    probe.sendto(b"\x00", (ip, 9))
                except OSError:
                    pass
            time.sleep(0.5)
    finally:
        probe.close()

    arp = read_arp_table()
    hosts = [{"ip": ip, "mac": mac} for ip, mac in arp.items() if ip in seen]
    names = reverse_hostnames([h["ip"] for h in hosts])
    for h in hosts:
        name = names.get(h["ip"], "")
        h["hostname"] = "" if name == h["ip"] else name
    hosts.sort(key=lambda h: struct.unpack("!I", socket.inet_aton(h["ip"]))[0])
    return {"networks": networks, "devices": hosts}


class Handler(BaseHTTPRequestHandler):
    server_version = "WOL"
    sys_version = ""
    timeout = 20

    def version_string(self):
        return "WOL"

    def log_message(self, fmt, *args):
        msg = re.sub(r"\?[^\s\"]*", "", fmt % args)
        try:
            ip = self._client_ip()
        except Exception:
            ip = self.address_string()
        print("%s - %s" % (ip, msg), flush=True)

    def _is_https(self):
        proto = self.headers.get("X-Forwarded-Proto", "")
        return proto.split(",")[0].strip().lower() == "https"

    def _send(self, status, body, content_type="application/json; charset=utf-8", extra_headers=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if "text/html" not in content_type:
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        if self._is_https():
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, obj, extra_headers=None):
        self._send(status, json.dumps(obj, ensure_ascii=False), extra_headers=extra_headers)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > 1024 * 1024:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None

    def _peer_is_trusted(self, peer):
        try:
            addr = ipaddress.ip_address(peer)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
        except ValueError:
            return False
        if TRUST_PROXY == "auto":
            return addr.is_loopback or addr.is_private
        if TRUST_PROXY in ("1", "true", "yes", "on"):
            return True
        if TRUST_PROXY in ("0", "false", "no", "off"):
            return False
        return any(
            addr.version == net.version and addr in net
            for net in TRUST_PROXY_NETWORKS
        )

    def _client_ip(self):
        peer = self.client_address[0]
        if not self._peer_is_trusted(peer):
            return peer
        candidates = [p.strip() for p in self.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
        for candidate in reversed(candidates):
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
        real = self.headers.get("X-Real-IP", "").strip()
        if real:
            try:
                ipaddress.ip_address(real)
                return real
            except ValueError:
                pass
        return peer

    def _login_retry_after(self):
        ip = self._client_ip()
        now = time.time()
        with _login_failures_lock:
            attempts = [t for t in _login_failures.get(ip, []) if now - t < LOGIN_WINDOW]
            if attempts:
                _login_failures[ip] = attempts
            else:
                _login_failures.pop(ip, None)
            if len(attempts) >= LOGIN_MAX_ATTEMPTS:
                return max(1, int(LOGIN_WINDOW - (now - attempts[0])) + 1)
            return 0

    def _record_login_failure(self):
        ip = self._client_ip()
        now = time.time()
        with _login_failures_lock:
            if len(_login_failures) > 5000:
                stale = [
                    k for k, v in _login_failures.items()
                    if not v or now - v[-1] > LOGIN_WINDOW
                ]
                for k in stale:
                    _login_failures.pop(k, None)
            attempts = [t for t in _login_failures.get(ip, []) if now - t < LOGIN_WINDOW]
            attempts.append(now)
            _login_failures[ip] = attempts[-LOGIN_MAX_ATTEMPTS:]

    def _clear_login_failures(self):
        ip = self._client_ip()
        with _login_failures_lock:
            _login_failures.pop(ip, None)

    def _cookie_token(self):
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except CookieError:
            return ""
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel else ""

    def _cookie_header(self, value, max_age):
        parts = [
            "%s=%s" % (COOKIE_NAME, value),
            "Path=/",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=%d" % max_age,
        ]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _unsafe_request_allowed(self):
        site = self.headers.get("Sec-Fetch-Site", "").strip().lower()
        if site:
            return site in ("same-origin", "none")
        origin = self.headers.get("Origin", "").strip()
        if origin:
            if origin.lower() == "null":
                return False
            host_header = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or ""
            host_header = host_header.split(",")[0].strip()
            try:
                origin_host = urlsplit(origin).hostname
                host_name = urlsplit("//" + host_header).hostname
            except ValueError:
                return False
            if not origin_host or not host_name or origin_host.lower() != host_name.lower():
                return False
        return True

    def _require_json(self):
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._json(415, {"error": "Content-Type 必须是 application/json"})
            return False
        return True

    def _https_allowed(self, path):
        if not REQUIRE_HTTPS or path == "/healthz" or self._is_https():
            return True
        self._json(403, {"error": "仅允许通过 HTTPS 访问"})
        return False

    def _session_authenticated(self):
        return session_valid(self._cookie_token())

    def _require_auth(self):
        if not password_configured():
            self._json(401, {"error": "请先在网页设置登录密码"})
            return False
        if self._session_authenticated():
            return True
        header = self.headers.get("X-Token", "").strip()
        if header:
            retry_after = self._login_retry_after()
            if retry_after:
                self._json(
                    429, {"error": "密码尝试次数过多，请稍后再试"},
                    {"Retry-After": str(retry_after)}
                )
                return False
            if password_matches(header):
                return True
            self._record_login_failure()
        self._json(401, {"error": "未授权，请输入访问密码"})
        return False

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if not self._https_allowed(path):
            return
        if path == "/" or path == "/index.html":
            try:
                with open(os.path.join(APP_DIR, "index.html"), "r", encoding="utf-8") as f:
                    html = f.read()
            except OSError:
                self._send(500, "index.html missing", "text/plain; charset=utf-8")
                return
            nonce = secrets.token_urlsafe(16)
            html = html.replace("__CSP_NONCE__", nonce)
            csp = (
                "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; "
                "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
                "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            ) % (nonce, nonce)
            self._send(
                200, html, "text/html; charset=utf-8",
                {"Content-Security-Policy": csp}
            )
            return
        if path == "/healthz":
            self._json(200, {"ok": True})
            return
        if path == "/api/scan":
            if not self._require_auth():
                return
            try:
                result = scan_lan()
            except OSError as exc:
                self._json(500, {"error": "扫描失败: %s" % exc})
                return
            remember_device_ips(result["devices"])
            self._json(200, result)
            return
        if path == "/api/status":
            if not self._require_auth():
                return
            try:
                result = scan_lan()
            except OSError as exc:
                self._json(500, {"error": "状态检测失败: %s" % exc})
                return
            remember_device_ips(result["devices"])
            macs = sorted({h["mac"] for h in result["devices"]})
            self._json(200, {"macs": macs, "hosts": result["devices"]})
            return
        if path == "/api/devices":
            if not self._require_auth():
                return
            with _lock:
                devices = load_devices()
            self._json(200, {"devices": devices})
            return
        if path == "/api/config":
            configured = password_configured()
            authenticated = configured and self._session_authenticated()
            payload = {
                "password_required": configured,
                "setup_required": not configured,
                "authenticated": authenticated,
                "token_required": configured,
            }
            if authenticated:
                payload["default_broadcast"] = DEFAULT_BROADCAST
                payload["default_port"] = DEFAULT_PORT
            self._json(200, payload)
            return
        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if not self._https_allowed(path):
            return
        if not self._unsafe_request_allowed():
            self._json(403, {"error": "请求来源校验失败"})
            return
        if not self._require_json():
            return
        if path == "/api/setup":
            body = self._read_json()
            if not isinstance(body, dict):
                self._json(400, {"error": "请求体不是合法 JSON"})
                return
            if ENV_PASSWORD:
                self._json(409, {"error": "登录密码已通过环境变量 WOL_PASSWORD 设置"})
                return
            if _stored_auth is not None:
                self._json(409, {"error": "登录密码已设置，请直接登录"})
                return
            raw = body.get("password")
            if not isinstance(raw, str) or not raw.strip():
                self._json(400, {"error": "请输入密码"})
                return
            password = raw.strip()
            if len(password) < 4:
                self._json(400, {"error": "密码至少 4 位"})
                return
            if len(password) > 128:
                self._json(400, {"error": "密码不能超过 128 位"})
                return
            if not set_password(password):
                self._json(409, {"error": "登录密码已设置，请直接登录"})
                return
            token = create_session()
            self._json(
                200, {"ok": True},
                {"Set-Cookie": self._cookie_header(token, SESSION_TTL)}
            )
            return
        if path == "/api/login":
            body = self._read_json()
            if not isinstance(body, dict):
                self._json(400, {"error": "请求体不是合法 JSON"})
                return
            if not password_configured():
                self._json(400, {"error": "请先在网页设置登录密码"})
                return
            retry_after = self._login_retry_after()
            if retry_after:
                self._json(
                    429,
                    {"error": "密码尝试次数过多，请 %d 秒后再试" % retry_after},
                    {"Retry-After": str(retry_after)}
                )
                return
            candidate = body.get("password", "")
            if isinstance(candidate, str) and password_matches(candidate.strip()):
                self._clear_login_failures()
                token = create_session()
                self._json(
                    200, {"ok": True},
                    {"Set-Cookie": self._cookie_header(token, SESSION_TTL)}
                )
            else:
                self._record_login_failure()
                time.sleep(0.4)
                self._json(401, {"error": "密码不正确"})
            return
        if path == "/api/logout":
            destroy_session(self._cookie_token())
            self._json(
                200, {"ok": True},
                {"Set-Cookie": self._cookie_header("", 0)}
            )
            return
        if path not in ("/api/wake", "/api/devices"):
            self._json(404, {"error": "not found"})
            return
        if not self._require_auth():
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "请求体不是合法 JSON"})
            return

        if path == "/api/wake":
            last_wake = None
            target_mac = None
            try:
                broadcast = body.get("broadcast")
                port = body.get("port")
                if body.get("index") is not None:
                    with _lock:
                        devices = load_devices()
                    idx = int(body["index"])
                    if idx < 0 or idx >= len(devices):
                        raise ValueError("设备不存在")
                    device = devices[idx]
                    mac = device["mac"]
                    broadcast = broadcast or device.get("broadcast")
                    port = port or device.get("port")
                    target_mac = mac
                else:
                    mac = body.get("mac", "")
                sent = send_magic_packet(mac, broadcast, port)
                if target_mac:
                    with _lock:
                        devices = load_devices()
                        for d in devices:
                            if d.get("mac") == target_mac:
                                last_wake = int(time.time())
                                d["last_wake"] = last_wake
                                save_devices(devices)
                                break
            except (ValueError, OSError) as exc:
                self._json(400, {"error": str(exc)})
                return
            print("WOL sent -> %s broadcast=%s port=%s (%d bytes)" % (
                normalize_mac(mac), broadcast or DEFAULT_BROADCAST, port or DEFAULT_PORT, sent), flush=True)
            self._json(200, {
                "ok": True,
                "mac": normalize_mac(mac),
                "broadcast": broadcast or DEFAULT_BROADCAST,
                "port": int(port) if port else DEFAULT_PORT,
                "bytes": sent,
                "last_wake": last_wake,
            })
            return

        if path == "/api/devices":
            try:
                device = sanitize_device(body)
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
                return
            conflict = False
            with _lock:
                devices = load_devices()
                if any(d.get("mac") == device["mac"] for d in devices):
                    conflict = True
                else:
                    devices.append(device)
                    save_devices(devices)
            if conflict:
                self._json(409, {"error": "该 MAC 地址已存在"})
                return
            self._json(201, {"device": device, "devices": devices})
            return

    def do_PUT(self):
        path = self.path.split("?", 1)[0]
        if not self._https_allowed(path):
            return
        if not self._unsafe_request_allowed():
            self._json(403, {"error": "请求来源校验失败"})
            return
        if not self._require_json():
            return
        if path != "/api/devices":
            self._json(404, {"error": "not found"})
            return
        if not self._require_auth():
            return
        body = self._read_json()
        if body is None:
            self._json(400, {"error": "请求体不是合法 JSON"})
            return
        try:
            idx = int(body.get("index"))
        except (TypeError, ValueError):
            self._json(400, {"error": "缺少 index"})
            return
        device = None
        status = 200
        error = None
        with _lock:
            devices = load_devices()
            if idx < 0 or idx >= len(devices):
                status, error = 404, "设备不存在"
            else:
                try:
                    device = sanitize_device(body)
                except ValueError as exc:
                    status, error = 400, str(exc)
            if error is None and any(
                i != idx and d.get("mac") == device["mac"]
                for i, d in enumerate(devices)
            ):
                status, error = 409, "该 MAC 地址已存在"
            if error is None:
                old = devices[idx]
                if old.get("last_wake"):
                    device["last_wake"] = old["last_wake"]
                if "ip" not in device and old.get("ip"):
                    device["ip"] = old["ip"]
                devices[idx] = device
                save_devices(devices)
        if error is not None:
            self._json(status, {"error": error})
            return
        self._json(200, {"device": device, "devices": devices})

    def do_DELETE(self):
        path = self.path.split("?", 1)[0]
        if not self._https_allowed(path):
            return
        if not self._unsafe_request_allowed():
            self._json(403, {"error": "请求来源校验失败"})
            return
        if not self._require_json():
            return
        if path != "/api/devices":
            self._json(404, {"error": "not found"})
            return
        if not self._require_auth():
            return
        body = self._read_json()
        if body is None or body.get("index") is None:
            self._json(400, {"error": "缺少 index"})
            return
        try:
            idx = int(body["index"])
        except (TypeError, ValueError):
            self._json(400, {"error": "index 必须是数字"})
            return
        with _lock:
            devices = load_devices()
            if idx < 0 or idx >= len(devices):
                self._json(404, {"error": "设备不存在"})
                return
            removed = devices.pop(idx)
            save_devices(devices)
        self._json(200, {"ok": True, "removed": removed, "devices": devices})


def main():
    init_data()
    init_auth()
    server = ThreadingHTTPServer((BIND_HOST, HTTP_PORT), Handler)
    print("WOL web/API listening on http://%s:%d" % (BIND_HOST, HTTP_PORT), flush=True)
    print(
        "Default broadcast=%s port=%d password=%s require_https=%s trust_proxy=%s"
        % (
            DEFAULT_BROADCAST, DEFAULT_PORT, password_source(),
            "on" if REQUIRE_HTTPS else "off", TRUST_PROXY,
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
