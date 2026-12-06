#!/usr/bin/env python3
"""egress-proxy: an HTTP CONNECT / forward proxy with a per-client FQDN allowlist. Standard library only.

Agents on the agent bridge reach the internet only through this proxy (layer/firewall drops everything else).
Each request is decided from the client's source address and the requested host and port:

  client  -> the "clients" entry whose source CIDR is the longest match (no match: refused)
  host    -> must be a DNS name matching one of that entry's "allow" patterns, exactly or by "*.suffix"
             ("*.example.com" matches a.example.com and a.b.example.com, not example.com itself).
             An IP literal (or a numeric host such as "2130706433") is refused unless that exact address,
             or a CIDR containing it, is listed in "allow".
  port    -> must be in the entry's "ports" (default [443])
  resolve -> with "block_private_destinations" (default true) a name that resolves to a private, loopback,
             link-local, CGNAT, multicast or reserved address is refused unless it matches "private_ok".
             The proxy connects to the address it checked; it never resolves twice.

  CONNECT host:port            tunnel (TLS only). After "200 Connection established" the proxy reads the
                               client's TLS ClientHello before relaying anything: it must carry a server name
                               (SNI) equal to the CONNECT host. That binds the TLS name, not the site behind it: a
                               CDN that routes by the encrypted Host header (Fastly) still serves its other
                               customers through a tunnel opened for an allowed name (README, Limits). Not a ClientHello,
                               no SNI, or another name: the tunnel is closed and the decision logged as refuse
                               (observe mode logs "would refuse" and relays). A CONNECT to an allowed IP literal
                               needs a ClientHello but no particular SNI: the destination is the address itself.
  GET http://host[:port]/path  forward a plain-HTTP request (any method; sent upstream with Connection: close)

Every request is logged to stdout as one JSON line: ts, client, client_name, method, host, port, decision,
reason. With "audit_log" set, each decision is also appended to a hash-chained audit file (lib/audit.py).
Kill switch: if the file EGRESS_PROXY_DISABLE (default /etc/determinity/egress-proxy.disable) exists, every
request is refused (503). Config: --config FILE (default /etc/determinity/egress-proxy/config.json); see
config.schema.json. SIGHUP reloads it. --check validates and exits; --decide IP HOST PORT prints a decision.
"""
import argparse
import importlib.util
import ipaddress
import json
import os
import re
import select
import signal
import socket
import socketserver
import sys
import threading
import time

DEFAULT_CONFIG = "/etc/determinity/egress-proxy/config.json"
DEFAULT_DISABLE = "/etc/determinity/egress-proxy.disable"
MAX_HEAD = 16 * 1024
MAX_HELLO = 64 * 1024  # a ClientHello larger than this (all records together) is refused
LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
TOP_KEYS = {"listen", "clients", "audit_log", "block_private_destinations", "connect_timeout", "idle_timeout",
            "max_connections", "disable_file", "mode"}
MODES = ("enforce", "observe")
CLIENT_KEYS = {"name", "sources", "allow", "ports", "private_ok"}
EXTRA_PRIVATE = [ipaddress.ip_network("100.64.0.0/10")]  # CGNAT: not is_private on every Python version
HOP_HEADERS = {"proxy-connection", "proxy-authorization", "connection", "keep-alive", "te", "trailer", "upgrade"}


class Refused(Exception):
    # policy=True: an allowlist decision that observe mode may let through. Private destinations, kill switch,
    # malformed requests and port refusals are never let through.
    def __init__(self, status, reason, policy=False):
        self.policy = policy
        super().__init__(reason)
        self.status, self.reason = status, reason


# ---- host classification and matching (pure functions) ----------------------------------------------
def parse_ip(host):
    """An ipaddress object if host is an IP literal (IPv6 may be bracketed), else None."""
    h = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        return None


def normalize_name(host):
    """A lowercase DNS name without the trailing dot, or None if host is not a plain DNS name.
    Numeric hosts that some resolvers read as addresses ("2130706433", "0x7f.1", "127.1") are not names:
    the last label must contain a letter."""
    if not isinstance(host, str) or not host or not host.isascii():
        return None
    name = host.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253:
        return None
    labels = name.split(".")
    if not all(LABEL_RE.fullmatch(lab) for lab in labels):
        return None
    if not re.search(r"[a-z]", labels[-1]) or re.fullmatch(r"0x[0-9a-f]+", labels[-1]):
        return None
    return name


def pattern_ok(p):
    """True if p is a valid allow/private_ok pattern: a name, *.name, an IP or a CIDR."""
    if not isinstance(p, str):
        return False
    if p.startswith("*."):
        return normalize_name(p[2:]) is not None
    if normalize_name(p) is not None:
        return True
    try:
        ipaddress.ip_network(p, strict=False)
        return True
    except ValueError:
        return False


def name_matches(name, pattern):
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return name.endswith(suffix) and len(name) > len(suffix)
    return name == pattern


def ip_allowed(ip, patterns):
    for p in patterns:
        if p.startswith("*.") or normalize_name(p) is not None:
            continue
        try:
            if ip in ipaddress.ip_network(p, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_private(ip):
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
            or ip.is_unspecified or any(ip in n for n in EXTRA_PRIVATE if n.version == ip.version))


# ---- config -----------------------------------------------------------------------------------------
def validate_config(cfg):
    """Return a list of problems (empty when the config is usable). Mirrors config.schema.json."""
    errs = []
    if not isinstance(cfg, dict):
        return ["config must be a JSON object"]
    for k in cfg:
        if k not in TOP_KEYS and not k.startswith("_"):
            errs.append("unknown key %r" % k)
    lst = cfg.get("listen")
    if not isinstance(lst, dict) or not isinstance(lst.get("host"), str) or parse_ip(lst.get("host", "")) is None \
            or not isinstance(lst.get("port"), int) or isinstance(lst.get("port"), bool) or not 0 <= lst["port"] <= 65535:
        errs.append("listen must be {\"host\": <IP address>, \"port\": 0-65535}")
    for k in ("connect_timeout", "idle_timeout", "max_connections"):
        v = cfg.get(k)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0):
            errs.append("%s must be a positive number" % k)
    for k in ("audit_log", "disable_file"):
        if k in cfg and not isinstance(cfg[k], str):
            errs.append("%s must be a string" % k)
    if "mode" in cfg and cfg["mode"] not in MODES:
        errs.append("mode must be one of %s" % ", ".join(MODES))
    if "block_private_destinations" in cfg and not isinstance(cfg["block_private_destinations"], bool):
        errs.append("block_private_destinations must be true or false")
    clients = cfg.get("clients")
    if not isinstance(clients, list) or not clients:
        errs.append("clients must be a non-empty list")
        return errs
    names = set()
    for i, c in enumerate(clients):
        where = "clients[%d]" % i
        if not isinstance(c, dict):
            errs.append("%s must be an object" % where)
            continue
        for k in c:
            if k not in CLIENT_KEYS and not k.startswith("_"):
                errs.append("%s: unknown key %r" % (where, k))
        n = c.get("name")
        if not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", n):
            errs.append("%s: name must be 1-64 characters [A-Za-z0-9._-]" % where)
        elif n in names:
            errs.append("%s: duplicate name %r" % (where, n))
        else:
            names.add(n)
        src = c.get("sources")
        if not isinstance(src, list) or not src:
            errs.append("%s: sources must be a non-empty list of CIDRs" % where)
        else:
            for s in src:
                try:
                    ipaddress.ip_network(s, strict=True)
                except (ValueError, TypeError):
                    errs.append("%s: bad source CIDR %r" % (where, s))
        allow = c.get("allow")
        if not isinstance(allow, list):
            errs.append("%s: allow must be a list" % where)
        else:
            for p in allow:
                if not pattern_ok(p):
                    errs.append("%s: bad allow pattern %r (a DNS name, *.name, an IP or a CIDR)" % (where, p))
                elif isinstance(p, str) and p.startswith("*.") and p.count(".") < 2:
                    errs.append("%s: allow pattern %r is too broad (wildcard over a top-level domain)" % (where, p))
        ports = c.get("ports", [443])
        if not isinstance(ports, list) or not ports or not all(isinstance(x, int) and not isinstance(x, bool) and 1 <= x <= 65535 for x in ports):
            errs.append("%s: ports must be a non-empty list of 1-65535" % where)
        for p in c.get("private_ok", []) if isinstance(c.get("private_ok", []), list) else [None]:
            if not pattern_ok(p):
                errs.append("%s: bad private_ok pattern %r" % (where, p))
    return errs


def load_config(path):
    with open(path, encoding="utf-8") as fh:
        cfg = json.load(fh)
    errs = validate_config(cfg)
    if errs:
        raise ValueError("; ".join(errs))
    return cfg


# ---- the decision ----------------------------------------------------------------------------------------
class Policy:
    def __init__(self, cfg, resolver=None):
        self.cfg = cfg
        self.block_private = cfg.get("block_private_destinations", True)
        self.entries = []
        for c in cfg["clients"]:
            for s in c["sources"]:
                self.entries.append((ipaddress.ip_network(s), c))
        self.resolver = resolver or default_resolver

    def client_for(self, addr):
        ip = parse_ip(addr)
        if ip is None:
            return None
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        best = None
        for net, c in self.entries:
            if net.version == ip.version and ip in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, c)
        return best[1] if best else None

    def decide(self, client_addr, host, port):
        """Return (client entry, [(family, sockaddr)] to connect to). Raises Refused."""
        c = self.client_for(client_addr)
        if c is None:
            raise Refused(403, "client %s is not in any clients entry" % client_addr, policy=True)
        if not isinstance(port, int) or port not in c.get("ports", [443]):
            raise Refused(403, "port %s is not allowed for %s" % (port, c["name"]), policy=True)
        ip = parse_ip(host)
        if ip is not None:
            if not ip_allowed(ip, c["allow"]):
                raise Refused(403, "IP literal %s is not allowlisted for %s" % (ip, c["name"]), policy=True)
            fam = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            return c, [(fam, (str(ip), port))]
        name = normalize_name(host)
        if name is None:
            raise Refused(403, "host %r is not a DNS name" % host[:255])
        if not any(name_matches(name, p) for p in c["allow"] if not parse_ip(p) and "/" not in p):
            raise Refused(403, "host %s is not on the allowlist for %s" % (name, c["name"]), policy=True)
        try:
            addrs = self.resolver(name, port)
        except OSError as exc:
            raise Refused(502, "cannot resolve %s (%s)" % (name, type(exc).__name__))
        if not addrs:
            raise Refused(502, "%s has no address" % name)
        if self.block_private and not any(name_matches(name, p) for p in c.get("private_ok", []) if parse_ip(p) is None):
            bad = [a for _, (a, *_r) in addrs if is_private(ipaddress.ip_address(a.split("%")[0]))]
            if bad:
                raise Refused(403, "%s resolves to a private address (%s)" % (name, bad[0]))
        return c, addrs


def default_resolver(name, port):
    out = []
    for fam, _t, _p, _c, sa in socket.getaddrinfo(name, port, type=socket.SOCK_STREAM):
        if fam in (socket.AF_INET, socket.AF_INET6):
            out.append((fam, sa))
    return out


# ---- audit (optional) -------------------------------------------------------------------------------------
def load_audit_writer(path):
    here = os.path.dirname(os.path.realpath(__file__))
    for d in (os.environ.get("DETERMINITY_LIB"), "/usr/local/lib/determinity", os.path.join(here, "..", "..", "lib")):
        p = os.path.join(d, "audit.py") if d else ""
        if p and os.path.isfile(p):
            spec = importlib.util.spec_from_file_location("determinity_audit", p)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod.AuditWriter(path, "egress-proxy")
    raise RuntimeError("audit_log is set but lib/audit.py was not found (set DETERMINITY_LIB)")


# ---- the server ----------------------------------------------------------------------------------------------
class _Short(Exception):
    pass


def parse_client_hello(data):
    """The server name in the TLS ClientHello at the start of data. Returns (sni or None, bytes consumed by the
    records holding the ClientHello). Raises _Short when more bytes are needed and ValueError when data is not a
    well-formed ClientHello. The handshake message may span several records; nothing is decrypted."""
    hs, off = b"", 0
    while True:
        if len(data) < off + 5:
            raise _Short()
        if data[off] != 0x16 or data[off + 1] != 3:
            raise ValueError("not a TLS handshake")
        ln = int.from_bytes(data[off + 3:off + 5], "big")
        if ln == 0 or ln > 16384:
            raise ValueError("bad TLS record length")
        if len(data) < off + 5 + ln:
            raise _Short()
        hs += data[off + 5:off + 5 + ln]
        off += 5 + ln
        if len(hs) >= 4:
            if hs[0] != 1:
                raise ValueError("not a ClientHello")
            hlen = int.from_bytes(hs[1:4], "big")
            if hlen > MAX_HELLO:
                raise ValueError("ClientHello too large")
            if len(hs) >= 4 + hlen:
                body = hs[4:4 + hlen]
                break
        if off > MAX_HELLO:
            raise ValueError("ClientHello too large")

    def take(p, n):
        if p + n > len(body):
            raise ValueError("truncated ClientHello")
        return body[p:p + n], p + n

    def num(p, n):
        b, p = take(p, n)
        return int.from_bytes(b, "big"), p

    p = 34  # legacy_version, random
    take(0, 34)
    n, p = num(p, 1)
    _, p = take(p, n)  # session id
    n, p = num(p, 2)
    _, p = take(p, n)  # cipher suites
    n, p = num(p, 1)
    _, p = take(p, n)  # compression methods
    if p == len(body):
        return None, off
    n, p = num(p, 2)
    end = p + n
    if end != len(body):
        raise ValueError("bad extensions length")
    sni, seen = None, set()
    while p < end:
        etype, p = num(p, 2)
        elen, p = num(p, 2)
        ext, p = take(p, elen)
        if etype in seen:
            raise ValueError("duplicate TLS extension")
        seen.add(etype)
        if etype != 0:
            continue
        if len(ext) < 2 or int.from_bytes(ext[:2], "big") != len(ext) - 2:
            raise ValueError("bad server_name extension")
        q, names = 2, []
        while q < len(ext):
            if q + 3 > len(ext):
                raise ValueError("bad server_name extension")
            ntype, nlen = ext[q], int.from_bytes(ext[q + 1:q + 3], "big")
            name = ext[q + 3:q + 3 + nlen]
            if len(name) != nlen:
                raise ValueError("bad server_name extension")
            q += 3 + nlen
            if ntype == 0:
                names.append(name)
        if len(names) != 1:
            raise ValueError("server_name must hold exactly one host name")
        try:
            sni = names[0].decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("server name is not ASCII")
    return sni, off


def parse_target(method, target):
    """(host, port, origin-form path or None). CONNECT takes host:port; others take http://host[:port]/path."""
    if method == "CONNECT":
        m = re.fullmatch(r"(\[[0-9A-Fa-f:.]+\]|[^:/\s\[\]]+):([0-9]{1,5})", target)
        if not m:
            raise Refused(400, "CONNECT target must be host:port")
        return m.group(1), int(m.group(2)), None
    m = re.fullmatch(r"http://(\[[0-9A-Fa-f:.]+\]|[^:/?#\s\[\]@]+)(?::([0-9]{1,5}))?([/?][^\s]*)?", target, re.I)
    if not m:
        if target.lower().startswith("https://"):
            raise Refused(400, "use CONNECT for https")
        raise Refused(400, "request target must be an absolute http:// URL (this is a proxy)")
    return m.group(1), int(m.group(2) or 80), m.group(3) or "/"


class Proxy:
    def __init__(self, cfg, log=None, resolver=None, disable_file=None):
        self.policy = Policy(cfg, resolver)
        self.cfg = cfg
        self.log_stream = log or sys.stdout
        self.log_lock = threading.Lock()
        self.disable_file = disable_file or cfg.get("disable_file") or os.environ.get("EGRESS_PROXY_DISABLE", DEFAULT_DISABLE)
        self.audit = load_audit_writer(cfg["audit_log"]) if cfg.get("audit_log") else None
        self.slots = threading.BoundedSemaphore(int(cfg.get("max_connections", 256)))
        self.connect_timeout = float(cfg.get("connect_timeout", 10))
        self.idle_timeout = float(cfg.get("idle_timeout", 300))

    def reload(self, cfg):
        self.policy = Policy(cfg, self.policy.resolver)
        self.cfg = cfg

    def log(self, client, name, method, host, port, decision, reason, status=None):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "component": "egress-proxy", "client": client,
               "client_name": name, "method": method, "host": host, "port": port, "decision": decision, "reason": reason}
        with self.log_lock:
            self.log_stream.write(json.dumps(rec, sort_keys=True) + "\n")
            self.log_stream.flush()
        if self.audit is not None:
            try:
                self.audit.write(actor="client:%s" % client, agent=name, action="%s %s:%s" % (method, host, port),
                                 decision=decision, params={"method": method, "host": host, "port": port},
                                 upstream_status=status)
            except Exception as exc:  # the stdout line above is still there
                with self.log_lock:
                    self.log_stream.write(json.dumps({"component": "egress-proxy", "audit_error": type(exc).__name__}) + "\n")

    def handle(self, sock, client):
        if not self.slots.acquire(blocking=False):
            return self._reply(sock, 503, "too many connections")
        try:
            self._handle(sock, client)
        finally:
            self.slots.release()

    def _reply(self, sock, status, reason):
        text = {400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway", 503: "Service Unavailable"}.get(status, "Error")
        body = json.dumps({"error": "refused" if status in (403, 503) else "error", "reason": reason}).encode()
        head = ("HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                "X-Determinity-Decision: refuse\r\nConnection: close\r\n\r\n" % (status, text, len(body))).encode()
        try:
            sock.sendall(head + body)
        except OSError:
            pass

    def _read_head(self, sock):
        sock.settimeout(self.connect_timeout)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise Refused(400, "connection closed before the request head")
            buf += chunk
            if len(buf) > MAX_HEAD:
                raise Refused(400, "request head too large")
        head, rest = buf.split(b"\r\n\r\n", 1)
        return head.decode("latin-1"), rest

    def _handle(self, sock, client):
        method = host = "-"
        port = 0
        name = None
        try:
            head, rest = self._read_head(sock)
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                raise Refused(400, "malformed request line")
            method, target, version = parts
            method = method.upper()
            host, port, path = parse_target(method, target)
            c = self.policy.client_for(client)
            name = c["name"] if c else None
            if os.path.exists(self.disable_file):
                raise Refused(503, "egress is switched off (kill switch)")
            try:
                c, addrs = self.policy.decide(client, host, port)
                name = c["name"]
            except Refused as r:
                if not (r.policy and self.cfg.get("mode") == "observe"):
                    raise
                addrs = self._observe_addrs(host, port)
                self.log(client, name, method, host, port, "observe", "would refuse: " + r.reason)
            upstream = self._connect(addrs)
        except Refused as r:
            self.log(client, name, method, host, port, "refuse", r.reason)
            return self._reply(sock, r.status, r.reason)
        except (OSError, ValueError) as exc:
            self.log(client, name, method, host, port, "error", type(exc).__name__)
            return self._reply(sock, 502, "upstream connection failed")
        try:
            if method == "CONNECT":
                sock.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                try:
                    rest, sni = self._client_hello(sock, host, rest)
                    reason = "allowlisted, sni %s" % sni if sni else "allowlisted, no sni (IP literal)"
                except Refused as r:
                    if not (r.policy and self.cfg.get("mode") == "observe"):
                        self.log(client, name, method, host, port, "refuse", r.reason)
                        return
                    self.log(client, name, method, host, port, "observe", "would refuse: " + r.reason)
                    rest, reason = r.data, "observe"
                self.log(client, name, method, host, port, "allow", reason, 200)
            else:
                out = ["%s %s %s" % (method, path, version)]
                for h in lines[1:]:
                    if h and h.split(":", 1)[0].strip().lower() not in HOP_HEADERS:
                        out.append(h)
                out.append("Connection: close")
                upstream.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
                self.log(client, name, method, host, port, "allow", "allowlisted")
            if rest:
                upstream.sendall(rest)
            self._relay(sock, upstream)
        except OSError:
            pass
        finally:
            upstream.close()

    def _client_hello(self, sock, host, buf):
        """Read the client's ClientHello (buf: bytes already read after the request head) and check its SNI against
        the CONNECT host. Returns (all bytes read, sni). Raises Refused(policy=True) with .data = the bytes read."""
        sock.settimeout(self.connect_timeout)
        want = normalize_name(host) if parse_ip(host) is None else None

        def refuse(reason):
            r = Refused(403, reason, policy=True)
            r.data = buf
            return r
        while True:
            try:
                sni, _ = parse_client_hello(buf)
                break
            except _Short:
                pass
            except ValueError as exc:
                raise refuse("tunnel to %s did not start with a TLS ClientHello with SNI (%s)" % (host, exc))
            try:
                chunk = sock.recv(16384)
            except socket.timeout:
                chunk = b""
            if not chunk:
                raise refuse("tunnel to %s closed or idle before a TLS ClientHello" % host)
            buf += chunk
        if want is not None:
            if not sni:
                raise refuse("TLS ClientHello for %s carries no SNI" % host)
            if normalize_name(sni) != want:
                raise refuse("TLS ClientHello SNI %r does not match the CONNECT host %s" % (sni[:255], host))
        return buf, sni

    def _observe_addrs(self, host, port):
        """Observe mode lets a request the allowlist would refuse through, but never to a private address
        (when block_private_destinations is on) and never to anything but a DNS name or a public IP literal."""
        ip = parse_ip(host)
        if ip is None:
            if normalize_name(host) is None:
                raise Refused(403, "host %r is not a DNS name" % host[:255])
            try:
                addrs = self.policy.resolver(normalize_name(host), port)
            except OSError as exc:
                raise Refused(502, "cannot resolve %s (%s)" % (host, type(exc).__name__))
            if not addrs:
                raise Refused(502, "%s has no address" % host)
        else:
            fam = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            addrs = [(fam, (str(ip), port))]
        if self.cfg.get("block_private_destinations", True):
            bad = [a[1][0] for a in addrs if is_private(ipaddress.ip_address(a[1][0].split("%")[0]))]
            if bad:
                raise Refused(403, "%s resolves to a private address (%s)" % (host, bad[0]))
        return addrs

    def _connect(self, addrs):
        last = None
        for fam, sa in addrs:
            s = socket.socket(fam, socket.SOCK_STREAM)
            s.settimeout(self.connect_timeout)
            try:
                s.connect(sa)
                return s
            except OSError as exc:
                last = exc
                s.close()
        raise last or OSError("no address")

    def _relay(self, a, b):
        a.settimeout(None)
        b.settimeout(None)
        socks = [a, b]
        while True:
            r, _, x = select.select(socks, [], socks, self.idle_timeout)
            if x or not r:
                return
            for s in r:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, proxy):
        self.proxy = proxy
        if parse_ip(addr[0]) is not None and parse_ip(addr[0]).version == 6:
            self.address_family = socket.AF_INET6
        super().__init__(addr, Handler)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.proxy.handle(self.request, self.client_address[0])


def report(lines):
    """Summarise proxy log lines (the JSON lines it prints): per client, each host:port with counts by decision,
    and the allow entries observe mode says are missing. Returns a dict; main() prints it as JSON."""
    seen = {}
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict) or rec.get("component") != "egress-proxy" or "decision" not in rec:
            continue
        who = rec.get("client_name") or "client:%s" % rec.get("client")
        key = "%s:%s" % (rec.get("host"), rec.get("port"))
        d = seen.setdefault(who, {}).setdefault(key, {})
        d[rec["decision"]] = d.get(rec["decision"], 0) + 1
    out = {}
    for who, targets in sorted(seen.items()):
        missing = sorted({k.rsplit(":", 1)[0] for k, v in targets.items() if v.get("observe")})
        ports = sorted({int(k.rsplit(":", 1)[1]) for k, v in targets.items() if v.get("observe") and k.rsplit(":", 1)[1].isdigit()})
        out[who] = {"targets": dict(sorted(targets.items())), "suggest_allow": missing, "suggest_ports": ports}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="HTTP CONNECT/forward proxy with a per-client FQDN allowlist.")
    ap.add_argument("--config", default=os.environ.get("EGRESS_PROXY_CONFIG", DEFAULT_CONFIG))
    ap.add_argument("--check", action="store_true", help="validate the config, print a summary, exit")
    ap.add_argument("--decide", nargs=3, metavar=("CLIENT_IP", "HOST", "PORT"),
                    help="print the decision for one request (resolves names; connects to nothing), exit")
    ap.add_argument("--report", metavar="LOGFILE",
                    help="summarise a proxy log (its JSON lines; '-' for stdin): hosts per client and, from observe "
                         "mode, the allow entries that are missing; exit")
    a = ap.parse_args(argv)
    if a.report:
        fh = sys.stdin if a.report == "-" else open(a.report, encoding="utf-8", errors="replace")
        with fh:
            print(json.dumps(report(fh), indent=1, sort_keys=True))
        return 0
    try:
        cfg = load_config(a.config)
    except (OSError, ValueError) as exc:
        print("egress-proxy: bad config %s: %s" % (a.config, exc), file=sys.stderr)
        return 2
    if a.check:
        print("mode: %s, clients: %d, sources: %d, allow patterns: %d, listen %s:%d" % (cfg.get("mode", "enforce"),
            len(cfg["clients"]), sum(len(c["sources"]) for c in cfg["clients"]),
            sum(len(c["allow"]) for c in cfg["clients"]), cfg["listen"]["host"], cfg["listen"]["port"]))
        return 0
    if a.decide:
        try:
            c, addrs = Policy(cfg).decide(a.decide[0], a.decide[1], int(a.decide[2]))
            print(json.dumps({"decision": "allow", "client_name": c["name"], "addresses": [x[1][0] for x in addrs]}))
            return 0
        except Refused as r:
            print(json.dumps({"decision": "refuse", "status": r.status, "reason": r.reason}))
            return 1
    proxy = Proxy(cfg)
    srv = Server((cfg["listen"]["host"], cfg["listen"]["port"]), proxy)

    def on_hup(*_):
        try:
            proxy.reload(load_config(a.config))
            print(json.dumps({"component": "egress-proxy", "event": "config reloaded"}), flush=True)
        except (OSError, ValueError) as exc:
            print(json.dumps({"component": "egress-proxy", "event": "reload failed, old config kept", "error": str(exc)[:300]}), flush=True)

    signal.signal(signal.SIGHUP, on_hup)
    print(json.dumps({"component": "egress-proxy", "event": "listening", "host": cfg["listen"]["host"], "port": srv.server_address[1]}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
