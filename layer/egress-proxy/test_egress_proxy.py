#!/usr/bin/env python3
"""Tests for egress_proxy.py: host matching, client selection, config validation (and agreement with
config.schema.json), and a local socket test of CONNECT and forward requests. Run: python3 test_egress_proxy.py"""
import contextlib
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import time
import unittest

import egress_proxy as ep

HERE = os.path.dirname(os.path.abspath(__file__))
LIB_AUDIT = os.path.join(HERE, "..", "..", "lib", "audit.py")


def cfg(clients, **kw):
    c = {"listen": {"host": "127.0.0.1", "port": 0}, "clients": clients}
    c.update(kw)
    return c


def fake_resolver(table):
    def resolve(name, port):
        if name not in table:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET6 if ":" in a else socket.AF_INET, (a, port)) for a in table[name]]
    return resolve


class Matching(unittest.TestCase):
    def test_exact_and_wildcard(self):
        self.assertTrue(ep.name_matches("api.example.com", "api.example.com"))
        self.assertTrue(ep.name_matches("api.example.com", "API.Example.com."))
        self.assertTrue(ep.name_matches("a.example.com", "*.example.com"))
        self.assertTrue(ep.name_matches("a.b.example.com", "*.example.com"))
        self.assertFalse(ep.name_matches("example.com", "*.example.com"))
        self.assertFalse(ep.name_matches("badexample.com", "*.example.com"))
        self.assertFalse(ep.name_matches("example.com.evil.net", "*.example.com"))
        self.assertFalse(ep.name_matches("api.example.com", "example.com"))

    def test_normalize_name(self):
        self.assertEqual(ep.normalize_name("API.Example.COM."), "api.example.com")
        for bad in ("", "a..b", "-a.com", "a-.com", "a_b.com", "ex ample.com", "xn--bcher-kva.ch\n", "bücher.ch",
                    "2130706433", "127.1", "0x7f.1", "1.2.3.4", "a.0x7f", "x" * 64 + ".com", "a.com:443", "a.com/x"):
            self.assertIsNone(ep.normalize_name(bad), bad)
        self.assertEqual(ep.normalize_name("xn--bcher-kva.ch"), "xn--bcher-kva.ch")
        self.assertEqual(ep.normalize_name("backend"), "backend")

    def test_ip_literals(self):
        self.assertEqual(str(ep.parse_ip("[2001:db8::1]")), "2001:db8::1")
        self.assertEqual(str(ep.parse_ip("192.0.2.1")), "192.0.2.1")
        self.assertIsNone(ep.parse_ip("example.com"))
        self.assertTrue(ep.ip_allowed(ep.parse_ip("203.0.113.5"), ["203.0.113.5"]))
        self.assertTrue(ep.ip_allowed(ep.parse_ip("203.0.113.5"), ["203.0.113.0/24"]))
        self.assertFalse(ep.ip_allowed(ep.parse_ip("203.0.113.6"), ["203.0.113.5", "example.com", "*.example.com"]))

    def test_private(self):
        for a in ("10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "::1",
                  "fe80::1", "fd00::1", "0.0.0.0", "224.0.0.1", "::ffff:10.0.0.1"):
            self.assertTrue(ep.is_private(ep.parse_ip(a)), a)
        for a in ("93.184.216.34", "2606:4700::1111"):
            self.assertFalse(ep.is_private(ep.parse_ip(a)), a)

    def test_parse_target(self):
        self.assertEqual(ep.parse_target("CONNECT", "api.example.com:443"), ("api.example.com", 443, None))
        self.assertEqual(ep.parse_target("CONNECT", "[2001:db8::1]:443"), ("[2001:db8::1]", 443, None))
        self.assertEqual(ep.parse_target("GET", "http://a.example.com/x?y=1"), ("a.example.com", 80, "/x?y=1"))
        self.assertEqual(ep.parse_target("POST", "http://a.example.com:8080"), ("a.example.com", 8080, "/"))
        for m, t in (("CONNECT", "a.example.com"), ("CONNECT", "a:b:443"), ("GET", "/relative"),
                     ("GET", "https://a.example.com/"), ("GET", "http://user@a.example.com/")):
            with self.assertRaises(ep.Refused, msg=t):
                ep.parse_target(m, t)


class Decisions(unittest.TestCase):
    def setUp(self):
        self.c = cfg([
            {"name": "bridge", "sources": ["172.28.0.0/16"], "allow": ["api.example.com", "*.github.example"], "ports": [443]},
            {"name": "agent-a", "sources": ["172.28.0.10/32"], "allow": ["docs.example.org", "203.0.113.25", "wiki.internal.example"],
             "ports": [443, 80], "private_ok": ["wiki.internal.example"]},
        ])
        self.p = ep.Policy(self.c, fake_resolver({
            "api.example.com": ["93.184.216.34"], "x.github.example": ["93.184.216.35"],
            "docs.example.org": ["93.184.216.36"], "wiki.internal.example": ["10.0.0.5"],
            "rebind.github.example": ["93.184.216.37", "169.254.169.254"]}))

    def decide(self, *a):
        try:
            c, addrs = self.p.decide(*a)
            return "allow", c["name"], addrs
        except ep.Refused as r:
            return "refuse", r.status, r.reason

    def test_longest_prefix_wins_and_no_union(self):
        self.assertEqual(self.decide("172.28.0.11", "api.example.com", 443)[:2], ("allow", "bridge"))
        r = self.decide("172.28.0.10", "api.example.com", 443)
        self.assertEqual(r[0], "refuse")
        self.assertIn("agent-a", r[2])
        self.assertEqual(self.decide("172.28.0.10", "docs.example.org", 80)[:2], ("allow", "agent-a"))

    def test_unknown_client(self):
        r = self.decide("192.0.2.7", "api.example.com", 443)
        self.assertEqual(r[:2], ("refuse", 403))
        self.assertIn("not in any clients entry", r[2])

    def test_port_refused(self):
        self.assertEqual(self.decide("172.28.0.11", "api.example.com", 80)[0], "refuse")
        self.assertEqual(self.decide("172.28.0.11", "api.example.com", 22)[0], "refuse")

    def test_off_list_and_wildcard(self):
        self.assertEqual(self.decide("172.28.0.11", "evil.example.net", 443)[0], "refuse")
        self.assertEqual(self.decide("172.28.0.11", "x.github.example", 443)[0], "allow")
        self.assertEqual(self.decide("172.28.0.11", "github.example", 443)[0], "refuse")

    def test_ip_literal_refused_unless_listed(self):
        for host in ("93.184.216.34", "[2606:4700::1111]", "2130706433", "0x5db8d822"):
            self.assertEqual(self.decide("172.28.0.11", host, 443)[0], "refuse", host)
        ok = self.decide("172.28.0.10", "203.0.113.25", 443)
        self.assertEqual(ok[0], "allow")
        self.assertEqual(ok[2][0][1], ("203.0.113.25", 443))

    def test_private_resolution_blocked_unless_private_ok(self):
        r = self.decide("172.28.0.11", "rebind.github.example", 443)
        self.assertEqual(r[0], "refuse")
        self.assertIn("private address", r[2])
        self.assertEqual(self.decide("172.28.0.10", "wiki.internal.example", 443)[0], "allow")

    def test_private_check_can_be_disabled(self):
        p = ep.Policy(dict(self.c, block_private_destinations=False), self.p.resolver)
        p.decide("172.28.0.11", "rebind.github.example", 443)

    def test_unresolvable(self):
        r = self.decide("172.28.0.11", "nohost.github.example", 443)
        self.assertEqual(r[:2], ("refuse", 502))

    def test_connects_to_the_checked_address(self):
        r = self.decide("172.28.0.11", "api.example.com", 443)
        self.assertEqual(r[2], [(socket.AF_INET, ("93.184.216.34", 443))])

    def test_ipv4_mapped_client(self):
        self.assertEqual(self.decide("::ffff:172.28.0.11", "api.example.com", 443)[:2], ("allow", "bridge"))


class Config(unittest.TestCase):
    def test_example_is_valid(self):
        with open(os.path.join(HERE, "config.example.json")) as fh:
            self.assertEqual(ep.validate_config(json.load(fh)), [])

    def test_example_marks_names_a_cdn_routes_by_host(self):
        # review r2 (principal egress_proxy.py:497): the SNI check binds the TLS name only; Fastly routes by the
        # encrypted Host header, so these names reach other sites there. The example must say so where it lists them.
        fronted = ("pypi.org", "files.pythonhosted.org", "*.githubusercontent.com")
        with open(os.path.join(HERE, "config.example.json")) as fh:
            cfg = json.load(fh)
        for c in cfg["clients"]:
            for name in fronted:
                if name in c["allow"]:
                    self.assertIn(name, c.get("_routed_by_host_header", ""), c["name"])

    def test_schema_agrees_with_validator(self):
        with open(os.path.join(HERE, "config.schema.json")) as fh:
            schema = json.load(fh)
        self.assertEqual(set(schema["properties"]), ep.TOP_KEYS)
        self.assertEqual(set(schema["properties"]["clients"]["items"]["properties"]), ep.CLIENT_KEYS)
        self.assertEqual(set(schema["required"]), {"listen", "clients"})
        self.assertEqual(set(schema["properties"]["clients"]["items"]["required"]), {"name", "sources", "allow"})

    def test_rejections(self):
        good = {"name": "a", "sources": ["172.28.0.0/16"], "allow": ["api.example.com"]}
        cases = [
            ({"clients": [good]}, "listen"),
            (cfg([]), "non-empty"),
            (cfg([dict(good, sources=["172.28.0.1/16"])]), "bad source"),
            (cfg([dict(good, allow=["*.com"])]), "too broad"),
            (cfg([dict(good, allow=["exa mple.com"])]), "bad allow"),
            (cfg([dict(good, ports=[0])]), "ports"),
            (cfg([dict(good, ports=[True])]), "ports"),
            (cfg([good, dict(good)]), "duplicate"),
            (cfg([dict(good, extra=1)]), "unknown key"),
            (cfg([good], bogus=1), "unknown key"),
            (cfg([good], block_private_destinations="yes"), "true or false"),
            (cfg([good], connect_timeout=0), "positive"),
            (cfg([dict(good, private_ok=["bad name!"])]), "private_ok"),
        ]
        for c, words in cases:
            errs = ep.validate_config(c)
            self.assertTrue(any(words in e for e in errs), (words, errs))

    def test_comment_keys_allowed(self):
        c = cfg([{"name": "a", "sources": ["10.0.0.0/8"], "allow": [], "_why": "x"}], _comment="x")
        self.assertEqual(ep.validate_config(c), [])

    def test_check_and_decide_cli(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(cfg([{"name": "a", "sources": ["172.28.0.0/16"], "allow": ["203.0.113.9"]}]), fh)
        self.addCleanup(os.remove, fh.name)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            self.assertEqual(ep.main(["--config", fh.name, "--check"]), 0)
            self.assertEqual(ep.main(["--config", fh.name, "--decide", "172.28.0.2", "203.0.113.9", "443"]), 0)
            self.assertEqual(ep.main(["--config", fh.name, "--decide", "172.28.0.2", "203.0.113.10", "443"]), 1)
            with open(fh.name, "w") as out:
                out.write("{}")
            self.assertEqual(ep.main(["--config", fh.name, "--check"]), 2)
        self.assertIn('"decision": "refuse"', buf.getvalue())


def client_hello(sni=None, records=1, names=None, extra=b""):
    """A minimal TLS 1.2/1.3-shaped ClientHello, optionally split over several records; extra = raw extensions
    appended after the others."""
    exts = b""
    entries = [b"\x00" + len(n.encode()).to_bytes(2, "big") + n.encode() for n in (names or ([sni] if sni else []))]
    if entries:
        lst = b"".join(entries)
        lst = len(lst).to_bytes(2, "big") + lst
        exts += b"\x00\x00" + len(lst).to_bytes(2, "big") + lst
    exts += b"\x00\x0b\x00\x02\x01\x00" + extra
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + len(exts).to_bytes(2, "big") + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    step = -(-len(hs) // records)
    return b"".join(b"\x16\x03\x01" + len(c).to_bytes(2, "big") + c for c in (hs[i:i + step] for i in range(0, len(hs), step)))


def real_client_hello(sni):
    """The ClientHello Python's own TLS stack sends for server_hostname=sni."""
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=sni)
    with contextlib.suppress(ssl.SSLWantReadError):
        obj.do_handshake()
    return out.read()


class ClientHello(unittest.TestCase):
    def test_real_client_hello(self):
        data = real_client_hello("registry.npmjs.org")
        self.assertEqual(ep.parse_client_hello(data + b"more"), ("registry.npmjs.org", len(data)))

    def test_built_hellos(self):
        self.assertEqual(ep.parse_client_hello(client_hello("a.example.com"))[0], "a.example.com")
        self.assertEqual(ep.parse_client_hello(client_hello("a.example.com", records=3))[0], "a.example.com")
        self.assertIsNone(ep.parse_client_hello(client_hello())[0])

    def test_short_and_malformed(self):
        h = client_hello("a.example.com", records=2)
        for cut in (0, 3, 5, 20, len(h) - 1):
            with self.assertRaises(ep._Short):
                ep.parse_client_hello(h[:cut])
        for bad in (b"GET / HTTP/1.1\r\n\r\n", b"SSH-2.0-OpenSSH\r\n", b"\x17\x03\x03\x00\x05hello",
                    b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00", client_hello(names=["a.test", "b.test"]),
                    b"\x16\x03\x01\x00\x00"):
            with self.assertRaises(ValueError):
                ep.parse_client_hello(bad)

    def test_duplicate_extension_refused(self):
        # review r2 (lead N3): with two server_name extensions the proxy would read one name and the server another
        def sni_ext(name):
            entry = b"\x00" + len(name).to_bytes(2, "big") + name
            lst = len(entry).to_bytes(2, "big") + entry
            return b"\x00\x00" + len(lst).to_bytes(2, "big") + lst
        for extra in (sni_ext(b"pastebin.com"), sni_ext(b"a.example.com"), b"\x00\x0b\x00\x02\x01\x00"):
            with self.assertRaises(ValueError) as cm:
                ep.parse_client_hello(client_hello("a.example.com", extra=extra))
            self.assertIn("duplicate", str(cm.exception))
        self.assertEqual(ep.parse_client_hello(client_hello("a.example.com", extra=b"\x00\x17\x00\x00"))[0],
                         "a.example.com")


class Upstream(threading.Thread):
    """A tiny upstream: echoes the first chunk back, prefixed, then closes."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.received = []

    def run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            data = c.recv(65536)
            self.received.append(data)
            c.sendall(b"UPSTREAM:" + data)
            c.close()


class SocketTest(unittest.TestCase):
    def setUp(self):
        self.up = Upstream()
        self.up.start()
        self.addCleanup(self.up.sock.close)
        self.tmp = tempfile.mkdtemp()
        self.audit_path = os.path.join(self.tmp, "audit.jsonl")
        self.disable = os.path.join(self.tmp, "egress-proxy.disable")
        c = cfg([{"name": "local", "sources": ["127.0.0.0/8"], "allow": ["allowed.test", "*.wild.test"], "ports": [self.up.port]}],
                audit_log=self.audit_path, block_private_destinations=True, connect_timeout=5, idle_timeout=5)
        c["clients"][0]["private_ok"] = ["allowed.test", "*.wild.test"]
        self.log = io.StringIO()
        resolver = fake_resolver({"allowed.test": ["127.0.0.1"], "a.wild.test": ["127.0.0.1"], "denied.test": ["127.0.0.1"]})
        self.proxy = ep.Proxy(c, log=self.log, resolver=resolver, disable_file=self.disable)
        self.srv = ep.Server(("127.0.0.1", 0), self.proxy)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def send(self, data):
        s = socket.create_connection(self.srv.server_address, timeout=5)
        s.sendall(data)
        out = b""
        while True:
            try:
                chunk = s.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            out += chunk
        s.close()
        return out

    def tunnel(self, host):
        s = socket.create_connection(self.srv.server_address, timeout=5)
        s.sendall(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % (host, self.up.port, host, self.up.port)).encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = s.recv(4096)
            if not chunk:
                break
            head += chunk
        return s, head

    def logs(self):
        return [json.loads(x) for x in self.log.getvalue().splitlines() if x.strip()]

    def recv_all(self, s):
        out = b""
        while True:
            try:
                chunk = s.recv(65536)
            except (socket.timeout, ConnectionResetError):
                break
            if not chunk:
                break
            out += chunk
        return out

    def test_connect_allowed_tunnels_bytes(self):
        s, head = self.tunnel("allowed.test")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        hello = real_client_hello("allowed.test")
        s.sendall(hello)
        self.assertEqual(self.recv_all(s), b"UPSTREAM:" + hello)
        s.close()
        (rec,) = self.logs()
        self.assertEqual((rec["client"], rec["client_name"], rec["host"], rec["port"], rec["decision"], rec["method"]),
                         ("127.0.0.1", "local", "allowed.test", self.up.port, "allow", "CONNECT"))

    def assert_tunnel_refused(self, host, first, reason_part):
        s, head = self.tunnel(host)
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        if first:
            s.sendall(first)
        else:
            s.shutdown(socket.SHUT_WR)  # the client sends nothing and closes its side
        self.assertEqual(self.recv_all(s), b"")  # closed, nothing relayed back
        s.close()
        self.assertEqual(b"".join(self.up.received), b"")  # and nothing reached the upstream
        rec = self.logs()[-1]
        self.assertEqual((rec["host"], rec["decision"]), (host, "refuse"))
        self.assertIn(reason_part, rec["reason"])

    def test_tunnel_for_an_allowed_name_cannot_carry_another_sites_tls(self):
        # review (principal, egress_proxy.py:399): CONNECT registry.npmjs.org then a ClientHello for pastebin.com
        self.assert_tunnel_refused("allowed.test", real_client_hello("pastebin.com"), "does not match the CONNECT host")
        self.assert_tunnel_refused("allowed.test", client_hello("ALLOWED.test.evil"), "does not match")

    def test_tunnel_without_a_client_hello_with_sni_is_refused(self):
        self.assert_tunnel_refused("allowed.test", b"hello-tls", "did not start with a TLS ClientHello")
        self.assert_tunnel_refused("allowed.test", client_hello(), "carries no SNI")
        self.assert_tunnel_refused("allowed.test", None, "before a TLS ClientHello")

    def test_sni_match_is_case_insensitive_and_hello_may_span_records_and_sends(self):
        hello = client_hello("Allowed.Test.", records=3)
        s, head = self.tunnel("allowed.test")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        s.sendall(hello[:7])
        time.sleep(0.05)
        s.sendall(hello[7:])
        got = self.recv_all(s)
        s.close()
        self.assertTrue(got.startswith(b"UPSTREAM:" + hello[:7]), got)
        self.assertIn("sni Allowed.Test.", self.logs()[-1]["reason"])

    def test_connect_off_list_refused(self):
        out = self.send(("CONNECT denied.test:%d HTTP/1.1\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 403"), out)
        self.assertIn(b"X-Determinity-Decision: refuse", out)
        self.assertEqual(self.up.received, [])
        self.assertEqual(self.logs()[0]["decision"], "refuse")

    def test_ip_literal_refused(self):
        out = self.send(("CONNECT 127.0.0.1:%d HTTP/1.1\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 403"), out)
        self.assertIn("IP literal", self.logs()[0]["reason"])

    def test_wrong_port_refused(self):
        out = self.send(b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(out.startswith(b"HTTP/1.1 403"), out)

    def test_forward_http_rewrites_request(self):
        out = self.send(("GET http://a.wild.test:%d/path?q=1 HTTP/1.1\r\nHost: a.wild.test\r\nProxy-Connection: keep-alive\r\n"
                         "Proxy-Authorization: Basic eDp5\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"UPSTREAM:GET /path?q=1 HTTP/1.1\r\n"), out)
        sent = self.up.received[0].decode()
        self.assertIn("Connection: close", sent)
        self.assertNotIn("Proxy-", sent)

    def test_bad_requests(self):
        self.assertTrue(self.send(b"GET /relative HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 400"))
        self.assertTrue(self.send(b"garbage\r\n\r\n").startswith(b"HTTP/1.1 400"))
        self.assertTrue(self.send(b"GET https://allowed.test/ HTTP/1.1\r\n\r\n").startswith(b"HTTP/1.1 400"))

    def test_kill_switch(self):
        open(self.disable, "w").close()
        s, head = self.tunnel("allowed.test")
        s.close()
        self.assertTrue(head.startswith(b"HTTP/1.1 503"), head)
        self.assertEqual(self.logs()[0]["reason"], "egress is switched off (kill switch)")

    def test_every_request_is_audited_and_chain_verifies(self):
        s, _ = self.tunnel("allowed.test")
        s.sendall(client_hello("allowed.test"))
        self.recv_all(s)
        s.close()
        self.send(("CONNECT denied.test:%d HTTP/1.1\r\n\r\n" % self.up.port).encode())
        import importlib.util
        spec = importlib.util.spec_from_file_location("a", LIB_AUDIT)
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        with open(self.audit_path) as fh:
            evs = [json.loads(x) for x in fh]
        self.assertEqual([(e["component"], e["actor"], e["agent"], e["decision"]) for e in evs],
                         [("egress-proxy", "client:127.0.0.1", "local", "allow"), ("egress-proxy", "client:127.0.0.1", "local", "refuse")])
        self.assertEqual(evs[0]["action"], "CONNECT allowed.test:%d" % self.up.port)
        self.assertEqual(evs[0]["upstream_status"], 200)
        self.assertTrue(audit.verify([self.audit_path])["ok"])


class ObserveMode(SocketTest):
    """observe: the allowlist logs instead of refusing; private destinations, the kill switch and malformed
    requests are still refused."""

    def use(self, block_private):
        self.proxy.cfg = dict(self.proxy.cfg, mode="observe", block_private_destinations=block_private)

    def test_off_list_host_passes_and_is_logged_as_observe(self):
        self.use(block_private=False)
        s, head = self.tunnel("denied.test")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        hello = client_hello("denied.test")
        s.sendall(hello)
        self.assertEqual(self.recv_all(s), b"UPSTREAM:" + hello)
        s.close()
        recs = self.logs()
        self.assertEqual(recs[0]["decision"], "observe")
        self.assertIn("would refuse: host denied.test is not on the allowlist", recs[0]["reason"])
        self.assertEqual(recs[1]["decision"], "allow")

    def test_sni_mismatch_passes_and_is_logged_as_observe(self):
        self.use(block_private=False)
        s, head = self.tunnel("allowed.test")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        hello = client_hello("pastebin.com")
        s.sendall(hello)
        self.assertEqual(self.recv_all(s), b"UPSTREAM:" + hello)
        s.close()
        recs = self.logs()
        self.assertEqual([r["decision"] for r in recs], ["observe", "allow"])
        self.assertIn("would refuse: TLS ClientHello SNI 'pastebin.com' does not match", recs[0]["reason"])

    def test_off_list_port_passes_in_observe(self):
        self.use(block_private=False)
        out = self.send(("GET http://denied.test:%d/ HTTP/1.1\r\nHost: denied.test\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"UPSTREAM:GET / HTTP/1.1"), out)

    def test_private_destination_still_refused(self):
        self.use(block_private=True)
        out = self.send(("CONNECT denied.test:%d HTTP/1.1\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 403"), out)
        self.assertIn("private address", self.logs()[-1]["reason"])
        self.assertEqual(self.up.received, [])

    def test_unresolvable_refused(self):
        self.use(block_private=False)
        out = self.send(("CONNECT nowhere.test:%d HTTP/1.1\r\n\r\n" % self.up.port).encode())
        self.assertTrue(out.startswith(b"HTTP/1.1 502"), out)

    def test_kill_switch_still_refuses(self):
        self.use(block_private=False)
        open(self.disable, "w").close()
        s, head = self.tunnel("denied.test")
        s.close()
        self.assertTrue(head.startswith(b"HTTP/1.1 503"), head)

    def test_bad_requests_still_refused(self):
        self.use(block_private=False)
        self.assertTrue(self.send(b"garbage\r\n\r\n").startswith(b"HTTP/1.1 400"))


class Report(unittest.TestCase):
    def test_report_lists_missing_allow_entries(self):
        lines = [json.dumps(r) for r in (
            {"component": "egress-proxy", "client": "10.0.0.5", "client_name": "all", "host": "a.example.com", "port": 443, "decision": "allow"},
            {"component": "egress-proxy", "client": "10.0.0.5", "client_name": "all", "host": "new.example.org", "port": 443, "decision": "observe"},
            {"component": "egress-proxy", "client": "10.0.0.5", "client_name": "all", "host": "new.example.org", "port": 443, "decision": "allow"},
            {"component": "egress-proxy", "client": "10.0.0.9", "client_name": None, "host": "x.example.net", "port": 8443, "decision": "observe"},
            {"component": "egress-proxy", "event": "listening"},
        )] + ["not json"]
        r = ep.report(lines)
        self.assertEqual(r["all"]["suggest_allow"], ["new.example.org"])
        self.assertEqual(r["all"]["targets"]["new.example.org:443"], {"observe": 1, "allow": 1})
        self.assertEqual(r["client:10.0.0.9"]["suggest_ports"], [8443])

    def test_mode_validated(self):
        self.assertIn("mode must be one of enforce, observe", ep.validate_config(cfg([{"name": "a", "sources": ["10.0.0.0/8"], "allow": []}], mode="learn")))
        self.assertEqual(ep.validate_config(cfg([{"name": "a", "sources": ["10.0.0.0/8"], "allow": []}], mode="observe")), [])

    def test_report_cli(self):
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as fh:
            fh.write(json.dumps({"component": "egress-proxy", "client": "1.2.3.4", "client_name": "c", "host": "h.example.com", "port": 443, "decision": "observe"}) + "\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(ep.main(["--report", fh.name]), 0)
        self.assertEqual(json.loads(out.getvalue())["c"]["suggest_allow"], ["h.example.com"])


if __name__ == "__main__":
    unittest.main()
