#!/usr/bin/env python3
"""Tests for determinity-firewall (v2): config resolution, nft and iptables rule generation, idempotent
apply/remove against a stateful fake, panic layer, dry-run, status. Run: python3 test_firewall_v2.py"""
import io
import json
import os
import re
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from importlib.machinery import SourceFileLoader
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = SourceFileLoader("determinity_firewall", os.path.join(HERE, "determinity-firewall"))
_spec = importlib.util.spec_from_loader("determinity_firewall", _loader)
fw = importlib.util.module_from_spec(_spec)
_loader.exec_module(fw)

NET_JSON = {"Id": "0123456789abcdef0123", "Options": {},
            "IPAM": {"Config": [{"Subnet": "172.28.0.0/16", "Gateway": "172.28.0.1"}]},
            "Containers": {"a": {"Name": "trinity-backend", "IPv4Address": "172.28.0.2/16"},
                           "b": {"Name": "agent-alpha", "IPv4Address": "172.28.0.10/16"},
                           "c": {"Name": "trinity-mcp-server", "IPv4Address": "172.28.0.3/16"}}}


class R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, ""


class FakeHost:
    """Stateful stand-in for iptables, ip6tables, nft and docker."""

    def __init__(self, docker_ok=True):
        self.chains = {"iptables": {"INPUT": [], "FORWARD": [], "DOCKER-USER": []}, "ip6tables": {"INPUT": [], "FORWARD": []}}
        self.tables = set()
        self.calls = []
        self.docker_ok = docker_ok

    def __call__(self, argv, text=None):
        self.calls.append(list(argv))
        tool = argv[0]
        if tool == "docker":
            return R(0, json.dumps(NET_JSON)) if self.docker_ok else R(1, "Cannot connect to the Docker daemon")
        if tool == "nft":
            if argv[1:3] == ["-f", "-"]:
                for m in re.finditer(r"^delete table inet (\S+)$", text, re.M):
                    self.tables.discard(m.group(1))
                for m in re.finditer(r"^table inet (\S+) \{$", text, re.M):
                    self.tables.add(m.group(1))
                return R()
            name = argv[-1]
            if argv[1] == "list":
                return R(0 if name in self.tables else 1)
            if argv[1] == "delete":
                if name not in self.tables:
                    return R(1)
                self.tables.discard(name)
                return R()
        t = self.chains[tool]
        args = [a for a in argv[1:] if a != "-w"]
        op, chain, rest = args[0], args[1], args[2:]
        if op == "-N":
            if chain in t:
                return R(1, "Chain already exists")
            t[chain] = []
            return R()
        if chain not in t:
            return R(1, "No chain")
        if op == "-F":
            t[chain] = []
        elif op == "-X":
            if any(chain in " ".join(r) for c, rules in t.items() if c != chain for r in rules):
                return R(1, "Too many links")
            del t[chain]
        elif op == "-A":
            t[chain].append(rest)
        elif op == "-I":
            t[chain].insert(int(rest[0]) - 1, rest[1:])
        elif op == "-C":
            return R(0 if rest in t[chain] else 1)
        elif op == "-D":
            if rest not in t[chain]:
                return R(1)
            t[chain].remove(rest)
        return R()

    def jumps(self, tool, target):
        return [(c, r) for c, rules in self.chains[tool].items() for r in rules if r[-2:] == ["-j", target]]


def conf(**kw):
    c = dict(fw.DEFAULTS, agent_if="br-test", exempt_sources=["172.28.0.2"], dns=["192.0.2.53"],
             allow_tcp=["198.51.100.10:6443"])
    c.update(kw)
    d = tempfile.mkdtemp()
    p = os.path.join(d, "egress.json")
    with open(p, "w") as fh:
        json.dump(c, fh)
    return p


def loaded(path, env=None, runner=None, need_live=True):
    return fw.load_config(path, env=env or {}, runner=runner, need_live=need_live)


class ConfigTest(unittest.TestCase):
    def test_explicit_config(self):
        c = loaded(conf(), env={"ALLOW_TCP": "203.0.113.7:443 198.51.100.10:6443"})
        self.assertEqual(c["allow_tcp"], [("198.51.100.10", 6443), ("203.0.113.7", 443)])
        self.assertEqual(c["agent_if"], "br-test")
        self.assertEqual(c["exempt_sources"], ["172.28.0.2"])

    def test_auto_from_docker(self):
        c = loaded(conf(agent_if="auto", exempt_sources=["auto"]), runner=FakeHost())
        self.assertEqual(c["agent_if"], "br-0123456789ab")
        self.assertEqual(c["exempt_sources"], ["172.28.0.2", "172.28.0.3"])  # agent-* containers are never exempt

    def test_bridge_name_option_wins(self):
        net = dict(NET_JSON, Options={"com.docker.network.bridge.name": "br-agents"})
        self.assertEqual(fw.parse_network(net)["agent_if"], "br-agents")

    def test_auto_without_docker_fails_unless_dry_run(self):
        p = conf(agent_if="auto")
        with self.assertRaises(fw.ConfigError):
            loaded(p, runner=FakeHost(docker_ok=False))
        self.assertEqual(loaded(p, runner=FakeHost(docker_ok=False), need_live=False)["agent_if"], fw.PLACEHOLDER_IF)

    def test_subnet_mismatch(self):
        with self.assertRaises(fw.ConfigError):
            loaded(conf(agent_if="auto", agent_net="172.30.0.0/16", host_gw="172.30.0.1"), runner=FakeHost())

    def test_rejections(self):
        for kw in ({"allow_tcp": ["example.com:443"]}, {"allow_tcp": ["198.51.100.1:0"]}, {"allow_tcp": ["172.28.0.5:80"]},
                   {"host_gw": "10.0.0.1"}, {"agent_net": "172.28.0.1/16"}, {"host_ports": []}, {"host_ports": ["8780"]},
                   {"agent_if": "br-x; rm -rf /"}, {"exempt_sources": ["10.0.0.1"]}, {"backend": "pf"}, {"bogus": 1}):
            with self.assertRaises((fw.ConfigError, ValueError), msg=kw):
                loaded(conf(**kw))

    def test_dns_auto_from_resolv(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "resolv.conf")
        with open(p, "w") as fh:
            fh.write("nameserver 127.0.0.53\nnameserver 192.0.2.1\nnameserver 2001:db8::1\nsearch x\n")
        self.assertEqual(fw.resolv_nameservers(p), ["192.0.2.1"])
        c = fw.load_config(conf(dns=["auto", "192.0.2.9"]), env={}, resolv=p)
        self.assertEqual(c["dns"], ["192.0.2.1", "192.0.2.9"])


class NftRules(unittest.TestCase):
    def setUp(self):
        self.c = loaded(conf())
        self.text = fw.nft_ruleset(self.c)

    def chain(self, name):
        m = re.search(r"chain %s \{\n(.*?)\n  \}" % name, self.text, re.S)
        return [x.strip() for x in m.group(1).splitlines()]

    def test_atomic_replace_idiom(self):
        lines = self.text.splitlines()
        self.assertEqual(lines[1:4], ["table inet determinity_egress {}", "delete table inet determinity_egress",
                                      "table inet determinity_egress {"])

    def test_input_chain(self):
        r = self.chain("input")
        self.assertEqual(r[0], "type filter hook input priority -10; policy accept;")
        self.assertEqual(r[1], 'iifname "br-test" meta nfproto ipv6 counter drop')
        self.assertEqual(r[2:4], ["meta nfproto != ipv4 return", "ip saddr != 172.28.0.0/16 return"])
        self.assertIn("ip saddr 172.28.0.2 return", r)
        self.assertIn("ip daddr 172.28.0.1 tcp dport { 3128, 8780 } accept", r)
        self.assertEqual(r[-1], "counter drop")

    def test_forward_chain_default_deny(self):
        r = self.chain("forward")
        self.assertEqual(r[1:3], ['iifname "br-test" meta nfproto ipv6 counter drop', 'oifname "br-test" meta nfproto ipv6 counter drop'])
        self.assertIn("ip daddr 172.28.0.0/16 accept", r)
        self.assertIn("ip daddr 192.0.2.53 meta l4proto { tcp, udp } th dport 53 accept", r)
        self.assertIn("ip daddr 198.51.100.10 tcp dport 6443 accept", r)
        self.assertEqual(r[-1], "counter drop")
        accepts = [x for x in r if x.endswith("accept") and not x.startswith("type")]
        self.assertEqual(len(accepts), 4, accepts)  # established, same bridge, DNS, the one ALLOW_TCP pair: nothing else

    def test_no_drop_before_the_agent_source_guard(self):
        for name in ("input", "forward"):
            r = self.chain(name)
            guard = r.index("ip saddr != 172.28.0.0/16 return")
            for x in r[1:guard]:
                if x.endswith("drop"):
                    self.assertIn("ipv6", x)

    def test_dns_on_the_host_goes_to_input(self):
        c = loaded(conf(dns=["172.28.0.1"]))
        t = fw.nft_ruleset(c)
        self.assertIn("ip daddr 172.28.0.1 meta l4proto { tcp, udp } th dport 53 accept", t)
        self.assertNotIn("ip daddr 172.28.0.1 meta l4proto { tcp, udp } th dport 53 accept\n    ip daddr 198", t)

    def test_panic_ruleset(self):
        t = fw.nft_panic_ruleset(self.c)
        self.assertIn("table inet determinity_panic {", t)
        self.assertEqual(t.count("priority -20"), 2)
        self.assertEqual(t.count('iifname "br-test" counter drop'), 2)
        self.assertLess(t.index("ct direction reply accept"), t.index('iifname "br-test" counter drop'))


class IptablesRules(unittest.TestCase):
    def setUp(self):
        self.c = loaded(conf())
        self.host = FakeHost()

    def test_apply_builds_chains_and_jumps(self):
        self.assertEqual(fw.execute(fw.plan(self.c, "iptables", "apply"), self.host), [])
        eg = self.host.chains["iptables"][fw.CH_EGRESS]
        self.assertEqual(eg[0], ["-s", "172.28.0.2", "-j", "RETURN"])
        self.assertIn(["-d", "198.51.100.10", "-p", "tcp", "--dport", "6443", "-j", "RETURN"], eg)
        self.assertIn(["-d", "192.0.2.53", "-p", "udp", "--dport", "53", "-j", "RETURN"], eg)
        self.assertEqual(eg[-1], ["-j", "DROP"])
        inp = self.host.chains["iptables"][fw.CH_INPUT]
        self.assertIn(["-d", "172.28.0.1", "-p", "tcp", "-m", "multiport", "--dports", "3128,8780", "-j", "RETURN"], inp)
        self.assertEqual(inp[-1], ["-j", "DROP"])
        self.assertEqual(self.host.chains["iptables"]["DOCKER-USER"][0], ["-s", "172.28.0.0/16", "-j", fw.CH_EGRESS])
        self.assertEqual(self.host.chains["ip6tables"][fw.CH_V6], [["-j", "DROP"]])
        self.assertEqual(len(self.host.jumps("ip6tables", fw.CH_V6)), 3)

    def test_apply_is_idempotent(self):
        fw.execute(fw.plan(self.c, "iptables", "apply"), self.host)
        snap = json.dumps(self.host.chains, sort_keys=True)
        fw.execute(fw.plan(self.c, "iptables", "apply"), self.host)
        self.assertEqual(json.dumps(self.host.chains, sort_keys=True), snap)

    def test_remove_restores_the_host(self):
        before = json.dumps(self.host.chains, sort_keys=True)
        fw.execute(fw.plan(self.c, "iptables", "apply"), self.host)
        self.host.chains["iptables"]["DOCKER-USER"].insert(0, ["-s", "172.28.0.0/16", "-j", fw.CH_EGRESS])  # a duplicate jump
        self.assertEqual(fw.execute(fw.plan(self.c, "iptables", "remove"), self.host), [])
        self.assertEqual(json.dumps(self.host.chains, sort_keys=True), before)
        self.assertEqual(fw.execute(fw.plan(self.c, "iptables", "remove"), self.host), [])  # again: still fine

    def test_panic_and_unpanic_leave_normal_rules_alone(self):
        fw.execute(fw.plan(self.c, "iptables", "apply"), self.host)
        normal = json.dumps({k: v for k, v in self.host.chains["iptables"].items() if k.startswith("DETERMINITY-")}, sort_keys=True)
        fw.execute(fw.plan(self.c, "iptables", "panic"), self.host)
        self.assertEqual(self.host.chains["iptables"]["DOCKER-USER"][0], ["-s", "172.28.0.0/16", "-j", fw.CH_PANIC])
        self.assertEqual(self.host.chains["iptables"]["FORWARD"][0], ["-i", "br-test", "-j", fw.CH_PANIC])
        self.assertEqual(self.host.chains["iptables"][fw.CH_PANIC][-1], ["-j", "DROP"])
        fw.execute(fw.plan(self.c, "iptables", "unpanic"), self.host)
        self.assertNotIn(fw.CH_PANIC, self.host.chains["iptables"])
        self.assertEqual(json.dumps({k: v for k, v in self.host.chains["iptables"].items() if k.startswith("DETERMINITY-")}, sort_keys=True), normal)

    def test_nft_apply_remove(self):
        self.assertEqual(fw.execute(fw.plan(self.c, "nft", "apply"), self.host), [])
        self.assertEqual(self.host.tables, {"determinity_egress"})
        fw.execute(fw.plan(self.c, "nft", "apply"), self.host)
        self.assertEqual(self.host.tables, {"determinity_egress"})
        fw.execute(fw.plan(self.c, "nft", "panic"), self.host)
        fw.execute(fw.plan(self.c, "nft", "unpanic"), self.host)
        self.assertEqual(self.host.tables, {"determinity_egress"})
        fw.execute(fw.plan(self.c, "nft", "remove"), self.host)
        fw.execute(fw.plan(self.c, "nft", "remove"), self.host)
        self.assertEqual(self.host.tables, set())


class Cli(unittest.TestCase):
    def run_main(self, *args, host=None, which=lambda t: "/usr/sbin/" + t):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = fw.main(list(args), runner=host or FakeHost(), env={}, which=which)
        return rc, out.getvalue(), err.getvalue()

    def test_dry_run_prints_and_changes_nothing(self):
        host = FakeHost()
        rc, out, _ = self.run_main("apply", "--config", conf(), "--backend", "iptables", "--dry-run", host=host)
        self.assertEqual(rc, 0)
        self.assertIn("iptables -w -C DOCKER-USER -s 172.28.0.0/16 -j DETERMINITY-EGRESS 2>/dev/null || iptables -w -I DOCKER-USER 1", out)
        self.assertEqual([c for c in host.calls if c[0] != "docker"], [])
        rc, out, _ = self.run_main("apply", "--config", conf(), "--backend", "nft", "--dry-run", host=host)
        self.assertIn("nft -f - <<'NFT'", out)
        self.assertIn("counter drop", out)

    def test_dry_run_without_tools_or_docker(self):
        rc, out, _ = self.run_main("panic", "--config", conf(agent_if="auto"), "--dry-run",
                                   host=FakeHost(docker_ok=False), which=lambda t: None)
        self.assertEqual(rc, 0)
        self.assertIn(fw.PLACEHOLDER_IF, out)

    def test_status(self):
        host = FakeHost()
        rc, out, _ = self.run_main("status", "--config", conf(), "--backend", "nft", "--json", host=host)
        self.assertEqual((rc, json.loads(out)["loaded"]), (1, False))
        self.run_main("apply", "--config", conf(), "--backend", "nft", host=host)
        rc, out, _ = self.run_main("status", "--config", conf(), "--backend", "nft", "--json", host=host)
        self.assertEqual((rc, json.loads(out)), (0, {"backend": "nft", "loaded": True, "panic": False}))

    def test_bad_config_is_exit_2(self):
        rc, _, err = self.run_main("apply", "--config", conf(host_ports=[]))
        self.assertEqual(rc, 2)
        self.assertIn("host_ports", err)

    def test_example_config_loads(self):
        c = fw.load_config(os.path.join(HERE, "egress.example.json"), env={}, runner=FakeHost())
        self.assertEqual(c["host_ports"], [3128, 8780])


if __name__ == "__main__":
    unittest.main()
