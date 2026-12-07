#!/usr/bin/env python3
"""determinity-addon installer. Standard library only.

Every host path is <root> + a logical absolute path (default root "/"). Before a file that already
exists is overwritten, a copy is saved under <root>/var/lib/determinity-addon/backups/ and its
sha256 is written to the install record. Paths that did not exist are recorded as new.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

# Exit codes: 0 done (or a clean dry run), 2 usage error or refused (unknown component, not a stock Trinity
# directory, unsupported version), 3 collisions with an older layer (real run: nothing written; dry run: a real
# run would refuse). --force overrides collisions only.
EXIT_COLLISION = 3

STATE = "/var/lib/determinity-addon"
RECORD = STATE + "/install-record.json"
SBIN = "/usr/local/sbin"
SYSTEMD = "/etc/systemd/system"
ETC = "/etc/determinity"
LIBDIR = "/usr/local/lib/determinity"

DEFAULT_COMPONENTS = ["gateway", "caddy", "firewall-file", "firewall-v2", "egress-proxy", "ops", "stuck-patch", "compose-override",
                      "ui-mark"]
ALL_COMPONENTS = DEFAULT_COMPONENTS + ["panel"]  # panel: opt-in, it adds a container to the Trinity stack
UNITS = {  # units enabled with --enable
    "gateway": ["determinity-gateway.service"],
    "ops": ["determinity-caretaker.timer", "determinity-ops-desk.timer", "determinity-capguard.timer"],
    "egress-proxy": ["determinity-egress-proxy.service"],
    "panel": ["determinity-panel-apply.path"],
    # firewall-v2's unit is never enabled by the installer: it changes the host's packet filter
}
FIREWALL_TABLE = ("inet", "determinity_agents")
FIREWALL_FILE = ETC + "/firewall/agents.nft"
# Left in place of agents.nft on uninstall: the firewall README tells people to include that file from
# /etc/nftables.conf, and a missing include stops the host's own rules from loading at boot. Comments only, so it
# loads as an empty file and creates nothing.
FIREWALL_STUB = ("# determinity add-on uninstalled. This file is left so that an include of it in /etc/nftables.conf\n"
                 "# still loads; it defines nothing. Remove the include line from /etc/nftables.conf, then delete it.\n")

# An older layer of the same kind (systemd units hs-*, config under /etc/homeserver, nft tables homeserver*) runs the
# same jobs on the same ports. The add-on never removes it: moving over is a cut-over (layer/ops/README.md).
OLD_UNIT_GLOB = "hs-*"
# every systemd unit path an older layer may have used (system units; /etc/systemd/system first)
UNIT_DIRS = [SYSTEMD, "/usr/local/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system",
             "/run/systemd/system"]
CRON_DIRS = ["/etc/cron.d"]  # every file here is a system crontab (user field), whatever its name
CRON_PERIODIC = ["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"]  # scripts, run-parts
CRONTABS = ["/etc/crontab"]
CRON_SPOOL = "/var/spool/cron/crontabs"
OLD_CMD = re.compile(r"^hs-[A-Za-z0-9_.-]+$")
# the older layer's own commands, and its compose wrapper (the add-on ships the same wrapper as determinity-trinity)
OLD_WRAPPER = SBIN + "/trinity"
# A unit file of the older layer that is not named hs-* (its GitHub broker, merge gate, review signer and gateway
# units are ghbroker.service, merge-gate.service/.timer, review-signer.socket/@.service, gateway.service): it reads
# /etc/homeserver or runs an hs-* command, so it fails once those move. A timer or socket counts with its service.
OLD_UNIT_REF = re.compile(rb"/etc/homeserver\b|/var/lib/homeserver\b|/usr/local/sbin/hs-[A-Za-z0-9_.-]+")
# the older layer's compose files next to upstream's; determinity-trinity reads neither
OLD_COMPOSE = ["docker-compose.box.yml", "release.env"]
OLD_ETC = "/etc/homeserver"
OLD_TABLE_PREFIX = "homeserver"


def cron_runs_old_command(line, user_field):
    """True when a crontab line runs an hs-* command: the first word of a shell command in the command field
    (`hs-x`, `/usr/local/sbin/hs-x`, `cd / && hs-x`), or /usr/local/sbin/hs-* anywhere in it. Any other word
    that merely starts with hs- (a path such as /mnt/hs-archive) does not count."""
    f = line.split()
    if not f or f[0].startswith("#") or "=" in f[0]:  # comment or an environment line
        return False
    skip = 1 if f[0].startswith("@") else 5
    skip += 1 if user_field else 0
    if len(f) <= skip:
        return False
    cmd = line.strip().split(None, skip)[skip]
    if re.search(r"(^|[\s;&|(])/usr/local/sbin/hs-[A-Za-z0-9_.-]+", cmd):
        return True
    for seg in re.split(r"&&|\|\||[;|&()]", cmd):
        words = [w for w in seg.split() if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w)]  # VAR=x cmd
        if words and words[0] in ("sudo", "exec", "nice", "nohup", "flock", "timeout") and len(words) > 1:
            words = words[1:]
        if words and OLD_CMD.match(os.path.basename(words[0])):
            return True
    return False


def layer_port(repo, rel, pattern, what):
    """Read a listen port from a layer file (so the check follows the file, not a copy of its number)."""
    m = re.search(pattern, read_bytes(os.path.join(repo, "layer", rel)).decode("utf-8", "replace"), re.M)
    if not m:
        raise RuntimeError("cannot read the %s port from layer/%s" % (what, rel))
    return int(m.group(1))


def addon_ports(repo, comps):
    """{port: (what, source)} for the listeners the chosen components bring up."""
    ports = {}
    if "gateway" in comps:
        rel = "gateway/gateway.service"
        ports[layer_port(repo, rel, r"^Environment=GATEWAY_PORT=(\d+)\s*$", "gateway")] = ("gateway", rel)
    if "caddy" in comps:
        rel = "caddy/determinity-trinity-gate"
        ports[layer_port(repo, rel, r"^GATE_ADDR=\$\{HS_GATE_ADDR:-[^:}]*:(\d+)\}", "sign-in gate")] = ("sign-in gate", rel)
    return ports


def tcp_listeners(root):
    """[(address, port)] from <root>/proc/net/tcp and tcp6 (state 0A = LISTEN), or None if neither is readable."""
    out, seen = [], False
    for name, v6 in (("tcp", False), ("tcp6", True)):
        try:
            lines = read_bytes(root + "/proc/net/" + name).decode("ascii", "replace").splitlines()[1:]
        except OSError:
            continue
        seen = True
        for line in lines:
            f = line.split()
            if len(f) < 4 or f[3] != "0A":
                continue
            addr, port = f[1].rsplit(":", 1)
            if v6:
                host = "[::]" if set(addr) == {"0"} else "[%s]" % addr.lower()
            else:  # little-endian hex
                host = ".".join(str(int(addr[i:i + 2], 16)) for i in (6, 4, 2, 0))
            out.append((host, int(port, 16)))
    return out if seen else None


def nft_tables(nft):
    """[(family, name)] from `nft list tables`, or (None, reason) when it cannot be read."""
    try:
        r = subprocess.run([nft, "list", "tables"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    except OSError as exc:
        return None, str(exc)
    if r.returncode != 0:
        return None, r.stdout.strip()[:200] or "rc %d" % r.returncode
    tables = []
    for line in r.stdout.splitlines():
        f = line.split()
        if len(f) == 3 and f[0] == "table":
            tables.append((f[1], f[2]))
    return tables, ""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Item:
    """One file to install. kind 'file' is replaced on upgrade; 'config' is a seed that is never overwritten."""

    def __init__(self, src, dst, mode, kind="file"):
        self.src, self.dst, self.mode, self.kind = src, dst, mode, kind


def plan_items(repo, comps, trinity_dir):
    L = os.path.join(repo, "layer")
    items = []
    add = lambda rel, dst, mode, kind="file": items.append(Item(os.path.join(L, rel), dst, mode, kind))
    # the drift check ships with the add-on itself
    items.append(Item(os.path.join(repo, "determinity-addon-check"), SBIN + "/determinity-addon-check", 0o755))
    items.append(Item(os.path.join(repo, "release.json"), ETC + "/addon-release.json", 0o644))
    # the shared audit library and its verifier ship with the add-on itself (used by gateway, proxy, panic)
    items.append(Item(os.path.join(repo, "lib", "audit.py"), LIBDIR + "/audit.py", 0o644))
    items.append(Item(os.path.join(repo, "bin", "determinity-audit-verify"), SBIN + "/determinity-audit-verify", 0o755))
    items.append(Item(os.path.join(repo, "bin", "determinity-panic"), SBIN + "/determinity-panic", 0o755))
    # the live controls attestation (cron-friendly; runs as a docker-group user or root)
    items.append(Item(os.path.join(repo, "bin", "determinity-attest"), SBIN + "/determinity-attest", 0o755))
    items.append(Item(os.path.join(L, "attest", "config.example.json"), ETC + "/attest/config.json", 0o644, "config"))
    if "gateway" in comps:
        add("gateway/gateway.py", SBIN + "/determinity-gateway", 0o755)
        for mod in ("gw_exec.py", "gw_filters.py", "gw_kubectl.py", "gw_predicates.py", "gw_schema.py", "gw_sql.py",
                    "actions.schema.json", "acl.schema.json"):  # the gateway finds them under LIBDIR/gateway
            add("gateway/" + mod, LIBDIR + "/gateway/" + mod, 0o644)
        add("gateway/bin/gw", LIBDIR + "/gateway/gw", 0o755)  # the agent client, to copy into agent images
        add("gateway/gateway.service", SYSTEMD + "/determinity-gateway.service", 0o644)
        add("gateway/actions.example.json", ETC + "/gateway/actions.json", 0o644, "config")
        add("gateway/acl.example.json", ETC + "/gateway/acl.json", 0o644, "config")
    if "caddy" in comps:
        add("caddy/determinity-trinity-gate", SBIN + "/determinity-trinity-gate", 0o755)
        add("caddy/Caddyfile.example", ETC + "/caddy/Caddyfile.example", 0o644)
        add("caddy/tinyauth.compose.example.yml", ETC + "/caddy/tinyauth.compose.example.yml", 0o644)
        add("caddy/tinyauth.env.example", ETC + "/caddy/tinyauth.env.example", 0o644)
    if "firewall-file" in comps:
        add("firewall/agents.nft.example", ETC + "/firewall/agents.nft", 0o644, "config")
    if "firewall-v2" in comps:
        add("firewall/determinity-firewall", SBIN + "/determinity-firewall", 0o755)
        add("firewall/determinity-firewall.service", SYSTEMD + "/determinity-firewall.service", 0o644)
        add("firewall/egress.example.json", ETC + "/firewall/egress.json", 0o644, "config")
    if "egress-proxy" in comps:
        add("egress-proxy/egress_proxy.py", SBIN + "/determinity-egress-proxy", 0o755)
        add("egress-proxy/egress-proxy.service", SYSTEMD + "/determinity-egress-proxy.service", 0o644)
        add("egress-proxy/config.example.json", ETC + "/egress-proxy/config.json", 0o644, "config")
        add("egress-proxy/config.schema.json", ETC + "/egress-proxy/config.schema.json", 0o644)
    if "ops" in comps:
        for t in ("caretaker", "ops-desk", "capguard"):
            add("ops/%s/determinity-%s" % (t, t), "%s/determinity-%s" % (SBIN, t), 0o755)
            add("ops/%s/determinity-%s.service" % (t, t), "%s/determinity-%s.service" % (SYSTEMD, t), 0o644)
            add("ops/%s/determinity-%s.timer" % (t, t), "%s/determinity-%s.timer" % (SYSTEMD, t), 0o644)
            add("ops/%s/config.example.json" % t, "%s/%s/config.json" % (ETC, t), 0o644, "config")
        add("ops/ops-desk/rules.example.json", ETC + "/ops-desk/rules.json", 0o644, "config")
    if "stuck-patch" in comps:
        add("patches/stuck-threshold.py", trinity_dir + "/patches/stuck-threshold.py", 0o644)
    if "compose-override" in comps:
        add("compose/docker-compose.determinity.yml", trinity_dir + "/docker-compose.determinity.yml", 0o644)
        add("compose/trinity", SBIN + "/determinity-trinity", 0o755)
    if "ui-mark" in comps:
        add("ui-mark/determinity-mark.css", trinity_dir + "/ui-mark/determinity-mark.css", 0o644)
        add("ui-mark/determinity-mark.conf", trinity_dir + "/ui-mark/determinity-mark.conf", 0o644)
        add("ui-mark/docker-compose.determinity-ui-mark.yml", trinity_dir + "/docker-compose.determinity-ui-mark.yml", 0o644)
    if "panel" in comps:  # Determinity's page in Trinity: the applier on the host, the rest for docker compose
        add("panel/determinity-panel-apply", SBIN + "/determinity-panel-apply", 0o755)
        add("panel/determinity-panel-apply.path", SYSTEMD + "/determinity-panel-apply.path", 0o644)
        add("panel/determinity-panel-apply.service", SYSTEMD + "/determinity-panel-apply.service", 0o644)
        for f in ("determinity_panel.py", "addon-manifest.json", "Dockerfile", "docker-compose.determinity-panel.yml",
                  "docker-compose.determinity-panel.rootless.yml"):
            add("panel/" + f, LIBDIR + "/panel/" + f, 0o644)
    return items


def read_bytes(p):
    with open(p, "rb") as fh:
        return fh.read()


def write_atomic(p, data, mode):
    d = os.path.dirname(p)
    tmp = os.path.join(d, ".determinity-tmp-%d" % os.getpid())
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, p)


def env_line(key):
    """A .env line that sets KEY: `KEY=v`, `KEY = "v"` or `export KEY=v` (docker compose reads all three)."""
    return re.compile(r"\s*(?:export\s+)?%s\s*=\s*['\"]?([^'\"\s#]*)" % re.escape(key))


def read_env(root, trinity_dir, keys):
    """Return ({key: value, or None when no line sets it}, error or ""). The last definition wins, as in
    docker compose. error is set when the .env is missing or unreadable."""
    env = root + trinity_dir + "/.env"
    vals = {k: None for k in keys}
    pats = {k: env_line(k) for k in keys}
    try:
        with open(env, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                for k, rx in pats.items():
                    m = rx.match(line)
                    if m:
                        vals[k] = m.group(1)
    except FileNotFoundError:
        return vals, "no %s" % (trinity_dir + "/.env")
    except OSError as exc:
        return vals, "%s is not readable (%s)" % (trinity_dir + "/.env", exc.strerror or exc)
    return vals, ""


def same_version(a, b):
    """Upstream publishes each release as both `v1.1.0-rc1` and `1.1.0-rc1` (one digest): the same version."""
    return bool(a) and bool(b) and re.sub(r"^v", "", a) == re.sub(r"^v", "", b)


def image_vars(rel):
    return [r["variable"] for r in rel.get("images", {}).get("services", {}).values()]


def image_mode(vals):
    """pin (no TRINITY_<SVC>_IMAGE set), override (all set) or mixed (some set); the drift check uses the same rule.
    vals: {variable: value or None}. Returns (mode, unset variables)."""
    unset = sorted(k for k, v in vals.items() if not v)
    if not unset:
        return "override", []
    return ("pin" if len(unset) == len(vals) else "mixed"), unset


def version_gate(root, tdir, rel):
    """Return (refusal or None, notes). The rules (release.json on_unknown_version):
    - an explicit version that is not supported is refused in every mode;
    - pin mode: a tag that is not a version (latest, empty, no line, no or unreadable .env) is refused too: the
      pins would move the box to the tested version, and a box that ran another version cannot go back once the
      new backend has migrated its database;
    - mixed (some TRINITY_<SVC>_IMAGE set) is refused when the compose override is installed;
    - override (all four set): the images are the variables' values, outside the version gate (a note).
    --force never passes any of these."""
    want = rel["tested_upstream"]["tag"]
    supported = rel.get("supported_upstream_tags", [want])
    keys = ["TRINITY_IMAGE_TAG"] + image_vars(rel)
    vals, err = read_env(root, tdir, keys)
    for k in keys[1:]:
        if os.environ.get(k):  # compose reads the process environment before .env
            vals[k] = os.environ[k]
    mode, unset = image_mode({k: vals[k] for k in keys[1:]}) if keys[1:] else ("pin", [])
    tag = vals["TRINITY_IMAGE_TAG"]
    notes = []
    if tag and tag != "latest":
        if not any(same_version(tag, s) for s in supported):
            return ("install: stock version %s is not a supported version (%s); nothing written. "
                    "Use the add-on release made for %s." % (tag, ", ".join(supported), tag)), notes
        return None, notes + ["version: TRINITY_IMAGE_TAG=%s (supported)" % tag]
    if err:
        what = "TRINITY_IMAGE_TAG cannot be read: %s" % err
    elif tag is None:
        what = "TRINITY_IMAGE_TAG is not set in %s/.env" % tdir
    elif tag == "":
        what = "TRINITY_IMAGE_TAG is empty"
    else:
        what = "TRINITY_IMAGE_TAG=latest is not a version"
    if mode == "override":
        return None, ["warning: %s; override mode (all four TRINITY_<SVC>_IMAGE set) runs those images, outside the "
                      "version gate" % what]
    return ("install: %s, so the running version cannot be confirmed; nothing written. The add-on pins backend, "
            "frontend, scheduler and mcp-server to %s, and a box that ran another version cannot go back once %s has "
            "migrated its database. Set TRINITY_IMAGE_TAG=%s if the box runs %s, or use the add-on release made for "
            "its version." % (what, want, want, want, want)), notes


class Installer:
    def __init__(self, a):
        self.a = a
        self.root = a.root.rstrip("/")
        self.real = lambda p: self.root + p
        self.dry = a.dry_run
        self.rec_path = self.real(RECORD)
        self.out = []

    def say(self, action, what, note=""):
        print("%-8s %s%s" % (action, what, ("  (" + note + ")") if note else ""))

    def load_record(self):
        try:
            return json.loads(read_bytes(self.rec_path))
        except (OSError, ValueError):
            return {"schema": 1, "entries": {}, "dirs": [], "enabled": [], "firewall_loaded": False}

    def systemctl_ok(self):
        return self.root == "" and not self.dry and shutil.which("systemctl")

    # ------------------------------------------------------------------ collisions
    def old_units(self, d):
        """[(unit, why)] for unit files in d not named hs-* that belong to the older layer (OLD_UNIT_REF)."""
        files = {}
        for p in glob.glob(self.real(d) + "/*"):
            n = os.path.basename(p)
            if n.startswith("hs-") or n.startswith("determinity-") or not os.path.isfile(p) or os.path.islink(p):
                continue
            if not re.search(r"\.(service|timer|socket|path)$", n):
                continue
            try:
                files[n] = read_bytes(p)
            except OSError:
                continue
        old = {}
        for n, data in files.items():
            m = OLD_UNIT_REF.search(data)
            if m:
                old[n] = m.group(0).decode("utf-8", "replace")
        for n, data in files.items():
            if n in old or not re.search(r"\.(timer|socket|path)$", n):
                continue
            stem = n.rsplit(".", 1)[0]
            m = re.search(rb"^\s*Unit\s*=\s*(\S+)", data, re.M)
            target = m.group(1).decode("utf-8", "replace") if m else None
            for svc in ([target] if target else []) + [stem + ".service", stem + "@.service"]:
                if svc in old:
                    old[n] = "starts " + svc
                    break
        return sorted(old.items())

    def collisions(self, rec, comps, tdir=None):
        """[(kind, name, note)] for an existing older layer this install would run next to."""
        found = []
        for d in UNIT_DIRS:
            units = set()
            for p in glob.glob(self.real(d) + "/" + OLD_UNIT_GLOB) + glob.glob(self.real(d) + "/*.wants/" + OLD_UNIT_GLOB):
                units.add(os.path.basename(p))
            found += [("unit", u, d) for u in sorted(units)]
            found += [("unit", u, "%s, reads the older layer: %s" % (d, why)) for u, why in self.old_units(d)]
        for d in CRON_DIRS:
            found += [("cron", d + "/" + os.path.basename(p), "") for p in sorted(glob.glob(self.real(d) + "/hs-*"))]
        for d in CRON_PERIODIC:
            found += [("cron", d + "/" + os.path.basename(p), "") for p in sorted(glob.glob(self.real(d) + "/hs-*"))]
        tabs = [(t, True) for t in CRONTABS]
        tabs += [(d + "/" + os.path.basename(p), True) for d in CRON_DIRS for p in sorted(glob.glob(self.real(d) + "/*"))
                 if not os.path.basename(p).startswith("hs-") and os.path.isfile(p)]
        spool = self.real(CRON_SPOOL)
        if os.path.isdir(spool) and not os.access(spool, os.R_OK | os.X_OK):
            print("warning: %s is not readable (run as root): user crontabs not checked for hs-* jobs" % CRON_SPOOL)
        tabs += [(CRON_SPOOL + "/" + os.path.basename(p), False) for p in sorted(glob.glob(spool + "/*"))]
        for tab, user_field in tabs:
            try:
                lines = read_bytes(self.real(tab)).decode("utf-8", "replace").splitlines()
            except OSError as exc:
                if os.path.exists(self.real(tab)):
                    print("warning: %s not checked for hs-* jobs (%s)" % (tab, exc.strerror or exc))
                continue
            for n, line in enumerate(lines, 1):
                if cron_runs_old_command(line, user_field):
                    found.append(("cron", "%s:%d" % (tab, n), "runs an hs-* command"))
        for p in sorted(glob.glob(self.real(SBIN) + "/" + OLD_UNIT_GLOB)):
            found.append(("command", SBIN + "/" + os.path.basename(p), ""))
        try:
            wrapper = read_bytes(self.real(OLD_WRAPPER))
        except OSError:
            wrapper = b""
        own = (OLD_WRAPPER in rec["entries"] or b"docker-compose.determinity.yml" in wrapper
               or os.path.realpath(self.real(OLD_WRAPPER)) == os.path.realpath(self.real(SBIN + "/determinity-trinity")))
        if b"docker-compose.hosted.yml" in wrapper and not own:
            found.append(("command", OLD_WRAPPER, "older compose wrapper"))
        if tdir:
            for n in OLD_COMPOSE:
                if os.path.lexists(self.real(tdir + "/" + n)):
                    found.append(("file", tdir + "/" + n, "older compose layer; determinity-trinity does not read it"))
        if os.path.lexists(self.real(OLD_ETC)):
            found.append(("dir", OLD_ETC, ""))
        if self.root == "" or self.a.nft != "nft":
            tables, why = nft_tables(self.a.nft)
            if tables is None:
                print("warning: nft tables not checked (%s)" % why)
            else:
                for fam, name in tables:
                    if name.startswith(OLD_TABLE_PREFIX):
                        found.append(("nft-table", "%s %s" % (fam, name), ""))
                    elif (fam, name) == FIREWALL_TABLE and not (rec.get("firewall_loaded")
                                                                or FIREWALL_FILE in rec["entries"]):
                        # the add-on's own table when its record holds agents.nft (loaded by hand, as the
                        # firewall README says); otherwise someone else's
                        found.append(("nft-table", "%s %s" % (fam, name), "exists but this add-on did not load it"))
        ports = addon_ports(self.a.repo, comps)
        if ports:
            listeners = tcp_listeners(self.root)
            if listeners is None:
                print("warning: listeners not checked (no readable %s/proc/net/tcp)" % self.root)
            else:
                ours = set(rec["entries"])
                for host, port in sorted(set(listeners)):
                    if port not in ports:
                        continue
                    what, src = ports[port]
                    # an upgrade: the add-on's own service already holds the port
                    if what == "gateway" and SYSTEMD + "/determinity-gateway.service" in ours:
                        continue
                    if what == "sign-in gate" and SBIN + "/determinity-trinity-gate" in ours:
                        continue
                    found.append(("listener", "%s:%d" % (host, port), "%s port, layer/%s" % (what, src)))
        return found

    # ------------------------------------------------------------------ install
    def install(self):
        a = self.a
        rel = json.loads(read_bytes(os.path.join(a.repo, "release.json")))
        comps = [c for c in a.components.split(",") if c]
        bad = [c for c in comps if c not in ALL_COMPONENTS]
        if bad:
            print("install: unknown component(s): %s (known: %s)" % (",".join(bad), ",".join(ALL_COMPONENTS)), file=sys.stderr)
            return 2
        tdir = "/" + a.trinity_dir.strip("/") if a.trinity_dir else None
        need_trinity = {"stuck-patch", "compose-override", "ui-mark"} & set(comps)
        refusal = None
        if need_trinity and not tdir:
            print("install: --trinity-dir is required for %s" % ",".join(sorted(need_trinity)), file=sys.stderr)
            return 2
        if tdir and need_trinity:
            if not os.path.isfile(self.real(tdir + "/docker-compose.hosted.yml")):
                print("install: %s has no docker-compose.hosted.yml: not a stock Trinity directory" % tdir, file=sys.stderr)
                return 2
            refusal, notes = version_gate(self.root, tdir, rel)
            for n in notes:
                print(n)
            if "compose-override" in comps and not refusal:
                vals, _ = read_env(self.root, tdir, image_vars(rel))
                vals = {k: os.environ.get(k) or v for k, v in vals.items()}
                mode, unset = image_mode(vals) if vals else ("pin", [])
                if mode == "mixed":
                    refusal = ("install: mixed images: %s unset; nothing written. Set all four TRINITY_<SVC>_IMAGE "
                               "or none (a partial set runs some services at the pinned digests)." % ", ".join(unset))
                elif mode == "pin":
                    print("note: pin mode: the next determinity-trinity up -d runs backend, frontend, scheduler and "
                          "mcp-server at the release.json digests (%s)" % rel["tested_upstream"]["tag"])
                else:
                    print("note: override mode: the four TRINITY_<SVC>_IMAGE values choose the images, and the "
                          "version gate (release.json on_unknown_version) does not cover them; "
                          "determinity-addon-check prints the running backend version")
        rec = self.load_record()
        found = self.collisions(rec, comps, tdir if need_trinity else None)
        for kind, name, note in found:
            self.say("collision:", "%s %s" % (kind, name), note)
        if refusal:
            # listed first so a dry run shows every collision too; --force passes collisions only, never this
            print(refusal, file=sys.stderr)
            return 2
        refuse = bool(found) and not a.force
        if refuse and not self.dry:
            print("install: %d collision(s) with an existing layer; nothing written. Clear them first "
                  "(layer/ops/README.md, \"Moving from an older hs-* layer\"), or re-run with --force."
                  % len(found), file=sys.stderr)
            return EXIT_COLLISION
        if found and a.force:
            print("warning: %d collision(s); --force given, installing anyway" % len(found))
        items = plan_items(a.repo, comps, tdir)
        counts = {"new": 0, "replace": 0, "same": 0, "keep": 0}
        planned_dirs = []
        for it in items:
            real = self.real(it.dst)
            data = read_bytes(it.src)
            want = sha256(data)
            have = sha256(read_bytes(real)) if os.path.isfile(real) else None
            if it.dst == FIREWALL_FILE and have == sha256(FIREWALL_STUB.encode()):
                have = None  # the comments-only file an earlier uninstall left: seed it again
            known = rec["entries"].get(it.dst)
            if have is None:
                action = "new"
            elif have == want:
                action = "same"
            elif it.kind == "config":
                action = "keep"
            else:
                action = "replace"
            counts[action] += 1
            note = {"keep": "config exists and differs: left as is"}.get(action, "")
            self.say(action, it.dst, note)
            if self.dry:
                continue
            self.apply(rec, it, real, data, want, have, known, action, planned_dirs)
        self.say_units(comps, rec)
        if not self.dry:
            self.save_record(rec, rel)
        if self.a.load_firewall and "firewall-file" in comps:
            self.firewall(rec)
        print("summary: %s%s" % (", ".join("%d %s" % (v, k) for k, v in counts.items() if v), "  [dry run: nothing changed]" if self.dry else ""))
        if refuse:
            print("install: a real install would refuse: %d collision(s) (see above); --force overrides" % len(found),
                  file=sys.stderr)
            return EXIT_COLLISION
        return 0

    def ensure_dirs(self, rec, logical_dir):
        parts = []
        d = logical_dir
        while d not in ("/", "") and not os.path.isdir(self.real(d)):
            parts.append(d)
            d = os.path.dirname(d)
        for p in reversed(parts):
            os.mkdir(self.real(p), 0o755)
            if p not in rec["dirs"]:
                rec["dirs"].append(p)

    def apply(self, rec, it, real, data, want, have, known, action, _unused=None):
        if action == "keep":
            if it.dst not in rec["entries"]:
                pass  # a config file that was there before us is not ours: not recorded
            return
        if action == "same":
            ent = rec["entries"].get(it.dst)
            if ent is None:  # identical file we did not install: not ours, leave unrecorded
                return
            ent["sha256"] = want
            return
        self.ensure_dirs(rec, os.path.dirname(it.dst))
        ent = rec["entries"].get(it.dst)
        if action == "new":
            write_atomic(real, data, it.mode)
            rec["entries"][it.dst] = {"kind": "new", "sha256": want, "mode": it.mode, "config": it.kind == "config"}
            return
        # replace: save the current content first
        cur = read_bytes(real)
        bdir = self.real(STATE + "/backups")
        self.ensure_dirs(rec, STATE + "/backups")
        cur_sha = sha256(cur)
        bpath = os.path.join(bdir, cur_sha)
        with open(bpath, "wb") as fh:
            fh.write(cur)
        if ent is None:  # first time we touch a foreign file: remember it as the original
            ent = {"kind": "replaced", "orig_sha256": cur_sha, "orig_mode": os.stat(real).st_mode & 0o7777}
        ent.update({"sha256": want, "mode": it.mode, "config": it.kind == "config"})
        write_atomic(real, data, it.mode)
        rec["entries"][it.dst] = ent

    def say_units(self, comps, rec):
        units = [u for c in comps for u in UNITS.get(c, [])]
        if self.a.enable and units:
            for u in units:
                self.say("enable", u, "" if self.root == "" else "skipped: --root is not /")
            if self.systemctl_ok():
                self.run(["systemctl", "daemon-reload"])
                for u in units:
                    self.run(["systemctl", "enable", "--now", u])
                    if u not in rec["enabled"]:
                        rec["enabled"].append(u)
        elif units:
            self.say("note", "units %s installed, not enabled (use --enable after you set credentials)" % ",".join(units))
            if self.systemctl_ok():
                self.run(["systemctl", "daemon-reload"])

    def firewall(self, rec):
        path = self.real(ETC + "/firewall/agents.nft")
        if self.root != "" or self.dry:
            self.say("skip", "nft -f " + ETC + "/firewall/agents.nft", "dry run or --root is not /")
            return
        self.say("load", ETC + "/firewall/agents.nft")
        if self.run(["nft", "-f", path]) == 0:
            rec["firewall_loaded"] = True
            self.save_record(rec, None)

    def run(self, cmd):
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            print("warning: %s failed (%d): %s" % (" ".join(cmd), r.returncode, r.stdout.strip()))
        return r.returncode

    def save_record(self, rec, rel):
        if rel:
            rec["addon_version"] = rel["version"]
            rec["tested_upstream"] = rel["tested_upstream"]
        self.ensure_dirs(rec, STATE)
        write_atomic(self.rec_path, (json.dumps(rec, indent=1, sort_keys=True) + "\n").encode(), 0o600)

    # ------------------------------------------------------------------ uninstall
    def keep_edited(self, dst, ent, real):
        """A config seed the operator edited is kept as <path>.bak before the add-on removes it. An earlier .bak is
        never overwritten: the new copy gets a UTC timestamp suffix."""
        if ent.get("config") and os.path.isfile(real) and sha256(read_bytes(real)) != ent["sha256"]:
            bak = real + ".bak"
            if os.path.lexists(bak):
                stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                bak, n = "%s.bak.%s" % (real, stamp), 1
                while os.path.lexists(bak):
                    bak, n = "%s.bak.%s.%d" % (real, stamp, n), n + 1
            shutil.copy2(real, bak)
            self.say("keep", dst + bak[len(real):], "edited config saved")

    def uninstall(self):
        if not os.path.isfile(self.rec_path):
            print("uninstall: no install record at %s: nothing to do" % RECORD)
            return 0
        rec = self.load_record()
        for u in list(rec.get("enabled", [])):
            self.say("disable", u, "" if self.root == "" else "skipped: --root is not /")
            if self.systemctl_ok():
                self.run(["systemctl", "disable", "--now", u])
        if rec.get("firewall_loaded"):
            self.say("unload", "nft table %s %s" % FIREWALL_TABLE, "" if self.root == "" else "skipped: --root is not /")
            if self.systemctl_ok():
                self.run(["nft", "delete", "table"] + list(FIREWALL_TABLE))
        stub = False
        missing = 0
        for dst, ent in sorted(rec["entries"].items()):
            real = self.real(dst)
            if ent["kind"] == "new" and dst == FIREWALL_FILE:
                if not os.path.isdir(os.path.dirname(real)):
                    missing += 1
                    print("warning: %s is gone, so no comments-only agents.nft is left; carrying on"
                          % os.path.dirname(dst))
                    continue
                stub = True
                self.say("empty", dst, "left in place, comments only, so an include of it still loads")
                if not self.dry:
                    self.keep_edited(dst, ent, real)
                    write_atomic(real, FIREWALL_STUB.encode(), 0o644)
            elif ent["kind"] == "new":
                self.say("remove", dst)
                if not self.dry and os.path.lexists(real):
                    self.keep_edited(dst, ent, real)
                    os.remove(real)
            else:
                bp = self.real(STATE + "/backups/" + ent["orig_sha256"])
                if not os.path.isfile(bp):
                    missing += 1
                    print("warning: backup of %s (sha256 %s) is missing; %s left as it is; carrying on"
                          % (dst, ent["orig_sha256"][:12], dst))
                    continue
                self.say("restore", dst, "sha256 " + ent["orig_sha256"][:12])
                if not self.dry:
                    if not os.path.isdir(os.path.dirname(real)):
                        os.makedirs(os.path.dirname(real), 0o755)
                    write_atomic(real, read_bytes(bp), ent.get("orig_mode", 0o644))
        self.say("remove", RECORD)
        if not self.dry:
            shutil.rmtree(self.real(STATE + "/backups"), ignore_errors=True)
            os.remove(self.rec_path)
        for d in sorted(rec["dirs"], key=len, reverse=True):
            self.say("rmdir", d, "only if empty")
            if not self.dry:
                try:
                    os.rmdir(self.real(d))
                except OSError:
                    pass
        if not self.dry and self.systemctl_ok():
            self.run(["systemctl", "daemon-reload"])
        if stub:
            print('next: if /etc/nftables.conf has the line include "%s", delete that line, then delete the file'
                  % FIREWALL_FILE)
        comp = [d for d in rec["entries"] if d.endswith("/docker-compose.determinity.yml")]
        if comp:
            # the running containers keep the override (backend patch hook, pinned images, loopback ports, limits,
            # the ui-mark mount) until they are recreated without it
            print("next: recreate the four services without the add-on's override: cd %s && docker compose -p trinity "
                  "-f docker-compose.hosted.yml up -d --force-recreate backend frontend scheduler mcp-server"
                  % os.path.dirname(comp[0]))
        print("summary: uninstall done%s%s" % (", %d missing piece(s) skipped (see warnings)" % missing if missing else "",
                                                "  [dry run: nothing changed]" if self.dry else ""))
        return 0


def main(argv):
    p = argparse.ArgumentParser(prog="install.sh", description=__doc__,
                                epilog="exit codes: 0 done or clean dry run; 2 usage error or refused (unknown "
                                       "component, not a stock Trinity dir, unsupported version); 3 collisions with "
                                       "an older layer (dry and real run; --force overrides collisions only)")
    p.add_argument("--repo", required=True, help=argparse.SUPPRESS)
    p.add_argument("--trinity-dir")
    p.add_argument("--root", default="/")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--components", default=",".join(DEFAULT_COMPONENTS))
    p.add_argument("--load-firewall", action="store_true")
    p.add_argument("--enable", action="store_true", help="enable and start the gateway service and the ops timers")
    p.add_argument("--force", action="store_true",
                   help="install next to an existing older layer (collisions); it does not override the version check")
    p.add_argument("--nft", default="nft", help=argparse.SUPPRESS)  # tests: a fake `nft list tables`
    p.add_argument("--uninstall", action="store_true")
    a = p.parse_args(argv)
    inst = Installer(a)
    return inst.uninstall() if a.uninstall else inst.install()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
