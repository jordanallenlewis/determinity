#!/usr/bin/env python3
"""determinity-addon installer. Standard library only.

Every host path is <root> + a logical absolute path (default root "/"). Before a file that already
exists is overwritten, a copy is saved under <root>/var/lib/determinity-addon/backups/ and its
sha256 is written to the install record. Paths that did not exist are recorded as new.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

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


def stock_version(root, trinity_dir):
    """Return (tag or None, note). Reads TRINITY_IMAGE_TAG from the stock .env."""
    env = root + trinity_dir + "/.env"
    try:
        for line in open(env, encoding="utf-8", errors="replace"):
            m = re.match(r"\s*TRINITY_IMAGE_TAG\s*=\s*['\"]?([^'\"\s#]+)", line)
            if m:
                return m.group(1), env
    except OSError:
        pass
    return None, env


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
        if need_trinity and not tdir:
            print("install: --trinity-dir is required for %s" % ",".join(sorted(need_trinity)), file=sys.stderr)
            return 2
        if tdir and need_trinity:
            if not os.path.isfile(self.real(tdir + "/docker-compose.hosted.yml")):
                print("install: %s has no docker-compose.hosted.yml: not a stock Trinity directory" % tdir, file=sys.stderr)
                return 2
            tag, src = stock_version(self.root, tdir)
            want = rel["tested_upstream"]["tag"]
            if tag is None:
                print("warning: cannot read TRINITY_IMAGE_TAG from %s; version unchecked (tested on %s)" % (src, want))
            elif tag in ("latest", ""):
                print("warning: TRINITY_IMAGE_TAG=%s is not a version; cannot confirm %s (tested on %s)" % (tag or "(empty)", want, want))
            elif tag not in rel.get("supported_upstream_tags", [want]) and not a.force:
                print("install: stock version %s is not a tested version (%s). Re-run with --force to install anyway." % (tag, want), file=sys.stderr)
                return 2
            elif tag not in rel.get("supported_upstream_tags", [want]):
                print("warning: stock version %s is not tested (%s); --force given" % (tag, want))
        rec = self.load_record()
        items = plan_items(a.repo, comps, tdir)
        counts = {"new": 0, "replace": 0, "same": 0, "keep": 0}
        planned_dirs = []
        for it in items:
            real = self.real(it.dst)
            data = read_bytes(it.src)
            want = sha256(data)
            have = sha256(read_bytes(real)) if os.path.isfile(real) else None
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
        for dst, ent in sorted(rec["entries"].items()):
            real = self.real(dst)
            if ent["kind"] == "new":
                self.say("remove", dst)
                if not self.dry and os.path.lexists(real):
                    os.remove(real)
            else:
                bp = self.real(STATE + "/backups/" + ent["orig_sha256"])
                self.say("restore", dst, "sha256 " + ent["orig_sha256"][:12])
                if not self.dry:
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
        print("summary: uninstall done%s" % ("  [dry run: nothing changed]" if self.dry else ""))
        return 0


def main(argv):
    p = argparse.ArgumentParser(prog="install.sh", description=__doc__)
    p.add_argument("--repo", required=True, help=argparse.SUPPRESS)
    p.add_argument("--trinity-dir")
    p.add_argument("--root", default="/")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--components", default=",".join(DEFAULT_COMPONENTS))
    p.add_argument("--load-firewall", action="store_true")
    p.add_argument("--enable", action="store_true", help="enable and start the gateway service and the ops timers")
    p.add_argument("--force", action="store_true", help="install on a Trinity version that is not listed as tested")
    p.add_argument("--uninstall", action="store_true")
    a = p.parse_args(argv)
    inst = Installer(a)
    return inst.uninstall() if a.uninstall else inst.install()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
