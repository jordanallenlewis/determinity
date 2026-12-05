"""lib/audit.py and bin/determinity-audit-verify: chaining, fsync, tamper detection (edit, delete, reorder,
insert, truncate), rotation, concurrent writers."""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers as h

spec = importlib.util.spec_from_file_location("determinity_audit", os.path.join(h.REPO, "lib", "audit.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
VERIFY = os.path.join(h.REPO, "bin", "determinity-audit-verify")


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "audit.jsonl")
        self.w = audit.AuditWriter(self.path, "gateway")

    def fill(self, n=5):
        for i in range(n):
            self.w.write(actor="agent:a", agent="a", action="act.%d" % i, decision="allow",
                         params={"i": i, "secret": "VALUE-%d" % i}, ask_id="q%d" % i, answerer="u1", upstream_status=200)

    def lines(self):
        return h.slurp(self.path).splitlines(True)

    def put(self, lines):
        h.spit(self.path, "".join(lines))

    def cli(self, *args):
        return h.run([sys.executable, "-I", VERIFY] + list(args))

    # -- writing
    def test_chain_and_schema(self):
        self.fill(3)
        evs = [json.loads(x) for x in self.lines()]
        self.assertEqual(evs[0]["prev_hash"], audit.GENESIS)
        for a, b in zip(evs, evs[1:]):
            self.assertEqual(b["prev_hash"], a["hash"])
        for ev in evs:
            self.assertEqual(set(ev), set(audit.FIELDS))
            self.assertEqual(ev["hash"], audit.event_hash(ev))
            self.assertEqual(ev["component"], "gateway")
        res = audit.verify([self.path])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["events"], 3)

    def test_param_values_never_stored(self):
        self.fill(2)
        text = h.slurp(self.path)
        self.assertNotIn("VALUE-", text)
        self.assertEqual(json.loads(self.lines()[0])["params_sha256"], audit.params_sha256({"i": 0, "secret": "VALUE-0"}))

    def test_every_event_is_fsynced(self):
        with mock.patch.object(audit.os, "fsync", wraps=os.fsync) as fs:
            self.fill(3)
        self.assertGreaterEqual(fs.call_count, 3)

    def test_file_mode_is_not_world_readable(self):
        self.fill(1)
        self.assertEqual(os.stat(self.path).st_mode & 0o007, 0)

    def test_malformed_event_refused(self):
        with self.assertRaises(audit.AuditError):
            self.w.write(actor="a", action="x", decision="")
        with self.assertRaises(audit.AuditError):
            self.w.write(actor="a", action="x", decision="allow", params_hash="nothex")
        self.assertFalse(os.path.exists(self.path) and h.slurp(self.path))

    def test_writer_refuses_to_extend_a_damaged_chain(self):
        self.fill(2)
        with open(self.path, "a") as fh:
            fh.write('{"half":')
        with self.assertRaises(audit.AuditError):
            self.w.write(actor="a", action="x", decision="allow")
        lines = self.lines()
        lines[-1] = lines[-1] + "\n"
        self.put(lines)
        with self.assertRaises(audit.AuditError):
            self.w.write(actor="a", action="x", decision="allow")

    def test_long_fields_are_clipped(self):
        ev = self.w.write(actor="a" * 5000, action="x", decision="allow")
        self.assertLessEqual(len(ev["actor"]), audit.MAX_FIELD)
        self.assertTrue(audit.verify([self.path])["ok"])

    # -- tampering
    def assertBroken(self, line, words, paths=None, **kw):
        res = audit.verify(paths or [self.path], **kw)
        self.assertFalse(res["ok"], res)
        self.assertEqual(res["error"]["line"], line, res)
        self.assertIn(words, res["error"]["reason"])
        return res

    def test_edit_detected(self):
        self.fill(5)
        lines = self.lines()
        ev = json.loads(lines[2])
        ev["decision"] = "refuse"
        lines[2] = audit.canonical(ev).decode() + "\n"
        self.put(lines)
        self.assertBroken(3, "edited")

    def test_edit_with_recomputed_hash_breaks_the_next_link(self):
        self.fill(5)
        lines = self.lines()
        ev = json.loads(lines[1])
        ev["answerer"] = "someone-else"
        ev["hash"] = audit.event_hash(ev)
        lines[1] = audit.canonical(ev).decode() + "\n"
        self.put(lines)
        self.assertBroken(3, "prev_hash")

    def test_delete_detected(self):
        self.fill(5)
        lines = self.lines()
        del lines[1]
        self.put(lines)
        self.assertBroken(2, "deleted")

    def test_delete_first_line_detected(self):
        self.fill(3)
        self.put(self.lines()[1:])
        self.assertBroken(1, "prev_hash")

    def test_reorder_detected(self):
        self.fill(5)
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.put(lines)
        self.assertBroken(2, "prev_hash")

    def test_insert_forged_event_detected(self):
        self.fill(3)
        lines = self.lines()
        forged = audit.make_event(json.loads(lines[0])["hash"], "gateway", "agent:a", "deploy", "allow")
        lines.insert(1, audit.canonical(forged).decode() + "\n")
        self.put(lines)
        self.assertBroken(3, "prev_hash")

    def test_truncated_tail_needs_an_anchor(self):
        self.fill(5)
        anchor = json.loads(self.lines()[-1])["hash"]
        self.put(self.lines()[:3])
        self.assertTrue(audit.verify([self.path])["ok"])
        self.assertBroken(0, "anchor", anchor=anchor)

    def test_partial_last_line_and_garbage(self):
        self.fill(2)
        h.spit(self.path, h.slurp(self.path)[:-1])
        self.assertBroken(2, "incomplete")
        h.spit(self.path, "not json\n")
        self.assertBroken(1, "not valid JSON")

    def test_optional_detail_is_hashed_and_mixes_with_plain_events(self):
        self.fill(1)
        self.w.write(actor="agent:a", agent="a", action="invoke m", decision="allow", upstream_status=200,
                     detail={"model": "m", "input_tokens": 12, "client_aborted": False, "reason": None})
        self.fill(1)
        evs = [json.loads(x) for x in self.lines()]
        self.assertNotIn("detail", evs[0])
        self.assertEqual(evs[1]["detail"]["input_tokens"], 12)
        self.assertTrue(audit.verify([self.path])["ok"])
        evs[1]["detail"]["input_tokens"] = 1          # editing a detail value breaks the chain
        self.put([json.dumps(e) + "\n" for e in evs])
        self.assertBroken(2, "hash does not match")

    def test_bad_detail_is_refused(self):
        for bad in ({"Bad-Key": 1}, {"k": [1]}, {"k": 1.5}, {"k%d" % i: i for i in range(40)}):
            with self.assertRaises(audit.AuditError):
                self.w.write(actor="a", action="x", decision="allow", detail=bad)
        self.assertEqual(h.slurp(self.path) if os.path.exists(self.path) else "", "")

    def test_extra_field_detected(self):
        self.fill(1)
        ev = json.loads(self.lines()[0])
        ev["note"] = "x"
        self.put([json.dumps(ev) + "\n"])
        self.assertBroken(1, "fields differ")

    # -- rotation and concurrency
    def test_rotation_continues_the_chain(self):
        self.fill(3)
        os.rename(self.path, self.path + ".1")
        self.fill(2)
        first = json.loads(h.slurp(self.path).splitlines()[0])
        res = audit.verify([self.path + ".1", self.path])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["events"], 5)
        self.assertBroken(1, "prev_hash", paths=[self.path])
        self.assertTrue(audit.verify([self.path], start_hash=first["prev_hash"])["ok"])

    def test_concurrent_writers_keep_one_chain(self):
        code = ("import importlib.util,sys;s=importlib.util.spec_from_file_location('a',sys.argv[1]);"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);w=m.AuditWriter(sys.argv[2],'t');"
                "[w.write(actor='p'+sys.argv[3],action='a%d'%i,decision='allow') for i in range(25)]")
        procs = [subprocess.Popen([sys.executable, "-I", "-c", code, os.path.join(h.REPO, "lib", "audit.py"), self.path, str(n)])
                 for n in range(4)]
        for p in procs:
            self.assertEqual(p.wait(), 0)
        res = audit.verify([self.path])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["events"], 100)

    # -- CLI
    def test_cli_exit_codes(self):
        self.fill(3)
        r = self.cli(self.path)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("OK: 3 events", r.stdout)
        lines = self.lines()
        del lines[1]
        self.put(lines)
        r = self.cli(self.path, "--json")
        self.assertEqual(r.returncode, 1, r.stdout)
        out = json.loads(r.stdout)
        self.assertEqual(out["error"]["line"], 2)
        r = self.cli(os.path.join(self.d, "absent.jsonl"))
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertEqual(self.cli(self.path, "--anchor", "xyz").returncode, 2)

    def test_cli_anchor(self):
        self.fill(3)
        last = json.loads(self.lines()[-1])["hash"]
        self.assertEqual(self.cli(self.path, "--anchor", last).returncode, 0)
        self.assertEqual(self.cli(self.path, "--anchor", "0" * 63 + "1").returncode, 1)


if __name__ == "__main__":
    unittest.main()
