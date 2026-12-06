"""Image pins: the compose override, release.json and the drift check agree, and the check only reports."""
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

import helpers as h

COMPOSE = os.path.join(h.REPO, "layer", "compose", "docker-compose.determinity.yml")
PREVIEW = os.path.join(h.REPO, "upstream-preview", "docker-compose.upstream-preview.yml")
SERVICES = ["backend", "frontend", "scheduler", "mcp-server"]

FAKE_DOCKER = '''#!%s
import json, os, sys
st = json.load(open(os.environ["FAKE_DOCKER_STATE"]))
with open(os.environ["FAKE_DOCKER_STATE"] + ".calls", "a") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
a = sys.argv[1:]
if a[:2] == ["ps", "-q"]:
    svc = [x.rsplit("=", 1)[1] for x in a if x.startswith("label=com.docker.compose.service=")][0]
    proj = [x.rsplit("=", 1)[1] for x in a if x.startswith("label=com.docker.compose.project=")][0]
    c = st["containers"].get(svc) if proj == "trinity" else None
    print(c["id"] if c else "")
elif a[0] == "inspect":
    print([c["image"] for c in st["containers"].values() if c["id"] == a[-1]][0])
elif a[0] == "exec" and a[2:] == ["cat", "/app/VERSION"]:
    if "version" not in st:
        sys.stderr.write("cat: /app/VERSION: No such file or directory\\n")
        sys.exit(1)
    print(st["version"])
elif a[:2] == ["image", "inspect"]:
    if a[-1] not in st["images"]:
        sys.stderr.write("Error: No such image: %%s\\n" %% a[-1])
        sys.exit(1)
    print(st["images"][a[-1]])
else:
    sys.exit(9)
''' % sys.executable


def release():
    return json.loads(h.slurp(os.path.join(h.REPO, "release.json")))


class PinFileTests(unittest.TestCase):
    def test_compose_pins_equal_release_json(self):
        src = h.slurp(COMPOSE)
        rel = release()["images"]["services"]
        self.assertEqual(sorted(rel), sorted(SERVICES))
        for svc in SERVICES:
            var, img = rel[svc]["variable"], rel[svc]["image"]
            self.assertRegex(img, r"^ghcr\.io/abilityai/trinity-%s@sha256:[0-9a-f]{64}$" % re.escape(svc))
            self.assertIn("    image: ${%s:-%s}\n" % (var, img), src, svc)

    def test_variable_names_match_upstream_preview(self):
        names = re.findall(r"^\s*image: \$\{(TRINITY_[A-Z_]+_IMAGE):-", h.slurp(PREVIEW), re.M)
        self.assertEqual(sorted(names), sorted(r["variable"] for r in release()["images"]["services"].values()))


class ImageCheckTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.assertEqual(h.install(self.root, "--components", h.NO_UI_MARK).returncode, 0)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.docker = os.path.join(self.tmp, "docker")
        h.spit(self.docker, FAKE_DOCKER)
        os.chmod(self.docker, 0o755)
        self.state = os.path.join(self.tmp, "state.json")
        self.pins = {s: r["image"] for s, r in release()["images"]["services"].items()}
        # every service runs the image its pin resolves to
        self.st = {"containers": {s: {"id": "c-" + s, "image": "sha256:" + s} for s in SERVICES},
                   "images": {self.pins[s]: "sha256:" + s for s in SERVICES}}

    def check(self, *extra, env=None):
        h.spit(self.state, json.dumps(self.st))
        e = {k: v for k, v in os.environ.items() if not k.startswith("TRINITY_")}
        e.update(env or {}, FAKE_DOCKER_STATE=self.state)
        return h.run([sys.executable, "-I", h.CHECK, "--root", self.root, "--no-log", "--docker", self.docker]
                     + list(extra), env=e)

    def test_all_pinned_is_clean(self):
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        for s in SERVICES:
            self.assertIn("images: %s PASS (release.json" % s, r.stdout)

    def test_running_other_image_is_drift(self):
        self.st["containers"]["backend"]["image"] = "sha256:other"
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: backend: running sha256:other", r.stdout)
        self.assertIn("(release.json)", r.stdout)

    def test_pin_not_pulled_is_reported(self):
        del self.st["images"][self.pins["scheduler"]]
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: scheduler: pin %s (release.json) is not present locally" % self.pins["scheduler"],
                      r.stdout)

    def preview(self):
        """All four TRINITY_<SVC>_IMAGE values, as upstream-preview sets them, each present and running."""
        vals = {}
        for svc in SERVICES:
            img = "local/trinity-%s:v1.1.0-rc1-preview.3" % svc
            vals[release()["images"]["services"][svc]["variable"]] = img
            self.st["images"][img] = "sha256:preview-" + svc
            self.st["containers"][svc]["image"] = "sha256:preview-" + svc
        return vals

    def test_pin_mode_is_printed(self):
        r = self.check()
        self.assertIn("images: mode pin", r.stdout)

    def test_override_mode_from_env_file(self):
        vals = self.preview()
        h.spit(self.root + h.TDIR + "/.env", "".join("%s=%s\n" % kv for kv in vals.items()), "a")
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("images: mode override", r.stdout)
        self.assertIn("images: backend PASS (TRINITY_BACKEND_IMAGE", r.stdout)
        # the variable is the pin now: the stock image running is drift
        self.st["containers"]["backend"]["image"] = "sha256:backend"
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: backend: running sha256:backend", r.stdout)

    def test_override_mode_from_process_env(self):
        r = self.check(env=self.preview())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("images: mode override", r.stdout)

    def test_partial_set_is_mixed_never_pass(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_BACKEND_IMAGE=%s\n" % self.pins["backend"], "a")
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("images: mode mixed", r.stdout)
        self.assertIn("ALERT: images: mixed images: TRINITY_FRONTEND_IMAGE, TRINITY_MCP_SERVER_IMAGE, "
                      "TRINITY_SCHEDULER_IMAGE unset", r.stdout)
        self.assertNotIn("PASS", r.stdout.replace("stuck-threshold patch: PASS", ""))

    def test_pin_mode_image_tag_must_match_pinned_version(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=v1.0.5\n", "a")  # last definition wins
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: TRINITY_IMAGE_TAG=v1.0.5 but the pins are for v1.1.0-rc1", r.stdout)
        r = self.check(env={"TRINITY_IMAGE_TAG": "v1.1.0-rc1"})
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_image_tag_ignored_in_override_mode(self):
        vals = self.preview()
        vals["TRINITY_IMAGE_TAG"] = "v1.0.5"
        self.assertEqual(self.check(env=vals).returncode, 0)

    def test_override_mode_prints_the_running_backend_version(self):
        self.st["version"] = "1.0.6"
        r = self.check(env=self.preview())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("images: mode override (backend version 1.0.6, outside the version gate)", r.stdout)
        self.assertNotIn("WARN", r.stdout)

    def test_override_mode_unknown_version_warns_never_passes(self):
        r = self.check(env=self.preview())  # no /app/VERSION in the container
        self.assertIn("images: mode override (backend version unknown, outside the version gate)", r.stdout)
        self.assertIn("WARN: images: backend version unknown (/app/VERSION not readable in the backend container",
                      r.stdout)
        self.assertNotIn("version PASS", r.stdout)
        self.assertNotIn("PASS (backend version", r.stdout)

    def test_pin_mode_tag_without_v_is_the_same_version(self):
        h.spit(self.root + h.TDIR + "/.env", "TRINITY_IMAGE_TAG=1.1.0-rc1\n", "a")
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("TRINITY_IMAGE_TAG=", r.stdout)

    def test_export_lines_are_read(self):
        vals = self.preview()
        h.spit(self.root + h.TDIR + "/.env", "".join("export %s=%s\n" % kv for kv in vals.items()), "a")
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("images: mode override", r.stdout)

    def test_no_container_is_reported(self):
        del self.st["containers"]["mcp-server"]
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: mcp-server: no running container", r.stdout)

    def test_check_only_reads(self):
        self.st["containers"]["frontend"]["image"] = "sha256:other"
        self.check()
        calls = h.slurp(self.state + ".calls").split("\n")
        verbs = {" ".join(c.split()[:2]) for c in calls if c}
        self.assertTrue(verbs <= {"ps -q", "inspect --format", "image inspect"}, verbs)
        # override mode adds one read of the backend's /app/VERSION
        self.check(env=self.preview())
        calls = [c for c in h.slurp(self.state + ".calls").split("\n") if c]
        verbs = {" ".join(c.split()[:2]) for c in calls}
        self.assertTrue(verbs <= {"ps -q", "inspect --format", "image inspect", "exec c-backend"}, verbs)
        self.assertEqual([c for c in calls if c.startswith("exec")], ["exec c-backend cat /app/VERSION"])

    def test_missing_docker_is_an_alert_and_no_images_skips(self):
        r = h.run([sys.executable, "-I", h.CHECK, "--root", self.root, "--no-log", "--docker",
                   os.path.join(self.tmp, "absent")])
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ALERT: images: cannot run", r.stdout)
        r = h.run([sys.executable, "-I", h.CHECK, "--root", self.root, "--no-log", "--no-images", "--docker",
                   os.path.join(self.tmp, "absent")])
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_not_checked_without_compose_override(self):
        root = h.make_root()
        self.addCleanup(shutil.rmtree, root, True)
        self.assertEqual(h.install(root, "--components", "gateway").returncode, 0)
        r = h.run([sys.executable, "-I", h.CHECK, "--root", root, "--no-log", "--docker",
                   os.path.join(self.tmp, "absent")])
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("images:", r.stdout)


if __name__ == "__main__":
    unittest.main()
