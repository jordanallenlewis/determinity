"""ui-mark: the installer places it (default on, uninstall removes it) and the drift check proves it is served."""
import http.server
import os
import re
import shutil
import threading
import unittest

import helpers as h

MARK = os.path.join(h.REPO, "layer", "ui-mark")
CONF = h.TDIR + "/ui-mark/determinity-mark.conf"
CSS = h.TDIR + "/ui-mark/determinity-mark.css"
OVERRIDE = h.TDIR + "/docker-compose.determinity-ui-mark.yml"


def href():
    return re.search(r'href="(/determinity-mark\.css\?v=[^"]+)"', h.slurp(os.path.join(MARK, "determinity-mark.conf"))).group(1)


class Static(unittest.TestCase):
    def test_conf_links_the_stylesheet_with_a_version(self):
        self.assertTrue(href().startswith("/determinity-mark.css?v="))

    def test_no_external_requests_in_stylesheet(self):
        css = h.slurp(os.path.join(MARK, "determinity-mark.css"))
        self.assertNotRegex(css, r"(?i)@import")
        for u in re.findall(r"(?i)url\(\s*['\"]?([^'\")]{0,12})", css):
            self.assertTrue(u.lower().startswith("data:"), "url(%s...) is not inline" % u)
        bare = re.sub(r"xmlns(:\w+)?=['\"][^'\"]*['\"]", "", css)  # SVG namespace names are not fetched
        self.assertNotRegex(bare, r"(?i)(https?:)?//[a-z0-9]")

    def test_override_mounts_only_into_frontend_read_only(self):
        y = h.slurp(os.path.join(MARK, "docker-compose.determinity-ui-mark.yml"))
        self.assertEqual(re.findall(r"^  (\w[\w-]*):", y, re.M), ["frontend"])
        mounts = re.findall(r"^\s+- (\S+)$", y, re.M)
        self.assertEqual(len(mounts), 2)
        for m in mounts:
            self.assertTrue(m.endswith(":ro"), m)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_default_on_and_uninstall_removes(self):
        r = h.install(self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        for p in (CONF, CSS, OVERRIDE):
            self.assertTrue(os.path.isfile(self.root + p), p)
        u = h.run(["bash", h.INSTALL, "--root", self.root, "--uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout)
        for p in (CONF, CSS, OVERRIDE):
            self.assertFalse(os.path.exists(self.root + p), p)

    def test_opt_out(self):
        r = h.install(self.root, "--components", h.NO_UI_MARK)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertFalse(os.path.exists(self.root + OVERRIDE))


class Handler(http.server.BaseHTTPRequestHandler):
    page = b""
    css = b""
    css_status = 200

    def do_GET(self):
        if self.path == "/":
            code, body, ctype = 200, self.page, "text/html"
        elif self.path.startswith("/determinity-mark.css"):
            code, body, ctype = self.css_status, self.css, "text/css"
        else:
            code, body, ctype = 404, b"", "text/plain"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.root = h.make_root()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.assertEqual(h.install(self.root).returncode, 0)
        self.H = type("H", (Handler,), {})
        self.H.css = h.slurp(self.root + CSS, "rb")
        self.H.page = ('<html><head><link rel="stylesheet" href="%s"></head><body></body></html>' % href()).encode()
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), self.H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = "http://127.0.0.1:%d/" % self.srv.server_port

    def check(self, *extra):
        return h.check(self.root, "--no-log", "--ui-url", self.url, *extra)

    def test_pass(self):
        r = self.check()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ui-mark: PASS", r.stdout)

    def test_not_served(self):
        self.H.page = b"<html><head></head><body></body></html>"
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ui-mark: not served", r.stdout)

    def test_old_version_link_is_not_a_pass(self):
        self.H.page = b'<html><head><link rel="stylesheet" href="/determinity-mark.css?v=0.0.1"></head></html>'
        self.assertEqual(self.check().returncode, 1)

    def test_stylesheet_differs(self):
        self.H.css = b"/* old */"
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("differs", r.stdout)

    def test_stylesheet_missing(self):
        self.H.css_status = 404
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("stylesheet not readable", r.stdout)

    def test_ui_down(self):
        self.srv.shutdown()
        self.srv.server_close()
        r = self.check()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("UI not readable", r.stdout)

    def test_url_from_env(self):
        h.spit(self.root + h.TDIR + "/.env", "FRONTEND_BIND_ADDRESS=127.0.0.1\nFRONTEND_PORT=%d\n" % self.srv.server_port, "a")
        r = h.check(self.root, "--no-log")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("ui-mark: PASS", r.stdout)

    def test_no_ui_skips(self):
        r = h.check(self.root, "--no-log", "--no-ui")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("ui-mark", r.stdout)

    def test_not_installed_no_ui_line(self):
        root = h.make_root()
        self.addCleanup(shutil.rmtree, root, True)
        h.install(root, "--components", h.NO_UI_MARK)
        r = h.check(root, "--no-log")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("ui-mark", r.stdout)


if __name__ == "__main__":
    unittest.main()
