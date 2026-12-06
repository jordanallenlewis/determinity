import hashlib
import os
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL = os.path.join(REPO, "install.sh")
CHECK = os.path.join(REPO, "determinity-addon-check")
TDIR = "/srv/trinity"
NO_UI_MARK = "gateway,caddy,firewall-file,ops,stuck-patch,compose-override"


def run(args, **kw):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)


def install(root, *extra):
    return run(["bash", INSTALL, "--root", root, "--trinity-dir", TDIR] + list(extra))


def check(root, *extra, images=False):
    """Run the drift check. The image pin check needs docker, so it is off unless images=True."""
    return run([sys.executable, "-I", CHECK, "--root", root] + ([] if images else ["--no-images"]) + list(extra))


def make_root(tag="v1.1.0-rc1"):
    """A temp root holding a fake stock Trinity dir."""
    root = tempfile.mkdtemp(prefix="determinity-test-")
    d = root + TDIR
    os.makedirs(d)
    with open(d + "/docker-compose.hosted.yml", "w") as fh:
        fh.write("services: {}\n")
    if tag is not None:
        with open(d + "/.env", "w") as fh:
            fh.write("SECRET_KEY=x\nTRINITY_IMAGE_TAG=%s\n" % tag)
    return root


def snapshot(root):
    """{relative path: sha256 or 'dir'} for everything under root."""
    out = {}
    for base, dirs, files in os.walk(root):
        for n in dirs:
            out[os.path.relpath(os.path.join(base, n), root)] = "dir"
        for n in files:
            p = os.path.join(base, n)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = hashlib.sha256(fh.read()).hexdigest()
    return out


def actions(output):
    """Count the action words at the start of each plan line."""
    acts = {}
    for line in output.splitlines():
        w = line.split(None, 1)[0] if line.strip() else ""
        if w in ("new", "replace", "same", "keep"):
            acts[w] = acts.get(w, 0) + 1
    return acts


def slurp(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def spit(path, data, mode="w"):
    with open(path, mode) as fh:
        fh.write(data)
