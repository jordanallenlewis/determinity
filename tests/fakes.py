"""Fake docker / systemctl / nft / determinity-firewall executables for the live-check and panic tests.
Behaviour is driven by FAKE_* environment variables; every call is appended to $FAKE_LOG."""
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOCKER = r'''#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
case "$1" in
  ps) [ "${FAKE_PS_RC:-0}" = 0 ] || { echo "Cannot connect to the Docker daemon"; exit 1; }
      for n in ${FAKE_AGENTS:-}; do echo "$n"; done; exit 0 ;;
  exec) shift; name=$1; shift
      case "$*" in
        "id -u") case " ${FAKE_ROOT_AGENTS:-} " in *" $name "*) echo 0;; *) echo 1000;; esac; exit 0 ;;
        "sudo -n true") case " ${FAKE_SUDO_AGENTS:-} " in *" $name "*) exit 0;; *) echo "sudo: not found"; exit 127;; esac ;;
      esac; exit 1 ;;
  run) case "$*" in *" -x "*) exit ${FAKE_CANARY_PROXY_RC:-56};; *) exit ${FAKE_CANARY_DIRECT_RC:-28};; esac ;;
esac
exit 1
'''

SYSTEMCTL = r'''#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
case "$*" in
  *LastTriggerUSec*) case " ${FAKE_NEVER:-} " in *" $2 "*) echo "n/a";; *) echo "@${FAKE_TRIGGER:-0}";; esac ;;
  *Result*) echo "${FAKE_RESULT:-success}" ;;
esac
exit 0
'''

NFT = r'''#!/bin/sh
echo "nft $*" >> "$FAKE_LOG"
exit ${FAKE_V1_RC:-1}
'''

FIREWALL = r'''#!/bin/sh
echo "determinity-firewall $*" >> "$FAKE_LOG"
case "$1" in
  status) if [ -n "${FAKE_FW_JSON:-}" ]; then echo "$FAKE_FW_JSON"; else echo '{"backend": "nft", "loaded": true, "panic": false}'; fi
          exit ${FAKE_FW_RC:-0} ;;
  panic|unpanic) echo "determinity-firewall: $1 done"; exit ${FAKE_FW_RC:-0} ;;
esac
exit 2
'''


def put_exec(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, 0o755)


def make_bin(d):
    for name, text in (("docker", DOCKER), ("systemctl", SYSTEMCTL), ("nft", NFT)):
        put_exec(os.path.join(d, name), text)
    return d


class Http:
    """A local HTTP server: GET /healthz, POST /api/ops/emergency-stop. Records requests."""

    def __init__(self, health=200, stop_status=200, stop_body=None):
        self.requests = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                outer.requests.append(("GET", self.path, dict(self.headers)))
                self._send(health, {"ok": True} if health == 200 else {"error": "x"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                outer.requests.append(("POST", self.path, dict(self.headers)))
                self._send(stop_status, stop_body if stop_body is not None else
                           {"schedules_paused": 3, "agents_stopped": 2, "errors": []})

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
