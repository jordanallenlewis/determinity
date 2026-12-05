#!/usr/bin/env python3
"""Packaging of the model gateway: the image and compose file keep it non-root, read-only, with the AWS credential
in a volume only it can read and the host kill-switch directory mounted; the example config has placeholders only.
Run: python3 test_model_gateway_package.py"""
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def slurp(name):
    with open(os.path.join(HERE, name)) as fh:
        return fh.read()


class Image(unittest.TestCase):
    def test_dockerfile(self):
        d = slurp("Dockerfile")
        self.assertRegex(d, r"(?m)^USER 10001:10001$")
        self.assertNotRegex(d, r"(?m)^USER (root|0)")
        self.assertIn('ENTRYPOINT ["python3", "-I", "/opt/determinity/model-gateway/model_gateway.py"]', d)
        for needle in ("MODEL_GATEWAY_STRICT_CREDS=1", "MODEL_GATEWAY_AUDIT=/var/lib/determinity/model-gateway/audit.jsonl",
                       "MODEL_GATEWAY_CREDS=/run/determinity-creds", "HEALTHCHECK"):
            self.assertIn(needle, d)
        for src in re.findall(r"(layer/model-gateway/[\w.]+|lib/audit\.py)", d):
            self.assertTrue(os.path.exists(os.path.join(REPO, src)), src)
        for mod in ("model_gateway.py", "mg_sigv4.py", "mg_eventstream.py"):
            self.assertIn("layer/model-gateway/" + mod, d)

    def test_compose(self):
        c = slurp("docker-compose.model-gateway.yml")
        for needle in ('user: "10001:10001"', "read_only: true", "cap_drop: [ALL]", '"no-new-privileges:true"',
                       "determinity-model-gateway-creds:/run/determinity-creds:ro", "./etc:/etc/determinity/model-gateway:ro",
                       "MODEL_GATEWAY_DISABLE: /run/determinity-switch/model-gateway.disable",
                       "/etc/determinity}:/run/determinity-switch:ro", "172.28.255.251"):
            self.assertIn(needle, c)
        self.assertNotIn("privileged", c)
        self.assertNotIn("docker.sock", c)
        self.assertNotRegex(c, r"AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_BEARER_TOKEN_BEDROCK")

    def test_examples_hold_placeholders_only(self):
        cfg = json.loads(slurp("config.example.json"))
        for v in cfg["models"].values():
            if v.startswith("arn:"):
                self.assertIn(":111122223333:", v)   # the AWS documentation example account
        text = slurp("config.example.json") + slurp("tokens.example") + slurp("README.md")
        self.assertNotRegex(text, r"AKIA[0-9A-Z]{16}")
        self.assertNotRegex(text, r"\b10\.\d+\.\d+\.\d+|192\.168\.")

    def test_panic_knows_the_kill_switch(self):
        with open(os.path.join(REPO, "bin", "determinity-panic")) as fh:
            self.assertIn('"model-gateway"', fh.read())


if __name__ == "__main__":
    unittest.main()
