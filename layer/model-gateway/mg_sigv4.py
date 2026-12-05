#!/usr/bin/env python3
"""mg_sigv4: AWS Signature Version 4 request signing, standard library only.

Used by the model gateway to sign Bedrock Runtime requests with credentials only the gateway holds. Checked against
AWS's published SigV4 test suite (testdata/sigv4_vectors.json, test_model_gateway.py::SigV4Vectors).

Canonical URI: the path exactly as it is sent on the wire, percent-encoded once more (every byte except unreserved
characters and "/"), which is what AWS expects for every service except S3. A Bedrock model id such as
"us.anthropic.claude-x-v1:0" is sent as ".../model/us.anthropic.claude-x-v1%3A0/invoke" and signed as
".../model/us.anthropic.claude-x-v1%253A0/invoke". Paths are not normalised (no "." or ".." handling): the gateway
only signs paths it built itself.
"""
import hashlib
import hmac
import time
import urllib.parse

ALGORITHM = "AWS4-HMAC-SHA256"
UNRESERVED = "-_.~"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class Credentials:
    """An access key pair, optionally with a session token. repr() never shows the secret."""
    __slots__ = ("access_key", "secret_key", "session_token", "source")

    def __init__(self, access_key, secret_key, session_token=None, source=""):
        self.access_key, self.secret_key, self.session_token, self.source = access_key, secret_key, session_token or None, source

    def __repr__(self):
        return "Credentials(access_key=%s..., source=%r, session_token=%s)" % (
            (self.access_key or "")[:4], self.source, "yes" if self.session_token else "no")


def _hmac(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def signing_key(secret_key, date, region, service):
    k = _hmac(("AWS4" + secret_key).encode("utf-8"), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, "aws4_request")


def canonical_uri(path):
    return urllib.parse.quote(path or "/", safe="/" + UNRESERVED)


def canonical_query(query):
    if not query:
        return ""
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        k = urllib.parse.quote(urllib.parse.unquote(k), safe=UNRESERVED)
        v = urllib.parse.quote(urllib.parse.unquote(v), safe=UNRESERVED)
        pairs.append((k, v))
    return "&".join("%s=%s" % kv for kv in sorted(pairs))


def _trim(value):
    return " ".join(value.strip().split())


def canonical_headers(headers):
    """headers: iterable of (name, value). Returns (canonical header block, signed header list)."""
    merged = {}
    for name, value in headers:
        merged.setdefault(name.strip().lower(), []).append(_trim(value))
    names = sorted(merged)
    block = "".join("%s:%s\n" % (n, ",".join(merged[n])) for n in names)
    return block, ";".join(names)


def canonical_request(method, path, query, headers, payload_hash):
    block, signed = canonical_headers(headers)
    return "\n".join([method.upper(), canonical_uri(path), canonical_query(query), block, signed, payload_hash]), signed


def string_to_sign(amz_date, scope, creq):
    return "\n".join([ALGORITHM, amz_date, scope, hashlib.sha256(creq.encode("utf-8")).hexdigest()])


def amz_now(t=None):
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(time.time() if t is None else t))


def sign(method, path, query, headers, body, creds, region, service, amz_date=None, sign_token=True,
         content_sha256_header=False):
    """Sign one request. headers: list of (name, value) that will be sent (Host must be among them).
    Adds X-Amz-Date (and X-Amz-Security-Token for temporary credentials; X-Amz-Content-Sha256 if asked) and
    returns (new header list including Authorization, details dict for tests: creq, sts, signed_headers)."""
    amz_date = amz_date or amz_now()
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    out = [(k, v) for k, v in headers if k.lower() not in ("authorization", "x-amz-date", "x-amz-security-token",
                                                            "x-amz-content-sha256")]
    out.append(("X-Amz-Date", amz_date))
    if content_sha256_header:
        out.append(("X-Amz-Content-Sha256", payload_hash))
    if creds.session_token and sign_token:
        out.append(("X-Amz-Security-Token", creds.session_token))
    creq, signed = canonical_request(method, path, query, out, payload_hash)
    scope = "%s/%s/%s/aws4_request" % (amz_date[:8], region, service)
    sts = string_to_sign(amz_date, scope, creq)
    sig = hmac.new(signing_key(creds.secret_key, amz_date[:8], region, service), sts.encode("utf-8"),
                   hashlib.sha256).hexdigest()
    out.append(("Authorization", "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        ALGORITHM, creds.access_key, scope, signed, sig)))
    if creds.session_token and not sign_token:
        out.append(("X-Amz-Security-Token", creds.session_token))
    return out, {"creq": creq, "sts": sts, "signed_headers": signed, "signature": sig}
