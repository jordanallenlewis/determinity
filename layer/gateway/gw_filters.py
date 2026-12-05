"""Response filters for gateway actions: redaction of credential-shaped values, JSON field drop and keep
lists, and size caps. Pure functions, stdlib only.

An action's "response" object (all keys optional):

  redact       true (default): mask credential-shaped values. JSON: the value of any key whose name is
               credential-like (password, secret, token, api_key, authorization, cookie, private_key, ...),
               whatever its type. Everywhere (JSON strings and plain text): bearer tokens, JWTs, PEM private
               keys, well-known token prefixes, "password: x" / "token=x" pairs, user:pass@ in URLs, and every
               credential value the gateway itself holds for the action (an upstream echoing the credential back).
  drop_fields  list of dotted paths removed from a JSON body. "*" matches any key; lists are walked implicitly,
               so "items.spec.containers.env" reaches every container of every item.
  keep_fields  list of dotted paths: if set, only these survive (a projection the gateway chooses, never the agent).
  max_bytes    the filtered body may not exceed this many bytes; JSON over the cap is refused, text is cut
               with a marker.
  allow_binary false (default): a body that is not UTF-8 text is refused, because it cannot be redacted.
"""
import json
import re

MASK = "[redacted]"
# key names, after camelCase -> snake_case and lower-casing
SECRET_KEY_RE = re.compile(
    r"^(?:.*[_.-])?(?:password|passwd|pwd|passphrase|secret|secrets|client_secret|secret_key|token|access_token|"
    r"refresh_token|id_token|auth_token|bearer|api_key|apikey|private_key|authorization|proxy_authorization|cookie|"
    r"set_cookie|credential|credentials|session_id|sessionid|access_key|access_key_id|secret_access_key|"
    r"client_key_data|client_certificate_data|signature|webhook_url|connection_string|dsn)$")


def _keep_prefix(m):
    return m.group(1) + MASK


VALUE_RULES = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"), lambda m: MASK),
    (re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}"), _keep_prefix),
    (re.compile(r"(?i)(\bbasic\s+)[A-Za-z0-9+/=]{8,}"), _keep_prefix),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}"), lambda m: MASK),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|"
                r"gl(?:rt|dt|ft|cbt|ptt|soat)-[A-Za-z0-9_-]{16,}|xox[abposr]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
                r"sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|ATATT[A-Za-z0-9_=-]{20,}|dapi[0-9a-f]{32})\b"), lambda m: MASK),
    (re.compile(r"(?i)(\b(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|token|api[_-]?key|access[_-]?key)"
                r"\b[\"']?\s*[:=]\s*)(?!\[redacted\])(\"[^\"\n]*\"|'[^'\n]*'|[^\s,;}]+)"), _keep_prefix),
    (re.compile(r"(?i)(\bidentified\s+by\s+|\bset\s+password\s*(?:=|to)?\s*)('[^']*'|\"[^\"]*\"|\S+)"), _keep_prefix),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+(?=@)"), _keep_prefix),
]


_CRED_WORD = r"(?:PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?|(?<![A-Za-z])PAT(?![A-Za-z]))"
CRED_NAME_RE = re.compile(r"(?i)^[A-Za-z0-9_.-]*" + _CRED_WORD + r"[A-Za-z0-9_.-]*$")
_KEEP_VALUE = re.compile(r"^(?:true|false|null|-?\d+(?:\.\d+)?|\[redacted\])$", re.I)


def _mask_named(m):
    val = m.group(2)
    bare = val.strip("\"'")
    if _KEEP_VALUE.match(bare) or bare == "":
        return m.group(0)
    return m.group(1) + (val[0] + MASK + val[0] if val[:1] in ("'", '"') else MASK)


# Name/value pairs whose NAME is credential-shaped (environment variables in Kubernetes JSON, YAML and describe
# output), and KEY: value pairs where the credential word sits inside a longer key (DB_PASSWORD: x).
NAMED_RULES = [
    (re.compile(r"(?i)(\"name\"\s*:\s*\"[^\"\n]*" + _CRED_WORD + r"[^\"\n]*\"\s*,\s*\"value\"\s*:\s*)(\"[^\"\n]*\")"), _mask_named),
    (re.compile(r"(?im)(-\s+name:\s*[\"']?[A-Za-z0-9_.-]*" + _CRED_WORD + r"[A-Za-z0-9_.-]*[\"']?\s*\n\s+value:\s*)(\"[^\"\n]*\"|'[^'\n]*'|[^\n]+)"), _mask_named),
    (re.compile(r"(?i)(\b[A-Za-z0-9_.-]*" + _CRED_WORD + r"[A-Za-z0-9_.-]*[\"']?[ \t]*[:=][ \t]*)(\[redacted\]|\"[^\"\n]*\"|'[^'\n]*'|[^\s,;}\]]+)"), _mask_named),
]


class FilterError(Exception):
    pass


def _snake(key):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key)).lower().replace("-", "_")


def secret_key(key):
    return bool(SECRET_KEY_RE.match(_snake(key)))


def literals_from(values):
    """Strings to mask wherever they appear: each credential value and, for multi-line credential files
    (a kubeconfig), every whitespace-separated piece of 16 characters or more."""
    out = set()
    for v in values:
        v = (v or "").strip()
        if len(v) >= 6:
            out.add(v)
        for piece in re.split(r"[\s\"']+", v):
            if len(piece) >= 16:
                out.add(piece)
    return sorted(out, key=len, reverse=True)


def redact_text(text, literals=()):
    for lit in literals:
        if lit and lit in text:
            text = text.replace(lit, MASK)
    for rx, fn in VALUE_RULES:
        text = rx.sub(fn, text)
    for rx, fn in NAMED_RULES:
        text = rx.sub(fn, text)
    return text


def redact_json(obj, literals=()):
    if isinstance(obj, dict):
        named = isinstance(obj.get("name"), str) and CRED_NAME_RE.match(obj["name"])  # {"name": "DB_PASSWORD", "value": ...}
        return {k: (MASK if (secret_key(k) or (named and k == "value")) and v not in (None, "", [], {}) else redact_json(v, literals))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(v, literals) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj, literals)
    return obj


def _split(path):
    return [p for p in str(path).split(".") if p != ""]


def drop_path(obj, parts):
    if isinstance(obj, list):
        for v in obj:
            drop_path(v, parts)
        return
    if not isinstance(obj, dict) or not parts:
        return
    head, rest = parts[0], parts[1:]
    keys = list(obj) if head == "*" else ([head] if head in obj else [])
    for k in keys:
        if rest:
            drop_path(obj[k], rest)
        else:
            del obj[k]


def keep_paths(obj, paths):
    """A new value holding only the given paths (lists walked implicitly)."""
    def pick(node, parts):
        if not parts:
            return True, node
        if isinstance(node, list):
            got = [pick(v, parts) for v in node]
            return True, [v for ok, v in got if ok]
        if not isinstance(node, dict):
            return False, None
        head, rest = parts[0], parts[1:]
        out = {}
        for k in (list(node) if head == "*" else [head]):
            if k in node:
                ok, v = pick(node[k], rest)
                if ok:
                    out[k] = v
        return (bool(out), out)

    def merge(a, b):
        if isinstance(a, dict) and isinstance(b, dict):
            m = dict(a)
            for k, v in b.items():
                m[k] = merge(m[k], v) if k in m else v
            return m
        if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            return [merge(x, y) for x, y in zip(a, b)]
        return b

    result = None
    for p in paths:
        ok, v = pick(obj, _split(p))
        if ok:
            result = v if result is None else merge(result, v)
    if result is None:
        return {} if isinstance(obj, dict) else []
    return result


def filter_json(obj, spec, literals=()):
    spec = spec or {}
    if spec.get("keep_fields"):
        obj = keep_paths(obj, spec["keep_fields"])
    else:
        obj = json.loads(json.dumps(obj))  # a private copy to edit
    for p in spec.get("drop_fields", []):
        drop_path(obj, _split(p))
    if spec.get("redact", True):
        obj = redact_json(obj, literals)
    return obj


def filter_text(text, spec, literals=()):
    spec = spec or {}
    if spec.get("redact", True):
        text = redact_text(text, literals)
    return text


def looks_json(ctype, data):
    head = data.lstrip()[:1]
    return "json" in (ctype or "").lower() or head in (b"{", b"[")


def filter_body(data, ctype, spec, literals=()):
    """Filter an upstream body. Returns (bytes, content_type). Raises FilterError when it must be refused."""
    spec = spec or {}
    cap = spec.get("max_bytes")
    if looks_json(ctype, data):
        try:
            obj = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            obj = None
        if obj is not None:
            out = json.dumps(filter_json(obj, spec, literals)).encode()
            if cap and len(out) > cap:
                raise FilterError("filtered response is %d bytes, over this action's cap of %d" % (len(out), cap))
            return out, "application/json"
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        if not spec.get("allow_binary"):
            raise FilterError("upstream answered with a body that is not UTF-8 text; it cannot be redacted")
        if cap and len(data) > cap:
            raise FilterError("response is %d bytes, over this action's cap of %d" % (len(data), cap))
        return data, ctype
    out = filter_text(text, spec, literals).encode()
    if cap and len(out) > cap:
        out = out[:cap] + b"\n...[truncated by the gateway]"
    return out, ctype or "text/plain"
