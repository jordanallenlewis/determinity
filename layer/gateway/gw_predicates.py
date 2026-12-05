"""Pre-act predicates: JSON conditions on a read action's result, evaluated when a write is planned and again
right before it runs. Pure functions, stdlib only.

  "precheck": {"action": "job.get", "params": {"name": "{name}"},
               "predicates": [{"path": "kind", "op": "eq", "value": "Job"},
                              {"path": "metadata.ownerReferences.kind", "op": "contains", "value": "CronJob"},
                              {"path": "status.conditions", "op": "any_item",
                               "where": [{"path": "type", "op": "eq", "value": "Failed"},
                                         {"path": "status", "op": "eq", "value": "True"}]},
                              {"any": [{"path": "status.active", "op": "absent"},
                                       {"path": "status.active", "op": "eq", "value": 0}]}]}

Paths are dotted; a list is walked implicitly (every element), and a number segment picks one element.
Every predicate in the list must hold. Forms: {"all": [...]}, {"any": [...]}, {"not": {...}}, and a leaf
{"path", "op", "value"}. A string value "{param}" is the write's own param (so a check can bind the object the
person approved). Ops:
  exists / absent                        at least one / no non-null value at the path
  eq ne in not_in regex                  every value at the path satisfies it (and there is at least one)
  gt gte lt lte                          numeric comparison, every value (at least one)
  contains                               some value equals "value", or is a list containing it
  older_than_s / newer_than_s            every value is an RFC 3339 time at least / at most N seconds old
  any_item                               some element of the list(s) at the path satisfies every "where" predicate
"""
import re
import time
from datetime import datetime, timezone

OPS = {"exists", "absent", "eq", "ne", "in", "not_in", "regex", "gt", "gte", "lt", "lte", "contains",
       "older_than_s", "newer_than_s", "any_item"}
TEMPLATE_RE = re.compile(r"\{([a-z_][a-z0-9_]*)\}")


class PredicateError(ValueError):
    pass


def resolve(obj, path):
    nodes = [obj]
    for seg in [s for s in str(path).split(".") if s != ""]:
        nxt = []
        for n in nodes:
            stack = [n]
            while stack:
                cur = stack.pop(0)
                if isinstance(cur, list) and not seg.isdigit():
                    stack[0:0] = cur
                elif isinstance(cur, list):
                    k = int(seg)
                    if k < len(cur):
                        nxt.append(cur[k])
                elif isinstance(cur, dict) and seg in cur:
                    nxt.append(cur[seg])
        nodes = nxt
    return [n for n in nodes if n is not None]


def _subst(value, params):
    if isinstance(value, str):
        whole = TEMPLATE_RE.fullmatch(value)
        if whole:
            return params.get(whole.group(1), "")
        return TEMPLATE_RE.sub(lambda m: str(params.get(m.group(1), "")), value)
    if isinstance(value, list):
        return [_subst(v, params) for v in value]
    return value


def _num(v):
    if isinstance(v, bool):
        raise PredicateError("not a number: %r" % v)
    return float(v)


def _age(v, now):
    s = str(v).strip().replace("Z", "+00:00")
    try:
        t = datetime.fromisoformat(s)
    except ValueError:
        raise PredicateError("not an RFC 3339 time: %r" % v)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return now - t.timestamp()


def _same(a, b):
    if isinstance(a, (int, float)) and not isinstance(a, bool) and isinstance(b, str):
        try:
            return float(b) == a
        except ValueError:
            return False
    if isinstance(b, (int, float)) and not isinstance(b, bool) and isinstance(a, str):
        return _same(b, a)
    return a == b


def _leaf(pred, obj, params, now):
    op, path = pred.get("op"), pred.get("path", "")
    vals = resolve(obj, path)
    want = _subst(pred.get("value"), params)
    if op == "exists":
        return bool(vals)
    if op == "absent":
        return not vals
    if op == "any_item":
        items = []
        for v in vals:
            items.extend(v if isinstance(v, list) else [v])
        return any(all(evaluate(w, it, params, now) for w in pred.get("where", [])) for it in items)
    if op == "contains":
        return any(_same(v, want) or (isinstance(v, list) and any(_same(x, want) for x in v)) for v in vals)
    if op in ("ne", "not_in") and not vals:
        return True
    if not vals:
        return False
    try:
        if op == "eq":
            return all(_same(v, want) for v in vals)
        if op == "ne":
            return all(not _same(v, want) for v in vals)
        if op == "in":
            return all(any(_same(v, w) for w in want) for v in vals)
        if op == "not_in":
            return all(not any(_same(v, w) for w in want) for v in vals)
        if op == "regex":
            return all(isinstance(v, (str, int, float)) and re.fullmatch(str(want), str(v)) for v in vals)
        if op in ("gt", "gte", "lt", "lte"):
            w = _num(want)
            cmp = {"gt": lambda a: a > w, "gte": lambda a: a >= w, "lt": lambda a: a < w, "lte": lambda a: a <= w}[op]
            return all(cmp(_num(v)) for v in vals)
        if op == "older_than_s":
            return all(_age(v, now) >= _num(want) for v in vals)
        if op == "newer_than_s":
            return all(_age(v, now) <= _num(want) for v in vals)
    except (PredicateError, ValueError, TypeError):
        return False
    raise PredicateError("unknown op %r" % op)


def evaluate(pred, obj, params=None, now=None):
    params = params or {}
    now = time.time() if now is None else now
    if "all" in pred:
        return all(evaluate(p, obj, params, now) for p in pred["all"])
    if "any" in pred:
        return any(evaluate(p, obj, params, now) for p in pred["any"])
    if "not" in pred:
        return not evaluate(pred["not"], obj, params, now)
    return _leaf(pred, obj, params, now)


def first_failure(preds, obj, params=None, now=None):
    """None if every predicate holds, else a short description of the first one that does not."""
    for p in preds:
        if not evaluate(p, obj, params, now):
            if "path" in p:
                return "%s %s %s" % (p.get("path"), p.get("op"), "" if p.get("value") is None else p.get("value"))
            return "a combined (%s) predicate" % next(iter(p))
    return None


def validate(pred, where="predicate"):
    """Raise ValueError for a malformed predicate (used when the catalogue is loaded)."""
    if not isinstance(pred, dict):
        raise ValueError("%s must be an object" % where)
    for comb in ("all", "any"):
        if comb in pred:
            if not isinstance(pred[comb], list) or not pred[comb]:
                raise ValueError("%s: %s needs a non-empty list" % (where, comb))
            for p in pred[comb]:
                validate(p, where)
            return
    if "not" in pred:
        return validate(pred["not"], where)
    if pred.get("op") not in OPS:
        raise ValueError("%s: op must be one of %s" % (where, ", ".join(sorted(OPS))))
    if not isinstance(pred.get("path"), str):
        raise ValueError("%s: path must be a string" % where)
    if pred["op"] == "regex":
        re.compile(str(pred.get("value")))
    if pred["op"] == "any_item":
        for p in pred.get("where", []):
            validate(p, where)
