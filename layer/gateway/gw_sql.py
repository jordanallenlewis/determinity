"""SQL statement policy for gateway params that carry SQL. Pure functions, stdlib only.

Use it on a param: "sql": {"pattern": "(?s).{1,20000}", "validate": {"sql": {"relations": ["sys.jobs", "information_schema.*"]}}}

Rules (each has a test in test_gw_policy.py):
  Q1  exactly one statement; a ';' is allowed only at the very end
  Q2  the statement starts with SELECT or WITH
  Q3  no forbidden keyword outside a string literal (DML, DDL, GRANT, SET, CALL, COPY, EXPLAIN, SHOW, TABLE, ...)
  Q4  every relation after FROM, JOIN or a comma in a FROM list matches the "relations" allowlist
      ("schema.table", "schema.*" for every table of a schema, matched case-insensitively part by part), is a
      parenthesised subquery checked the same way, or is an unqualified name a WITH clause in the statement defines
      (unless "allow_cte": false). A function call in FROM position (table functions, UNNEST, ...) is refused.
  Q5  quoting is resolved before comparing ("sys"."jobs" is sys.jobs; "sys.jobs" is ONE identifier and does not
      match); comments are removed; an unterminated quote or comment, or unbalanced parentheses, is refused
  Q6  macros (only with "macros": true): {{since:<n><m|h|d>}} becomes the epoch-millisecond literal of now minus that
      span (at most 31 days); any other {{...}} is refused. Expansion happens BEFORE the checks above.
Other policy keys: "max_length" (default 20000), "extra_forbidden" (more keywords to refuse).
"""
import re
import time

FORBIDDEN = frozenset({
    "INSERT", "UPDATE", "DELETE", "MERGE", "UPSERT", "REPLACE", "TRUNCATE", "CREATE", "ALTER", "DROP", "RENAME",
    "GRANT", "REVOKE", "REFRESH", "OPTIMIZE", "VACUUM", "COPY", "ROLLBACK", "COMMIT", "BEGIN", "SET", "RESET", "USE",
    "CALL", "EXECUTE", "EXEC", "EXPLAIN", "SHOW", "DESCRIBE", "ANALYZE", "FORGET", "TABLE", "EXTERNAL_QUERY", "INTO",
    "LOAD", "UNLOAD", "ATTACH", "DETACH", "PRAGMA", "DECLARE", "PREPARE", "DEALLOCATE", "LOCK", "UNLOCK", "KILL",
    "LATERAL", "OUTFILE", "DUMPFILE",
})
FROM_IN_FUNCTION = frozenset({"EXTRACT", "TRIM", "SUBSTRING", "OVERLAY", "POSITION", "DATE_PART"})
CLAUSE_END = frozenset({"WHERE", "GROUP", "HAVING", "ORDER", "LIMIT", "OFFSET", "FETCH", "UNION", "INTERSECT",
                        "EXCEPT", "MINUS", "QUALIFY", "WINDOW", "SELECT"})
JOIN_NOISE = frozenset({"ON", "USING", "AS", "NATURAL", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS"})
MACRO_RE = re.compile(r"\{\{\s*since\s*:\s*(\d{1,4})\s*([mhd])\s*\}\}")
MAX_SINCE_S = 31 * 86400


class SqlPolicyError(ValueError):
    pass


def expand_macros(sql, now=None):
    now = time.time() if now is None else now

    def sub(m):
        span = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
        if span > MAX_SINCE_S:
            raise SqlPolicyError("Q6: {{since:...}} may reach back at most 31 days")
        return str(int((now - span) * 1000))
    out = MACRO_RE.sub(sub, sql)
    if "{{" in out or "}}" in out:
        raise SqlPolicyError("Q6: unknown macro; only {{since:<n><m|h|d>}} is expanded")
    return out


def tokenize(sql):
    """[(kind, text)] with kind in word (upper-cased), qident (unquoted content), string, num, punct."""
    toks, i, n = [], 0, len(sql)
    while i < n:
        c = sql[i]
        if c.isspace():
            i += 1
        elif sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            if j < 0:
                raise SqlPolicyError("Q5: unterminated /* comment")
            i = j + 2
        elif c in "'\"`":
            close = c  # no backslash escapes and no [bracket] identifiers: where dialects differ, see MORE as SQL
            j, buf = i + 1, []
            while True:
                if j >= n:
                    raise SqlPolicyError("Q5: unterminated %s" % ("string literal" if c == "'" else "quoted identifier"))
                if sql[j] == close:
                    if j + 1 < n and sql[j + 1] == close:
                        buf.append(close)
                        j += 2
                        continue
                    break
                buf.append(sql[j])
                j += 1
            if "\\" in buf:  # a dialect that escapes with a backslash would end the literal elsewhere
                raise SqlPolicyError("Q5: a backslash inside a quoted string or identifier is not allowed")
            toks.append(("string" if c == "'" else "qident", "".join(buf)))
            i = j + 1
        elif c.isalpha() or c == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] in "_$"):
                j += 1
            toks.append(("word", sql[i:j].upper()))
            i = j
        elif c.isdigit():
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "."):
                j += 1
            toks.append(("num", sql[i:j]))
            i = j
        else:
            toks.append(("punct", c))
            i += 1
    return toks


def _ident(t):
    return t is not None and t[0] in ("word", "qident")


def _parse_allow(relations):
    out = []
    for r in relations:
        parts = [p.lower() for p in str(r).split(".")]
        if not parts or any(not p for p in parts):
            raise SqlPolicyError("bad relation allowlist entry %r" % r)
        out.append(parts)
    return out


def _allowed(name, allow):
    low = [p.lower() for p in name]
    for parts in allow:
        if parts[-1] == "*" and len(low) == len(parts) and low[:-1] == parts[:-1]:
            return True
        if low == parts:
            return True
    return False


def _cte_names(toks):
    names = set()
    for k in range(len(toks) - 2):
        prev = toks[k - 1] if k > 0 else None
        if prev in (("word", "WITH"), ("word", "RECURSIVE"), ("punct", ",")) and _ident(toks[k]):
            j = k + 1
            if toks[j] == ("punct", "("):  # name (col, col) AS (
                depth = 0
                while j < len(toks):
                    depth += {"(": 1, ")": -1}.get(toks[j][1], 0) if toks[j][0] == "punct" else 0
                    j += 1
                    if depth == 0:
                        break
            if j + 1 < len(toks) and toks[j] == ("word", "AS") and toks[j + 1] == ("punct", "("):
                names.add(toks[k][1].lower())
    return names


def relations(sql):
    """Every relation name (tuple of parts) the statement reads, in order; raises on a FROM-position function."""
    toks = tokenize(sql)
    out = []
    depth, in_from, fn_depth = 0, {}, set()
    i, expect = 0, False
    while i < len(toks):
        kind, text = toks[i]
        if expect:
            expect = False
            if (kind, text) == ("punct", "("):
                nxt = toks[i + 1] if i + 1 < len(toks) else None
                if nxt not in (("word", "SELECT"), ("word", "WITH")):
                    raise SqlPolicyError("Q4: only a subquery may appear in parentheses after FROM or JOIN")
                continue  # the '(' is handled below as a normal paren
            if not _ident((kind, text)):
                raise SqlPolicyError("Q4: expected a relation name after FROM/JOIN, found %r" % text)
            name, j = [text], i + 1
            while j + 1 < len(toks) and toks[j] == ("punct", ".") and _ident(toks[j + 1]):
                name.append(toks[j + 1][1])
                j += 2
            if j < len(toks) and toks[j] == ("punct", "("):
                raise SqlPolicyError("Q4: a function in FROM position (%s) is not allowed" % ".".join(name))
            out.append(tuple(name))
            i = j
            continue
        if kind == "punct" and text == "(":
            prev = toks[i - 1] if i > 0 else None
            depth += 1
            if prev is not None and prev[0] == "word" and prev[1] in FROM_IN_FUNCTION:
                fn_depth.add(depth)
        elif kind == "punct" and text == ")":
            in_from.pop(depth, None)
            fn_depth.discard(depth)
            depth -= 1
            if depth < 0:
                raise SqlPolicyError("Q5: unbalanced parentheses")
        elif kind == "word" and text == "FROM" and depth not in fn_depth:
            in_from[depth] = True
            expect = True
        elif kind == "word" and text == "JOIN":
            in_from[depth] = True
            expect = True
        elif kind == "punct" and text == "," and in_from.get(depth):
            expect = True
        elif kind == "word" and text in CLAUSE_END:
            in_from.pop(depth, None)
        i += 1
    if depth != 0:
        raise SqlPolicyError("Q5: unbalanced parentheses")
    if expect:
        raise SqlPolicyError("Q4: FROM/JOIN without a relation")
    return out


def check(sql, policy):
    """Return the SQL to send (macros expanded) or raise SqlPolicyError naming the rule."""
    policy = policy or {}
    if not isinstance(sql, str):
        raise SqlPolicyError("Q1: SQL must be a string")
    if len(sql) > int(policy.get("max_length", 20000)):
        raise SqlPolicyError("Q1: SQL longer than %d characters" % int(policy.get("max_length", 20000)))
    if policy.get("macros"):
        sql = expand_macros(sql)
    elif "{{" in sql:
        raise SqlPolicyError("Q6: macros are off for this action")
    toks = tokenize(sql)
    if not toks:
        raise SqlPolicyError("Q2: empty statement")
    semis = [k for k, t in enumerate(toks) if t == ("punct", ";")]
    if semis and semis != [len(toks) - 1]:
        raise SqlPolicyError("Q1: exactly one statement; ';' only at the very end")
    if toks[0] not in (("word", "SELECT"), ("word", "WITH")):
        raise SqlPolicyError("Q2: the statement must start with SELECT or WITH")
    forbidden = FORBIDDEN | {str(w).upper() for w in policy.get("extra_forbidden", [])}
    for kind, text in toks:
        if kind == "word" and text in forbidden:
            raise SqlPolicyError("Q3: %s is not allowed" % text)
    allow = _parse_allow(policy.get("relations", []))
    ctes = _cte_names(toks) if policy.get("allow_cte", True) else set()
    for name in relations(sql):
        if len(name) == 1 and name[0].lower() in ctes:
            continue
        if not _allowed(name, allow):
            raise SqlPolicyError("Q4: relation %s is not on this action's allowlist" % ".".join(name))
    return sql
