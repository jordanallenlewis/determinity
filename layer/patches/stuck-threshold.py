#!/usr/bin/env python3
"""Make Trinity's business health check honour MonitoringConfig.stuck_execution_threshold.

Upstream (src/backend/services/monitoring_service.py) flags an execution as stuck
after a hardcoded 30 minutes and never reads the configured threshold. This script
patches the file in place when the backend container starts.

Rules:
  - whole lines only: every snippet below is matched as complete lines (any leading
    indentation, nothing else on the line), never as a substring;
  - all or nothing: three snippets are replaced, each must occur exactly once,
    otherwise nothing is written;
  - idempotent: when all three patched lines are already there (and none of the
    original lines), it prints "already applied" and exits 0;
  - upstream-preview images already carry the same fix as patch 0010 (its own wording
    of the three places). When all three 0010 forms are there and none of the original
    lines, it prints "already applied (upstream-preview patch 0010)" and exits 0;
  - loud: if the target cannot be read or written, a target line is missing, or the
    result does not compile, it prints one line to stderr and exits 1, so the backend
    does not start on unpatched code;
  - the patched source must compile before it is written.

Environment:
  STUCK_PATCH_TARGET   file to patch (default /app/services/monitoring_service.py)
"""
import os
import re
import sys

TAG = "stuck-threshold patch:"
TARGET = os.environ.get("STUCK_PATCH_TARGET", "/app/services/monitoring_service.py")

# (old, new) line templates. "{ind}" is the indentation of the first line, kept as found.
# Each `old` must occur exactly once in the target, as whole lines.
REPLACEMENTS = [
    # 1. new parameter on the check function (the bare `timeout` line also occurs in
    #    check_network_health, so the closing line is part of the snippet)
    ("{ind}timeout: float = 10.0\n) -> BusinessHealthCheck:",
     "{ind}timeout: float = 10.0,\n{ind}stuck_threshold_s: int = 1800\n) -> BusinessHealthCheck:"),
    # 2. use it instead of the literal 30 minutes
    ("{ind}stuck_threshold = datetime.utcnow() - timedelta(minutes=30)",
     "{ind}stuck_threshold = datetime.utcnow() - timedelta(seconds=stuck_threshold_s)"),
    # 3. pass the configured value at the call site
    ("{ind}check_business_health(agent_name, config.http_timeout)",
     "{ind}check_business_health(agent_name, config.http_timeout, "
     "stuck_threshold_s=config.stuck_execution_threshold)"),
]


def whole_lines(template):
    """Compile a line template into a regex that matches it as complete lines only."""
    parts = template.split("{ind}")
    rx = "(?P<ind>[ \t]*)" + re.escape(parts[1])
    for p in parts[2:]:
        rx += "(?P=ind)" + re.escape(p)
    return re.compile("^" + rx + "$", re.M)


# The same three places as upstream-preview/patches/0010-s1-stuck-threshold.patch writes them.
PREVIEW_0010 = [
    "{ind}timeout: float = 10.0,\n{ind}stuck_threshold_s: int = 1800,\n) -> BusinessHealthCheck:",
    "{ind}stuck_threshold = datetime.utcnow() - timedelta(seconds=stuck_threshold_s)",
    "{ind}check_business_health(\n{ind}    agent_name, config.http_timeout, config.stuck_execution_threshold\n{ind})",
]

OLD = [whole_lines(old) for old, _ in REPLACEMENTS]
NEW = [whole_lines(new) for _, new in REPLACEMENTS]
P0010 = [whole_lines(t) for t in PREVIEW_0010]


def fail(msg):
    print("%s %s" % (TAG, msg), file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) > 1:
        print(__doc__)
        return 0
    try:
        with open(TARGET, encoding="utf-8") as fh:
            src = fh.read()
    except OSError as exc:
        return fail("cannot read %s: %s; NOT applied" % (TARGET, exc))
    new_counts = [len(p.findall(src)) for p in NEW]
    old_counts = [len(p.findall(src)) for p in OLD]
    if new_counts == [1, 1, 1] and old_counts == [0, 0, 0]:
        print("%s already applied" % TAG)
        return 0
    if [len(p.findall(src)) for p in P0010] == [1, 1, 1] and old_counts == [0, 0, 0]:
        print("%s already applied (upstream-preview patch 0010)" % TAG)
        return 0
    bad = [REPLACEMENTS[i][0].split("\n")[0].replace("{ind}", "")
           for i, n in enumerate(old_counts) if n != 1]
    if bad:
        return fail("target line missing, NOT applied (no single whole-line match for: %r); "
                    "check whether upstream fixed it and remove this patch" % bad[0])
    for pat, (_, new) in zip(OLD, REPLACEMENTS):
        src = pat.sub(lambda m: new.replace("{ind}", m.group("ind")), src, count=1)
    try:
        compile(src, TARGET, "exec")
    except SyntaxError as exc:
        return fail("patched source does not compile (%s), NOT applied" % exc)
    try:
        with open(TARGET, "w", encoding="utf-8") as fh:
            fh.write(src)
    except OSError as exc:
        return fail("cannot write %s: %s; NOT applied" % (TARGET, exc))
    print("%s applied" % TAG)
    return 0


if __name__ == "__main__":
    sys.exit(main())
