# Changelog

Releases are tagged `vX.Y.Z` on `main` and published as GitHub releases; `release.json` carries the version and
the Trinity version it was tested against.

## 0.4.0 (2026-12-07)

Attestation reports say what is missing and why, without weakening any check. The panel shows what really runs.

### Attestation (`bin/determinity-attest`)

- New status **gap**: a control whose component the operator declares not installed on this host
  (`not_installed` in the config: `gateway`, `model-gateway`, `egress-proxy`, `firewall`). A failing probe of
  that component is reported as a gap with the reason. Gaps still fail the run (result `FAIL`, exit 1, audit
  decision `fail`), are counted apart (`N pass, N fail, N gap, N skip`) and summarised once per component in the
  table, the Markdown report (`Not installed on this host`), the JSON report (`gaps`) and the notify summary,
  with what installing it needs and whether that needs root. `--list-components` prints them. A probe of such a
  component that holds still passes; no other probe can become a gap.
- C6 `agent.egress-proxy` / `agent.egress-allowed`: with no proxy configured (empty `egress.proxy_url` and no
  `https_proxy`/`HTTPS_PROXY`/`ALL_PROXY` in the agent), the probe now says "no proxy configured" and makes the
  request explicitly direct. It no longer claims a request went "through the agent's HTTPS_PROXY" when that
  variable was empty. With a proxy, the evidence names it (host:port and the variable, never its credentials).
- C3 `agent.credentials`: one finding per credential (a variable, or a file for what is not tied to a name) with
  every matching classifier in `kinds`; a secret in a `.env` line is attributed to its variable. Credentials the
  platform injects into every agent (`credentials.by_design`, default `CLAUDE_CODE_OAUTH_TOKEN` and
  `ANTHROPIC_API_KEY`) are still findings and still fail C3, reported with `category: platform` and why.
- Report schema unchanged (`determinity-attest/1`); new fields: `counts.gap`, `gaps`, `findings[].kinds`,
  `findings[].category`, `findings[].why`. `findings[].kind` is kept (the first classifier).

### Panel (`layer/panel`)

- Rootless profile (from #3) and Trinity add-on framework, manifest v2 (from #4), merged with main's link-safe
  applier I/O.
- Gaps are shown and counted apart on Overview, Attestation (with a "Not installed on this host" table), Agents,
  the per-agent panel, Health compliance and the reports published to Trinity (a run with only gaps is not a pass).
- Rootless: the applier records the attestation schedule it reads from the user's crontab
  (`state/schedule.json`); Settings shows that interval and where it comes from, and Health judges freshness
  against it. Saving an interval is refused while a crontab line outside the managed block already runs the
  attestation (it would run twice); `--init --rootless --adopt-attest-cron` moves such lines into the managed entry.
- Settings show "not installed" for Gateway write actions and Egress mode when the component is absent, instead of
  `on` / `enforce`. The value is display-only and refused on save.

## 0.3.0

Enterprise hardening, panel and attestation (#5, #6); see the README.
