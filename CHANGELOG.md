# Changelog

All notable changes. Versions are git tags; each tag has a Forgejo release with checksums.

## 1.4.0 - 2026-12-29

- Command-line standard of the Errant Solutions tools (docs/CLI-CONTRACT.md): `--help` is at most 80 columns, has `Target`, `Checks` and `Output` blocks, 3 examples and one exit-code table; `--scheme` is listed in its help text instead of making the usage line 200 columns wide.
- `--help` says that there is no `--fail-on` (the result is valid or invalid, not a severity); giving `--fail-on` is a usage error. There is no `--timeout`: the tool never uses the network.
- Every error is one line, `webhook-sig-verifier: error: <what> (<what to do>)`; a typo in an option or in a scheme says `did you mean ...?`; options are no longer abbreviated (`--tol` is an error). An unexpected error is one such line with exit 3.
- No arguments (or a missing required argument) prints the help on stderr and exits 2.
- The download file name is `webhook-sig-verifier.py` (the old `webhook_sig_verifier.py` name redirects).
- Exit codes and the `--json` output are unchanged (`version` is 1.4.0).

## Unreleased

- CI now runs on Python 3.7 (the README's and pyproject's minimum; it ran 3.8 while the README said 3.7).
- Tests: accuracy suite (every scheme x every tampering, RFC 8032 Ed25519 vectors, 40 random Ed25519 keys against OpenSSL, the malleable S+L form), mutation testing (nightly), claims ledger.

## 1.3.0 - 2026-11-23

- Shared CLI contract across the Errant Solutions tools ([docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): exit 0 clean, 1 findings, 2 usage/input error, 3 unexpected runtime error (an uncaught exception used to be a traceback with exit 1). Exit codes this tool already documented for other cases are kept and marked legacy in the README.
- New `--quiet` / `-q`: no stdout, exit code only (errors stay on stderr).
- `--json` now carries `schema_version` (1), `tool` and `exit_code` next to the existing keys (nothing removed or renamed).
- The JSON Schema of the `--json` output is in `schema/`; contract tests (exit codes, JSON against the schema, quiet, stderr) run on every push, and the push trigger now covers every branch.

## 1.2.0 - 2026-10-16

- New schemes: **Standard Webhooks** (Svix and others: `v1,` HMAC-SHA256 with `whsec_` secrets and `v1a,`
  Ed25519 with `whpk_` public keys, verified by a pure-Python RFC 8032 implementation), **Shopify**,
  **Square**, **Twilio** (form and JSON/bodySHA256 requests) and **Zoom**.
- Generic HMAC accepts base64 signatures (`--encoding base64`) and SHA-512.
- `--json` output.
- Installable as a package: `pipx install git+https://git.canutethegreat.com/CanuteTheGreat/webhook-sig-verifier.git`
  puts a `webhook-sig-verifier` command on PATH (pyproject.toml, MIT license metadata).
- `--version` flag.
- Exit codes follow the shared convention: 0 = clean, 1 = findings at/above the gate, 2 = error or bad usage.
- Every tag now publishes a Forgejo release with this changelog, the wheel, the sdist and SHA256SUMS.
- CI installs the package with pip in a clean venv and checks `--version`/`--help` on every push.

## 1.1.0 - 2026-10-16

- Accept every v1= in a Stripe header (secret roll), case-insensitive hex, usage errors exit 2; add CI tests against the official Stripe/Slack SDKs
- Add MIT LICENSE file

## 1.0.0 - 2026-09-30

- First public release.
