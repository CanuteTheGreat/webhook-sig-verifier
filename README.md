# webhook-sig-verifier

Verify webhook HMAC signatures locally, without touching production code or
making any network request. Paste your secret, payload, and the signature
header you received — find out immediately whether it *should* validate.

Supports the real, documented signature schemes for:

| `--scheme` | Header | Signature |
|---|---|---|
| `github` | `X-Hub-Signature-256` | `sha256=<hex>` HMAC of the body (legacy `sha1=`) |
| `stripe` | `Stripe-Signature` | `t=<ts>,v1=<hex>` over `<ts>.<body>`; several `v1=` (secret roll) accepted |
| `slack` | `X-Slack-Signature` + `X-Slack-Request-Timestamp` | `v0=<hex>` over `v0:<ts>:<body>` |
| `zoom` | `x-zm-signature` + `x-zm-request-timestamp` | `v0=<hex>` over `v0:<ts>:<body>` |
| `shopify` | `X-Shopify-Hmac-Sha256` | base64 HMAC-SHA256 of the body |
| `square` | `x-square-hmacsha256-signature` | base64 HMAC-SHA256 of notification URL + body (`--url`) |
| `twilio` | `X-Twilio-Signature` | base64 HMAC-SHA1 of URL + sorted form params, or URL with `bodySHA256=` for JSON (`--url`) |
| `standard-webhooks` | `webhook-id`, `webhook-timestamp`, `webhook-signature` | `v1,<base64>` HMAC-SHA256 (`whsec_` secret) or `v1a,<base64>` Ed25519 (`whpk_` public key) over `<id>.<ts>.<body>` — Svix and every provider following standardwebhooks.com |
| `generic-sha256` / `generic-sha1` / `generic-sha512` | any | HMAC of the exact body, `--encoding hex` (default) or `base64` |

Stale timestamps (Stripe, Slack, Zoom, Standard Webhooks) are flagged per the providers'
replay-protection guidance (`--tolerance N`, default 300 s).

Zero dependencies beyond the Python standard library (Ed25519 is verified with a
pure-Python RFC 8032 implementation). Nothing is sent anywhere — it's pure local
computation, so it's safe to run against real production secrets on an air-gapped machine.

## Install

```sh
pipx install webhook-sig-verifier                                                              # from PyPI; puts `webhook-sig-verifier` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/webhook-sig-verifier.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/webhook-sig-verifier.git@v1.4.0  # a pinned release
brew install canutethegreat/errant-tools/webhook-sig-verifier   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/webhook-sig-verifier                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.7+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/webhook-sig-verifier.py && python3 webhook-sig-verifier.py --help`.
Every [release](https://git.canutethegreat.com/CanuteTheGreat/webhook-sig-verifier/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```
webhook-sig-verifier --scheme github --secret "mysecret" \
    --payload-file payload.json --signature "sha256=abcdef..."

webhook-sig-verifier --scheme stripe --secret "whsec_..." \
    --payload-file payload.json --signature "t=1699999999,v1=abcdef..."

webhook-sig-verifier --scheme slack --secret "signingsecret" \
    --payload-file payload.json --signature "v0=abcdef..." --timestamp 1699999999

webhook-sig-verifier --scheme twilio --secret "<auth token>" \
    --url "https://example.com/sms" --payload "From=%2B15551234567&Body=hi" --signature "<X-Twilio-Signature>"
```

Exit codes (the shared Errant Solutions CLI contract, see [docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md)): `0` = valid, `1` = invalid (mismatched), `2` = usage error (e.g. Slack
without `--timestamp`, Square/Twilio without `--url`, both `--payload` and
`--payload-file`, unreadable file, no arguments at all), `3` = unexpected runtime error. `--json` prints `{"schema_version", "tool", "version",
"exit_code", "valid", "scheme", "notes", "warnings", "payload_bytes"}`; `schema_version` is currently 1 and its JSON Schema is
[schema/webhook-sig-verifier.schema.json](schema/webhook-sig-verifier.schema.json). `--quiet` (`-q`) prints nothing on stdout,
so the exit code is the whole answer; errors always go to stderr as `webhook-sig-verifier: error: <what> (<what to do>)`. Python 3.7+.

There is no `fail-on` option and no timeout option: the result is valid or invalid, not a severity, and the tool
never opens a network connection. A stale timestamp is only a warning (exit 0 for a valid signature).
Giving a `fail-on` flag is a usage error (exit 2), and `--help` says so. Option names are never abbreviated, and a
typo in an option name or a scheme is answered with `did you mean ...?`. Running it with no
arguments prints the help on stderr and exits 2.

Read the payload from a file with `--payload-file exact-body.json` to
guarantee byte-for-byte fidelity (whitespace/encoding differences are the
#1 cause of "my signature doesn't match" bugs) — or pipe it via stdin, or
pass `--payload` for quick manual testing.

## Why this exists

Debugging "my webhook signature doesn't validate" is almost always one of:
1. Wrong secret (rotated key, wrong environment)
2. Wrong base string (forgot the timestamp prefix for Stripe/Slack)
3. Payload re-serialized/re-encoded before hashing (whitespace changed)
4. Comparing against the wrong signature version (Stripe sends v0 *and* v1)

This tool isolates the HMAC computation from your actual server code so you
can rule steps 1–4 in or out in seconds, without redeploying anything.

Part of the [Errant Solutions](https://errant.solutions) spare-capacity
toolkit — free to use, pay-what-you-want if it saved you time:
https://errant.solutions

## Tests

`tests/` runs every scheme in Forgejo CI on Python 3.7 and current Python against the
providers' own code: the official `stripe`, `slack_sdk`, `twilio` and `standardwebhooks`
libraries, GitHub's and Standard Webhooks' published examples, and Ed25519 signatures made
with `cryptography`. CI then installs the package with pip and checks `--version`/`--help`.

## License

MIT — see LICENSE.
