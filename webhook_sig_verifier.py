#!/usr/bin/env python3
"""
webhook-sig-verifier -- verify webhook signatures locally, without external calls.

Supports the signature schemes used by GitHub, Stripe, Slack, Zoom, Shopify,
Square, Twilio, Standard Webhooks (Svix and the other providers that follow
standardwebhooks.com, HMAC-SHA256 and Ed25519) and generic HMAC in hex or
base64, so you can paste a payload + secret + received signature and find out
whether it *should* validate, without touching production code or making any
network request.

Zero dependencies beyond the Python standard library (Ed25519 is verified
with a pure-Python RFC 8032 implementation). No data leaves your machine.

Examples are in --help and the README.

With neither --payload nor --payload-file, the payload is read from stdin.

Exit codes (shared CLI contract, docs/CLI-CONTRACT.md): 0 = signature valid, 1 = invalid,
2 = usage or input error, 3 = unexpected runtime error. --json prints one object with
schema_version, tool, version and exit_code; --quiet prints nothing on stdout.
"""
__version__ = "1.4.0"

import base64
import binascii
import hashlib
import hmac
import json
import sys
import time
import urllib.parse

SCHEMES = ["github", "stripe", "slack", "zoom", "shopify", "square", "twilio", "standard-webhooks",
           "generic-sha256", "generic-sha1", "generic-sha512"]


def read_payload(args) -> bytes:
    if args.payload_file:
        with open(args.payload_file, "rb") as f:
            return f.read()
    if args.payload is not None:
        return args.payload.encode("utf-8")
    return sys.stdin.buffer.read()


def _age_warning(ts, tolerance, who):
    try:
        age = abs(time.time() - int(ts))
    except (TypeError, ValueError):
        return "WARNING: timestamp is not a valid integer"
    if age > tolerance:
        return (f"WARNING: timestamp is {int(age)}s from now (tolerance {tolerance}s) "
                f"-- {who} would reject this as a possible replay")
    return None


def _b64eq(expected: bytes, received: str) -> bool:
    try:
        got = base64.b64decode(received.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    return hmac.compare_digest(expected, got)


def verify_github(payload, secret, signature, **_):
    """GitHub sends 'sha256=<hexdigest>' (or legacy 'sha1=<hexdigest>')."""
    if "=" not in signature:
        return False, ["malformed signature: expected 'sha256=<hex>' or 'sha1=<hex>'"]
    algo, _, sig_hex = signature.partition("=")
    if algo not in ("sha256", "sha1"):
        return False, [f"unsupported algo '{algo}' (GitHub uses sha256, legacy sha1)"]
    digestmod = hashlib.sha256 if algo == "sha256" else hashlib.sha1
    expected = hmac.new(secret.encode("utf-8"), payload, digestmod).hexdigest()
    return hmac.compare_digest(expected, sig_hex.strip().lower()), [f"computed {algo}={expected}"]


def verify_stripe(payload, secret, signature, tolerance=300, **_):
    """Stripe sends 'Stripe-Signature: t=<ts>,v1=<hex>[,v0=<hex>]': HMAC-SHA256 over '<t>.<payload>'.
    During a secret roll several v1= values arrive in one header; any match is valid."""
    pairs = [p.strip().split("=", 1) for p in signature.split(",") if "=" in p]
    ts = next((v for k, v in pairs if k == "t"), None)
    v1s = [v.strip().lower() for k, v in pairs if k == "v1"]
    if not ts or not v1s:
        return False, ["malformed signature: expected 't=...,v1=...'"]
    expected = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + payload, hashlib.sha256).hexdigest()
    notes = [f"computed v1={expected}"]
    w = _age_warning(ts, tolerance, "Stripe's own libraries")
    if w:
        notes.append(w)
    return any(hmac.compare_digest(expected, v1) for v1 in v1s), notes


def _v0_scheme(payload, secret, signature, timestamp, tolerance, who):
    if not timestamp:
        return False, [f"{who} scheme requires --timestamp"]
    if not signature.startswith("v0="):
        return False, ["malformed signature: expected 'v0=<hex>'"]
    base = f"v0:{timestamp}:".encode("utf-8") + payload
    expected = "v0=" + hmac.new(secret.encode("utf-8"), base, hashlib.sha256).hexdigest()
    notes = [f"computed {expected}"]
    w = _age_warning(timestamp, tolerance, f"{who}'s guidance")
    if w:
        notes.append(w)
    return hmac.compare_digest(expected, signature.strip().lower()), notes


def verify_slack(payload, secret, signature, timestamp=None, tolerance=300, **_):
    """Slack: 'X-Slack-Signature: v0=<hex>' over 'v0:<X-Slack-Request-Timestamp>:<body>'."""
    return _v0_scheme(payload, secret, signature, timestamp, tolerance, "Slack")


def verify_zoom(payload, secret, signature, timestamp=None, tolerance=300, **_):
    """Zoom: 'x-zm-signature: v0=<hex>' over 'v0:<x-zm-request-timestamp>:<body>' with the secret token."""
    return _v0_scheme(payload, secret, signature, timestamp, tolerance, "Zoom")


def verify_shopify(payload, secret, signature, **_):
    """Shopify: 'X-Shopify-Hmac-Sha256: base64(HMAC-SHA256(client secret, raw body))'."""
    mac = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
    return _b64eq(mac, signature), ["computed " + base64.b64encode(mac).decode()]


def verify_square(payload, secret, signature, url=None, **_):
    """Square: 'x-square-hmacsha256-signature: base64(HMAC-SHA256(key, notification URL + body))'."""
    if not url:
        return False, ["square scheme requires --url (the notification URL configured in Square)"]
    mac = hmac.new(secret.encode("utf-8"), url.encode("utf-8") + payload, hashlib.sha256).digest()
    return _b64eq(mac, signature), ["computed " + base64.b64encode(mac).decode()]


def verify_twilio(payload, secret, signature, url=None, **_):
    """Twilio: 'X-Twilio-Signature: base64(HMAC-SHA1(auth token, URL + sorted POST params as key+value))'.
    For JSON bodies Twilio signs only the URL, which then carries bodySHA256=<hex sha256 of the body>."""
    if not url:
        return False, ["twilio scheme requires --url (the full URL Twilio requested, including any query string)"]
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    notes = []
    if "bodySHA256" in query:
        data = url
        body_hash = hashlib.sha256(payload).hexdigest()
        body_ok = hmac.compare_digest(body_hash, query["bodySHA256"][0].lower())
        notes.append("bodySHA256 %s (computed %s)" % ("matches" if body_ok else "DOES NOT match", body_hash))
    else:
        body_ok = True
        params = urllib.parse.parse_qsl(payload.decode("utf-8", "replace"), keep_blank_values=True)
        data = url + "".join(k + v for k, v in sorted(params))
    mac = hmac.new(secret.encode("utf-8"), data.encode("utf-8"), hashlib.sha1).digest()
    notes.insert(0, "computed " + base64.b64encode(mac).decode())
    return _b64eq(mac, signature) and body_ok, notes


# ---------------------------------------------------------------- Ed25519 (RFC 8032 section 6, verify only)

_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _P
    B = (a[1] + a[0]) * (b[1] + b[0]) % _P
    C = 2 * a[3] * b[3] * _D % _P
    D = 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, pt)
        pt = _add(pt, pt)
        s >>= 1
    return q


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(public: bytes, msg: bytes, sig: bytes) -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(public), _decompress(sig[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= _Q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), "little") % _Q
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


def verify_standard_webhooks(payload, secret, signature, timestamp=None, webhook_id=None, tolerance=300, **_):
    """Standard Webhooks (standardwebhooks.com, used by Svix and others): signed content is
    '<webhook-id>.<webhook-timestamp>.<body>'. 'webhook-signature' is a space-separated list of
    'v1,<base64 HMAC-SHA256>' (secret 'whsec_<base64 key>') or 'v1a,<base64 Ed25519>' (public key
    'whpk_<base64>'); any one matching is valid."""
    if not webhook_id or not timestamp:
        return False, ["standard-webhooks requires --webhook-id and --timestamp (webhook-id / webhook-timestamp headers)"]
    signed = f"{webhook_id}.{timestamp}.".encode("utf-8") + payload
    sigs = [s.split(",", 1) for s in signature.split() if "," in s]
    if not sigs:
        return False, ["malformed signature: expected 'v1,<base64>' or 'v1a,<base64>' (space-separated)"]
    notes = []
    raw_key = secret.split("_", 1)[1] if secret.startswith(("whsec_", "whpk_")) else secret
    try:
        key = base64.b64decode(raw_key, validate=True)
    except (binascii.Error, ValueError):
        return False, ["secret is not base64 (expected whsec_<base64> or whpk_<base64>)"]
    ok = False
    if secret.startswith("whpk_"):
        for version, value in sigs:
            if version == "v1a":
                try:
                    ok = ok or ed25519_verify(key, signed, base64.b64decode(value, validate=True))
                except (binascii.Error, ValueError):
                    pass
        notes.append("Ed25519 (v1a) signature %s" % ("verified" if ok else "does not verify"))
        if not any(v == "v1a" for v, _ in sigs):
            notes.append("no v1a signature in the header (a whpk_ key verifies Ed25519 v1a signatures)")
    else:
        mac = hmac.new(key, signed, hashlib.sha256).digest()
        ok = any(v == "v1" and _b64eq(mac, value) for v, value in sigs)
        notes.append("computed v1," + base64.b64encode(mac).decode())
    w = _age_warning(timestamp, tolerance, "the Standard Webhooks libraries")
    if w:
        notes.append(w)
    return ok, notes


def verify_generic(payload, secret, signature, digestmod=hashlib.sha256, encoding="hex", **_):
    mac = hmac.new(secret.encode("utf-8"), payload, digestmod)
    name = mac.name.replace("hmac-", "")
    if encoding == "base64":
        return _b64eq(mac.digest(), signature), [f"computed {name}={base64.b64encode(mac.digest()).decode()}"]
    expected = mac.hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower()), [f"computed {name}={expected}"]


VERIFIERS = {
    "github": verify_github, "stripe": verify_stripe, "slack": verify_slack, "zoom": verify_zoom,
    "shopify": verify_shopify, "square": verify_square, "twilio": verify_twilio,
    "standard-webhooks": verify_standard_webhooks,
}


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": False,
    "unreachable_exit": None,
    "fail_on_aliases": {},
    "legacy_flags": [],
    "no_fail_on": "the result is valid or invalid, not a severity",
}

EXAMPLES = """\
Examples:
  $ webhook-sig-verifier --scheme github --secret "$S" --signature "$H" < body
  $ webhook-sig-verifier --scheme stripe --secret "$S" --signature "$H" \\
      --payload-file body.json
  $ webhook-sig-verifier --scheme slack --secret "$S" --signature "$H" \\
      --timestamp 1699999999 --payload-file body.json

Failing:
  This tool has no --fail-on: the result is valid or invalid, not a severity.
  An invalid signature exits 1; a stale timestamp is only a warning (exit 0).

Exit codes:
  0  signature valid
  1  signature invalid
  2  usage or input error (bad arguments, a payload file that cannot be read)
  3  unexpected error
"""


def build_parser():
    p = ErrantParser(
        prog="webhook-sig-verifier",
        description="Verify a webhook signature locally, with no network access.",
        epilog=EXAMPLES)
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = p.add_argument_group("Target")
    tgt.add_argument("--scheme", required=True, choices=SCHEMES, help="the provider's signature scheme")
    tgt.add_argument("--secret", required=True, metavar="SECRET",
                     help="the webhook signing secret (standard-webhooks: whsec_... or an Ed25519 whpk_... "
                          "public key)")
    tgt.add_argument("--signature", required=True, metavar="SIGNATURE", help="the received signature header value")
    tgt.add_argument("--payload", metavar="TEXT",
                     help="raw payload as a string (use --payload-file for exact bytes)")
    tgt.add_argument("--payload-file", metavar="FILE",
                     help="file with the exact raw request body (default: read the payload from stdin)")
    chk = p.add_argument_group("Checks")
    chk.add_argument("--timestamp", metavar="SECONDS",
                     help="slack/zoom/standard-webhooks: the request timestamp header")
    chk.add_argument("--webhook-id", metavar="ID", help="standard-webhooks: the webhook-id header")
    chk.add_argument("--url", metavar="URL", help="square/twilio: the exact notification URL that was signed")
    chk.add_argument("--encoding", choices=["hex", "base64"], default="hex",
                     help="generic-*: how the signature is encoded (default hex)")
    chk.add_argument("--tolerance", type=int, default=300, metavar="SECONDS",
                     help="replay tolerance for the timestamp warning (default 300, the providers' default)")
    out = p.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="print one JSON document instead of text")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="print nothing on stdout; the exit code (and errors on stderr) are the result")
    return p


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    """Entry point. Any unexpected exception is a runtime error (exit 3), never a bare traceback exit 1."""
    try:
        errant_selftest()
        return _main(argv)
    except Exception as exc:  # SystemExit (argparse usage errors, exit 2) is not an Exception
        return errant_unexpected("webhook-sig-verifier", exc)


def _main(argv=None):
    p = build_parser()
    args = p.parse_args(argv)
    if args.scheme in ("slack", "zoom") and not args.timestamp:
        p.fail(f"--scheme {args.scheme} requires --timestamp (the request timestamp header)",
               "pass the timestamp header with --timestamp")
    if args.scheme == "standard-webhooks" and not (args.timestamp and args.webhook_id):
        p.fail("--scheme standard-webhooks requires --webhook-id and --timestamp",
               "pass the webhook-id and webhook-timestamp headers")
    if args.scheme in ("square", "twilio") and not args.url:
        p.fail(f"--scheme {args.scheme} requires --url (the URL the provider signed)",
               "pass the exact notification URL with --url")
    if args.payload is not None and args.payload_file:
        p.fail("--payload and --payload-file cannot be combined", "use either --payload or --payload-file")

    try:
        payload = read_payload(args)
    except OSError as e:
        p.fail(f"can't read --payload-file: {e}", "check the path and its permissions")

    if args.scheme.startswith("generic-"):
        mod = {"generic-sha256": hashlib.sha256, "generic-sha1": hashlib.sha1, "generic-sha512": hashlib.sha512}[args.scheme]
        ok, notes = verify_generic(payload, args.secret, args.signature, digestmod=mod, encoding=args.encoding)
    else:
        ok, notes = VERIFIERS[args.scheme](payload, args.secret, args.signature, timestamp=args.timestamp,
                                           webhook_id=args.webhook_id, url=args.url, tolerance=args.tolerance)

    if args.quiet:
        pass
    elif args.json:
        print(json.dumps({"schema_version": 1, "tool": "webhook-sig-verifier", "version": __version__,
                          "exit_code": 0 if ok else 1, "scheme": args.scheme, "valid": ok,
                          "notes": [n for n in notes if not n.startswith("WARNING")],
                          "warnings": [n for n in notes if n.startswith("WARNING")],
                          "payload_bytes": len(payload)}, indent=2))
    else:
        print(("VALID" if ok else "INVALID") + ": " + "; ".join(notes))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
