"""The words of webhook-sig-verifier's own usage errors and parser (the shared parser's are in test_errant_parser.py):
every message with its exit code on stderr and nothing on stdout, every option's help, metavar and default."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import webhook_sig_verifier as wsv  # noqa: E402


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = wsv.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


BASE = ["--secret", "s", "--signature", "x", "--payload", "p"]


class TestParser(unittest.TestCase):
    def setUp(self):
        self.ap = wsv.build_parser()
        self.by = {a.dest: a for a in self.ap._actions}

    def test_description_and_groups(self):
        self.assertEqual(self.ap.description, "Verify a webhook signature locally, with no network access.")
        self.assertEqual([g.title for g in self.ap._action_groups][2:], ["Target", "Checks", "Output"])

    def test_metavars_and_help(self):
        want = {
            "secret": ("SECRET", "the webhook signing secret (standard-webhooks: whsec_... or an Ed25519 whpk_... public key)"),
            "signature": ("SIGNATURE", "the received signature header value"),
            "payload": ("TEXT", "raw payload as a string (use --payload-file for exact bytes)"),
            "payload_file": ("FILE", "file with the exact raw request body (default: read the payload from stdin)"),
            "timestamp": ("SECONDS", "slack/zoom/standard-webhooks: the request timestamp header"),
            "webhook_id": ("ID", "standard-webhooks: the webhook-id header"),
            "url": ("URL", "square/twilio: the exact notification URL that was signed"),
            "encoding": (None, "generic-*: how the signature is encoded (default hex)"),
            "tolerance": ("SECONDS", "replay tolerance for the timestamp warning (default 300, the providers' default)"),
            "json": (None, "print one JSON document instead of text"),
            "quiet": (None, "print nothing on stdout; the exit code (and errors on stderr) are the result"),
        }
        for dest, (metavar, text) in want.items():
            self.assertEqual((self.by[dest].metavar, self.by[dest].help), (metavar, text), dest)

    def test_defaults_and_required(self):
        d = self.ap.parse_args(BASE + ["--scheme", "github"])
        self.assertEqual((d.encoding, d.tolerance, d.json, d.quiet), ("hex", 300, False, False))
        for dest in ("secret", "signature"):
            self.assertTrue(self.by[dest].required, dest)
        self.assertEqual(self.by["encoding"].choices, ["hex", "base64"])


class TestUsageErrors(unittest.TestCase):
    def check(self, argv, message, todo):
        rc, out, err = run(argv)
        self.assertEqual((rc, out), (2, ""))
        self.assertEqual(err, "webhook-sig-verifier: error: %s (%s)\n" % (message, todo))

    def test_slack_and_zoom_need_a_timestamp(self):
        for scheme in ("slack", "zoom"):
            self.check(BASE + ["--scheme", scheme],
                       "--scheme %s requires --timestamp (the request timestamp header)" % scheme,
                       "pass the timestamp header with --timestamp")

    def test_standard_webhooks_needs_id_and_timestamp(self):
        self.check(BASE + ["--scheme", "standard-webhooks", "--timestamp", "1"],
                   "--scheme standard-webhooks requires --webhook-id and --timestamp",
                   "pass the webhook-id and webhook-timestamp headers")
        self.check(BASE + ["--scheme", "standard-webhooks", "--webhook-id", "i"],
                   "--scheme standard-webhooks requires --webhook-id and --timestamp",
                   "pass the webhook-id and webhook-timestamp headers")

    def test_square_and_twilio_need_a_url(self):
        for scheme in ("square", "twilio"):
            self.check(BASE + ["--scheme", scheme],
                       "--scheme %s requires --url (the URL the provider signed)" % scheme,
                       "pass the exact notification URL with --url")

    def test_payload_and_payload_file_cannot_be_combined(self):
        self.check(BASE + ["--scheme", "github", "--payload-file", "f"],
                   "--payload and --payload-file cannot be combined", "use either --payload or --payload-file")

    def test_payload_file_that_cannot_be_read(self):
        missing = os.path.join(tempfile.mkdtemp(), "nope")
        self.check(["--secret", "s", "--signature", "x", "--scheme", "github", "--payload-file", missing],
                   "can't read --payload-file: [Errno 2] No such file or directory: %r" % missing,
                   "check the path and its permissions")


if __name__ == "__main__":
    unittest.main()
