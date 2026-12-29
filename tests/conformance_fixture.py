#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases, then waits for stdin to close.
Local files only: this tool does not touch the network."""
import hashlib
import hmac
import json
import os
import sys

work = sys.argv[1]
os.makedirs(work, exist_ok=True)
body = os.path.join(work, "body.json")
with open(body, "wb") as fh:
    fh.write(b'{"event":"ping"}')
good = "sha256=" + hmac.new(b"fixture-secret", b'{"event":"ping"}', hashlib.sha256).hexdigest()
base = ["--scheme", "github", "--secret", "fixture-secret", "--payload-file", body]
cases = {
    "clean": {"args": base + ["--signature", good]},
    "findings": {"args": base + ["--signature", "sha256=" + "0" * 64]},
    "bad_input": {"args": ["--scheme", "github", "--secret", "fixture-secret", "--signature", good,
                           "--payload-file", os.path.join(work, "does-not-exist.json")]},
}
print(json.dumps({"cases": cases}), flush=True)
sys.stdin.read()
