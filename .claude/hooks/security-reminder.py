#!/usr/bin/env python3
"""Ask for confirmation, once per session, before Claude Code edits sshKeyGen code.

The prompt sums up the security rules S1 to S9 of AdditionalSpecs §4. It is a
permission prompt ("ask"), so it cannot be skipped by accident. It does not fire
for edits made by hand in an editor; AdditionalSpecs §4 is the reminder there.
"""
import json
import re
import sys
import tempfile
from pathlib import Path

WATCHED = re.compile(r"(^|/)(src/sshKeyGen/|tests/|pyproject\.toml$|pixi\.toml$)")
RULES = ".agent/.local/.localSpec/AdditionalSpecs.md, section 4 (S1-S9)"

REMINDER = f"""SSHKEYGEN SECURITY REMINDER ({RULES})

A password becomes key material here. Whoever can test a guess against
something they hold can try billions offline.

Worst: the ssh PUBLIC key (derive mode) - public data would check the password.
Weak:  sha256(password) as a passphrase - fast, unsalted.
Right: the UniversalKey - Argon2id, a private file, per-login salt.

The UniversalKey does NOT fix a weak password, a compromised machine, or a lost file.

S1 UniversalKey is the source of truth, ~/.ssh an export
S2 no derive mode
S3 master password >= 16 chars, real KDF profile only
S4 random machine: private agent, nothing on disk
S5 UniversalKey 0700/0600, atomic, never in git
S6 secret never in argv, env, logs
S7 lost UniversalKey = revocation procedure
S8 attacker tests (bit flip, wrong pw)
S9 typed key-file passphrase: >= 8 chars, twice, never empty

Answer before merging: if my UniversalKey file were stolen tomorrow, would the password hold?

Approve to continue editing."""


def main() -> int:
    data = json.load(sys.stdin)
    path = (data.get("tool_input") or {}).get("file_path", "")
    if not WATCHED.search(path):
        return 0
    marker = Path(tempfile.gettempdir()) / f"sshkeygen-reminder-{data.get('session_id', 'x')}"
    if marker.exists():
        return 0
    marker.touch()
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask",
        "permissionDecisionReason": REMINDER,
    }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
