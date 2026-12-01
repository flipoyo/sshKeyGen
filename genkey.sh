#!/usr/bin/env bash
# Shim kept for one minor release (ticket D6): the tool is now `genkey`.
# Same arguments as before: ./genkey.sh EMAIL [PLATFORM] [HOSTNAME] [PROFILE]
set -e
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if command -v genkey >/dev/null 2>&1; then
    exec genkey "$@"
fi
PYTHONPATH="$HERE/src${PYTHONPATH:+:$PYTHONPATH}" exec python3 -m sshKeyGen "$@"
