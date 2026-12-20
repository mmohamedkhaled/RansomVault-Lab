#!/usr/bin/env bash
# One command check from a fresh clone:
#   1. create a virtual environment in .venv
#   2. install the pinned dependencies and the package
#   3. run the linter and the test suite
#   4. run a full keygen -> encrypt -> delete originals -> decrypt demo in a
#      temporary folder and check every restored file byte for byte
#
# Usage (from the repository root):  bash scripts/reproduce.sh
# Set PYTHON to choose the interpreter, for example PYTHON=python3.12.
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python3}"

# The pinned versions were tested on Python 3.12; pycparser 3.12 needs 3.11+.
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo "Error: $("$PYTHON" --version) is too old for the pinned versions." >&2
    echo "Use Python 3.12, e.g.  PYTHON=python3.12 bash scripts/reproduce.sh" >&2
    echo "(The package itself supports 3.9+: pip install -e '.[dev]')" >&2
    exit 1
fi

echo "== Creating virtual environment (.venv) with $("$PYTHON" --version)"
"$PYTHON" -m venv .venv
# shellcheck disable=SC1091
source .venv/bin/activate

echo "== Installing pinned dependencies"
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements-dev.txt
python -m pip install --quiet --no-deps -e .

echo "== Lint (ruff)"
ruff check src tests

echo "== Tests (pytest)"
pytest

echo "== Demo: hybrid encrypt, delete originals, decrypt, compare"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/target/sub" "$work/expected"
printf 'hello ransomvault\n' > "$work/target/notes.txt"
head -c 4096 /dev/urandom > "$work/target/random.bin"
printf 'nested file\n' > "$work/target/sub/deep.txt"
cp -R "$work/target/." "$work/expected/"

ransomvault keygen -o "$work/keys"
ransomvault encrypt "$work/target" --pubkey "$work/keys/attacker_public.pem"
find "$work/target" -type f ! -name '*.rvlt' ! -name 'HOW_TO_DECRYPT.txt' -delete
ransomvault decrypt "$work/target" --privkey "$work/keys/attacker_private.pem"

for f in notes.txt random.bin sub/deep.txt; do
    cmp "$work/expected/$f" "$work/target/$f"
done
echo "== Demo OK: all 3 files restored byte for byte after the originals were deleted"
