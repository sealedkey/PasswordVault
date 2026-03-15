#!/usr/bin/env bash
# .githooks/prevent_secrets.sh
# ─────────────────────────────────────────────────────────────────────────────
# Pre-commit hook — blocks commits that contain vault data or key material.
#
# Activate once per clone:
#   git config core.hooksPath .githooks
#
# Or copy to the standard location:
#   cp .githooks/prevent_secrets.sh .git/hooks/pre-commit
#   chmod +x .git/hooks/pre-commit
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

RED='\033[0;31m'
YEL='\033[0;33m'
GRN='\033[0;32m'
NC='\033[0m'

fail() {
    echo -e "${RED}  ✖  COMMIT BLOCKED${NC}"
    echo -e "${RED}     $1${NC}"
    echo ""
    exit 1
}

warn_and_continue() {
    echo -e "${YEL}  ⚠  WARNING: $1${NC}"
}

echo ""
echo -e "  Checking staged files for secrets..."

# ── 1. Blocked file names / paths ────────────────────────────────────────────
# These files must NEVER be committed.
BLOCKED_FILES=(
    "vault.enc"
    "config.json"
)

for blocked in "${BLOCKED_FILES[@]}"; do
    if git diff --cached --name-only | grep -qF "$blocked"; then
        fail "Staged file matches blocked pattern: '$blocked'\n     Remove it with: git restore --staged $blocked"
    fi
done

# ── 2. Blocked path prefixes ──────────────────────────────────────────────────
BLOCKED_PREFIXES=(
    "backups/"
)

for prefix in "${BLOCKED_PREFIXES[@]}"; do
    if git diff --cached --name-only | grep -q "^$prefix"; then
        fail "Staged file is inside blocked directory: '$prefix'\n     Remove it with: git restore --staged <file>"
    fi
done

# ── 3. Blocked file extensions ────────────────────────────────────────────────
BLOCKED_EXTENSIONS=(
    "\.env$"
    "\.env\."
    "\.pem$"
    "\.key$"
    "\.p12$"
    "\.pfx$"
)

for ext in "${BLOCKED_EXTENSIONS[@]}"; do
    if git diff --cached --name-only | grep -qE "$ext"; then
        match=$(git diff --cached --name-only | grep -E "$ext" | head -1)
        fail "Staged file matches sensitive extension: '$match'"
    fi
done

# ── 4. Session / brute-force state files ─────────────────────────────────────
if git diff --cached --name-only | grep -qE '\.pv_(session|bf)_[0-9a-f]+\.json$'; then
    fail "Staged file looks like a PasswordVault session/state file.\n     These files may contain key material and must not be committed."
fi

# ── 5. Content scan — common secret patterns ─────────────────────────────────
# Scan only staged hunks (not the full working tree).
STAGED_CONTENT=$(git diff --cached -U0 2>/dev/null || true)

SECRET_PATTERNS=(
    # Private key headers
    "BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"
    # High-entropy hex strings resembling raw crypto keys (32+ hex bytes)
    "[0-9a-fA-F]{64,}"
    # BIP-39 seed phrase trigger (12+ common words on one line — rough heuristic)
    "abandon.*ability|ability.*abandon"
    # Generic "password = " assignments in config context
    "^\\+.*(password|secret|private_key|seed_phrase)\\s*=\\s*['\"][^'\"]{8,}"
)

for pattern in "${SECRET_PATTERNS[@]}"; do
    if echo "$STAGED_CONTENT" | grep -qE "$pattern"; then
        warn_and_continue "Possible secret pattern found in diff: $pattern"
        warn_and_continue "Review carefully before proceeding. This is a warning, not a block."
        break
    fi
done

# ── 6. Ensure example files only contain REDACTED_EXAMPLE ────────────────────
EXAMPLE_FILES=$(git diff --cached --name-only | grep -E '^example/.*\.sample$' || true)
if [ -n "$EXAMPLE_FILES" ]; then
    while IFS= read -r f; do
        content=$(git show ":$f" 2>/dev/null || true)
        if echo "$content" | grep -qvE '(REDACTED_EXAMPLE|^#|^$|^\s)'; then
            warn_and_continue "Example file '$f' may contain real data. Verify all values are REDACTED_EXAMPLE."
        fi
    done <<< "$EXAMPLE_FILES"
fi

echo -e "${GRN}  ✔  Secret scan passed. Proceeding with commit.${NC}"
echo ""
exit 0
