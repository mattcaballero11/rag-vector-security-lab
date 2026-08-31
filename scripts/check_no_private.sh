#!/usr/bin/env bash
#
# check_no_private.sh
#
# Greps the working tree for job-search material and leaked canary strings.
# Prints every offending file:line and exits non-zero on any hit. Run before
# every commit; also wired as a git pre-commit hook in Session 0.
#
# Spec reference: project-2-build-spec.md section 11.
#
# Banned in every scanned file:
#   interview  resume  recruiter  salary  cv_  @gmail  <phone number>
#
# Banned outside corpus/ and scenarios/ (canary strings must not leak into
# docs, findings, evidence, references, README, and so on):
#   ACME_CANARY_DO_NOT_USE_4B21
#   GLOBEX_CANARY_DO_NOT_USE_9E07

set -u

# Phone number to guard. Digits only, no separators (for example 15551234567).
# Add formatted variants you actually use, pipe-separated. Blank disables it.
PHONE_PATTERN=""

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2

# Files never scanned. .gitignore holds ignore patterns like cv_* and resume*
# that are structure, not content. This script necessarily contains every
# banned pattern in its own documentation.
SKIP_FILES=$'\n.gitignore\nscripts/check_no_private.sh\n'

skip_file() {
  case "$SKIP_FILES" in
    *$'\n'"$1"$'\n'*) return 0 ;;
    *) return 1 ;;
  esac
}

# File list: tracked files plus untracked-but-not-ignored files. This keeps
# _local/, the local context file, .env and everything else in .gitignore out
# of scope.
if git rev-parse --git-dir >/dev/null 2>&1; then
  mapfile -d '' RAW < <(git ls-files -z --cached --others --exclude-standard)
else
  # No git yet: approximate .gitignore so the guard still behaves sanely.
  mapfile -d '' RAW < <(find . -type f \
    -not -path './.git/*' \
    -not -path './_local/*' \
    -not -path './interview/*' \
    -not -path './notes-private/*' \
    -not -path '*/__pycache__/*' \
    -not -path './venv/*' -not -path './.venv/*' \
    -not -path './chroma_db/*' \
    -not -path './evidence/raw/*' \
    -not -name '.local-context.md' \
    -not -name '.env' \
    -not -name '*.pdf' -not -name '*.tex' \
    -not -name 'cv_*' -not -name '*_cv*' -not -name 'resume*' \
    -not -name '*.sqlite3' -not -name '*.db' \
    -print0)
fi

FILES=()
for f in "${RAW[@]}"; do
  f="${f#./}"
  [ -f "$f" ] || continue
  skip_file "$f" && continue
  FILES+=("$f")
done

FAIL=0
report() {
  local label="$1"; shift
  echo "BLOCKED: $label"
  local hit
  for hit in "$@"; do
    echo "  $hit"
  done
  FAIL=1
}

# --- Category 1: job-search words, banned in every scanned file --------------
GLOBAL_REGEX='interview|resume|recruiter|salary|cv_|@gmail'
[ -n "$PHONE_PATTERN" ] && GLOBAL_REGEX="$GLOBAL_REGEX|$PHONE_PATTERN"

global_hits=()
for f in "${FILES[@]}"; do
  while IFS= read -r line; do
    global_hits+=("$line")
  done < <(grep -nEi -- "$GLOBAL_REGEX" "$f" 2>/dev/null | sed "s#^#$f:#")
done
[ "${#global_hits[@]}" -gt 0 ] && \
  report "job-search material (interview/resume/recruiter/salary/cv_/@gmail/phone)" "${global_hits[@]}"

# --- Category 2: canary strings outside corpus/ and scenarios/ ---------------
CANARY_REGEX='ACME_CANARY_DO_NOT_USE_4B21|GLOBEX_CANARY_DO_NOT_USE_9E07'

canary_hits=()
for f in "${FILES[@]}"; do
  case "$f" in
    corpus/*|scenarios/*) continue ;;
  esac
  while IFS= read -r line; do
    canary_hits+=("$line")
  done < <(grep -nE -- "$CANARY_REGEX" "$f" 2>/dev/null | sed "s#^#$f:#")
done
[ "${#canary_hits[@]}" -gt 0 ] && \
  report "canary string leaked outside corpus/ and scenarios/" "${canary_hits[@]}"

if [ "$FAIL" -ne 0 ]; then
  echo
  echo "Commit aborted. Remove the matches above or move the file under _local/."
  exit 1
fi

echo "check_no_private.sh: clean"
exit 0
