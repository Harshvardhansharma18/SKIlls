#!/usr/bin/env bash
# RwasKILL — deterministic intake.
#
# Builds the target and runs Slither to produce the ground-truth facts the
# audit agent reasons over: it should look at a real call/state map, not guess.
#
# Usage:   intake.sh [TARGET_DIR] [OUT_DIR]
#   TARGET_DIR  project (or contracts) root to analyze   (default: .)
#   OUT_DIR     where artifacts are written              (default: ./.rwaskill)
#
# Artifacts written to OUT_DIR:
#   build.log              forge build output (if a Foundry project)
#   slither-detectors.json Slither detector results (machine-readable)
#   function-summary.txt   per-function visibility / state R-W / external calls
#   intake-summary.txt     one-screen status of the above
#
# Exit status is 0 even on partial failure: a project that won't fully build can
# still be sliced and audited. Read intake-summary.txt for what succeeded.
set -uo pipefail

TARGET="${1:-.}"
OUT="${2:-./.rwaskill}"
mkdir -p "$OUT"
TARGET="$(cd "$TARGET" && pwd)"
OUT="$(cd "$OUT" && pwd)"

note() { printf '%s\n' "$*"; }

build_ok="skipped (no foundry.toml)"
slither_ok="not run"
fsummary_ok="not run"

# --- forge build -----------------------------------------------------------
if [[ -f "$TARGET/foundry.toml" ]]; then
  note "[intake] foundry project detected — forge build"
  if ( cd "$TARGET" && forge build ) >"$OUT/build.log" 2>&1; then
    build_ok="ok"
  else
    build_ok="FAILED (see build.log — audit can still proceed on slice)"
  fi
fi

# --- slither detectors (json) ---------------------------------------------
note "[intake] slither — detectors"
if ( cd "$TARGET" && slither . --json "$OUT/slither-detectors.json" ) >>"$OUT/build.log" 2>&1; then
  slither_ok="ok"
else
  # crytic-compile may still have emitted partial json; keep whatever exists
  if [[ -s "$OUT/slither-detectors.json" ]]; then
    slither_ok="partial (json present)"
  else
    slither_ok="FAILED (target may not compile under slither)"
  fi
fi

# --- slither function-summary (deterministic map) --------------------------
note "[intake] slither — function-summary map"
if ( cd "$TARGET" && slither . --print function-summary ) >"$OUT/function-summary.txt" 2>>"$OUT/build.log"; then
  fsummary_ok="ok"
elif [[ -s "$OUT/function-summary.txt" ]]; then
  fsummary_ok="partial"
else
  fsummary_ok="FAILED"
fi

# --- summary ---------------------------------------------------------------
{
  echo "RwasKILL intake"
  echo "target : $TARGET"
  echo "out    : $OUT"
  echo "forge build        : $build_ok"
  echo "slither detectors  : $slither_ok"
  echo "function-summary   : $fsummary_ok"
} | tee "$OUT/intake-summary.txt"

exit 0
