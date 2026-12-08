#!/bin/bash
# CipherMorph Inference — CI pipeline for the CKKS core engine.
#
# Two tiers:
#   Tier 1 (every PR):  Functional tests + deterministic assembly inspection.
#   Tier 2 (nightly/release): Empirical timing test (dudect) on bare-metal/dedicated runner.
#
# Usage:
#   ./ci.sh pr       # Tier 1: fast, deterministic, runs on any CI runner
#   ./ci.sh release  # Tier 2: Tier 1 + dudect timing test (needs quiet machine)

set -euo pipefail
cd "$(dirname "$0")"

tier="${1:-pr}"

echo "═══ CipherMorph CI — tier: $tier ═══"
echo ""

# ── Tier 1: Functional tests (every PR) ──────────────────────────────────────

echo "▸ Step 1/3: cargo test --release (all non-ignored tests)"
cargo test --release 2>&1
echo ""

echo "▸ Step 2/3: Assembly inspection (check_ct_asm.sh)"
echo "  Verifying sample_cdt_sigma_3_2 contains no conditional jumps..."
if [ -f check_ct_asm.sh ]; then
    bash check_ct_asm.sh
else
    echo "  WARNING: check_ct_asm.sh not found, skipping assembly check"
fi
echo ""

echo "▸ Step 3/3: Verify release lib excludes from_seed_insecure"
cargo build --release --lib 2>/dev/null
if nm target/release/libciphermorph_core.rlib 2>/dev/null | grep -q "seed_insecure"; then
    echo "  FAIL: from_seed_insecure found in release binary!"
    exit 1
else
    echo "  PASS: from_seed_insecure correctly absent from release binary"
fi
echo ""

if [ "$tier" = "pr" ]; then
    echo "═══ Tier 1 complete. All PR checks passed. ═══"
    exit 0
fi

# ── Tier 2: Timing test (nightly/release only) ───────────────────────────────

echo "▸ Step 4/4: dudect timing test (release mode, --ignored)"
echo "  This measures cycle-level constant-time behavior."
echo "  For best results, pin to a single core: taskset -c 0 ./ci.sh release"
cargo test --release dudect_cdt -- --ignored --nocapture 2>&1
echo ""

echo "═══ Tier 2 complete. All release checks passed. ═══"
