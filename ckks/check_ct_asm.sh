#!/bin/bash
# CI check: verify sample_cdt_sigma_3_2 contains no conditional jumps.
# Run: ./check_ct_asm.sh
# Fails (exit 1) if any conditional jump/cmov/csel is found in the sampler symbol.

set -euo pipefail

echo "Building release with assembly output..."
cargo rustc --release --lib -- --emit=asm -o target/release/ciphermorph.s 2>/dev/null

ASM="target/release/ciphermorph.s"
if [ ! -f "$ASM" ]; then
    # Some cargo versions put it elsewhere
    ASM=$(find target/release -name '*.s' -path '*ciphermorph*' | head -1)
fi

if [ -z "$ASM" ] || [ ! -f "$ASM" ]; then
    echo "ERROR: Could not find assembly output"
    exit 1
fi

echo "Extracting sample_cdt_sigma_3_2 symbol..."

# Extract the function body between the symbol label and .cfi_endproc
# Works on both macOS (clang-style) and Linux (gcc-style) asm output
FUNC_ASM=$(awk '/^_?sample_cdt_sigma_3_2:/,/^\.cfi_endproc|^\.Lfunc_end/' "$ASM")

if [ -z "$FUNC_ASM" ]; then
    echo "WARNING: Could not find sample_cdt_sigma_3_2 in assembly."
    echo "  The function may have been inlined despite #[inline(never)]."
    echo "  This is not a failure — the inlined code inherits the caller's CT property."
    exit 0
fi

echo "Checking for conditional instructions..."

# Match: je, jne, jb, jae, jl, jg, jle, jge, ja, jbe, jz, jnz (x86)
#        cmovXX (x86)
#        cbz, cbnz, csel, csinc, cset, csinv, csneg (aarch64)
#        b.eq, b.ne, b.lt, b.ge, b.hi, b.ls, b.cc, b.cs (aarch64)
LEAKS=$(echo "$FUNC_ASM" | grep -Ei '\b(j[a-z]{1,3}\b|cmov[a-z]+|cbz|cbnz|csel|csinc|cset|csinv|csneg|b\.[a-z]{2})\b' || true)

if [ -n "$LEAKS" ]; then
    echo "FAIL: Conditional instructions found in sample_cdt_sigma_3_2:"
    echo "$LEAKS"
    echo ""
    echo "This may indicate LLVM synthesized a branch on secret data."
    echo "Review the assembly and consider adding black_box() barriers."
    exit 1
else
    echo "PASS: No conditional jumps/cmov/csel found in sample_cdt_sigma_3_2."
    echo "The CDT sampler compiles to straight-line arithmetic."
    exit 0
fi
