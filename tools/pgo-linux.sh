#!/usr/bin/env bash
# Build the full or role-specific CLI. Run training separately with your own fixtures.
set -euo pipefail
umask 077

usage() {
    echo "Usage: $0 instrument|build full|client|server [output-directory]" >&2
    exit 2
}

[[ $# == 2 || $# == 3 ]] || usage
step=$1
role=$2
[[ $step == instrument || $step == build ]] || usage
case "$role" in
    full) features=() ;;
    client|server) features=(--no-default-features --features "$role") ;;
    *) usage ;;
esac
root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
work=$(realpath -m -- "${3:-$root/target/pgo}")
cd "$root"
target=$(rustc -vV | sed -n 's/^host: //p')
[[ $target == *-linux-* ]] || { echo "A Linux host toolchain is required" >&2; exit 1; }
if [[ -n ${CARGO_ENCODED_RUSTFLAGS:-} || ${RUSTFLAGS:-} == *profile-* || $work == *[[:space:]]* ]]; then
    echo "Use a directory without spaces and omit encoded or conflicting profiling flags" >&2
    exit 2
fi

raw="$work/raw/$role"
shopt -s nullglob
files=("$raw"/*.profraw)
case "$step" in
    instrument)
        output="$work/train"
        mkdir -p "$raw"
        if (( ${#files[@]} )); then
            echo "Training data already exists. Use a fresh output directory for another run." >&2
            exit 1
        fi
        flag="-Cprofile-generate=$raw"
        ;;
    build)
        output="$work/bin"
        if (( ${#files[@]} == 0 )); then
            echo "No training profiles in $raw" >&2
            exit 1
        fi
        sysroot=$(rustc --print sysroot)
        tool=${LLVM_PROFDATA:-"$sysroot/lib/rustlib/$target/bin/llvm-profdata"}
        if ! command -v "$tool" >/dev/null; then
            echo "Install rustup component llvm-tools-preview or set LLVM_PROFDATA" >&2
            exit 1
        fi
        temp=$(mktemp "$work/.$role.XXXXXX")
        trap 'rm -f -- "$temp"' EXIT
        LD_LIBRARY_PATH="$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
            "$tool" merge -o "$temp" "${files[@]}"
        # Cargo fingerprints the flag, so a new profile needs a new path.
        digest=$(sha256sum < "$temp")
        profile="$work/$role-${digest%% *}.profdata"
        mv -fT -- "$temp" "$profile"
        trap - EXIT
        flag="-Cprofile-use=$profile"
        ;;
esac

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-"$work/cargo"}"
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$flag"
cargo build --release --locked --target "$target" -p hopium-core \
    "${features[@]}" --bin hopium-core
mkdir -p "$output"
temp=$(mktemp "$output/.hopium-core-$role.XXXXXX")
trap 'rm -f -- "$temp"' EXIT
install -m 755 "$CARGO_TARGET_DIR/$target/release/hopium-core" "$temp"
mv -fT -- "$temp" "$output/hopium-core-$role"
trap - EXIT
echo "$output/hopium-core-$role"
