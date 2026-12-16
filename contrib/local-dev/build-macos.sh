#!/usr/bin/env bash
# Build the native macOS release with one Homebrew OpenSSL installation.
set -euo pipefail
cd "$(dirname "$0")/../.."

# openssl-sys uses OPENSSL_DIR. native-ossl-sys probes pkg-config instead.
OPENSSL_DIR=$(brew --prefix openssl@3)
export OPENSSL_DIR
export PKG_CONFIG_PATH="$OPENSSL_DIR/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
if [[ ! -f "$OPENSSL_DIR/lib/pkgconfig/openssl.pc" ]] ||
    ! pkg-config --atleast-version=3.5 openssl ||
    ! [[ "$(pkg-config --variable=prefix openssl)" -ef "$OPENSSL_DIR" ]]; then
    echo "Expected Homebrew openssl@3 (3.5 or newer) and pkg-config. Check brew install openssl@3 pkgconf." >&2
    exit 1
fi

target_dir=${CARGO_TARGET_DIR:-target}
cargo build --workspace --locked --release --all-features --target-dir "$target_dir"
"$target_dir/release/kipuka" --version
