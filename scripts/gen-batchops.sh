#!/usr/bin/env bash
# Regenerate the batch-call executor from batchops.toml (batchcalls repo).
# Usage: gen-batchops.sh [--check]
set -euo pipefail
cd "$(dirname "$0")/.."
cargo run -q --manifest-path ../utils/batchcalls/Cargo.toml -p batchcalls-codegen --bin batchcalls-gen -- \
  batchops.toml \
  --rust crates/statement-v2/src/batchops.rs \
  --solidity src/generated/ApplyCoreBatchExec.sol \
  "$@"
