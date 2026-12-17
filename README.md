# AutoLift

Context-funded transactions: a Store funds a user's transaction based on proven web
context (passkey attestation on the dapp's origin, in-ZK content checks, optimistic
OOv3 statements for non-programmable facts), waits for the proven effects, and refunds
— or over-pays — in ERC20 from its holdings.

- `src/` — the contracts: `Store` (beacon + funding surface), `ApplyCore` (the ZK-apply
  path under delegatecall — EIP-170), `FundingCore` (obligations/reservations/policy
  roots/Steel config), `Cell`/`CellProxy` (user accounts, SLH-DSA over ERC-1271).
- `crates/` — the risc0 guest (`batch-proof-risc0`: passkey + RA + text/extern claims
  + policy enforcement, all in the zkVM) and its host tooling
  (`batch-proof-host`: `encode`, `run [--prove]`, `policy-root`, `steel-config-id`,
  and `serve` — the remote prover: batches concurrent prove requests into one guest
  execution, preflights the apply, and submits it server-side).
- `extension/` — the standalone AutoLift browser extension: wallitify's background
  core (protocol, stub, adapters, approvals) with the AutoLift Cell wallet built in.
- `site/` — the AutoLift dapp: connect (any wallitify-compatible provider), passkey
  ceremonies, funding envelope, remote-prover seam.
- `web/` — the operator panel (Store deploy / Cell creation — the legacy surface).

The full design + threat model: `CONTEXT-FUNDING-PLAN.md`.

## Policies are data; proofs are batched

Exactly one guest image per version. A policy is a 50-byte document (amount caps,
minimum claims, required claim kinds) supplied as guest input and Merkle-proven to a
root registered per policyId in the FundingCore — new policies need no new image. And
one guest execution covers many users: the journal's `ALB1` header binds every
(policyId, root) pair, the actions stream carries every user's settles, and the chain
verifies ONE proof per batch (the remote-prover deployment model:
`batch-proof-host serve` accepts a batch of ops and returns one journal). With a Steel
commitment appended, the pure view checks (CheckSig, CheckUserPubKey) are verified
in-guest against a committed block and skipped on-chain (the on-chain fallback stays
live — zero the FundingCore's steelConfigId to re-force it).

## Execution permissions

AutoLift Cells do not issue ERC-7715 native-transfer grants. A Cell balance can include
advances that the Store must recover; the current ledger does not expose an enforceable
per-Cell spendable balance for delegated redemption. Both extension builds leave the
Cell capability disabled. This does not change existing owner-approved transactions.

## Build & test

```sh
forge test                          # contracts (84 tests)
cargo test -p batch-proof-host      # guest execution gate (+ statement-v2, litecoin-lite)
(cd extension && pnpm build)        # the standalone extension (needs ../wallitify)
(cd extension && ./node_modules/.bin/playwright test)   # extension smoke e2e
(cd site && pnpm build)             # the dapp
(cd web && pnpm build)              # the operator panel
```

The full loop e2e (passkey ceremony on a virtual authenticator, real zkVM guest
execution, Steel commitment, batched two-user proof, dispute+sweep) lives in
`../wallitify/extension/e2e/autolift-funding.test.ts`.

---

## Foundry

**Foundry is a blazing fast, portable and modular toolkit for Ethereum application development written in Rust.**

Foundry consists of:

- **Forge**: Ethereum testing framework (like Truffle, Hardhat and DappTools).
- **Cast**: Swiss army knife for interacting with EVM smart contracts, sending transactions and getting chain data.
- **Anvil**: Local Ethereum node, akin to Ganache, Hardhat Network.
- **Chisel**: Fast, utilitarian, and verbose solidity REPL.

## Documentation

https://book.getfoundry.sh/

## Usage

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

### Format

```shell
$ forge fmt
```

### Gas Snapshots

```shell
$ forge snapshot
```

### Anvil

```shell
$ anvil
```

### Deploy

```shell
$ forge script script/Counter.s.sol:CounterScript --rpc-url <your_rpc_url> --private-key <your_private_key>
```

### Cast

```shell
$ cast <subcommand>
```

### Help

```shell
$ forge --help
$ anvil --help
$ cast --help
```
