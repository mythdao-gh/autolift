# autolift panel

Deployment panel for the Autolift Store/Cell stack (master plan §6.4 T-4.4):
Svelte 5 + m3-svelte + ethers, consuming @mythdao/deploy-kit.

- Deploys the Store implementation + StoreProxy(implementation, owner) —
  byte-identical to `forge build` output injected by `scripts/panel-bytecode.mjs`.
- Creates deterministic Cells via `Store.newCellProxy(pubkey)`.

## Run

```
node node_modules/vite/bin/vite.js
```

`node_modules/` is vendored by copy (see deploy-kit/README.md). After deploying,
the owner runs `script/Configure.s.sol` to set the per-chain proof stack
(verifier, image id, UMA OOv3) — the panel shows the reminder.
