# Context-Funded Transactions — P7 Plan (DRAFT for review)

**Status:** DRAFT — awaiting owner review. Not yet integrated into `MASTER-PLAN.md`
(will become phase **P7**, tasks **T-8.1…T-8.11** on approval; T-numbering continues from
T-7.x per the existing master-plan convention).
**Resolves the deferred scope of** `MASTER-PLAN.md` T-4.7 ("a rewards-facing UX (funding
flows, OOV3 assertion lifecycle) is a separate future plan") and §9's rewards-wallet
open question.

**Repos touched:** `autolift` (contracts + guest + this doc), `wallitify` (extension),
`deploy-kit` (shared TS encoders).

---

## 0. TL;DR

The mission: **the Store funds a Cell's transactions depending on context, waits for the
effects, then refunds the spender — or pays them *more* than they started with** — bounded
always by what the Store actually holds.

The machine already has most of the skeleton: the guest verifies **platform-passkey
(WebAuthn) assertions inside the ZK proof** bound to the funding-request hash, verifies
**content claims** (today: Litecoin blocks, via RA-signed merkle claims), and commits
funding ops that the Store applies. What is missing is exactly three things:

1. **The Store never pays native ETH.** `requestFunds` only *records* a request; funding
   today is ERC20 pushed from a `coinOwner` under proof. We add a **policy-driven native
   advance** (advance → effect-wait → settle: refund/reward | clawback) with a hard
   **solvency invariant** against the Store's ETH balance.
2. **The proof statement is hardcoded.** Today's only optimistic statement is
   `"The following is a valid Litecoin block hash:0x…"`, and the guest's only claim kind is
   a Litecoin block. We **revise the proof statement to a versioned v2 envelope** with
   generic **in-proof text-content checks**, an explicit funding policy, and a canonical
   OOV3 claimText so *ordinary* transactions need **no prover and no RA** — only a passkey
   (+ optional text claim) and the optimistic-oracle bond.
3. **There is no wallet that can drive this.** We build the **web extension** on the
   wallitify MV3 extension + `cellAdapter`: SLH-DSA Cell wallet (userOps), **passkey
   inject** (a page-origin WebAuthn ceremony whose challenge is derived from the funding
   statement), statement builder, proof pipeline, and an effect-wait lifecycle UI.

Two latent defects are surfaced by this plan and fixed first (§7.1): the guest crate
**does not build** (`ra.bin` is included but absent), and `Store.requestCounter` has no
getter so clients cannot pre-compute request ids (needed because the passkey challenge
depends on the id).

---

## 1. Where we are — the machine as built

Grounding for everything below; read this section as "facts, verified against source".

### 1.1 Contracts (`src/Store.sol`, `src/Cell.sol`, `src/CellProxy.sol`)

| Fact | Source |
|---|---|
| Cells are deterministic: `Store.newCellProxy(bytes pubkey)` deploys `CellProxy{salt: keccak256(pubkey)}` (beacon proxy to an in-Store prototype) and records `cellPubKeys[cell]`. | `Store.newCellProxy` |
| Cell signature validation (`_rawSignatureValidation`): accepts (a) a **pre-minted sig bit** keyed `keccak256(hash, cell, signature)` in the Store's `sigs` bitmap, or (b) a **raw SLH-DSA-SHA2-128s** signature over the 32-byte hash against `owner.pkOfSender()`. ERC-1271 magic returned explicitly. | `Cell._rawSignatureValidation` |
| Cell is an OZ `Account` (ERC-4337, `entryPoint() = ENTRYPOINT_V09`) + OZ `draft-ERC7821` (batch execution authorized for `entryPoint`, `address(this)`, `owner()` = the Store) + a Multicall3 `fallback` delegate (self/Store only). `compelledCall`/`compelledTransfer` are **Store-only** — the Store can already compel a Cell to call anything or pull ERC20 out of it. | `Cell` |
| `Cell.requestFunds(bytes fundsData)` (self-call only) → `Store.requestFunds(Cell, bytes)`: stores `Request{cell, fundsData}` under `id = keccak256(abi.encodePacked(address(cell), requestCounter, fundsData))`, emits `FundsRequested`, increments `requestCounter`. **Nothing is ever paid out.** | `Store.requestFunds` |
| `applyActions(bytes actions, address coinOwner)` (internal; only reachable via `applyActionsZK`) executes ops: `0x0` Mint(sig bit) · `0x1` Request-ops (looks up `requests[id]`, requires `keccak256(req.fundsData) == provided hash`) · `0x3` direct-Cell ops (explicit address) — each with sub-ops: `0x0` **Send** = `ERC20.transferFrom(coinOwner → cell)` · `0x1` **Compel** (call + optional result-hash check) · `0x2` **CheckUserPubKey** (`keccak256(cellPubKeys[cell]) == key`) · `0x3` **VerifyStmt** = settle an OOV3 assertion at `stmtsToIds[hash]`, pull `fee = bond >> 5` **from the Cell**, return `bond + fee` to `coinOwner` · top-level `0x2` **CheckSig** = `SignatureChecker.isValidSignatureNow(addr, hash, sig)`. | `Store.applyActions` |
| `applyActionsZK(actions, coinOwner, proof)` verifies a RISC0 receipt over the fixed `imageId` and `sha256(abi.encodePacked(actions))`, then applies. **This is the only effects path** — there is no optimistic application of actions today. | `Store.applyActionsZK` |
| Optimistic oracle lane: `proposeExterns(externs, coinOwner)` walks ops, and for op `0x0` asserts the **hardcoded** claimText `"The following is a valid Litecoin block hash:0x<hash>"` via `oov3.assertTruthWithDefaults(stmt, address(this))`, pulling the assertion **bond** from `coinOwner` into the Store; `stmtsToIds[keccak256(stmt)] = {id, coinOwner}`. | `Store.proposeExterns` |
| Config: `setConfig(verifier, imageId, oov3)` owner-only; upgrade via `ERC1967Utils.upgradeToAndCall`. Store is `OwnableUpgradeable` behind `StoreProxy`. | `Store` |

### 1.2 Guest (`crates/batch-proof-risc0/src/main.rs`)

The guest commits a stream of `Op`s (= the on-chain `actions` byte stream). Two input ops:

- **`InputOp::SigHash`** — given (user, data, `pubkey_sig`): verifies the **SLH-DSA**
  signature over `data`, commits `CheckUserPubKey(keccak256(pubkey))` and a batch of
  `Mint` sig-bit ops (per 32-byte chunk of `data`, hash includes the sig and chunk index —
  pre-authorizing per-chunk (hash, sig) pairs).
- **`InputOp::Respond`** — the funding-request path, **already the context-attestation
  skeleton**:
  1. `id = keccak256(user ‖ ctr_be ‖ funds_data)`; `funds_data_hash = keccak256(funds_data)`.
  2. Commits `Op::CheckSig{addr: RA, hash: keccak256(cred.id ‖ cred.user_id ‖ user), sig: cred_sig}`
     — i.e. an **RA (registration-authority) signature over the credential↔user binding**,
     enforced on-chain during `applyActions` (top-level op `0x2`). *This is the
     "centralized server" of the mission statement — and it is already registration-only.*
  3. Parses `funds_data = rpId ‖ 0xff ‖ op-bytes…`, builds `RelyingParty(rpId, https://{rpId}, AutoLift:{rpId})`,
     computes **`challenge = keccak256(id ‖ rpId)`**, and verifies the **WebAuthn
     authentication assertion** (`client_data_json`, `authenticator_data`, `signature`,
     credential) **in-guest** via the `webauthn` crate.
  4. Commits `Op::Request{id, funds_data_hash, CheckUserPubKey(keccak256(cred.user_id))}`
     (on-chain op `0x1` request-bound), then walks `claim_data`: for each claim, commits
     `Op::CheckSig{addr: RA, hash: keccak256(op_root ‖ op), sig}` (RA signature over the
     claim root — on-chain check) and verifies a **256-level merkle path** binding the
     claim content to `op_root`; for op `0x0` (the only kind) it decodes a **Litecoin
     block**, reconstructs the canonical statement string (identical to
     `proposeExterns`'), commits `VerifyStmt(stmtHash)` (OOV3 settle) and a `Send` of the
     summed output value (+5% fee) of a wrapped-LTC coin to the Cell.

### 1.3 Gap table — mission vs machine

| Mission requirement | Machine today | Gap |
|---|---|---|
| Fund transactions depending on context | `requestFunds` records; ERC20 `Send` under ZK proof only | **Native-ETH advance with policy + solvency** (§4) |
| Context attestation: platform passkey | WebAuthn verified **in-guest**, challenge bound to request id ✓ | Reuse; expose to the optimistic lane as committed ancillary bytes (§3) |
| Context attestation: in-proof text content checks | Litecoin blocks only (merkle claim, guest-evaluated) | **v2 claim kinds: generic text content** (§3.3) |
| Context attestation: centralized server, unnecessary for ordinary txs | RA signs credential registration only ✓ | Keep registration-only; define the RA service + `ra.bin` (§5.6, §7.1) |
| Waiting for effects | Extension/relayer polling today (nothing formal) | Settlement sub-op + `sweepExpired` + lifecycle events (§4.3) |
| Refund, or give more than they started with | Fee flow exists (`bond >> 5`) but no Store-funded refund/reward | **Settle sub-op pays refund/reward from Store ETH** (§4.3) |
| Constraint: enough in the main Store | No accounting | **Reservation ledger + caps** (§4.4) |
| A wallet that can do all of this | Panels deploy/configure only; wallitify extension + `cellAdapter` exist | **The extension plan** (§5–§6) |

---

## 2. The capability — semantics

### 2.1 The funding lifecycle

```
 build statement v2 (cell, rpId, policy, claims, ops)
        │
        ▼
 Cell.requestFunds(fundsData v2)          ── Store decodes policy, solvency-checks,
        │                                    ADVANCES native ETH to the Cell,
        ▼                                    records obligation, reserves
 Cell executes (userOps / batch)          ── gas is now affordable
        │
        ▼
 context proof lands                      ── lane A: applyActionsZK (validity proof)
        │                                    lane B: OOV3 assertion passes liveness
        ▼                                     (dispute ⇒ false ⇒ clawback path)
 effects applied (Send/Compel/…)
        │
        ▼
 Settle sub-op (new)                      ── Store pays refund (+ reward) to the Cell
        │                                    from its ETH; obligation closed
        ▼  …or, if expiry passes without settle:
 sweepExpired(id) (anyone)                ── Store compels the Cell to sweep back what
                                             remains of the advance; obligation closed
```

- **Advance** — a bounded loan to pay gas. Mostly consumed; the unspent remainder is
  recoverable because the Store is the Cell's owner (`ERC7821._erc7821AuthorizedExecutor`
  admits `owner()`), so clawback is enforceable without Cell changes.
- **Refund** — policy-defined compensation for gas actually spent, paid on settled
  success. v1 uses **fixed policy amounts** (deterministic, cheaply verifiable). A
  measured-gas variant (snapshot → userOp → delta) is possible but requires the userOp and
  the settle in one transaction; deferred (OQ-6).
- **Reward** — extra payment on settled success: **"more than they started with."**
  Sourced from the Store's ETH (seeded by donations / the coin side of the existing
  bond economics).
- **Expiry** — every obligation carries a deadline; unsettled obligations are swept
  (recover unspent advance; no refund/reward). This is also the griefing bound.

### 2.2 Solvency invariant (the "enough to give" constraint)

```
reserved  =  Σ over open obligations of (advance + refund + reward)

INVARIANT (checked at requestFunds):   reserved + advance + refund + reward
                                        ≤ address(store).balance
```

The reservation covers the **worst case** (advance burned *and* full payout), so settle
payouts can never revert for insolvency and rewards are always fully funded when owed.
`reserved` is decremented on settle (payout made) and on sweep (recovered/absorbed). The
Store owner sets per-Cell and global caps (§4.4) so no single Cell can monopolize the
float.

### 2.3 Trust model per context lane

| Lane | What it proves | Verified by | Centralized dependency |
|---|---|---|---|
| **Passkey** (platform WebAuthn) | A real browser/user-presence ceremony at `rpId`, holding the enrolled credential, signed the challenge that binds `(cell, request, funds_data)` | In-guest (exists) for lane A; committed bytes + OOV3 disputers for lane B | None at request time; RA only at credential enrollment |
| **Text content** | The content of a page/document satisfies declared checks (hash/contains/…), origin-pinned | Guest evaluation against merkle-committed content | None |
| **RA (server)** | Credential `id ↔ user` binding at enrollment; optionally exotic facts later | On-chain ECDSA (`Op::CheckSig`) over RA-signed digests | **One signature at enrollment**; not needed per-transaction (this is the "remains unnecessary for ordinary transactions" property) |
| **Prover** | The actions/claims satisfy the guest program | RISC0 receipt over `imageId` on-chain | Bonsai or self-hosted prover — **trustless** (validity proof), availability-only risk |

Lane B (optimistic, §3.4) replaces the prover with bonded oracle economics for ordinary
transactions: no RA involvement, no prover, passkey + optional text + bond.

---

## 3. Revised proof statement (v2)

### 3.1 What exists today (to be revised, not discarded)

1. **`funds_data` framing**: `rpId ‖ 0xff ‖ op-bytes…` — unversioned, one claim kind.
2. **The OOV3 claimText**: `"The following is a valid Litecoin block hash:0x<hex>"` —
   hardcoded in **two places** that must stay in lockstep (`proposeExterns`, guest).
3. **Guest input** `InputOp::Respond{user, ctr, funds_data, claim_data, cred, cred_sig,
   response}` — the effective structured statement.

### 3.2 v2 envelope — canonical machine statement

`funds_data` becomes a versioned, self-describing envelope (byte-exact layout in
Appendix A; encoders shared as golden-vector-tested TS + Rust + a forge fixture):

```
magic   = "ALT2"                            // version gate; absence ⇒ legacy parse
rpId    = u16-len ‖ bytes ‖ 0xff            // framing kept for legacy prefix-parse symmetry
policy  = advance(u128) ‖ refund(u128) ‖ reward(u128) ‖ expirySeconds(u64)
nonce   = u64                               // explicit; see §7.1 defect #2
claims  = count(u16) ‖ ( kind(u8) ‖ len(u32) ‖ body )*       // §3.3
ops     = the existing funding/effect op stream (unchanged semantics)
```

Design points:

- **`nonce` becomes explicit** in the envelope instead of relying on reading
  `requestCounter` (which has no getter and is race-prone to read); `Store.requestFunds`
  folds it into the id: `id = keccak256(cell ‖ requestCounter ‖ fundsData)` as today —
  the guest keeps deriving `id = keccak256(user ‖ ctr ‖ funds_data)` where `ctr` is now
  the envelope nonce, and **the Store must derive the same id**, i.e. `requestFunds` uses
  the caller-supplied nonce instead of the internal counter for id derivation (counter
  stays for bookkeeping). Alternative kept open in OQ-4.
- **`policy` travels with the statement** so every verifier (guest, disputers, the
  extension UI) sees the exact advance/refund/reward/expiry being claimed; the Store
  re-derives it from bytes — no separate "policy registry" to keep in sync. Caps bound how
  large a policy may be (§4.4).
- **`claims` are typed and length-delimited** so new kinds (text today; receipts, HTML
  checks, registry facts later) ship without another envelope revision.

### 3.3 Claim kinds (the in-proof text content checks)

| Kind | Body | Guest evaluation |
|---|---|---|
| `0x00` — litecoin-block *(legacy, kept)* | target(u256) ‖ block(consensus bytes) ‖ merkle path | as today: decode block, canonical stmt, sum outputs to target scriptPubKey |
| `0x01` — **text-content** | origin(u16-len) ‖ contentDigest(32) ‖ checkCount(u16) ‖ check* | guest receives the content bytes (merkle-committed), asserts `sha256(content) == contentDigest`, **origin matches funds_data rpId or its registrable parent**, then evaluates checks |
| `0x02` — registry-fact (existing OOV3 statement) | stmtHash(32) | guest commits `VerifyStmt(stmtHash)` (OOV3 settle path as today) |
| `0x03` — RA-attested fact *(opt-in, non-default)* | subject(32) ‖ payloadDigest(32) | commits `Op::CheckSig{addr: RA, …}`; used only for contexts no other lane can capture |

**Text checks** (v1 set — small, deterministic, cheap in-ZK):

| Check | Encoding | Meaning |
|---|---|---|
| `equals` | tag(1) ‖ offsetHint(u32) ‖ bytes | exact byte-range equality (fast path) |
| `contains` | tag(1) ‖ bytes | byte-substring present (guest does naive scan; content sizes bounded) |
| `sha256-eq` | tag(1) ‖ digest(32) | some field of a parsed JSON/key-value body equals a digest |
| `max-len` | tag(1) ‖ n(u32) | content length bound (DoS guard) |

Sourcing: the **extension captures** page text (origin-pinned by the passkey ceremony's
`rpIdHash`/`origin` in the same statement — the two lanes compose: the passkey pins the
origin and session; the text checks pin the content). Content bytes ride in `claim_data`
behind the merkle commitment; only digests and checks are committed on-chain. Guest
content-size cap (e.g. 64 KiB) keeps zkVM cycles bounded.

### 3.4 Lane B — the optimistic path (new; the "ordinary transaction" lane)

For contexts where a ZK proof is not worth the cost, the Store gains an optimistic
application path for funding statements:

1. `proposeFunding(bytes fundsData v2, address coinOwner)`:
   renders the **canonical claimText** (Appendix A.2) from the envelope — deterministic,
   so `keccak256(claimText)` keys `stmtsToIds` exactly like `proposeExterns` — calls
   `oov3.assertTruthWithDefaults(claimText, address(this))`, pulls the bond from
   `coinOwner` (existing mechanics), and stores the v2 envelope keyed by the request id.
2. The **ancillary data** of the assertion carries the v2 envelope + the passkey assertion
   bytes + text content digest, so a disputer has everything needed to verify the claim
   manually (passkey sig check is a standard offline WebAuthn verification).
3. After liveness (`settleFunding(bytes32 id)`), if the assertion settled **true**, the
   Store applies the settle accounting (refund/reward) **without any ZK proof**. If
   disputed to **false**, the clawback path applies and the `coinOwner`'s bond is consumed
   by the UMA dispute flow (existing semantics).
4. Ordinary transactions therefore need: passkey ceremony (+ optional text claim) + a
   bonded assertion. **No RA call, no prover.**

ClaimText v2 rendering (draft — review the wording, it is the disputer-facing contract):

> `Autolift v2 funding: cell 0x<cell> on chain <id> requested advance <X> ETH for actions
> under statement digest 0x<digest>. Context: passkey-attested at origin <rpId>
> (assertion digest 0x<a>); text claims: <digests>. Policy: refund <R>, reward <W>, expiry
> <unix>. A disputer should break any predicate: the WebAuthn assertion, the text checks,
> or the binding of all of the above to the request id 0x<id>. Ancillary data holds the
> full v2 envelope.`

### 3.5 Compatibility

- `Store.applyActions` parses `funds_data` only through `keccak256(req.fundsData)` equality
  (opaque bytes) — v2 requires **no change** there.
- Legacy `proposeExterns` and the Litecoin claim kind keep working verbatim; the guest
  version-gates on the `ALT2` magic (absence ⇒ legacy parse).
- The optimistic funding path is additive; nothing existing is repurposed.

---

## 4. Contract changes

### 4.1 Types and storage (Store)

```solidity
struct FundingPolicy { uint128 advance; uint128 refund; uint128 reward; uint64 expirySeconds; }
struct Obligation {
    Cell cell; FundingPolicy policy; bytes32 statementDigest;
    uint64 requestedAt; uint8 status;        // Open | Settled | Swept
}
mapping(bytes32 => Obligation) obligations;  // keyed by request id
uint256 reserved;                            // §2.2
uint128 public maxPerRequest; uint128 public maxPerCellOpen; // owner caps
mapping(Cell => uint256) openPerCell;
```

Events: `FundingAdvanced(id, cell, advance, refund, reward, expiry)`,
`FundingSettled(id, paidOut)`, `FundingSwept(id, recovered)`,
`FundingCapsSet(maxPerRequest, maxPerCellOpen)`.

### 4.2 `requestFunds(bytes fundsData)` — same signature, new behavior

Keeps the existing entry point (Cell self-call; also reachable inside an ERC-7821 batch,
which is how the extension drives it). For legacy bytes it behaves exactly as today
(record-only). For `ALT2` bytes:

1. Decode policy + nonce; require `advance + refund + reward ≤ maxPerRequest` and
   `openPerCell[cell] + … ≤ maxPerCellOpen`.
2. **Solvency check** (§2.2); revert otherwise.
3. `(bool ok,) = cell.call{value: advance}("")` — advance the gas float.
4. Record the obligation, bump `reserved` and `openPerCell`, emit `FundingAdvanced`.

The id derivation uses the envelope nonce (§3.2) so the guest/extension can pre-compute
the passkey challenge.

### 4.3 Settlement, expiry, clawback

```solidity
// ZK lane: new request-bound sub-op (op 0x1 sub-op 0x4) committed by the guest:
//   Settle { refund, reward }  → executed inside applyActions, i.e. atomic with effects.
// Optimistic lane: permissionless post-liveness call.
function settleFunding(bytes32 id) external;      // requires assertion true (lane B)
                                                  // or the Settle sub-op (lane A, internal)
function sweepExpired(bytes32 id) external;       // anyone, after expiry, if Open
```

- **Settle** pays `min(refund + reward, policy-amounts)` — amounts are policy-fixed, so
  simply `refund + reward` — to the Cell from Store ETH, decrements `reserved`/`openPerCell`,
  closes the obligation. Atomic-with-effects for lane A (the guest commits
  `Request{id, …, Settle{…}}`, so `applyActions` performs effects *and* payout in one tx).
- **Sweep** recovers the unspent advance: the Store compels
  `cell.execute(ERC-7821 batch: transfer balance-capped-by-advance back to Store)`
  (authorized: caller == owner). Recovers `min(cellEthBalance, advance)`; absorbs any
  shortfall (gas already burned); decrements reservations by the recovered amount.
  Note the Cell's balance may legitimately hold user funds beyond the advance — the
  sweep is capped at the advance and the extension keeps the advance small enough that
  this is a rounding error, not a seizure surface (review point, OQ-5).
- **Lane B dispute** (assertion settled false): `settleFunding` reverts; the obligation
  stays Open until `sweepExpired`. (No punitive clawback beyond losing the payout — the
  `coinOwner`'s bond already absorbs dispute costs. Revisit if abuse shows up.)

### 4.4 Caps and config (owner)

`setFundingCaps(uint128 maxPerRequest, uint128 maxPerCellOpen)` plus the existing
`setConfig` gains nothing (RA address is baked into the guest as today — changing RA ⇒
new imageId, which is already a `setConfig` event).

### 4.5 Cell changes

**None required.** The Cell already: self-calls `requestFunds` inside batches, accepts
owner-compelled execution (sweep), and pays gas from its balance via the EntryPoint.

### 4.6 Guest changes (v2)

1. Version-gated envelope parse (`ALT2`), policy + nonce extraction, id derivation from
   the envelope nonce.
2. New claim kind `0x01` text-content with the §3.3 check set (content bytes via the
   existing merkle commitment; size cap).
3. New committed sub-op `UserOp::Settle{refund, reward}` under `Op::Request`.
4. **Fix the build:** `ra.bin` is `include_bytes!`d but absent from the tree (§7.1).
5. Keep `SigHash` and the Litecoin lane untouched.

---

## 5. Web extension plan

### 5.1 What we build on

- **wallitify MV3 extension** — merged EIP-1193 provider, Svelte 5 + m3-svelte UI,
  approval-popup flow, options page; `chrome.storage` wallet registry. The autolift Cell
  registers as a wallet through the existing seam.
- **`@gkgo/wallet-adapters` `cellAdapter`** — factory = `Store.newCellProxy(bytes)`,
  ERC-7821 batch callData, ERC-1271 with `ownerSignatureFormat: "raw"` (SLH-DSA 7,856-byte
  sigs over the userOpHash). Proven by the P5 suite and the T-6.4 browser e2e.
- **The T-6.4 e2e harness** — Anvil + mock bundler + fixture page + CDP virtual
  authenticator pattern (§6).
- **In-browser SLH-DSA** — `@noble/post-quantum/slh-dsa.js`, proven in T-6.4
  (noble↔slhdsa-solidity interop is forge-pinned in `sphinc-wallet`).

### 5.2 Wallet surface

- EIP-6963 provider exposing the Cell account; **counterfactual first-op deployment**
  through the bundler (`newCellProxy` factory), address = CREATE2 of
  `keccak256(pubkey)`-salted CellProxy (predictable pre-deploy — the UI shows it).
- SLH-DSA seed custody: extension-local (`chrome.storage.local`). Non-extractable
  WebCrypto cannot hold SLH-DSA; a hardware/OS-keyring story is out of scope for v1
  (flagged OQ-8).
- Send flow: dapp tx → userOp (ERC-7821 batch) → approval popup (wallitify's existing
  flow) → sign with noble SLH-DSA → bundler.
- **Funding rail integrated in the send flow**: when the target spend needs funds the
  Cell doesn't have, the extension offers "Fund this with context" (§5.4) — the funding
  statement's ops ride in the same ERC-7821 batch as the user's intent
  (`requestFunds` self-call first, then the actions), so gas lands before execution.

### 5.3 Passkey inject

This is the component the mission names explicitly. Design:

- **Ceremony on the page's origin.** The rpId inside `funds_data` must be a registrable
  domain of the origin performing the ceremony (platform authenticators enforce this;
  extension origins `chrome-extension://…` are not registrable domains, so the ceremony
  runs **in the page**, orchestrated by a MAIN-world content script — the "inject").
  The extension's service worker coordinates: page script calls
  `navigator.credentials.get({publicKey: {challenge, rpId, allowCredentials}})`, returns
  the raw `clientDataJSON` (exact bytes — they are hashed on-chain/guest-side),
  `authenticatorData`, and `signature` to the worker.
- **Challenge derivation** (must match the guest exactly):
  `id = keccak256(cell ‖ nonce_be ‖ fundsData)`, `challenge = keccak256(id ‖ rpId)`.
  The statement (and therefore `fundsData` and the policy) is fully built *before* the
  ceremony; the challenge is the last thing computed; the ceremony is the last thing run.
- **Enrollment** (`credentials.create`) happens once per (browser, cell): `user.id` =
  the 32-byte user binding the guest checks (`CheckUserPubKey(keccak256(user_id))`), then
  the **RA signs** `keccak256(cred.id ‖ cred.user_id ‖ user)` (`cred_sig`). The dev RA is
  an extension-held secp256k1 key (on-chain check is `SignatureChecker`, i.e. ECDSA); the
  production RA is the §5.6 service. The RA is contacted **only here**.
- **Spike (T-8.8a)**: verify MV3 reality — Chrome exposes WebAuthn in extension contexts
  and content-script-injected ceremonies reliably across Chromium versions; fall back to
  a dedicated extension page hosting the ceremony with rpId = a dapp-declared origin
  only if the page-injection path proves brittle. E2E never depends on the platform:
  CDP `WebAuthn.addVirtualAuthenticator` (§6).

### 5.4 Statement builder + proof pipeline (extension)

1. **Intent**: user action + chosen context ("fund from the Store; I'm on
   `example.com`; the page shows X").
2. **Policy**: default policy from extension settings (advance = estimated gas × margin;
   refund = same; reward = 0 by default; expiry = 10 min), owner-capped on-chain.
3. **Claims**: text capture from the page (DOM selection or declared container) →
   checks + digest; litecoin/registry claims only when explicitly configured.
4. **Envelope**: build `fundsData` v2 → request id → challenge → **passkey ceremony**.
5. **Prover**: assemble `InputOp::Respond{user, nonce, funds_data, claim_data, cred,
   cred_sig, response}` and get a receipt:
   - **Lane B default**: skip the prover entirely — submit
     `proposeFunding(fundsData, coinOwner)` and wait the OOV3 liveness window.
   - **Lane A**: local host prover (dev) or Bonsai (prod) → `applyActionsZK`.
6. **Submit**: `requestFunds` rides the same userOp batch as the intent (§5.2); the
   proof/settlement submission is permissionless — the extension submits it, but any
   watcher bot could (resilience property worth preserving).
7. **Effect-wait UI** (m3-svelte, matching the extension's existing patterns):
   `building → passkey ✓ → advance received → executing → proof submitted → (liveness
   countdown | proving %) → effects applied → settled: refund R / reward W — or
   expired → swept`. Driven by `Store` events (`FundingAdvanced/Settled/Swept`), OOV3
   assertion state, and receipts; survives service-worker restarts (state in storage).

### 5.5 Waiting for effects — the loop contract

The extension (and any third party) can complete settlement: settle/sweep are
permissionless (§4.3). The UI's "waiting" is therefore *observation*, not obligation:
if the extension dies, a bot settles; if the proof never lands, `sweepExpired` returns
the float. This is what makes Store-side risk bounded and the UX honest.

### 5.6 The RA service (minimal, and only for enrollment)

A tiny endpoint (standalone node script in `autolift/scripts/ra/` for dev; a hosted
deployment later) that: accepts a WebAuthn **attestation** (`create` ceremony) for a
cell's pubkey, verifies it, and returns `cred_sig = ECDSA_RA(keccak256(cred.id ‖
cred.user_id ‖ cell))`. Rate-limits per origin/device to blunt sybil enrollment (§7).
`ra.bin` in the guest = the RA's on-chain check address; rotation ⇒ new imageId (governed
by `setConfig`, already owner-only). Ordinary transactions never call it.

---

## 6. Testing & e2e

| Layer | What | Harness |
|---|---|---|
| Forge | v2 decode, caps, solvency revert, advance/`reserved` math, Settle sub-op payout, dispute-false → no payout, `sweepExpired` recovery via compelled execute (incl. "cell spent it all" shortfall), legacy `funds_data` unchanged | existing `Autolift.t.sol` style + `MockRiscZeroVerifier` + a `MockOOV3` (settleable to true/false) |
| Forge↔TS↔Rust golden vectors | v2 envelope + claimText rendering byte-identical across the three implementations (pattern proven by T-1.2's vectors) | `test/.vectors/` JSON |
| Rust | guest unit: challenge binding, text checks (pass/fail), size caps, legacy lane unchanged | guest crate tests + dev-mode host runner (T-8.6) |
| Extension e2e | full loop on Anvil: virtual authenticator creates passkey → dev RA signs enrollment → statement built → **lane B**: propose → warp liveness → settle → refund asserted on cell balance; **lane A (one gated test)**: dev-mode proof → `applyActionsZK` → same | wallitify extension harness (T-6.4 pattern: `launchPersistentContext --load-extension`, same-origin route proxies, mock bundler; CDP `WebAuthn.addVirtualAuthenticator` with resident credential) |

---

## 7. Security analysis (review focus)

### 7.1 Latent defects surfaced by this plan — fix first

1. **The guest crate does not build**: `main.rs` `include_bytes!("ra.bin")` references a
   file that does not exist in the tree (and `.gitignore`'s broad patterns could hide it
   even if generated). Decide the RA identity (dev key pair committed as hex source, not
   as a binary blob) and restore the build — blocking T-8.5.
2. **`Store.requestCounter` has no getter** and is internal — clients cannot pre-compute
   request ids, which the passkey challenge requires. The v2 nonce (§3.2) fixes this by
   construction; also add a `requestCounter()` view for bookkeeping.

### 7.2 Threats and mitigations

- **Sybil (many passkeys, one human)** — passkeys are free; rewards are the magnet.
  Mitigations: RA enrollment rate-limits + per-credential rewards (reward caps keyed by
  `keccak256(cred.id)` in policy caps); the passkey pins *user presence at an origin*,
  not unique personhood — do not claim more. AAGUID-based device-class policy optional.
- **Griefing (advance, never settle)** — bounded by `maxPerRequest`/`maxPerCellOpen` caps,
  expiry sweeps, and the reservation model (a dead obligation ties up its own reserved
  float only). Optional dis-incentive: sweeping may keep a small penalty from the
  recovered remainder (OQ-7).
- **Clawback enforceability** — the Store is the Cell's owner, so compelled recovery is
  guaranteed for the *unspent* advance; the spent part is unrecoverable, which is why the
  solvency reserve covers advance + full payout (§2.2).
- **Statement/UI mismatch (malicious builder)** — the guest and the Store verify the
  *bytes*; the UI must show the parsed statement (origin, checks, policy) before the
  passkey ceremony — the ceremony signing the challenge is the user's consent act. The
  approval popup gains a "context funding" section.
- **Prover availability/censorship** — validity proofs are trustless; availability is
  mitigated by permissionless resubmission and lane B's existence.
- **RA compromise** — impact limited to *enrolling* rogue credentials (per-request
  verification is still passkey+guest/oracle). Rotation = new imageId + `setConfig`.
  Credential-revocation list is deferred (OQ-9).
- **Oracle economics** — unchanged from `proposeExterns`: bond pulled from `coinOwner`,
  `bond >> 5` fee from the Cell funds the settlement incentive; disputers break false
  statements for the bond. Funding rewards must stay smaller than plausible dispute
  economics (policy review, not code).
- **Reorg/expiry races** — settle after expiry reverts (status check); sweep of a
  just-settled obligation reverts (status check); both idempotent-safe.

---

## 8. Milestones (becomes P7 / T-8.x on approval)

| Task | Deliverable | Depends on |
|---|---|---|
| **T-8.1** v2 statement spec + encoders | This §3 finalized; TS encoders in `deploy-kit`, Rust types in the guest crate, forge fixture; golden vectors | — |
| **T-8.2** Store funding core | §4.1/4.2: decode, caps, solvency, advance, events + forge tests | T-8.1 |
| **T-8.3** Store settle/clawback | §4.3: Settle sub-op, `settleFunding`, `sweepExpired`, reservation accounting + forge tests | T-8.2 |
| **T-8.4** Optimistic lane | §3.4: `proposeFunding`, canonical claimText, `MockOOV3` dispute-true/false tests | T-8.2 |
| **T-8.5** Guest v2 | §4.6: `ALT2` parse, text-content claims, `Settle` commit, **ra.bin build fix**, legacy lane unchanged | T-8.1 |
| **T-8.6** Host prover runner | `crates/batch-proof-host` (risc0-build, dev-mode prove CLI) + CI artifact | T-8.5 |
| **T-8.7** Extension wallet lane | Cell wallet via `cellAdapter` in the wallitify extension; userOps on Anvil; counterfactual deploy | — |
| **T-8.8** Passkey inject | §5.3: page-origin ceremony, challenge derivation, capture; spike first; enrollment + dev RA signer | T-8.7 |
| **T-8.9** Statement builder + pipeline | §5.4: builder UI, lane A/B submission, effect-wait UI | T-8.3, T-8.4, T-8.8 |
| **T-8.10** Extension e2e | §6 full loop on Anvil (virtual authenticator); lane A gated variant | T-8.6, T-8.9 |
| **T-8.11** Docs + audit pass | README/§-docs, threat-model checklist re-verified, MASTER-PLAN integration | all |

Suggested slicing: contract-first (T-8.1–8.4 close behind forge tests), guest+prover next
(T-8.5–8.6, the long pole), extension last (T-8.7–8.10) reusing the proven harness.

---

## 9. Open questions for review

- **OQ-1 — Reward source.** §2.1 assumes Store ETH (donations/seed). Should rewards
  instead mint from the coin side (`mintSig`-adjacent economics) or draw a portion from
  settlement fees? Default: Store ETH only, no emission changes.
- **OQ-2 — Refund target.** §4.3 pays the **Cell** (simplest; the Cell is the gas payer).
  If "they" in "more than they started with" means the **user's EOA**, an optional
  `payee` field in the policy is a small change. Default: Cell.
- **OQ-3 — ClaimText wording.** §3.4's disputer-facing sentence is a draft; UMA disputers
  resolve *this text*, so its precision matters more than the code. Review line by line?
- **OQ-4 — Id derivation.** Envelope-nonce-derived ids (default) vs a
  `requestCounter()` view with retry-on-race. Default: nonce (deterministic, no races).
- **OQ-5 — Sweep surface.** Sweep is capped at the advance, but a Cell holding user
  funds + a live advance technically allows recovery of user funds if the advance was
  fully spent *and* the sweep runs before the user tops up... (sweep only recovers
  ≤ advance — but that advance may have been "replaced" by user deposits). Acceptable?
  Default: yes, cap-only sweep, documented.
- **OQ-6 — Measured-gas refunds.** Fixed policy amounts for v1 (default); measured
  refunds need snapshot+settle atomicity with the userOp — defer?
- **OQ-7 — Sweep penalty.** Keep 100% recovery (default) or burn a small penalty to
  punish never-settle?
- **OQ-8 — SLH-DSA seed custody.** Extension-local storage for v1 (default); hardware
  story deferred?
- **OQ-9 — RA revocation.** Defer credential revocation lists (default) or ship a
  simple `revokedCreds` bitmap on the RA service from day one?
- **OQ-10 — Caps defaults.** `maxPerRequest` / `maxPerCellOpen` starting values for
  devnet (e.g. 0.05 ETH / 0.2 ETH)?

---

## Appendix A — v2 encoding sketches

### A.1 `fundsData` v2 (byte-exact draft)

```
offset  field
0       magic "ALT2"                      (4 bytes)
4       rpIdLen  u16 be                   (2)
6       rpId     bytes                    (rpIdLen)
        0xff                              (1) — legacy framing separator
        advance  u128 be                  (16)
        refund   u128 be                  (16)
        reward   u128 be                  (16)
        expirySeconds u64 be              (8)   — relative; Store adds block.timestamp
        nonce    u64 be                   (8)
        claimsCount u16 be                (2)
        claims   (kind u8 ‖ len u32 be ‖ body)*
        ops      … existing op stream (unchanged)
```

Text-content claim body:

```
originLen u16 ‖ origin bytes ‖ contentDigest 32 ‖ checkCount u16 ‖
( checkTag u8 ‖ len u32 ‖ check bytes )*
```

### A.2 Canonical claimText

Rendered by joining fixed fragments (Appendix of the encoder spec); the disputer-check
sentence from §3.4 is the tail. `keccak256(claimText)` keys `stmtsToIds` — the renderer
must be byte-stable across TS/Rust/forge (golden-vector-tested).

### A.3 Guest input additions

```
InputOp::Respond (v2) — same shape as today; funds_data carries ALT2; claim_data carries
  claim bodies behind merkle roots; new committed sub-op:
    UserOp::Settle { refund: u128, reward: u128 }   → on-chain op 0x1 sub-op 0x4
```

### A.4 Store interface sketch

```solidity
function requestFunds(bytes calldata fundsData) external;              // existing signature
function settleFunding(bytes32 id) external;                           // optimistic lane, permissionless
function sweepExpired(bytes32 id) external;                            // permissionless
function setFundingCaps(uint128 maxPerRequest, uint128 maxPerCellOpen) external onlyOwner;
event FundingAdvanced(bytes32 indexed id, Cell indexed cell, uint256 advance, uint256 refund, uint256 reward, uint64 expiry);
event FundingSettled(bytes32 indexed id, uint256 paidOut);
event FundingSwept(bytes32 indexed id, uint256 recovered);
```
