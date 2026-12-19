# Context-Funded Transactions — P7 Plan

**Status:** IMPLEMENTED (P7 complete). Owner review rounds 1–4 incorporated. MASTER-PLAN
WS-G tracks it. Implementation deviations from this plan are listed in §10.

**E2E proof:** `wallitify/extension/e2e/autolift-funding.test.ts` — the full loop through
the built extension on Anvil (real cell deploy, on-chain ERC-1271 SLH-DSA validation, CDP
virtual-authenticator passkey ceremonies, the guest executed in the zkVM with real
verification, ERC20 refund+reward settled from the Store's holdings, and the
dispute-resolved-false + expiry-sweep path).

**Resolves the deferred scope of** `MASTER-PLAN.md` T-4.7 ("a rewards-facing UX (funding
flows, OOV3 assertion lifecycle) is a separate future plan") and §9's rewards-wallet
open question.

**Repos touched:** `autolift` (contracts + guest + this doc), `wallitify` (extension +
protocol), `deploy-kit` (shared TS encoders).

---

## 0. TL;DR

The mission: **the Store funds a Cell's transactions depending on context, waits for the
effects, then refunds the spender — or pays them *more* than they started with** — bounded
always by what the Store actually holds.

The machine already has the skeleton: the guest verifies **platform-passkey (WebAuthn)
assertions inside the ZK proof** bound to the funding-request hash, verifies **content
claims** (today: Litecoin blocks, via RA-signed merkle claims), and **embeds optimistic
statements as journal requirements** — a `VerifyStmt(stmtHash)` commit that
`applyActions` settles against UMA OOV3 on-chain. Round 2 sharpens three things:

1. **Contract signatures are a first-class posture across the system** (admin accounts,
   the RA, coinOwners, any signer may be a smart account). The on-chain `CheckSig` op
   already routes through OZ `SignatureChecker` (ERC-1271-ready) — the work is audit +
   tests in the existing verify/apply payload, and later **Steel**: the guest proves
   `isValidSignature` view-calls in-ZK (§3.6).
2. **Signature minting and passkey checking become a generic wallitify API**, not
   autolift plumbing: protocol-level request kinds (`mintSignature`, `passkeyAssertion`)
   implemented by the wallitify extension core and its wallets; the autolift wallet is a
   wallitify wallet configuration on top, with a standalone custom-extension build as an
   option (§5.2–5.4).
3. **The funding policy is entirely in ZK + on-chain**: the guest program *is* the policy
   engine (imageId = policy identity, with a multi-policy registry), amounts in the
   envelope are claims the guest must validate against its encoded policy function, and
   on-chain caps + dual-ledger solvency enforce the rest. **The only non-cryptographic
   components are optimistic external checks (OOV3) and attestation signatures (RA).**
   No server, no off-chain decision-maker, touches policy (§2.4).

Round 3 further narrows the optimistic surface: the statement registry contains **only
genuinely non-programmable facts** — text claims attest the user's (possibly private)
viewpoint inside the proof rather than becoming disputable statements, and the funding
policy never becomes an optimistic statement at all (§3.4.2).

Standing latent defects (fixed first, §7.1): the guest crate **does not build**
(`ra.bin` is included but absent), and `Store.requestCounter` has no getter so clients
cannot pre-compute request ids (the v2 envelope's explicit nonce fixes this by
construction).

---

## 1. Where we are — the machine as built

Grounding for everything below; read this section as "facts, verified against source".

### 1.1 Contracts (`src/Store.sol`, `src/Cell.sol`, `src/CellProxy.sol`)

| Fact | Source |
|---|---|
| Cells are deterministic: `Store.newCellProxy(bytes pubkey)` deploys `CellProxy{salt: keccak256(pubkey)}` (beacon proxy to an in-Store prototype) and records `cellPubKeys[cell]`. | `Store.newCellProxy` |
| Cell signature validation (`_rawSignatureValidation`): accepts (a) a **pre-minted sig bit** keyed `keccak256(hash, cell, signature)` in the Store's `sigs` bitmap, or (b) a **raw SLH-DSA-SHA2-128s** signature over the 32-byte hash against `owner.pkOfSender()`. ERC-1271 magic returned explicitly. | `Cell._rawSignatureValidation` |
| Cell is an OZ `Account` (ERC-4337, `entryPoint() = ENTRYPOINT_V09`) + OZ `draft-ERC7821` (batch execution authorized for `entryPoint`, `address(this)`, `owner()` = the Store) + a Multicall3 `fallback` delegate (self/Store only). `compelledCall`/`compelledTransfer` are **Store-only**. | `Cell` |
| `Cell.requestFunds(bytes fundsData)` (self-call only) → `Store.requestFunds(Cell, bytes)`: stores `Request{cell, fundsData}` under `id = keccak256(abi.encodePacked(address(cell), requestCounter, fundsData))`, emits `FundsRequested`, increments `requestCounter`. **Nothing is ever paid out.** | `Store.requestFunds` |
| `applyActions(bytes actions, address coinOwner)` (internal; only reachable via `applyActionsZK`) executes ops: `0x0` Mint(sig bit) · `0x1` Request-ops · `0x3` direct-Cell ops — sub-ops: `0x0` **Send** = `ERC20.transferFrom(coinOwner → cell)` · `0x1` **Compel** · `0x2` **CheckUserPubKey** · `0x3` **VerifyStmt** = settle an OOV3 assertion, pull `fee = bond >> 5` **from the Cell**, return `bond + fee` to `coinOwner` · top-level `0x2` **CheckSig** = **`SignatureChecker.isValidSignatureNow`** — which already supports ERC-1271 contract signers as well as ECDSA EOAs. | `Store.applyActions` |
| `applyActionsZK(actions, coinOwner, proof)` verifies a RISC0 receipt over the fixed `imageId` and `sha256(abi.encodePacked(actions))`, then applies. **This is the only effects path** — and this plan keeps it that way (§3.4). | `Store.applyActionsZK` |
| Optimistic oracle lane: `proposeExterns(externs, coinOwner)` asserts the **hardcoded** claimText `"The following is a valid Litecoin block hash:0x<hash>"` via `oov3.assertTruthWithDefaults(stmt, address(this))`, pulling the bond from `coinOwner`; `stmtsToIds[keccak256(stmt)] = {id, coinOwner}`. | `Store.proposeExterns` |
| Config: `setConfig(verifier, imageId, oov3)` owner-only; upgrade via `ERC1967Utils.upgradeToAndCall`. Store is `OwnableUpgradeable` behind `StoreProxy`. | `Store` |
| UMA OOV3 behaviors this plan depends on (canonical implementation): **bond = 2× final fee** of the default currency; **liveness is a deployment param** (canonical 1h); **`settle` reverts on an already-settled assertion** (not idempotent); **`settleAndGetAssertionResult` returns `false`** (does not revert) on disputed-false; on resolution-false the **disputer takes both bonds minus a burned 50% of one** (sent to UMA's own fee Store — a different contract that shares our name). | UMA OOV3 (interface vendored in `lib/uma-protocol`) |

### 1.2 Guest (`crates/batch-proof-risc0/src/main.rs`)

The guest commits a stream of `Op`s (= the on-chain `actions` byte stream). Two input ops:

- **`InputOp::SigHash`** — SLH-DSA sig over `data` → commits `CheckUserPubKey` + per-chunk
  `Mint` sig-bit ops (pre-authorizing (hash, sig) pairs).
- **`InputOp::Respond`** — the funding-request path, **already the context-attestation
  skeleton**: RA signature over the credential↔user binding (committed as an on-chain
  `CheckSig`); WebAuthn assertion verified **in-guest** with `challenge = keccak256(id ‖
  rpId)`; request-bound `CheckUserPubKey`; RA-signed merkle claim proofs; the Litecoin
  claim decodes a block, renders the canonical statement, and commits
  **`VerifyStmt(stmtHash)` — an optimistic statement embedded as a journal requirement** —
  plus the payout `Send`. **§3.4 generalizes exactly this `VerifyStmt` pattern.**

### 1.3 Gap table — mission vs machine

| Mission requirement | Machine today | Gap |
|---|---|---|
| Fund transactions depending on context | `requestFunds` records; ERC20 `Send` under ZK proof pulls from `coinOwner` | **Policy-driven advance (native float) + Store-funded ERC20 refund/reward** (§4) |
| Context attestation: platform passkey | WebAuthn verified **in-guest** ✓ | Reuse; expose via the wallitify passkey API (§5.2) |
| Context attestation: in-proof text checks | Litecoin blocks only | **v2 claim kinds: generic text content** (§3.3) |
| Centralized server, unnecessary for ordinary txs | RA signs credential registration only ✓ | Keep registration-only; define the RA service + `ra.bin` (§5.6, §7.1) |
| Non-programmable predicates (LTC/BTC), decentralized + generic | One hardcoded LTC statement, optimistic-bound via `VerifyStmt` ✓ | **Statement template registry** (§3.4.2) |
| Contract signatures everywhere (admins are smart accounts) | `CheckSig` via `SignatureChecker` is already ERC-1271-ready; owner/coinOwner roles are address-based | **Audit + tests now; Steel-proven 1271 in-guest later** (§3.6) |
| Waiting for effects | Nothing formal | Settlement sub-op + `sweepExpired` + lifecycle events (§4.3) |
| Refund, or give more than they started with | No Store-funded refund/reward | **Settle sub-op pays refund/reward from the Store's ERC20 holdings** (§4.3) |
| Policy entirely in ZK + on-chain | Amounts today are proof-bound but not policy-computed | **Guest = policy engine; multi-policy image registry; amounts are guest-validated claims** (§2.4, §4) |
| A wallet that can do all of this | Panels deploy/configure only; wallitify extension + `cellAdapter` exist | **Generic wallitify signature/passkey API + autolift wallet config** (§5) |

---

## 2. The capability — semantics

### 2.1 The funding lifecycle

```
 build statement v2 (cell, rpId, claimed policy, claims, ops)
        │
        ▼
 propose optimistic statements          ── for every optimistic-bound predicate:
        │                                  proposeExterns(stmt, coinOwner); bond (2× final
        │                                  fee) posted by coinOwner (the user, or a bond-
        ▼                                  liquidity third party). Liveness starts.
 Cell.requestFunds(fundsData v2)        ── Store decodes the claimed policy, solvency-
        │                                  checks both ledgers, ADVANCES the native gas
        ▼                                  float (if any), records obligation + reserves
 passkey ceremony (page origin)         ── challenge = keccak256(id ‖ rpId); the WebAuthn
        │                                  assertion becomes guest input (wallitify API)
        ▼
 Cell executes (userOps / batch)        ── gas is affordable (own float or advance)
        │
        ▼          ┌─────────── liveness elapses (undisputed) ────────────┐
 proving (host/Bonsai)   ∥   (parallel; the submission guard waits for both)
        │          └──────────────────────────────────────────────────────┘
        ▼
 guard: every VerifyStmt assertion settleable-and-true (eth_call dry-run) — else WAIT;
        │   disputed-false here ⇒ proof NOT submitted (it would revert, burning it)
        ▼
 applyActionsZK(policyId, actions, coinOwner, proof)
        │  — the guest program (policy engine, identity = imageId/policyId) has asserted
        ▼    the claimed amounts == policy(context); applyActions, in ONE transaction:
            ① settles each optimistic statement (idempotently — §3.4.4) via OOV3
            ② applies the proven effects (Send/Compel/…)
            ③ Settle: requires coin/refund/reward == the recorded obligation, then pays
              refund (+ reward) to the Cell in the policy's ERC20 from the Store's
              holdings; obligation closed
        ▼  …or, if expiry passes without a successful application:
 sweepExpired(id) (anyone)              ── Store compels the Cell to sweep back what
                                             remains of the advance; obligation closed
```

- **Advance** — bounded native-ETH gas float, optional per policy (`advance = 0`
  first-class: the user controls their Cell freely and can self-fund — OQ-2). Unspent
  remainder is recoverable (Store is the Cell's ERC-7821 owner).
- **Refund / reward** — **ERC20 coins held by the Store** (OQ-1), computed by the guest
  per the policy program and asserted equal to the envelope's claimed amounts (§2.4);
  payout = `coin.transfer(cell, refund + reward)` to the Cell — the user *is* the Cell
  (OQ-2). Fixed policy amounts in v1; measured-gas variant deferred (OQ-6).
- **Expiry** — unapplied obligations are swept (recover unspent advance; no payout).

### 2.2 Solvency invariant (the "enough to give" constraint)

```
reservedNative                 =  Σ over open obligations of advance
reservedPayout[coin]           =  Σ over open obligations of (refund + reward)

INVARIANT (at requestFunds):
    reservedNative    + advance          ≤ address(store).balance
    reservedPayout[c] + refund + reward  ≤ c.balanceOf(store)      for the policy's coin
```

Worst-case reservation ⇒ settle payouts can never revert for insolvency. Caps bound any
single Cell's share (§4.4). Bonds are `coinOwner`'s concern, not the Store's solvency.

### 2.3 Predicate resolution strategies (one proof, mixed lanes)

| Strategy | What it covers | Verified by | Centralized dependency |
|---|---|---|---|
| **In-ZK** | Programmable checks: passkey signature, merkle membership, **text content checks**, policy evaluation, arithmetic | the guest; RISC0 receipt over the policy's `imageId` | None (prover availability only) |
| **Optimistic-bound statement** *(journal requirement)* | Non-programmable predicates: Litecoin/Bitcoin consensus facts, "did X happen" claims | guest commits `VerifyStmt(stmtHash)`; `applyActions` settles the OOV3 assertion; bond + dispute game | Bond liquidity; UMA voters as resolver |
| **Contract signatures (ERC-1271)** | Any signer that is a smart account (RA-as-contract, credential bindings, third-party attestations, admin flows) | on-chain `SignatureChecker` in `CheckSig` (works today) → later **Steel** proves the 1271 view call in-guest (§3.6) | the account's own validation logic |
| **RA (server)** | Credential `id ↔ user` binding at enrollment; opt-in exotic facts | on-chain `CheckSig` (EOA or 1271 contract) | **One signature at enrollment**; not per-transaction |
| **Steel (future in-ZK)** | Ethereum-state facts (view-call proofs against block-committed state via `risc0_steel::EvmEnv`) | guest (Steel) + RISC0 receipt | None |

Because optimistic predicates are **isolated claim kinds bound as journal requirements**,
migrating a predicate to **Steel** (or any future ZK-resolvable form) is a guest/imageId
change only: the v2 envelope, on-chain op stream, and funding accounting don't move.

### 2.4 Where policy lives — the non-cryptographic surface

The funding policy (what contexts earn what) has exactly three enforcement layers, and
**nothing else**:

1. **In the guest (ZK)** — the guest program *is* the policy engine. It evaluates the
   context (passkey ✓, claims ✓, effects ✓) and computes the policy output
   `f(context) = (coin, refund, reward)`; it commits `Settle` with **its** amounts and
   asserts they equal the envelope's claimed amounts. Mismatch ⇒ proof failure ⇒ nothing
   applies. `imageId` = policy identity; the Store's policy-image registry (§4.1) lets
   several policies coexist (`applyActionsZK(policyId, …)`), each registered owner-gated.
2. **On-chain** — caps, dual-ledger solvency, obligation↔Settle equality, expiry, sweep.
   No discretion anywhere.
3. **Nothing else.** The extension builds statements but is untrusted (the guest re-
   derives everything from bytes). **The only non-cryptographic components are the
   optimistic external checks (OOV3 bond/dispute economics) and attestation signatures
   (the RA's enrollment signature, verified on-chain).** There is no policy server, no
   scorekeeper, no oracle of "how much" — only "what happened."

---

## 3. Revised proof statement (v2)

### 3.1 What exists today (to be revised, not discarded)

1. **`funds_data` framing**: `rpId ‖ 0xff ‖ op-bytes…` — unversioned, one claim kind.
2. **The OOV3 claimText**: hardcoded Litecoin sentence, rendered in two lockstep places
   (`proposeExterns`, guest).
3. **Guest input** `InputOp::Respond{user, ctr, funds_data, claim_data, cred, cred_sig,
   response}` — the effective structured statement.

### 3.2 v2 envelope — canonical machine statement

Byte-exact layout in Appendix A; encoders shared as golden-vector-tested TS + Rust +
forge fixture:

```
magic   = "ALT2"                            // version gate; absence ⇒ legacy parse
rpId    = u16-len ‖ bytes ‖ 0xff            // framing kept for legacy prefix-parse symmetry
policy  = advance(u128) ‖ coin(addr20) ‖ refund(u128) ‖ reward(u128) ‖ expirySeconds(u64)
policyId= bytes32                           // which guest policy program must evaluate this
nonce   = u64                               // explicit; §7.1 defect #2
claims  = count(u16) ‖ ( kind(u8) ‖ len(u32) ‖ body )*
ops     = the existing funding/effect op stream (unchanged semantics)
```

- **Policy fields are claims.** The envelope declares `(advance, coin, refund, reward)`;
  the guest asserts they equal its policy output for the proven context (§2.4); the
  Store reserves against the claimed amounts at request time and requires the Settle
  sub-op's amounts to equal the recorded obligation.
- **`policyId`** selects the guest policy program (§4.1 registry; `0x0` = the default
  imageId). The proof is verified against `policyImages[policyId]`.
- **`nonce`** makes the guest-visible id derivable off-chain without reading
  `requestCounter`.

### 3.3 Claim kinds

Each claim declares its resolution strategy (§2.3):

| Kind | Strategy | Body | Guest evaluation |
|---|---|---|---|
| `0x00` — litecoin-block *(legacy, kept)* | content in-ZK + **optimistic-bound stmt** | target ‖ block ‖ merkle path | as today |
| `0x01` — **text-content** *(new)* | **in-ZK** | origin ‖ contentDigest ‖ checks | digest equality + origin ⊆ rpId registrable domain + checks — **viewpoint attestation**: binds the web scaffolding around the user's (possibly private) seen content; never an optimistic statement (§3.4.2) |
| `0x02` — registry-fact (existing OOV3 statement) | **optimistic-bound stmt** | stmtHash | commits `VerifyStmt(stmtHash)` |
| `0x03` — RA-attested fact *(opt-in)* | attestation signature | subject ‖ payloadDigest ‖ sig | commits `Op::CheckSig{addr: RA, …}` — **RA may be an EOA or a 1271 contract** (§3.6) |
| `0x04` — **extern-statement** *(new)* | **optimistic-bound stmt** | templateId ‖ params | renders canonical claimText via the template registry → commits `VerifyStmt(keccak256(claimText))` |

**Text checks** (v1): `equals`, `contains`, `sha256-eq`, `max-len`; content capped
(64 KiB) to bound zkVM cycles. The **extension captures** page text, origin-pinned by
the passkey ceremony's rpId — passkey pins origin+session, text checks pin content.

### 3.4 Optimistic statements inside the proof — the generalized pattern

The owner's direction: **optimistic checks for predicates difficult to prove in ZK,
embedded as journal requirements — never a proof-less alternative lane.** Every funding
flow ends in `applyActionsZK`; what differs per predicate is *who* vouches for it.

#### 3.4.1 Mechanics (generalized from today's Litecoin path)

1. **Propose**: anyone calls `proposeExterns` (generalized to template-rendered
   statements) → `assertTruthWithDefaults` → bond pulled from `coinOwner` → liveness.
2. **Prove**: the guest commits `VerifyStmt(keccak256(stmt))` — the journal requirement:
   "the following effects are valid only if this statement settles true."
3. **Apply**: `applyActions` sub-op 0x3 settles the assertion, requires `true`, pays
   `fee = bond >> 5` from the Cell, returns `bond + fee` to `coinOwner` — inside the same
   transaction as the effects and the funding Settle.

#### 3.4.2 Statement template registry

Versioned registry shared by guest + TS (golden-vector-tested); byte-identity between
propose-side and guest-side rendering is what makes `keccak256(stmt)` the shared key —
the registry is a **governed artifact** (new template ⇒ new guest imageId + encoder
release). The registry contains **only genuinely non-programmable facts** — things a zkVM
cannot verify and a contract cannot check:

```
template 0: litecoin-block-hash  → "The following is a valid Litecoin block hash:0x<hex>"   (legacy byte-compat)
template 1: bitcoin-block-hash   → "The following is a valid Bitcoin block hash:0x<hex>"    (example next entry)
```

**What deliberately gets no template:**

- **The funding policy** (draft template 3 dropped). Policy is entirely ZK + on-chain
  (§2.4): the guest computes the amounts and the Store enforces obligation equality,
  caps, and solvency. There is nothing for a disputer to judge — an optimistic "this
  policy was followed" statement would only add a subjective surface nobody can
  adjudicate by hand.
- **Text claims** (draft template 2 dropped). Text **correlates with the user's actual
  viewpoint** — the web scaffolding around what they saw and consented to. The viewpoint
  itself may be private (the ZK proof keeps only the digest on-chain), while the
  scaffolding around it is attested: the passkey ceremony binds origin + session, and
  the in-ZK text checks (kind `0x01`) bind content — no oracle question involved.
  Making text an optimistic statement would be load-bearing in exactly the wrong place:
  page text cannot capture effects (say, *a refunded swap to a designated address* —
  that is a chain fact, proven by the ZK proof and verified on-chain, not a string a
  disputer can adjudicate). So text informs the in-proof policy engine; it never gates
  effects through the oracle.

**Granularity note**: most funding statements need *no* optimistic statement at all
(passkey + text are in-ZK; policy is ZK + on-chain). Optimistic-bound statements exist
for the Litecoin/Bitcoin class — economic resolution as the decentralized way to vouch
for a fact a zkVM can't prove.

#### 3.4.3 Ordering guard: never burn a proof on a disputed statement

OOV3 `settleAndGetAssertionResult` **returns `false`** (does not revert) for
disputed-false → our `require` fails → **the whole `applyActionsZK` reverts, burning a
real proof's gas**. The extension pipeline MUST, before submitting, dry-run that every
`VerifyStmt` assertion is settleable-and-true; submit only when green. (Soft guard — a
dispute can still race submission; that's the market working.)

#### 3.4.4 Idempotency + dedup: two settle hardenings

OOV3 `settle` **reverts on already-settled** assertions; two `VerifyStmt`s for one
statement in one stream would revert on the second. Defenses:

1. **Guest dedup**: at most one `VerifyStmt` commit per stmtHash per stream (`BTreeSet`).
2. **Store-side idempotent settle** (§4.3): sub-op 0x3 reads `getAssertion(id)` first; if
   settled, requires `getAssertionResult(id)` instead of re-settling. Same outcome, no
   revert, no double fee.

#### 3.4.5 Parallelism: liveness and proving overlap

Liveness (canonical 1h; deployment param) dominates latency; proving is concurrent.
Sequence: build → **propose first** (clock starts) → ceremony → prove → poll both →
submit on (liveness green ∧ proof done). Devnet MockOOV3 liveness: seconds.

#### 3.4.6 Bond economics: self-sovereign vs bond market

Bond = **2× final fee** of the chain's default bond currency (mainnet USDC: order
$1,000 float per assertion — this *prices* optimistic predicates; keep them few).
`coinOwner` is just an allowance: the user can self-bond (fully sovereign; returned +fee
on settle — fee from their Cell), or a third party bond-markets it. The Cell must hold a
small float of the bond currency for the `bond >> 5` fee per settled statement (§5.4
tops it up). Disputed-false pays the disputer both bonds minus burn — false statements
fund their own policing. *(UMA's fee-collector contract is also named "Store" —
unrelated to ours.)*

#### 3.4.7 Migration note (Steel)

Predicates isolated in claim kinds can change resolution strategy without touching the
envelope or on-chain ops. Ethereum-state predicates resolved optimistically today can
become **in-ZK via Steel** (`risc0_steel`: view-call proofs against block-committed
state). Swap = guest code + policy image + encoder release. This is why the
journal-requirement design is kept — and why contract-signature checks (§3.6) get the
same treatment.

### 3.5 Compatibility

- `Store.applyActions` treats `fundsData` opaquely (`keccak256` equality) — v2 needs no
  change there.
- Legacy `proposeExterns` / Litecoin claim kind keep working verbatim; the guest
  version-gates on `ALT2`.
- All settlement rides `applyActionsZK`; the only new on-chain surface is funding
  accounting, the idempotent-settle hardening, and the policy-image registry.

### 3.6 Signatures across the system — the contract-signature posture

**Owner direction:** support contract signatures, first in the existing verify/apply
payload, later in Steel, across the entire system — admin accounts and other authority
roles are smart accounts.

What this means concretely:

- **The verify/apply payload already supports contract signers.** Top-level op `0x2`
  CheckSig uses OZ `SignatureChecker.isValidSignatureNow` — ECDSA for EOAs,
  `isValidSignature` (ERC-1271) for contracts. The guest commits `CheckSig{addr, hash,
  sig}` without caring which; the chain verifies. **Round-2 work here is audit + tests,
  not redesign**: an RA-as-smart-account end-to-end test (mock 1271 signer), a
  smart-account `coinOwner` flow, and a regression pass over every signature-consuming
  path.
- **Roles are address-based by construction and smart-account-safe**: Store owner
  (Ownable — caller-based; a Safe/multisig works today), `coinOwner` (address +
  `transferFrom`/allowance — contract-safe), RA (an address whose sigs are checked via
  `CheckSig` — 1271-ready today), deploy-time owners (the panels' Safe flow already
  exists).
- **Cell identity stays asymmetric-keyed**: a Cell's controller is the holder of its
  SLH-DSA pubkey's seed; custody of that seed may itself be an MPC/smart-custody scheme
  (OQ-8) — the Cell contract needn't change.
- **Later, in Steel**: the guest can prove `isValidSignature(hash, sig) == 0x1626ba7e`
  in-ZK (Steel view-call proof against a committed block) and commit the result instead
  of an on-chain `CheckSig` — saving gas and enabling off-chain resolution. This is a
  guest/policy-image change only (same migration property as §3.4.7); tracked as a P8
  candidate, not P7 scope.

**Audit result (T-8.5)**: every signature-consuming path is ERC-1271-ready or
caller-based — `CheckSig` via `SignatureChecker` (contract + EOA tested), RA binding
via `CheckSig` (RA-as-contract tested), `coinOwner` via allowance (contract coinOwner
tested), Store admin via `Ownable` `msg.sender` (contract owner tested). The only
asymmetric-keyed surface is Cell identity (SLH-DSA), by design.

---

## 4. Contract changes

### 4.1 Types and storage (Store)

```solidity
struct FundingPolicy {
    uint128 advance;           // native-ETH gas float (0 = none)
    address coin;              // payout ERC20 (Store's own holdings)
    uint128 refund; uint128 reward; uint64 expirySeconds;
    bytes32 policyId;          // guest policy program (0x0 = default imageId)
    uint64 nonce;
}
struct Obligation {
    Cell cell; FundingPolicy policy; bytes32 statementDigest;
    uint64 requestedAt; uint8 status;              // Open | Settled | Swept
}
mapping(bytes32 => Obligation) obligations;
uint256 reservedNative;
mapping(address coin => uint256) reservedPayout;
mapping(bytes32 policyId => bytes32 imageId) policyImages;   // policy registry (§2.4)
uint128 public maxPerRequestNative; uint128 public maxPerCellOpenNative;
uint128 public maxPayoutPerRequest;
mapping(Cell => uint256) openPerCellNative;
```

Events: `FundingAdvanced`, `FundingSettled`, `FundingSwept`, `FundingCapsSet`,
`PolicyRegistered(policyId, imageId)`; `Deposit(coin, from, amount)` (cosmetic — direct
transfers already credit the Store).

### 4.2 `requestFunds(bytes fundsData)` — same signature, new behavior

Legacy bytes: record-only, as today. For `ALT2` bytes:

1. Decode policy; require caps (`advance ≤ maxPerRequestNative`,
   `openPerCellNative[cell] + advance ≤ maxPerCellOpenNative`,
   `refund + reward ≤ maxPayoutPerRequest`, `policyImages[policyId] != 0` or
   `policyId == 0`).
2. **Solvency checks** (§2.2) against both ledgers.
3. If `advance > 0`: `cell.call{value: advance}("")`.
4. Record obligation; bump reservations; emit `FundingAdvanced`.

### 4.3 Settlement, expiry, clawback

```solidity
// Settle sub-op (op 0x1 sub-op 0x4), guest-committed, executed inside applyActions,
// atomically with effects:
//   Settle { coin, refund, reward } → require equality with the recorded obligation;
//   coin.transfer(cell, refund + reward) from Store holdings; close obligation.

function sweepExpired(bytes32 id) external;   // anyone, after expiry, if Open

// Overload (policy-aware); the legacy signature keeps default imageId:
function applyActionsZK(bytes32 policyId, bytes calldata actions, address coinOwner, bytes calldata proof) external;
```

- **Settle sub-op** is the only payout path — deliberately no proof-less settle (§3.4).
  Equality-with-obligation on-chain is the enforcement half of "policy in ZK" (§2.4).
- **Sweep** recovers the unspent advance via compelled `cell.execute` (Store is owner);
  capped at the advance (OQ-5 stands); shortfall absorbed.
- **Idempotent statement settle** (§3.4.4): sub-op 0x3 reads first; settled ⇒ require
  stored result instead of re-settling.

### 4.4 Caps, policy registry, config (owner)

`setFundingCaps(…)` — devnet defaults 0.05/0.2 ETH + per-deployment coin cap (OQ-10
stands). `registerPolicy(policyId, imageId)` / `revokePolicy(policyId)` owner-gated —
**policy governance is the Store owner's one lever**, mirroring `setConfig`. Devnet
starts with a single default policy.

### 4.5 Cell changes

**None required.** Documented requirement: the Cell should hold a small bond-currency
float for `bond >> 5` settle fees on statement-bearing flows.

### 4.6 Guest changes (v2)

1. Version-gated envelope parse (`ALT2`), policy + nonce + policyId extraction,
   guest-visible id from the nonce.
2. **Policy engine**: `f(context) → (coin, refund, reward)`; assert the envelope's
   claimed amounts equal it; commit `Settle` with the computed amounts.
3. Claim kinds: `0x01` text-content, `0x04` extern-statement; legacy `0x00` untouched.
4. **`VerifyStmt` dedup** per stmtHash per stream (§3.4.4).
5. **Fix the build**: commit the RA dev identity as source hex (§7.1).
6. `SigHash` and Litecoin lanes untouched.

---

## 5. Web extension plan

### 5.1 What we build on

- **wallitify MV3 extension** — merged EIP-1193 provider, Svelte 5 + m3-svelte UI,
  approval-popup flow; wallet protocol seam with typed request kinds.
- **`@mythdao/wallet-adapters` `cellAdapter`** — `Store.newCellProxy` factory, ERC-7821
  batch, ERC-1271 `raw` (SLH-DSA). Proven by P5 + T-6.4.
- **The T-6.4 e2e harness** and **in-browser SLH-DSA** (`@noble/post-quantum/slh-dsa.js`,
  interop forge-pinned).

### 5.2 The generic wallitify signature/passkey API

**Owner direction:** a custom extension and/or a generic API for wallitify to mint
signatures and check passkeys. The design lands the API first (everything else is a
consumer):

New wallet-protocol request kinds (same seam as `signMessage`/`signTypedData`):

```
mintSignature { scheme: "slh-dsa-sha2-128s" | "ecdsa-secp256k1" | "passkey",
                digest | message, account } → bytes
passkeyAssertion { rpId, challenge, mode: "get" | "create",
                   allowCredentials?, userBinding? }
                 → { clientDataJSON, authenticatorData, signature,
                     credentialId, userHandle, publicKey? }   // raw bytes — hashed guest-side
```

- Implemented by **wallets** (adapters): the autolift wallet implements
  `mintSignature("slh-dsa-sha2-128s")` (noble, in-browser); sphinc-wallet gets the same
  scheme for free — cross-repo consistency with the existing adapter seam.
- `passkeyAssertion` is implemented by the **extension core** (the passkey inject,
  §5.3) and routed like any other capability, with scheme-aware approval UI.
- Consumers: the autolift statement builder (§5.4) — and any future dapp/wallet that
  needs ceremony-grade WebAuthn bytes rather than a DOM API.

### 5.3 Passkey inject (extension core)

- **Ceremony on the page's origin.** rpId must be a registrable domain of the ceremony
  origin (platform authenticators enforce this; extension origins are not registrable
  domains), so the ceremony runs **in the page**, orchestrated by a MAIN-world content
  script; the service worker coordinates and returns raw `clientDataJSON`,
  `authenticatorData`, `signature` to the requester.
- **Challenge derivation** (must match the guest): `id = keccak256(cell ‖ nonce_be ‖
  fundsData)`, `challenge = keccak256(id ‖ rpId)`. Statement built first; challenge
  computed last; ceremony runs last.
- **Enrollment** (`create`, once per browser/cell): `user.id` = the 32-byte binding the
  guest checks; the **RA signs** `keccak256(cred.id ‖ cred.user_id ‖ cell)` — contacted
  **only here**.
- **Spike (T-8.8a)**: MV3 reality-check; fallback = extension-hosted ceremony page.
  E2E: CDP `WebAuthn.addVirtualAuthenticator` (§6).

### 5.4 The autolift wallet + statement pipeline

- **The autolift extension is a wallitify wallet configuration** (cellAdapter +
  SLH-DSA signer + statement-builder UI), per §5.2's API; a **standalone custom-extension
  build** remains an option if UX or distribution demands it (decision point OQ-17).
- Pipeline: intent → policy select (policyId; amounts *suggested* by the encoder's copy
  of the policy function, guest-validated) → claims (text capture; extern templates only
  when configured — §3.4.6 bond pricing) → **propose first** (user self-bonds via
  coinOwner allowance, one click; bond-currency float top-up surfaced) → envelope →
  request id → challenge → **ceremony** → prove (local host dev / Bonsai prod) →
  **guarded submit** (§3.4.3: every `VerifyStmt` settleable-true, then
  `applyActionsZK(policyId, …)`; permissionless submission preserved).
- **Effect-wait UI** (m3-svelte): `building → proposed (liveness countdown) → passkey ✓
  → advanced → executing → proving → submitted → effects applied → settled: refund R /
  reward W in <coin> — or expired → swept`; event/state-driven, survives SW restarts.

### 5.5 Waiting for effects — the loop contract

Submission is permissionless; waiting is observation, not obligation — a watcher bot can
submit; `sweepExpired` returns the float if nothing lands. Store-side risk bounded; UX
honest.

### 5.6 The RA service (minimal, enrollment-only)

Tiny endpoint (dev: `autolift/scripts/ra/`; hosted later): verifies a WebAuthn
**attestation** for a cell's pubkey, returns `cred_sig`. May itself be an EOA *or a
smart account* (§3.6 — the on-chain check is `SignatureChecker`, so a 1271 RA works
unchanged). Rate-limited per origin/device (§7). `ra.bin` = its check address; rotation
⇒ new policy image (`registerPolicy`).

---

## 6. Testing & e2e

| Layer | What | Harness |
|---|---|---|
| Forge | v2 decode, caps, dual-ledger solvency, Settle payout in coin from Store holdings + obligation equality (mismatch reverts), dispute-false ⇒ no payout, `sweepExpired` recovery + shortfall, legacy `funds_data` unchanged, **idempotent re-settle**, duplicate-`VerifyStmt` tolerance, **RA-as-1271-contract end-to-end** (mock signer), smart-account `coinOwner` flow, policy registry (register/revoke/wrong-policyId reverts) | `Autolift.t.sol` style + `MockRiscZeroVerifier` + `MockOOV3` + MockERC20 + mock 1271 signer |
| Forge↔TS↔Rust golden vectors | v2 envelope + statement template rendering + **wallitify API message shapes** byte-identical across implementations | `test/.vectors/` JSON |
| Rust | guest unit: challenge binding, text checks, **policy function (envelope==f(context))**, size caps, stmt dedup, legacy lanes | guest tests + dev-mode host runner (T-8.7) |
| Extension e2e | full loop on Anvil: virtual authenticator enrollment → dev RA → statement with an extern claim → propose → liveness → dev-mode proof → guarded submit → **ERC20 refund/reward on the Cell asserted**; dispute-false variant proving the guard; **passkey + signing exercised through the wallitify API kinds** (not internals) | wallitify harness pattern (T-6.4) + CDP virtual authenticator |

---

## 7. Security analysis (review focus)

### 7.1 Latent defects surfaced by this plan — fix first

1. **The guest crate does not build**: `main.rs` `include_bytes!("ra.bin")` references an
   absent file. Commit the RA dev identity as source hex; restore the build — blocking
   T-8.6.
2. **`Store.requestCounter` has no getter** — clients cannot pre-compute request ids,
   which the passkey challenge requires. The v2 nonce fixes this by construction; also
   add a `requestCounter()` view for bookkeeping.

### 7.2 Threats and mitigations

- **Sybil** — passkeys are free; rewards are the magnet. Mitigations: RA enrollment
  rate-limits + per-credential reward caps (`keccak256(cred.id)`); passkeys pin
  *presence at an origin*, not personhood. AAGUID policy optional.
- **Griefing (advance, never settle)** — caps + expiry sweeps + reservation model;
  sweep-penalty variant deferred (OQ-7).
- **Proof burning via disputes** — §3.4.3 guard + §3.4.4 idempotent settle.
- **Clawback enforceability** — Store is Cell owner ⇒ compelled recovery of the unspent
  advance; spent gas absorbed by the reserve (§2.2).
- **Policy substitution (envelope lies)** — the envelope's amounts are claims; the guest
  asserts they equal `f(context)` and the Store requires Settle==obligation; a forged
  statement gets no valid proof (§2.4).
- **Policy governance capture** — `registerPolicy` is owner-gated like `setConfig`; a
  compromised owner registers a malicious policy ⇒ treat owner keys with the same care
  as upgrade keys (Safe, per deploy conventions).
- **Statement/UI mismatch** — UI shows the parsed statement before the ceremony; signing
  the challenge is consent. Approval popup gains a "context funding" section.
- **Prover availability/censorship** — validity proofs are trustless; permissionless
  submission + multiple provers.
- **RA compromise** — limited to enrolling rogue credentials; rotation = new policy
  image. Revocation list deferred (OQ-9).
- **Oracle economics** — bond from `coinOwner`, fee from the Cell, disputer paid on
  false. Rewards stay below plausible dispute economics (policy review).
- **Reorg/expiry races** — status-checked settle/sweep; idempotent-safe.

---

## 8. Milestones (becomes P7 / T-8.x on approval)

| Task | Deliverable | Depends on |
|---|---|---|
| **T-8.1** v2 statement spec + encoders | §3 finalized; TS (deploy-kit) + Rust + forge fixture; golden vectors incl. templates | — |
| **T-8.2** Store funding core | §4.1/4.2: decode, caps, dual-ledger solvency, advance, events, policy registry + forge tests | T-8.1 |
| **T-8.3** Store settle/clawback | §4.3: Settle sub-op (obligation equality), `sweepExpired`, **idempotent sub-op 0x3** + forge tests | T-8.2 |
| **T-8.4** Extern-statement generalization | §3.4: template registry (legacy byte-identical), generalized `proposeExterns`, MockOOV3 lifecycle tests | T-8.2 |
| **T-8.5** Contract-signature sweep | §3.6: SignatureChecker audit of every sig path; RA-as-1271 + smart-account coinOwner e2e tests; admin-role documentation | T-8.3 |
| **T-8.6** Guest v2 | §4.6: `ALT2` parse, text claims, extern statements, Settle commit, **policy engine**, dedup, **ra.bin fix**, legacy untouched | T-8.1 |
| **T-8.7** Host prover runner | `crates/batch-proof-host` (risc0-build, dev-mode prove CLI) + CI artifact | T-8.6 |
| **T-8.8** wallitify signature/passkey API | §5.2/5.3: protocol kinds (`mintSignature`, `passkeyAssertion`), extension-core passkey inject, scheme-aware approvals, golden vectors | — |
| **T-8.9** Autolift wallet + pipeline | §5.4: wallitify wallet config (cellAdapter + SLH-DSA `mintSignature`), statement builder, propose-first ordering, guarded submit, effect-wait UI | T-8.3, T-8.4, T-8.8 |
| **T-8.10** Extension e2e | §6 full loop on Anvil (virtual authenticator); dispute-false variant | T-8.7, T-8.9 |
| **T-8.11** Custom-extension decision point | Build/configure matrix; standalone build only if it wins (OQ-17) | T-8.9 |
| **T-8.12** Docs + audit pass | README/docs, threat-model re-verified, MASTER-PLAN integration | all |

Slicing: contract-first (T-8.1–8.5 behind forge), guest+prover next (T-8.6–8.7, long
pole), extension last (T-8.8–8.10) on the proven harness.

---

## 10. Implementation deviations (as built)

- **Policies are data, not images (plan §2.4 revision).** Exactly one guest image per
  version (`setConfig`'s imageId); a policy is a 50-byte document
  (`maxAdvance ‖ maxRefund ‖ maxReward ‖ minClaims ‖ requireKindsMask`, big-endian)
  supplied as guest input with a Merkle proof (`leaf = keccak256(policyId ‖ data)`,
  index-bit fold, zero-padded perfect tree) against the root registered per policyId
  in the FundingCore (`policyRoots`; `registerPolicy`/`revokePolicy` unchanged in
  shape). The guest commits the root as the journal's 32-byte prefix (before the
  actions; the Steel commitment remains the suffix) and enforces the document against
  the envelope + proven claims; the chain slices the prefix and checks the
  registration. `policyId == 0` keeps the legacy no-policy path (guest-side
  policy-zero + no prefix). The host CLI gains a `policy` encode op and a
  `policy-root` tree builder.
- **Steel migration implemented (OQ-13 → done).** The pure view checks (CheckSig,
  CheckUserPubKey) verify in-guest against a Steel-committed block: the guest
  accumulates every view check it commits, requires the host's declarations to equal
  that set, verifies them via Steel (cellPubKeys view call; ERC-1271 isValidSignature
  for contract signers; secp256k1 ecrecover for EOAs), and appends the 96-byte Steel
  commitment to the journal. The actions stream is unchanged. On-chain,
  `applyActionsZK(policyId, journal, coinOwner, proof, steel)` validates the commitment
  (block claim, recent blockhash, configured chain config id on the FundingCore) and
  skips the on-chain re-checks; the 3-arg fallback path (and `steel=false`) runs every
  check on-chain — the fallback stays live, and zeroing `steelConfigId` re-forces it.
  risc0-steel v3.0.0 is vendored with revm's c-kzg dropped (blst needs libc; absent on
  the zkVM target). VerifyStmt's truth check is NOT migrated — it rides the settlement
  effect, which must run on-chain regardless.
- **ApplyCore delegatecall split.** The actions interpreter + proof verification live
  in `src/ApplyCore.sol`, executed under delegatecall (a live steel flag made LLVM
  specialize the interpreter per entry point, blowing EIP-170; the split also gives
  permanent headroom — Store 22.3 KiB, ApplyCore 5.5 KiB, FundingCore 4.6 KiB).
  `src/StoreState.sol` holds the complete storage layout shared by both (declaration
  order IS the layout); an unwired applyCore fails closed (delegatecall to zero would
  succeed vacuously).

- **FundingCore split.** The Store crossed EIP-170's 24 KiB once the funding surface
  landed; the ledger (obligations, reservations, caps, policy registry) lives in
  `src/FundingCore.sol`, deployed standalone and wired by `setFundingCore` (owner). The
  Store's public surface is unchanged; readers use `store.fundingCore()`.
- **Sweep mechanism.** `sweepExpired` recovers via the new Store-gated
  `Cell.compelledTransferNative` — OZ's draft-ERC7821 base authorizes only
  `address(this)` (the planned compelled-`execute` path never existed).
- **Guest commit order.** The guest commits `Settle` BEFORE `VerifyStmt` entries: the
  statement settle pulls its `bond >> 5` fee from the Cell, which is only funded by the
  Settle (atomicity makes the order safe).
- **Cell self-call.** `Cell.requestFunds` is the one-arg entry; the funding userOp calls
  the Cell, which forwards to the Store.
- **Extension packaging (OQ-17 → decided).** The autolift wallet ships as a wallitify
  built-in wallet config (internal in-process registration — extension pages can't host
  the stub; MV3 service workers can't dynamic-import; vite's modulepreload helper is
  window/document-dependent). No standalone build needed.
- **Environment fixes found en route**: `adapters/userop.ts` used `Buffer` at module top
  level (fatal in MV3 SWs; now `toUtf8Bytes`); the passkey stub accepts SPKI DER keys
  (Chrome's virtual authenticator) alongside COSE; the guest previously could not build
  for the zkVM target at all (ra.bin missing; caden→ring and litecoin→secp256k1-sys are
  target-incompatible — WebAuthn P-256 verification and Litecoin block decoding are now
  hand-rolled in-guest); the canonical statement render is OZ minimal-length hex
  (leading-zero latent bug fixed across TS/Rust/contract).

## 9. Decisions and open questions

### 9.1 Decided (owner review rounds 1–2)

| Q | Decision |
|---|---|
| **OQ-1** — Reward source | **ERC20 coins held by the Store**; per-coin solvency against `balanceOf(store)`. |
| **OQ-2** — Refund target | **The Cell.** The user *is* the Cell; self-funded gas is first-class; advances optional. |
| **OQ-3** — Optimistic checks | **In-proof journal requirements** (generalized `VerifyStmt` + template registry); never a proof-less lane. Steel migration path kept open. |
| **OQ-18** — Text/policy optimistic templates | **Dropped.** The registry covers only non-programmable facts (LTC/BTC class); text is in-ZK viewpoint attestation (private viewpoint, attested scaffolding); policy has no optimistic statement (ZK + on-chain only). |
| **OQ-5** — Sweep surface | **Cap-only sweep**, documented. |
| **OQ-10** — Caps defaults | **0.05 ETH / 0.2 ETH** native caps (devnet); coin payout cap per deployment. |
| **OQ-14** — Contract signatures | **System-wide posture**: existing payload already ERC-1271-ready (SignatureChecker); audit+tests now; Steel-proven 1271 in-guest later. |
| **OQ-15** — Signature/passkey minting | **Generic wallitify API** (`mintSignature`, `passkeyAssertion` protocol kinds); autolift wallet consumes it; standalone custom-extension build optional. |
| **OQ-16** — Policy placement | **Entirely in ZK + on-chain**: guest = policy engine (imageId = policy identity, multi-policy registry); amounts are guest-validated claims; only non-cryptographic components are optimistic external checks + attestation signatures. |

### 9.2 Open

- **OQ-4** — Id derivation: envelope nonce (default) vs `requestCounter()` view + retry.
- **OQ-6** — Measured-gas refunds: fixed amounts v1 (default); measured deferred?
- **OQ-7** — Sweep penalty: 100% recovery (default) vs small burn?
- **OQ-8** — SLH-DSA seed custody: extension-local v1 (default); hardware/MPC deferred?
- **OQ-9** — RA revocation lists: defer (default) vs ship `revokedCreds` day one?
- **OQ-11** — Bond poster default: self-bond (default) vs bond-liquidity third party?
- **OQ-12** — Bond-currency fee float UX: silent top-up (default) vs surfaced?
- **OQ-13** — Steel timing: first Ethereum-state predicate migration after P7 (default)?
- ~~**OQ-17** — Extension packaging~~ → **decided (T-8.11)**: wallitify built-in wallet
  config. The e2e proves the full loop through it; a standalone build would duplicate the
  provider merge, approval UI, and ceremony plumbing for no capability gain.

---

## Appendix A — v2 encoding sketches

### A.1 `fundsData` v2 (byte-exact draft)

```
offset  field
0       magic "ALT2"                      (4 bytes)
4       rpIdLen  u16 be                   (2)
6       rpId     bytes                    (rpIdLen)
        0xff                              (1) — legacy framing separator
        advance  u128 be                  (16)   — native-ETH gas float (0 = none)
        coin     addr20                   (20)   — payout ERC20
        refund   u128 be                  (16)
        reward   u128 be                  (16)
        expirySeconds u64 be              (8)    — relative; Store adds block.timestamp
        policyId bytes32                  (32)   — guest policy program (0x0 = default)
        nonce    u64 be                   (8)
        claimsCount u16 be                (2)
        claims   (kind u8 ‖ len u32 be ‖ body)*
        ops      … existing op stream (unchanged)
```

Text-content claim body (`0x01`): `originLen u16 ‖ origin ‖ contentDigest 32 ‖
checkCount u16 ‖ ( checkTag u8 ‖ len u32 ‖ check bytes )*`

Extern-statement claim body (`0x04`): `templateId u16 ‖ paramLen u32 ‖ params`

### A.2 Statement templates (canonical claimText renderers)

Per §3.4.2; byte-stable across TS/Rust/forge (golden-vector-tested). `keccak256(stmt)`
keys `stmtsToIds`.

### A.3 Guest input additions

```
InputOp::Respond (v2) — same shape; funds_data carries ALT2; claim_data carries claim
  bodies behind merkle roots; the policy engine asserts envelope amounts == f(context);
  new committed sub-op:
    UserOp::Settle { coin: addr20, refund: u128, reward: u128 }   → on-chain op 0x1 sub-op 0x4
  VerifyStmt commits deduped per stmtHash per stream.
```

### A.4 Store interface sketch

```solidity
function requestFunds(bytes calldata fundsData) external;              // existing signature
function sweepExpired(bytes32 id) external;                            // permissionless, after expiry
function applyActionsZK(bytes32 policyId, bytes calldata actions, address coinOwner, bytes calldata proof) external;  // policy-aware overload
function registerPolicy(bytes32 policyId, bytes32 imageId) external onlyOwner;
function revokePolicy(bytes32 policyId) external onlyOwner;
function setFundingCaps(uint128 maxPerRequestNative, uint128 maxPerCellOpenNative, uint128 maxPayoutPerRequest) external onlyOwner;
function requestCounter() external view returns (uint64);              // bookkeeping view (§7.1.2)
event FundingAdvanced(bytes32 indexed id, Cell indexed cell, uint256 advance, address coin, uint256 refund, uint256 reward, uint64 expiry);
event FundingSettled(bytes32 indexed id, address coin, uint256 paidOut);
event FundingSwept(bytes32 indexed id, uint256 recovered);
event PolicyRegistered(bytes32 indexed policyId, bytes32 imageId);
```
