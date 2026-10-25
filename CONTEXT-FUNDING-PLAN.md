# Context-Funded Transactions — P7 Plan

**Status:** DRAFT v2 — revised after owner review round 1 (decisions on OQ-1/2/3/5/10
incorporated). Not yet integrated into `MASTER-PLAN.md` (becomes phase **P7**, tasks
**T-8.1…T-8.11** on final approval; T-numbering continues from T-7.x).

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

The machine already has the skeleton: the guest verifies **platform-passkey (WebAuthn)
assertions inside the ZK proof** bound to the funding-request hash, verifies **content
claims** (today: Litecoin blocks, via RA-signed merkle claims), and **embeds optimistic
statements as journal requirements** — a `VerifyStmt(stmtHash)` commit that `applyActions`
settles against UMA OOV3 on-chain. What is missing is exactly three things:

1. **The Store never pays.** `requestFunds` only *records* a request; coin funding today
   is ERC20 pulled from a third-party `coinOwner` under proof. We add a **policy-driven
   advance + settlement**: a native-ETH gas float advance (optional per policy) and —
   per the owner's OQ-1 decision — **refund/reward payouts in ERC20 coins held by the
   Store itself**, with a hard **solvency invariant** against the Store's balances.
2. **The proof statement is hardcoded.** Today's only optimistic statement is
   `"The following is a valid Litecoin block hash:0x…"`, and the guest's only claim kind
   is a Litecoin block. We **revise the proof statement to a versioned v2 envelope** with
   generic **in-proof text-content checks** and a **generalized optimistic-statement
   template registry** (§3.4), so each predicate picks its resolution strategy: in-ZK for
   programmable checks, optimistic-bound for non-programmable ones — and nothing is
   *everything*-optimistic.
3. **There is no wallet that can drive this.** We build the **web extension** on the
   wallitify MV3 extension + `cellAdapter`: SLH-DSA Cell wallet (userOps), **passkey
   inject** (a page-origin WebAuthn ceremony whose challenge is derived from the funding
   statement), statement builder, proof pipeline, and an effect-wait lifecycle UI.

Two latent defects are surfaced by this plan and fixed first (§7.1): the guest crate
**does not build** (`ra.bin` is included but absent), and `Store.requestCounter` has no
getter so clients cannot pre-compute request ids (the v2 envelope's explicit nonce fixes
this by construction).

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
| `applyActionsZK(actions, coinOwner, proof)` verifies a RISC0 receipt over the fixed `imageId` and `sha256(abi.encodePacked(actions))`, then applies. **This is the only effects path** — there is no proof-less application of actions, and this plan keeps it that way (§3.4). | `Store.applyActionsZK` |
| Optimistic oracle lane: `proposeExterns(externs, coinOwner)` walks ops, and for op `0x0` asserts the **hardcoded** claimText `"The following is a valid Litecoin block hash:0x<hash>"` via `oov3.assertTruthWithDefaults(stmt, address(this))`, pulling the assertion **bond** from `coinOwner` into the Store; `stmtsToIds[keccak256(stmt)] = {id, coinOwner}`. | `Store.proposeExterns` |
| Config: `setConfig(verifier, imageId, oov3)` owner-only; upgrade via `ERC1967Utils.upgradeToAndCall`. Store is `OwnableUpgradeable` behind `StoreProxy`. | `Store` |
| UMA OOV3 behaviors this plan depends on (checked against the canonical implementation): **bond = 2× final fee** of the default currency (`getMinimumBond = finalFee·1e18/burnedBondPercentage`, `burnedBondPercentage = 0.5e18`); **liveness is a deployment param** (canonical deployments 1h); **`settle` reverts on an already-settled assertion** (not idempotent); **`settleAndGetAssertionResult` returns `false`** (does not revert) for a disputed assertion resolved false; on resolution-false the **disputer takes both bonds minus a burned 50% of one bond** (sent to UMA's own fee Store — a *different* contract that happens to share our name). | UMA OOV3 (implementation; interface vendored in `lib/uma-protocol`) |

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
     `proposeExterns`'), commits **`VerifyStmt(stmtHash)` — an optimistic statement
     embedded as a journal requirement** — and a `Send` of the summed output value
     (+5% fee) of a wrapped-LTC coin to the Cell.

**The `VerifyStmt` commit is the load-bearing precedent for this plan:** the guest treats
"this OOV3 statement settles true" as a requirement it can emit, and `applyActions`
enforces it on-chain by settling the assertion inside the same transaction as the
effects. §3.4 generalizes exactly this pattern.

### 1.3 Gap table — mission vs machine

| Mission requirement | Machine today | Gap |
|---|---|---|
| Fund transactions depending on context | `requestFunds` records; ERC20 `Send` under ZK proof pulls from `coinOwner` | **Policy-driven advance (native float) + Store-funded ERC20 refund/reward** (§4) |
| Context attestation: platform passkey | WebAuthn verified **in-guest**, challenge bound to request id ✓ | Reuse as-is |
| Context attestation: in-proof text content checks | Litecoin blocks only (merkle claim, guest-evaluated) | **v2 claim kinds: generic text content** (§3.3) |
| Context attestation: centralized server, unnecessary for ordinary txs | RA signs credential registration only ✓ | Keep registration-only; define the RA service + `ra.bin` (§5.6, §7.1) |
| Non-programmable predicates (LTC/BTC), decentralized + generic | One hardcoded LTC statement, optimistic-bound via `VerifyStmt` ✓ (the pattern exists!) | **Generalized optimistic-statement template registry** (§3.4) |
| Waiting for effects | Nothing formal | Settlement sub-op + `sweepExpired` + lifecycle events (§4.3) |
| Refund, or give more than they started with | Fee flow exists (`bond >> 5`) but no Store-funded refund/reward | **Settle sub-op pays refund/reward from the Store's ERC20 holdings** (§4.3; OQ-1 decision) |
| Constraint: enough in the main Store | No accounting | **Reservation ledger + caps, per coin + native** (§4.4) |
| A wallet that can do all of this | Panels deploy/configure only; wallitify extension + `cellAdapter` exist | **The extension plan** (§5–§6) |

---

## 2. The capability — semantics

### 2.1 The funding lifecycle

```
 build statement v2 (cell, rpId, policy, claims, ops)
        │
        ▼
 propose optimistic statements          ── for every optimistic-bound predicate in the
        │                                  statement: proposeExterns(stmt, coinOwner);
        │                                  the bond (2× final fee) is posted by coinOwner
        │                                  (the user themself, or a bond-liquidity third
        ▼                                  party). Liveness window starts.
 Cell.requestFunds(fundsData v2)        ── Store decodes policy, solvency-checks,
        │                                  ADVANCES the native gas float (if any),
        ▼                                  records the obligation, reserves the payout
 passkey ceremony (page origin)         ── challenge = keccak256(id ‖ rpId); the WebAuthn
        │                                  assertion becomes guest input
        ▼
 Cell executes (userOps / batch)        ── gas is affordable (own float or advance)
        │
        ▼          ┌─────────── liveness elapses (undisputed) ────────────┐
 proving (host/Bonsai)   ∥   (these run in parallel; the submission guard
        │          └──────────────────────────────────────────────────────┘  waits for both)
        ▼
 guard: every VerifyStmt assertion is settleable-and-true (eth_call) — else WAIT;
        │   a dispute-resolved-false here means the proof is NOT submitted (it would
        ▼   revert, burning it)
 applyActionsZK(actions, coinOwner, proof)
        │  — the guest committed Request + effects + VerifyStmt(s) + Settle{…}
        ▼  — applyActions, in ONE transaction:
            ① settles each optimistic statement (idempotently — §3.4.4) via OOV3
            ② applies the proven effects (Send/Compel/…)
            ③ Settle: pays refund (+ reward) to the Cell in the policy's ERC20
              from the Store's holdings; obligation closed
        ▼  …or, if expiry passes without a successful application:
 sweepExpired(id) (anyone)              ── Store compels the Cell to sweep back what
                                             remains of the advance; obligation closed
```

- **Advance** — a bounded native-ETH gas float, optional per policy (`advance = 0` is a
  first-class policy: the user controls their Cell freely and can self-fund gas — OQ-2
  decision). Mostly consumed by gas; the unspent remainder is recoverable because the
  Store is the Cell's owner (`ERC7821._erc7821AuthorizedExecutor` admits `owner()`), so
  clawback is enforceable with no Cell changes.
- **Refund / reward** — paid in **ERC20 coins held by the Store** (OQ-1 decision):
  `coin` is part of the policy; payout = `coin.transfer(cell, refund + reward)`. "Refund"
  is a policy amount (e.g. priced to cover the gas the user fronted); "reward" is the
  surplus — **more than they started with**. v1 uses fixed policy amounts (deterministic,
  cheaply verifiable); a measured-gas variant is deferred (OQ-6).
- **Expiry** — every obligation carries a deadline; unapplied obligations are swept
  (recover unspent advance; no payout). This is also the griefing bound.
- **The optimistic statements' wait is *the* effect-wait.** Liveness elapsing undisputed
  is the proof-of-effect for the predicates that carry it; everything else is inside the
  ZK proof.

### 2.2 Solvency invariant (the "enough to give" constraint)

Two reservation ledgers, both checked at `requestFunds`:

```
reservedNative                 =  Σ over open obligations of advance
reservedPayout[coin]           =  Σ over open obligations of (refund + reward)

INVARIANT (at requestFunds):
    reservedNative    + advance          ≤ address(store).balance
    reservedPayout[c] + refund + reward  ≤ c.balanceOf(store)      for the policy's coin
```

The payout reserve covers the **worst case** (advance burned *and* full payout owed), so
settle payouts can never revert for insolvency, and rewards are always fully funded when
owed. Ledgers decrement on settle (payout made) and on sweep (advance recovered/absorbed).
The Store owner sets per-Cell and global caps (§4.4) so no single Cell monopolizes the
float. **Bonds are not the Store's solvency problem** — they come from `coinOwner`'s
allowance (§3.4.6) and are returned by OOV3.

### 2.3 Predicate resolution strategies (one proof, mixed lanes)

| Strategy | What it covers | Verified by | Centralized dependency |
|---|---|---|---|
| **In-ZK** | Programmable checks: passkey signature, merkle membership, **text content checks**, arithmetic | the guest; RISC0 receipt over `imageId` | None (prover availability only) |
| **Optimistic-bound statement** *(journal requirement)* | Non-programmable predicates: Litecoin/Bitcoin consensus facts, "did X happen" claims, anything expensive/impossible in the zkVM | guest commits `VerifyStmt(stmtHash)`; `applyActions` settles the OOV3 assertion; bond + UMA dispute game | Bond liquidity; UMA voters as the decentralized resolver |
| **RA (server)** | Credential `id ↔ user` binding at enrollment; opt-in exotic facts | on-chain ECDSA (`Op::CheckSig`) | **One signature at enrollment**; not per-transaction |
| **Steel (future in-ZK)** | Ethereum-state facts (view-call proofs against a block-committed state via `risc0_steel::EvmEnv`) | guest (Steel) + RISC0 receipt | None |

The architectural point the owner asked to make explicit: because optimistic predicates
are **isolated claim kinds bound as journal requirements** (not smeared through the
protocol), migrating a predicate to **Steel** — or any future ZK-resolvable form — is a
guest/`imageId` change only. The v2 envelope, the on-chain op stream, and the funding
accounting don't move. The store's `setConfig` (owner-gated) already swaps `imageId`.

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
policy  = advance(u128) ‖ coin(addr20) ‖ refund(u128) ‖ reward(u128) ‖ expirySeconds(u64)
nonce   = u64                               // explicit; see §7.1 defect #2
claims  = count(u16) ‖ ( kind(u8) ‖ len(u32) ‖ body )*       // §3.3
ops     = the existing funding/effect op stream (unchanged semantics)
```

Design points:

- **`nonce` becomes explicit** in the envelope instead of relying on reading
  `requestCounter` (which has no getter and is race-prone to read); the Store folds it
  into the id: `id = keccak256(cell ‖ requestCounter ‖ fundsData)` stays the bookkeeping
  id, and the **guest-visible id** is derived from the envelope nonce (deterministic, no
  races). Alternative kept in OQ-4.
- **`policy` travels with the statement** — advance (native float), coin, refund, reward,
  expiry — so every verifier (guest, disputers, the extension UI) sees exactly what is
  being claimed; the Store re-derives it from bytes. Caps bound its size (§4.4).
- **`coin` is the payout currency** (OQ-1): any ERC20 the Store holds. Different policies
  can pay out different coins; solvency is checked per coin (§2.2).

### 3.3 Claim kinds

Each claim declares its **resolution strategy** (§2.3):

| Kind | Strategy | Body | Guest evaluation |
|---|---|---|---|
| `0x00` — litecoin-block *(legacy, kept)* | content in-ZK + **optimistic-bound stmt** | target(u256) ‖ block ‖ merkle path | as today: decode block, render canonical stmt, commit `VerifyStmt`, sum outputs to target scriptPubKey |
| `0x01` — **text-content** *(new)* | **in-ZK** | origin(u16-len) ‖ contentDigest(32) ‖ checkCount(u16) ‖ check* | guest receives the content bytes (merkle-committed), asserts `sha256(content) == contentDigest` and origin ⊆ rpId's registrable domain, evaluates checks |
| `0x02` — registry-fact (existing OOV3 statement) | **optimistic-bound stmt** | stmtHash(32) | commits `VerifyStmt(stmtHash)` (today's sub-op 0x3 settle path) |
| `0x03` — RA-attested fact *(opt-in)* | RA signature | subject(32) ‖ payloadDigest(32) | commits `Op::CheckSig{addr: RA, …}` |
| `0x04` — **extern-statement** *(new; the generalized form of 0x00's statement half)* | **optimistic-bound stmt** | templateId(u16) ‖ paramLen(u32) ‖ params | guest renders the canonical claimText from the **statement template registry** (§3.4.2) and commits `VerifyStmt(keccak256(claimText))`; content checks for the params, if any, are separate claim kinds |

**Text checks** (v1 set — small, deterministic, cheap in-ZK): `equals` (byte-range),
`contains` (substring), `sha256-eq` (field digest), `max-len` (DoS guard). Content sizes
capped (64 KiB) to bound zkVM cycles.

Sourcing: the **extension captures** page text (origin-pinned by the passkey ceremony's
rpId in the same statement — the two lanes compose: the passkey pins the origin and
session; the text checks pin the content). Content bytes ride in `claim_data` behind the
merkle commitment; only digests and checks are committed on-chain.

### 3.4 Optimistic statements inside the proof — the generalized pattern

This section is the heart of the revision. The current code does it once (Litecoin); the
owner's direction: **use optimistic checks for predicates that are difficult to prove in
ZK, embedded as journal requirements — not as a proof-less alternative lane.** There is
deliberately **no standalone optimistic path**: every funding flow ends in
`applyActionsZK`; what differs per predicate is *who* vouches for it.

#### 3.4.1 Mechanics (what already happens, generalized)

1. **Propose**: anyone calls `proposeExterns` (generalized to template-rendered
   statements, §3.4.2) → `oov3.assertTruthWithDefaults(stmt, address(this))` → bond
   pulled from `coinOwner` (allowance) into the Store → assertion enters liveness.
2. **Prove**: the guest commits `VerifyStmt(keccak256(stmt))` into the action stream.
   This is the journal requirement: "the effects that follow are only valid if this
   statement settles true."
3. **Apply**: `applyActions` reaches sub-op 0x3, settles the assertion, requires `true`,
   pays the fee (`bond >> 5`, pulled from the Cell) and returns `bond + fee` to
   `coinOwner` — all inside the same transaction as the effects and the funding Settle.

#### 3.4.2 Statement template registry

Statements render from a versioned registry shared by guest + TS (golden-vector-tested):

```
template 0: litecoin-block-hash   → "The following is a valid Litecoin block hash:0x<hex>"   (legacy byte-compat)
template 1: bitcoin-block-hash    → "The following is a valid Bitcoin block hash:0x<hex>"   (example next entry)
template 2: text-claim            → "Autolift v2: text content of <origin> (sha256 0x<digest>) satisfies the committed checks 0x<checksDigest>"
template 3: funding-policy        → canonical disputer-facing sentence for a funding statement (draft below)
```

Byte-identity between propose-side rendering and guest rendering is what makes
`keccak256(stmt)` the shared key; the registry is therefore a **governed artifact**
(new template ⇒ new guest imageId + deploy-kit encoder release).

Draft claimText for funding-policy statements (the disputer-facing contract — was OQ-3):

> `Autolift v2 funding: cell 0x<cell> on chain <id> was context-attested at origin
> <rpId> (passkey assertion digest 0x<a>) for request 0x<id>; policy: advance <X> wei,
> coin 0x<coin>, refund <R>, reward <W>, expiry <unix>. Statement digest 0x<digest>.
> Dispute if any predicate fails: the WebAuthn assertion, the text checks, or the
> binding of both to the request id. Ancillary data holds the full v2 envelope.`

**Note on granularity**: most funding statements need *no* optimistic statement at all
(passkey + text are in-ZK). Optimistic-bound statements are for the genuinely hard
predicates — the Litecoin/Bitcoin class — where a UMA-style economic resolution is the
decentralized way to vouch for a fact a zkVM can't prove.

#### 3.4.3 Ordering guard: never burn a proof on a disputed statement

OOV3 `settleAndGetAssertionResult` **returns `false`** (does not revert) for a
disputed-resolved-false assertion → our `require` fails → the **whole `applyActionsZK`
reverts, burning a real proof's gas**. Therefore the extension pipeline (and any
submitter) MUST, before submitting: for every `VerifyStmt` in the stream, `eth_call`
that the assertion is settleable-and-true (`getAssertion` → liveness elapsed, not
disputed; or a dry-run settle). Submit only when green. (This is a soft guard — a
dispute can still land between guard and submission; that's the market working.)

#### 3.4.4 Idempotency + dedup: two settle hardenings

OOV3 `settle` **reverts on already-settled** assertions. An action stream with two
`VerifyStmt` ops for the same statement would therefore revert on the second. Two
defenses, both cheap:

1. **Guest dedup** (spec requirement): at most one `VerifyStmt` commit per stmtHash per
   stream. The guest tracks emitted stmt hashes in a `BTreeSet` (already imported).
2. **Store-side idempotent settle** (contract change in §4.3): sub-op 0x3 first reads
   `getAssertion(id)`; if `settled`, it requires `getAssertionResult(id)` directly
   instead of calling `settleAndGetAssertionResult`. Same outcome, no revert, no double
   fee.

#### 3.4.5 Parallelism: liveness and proving overlap

Liveness (canonical: 1h; deployment param) dominates latency; proving is concurrent with
it. The extension sequence: build statement → **propose first** (starts the clock) →
passkey ceremony → send proving input → poll both; submit on (liveness green ∧ proof
done). For devnet/e2e, the MockOOV3's liveness is seconds.

#### 3.4.6 Bond economics: self-sovereign vs bond market

- Bond = **2× final fee** of the chain's default bond currency (mainnet USDC: the
  float is on the order of $1,000 per assertion — this *prices* optimistic predicates;
  keep them few per statement).
- `coinOwner` is just an allowance: **the user can be their own bond poster** (fully
  self-sovereign; bond returned +fee on settle — the fee is pulled from their Cell), or a
  third party can bond-market it (permissionless `proposeExterns` with their own
  coinOwner). Default policies should prefer self-bonding for statement-heavy flows.
- The **Cell must hold a small float of the bond currency** to pay the `bond >> 5`
  settle fee per statement — the extension keeps this topped up (a policy-able amount,
  or the funding `Send` op can carry it).
- Disputed-false: disputer takes both bonds minus burn — false statements fund their own
  policing. This is the decentralization property: the resolver set is UMA's voters +
  any economic disputer, not our server.

#### 3.4.7 Migration note (Steel)

Predicates isolated in claim kinds can change resolution strategy without touching the
envelope or the on-chain ops. The natural upgrade: Ethereum-state predicates that today
would be optimistic-bound can become **in-ZK via Steel** (`risc0_steel` — view-call proofs
against a block-committed state, executed in the guest's `EvmEnv`). Swap = guest code +
`imageId` (`setConfig`, owner-gated) + deploy-kit encoder — no `fundsData` layout change,
no contract change. This is why the journal-requirement design is kept.

*(Naming footnote: UMA's fee-collector contract is also called "Store" — unrelated to
this repo's `Store`; the oracle fee goes there, not to us.)*

### 3.5 Compatibility

- `Store.applyActions` treats `fundsData` opaquely (`keccak256` equality) — v2 needs no
  change there.
- Legacy `proposeExterns` and the Litecoin claim kind keep working verbatim; the guest
  version-gates on the `ALT2` magic (absence ⇒ legacy parse).
- All settlement rides `applyActionsZK` (existing entry); the only new on-chain surface
  is the funding accounting and the idempotent-settle hardening.

---

## 4. Contract changes

### 4.1 Types and storage (Store)

```solidity
struct FundingPolicy {
    uint128 advance;           // native-ETH gas float (0 = none; user self-funds)
    address coin;              // payout ERC20 (OQ-1: Store's own holdings)
    uint128 refund; uint128 reward; uint64 expirySeconds;
    uint64 nonce;              // envelope nonce (guest-visible id input)
}
struct Obligation {
    Cell cell; FundingPolicy policy; bytes32 statementDigest;
    uint64 requestedAt; uint8 status;              // Open | Settled | Swept
}
mapping(bytes32 => Obligation) obligations;        // keyed by request id
uint256 reservedNative;
mapping(address coin => uint256) reservedPayout;   // per payout coin
uint128 public maxPerRequestNative; uint128 public maxPerCellOpenNative;
uint128 public maxPayoutPerRequest;                // bounds refund+reward per coin
mapping(Cell => uint256) openPerCellNative;
```

Events: `FundingAdvanced(id, cell, advance, coin, refund, reward, expiry)`,
`FundingSettled(id, coin, paidOut)`, `FundingSwept(id, recovered)`,
`FundingCapsSet(…)`, plus `Deposit(coin, from, amount)` (purely cosmetic — direct
transfers already credit the Store; the event keeps accounting legible).

### 4.2 `requestFunds(bytes fundsData)` — same signature, new behavior

Keeps the existing entry point (Cell self-call inside its ERC-7821 batch). Legacy bytes:
record-only, exactly as today. For `ALT2` bytes:

1. Decode policy; require `advance ≤ maxPerRequestNative`,
   `openPerCellNative[cell] + advance ≤ maxPerCellOpenNative`,
   `refund + reward ≤ maxPayoutPerRequest`.
2. **Solvency checks** (§2.2): native against `address(store).balance`, payout against
   `coin.balanceOf(store)`. Revert otherwise.
3. If `advance > 0`: `cell.call{value: advance}("")`.
4. Record obligation; bump `reservedNative`, `reservedPayout[coin]`, `openPerCellNative`;
   emit `FundingAdvanced`.

The guest-visible id derivation uses the envelope nonce (§3.2).

### 4.3 Settlement, expiry, clawback

```solidity
// ZK-native settlement — new request-bound sub-op (op 0x1 sub-op 0x4) committed by the
// guest and executed inside applyActions, atomically with the effects:
//   Settle { coin, refund, reward } → pay coin.transfer(cell, refund + reward) from the
//   Store's holdings; decrement reservations; close the obligation.

function sweepExpired(bytes32 id) external;   // anyone, after expiry, if Open
```

- **Settle sub-op** is the only payout path — there is deliberately **no standalone
  proof-less settle function** (§3.4). Payout = policy-fixed `refund + reward`, from the
  Store's ERC20 balance (the §2.2 reserve guarantees it exists).
- **Sweep** recovers the unspent advance: the Store compels
  `cell.execute(ERC-7821 batch: send min(cell.balance, advance) back to Store)`
  (authorized: caller == owner). Shortfall (gas burned) is absorbed; the sweep is
  capped at the advance — OQ-5 decision: cap-only sweep, documented (a Cell holding user
  funds alongside a live advance can have user funds recovered up to the advance if the
  sweep runs first; accepted — policies keep advances small).
- **Idempotent statement settle** (§3.4.4): sub-op 0x3 now reads the assertion first;
  if already settled it requires the stored result instead of re-settling. No behavior
  change otherwise; removes the duplicate-statement revert.

### 4.4 Caps and config (owner)

`setFundingCaps(maxPerRequestNative, maxPerCellOpenNative, maxPayoutPerRequest)` —
devnet starting values: **0.05 ETH / 0.2 ETH** and a coin-denominated cap per deployment
(OQ-10 decision stands). RA address remains guest-baked (rotation ⇒ new imageId,
owner-gated `setConfig`).

### 4.5 Cell changes

**None required.** The Cell already: self-calls `requestFunds` inside batches, accepts
owner-compelled execution (sweep), and pays gas from its balance/deposit via the
EntryPoint. Documented requirement: the Cell should hold a small float of the UMA bond
currency to cover `bond >> 5` settle fees on statement-bearing flows (§3.4.6).

### 4.6 Guest changes (v2)

1. Version-gated envelope parse (`ALT2`), policy + nonce extraction, guest-visible id
   from the nonce.
2. Claim kinds: `0x01` text-content (checks per §3.3), `0x04` extern-statement
   (template registry render → `VerifyStmt`); legacy `0x00` kept byte-identical.
3. New committed sub-op `UserOp::Settle{coin, refund, reward}` under `Op::Request`.
4. **`VerifyStmt` dedup** per stmtHash per stream (§3.4.4).
5. **Fix the build**: `ra.bin` is `include_bytes!`d but absent (§7.1) — commit the RA
   dev identity as source (hex literal), not a binary blob.
6. `SigHash` and the Litecoin lane untouched.

---

## 5. Web extension plan

### 5.1 What we build on

- **wallitify MV3 extension** — merged EIP-1193 provider, Svelte 5 + m3-svelte UI,
  approval-popup flow, options page; `chrome.storage` wallet registry.
- **`@gkgo/wallet-adapters` `cellAdapter`** — factory = `Store.newCellProxy(bytes)`,
  ERC-7821 batch callData, ERC-1271 with `ownerSignatureFormat: "raw"` (SLH-DSA 7,856-byte
  sigs). Proven by the P5 suite and the T-6.4 browser e2e.
- **The T-6.4 e2e harness** — Anvil + mock bundler + fixture page + CDP virtual
  authenticator pattern (§6).
- **In-browser SLH-DSA** — `@noble/post-quantum/slh-dsa.js`, proven in T-6.4
  (noble↔slhdsa-solidity interop forge-pinned in `sphinc-wallet`).

### 5.2 Wallet surface

- EIP-6963 provider exposing the Cell account; **counterfactual first-op deployment**
  through the bundler (`newCellProxy` factory); predicted address shown pre-deploy.
- SLH-DSA seed custody: extension-local (`chrome.storage.local`). Non-extractable
  WebCrypto cannot hold SLH-DSA; hardware custody deferred (OQ-8 stands).
- Send flow: dapp tx → userOp (ERC-7821 batch) → approval popup → noble SLH-DSA sign →
  bundler.
- **Funding rail integrated in the send flow**: when the spend needs funds the Cell
  lacks, "Fund this with context" — the funding statement's ops ride in the same
  ERC-7821 batch (`requestFunds` self-call first, then the actions). The user can also
  just top up their own Cell (it's theirs — OQ-2).

### 5.3 Passkey inject

- **Ceremony on the page's origin.** The rpId inside `funds_data` must be a registrable
  domain of the ceremony origin (platform authenticators enforce this; extension origins
  are not registrable domains), so the ceremony runs **in the page**, orchestrated by a
  MAIN-world content script — the "inject". The service worker coordinates: page script
  calls `navigator.credentials.get({publicKey: {challenge, rpId, allowCredentials}})`,
  returns raw `clientDataJSON` (exact bytes — hashed guest-side), `authenticatorData`,
  `signature`.
- **Challenge derivation** (must match the guest exactly):
  `id = keccak256(cell ‖ nonce_be ‖ fundsData)`, `challenge = keccak256(id ‖ rpId)`.
  Statement fully built first; challenge computed last; ceremony runs last.
- **Enrollment** (`credentials.create`, once per browser/cell): `user.id` = the 32-byte
  binding the guest checks; then the **RA signs** `keccak256(cred.id ‖ cred.user_id ‖
  cell)`. Dev RA = extension-held secp256k1 key; production RA = §5.6. Contacted **only
  at enrollment**.
- **Spike (T-8.8a)**: MV3 reality-check across Chromium versions; fallback = dedicated
  extension-hosted ceremony page. E2E never depends on the platform: CDP
  `WebAuthn.addVirtualAuthenticator` (§6).

### 5.4 Statement builder + proof pipeline (extension)

1. **Intent**: user action + chosen context ("fund from the Store; on `example.com` the
   page shows X").
2. **Policy**: defaults from settings (advance = est. gas × margin, or 0 for
   self-funded; coin = deployment default; refund ≈ gas-equivalent in coin; reward = 0;
   expiry = 10 min), owner-capped on-chain.
3. **Claims**: text capture → checks + digest; extern-statement templates (LTC/BTC) only
   when configured — each adds an OOV3 statement (§3.4.6 bond economics).
4. **Propose first** (statement-bearing flows only): `proposeExterns` with the user's
   coinOwner allowance (self-bonding default) → liveness starts.
5. **Envelope**: build `fundsData` v2 → request id → challenge → **passkey ceremony**.
6. **Prove**: assemble `InputOp::Respond{user, nonce, funds_data, claim_data, cred,
   cred_sig, response}` → local host prover (dev) or Bonsai (prod).
7. **Guarded submit** (§3.4.3): wait for proof ∧ all VerifyStmt assertions
   settleable-true (eth_call dry-run) → submit `applyActionsZK` (anyone may submit; the
   extension does, a bot can).
8. **Effect-wait UI** (m3-svelte): `building → proposed (liveness countdown) → passkey ✓
   → advanced → executing → proving → submitted → effects applied → settled: refund R /
   reward W in <coin> — or expired → swept`. Driven by `Store` events + OOV3 state +
   receipts; survives service-worker restarts (state in storage).

### 5.5 Waiting for effects — the loop contract

Submission is permissionless; the extension's "waiting" is observation, not obligation:
if the extension dies, a watcher bot can submit the proof; if nothing lands,
`sweepExpired` returns the float. Store-side risk stays bounded; the UX stays honest.

### 5.6 The RA service (minimal, enrollment-only)

A tiny endpoint (dev: `autolift/scripts/ra/`; hosted later) that verifies a WebAuthn
**attestation** for a cell's pubkey and returns `cred_sig = ECDSA_RA(keccak256(cred.id
‖ cred.user_id ‖ cell))`, rate-limited per origin/device (§7). `ra.bin` in the guest =
the RA's on-chain check address; rotation ⇒ new imageId (`setConfig`). Ordinary
transactions never call it.

---

## 6. Testing & e2e

| Layer | What | Harness |
|---|---|---|
| Forge | v2 decode, caps, dual-ledger solvency, advance math, **Settle payout in coin from Store holdings**, dispute-false ⇒ no payout, `sweepExpired` recovery incl. spent-advance shortfall, legacy `funds_data` unchanged, **idempotent re-settle**, duplicate-`VerifyStmt` tolerance | `Autolift.t.sol` style + `MockRiscZeroVerifier` + `MockOOV3` (settleable true/false, configurable liveness) + MockERC20 |
| Forge↔TS↔Rust golden vectors | v2 envelope + **statement template rendering** byte-identical across implementations | `test/.vectors/` JSON |
| Rust | guest unit: challenge binding, text checks pass/fail, size caps, stmt dedup, legacy lane unchanged | guest tests + dev-mode host runner (T-8.6) |
| Extension e2e | full loop on Anvil: virtual authenticator enrollment → dev RA → statement with an extern claim → propose → liveness (short) → dev-mode proof → guarded submit → **ERC20 refund/reward on the Cell asserted**; plus a dispute-false variant proving the guard | wallitify harness pattern (T-6.4): `launchPersistentContext --load-extension`, route proxies, mock bundler, CDP virtual authenticator |

---

## 7. Security analysis (review focus)

### 7.1 Latent defects surfaced by this plan — fix first

1. **The guest crate does not build**: `main.rs` `include_bytes!("ra.bin")` references a
   file absent from the tree. Decide the RA identity (dev key committed as source hex)
   and restore the build — blocking T-8.5.
2. **`Store.requestCounter` has no getter** and is internal — clients cannot pre-compute
   request ids, which the passkey challenge requires. The v2 nonce (§3.2) fixes this by
   construction; also add a `requestCounter()` view for bookkeeping.

### 7.2 Threats and mitigations

- **Sybil (many passkeys, one human)** — passkeys are free; rewards are the magnet.
  Mitigations: RA enrollment rate-limits + per-credential reward caps (`keccak256(cred.id)`
  as a policy key); the passkey pins *user presence at an origin*, not unique personhood.
  AAGUID device-class policy optional.
- **Griefing (advance, never settle)** — bounded by caps, expiry sweeps, and the
  reservation model. Sweep-penalty variant deferred (OQ-7 stands).
- **Proof burning via disputes** — §3.4.3 guard + §3.4.4 idempotent settle; a
  dispute can still race a submission (that's the market), but the guard removes the
  systematic case.
- **Clawback enforceability** — Store is the Cell's owner ⇒ compelled recovery of the
  unspent advance; spent gas is unrecoverable by design, priced into the reserve (§2.2).
- **Statement/UI mismatch** — the guest and Store verify *bytes*; the UI shows the parsed
  statement (origin, checks, policy) before the ceremony — signing the challenge is the
  user's consent act. The approval popup gains a "context funding" section.
- **Prover availability/censorship** — validity proofs are trustless; availability
  mitigated by permissionless submission + multiple prover endpoints.
- **RA compromise** — impact limited to enrolling rogue credentials (per-request checks
  are still passkey+guest). Rotation = new imageId + `setConfig`. Revocation list
  deferred (OQ-9 stands).
- **Oracle economics** — bond from `coinOwner`, `bond >> 5` fee from the Cell, disputed-
  false pays the disputer. Funding rewards must stay below plausible dispute economics
  (policy review, not code). Bond float pricing (2× final fee) is a product constraint:
  statement-heavy flows self-bond or stay statement-light.
- **Reorg/expiry races** — settle-after-expiry and sweep-after-settle revert on status
  checks; both idempotent-safe.

---

## 8. Milestones (becomes P7 / T-8.x on approval)

| Task | Deliverable | Depends on |
|---|---|---|
| **T-8.1** v2 statement spec + encoders | §3 finalized; TS encoders (deploy-kit), Rust types, forge fixture; golden vectors incl. template rendering | — |
| **T-8.2** Store funding core | §4.1/4.2: decode, caps, dual-ledger solvency, advance, events + forge tests | T-8.1 |
| **T-8.3** Store settle/clawback | §4.3: Settle sub-op (coin payout from Store holdings), `sweepExpired`, **idempotent sub-op 0x3** + forge tests | T-8.2 |
| **T-8.4** Extern-statement generalization | §3.4: template registry (legacy LTC template byte-identical), generalized `proposeExterns`, MockOOV3 lifecycle tests (propose/liveness/dispute/idempotency) | T-8.2 |
| **T-8.5** Guest v2 | §4.6: `ALT2` parse, text-content claims, extern statements, Settle commit, stmt dedup, **ra.bin build fix**, legacy untouched | T-8.1 |
| **T-8.6** Host prover runner | `crates/batch-proof-host` (risc0-build, dev-mode prove CLI) + CI artifact | T-8.5 |
| **T-8.7** Extension wallet lane | Cell wallet via `cellAdapter` in the wallitify extension; userOps on Anvil; counterfactual deploy | — |
| **T-8.8** Passkey inject | §5.3: page-origin ceremony, challenge derivation, capture; spike first; enrollment + dev RA signer | T-8.7 |
| **T-8.9** Statement builder + pipeline | §5.4: builder UI, propose-first ordering, guarded submit, effect-wait UI | T-8.3, T-8.4, T-8.8 |
| **T-8.10** Extension e2e | §6 full loop on Anvil (virtual authenticator); dispute-false variant | T-8.6, T-8.9 |
| **T-8.11** Docs + audit pass | README/docs, threat-model re-verified, MASTER-PLAN integration | all |

Suggested slicing: contract-first (T-8.1–8.4 close behind forge tests), guest+prover
next (T-8.5–8.6, the long pole), extension last (T-8.7–8.10) reusing the proven harness.

---

## 9. Decisions and open questions

### 9.1 Decided (owner review round 1)

| Q | Decision |
|---|---|
| **OQ-1** — Reward source | **ERC20 coins held by the Store.** Policy names `coin`; payouts are `coin.transfer` from the Store's balance; solvency is per-coin against `balanceOf(store)`. |
| **OQ-2** — Refund target | **The Cell.** The user *is* the Cell — the smart account they control freely (self-funded gas is a first-class path; advances are optional per policy). |
| **OQ-3** — Optimistic checks | **Embedded in the proof as journal requirements** (generalized `VerifyStmt`), never a proof-less lane. Optimism is reserved for non-programmable predicates (LTC/BTC class); programmable checks stay in-ZK. Steel migration path documented (§3.4.7). |
| **OQ-5** — Sweep surface | **Cap-only sweep, documented** (advance-bounded compelled recovery; accepted). |
| **OQ-10** — Caps defaults | **0.05 ETH / 0.2 ETH** native caps on devnet; coin payout cap per deployment. |

### 9.2 Open

- **OQ-4 — Id derivation.** Envelope-nonce-derived guest id (default) vs a
  `requestCounter()` view + retry-on-race. Default: nonce.
- **OQ-6 — Measured-gas refunds.** Fixed policy amounts for v1 (default); measured
  refunds need snapshot+settle atomicity with the userOp — defer?
- **OQ-7 — Sweep penalty.** Keep 100% recovery (default) or burn a small penalty to
  punish never-settle?
- **OQ-8 — SLH-DSA seed custody.** Extension-local storage for v1 (default); hardware
  story deferred?
- **OQ-9 — RA revocation.** Defer credential revocation lists (default) or ship a
  simple `revokedCreds` registry from day one?
- **OQ-11 *(new)* — Bond poster default.** Self-bonding (user posts their own
  statement bond via coinOwner allowance) vs defaulting to a bond-liquidity third
  party. Default: self-bond; extension makes the allowance flow one click.
- **OQ-12 *(new)* — Bond-currency fee float in the Cell.** The Cell pays `bond >> 5`
  per settled statement; default: the extension tops up a small float and policies can
  carry it in the funding Send. Confirm the UX stance (silent top-up vs surfaced).
- **OQ-13 *(new)* — Steel timing.** When do we migrate the first Ethereum-state
  predicate to Steel? Default: after P7 ships; tracked as a P8 candidate.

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
        nonce    u64 be                   (8)
        claimsCount u16 be                (2)
        claims   (kind u8 ‖ len u32 be ‖ body)*
        ops      … existing op stream (unchanged)
```

Text-content claim body (`0x01`):

```
originLen u16 ‖ origin bytes ‖ contentDigest 32 ‖ checkCount u16 ‖
( checkTag u8 ‖ len u32 ‖ check bytes )*
```

Extern-statement claim body (`0x04`): `templateId u16 ‖ paramLen u32 ‖ params`.

### A.2 Statement templates (canonical claimText renderers)

Template table per §3.4.2; byte-stable across TS/Rust/forge (golden-vector-tested).
`keccak256(claimText)` keys `stmtsToIds`.

### A.3 Guest input additions

```
InputOp::Respond (v2) — same shape; funds_data carries ALT2; claim_data carries claim
  bodies behind merkle roots; new committed sub-op:
    UserOp::Settle { coin: addr20, refund: u128, reward: u128 }   → on-chain op 0x1 sub-op 0x4
  and: VerifyStmt commits are deduped per stmtHash per stream.
```

### A.4 Store interface sketch

```solidity
function requestFunds(bytes calldata fundsData) external;              // existing signature
function sweepExpired(bytes32 id) external;                            // permissionless, after expiry
function setFundingCaps(uint128 maxPerRequestNative, uint128 maxPerCellOpenNative, uint128 maxPayoutPerRequest) external onlyOwner;
function requestCounter() external view returns (uint64);              // bookkeeping view (§7.1.2)
event FundingAdvanced(bytes32 indexed id, Cell indexed cell, uint256 advance, address coin, uint256 refund, uint256 reward, uint64 expiry);
event FundingSettled(bytes32 indexed id, address coin, uint256 paidOut);
event FundingSwept(bytes32 indexed id, uint256 recovered);
```
