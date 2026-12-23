# Soroban Siege

**Red-team CI for Soroban contracts.** Declare actors, handlers, and
invariants in plain Rust; get stateful fuzzing with shrinking
counterexamples, plus attack packs that encode Stellar-specific bug
classes: spending-policy bypass, missing `require_auth`, init races, and
TTL archival.

Built for Stellar Hacks: Full Orbit (Dec 2026).

## Who it is for

Soroban teams shipping agent wallets, vaults, and policy contracts — the
contracts where "the agent can spend up to X per window, unless revoked"
has to actually hold under adversarial call sequences, not just in the
happy-path unit test. Also auditors who want a reproducible counterexample
instead of a hand-written PoC.

## How to run

Prerequisites: Rust stable (rustup). The demo needs nothing else — no
network, no keys.

```bash
git clone <this-repo>
cd soroban-siege
bash scripts/demo.sh
```

That runs every attack pack against two demo vaults:

- `contracts/vault-vuln` — deliberately vulnerable (window resets on every
  spend, no `require_auth` on `spend`, re-initializable, revocation
  ignored). The fuzzer is expected to **catch** it and print a shrunk
  counterexample with its seed.
- `contracts/vault-fixed` — the same vault with the four bugs fixed. Every
  pack must **pass**.

Exit code 0 means: vulnerable caught, fixed clean. Anything else fails CI.

Expected output (seed 42, abridged):

```text
Soroban Siege demo: attack packs vs demo AgentVault

vault-vuln (deliberately vulnerable) — seed 42
  [FAIL] policy-bypass   invariant broken in sequence 0
         violation: spending policy bypass: 117 spent inside one 10-ledger window, limit is 100
         steps:
           1. agent spends 79
           2. agent spends 38
  [FAIL] missing-auth    invariant broken in sequence 0
  [FAIL] init-race       invariant broken in sequence 0
  [FAIL] ttl-archival    invariant broken in sequence 0 (model pack)

vault-fixed — seed 42
  [PASS] policy-bypass   256 sequences, 8192 steps, no invariant broken
  [PASS] missing-auth    256 sequences, 8192 steps, no invariant broken
  [PASS] init-race       256 sequences, 8192 steps, no invariant broken
  [PASS] ttl-archival    256 sequences, 8192 steps, no invariant broken (model pack)

DEMO OK: vulnerable vault caught, fixed vault clean.
```

Environment variables: none required. `SEED` optionally overrides the demo
seed (`SEED=7 bash scripts/demo.sh`). No secrets, no keys, no network for the
demo or the tests.

Direct CLI use:

```bash
cargo run -p siege-cli -- demo --seed 42
cargo run -p siege-cli -- check --target fixed --pack all --seed 42
cargo run -p siege-cli -- check --target vuln --pack policy-bypass --seed 7 --sequences 512
cargo test --workspace
```

## Architecture

```text
actors + weighted action generator
        │  generated call sequences (seeded, deterministic)
        ▼
siege-core campaign runner ──► target harness (Soroban test host,
        │                       real contract code for 3 of 4 packs)
        │  invariant checked after every step
        ▼
violation ──► greedy shrinker ──► minimal counterexample + seed
no violation ──► pass report (sequences × steps)
```

An attack pack is a target harness plus a generator plus invariants, so a
new bug class is a new pack, not a new fuzzer. The same campaign runs
locally (`siege check`) and in CI (`.github/workflows/siege.yml`), where a
broken invariant fails the build with the shrunk counterexample in the log.

## What's inside

- `crates/siege-core` — the fuzzer: seeded deterministic RNG, campaign
  runner, greedy shrinker (step removal + argument simplification),
  counterexample formatting. Zero external dependencies.
- `crates/siege-cli` — CLI plus the attack packs, run against the real
  demo contracts through the Soroban test host.
- `contracts/vault-vuln`, `contracts/vault-fixed` — demo AgentVault,
  vulnerable and fixed, each difference marked `// VULN:` / `// FIX:`.
- `.github/workflows/siege.yml` — drop-in CI workflow.
- `docs/attack-packs.md` — pack catalogue and how to write your own.

## Testnet deployment

Demo contracts deployed to Stellar testnet 2026-12-18, initialized
(limit 100, window 10 ledgers), funded with an internal deposit of 1000,
and exercised with a spend of 40:

| Contract | Contract ID | Create tx |
|---|---|---|
| vault-vuln | `CA6SRP7QIEWXJDHJNWATEMXHFD5W2IB5R3GRSF3GJHPILDQDZ2TSRA45` | `5dc6e716828943e33d8a4961368b64884025cc36dc2a89b7bb5b16d0e3ab00d0` |
| vault-fixed | `CAIONUIVOQBIP2234PMS5GBPEWVSN2N5DRBM4H24KDGQ2N4SP7PZNWLD` | `1788e04f9eefca66d8efb72040b91e6eb3fb9167db86b6126ee1505629f1dbf0` |

Full upload/create/initialize/deposit/spend tx hashes and WASM sha256 are
in `docs/testnet.md` / `docs/testnet.json`; verify by contract ID on any
Stellar testnet explorer. Testnet only; nothing here touches mainnet or
real funds. The vault uses internal accounting, not a real token, so the
demo is about policy logic, not asset custody.

## Honest limitations

- The `ttl-archival` pack is a ledger/TTL **model**: the Soroban test host
  does not archive entries exactly like the network, so that pack
  simulates archival and checks the contract's `extend_ttl` policy. The
  other three packs run the real contract code in the test host.
- Auth is exercised with the test host's mock auths: a pack proves which
  addresses the contract *requires* to authorize, by clearing mocks and
  asserting unauthorized calls fail. It is not a signature-level test.
- Shrinking is greedy, not optimal; counterexamples are small and
  replayable, not proven minimal.
- This is a hackathon build (Dec 2026). It complements audits and formal
  verification; it does not replace them.
- Next steps if this grows: a real-host TTL pack once archival is
  faithfully testable, signature-level auth tests, and packs for
  smart-account policy modules. None of that is in this repo yet.

## License

MIT
