# AGENTS.md — Soroban Siege

For AI agents and humans working in this repo.

## Run the demo

```bash
./scripts/demo.sh
```

Expected: attack packs catch `contracts/vault-vuln` (shrunk counterexample
printed) and pass `contracts/vault-fixed`. Exit code 0, final line
`DEMO OK: vulnerable vault caught, fixed vault clean.`

Environment variables: none required, no secrets. `SEED` optionally
overrides the demo seed. Demo and tests need no network and no keys.

## Test

```bash
export PATH="$HOME/.cargo/bin:$PATH"
cargo +stable test --workspace
```

## Layout

- `crates/siege-core` — fuzzer engine, std-only, no external deps. Keep it that way.
- `crates/siege-cli` — CLI + attack packs (`src/packs.rs`).
- `contracts/vault-vuln` / `contracts/vault-fixed` — demo contracts,
  soroban-sdk 30.1.0, differences marked `// VULN:` / `// FIX:`.
- Build contracts with `stellar contract build` (stellar-cli 30.x), target
  `wasm32v1-none`. Plain `cargo build` for Wasm will fail by design.

## Rules

- Testnet only. Never deploy to mainnet, never use real keys or funds.
- The vulnerable contract is deliberately vulnerable. Do not "fix" it;
  fixes belong in `vault-fixed` and must keep the four marked differences.
- Every pack must catch the vuln vault and pass the fixed vault at seed 42.
  If a change breaks that, the change is wrong until proven otherwise.
- State limitations honestly in README (model vs real host, mock auth).
