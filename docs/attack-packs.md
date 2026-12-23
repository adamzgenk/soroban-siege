# Attack packs

Each pack is a stateful campaign: actors take generated actions against a
target, invariants are checked after every step, and the first violation is
shrunk to a minimal counterexample you can replay from its seed.

| Pack | Bug class | Invariant |
|---|---|---|
| `policy-bypass` | Spending-limit window resets on every spend; revoked agent keeps spending | Total spent inside one window never exceeds the limit; a revoked agent spends 0 |
| `missing-auth` | State-changing entrypoints without `require_auth` | Only the agent can spend, only the admin can revoke or reconfigure |
| `init-race` | `initialize` callable more than once (front-run / takeover) | Admin and agent never change after first initialization |
| `ttl-archival` | Instance/persistent entries archived because TTL is never extended | Critical state survives past its initial TTL when the contract extends it |

The first three packs run against the real demo contracts through the
Soroban test host (`soroban-sdk` testutils), not a reimplementation.
`ttl-archival` is currently a ledger/TTL model pack: the test host does not
faithfully archive entries the way the network does, so the pack simulates
archival and checks the contract's `extend_ttl` policy against it. That
limitation is stated here and in the README rather than hidden.

## Writing your own pack

Implement `siege_core::Target` for your contract harness (actors are just
addresses in your action enum), a `Generator` that produces weighted random
actions, and state your invariants in `check_invariants`. Then:

```rust
let result = siege_core::run_campaign(make_target, &mut generator, &config);
if let Some(cx) = &result.counterexample {
    println!("{}", siege_core::format_counterexample(cx));
}
```

See `crates/siege-cli/src/packs.rs` for the demo packs as a worked example.
