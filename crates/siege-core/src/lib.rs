//! `siege-core` — the deterministic stateful property-testing engine behind
//! Soroban Siege.
//!
//! The idea is the classic model-based / stateful fuzzing loop, kept small
//! enough to audit in one sitting and with **zero external dependencies**
//! (std only), so a fresh clone builds instantly:
//!
//! 1. A [`Generator`] produces random [`Action`]s from a seeded [`Rng`].
//! 2. Each action is applied to a fresh [`Target`] (an in-process model or
//!    adapter around the system under test).
//! 3. [`Target::check_invariants`] runs before the first step and after
//!    every applied action.
//! 4. The first invariant violation stops the campaign, and the offending
//!    action sequence is automatically shrunk (greedy delta-debugging plus
//!    per-action [`Action::shrink_candidates`]) into a minimal
//!    [`Counterexample`] that [`replay`] can reproduce deterministically.
//!
//! Everything is driven by explicit seeds: the same
//! [`CampaignConfig::seed`] always explores the same sequences in the same
//! order (given a deterministic generator), so a counterexample found in CI
//! replays bit-for-bit on a laptop.
//!
//! # Example
//!
//! ```
//! use siege_core::{
//!     run_campaign, Action, CampaignConfig, Generator, Rng, StepOutcome, Target,
//! };
//!
//! #[derive(Clone, Debug)]
//! enum Op {
//!     Inc(u64),
//! }
//!
//! impl Action for Op {
//!     fn describe(&self) -> String {
//!         match self {
//!             Op::Inc(n) => format!("inc({n})"),
//!         }
//!     }
//!     fn shrink_candidates(&self) -> Vec<Self> {
//!         match self {
//!             Op::Inc(n) if *n > 1 => vec![Op::Inc(1)],
//!             _ => Vec::new(),
//!         }
//!     }
//! }
//!
//! struct Counter {
//!     value: u64,
//! }
//!
//! impl Target for Counter {
//!     type Action = Op;
//!     fn apply(&mut self, action: &Op) -> StepOutcome {
//!         match action {
//!             // BUG: no cap check, the invariant below can be broken.
//!             Op::Inc(n) => {
//!                 self.value += n;
//!                 StepOutcome::ok(format!("value = {}", self.value))
//!             }
//!         }
//!     }
//!     fn check_invariants(&self) -> Result<(), String> {
//!         if self.value > 10 {
//!             Err(format!("counter {} exceeds limit 10", self.value))
//!         } else {
//!             Ok(())
//!         }
//!     }
//! }
//!
//! struct Gen;
//! impl Generator<Op> for Gen {
//!     fn gen_action(&mut self, rng: &mut Rng) -> Op {
//!         Op::Inc(1 + rng.below(4))
//!     }
//! }
//!
//! let config = CampaignConfig { seed: 42, sequences: 64, max_steps: 16 };
//! let result = run_campaign(|| Counter { value: 0 }, &mut Gen, &config);
//! assert!(!result.passed());
//! let cx = result.counterexample.unwrap();
//! assert!(cx.actions.len() <= cx.original_len);
//! println!("{}", siege_core::format_counterexample(&cx));
//! ```

use std::collections::HashSet;
use std::fmt::Debug;

// ---------------------------------------------------------------------------
// Rng
// ---------------------------------------------------------------------------

/// A small, fast, deterministic PRNG: xoshiro256** seeded through
/// splitmix64.
///
/// This is *not* cryptographically secure and is not meant to be — its job
/// is reproducible test-case generation. The same seed always produces the
/// same stream, on every platform, because it is pure integer arithmetic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rng {
    state: [u64; 4],
}

/// One splitmix64 step: turns a counter into a well-mixed `u64`.
/// Used both to expand a single seed into the xoshiro state and to derive
/// per-sequence seeds from a campaign seed.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

impl Rng {
    /// Create a generator from a 64-bit seed. Every seed (including 0)
    /// yields a valid, non-degenerate stream.
    pub fn new(seed: u64) -> Self {
        let mut sm = seed;
        let state = [
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
            splitmix64(&mut sm),
        ];
        Rng { state }
    }

    /// Next raw 64-bit value (xoshiro256**).
    pub fn next_u64(&mut self) -> u64 {
        let result = (self.state[1].wrapping_mul(5))
            .rotate_left(7)
            .wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
    }

    /// Uniform value in `0..n`.
    ///
    /// Uses Lemire's multiply-and-reject method, so there is no modulo
    /// bias even when `n` does not divide 2^64.
    ///
    /// # Panics
    /// Panics if `n == 0` (an empty range has no valid answer; silently
    /// returning something would hide generator bugs).
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "Rng::below(0): bound must be at least 1");
        let mut x = self.next_u64();
        let mut m = (x as u128) * (n as u128);
        let mut low = m as u64;
        if low < n {
            // Reject the rare low values that would skew the distribution.
            let threshold = n.wrapping_neg() % n;
            while low < threshold {
                x = self.next_u64();
                m = (x as u128) * (n as u128);
                low = m as u64;
            }
        }
        (m >> 64) as u64
    }

    /// Uniform `u128` in `0..n` (internal helper for [`Rng::range_i128`]).
    fn below_u128(&mut self, n: u128) -> u128 {
        debug_assert!(n > 0);
        // Rejection sampling: discard draws below `2^128 mod n` so the
        // remaining range is an exact multiple of `n`.
        let threshold = 0u128.wrapping_sub(n) % n;
        loop {
            let x = ((self.next_u64() as u128) << 64) | (self.next_u64() as u128);
            if x >= threshold {
                return x % n;
            }
        }
    }

    /// Uniform value in the **inclusive** range `lo..=hi`.
    ///
    /// The bounds may be given in either order (they are swapped if
    /// `lo > hi`), and the full `i128::MIN..=i128::MAX` range works.
    /// `i128` is the amount type Soroban contracts use, so generators can
    /// draw token amounts directly without casting gymnastics.
    pub fn range_i128(&mut self, lo: i128, hi: i128) -> i128 {
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        if lo == hi {
            return lo;
        }
        // Mathematical span is in `2..=2^128`; wrapping arithmetic keeps
        // the full-range case representable (span wraps to 0).
        let span = (hi.wrapping_sub(lo) as u128).wrapping_add(1);
        if span == 0 {
            // Full i128 range: any bit pattern is a valid answer.
            let bits = ((self.next_u64() as u128) << 64) | (self.next_u64() as u128);
            return bits as i128;
        }
        let offset = self.below_u128(span);
        lo.wrapping_add(offset as i128)
    }

    /// `true` with probability `pct` percent. `pct >= 100` is always
    /// `true`, `pct == 0` is always `false`.
    pub fn bool_with_prob(&mut self, pct: u32) -> bool {
        if pct == 0 {
            return false;
        }
        if pct >= 100 {
            return true;
        }
        self.below(100) < pct as u64
    }

    /// Pick a uniformly random element.
    ///
    /// # Panics
    /// Panics if `items` is empty.
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        assert!(
            !items.is_empty(),
            "Rng::pick: cannot pick from an empty slice"
        );
        let idx = self.below(items.len() as u64) as usize;
        &items[idx]
    }
}

// ---------------------------------------------------------------------------
// Actions, targets, generators
// ---------------------------------------------------------------------------

/// One operation that can be applied to a [`Target`].
///
/// Actions are plain data: they are generated randomly, recorded in
/// counterexamples, replayed, and shrunk. [`Action::describe`] is the
/// human-readable form shown in reports, so make it read like the call it
/// represents (e.g. `transfer(from=alice, to=bob, amount=500)`).
pub trait Action: Clone + Debug {
    /// Human-readable one-line description for counterexample reports.
    fn describe(&self) -> String;

    /// Simpler variants of this action for the shrinker to try, most
    /// reduced first (e.g. `Transfer { amount: 500, .. }` might offer the
    /// same transfer with `amount: 1`, then `amount: 250`).
    ///
    /// The shrinker accepts a candidate only if the sequence still
    /// violates an invariant, so candidates never need to be "safe" —
    /// offering aggressive reductions is fine. The default offers none,
    /// in which case shrinking is pure step deletion.
    fn shrink_candidates(&self) -> Vec<Self> {
        Vec::new()
    }
}

/// The result of applying one action to a target.
///
/// `accepted == false` means the target rejected the action (e.g. the
/// contract returned an error and state is unchanged). Rejection is a
/// normal, expected outcome in stateful fuzzing — it is *not* a failure.
/// Only invariant violations fail a campaign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepOutcome {
    /// Whether the target accepted (applied) the action.
    pub accepted: bool,
    /// Free-form note for logs/reports (e.g. the contract's error, or a
    /// summary of the state change).
    pub note: String,
}

impl StepOutcome {
    /// The action was applied.
    pub fn ok(note: impl Into<String>) -> Self {
        StepOutcome {
            accepted: true,
            note: note.into(),
        }
    }

    /// The action was rejected; state should be unchanged.
    pub fn rejected(note: impl Into<String>) -> Self {
        StepOutcome {
            accepted: false,
            note: note.into(),
        }
    }
}

/// The system under test: a stateful model/adapter that actions mutate and
/// whose invariants must hold at all times.
pub trait Target {
    /// The action type this target understands.
    type Action: Action;

    /// Apply one action, mutating state. Return
    /// [`StepOutcome::rejected`] for operations the real system would
    /// refuse; never panic on a "bad" action — generators deliberately
    /// produce those.
    fn apply(&mut self, action: &Self::Action) -> StepOutcome;

    /// Check every invariant that must hold in the current state.
    /// `Err(message)` describes the violation and ends the campaign.
    ///
    /// This runs before the first step of each sequence and after every
    /// applied action, so it should be cheap and side-effect free.
    fn check_invariants(&self) -> Result<(), String>;
}

/// Produces random actions. Implementations may keep their own state
/// (e.g. a pool of known accounts) across sequences; the [`Rng`] is
/// re-seeded deterministically per sequence by [`run_campaign`].
pub trait Generator<A: Action> {
    /// Generate the next action.
    fn gen_action(&mut self, rng: &mut Rng) -> A;
}

/// Any `FnMut(&mut Rng) -> A` closure is a generator, for quick harnesses.
impl<A, F> Generator<A> for F
where
    A: Action,
    F: FnMut(&mut Rng) -> A,
{
    fn gen_action(&mut self, rng: &mut Rng) -> A {
        self(rng)
    }
}

// ---------------------------------------------------------------------------
// Campaign configuration and results
// ---------------------------------------------------------------------------

/// How much exploration a campaign does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignConfig {
    /// Master seed. Sequence `i` draws from a stream derived
    /// deterministically from this seed and `i` (see [`sequence_seed`]),
    /// so re-running with the same seed replays the same campaign.
    pub seed: u64,
    /// Number of independent sequences (each on a fresh target) to run.
    pub sequences: usize,
    /// Maximum actions generated per sequence. A sequence stops early
    /// only on an invariant violation.
    pub max_steps: usize,
}

impl Default for CampaignConfig {
    /// Seed 42, 256 sequences of up to 32 steps — a sane smoke campaign.
    fn default() -> Self {
        CampaignConfig {
            seed: 42,
            sequences: 256,
            max_steps: 32,
        }
    }
}

/// A shrunk, replayable invariant violation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counterexample<A> {
    /// The campaign seed that produced this counterexample. Re-running the
    /// campaign with this seed reproduces it (at `sequence_index`).
    pub seed: u64,
    /// Index of the sequence within the campaign that failed.
    pub sequence_index: usize,
    /// The shrunk action sequence. Replaying it on a fresh target
    /// violates an invariant; removing any single step (or replacing a
    /// step with one of its shrink candidates) does not.
    pub actions: Vec<A>,
    /// The invariant violation message produced by replaying `actions`.
    pub violation: String,
    /// Length of the failing sequence before shrinking.
    pub original_len: usize,
}

/// The outcome of a campaign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignResult<A> {
    /// Sequences started, including the failing one if any.
    pub sequences_run: usize,
    /// Actions applied across all sequences (shrinker replays are not
    /// counted).
    pub steps_run: usize,
    /// The first (shrunk) counterexample, if one was found.
    pub counterexample: Option<Counterexample<A>>,
}

impl<A> CampaignResult<A> {
    /// `true` when no invariant violation was found.
    pub fn passed(&self) -> bool {
        self.counterexample.is_none()
    }
}

/// Derive the RNG seed for sequence `sequence_index` of a campaign with
/// master seed `seed`. Deterministic and well-mixed: adjacent sequence
/// indices get uncorrelated streams.
pub fn sequence_seed(seed: u64, sequence_index: usize) -> u64 {
    let mut state = seed ^ (sequence_index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    splitmix64(&mut state)
}

// ---------------------------------------------------------------------------
// Replay and shrinking
// ---------------------------------------------------------------------------

/// Replay `actions` on a fresh target from `make_target`, checking
/// invariants before the first step and after every applied action.
///
/// Returns `Some(violation)` at the first invariant failure, or `None` if
/// the whole sequence is clean. This is the ground truth the shrinker and
/// counterexample reports rely on.
pub fn replay<T, F>(make_target: &mut F, actions: &[T::Action]) -> Option<String>
where
    T: Target,
    F: FnMut() -> T,
{
    let mut target = make_target();
    if let Err(violation) = target.check_invariants() {
        return Some(violation);
    }
    for action in actions {
        let _ = target.apply(action);
        if let Err(violation) = target.check_invariants() {
            return Some(violation);
        }
    }
    None
}

/// Fingerprint of a sequence, used to stop the shrinker from cycling
/// between equally-violating variants (`A -> B -> A -> ...`).
fn fingerprint<A: Action>(actions: &[A]) -> String {
    format!("{actions:?}")
}

/// Shrink a violating sequence to a minimal one.
///
/// Strategy, repeated to a fixpoint:
/// 1. **Greedy delta-debugging** — try deleting each step; keep the
///    deletion while the sequence still violates an invariant.
/// 2. **Per-action shrinking** — try replacing each step with each of its
///    [`Action::shrink_candidates`]; keep the first replacement that
///    still violates.
///
/// Because stateful violations are not monotone (deleting a later step can
/// make an earlier step deletable), both passes repeat until neither
/// changes anything. The result is 1-minimal: no single deletion or
/// candidate replacement preserves the violation.
///
/// If `actions` does not actually violate anything it is returned
/// unchanged.
pub fn shrink<T, F>(make_target: &mut F, actions: Vec<T::Action>) -> Vec<T::Action>
where
    T: Target,
    F: FnMut() -> T,
{
    if replay::<T, F>(make_target, &actions).is_none() {
        return actions;
    }

    let mut current = actions;
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(fingerprint(&current));

    // Hard cap so a pathological shrink_candidates implementation can
    // never loop forever; real sequences hit the fixpoint far earlier.
    let mut budget: usize = 100_000;

    loop {
        let mut changed = false;

        // Pass 1: greedy step deletion.
        let mut i = 0;
        while i < current.len() {
            if budget == 0 {
                return current;
            }
            budget -= 1;
            let mut candidate = current.clone();
            candidate.remove(i);
            if !seen.contains(&fingerprint(&candidate))
                && replay::<T, F>(make_target, &candidate).is_some()
            {
                seen.insert(fingerprint(&candidate));
                current = candidate;
                changed = true;
                // Don't advance: a new step shifted into position `i`,
                // and it may now be deletable too.
            } else {
                i += 1;
            }
        }

        // Pass 2: per-action shrink candidates.
        let mut i = 0;
        while i < current.len() {
            let mut accepted = false;
            for replacement in current[i].shrink_candidates() {
                if budget == 0 {
                    return current;
                }
                budget -= 1;
                let mut candidate = current.clone();
                candidate[i] = replacement;
                let fp = fingerprint(&candidate);
                if seen.contains(&fp) {
                    continue;
                }
                if replay::<T, F>(make_target, &candidate).is_some() {
                    seen.insert(fp);
                    current = candidate;
                    changed = true;
                    accepted = true;
                    break;
                }
            }
            if !accepted {
                i += 1;
            }
            // On acceptance, retry the same position: the replacement may
            // itself have further shrink candidates.
        }

        if !changed {
            return current;
        }
    }
}

// ---------------------------------------------------------------------------
// Campaign runner
// ---------------------------------------------------------------------------

/// Run a stateful fuzzing campaign.
///
/// For each of `config.sequences` sequences: build a fresh target with
/// `make_target`, seed an [`Rng`] from [`sequence_seed`]`(config.seed,
/// index)`, check invariants, then generate and apply up to
/// `config.max_steps` actions, checking invariants after each one.
///
/// The first invariant violation stops the campaign immediately. The
/// failing prefix is shrunk with [`shrink`] and returned as a
/// [`Counterexample`] whose `seed` is `config.seed` (re-running the
/// campaign with that seed reproduces it at `sequence_index`) and whose
/// `original_len` is the pre-shrink length.
pub fn run_campaign<T, G, F>(
    mut make_target: F,
    generator: &mut G,
    config: &CampaignConfig,
) -> CampaignResult<T::Action>
where
    T: Target,
    G: Generator<T::Action>,
    F: FnMut() -> T,
{
    let mut steps_run: usize = 0;

    for sequence_index in 0..config.sequences {
        let mut rng = Rng::new(sequence_seed(config.seed, sequence_index));
        let mut target = make_target();
        let mut actions: Vec<T::Action> = Vec::new();

        // Invariants must hold in the initial state too — a target that
        // starts broken is a finding with an empty action sequence.
        let mut violation = target.check_invariants().err();

        if violation.is_none() {
            for _ in 0..config.max_steps {
                let action = generator.gen_action(&mut rng);
                let _ = target.apply(&action);
                steps_run += 1;
                actions.push(action);
                if let Err(v) = target.check_invariants() {
                    violation = Some(v);
                    break;
                }
            }
        }

        if let Some(violation) = violation {
            let original_len = actions.len();
            let shrunk = shrink::<T, F>(&mut make_target, actions);
            // Report the violation the shrunk sequence actually produces
            // (it can differ in detail, e.g. the exact counter value).
            let shrunk_violation = replay::<T, F>(&mut make_target, &shrunk).unwrap_or(violation);
            return CampaignResult {
                sequences_run: sequence_index + 1,
                steps_run,
                counterexample: Some(Counterexample {
                    seed: config.seed,
                    sequence_index,
                    actions: shrunk,
                    violation: shrunk_violation,
                    original_len,
                }),
            };
        }
    }

    CampaignResult {
        sequences_run: config.sequences,
        steps_run,
        counterexample: None,
    }
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

/// Render a counterexample as a human-readable report: seed, violation,
/// numbered steps via [`Action::describe`], how much shrinking saved, and
/// how to reproduce it.
pub fn format_counterexample<A: Action>(cx: &Counterexample<A>) -> String {
    let mut out = String::new();
    out.push_str("counterexample found\n");
    out.push_str(&format!("seed: {}\n", cx.seed));
    out.push_str(&format!("sequence: {}\n", cx.sequence_index));
    out.push_str(&format!("violation: {}\n", cx.violation));
    out.push_str(&format!(
        "shrunk: from {} to {} step(s)\n",
        cx.original_len,
        cx.actions.len()
    ));
    if cx.actions.is_empty() {
        out.push_str("steps: (none - invariant failed before the first step)\n");
    } else {
        out.push_str("steps:\n");
        for (i, action) in cx.actions.iter().enumerate() {
            out.push_str(&format!("  {}. {}\n", i + 1, action.describe()));
        }
    }
    out.push_str(&format!(
        "reproduce: re-run the campaign with --seed {} (fails at sequence {})",
        cx.seed, cx.sequence_index
    ));
    out
}

// ---------------------------------------------------------------------------
// Unit tests (RNG internals; campaign behaviour is covered by the
// integration tests in tests/campaign.rs, which use only the public API)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_same_seed_same_stream() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..1_000 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
    }

    #[test]
    fn rng_different_seeds_diverge() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(43);
        let stream_a: Vec<u64> = (0..16).map(|_| a.next_u64()).collect();
        let stream_b: Vec<u64> = (0..16).map(|_| b.next_u64()).collect();
        assert_ne!(stream_a, stream_b);
    }

    #[test]
    fn rng_seed_zero_is_not_degenerate() {
        let mut rng = Rng::new(0);
        let values: Vec<u64> = (0..16).map(|_| rng.next_u64()).collect();
        assert!(values.iter().any(|&v| v != 0));
        // No short cycle / repeated constant.
        let mut deduped = values.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(deduped.len(), values.len());
    }

    #[test]
    fn below_stays_in_bounds_and_covers_range() {
        let mut rng = Rng::new(7);
        let mut seen = [false; 6];
        for _ in 0..6_000 {
            let v = rng.below(6);
            assert!(v < 6);
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|&s| s), "every value in 0..6 should appear");
        assert_eq!(rng.below(1), 0);
    }

    #[test]
    #[should_panic(expected = "bound must be at least 1")]
    fn below_zero_panics() {
        let mut rng = Rng::new(1);
        let _ = rng.below(0);
    }

    #[test]
    fn range_i128_inclusive_bounds() {
        let mut rng = Rng::new(99);
        let mut seen_lo = false;
        let mut seen_hi = false;
        for _ in 0..10_000 {
            let v = rng.range_i128(-5, 5);
            assert!((-5..=5).contains(&v));
            seen_lo |= v == -5;
            seen_hi |= v == 5;
        }
        assert!(
            seen_lo && seen_hi,
            "both inclusive bounds should be reachable"
        );
    }

    #[test]
    fn range_i128_degenerate_and_swapped_and_extreme() {
        let mut rng = Rng::new(3);
        assert_eq!(rng.range_i128(123, 123), 123);
        for _ in 0..1_000 {
            // Swapped bounds are normalised.
            let v = rng.range_i128(10, -10);
            assert!((-10..=10).contains(&v));
            // Full range must not overflow or panic.
            let _ = rng.range_i128(i128::MIN, i128::MAX);
            // Large Soroban-style amounts.
            let amount = rng.range_i128(0, 1_000_000_000_000);
            assert!((0..=1_000_000_000_000).contains(&amount));
        }
    }

    #[test]
    fn bool_with_prob_extremes_and_rough_rate() {
        let mut rng = Rng::new(5);
        for _ in 0..100 {
            assert!(!rng.bool_with_prob(0));
            assert!(rng.bool_with_prob(100));
            assert!(rng.bool_with_prob(250));
        }
        let mut rng = Rng::new(5);
        let trues = (0..10_000).filter(|_| rng.bool_with_prob(30)).count();
        // Expected 3000; allow a wide band so the test is about sanity,
        // not about pinning the exact stream.
        assert!((2_700..=3_300).contains(&trues), "got {trues} trues at 30%");
    }

    #[test]
    fn pick_returns_members_and_covers() {
        let items = ["alice", "bob", "carol"];
        let mut rng = Rng::new(11);
        let mut seen = [false; 3];
        for _ in 0..3_000 {
            let picked = *rng.pick(&items);
            let idx = items.iter().position(|&x| x == picked).unwrap();
            seen[idx] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    #[should_panic(expected = "empty slice")]
    fn pick_empty_panics() {
        let mut rng = Rng::new(1);
        let empty: [u64; 0] = [];
        let _ = rng.pick(&empty);
    }

    #[test]
    fn sequence_seed_is_deterministic_and_spread() {
        assert_eq!(sequence_seed(42, 0), sequence_seed(42, 0));
        assert_ne!(sequence_seed(42, 0), sequence_seed(42, 1));
        assert_ne!(sequence_seed(42, 0), sequence_seed(43, 0));
    }

    #[test]
    fn config_default_matches_spec() {
        let config = CampaignConfig::default();
        assert_eq!(config.seed, 42);
        assert_eq!(config.sequences, 256);
        assert_eq!(config.max_steps, 32);
    }

    #[test]
    fn step_outcome_constructors() {
        let ok = StepOutcome::ok("done");
        assert!(ok.accepted);
        assert_eq!(ok.note, "done");
        let rejected = StepOutcome::rejected(String::from("nope"));
        assert!(!rejected.accepted);
        assert_eq!(rejected.note, "nope");
    }
}
