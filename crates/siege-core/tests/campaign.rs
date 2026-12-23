//! Integration tests for siege-core, exercising only the public API the
//! way the siege CLI does: a toy counter model with a planted bug, a fixed
//! variant, and a generator mixing increments, decrements, and resets.

use siege_core::{
    format_counterexample, replay, run_campaign, shrink, Action, CampaignConfig, Generator, Rng,
    StepOutcome, Target,
};

const LIMIT: i64 = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Inc(i64),
    Dec(i64),
    Reset,
}

impl Action for Op {
    fn describe(&self) -> String {
        match self {
            Op::Inc(n) => format!("inc({n})"),
            Op::Dec(n) => format!("dec({n})"),
            Op::Reset => "reset()".to_string(),
        }
    }

    fn shrink_candidates(&self) -> Vec<Self> {
        match self {
            // Most reduced first: 1, then half.
            Op::Inc(n) if *n > 1 => vec![Op::Inc(1), Op::Inc(n / 2)],
            Op::Dec(n) if *n > 1 => vec![Op::Dec(1), Op::Dec(n / 2)],
            _ => Vec::new(),
        }
    }
}

/// Buggy counter: `inc` never checks the cap, so the invariant
/// `0 <= value <= LIMIT` can be broken from above. `dec` is guarded
/// (rejected below zero), so only the planted bug is reachable.
struct BuggyCounter {
    value: i64,
}

impl Target for BuggyCounter {
    type Action = Op;

    fn apply(&mut self, action: &Op) -> StepOutcome {
        match action {
            Op::Inc(n) => {
                self.value += n; // BUG: no cap check.
                StepOutcome::ok(format!("value = {}", self.value))
            }
            Op::Dec(n) => {
                if *n > self.value {
                    StepOutcome::rejected("dec would go below zero")
                } else {
                    self.value -= n;
                    StepOutcome::ok(format!("value = {}", self.value))
                }
            }
            Op::Reset => {
                self.value = 0;
                StepOutcome::ok("value = 0")
            }
        }
    }

    fn check_invariants(&self) -> Result<(), String> {
        if self.value > LIMIT {
            Err(format!("counter {} exceeds limit {}", self.value, LIMIT))
        } else if self.value < 0 {
            Err(format!("counter {} below zero", self.value))
        } else {
            Ok(())
        }
    }
}

/// Fixed counter: `inc` past the cap is rejected, invariants always hold.
struct FixedCounter {
    value: i64,
}

impl Target for FixedCounter {
    type Action = Op;

    fn apply(&mut self, action: &Op) -> StepOutcome {
        match action {
            Op::Inc(n) => {
                if self.value + n > LIMIT {
                    StepOutcome::rejected("inc would exceed limit")
                } else {
                    self.value += n;
                    StepOutcome::ok(format!("value = {}", self.value))
                }
            }
            Op::Dec(n) => {
                if *n > self.value {
                    StepOutcome::rejected("dec would go below zero")
                } else {
                    self.value -= n;
                    StepOutcome::ok(format!("value = {}", self.value))
                }
            }
            Op::Reset => {
                self.value = 0;
                StepOutcome::ok("value = 0")
            }
        }
    }

    fn check_invariants(&self) -> Result<(), String> {
        if self.value > LIMIT {
            Err(format!("counter {} exceeds limit {}", self.value, LIMIT))
        } else if self.value < 0 {
            Err(format!("counter {} below zero", self.value))
        } else {
            Ok(())
        }
    }
}

/// Weighted generator: mostly increments (so the cap is reachable), some
/// decrements, occasional resets — the noise shrinking must strip away.
struct CounterGen;

impl Generator<Op> for CounterGen {
    fn gen_action(&mut self, rng: &mut Rng) -> Op {
        let roll = rng.below(100);
        if roll < 70 {
            Op::Inc(rng.range_i128(1, 4) as i64)
        } else if roll < 90 {
            Op::Dec(rng.range_i128(1, 4) as i64)
        } else {
            Op::Reset
        }
    }
}

fn buggy() -> BuggyCounter {
    BuggyCounter { value: 0 }
}

#[test]
fn campaign_finds_planted_bug_and_shrinks_it() {
    let config = CampaignConfig {
        seed: 42,
        sequences: 256,
        max_steps: 32,
    };
    let result = run_campaign(buggy, &mut CounterGen, &config);

    assert!(!result.passed(), "buggy counter must be caught");
    assert!(result.sequences_run >= 1 && result.sequences_run <= config.sequences);
    assert!(result.steps_run >= 1);

    let cx = result.counterexample.expect("counterexample present");
    assert_eq!(cx.seed, 42, "counterexample carries the campaign seed");
    assert!(cx.sequence_index < config.sequences);
    assert_eq!(result.sequences_run, cx.sequence_index + 1);
    assert!(
        cx.violation.contains("exceeds limit"),
        "violation: {}",
        cx.violation
    );
    assert!(
        cx.actions.len() <= cx.original_len,
        "shrunk {} should not exceed original {}",
        cx.actions.len(),
        cx.original_len
    );
    assert!(!cx.actions.is_empty());

    // The shrunk sequence really does reproduce the reported violation.
    let mut factory = buggy;
    let replayed = replay::<BuggyCounter, _>(&mut factory, &cx.actions);
    assert_eq!(replayed.as_deref(), Some(cx.violation.as_str()));

    // 1-minimality: deleting any single remaining step makes it pass.
    for i in 0..cx.actions.len() {
        let mut reduced = cx.actions.clone();
        let removed = reduced.remove(i);
        let outcome = replay::<BuggyCounter, _>(&mut factory, &reduced);
        assert!(
            outcome.is_none(),
            "removing step {} ({}) should fix the violation, got {:?}",
            i,
            removed.describe(),
            outcome
        );
    }

    // Per-action minimality: no shrink candidate of any step still breaks.
    for (i, action) in cx.actions.iter().enumerate() {
        for candidate in action.shrink_candidates() {
            let mut variant = cx.actions.clone();
            variant[i] = candidate.clone();
            let outcome = replay::<BuggyCounter, _>(&mut factory, &variant);
            assert!(
                outcome.is_none(),
                "shrinking step {} to {} should fix the violation, got {:?}",
                i,
                candidate.describe(),
                outcome
            );
        }
    }

    // The noise is gone: a minimal overflow needs only increments whose
    // total is just past the limit (each step is at most 4, so at least
    // 3 steps; 1-minimality bounds the total to LIMIT + max_step).
    let total: i64 = cx
        .actions
        .iter()
        .map(|op| match op {
            Op::Inc(n) => *n,
            other => panic!("shrunk sequence should be increments only, got {other:?}"),
        })
        .sum();
    assert!(total > LIMIT, "total {total} must exceed limit {LIMIT}");
    assert!(
        total <= LIMIT + 4,
        "total {total} should be barely past the limit after shrinking"
    );
    assert!(
        cx.actions.len() >= 3,
        "steps of at most 4 need >= 3 to pass 10"
    );
}

#[test]
fn campaign_is_deterministic_for_a_seed() {
    let config = CampaignConfig {
        seed: 42,
        sequences: 256,
        max_steps: 32,
    };
    let first = run_campaign(buggy, &mut CounterGen, &config);
    let second = run_campaign(buggy, &mut CounterGen, &config);
    assert_eq!(first, second, "same seed must replay the same campaign");
    assert!(!first.passed());
}

#[test]
fn clean_campaign_passes_and_runs_everything() {
    let config = CampaignConfig {
        seed: 42,
        sequences: 128,
        max_steps: 32,
    };
    let result = run_campaign(|| FixedCounter { value: 0 }, &mut CounterGen, &config);
    assert!(result.passed());
    assert!(result.counterexample.is_none());
    assert_eq!(result.sequences_run, config.sequences);
    assert_eq!(result.steps_run, config.sequences * config.max_steps);
}

#[test]
fn replay_is_consistent() {
    let mut factory = buggy;

    // Clean sequences replay clean, including the empty one.
    assert_eq!(replay::<BuggyCounter, _>(&mut factory, &[]), None);
    assert_eq!(
        replay::<BuggyCounter, _>(&mut factory, &[Op::Inc(4), Op::Dec(2), Op::Reset]),
        None
    );

    // A violating sequence reports the violation at the breaking step,
    // and trailing actions after it do not change the verdict.
    let breaking = [Op::Inc(4), Op::Inc(4), Op::Inc(4)];
    let violation =
        replay::<BuggyCounter, _>(&mut factory, &breaking).expect("12 exceeds the limit of 10");
    assert_eq!(violation, "counter 12 exceeds limit 10");

    let mut with_tail = breaking.to_vec();
    with_tail.push(Op::Reset);
    with_tail.push(Op::Inc(1));
    assert_eq!(
        replay::<BuggyCounter, _>(&mut factory, &with_tail).as_deref(),
        Some(violation.as_str()),
        "replay stops at the first violation"
    );

    // The same actions are clean on the fixed target (rejection, not
    // corruption).
    let mut fixed_factory = || FixedCounter { value: 0 };
    assert_eq!(
        replay::<FixedCounter, _>(&mut fixed_factory, &breaking),
        None
    );
}

#[test]
fn shrink_minimises_a_handwritten_sequence() {
    // Noise around the bug: resets and decs that contribute nothing, and
    // oversized increments the per-action shrinker should trim.
    let noisy = vec![
        Op::Reset,
        Op::Inc(2),
        Op::Dec(2),
        Op::Reset,
        Op::Inc(4),
        Op::Inc(4),
        Op::Dec(1),
        Op::Inc(4),
        Op::Reset,
    ];
    let mut factory = buggy;
    assert!(replay::<BuggyCounter, _>(&mut factory, &noisy).is_some());

    let shrunk = shrink::<BuggyCounter, _>(&mut factory, noisy.clone());
    assert!(
        shrunk.len() < noisy.len(),
        "shrunk {shrunk:?} should be shorter than the noisy input"
    );
    assert!(replay::<BuggyCounter, _>(&mut factory, &shrunk).is_some());

    // Every remaining step is load-bearing.
    for i in 0..shrunk.len() {
        let mut reduced = shrunk.clone();
        reduced.remove(i);
        assert_eq!(
            replay::<BuggyCounter, _>(&mut factory, &reduced),
            None,
            "step {i} of {shrunk:?} should be load-bearing"
        );
    }

    // Shrinking a clean sequence returns it untouched.
    let clean = vec![Op::Inc(3), Op::Dec(1)];
    let untouched = shrink::<BuggyCounter, _>(&mut factory, clean.clone());
    assert_eq!(untouched, clean);
}

/// A target that is broken before any action runs.
struct BornBroken;

impl Target for BornBroken {
    type Action = Op;
    fn apply(&mut self, _action: &Op) -> StepOutcome {
        StepOutcome::ok("applied")
    }
    fn check_invariants(&self) -> Result<(), String> {
        Err("initial state already invalid".to_string())
    }
}

#[test]
fn invariant_checked_before_first_step() {
    let config = CampaignConfig::default();
    let result = run_campaign(|| BornBroken, &mut CounterGen, &config);
    assert!(!result.passed());
    assert_eq!(result.sequences_run, 1, "first sequence already fails");
    assert_eq!(result.steps_run, 0, "no action was needed");

    let cx = result.counterexample.unwrap();
    assert!(cx.actions.is_empty());
    assert_eq!(cx.original_len, 0);
    assert_eq!(cx.violation, "initial state already invalid");

    let report = format_counterexample(&cx);
    assert!(
        report.contains("before the first step"),
        "report:\n{report}"
    );
}

#[test]
fn closure_generator_works() {
    // The blanket impl lets quick harnesses skip a generator struct.
    let mut gen = |rng: &mut Rng| Op::Inc(1 + rng.below(4) as i64);
    let config = CampaignConfig {
        seed: 1,
        sequences: 64,
        max_steps: 16,
    };
    let result = run_campaign(buggy, &mut gen, &config);
    assert!(!result.passed(), "pure increments must overflow the cap");
}

#[test]
fn format_counterexample_report_contents() {
    let config = CampaignConfig::default();
    let result = run_campaign(buggy, &mut CounterGen, &config);
    let cx = result.counterexample.expect("bug must be found at seed 42");
    let report = format_counterexample(&cx);

    assert!(report.contains("seed: 42"), "report:\n{report}");
    assert!(
        report.contains(&format!("violation: {}", cx.violation)),
        "report:\n{report}"
    );
    assert!(
        report.contains(&format!(
            "shrunk: from {} to {} step(s)",
            cx.original_len,
            cx.actions.len()
        )),
        "report:\n{report}"
    );
    // Numbered steps, using describe().
    for (i, action) in cx.actions.iter().enumerate() {
        let line = format!("  {}. {}", i + 1, action.describe());
        assert!(
            report.contains(&line),
            "missing {line:?} in report:\n{report}"
        );
    }
    assert!(
        report.contains("--seed 42"),
        "repro command in report:\n{report}"
    );
}
