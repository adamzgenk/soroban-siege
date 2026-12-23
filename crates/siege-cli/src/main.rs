mod packs;

use packs::{Pack, TtlGenerator, TtlTarget, VaultGenerator, VaultKind, VaultTarget};
use siege_core::{format_counterexample, run_campaign, CampaignConfig};
use std::process::ExitCode;

fn usage() -> &'static str {
    "Soroban Siege — red-team CI for Soroban contracts\n\
     \n\
     USAGE:\n\
     \x20 siege demo [--seed N] [--sequences N]\n\
     \x20 siege check --target <vuln|fixed> --pack <policy-bypass|missing-auth|init-race|ttl-archival|all> [--seed N] [--sequences N]\n\
     \n\
     demo   run every pack against the vulnerable vault (must be caught)\n\
     \x20      and the fixed vault (must pass). Exit 0 only if both hold.\n\
     check  run packs against one target. Exit 0 if no invariant breaks,\n\
     \x20      exit 1 with a shrunk counterexample if one does."
}

struct Args {
    command: String,
    target: Option<VaultKind>,
    pack: Pack,
    seed: u64,
    sequences: usize,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "--help" || argv[0] == "-h" {
        return Err(usage().to_string());
    }
    let mut args = Args {
        command: argv[0].clone(),
        target: None,
        pack: Pack::All,
        seed: 42,
        sequences: 256,
    };
    let mut i = 1;
    while i < argv.len() {
        let (flag, value) = match argv[i].split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (argv[i].clone(), argv.get(i + 1).cloned()),
        };
        let take = |value: Option<String>| -> Result<String, String> {
            value.ok_or_else(|| format!("missing value for {}", flag))
        };
        match flag.as_str() {
            "--seed" => {
                args.seed = take(value)?.parse().map_err(|_| "bad --seed".to_string())?;
                i += if argv[i].contains('=') { 1 } else { 2 };
            }
            "--sequences" => {
                args.sequences = take(value)?.parse().map_err(|_| "bad --sequences".to_string())?;
                i += if argv[i].contains('=') { 1 } else { 2 };
            }
            "--target" => {
                args.target = Some(match take(value)?.as_str() {
                    "vuln" | "vulnerable" => VaultKind::Vulnerable,
                    "fixed" => VaultKind::Fixed,
                    other => return Err(format!("unknown --target {}", other)),
                });
                i += if argv[i].contains('=') { 1 } else { 2 };
            }
            "--pack" => {
                let v = take(value)?;
                args.pack = Pack::parse(&v).ok_or_else(|| format!("unknown --pack {}", v))?;
                i += if argv[i].contains('=') { 1 } else { 2 };
            }
            other => return Err(format!("unknown argument {}\n\n{}", other, usage())),
        }
    }
    Ok(args)
}

/// Run one pack against one vault kind. Returns true if the campaign passed
/// (no invariant broken).
fn run_vault_pack(kind: VaultKind, pack: Pack, config: &CampaignConfig) -> bool {
    let mut generator = VaultGenerator { pack };
    let result = run_campaign(|| VaultTarget::new(kind), &mut generator, config);
    match &result.counterexample {
        None => {
            println!(
                "  [PASS] {:<15} {} sequences, {} steps, no invariant broken",
                pack.name(),
                result.sequences_run,
                result.steps_run
            );
            true
        }
        Some(cx) => {
            println!(
                "  [FAIL] {:<15} invariant broken in sequence {}",
                pack.name(),
                cx.sequence_index
            );
            for line in format_counterexample(cx).lines() {
                println!("         {}", line);
            }
            false
        }
    }
}

fn run_ttl_pack(kind: VaultKind, config: &CampaignConfig) -> bool {
    let extends = kind == VaultKind::Fixed;
    let mut generator = TtlGenerator;
    let result = run_campaign(|| TtlTarget::new(extends), &mut generator, config);
    match &result.counterexample {
        None => {
            println!(
                "  [PASS] {:<15} {} sequences, {} steps, no invariant broken (model pack)",
                Pack::TtlArchival.name(),
                result.sequences_run,
                result.steps_run
            );
            true
        }
        Some(cx) => {
            println!(
                "  [FAIL] {:<15} invariant broken in sequence {} (model pack)",
                Pack::TtlArchival.name(),
                cx.sequence_index
            );
            for line in format_counterexample(cx).lines() {
                println!("         {}", line);
            }
            false
        }
    }
}

fn run_packs(kind: VaultKind, pack: Pack, config: &CampaignConfig) -> bool {
    println!("{} — seed {}", kind.label(), config.seed);
    let mut all_passed = true;
    let packs: Vec<Pack> = match pack {
        Pack::All => vec![
            Pack::PolicyBypass,
            Pack::MissingAuth,
            Pack::InitRace,
            Pack::TtlArchival,
        ],
        p => vec![p],
    };
    for p in packs {
        let passed = if p == Pack::TtlArchival {
            run_ttl_pack(kind, config)
        } else {
            run_vault_pack(kind, p, config)
        };
        all_passed &= passed;
    }
    all_passed
}

fn main() -> ExitCode {
    // The Soroban test host panics when require_auth fails; the packs catch
    // that as "rejected". Silence only those expected auth panics.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = format!("{}", info);
        if !msg.contains("auth") && !msg.contains("Auth") {
            default_hook(info);
        }
    }));
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{}", msg);
            return ExitCode::from(2);
        }
    };
    let config = CampaignConfig {
        seed: args.seed,
        sequences: args.sequences,
        max_steps: 32,
    };
    match args.command.as_str() {
        "demo" => {
            println!("Soroban Siege demo: attack packs vs demo AgentVault\n");
            let vuln_passed = run_packs(VaultKind::Vulnerable, Pack::All, &config);
            println!();
            let fixed_passed = run_packs(VaultKind::Fixed, Pack::All, &config);
            println!();
            if !vuln_passed && fixed_passed {
                println!("DEMO OK: vulnerable vault caught, fixed vault clean.");
                ExitCode::SUCCESS
            } else {
                println!(
                    "DEMO FAILED: vuln caught = {}, fixed clean = {}",
                    !vuln_passed, fixed_passed
                );
                ExitCode::FAILURE
            }
        }
        "check" => {
            let kind = match args.target {
                Some(k) => k,
                None => {
                    eprintln!("check requires --target <vuln|fixed>\n\n{}", usage());
                    return ExitCode::from(2);
                }
            };
            if run_packs(kind, args.pack, &config) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        other => {
            eprintln!("unknown command {}\n\n{}", other, usage());
            ExitCode::from(2)
        }
    }
}
