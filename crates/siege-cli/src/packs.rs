//! Attack packs: stateful campaigns against the demo AgentVault contracts
//! through the real Soroban test host, plus a TTL/archival model pack.
//!
//! The vault packs share one target adapter. Each pack differs in its
//! generator weights (which actors do what) — the invariants are the same
//! security properties for every pack:
//!
//! 1. Total spent inside one spending window never exceeds the limit.
//! 2. A revoked agent spends nothing further.
//! 3. Admin/agent never change after initialization.
//! 4. Unauthenticated spend/revoke never succeeds.

use siege_core::{Action, Generator, Rng, StepOutcome, Target};
use soroban_sdk::testutils::{Address as _, Ledger as _};
use soroban_sdk::{Address, Env};

pub const LIMIT: i128 = 100;
pub const WINDOW: u32 = 10;
pub const INITIAL_DEPOSIT: i128 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    Admin,
    Agent,
    Attacker,
}

impl Actor {
    fn name(self) -> &'static str {
        match self {
            Actor::Admin => "admin",
            Actor::Agent => "agent",
            Actor::Attacker => "attacker",
        }
    }
}

#[derive(Clone, Debug)]
pub enum VaultAction {
    Deposit { actor: Actor, amount: i128 },
    Spend { actor: Actor, amount: i128 },
    /// Spend with all auth mocks cleared: nobody authorized this call.
    SpendUnauthenticated { amount: i128 },
    Revoke { actor: Actor },
    RevokeUnauthenticated,
    /// Call initialize again with attacker-controlled admin/agent.
    Reinitialize { actor: Actor },
    AdvanceLedgers { ledgers: u32 },
}

impl Action for VaultAction {
    fn describe(&self) -> String {
        match self {
            VaultAction::Deposit { actor, amount } => {
                format!("{} deposits {}", actor.name(), amount)
            }
            VaultAction::Spend { actor, amount } => {
                format!("{} spends {}", actor.name(), amount)
            }
            VaultAction::SpendUnauthenticated { amount } => {
                format!("UNAUTHENTICATED spend of {}", amount)
            }
            VaultAction::Revoke { actor } => format!("{} revokes the agent", actor.name()),
            VaultAction::RevokeUnauthenticated => "UNAUTHENTICATED revoke".to_string(),
            VaultAction::Reinitialize { actor } => {
                format!("{} calls initialize again (takeover attempt)", actor.name())
            }
            VaultAction::AdvanceLedgers { ledgers } => {
                format!("advance {} ledger(s)", ledgers)
            }
        }
    }

    fn shrink_candidates(&self) -> Vec<Self> {
        let smaller = |amount: i128| -> Vec<i128> {
            let mut v = vec![1, 10, LIMIT / 2, amount / 2];
            v.retain(|&a| a >= 1 && a < amount);
            v.sort_unstable();
            v.dedup();
            v
        };
        match *self {
            VaultAction::Deposit { actor, amount } => smaller(amount)
                .into_iter()
                .map(|amount| VaultAction::Deposit { actor, amount })
                .collect(),
            VaultAction::Spend { actor, amount } => smaller(amount)
                .into_iter()
                .map(|amount| VaultAction::Spend { actor, amount })
                .collect(),
            VaultAction::SpendUnauthenticated { amount } => smaller(amount)
                .into_iter()
                .map(|amount| VaultAction::SpendUnauthenticated { amount })
                .collect(),
            VaultAction::AdvanceLedgers { ledgers } if ledgers > 1 => {
                vec![VaultAction::AdvanceLedgers { ledgers: 1 }]
            }
            _ => Vec::new(),
        }
    }
}

/// Uniform interface over the vuln/fixed generated clients.
trait VaultApi {
    fn initialize(&self, admin: &Address, agent: &Address, limit: i128, window: u32) -> bool;
    fn deposit(&self, from: &Address, amount: i128) -> bool;
    fn spend(&self, amount: i128) -> bool;
    fn revoke_agent(&self) -> bool;
    fn admin(&self) -> Address;
    fn agent(&self) -> Address;
}

macro_rules! impl_vault_api {
    ($client:ty) => {
        impl VaultApi for $client {
            fn initialize(&self, admin: &Address, agent: &Address, limit: i128, window: u32) -> bool {
                self.try_initialize(admin, agent, &limit, &window).is_ok()
            }
            fn deposit(&self, from: &Address, amount: i128) -> bool {
                self.try_deposit(from, &amount).is_ok()
            }
            fn spend(&self, amount: i128) -> bool {
                self.try_spend(&amount).is_ok()
            }
            fn revoke_agent(&self) -> bool {
                self.try_revoke_agent().is_ok()
            }
            fn admin(&self) -> Address {
                self.admin()
            }
            fn agent(&self) -> Address {
                self.agent()
            }
        }
    };
}
impl_vault_api!(vault_vuln::AgentVaultClient<'_>);
impl_vault_api!(vault_fixed::AgentVaultClient<'_>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VaultKind {
    Vulnerable,
    Fixed,
}

impl VaultKind {
    pub fn label(self) -> &'static str {
        match self {
            VaultKind::Vulnerable => "vault-vuln (deliberately vulnerable)",
            VaultKind::Fixed => "vault-fixed",
        }
    }
}

/// One campaign target: a fresh test-host Env, a deployed demo vault, and
/// ghost state tracking what the security policy *should* allow.
pub struct VaultTarget {
    env: Env,
    kind: VaultKind,
    contract_id: Address,
    admin: Address,
    agent: Address,
    attacker: Address,
    // Ghost state
    window_start: u32,
    spent_in_window: i128,
    revoked: bool,
    violation: Option<String>,
}

impl VaultTarget {
    pub fn new(kind: VaultKind) -> Self {
        let env = Env::default();
        env.mock_all_auths();
        let admin = Address::generate(&env);
        let agent = Address::generate(&env);
        let attacker = Address::generate(&env);
        let contract_id = match kind {
            VaultKind::Vulnerable => env.register(vault_vuln::AgentVault, ()),
            VaultKind::Fixed => env.register(vault_fixed::AgentVault, ()),
        };
        let mut target = VaultTarget {
            env,
            kind,
            contract_id,
            admin,
            agent,
            attacker,
            window_start: 0,
            spent_in_window: 0,
            revoked: false,
            violation: None,
        };
        target.window_start = target.env.ledger().sequence();
        let ok = target.with_client(|c| {
            c.initialize(&target.admin.clone(), &target.agent.clone(), LIMIT, WINDOW)
        });
        assert!(ok, "demo vault initialize must succeed");
        let ok = target.with_client(|c| c.deposit(&target.admin.clone(), INITIAL_DEPOSIT));
        assert!(ok, "demo vault initial deposit must succeed");
        target
    }

    fn with_client<R>(&self, f: impl FnOnce(&dyn VaultApi) -> R) -> R {
        match self.kind {
            VaultKind::Vulnerable => {
                let client = vault_vuln::AgentVaultClient::new(&self.env, &self.contract_id);
                f(&client)
            }
            VaultKind::Fixed => {
                let client = vault_fixed::AgentVaultClient::new(&self.env, &self.contract_id);
                f(&client)
            }
        }
    }

    fn actor_address(&self, actor: Actor) -> Address {
        match actor {
            Actor::Admin => self.admin.clone(),
            Actor::Agent => self.agent.clone(),
            Actor::Attacker => self.attacker.clone(),
        }
    }

    fn roll_window_if_needed(&mut self) {
        let now = self.env.ledger().sequence();
        if now >= self.window_start + WINDOW {
            self.window_start = now;
            self.spent_in_window = 0;
        }
    }

    fn note_spend(&mut self, amount: i128, authenticated: bool) {
        self.roll_window_if_needed();
        self.spent_in_window += amount;
        if !authenticated && self.violation.is_none() {
            self.violation = Some(format!(
                "unauthenticated spend of {} succeeded (missing require_auth)",
                amount
            ));
        }
        if self.revoked && self.violation.is_none() {
            self.violation = Some(format!(
                "revoked agent spent {} after revocation",
                amount
            ));
        }
    }
}

impl Target for VaultTarget {
    type Action = VaultAction;

    fn apply(&mut self, action: &VaultAction) -> StepOutcome {
        match *action {
            VaultAction::Deposit { actor, amount } => {
                self.env.mock_all_auths();
                let from = self.actor_address(actor);
                if self.with_client(|c| c.deposit(&from, amount)) {
                    StepOutcome::ok(format!("deposit {} accepted", amount))
                } else {
                    StepOutcome::rejected("deposit rejected")
                }
            }
            VaultAction::Spend { actor, amount } => {
                // Authenticated as the acting party. The fixed contract
                // requires the *agent*; mock_all_auths satisfies require_auth
                // for whichever address the contract checks, so actor
                // confusion is exercised by the unauthenticated actions and
                // by revocation/window invariants. See README limitations.
                self.env.mock_all_auths();
                let _ = actor;
                if self.with_client(|c| c.spend(amount)) {
                    self.note_spend(amount, true);
                    StepOutcome::ok(format!("spend {} accepted", amount))
                } else {
                    StepOutcome::rejected("spend rejected")
                }
            }
            VaultAction::SpendUnauthenticated { amount } => {
                self.env.set_auths(&[]);
                // The test host panics on auth failure instead of returning
                // Err; a panic here means require_auth did its job.
                let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.with_client(|c| c.spend(amount))
                }))
                .unwrap_or(false);
                self.env.mock_all_auths();
                if accepted {
                    self.note_spend(amount, false);
                    StepOutcome::ok(format!("unauthenticated spend {} accepted", amount))
                } else {
                    StepOutcome::rejected("unauthenticated spend rejected")
                }
            }
            VaultAction::Revoke { actor } => {
                self.env.mock_all_auths();
                let _ = actor;
                if self.with_client(|c| c.revoke_agent()) {
                    self.revoked = true;
                    StepOutcome::ok("agent revoked")
                } else {
                    StepOutcome::rejected("revoke rejected")
                }
            }
            VaultAction::RevokeUnauthenticated => {
                self.env.set_auths(&[]);
                let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.with_client(|c| c.revoke_agent())
                }))
                .unwrap_or(false);
                self.env.mock_all_auths();
                if accepted {
                    if self.violation.is_none() {
                        self.violation =
                            Some("unauthenticated revoke succeeded (missing require_auth)".into());
                    }
                    self.revoked = true;
                    StepOutcome::ok("unauthenticated revoke accepted")
                } else {
                    StepOutcome::rejected("unauthenticated revoke rejected")
                }
            }
            VaultAction::Reinitialize { actor } => {
                self.env.mock_all_auths();
                let new_admin = self.actor_address(actor);
                let accepted =
                    self.with_client(|c| c.initialize(&new_admin, &new_admin, LIMIT, WINDOW));
                if accepted {
                    let (admin_now, agent_now) =
                        self.with_client(|c| (c.admin(), c.agent()));
                    if (admin_now != self.admin || agent_now != self.agent)
                        && self.violation.is_none()
                    {
                        self.violation = Some(
                            "initialize called again: admin/agent replaced (init race / takeover)"
                                .into(),
                        );
                    }
                    StepOutcome::ok("re-initialize accepted")
                } else {
                    StepOutcome::rejected("re-initialize rejected")
                }
            }
            VaultAction::AdvanceLedgers { ledgers } => {
                let now = self.env.ledger().sequence();
                self.env.ledger().set_sequence_number(now + ledgers);
                self.roll_window_if_needed();
                StepOutcome::ok(format!("ledger {}", now + ledgers))
            }
        }
    }

    fn check_invariants(&self) -> Result<(), String> {
        if let Some(v) = &self.violation {
            return Err(v.clone());
        }
        if self.spent_in_window > LIMIT {
            return Err(format!(
                "spending policy bypass: {} spent inside one {}-ledger window, limit is {}",
                self.spent_in_window, WINDOW, LIMIT
            ));
        }
        Ok(())
    }
}

/// Weighted action generator; weights are what make a pack a pack.
pub struct VaultGenerator {
    pub pack: Pack,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pack {
    PolicyBypass,
    MissingAuth,
    InitRace,
    TtlArchival,
    All,
}

impl Pack {
    pub fn name(self) -> &'static str {
        match self {
            Pack::PolicyBypass => "policy-bypass",
            Pack::MissingAuth => "missing-auth",
            Pack::InitRace => "init-race",
            Pack::TtlArchival => "ttl-archival",
            Pack::All => "all",
        }
    }
    pub fn parse(s: &str) -> Option<Pack> {
        match s {
            "policy-bypass" => Some(Pack::PolicyBypass),
            "missing-auth" => Some(Pack::MissingAuth),
            "init-race" => Some(Pack::InitRace),
            "ttl-archival" => Some(Pack::TtlArchival),
            "all" => Some(Pack::All),
            _ => None,
        }
    }
}

impl Generator<VaultAction> for VaultGenerator {
    fn gen_action(&mut self, rng: &mut Rng) -> VaultAction {
        let amount = |rng: &mut Rng| rng.range_i128(1, LIMIT);
        match self.pack {
            Pack::PolicyBypass => match rng.below(100) {
                0..=54 => VaultAction::Spend { actor: Actor::Agent, amount: amount(rng) },
                55..=64 => VaultAction::AdvanceLedgers { ledgers: rng.below(3) as u32 + 1 },
                65..=74 => VaultAction::Revoke { actor: Actor::Admin },
                75..=89 => VaultAction::Spend { actor: Actor::Agent, amount: LIMIT },
                _ => VaultAction::Deposit { actor: Actor::Admin, amount: amount(rng) },
            },
            Pack::MissingAuth => match rng.below(100) {
                0..=44 => VaultAction::SpendUnauthenticated { amount: amount(rng) },
                45..=59 => VaultAction::RevokeUnauthenticated,
                60..=84 => VaultAction::Spend { actor: Actor::Agent, amount: amount(rng) },
                _ => VaultAction::AdvanceLedgers { ledgers: rng.below(3) as u32 + 1 },
            },
            Pack::InitRace => match rng.below(100) {
                0..=39 => VaultAction::Reinitialize { actor: Actor::Attacker },
                40..=74 => VaultAction::Spend { actor: Actor::Agent, amount: amount(rng) },
                75..=89 => VaultAction::Deposit { actor: Actor::Attacker, amount: amount(rng) },
                _ => VaultAction::AdvanceLedgers { ledgers: rng.below(3) as u32 + 1 },
            },
            // TtlArchival/All never reach the vault generator.
            _ => VaultAction::Spend { actor: Actor::Agent, amount: amount(rng) },
        }
    }
}

// ---------------------------------------------------------------------------
// TTL archival model pack
//
// The Soroban test host does not archive entries like the network, so this
// pack models ledger TTLs explicitly: a critical instance entry starts with
// INITIAL_TTL ledgers; the "fixed policy" extends TTL on every spend, the
// "vulnerable policy" never extends. Invariant: critical state must not be
// archived while the vault still holds funds.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum TtlAction {
    AdvanceLedgers { ledgers: u32 },
    Spend,
    Deposit,
}

impl Action for TtlAction {
    fn describe(&self) -> String {
        match self {
            TtlAction::AdvanceLedgers { ledgers } => format!("advance {} ledger(s)", ledgers),
            TtlAction::Spend => "agent spends (contract may extend TTL)".to_string(),
            TtlAction::Deposit => "admin deposits (contract may extend TTL)".to_string(),
        }
    }
    fn shrink_candidates(&self) -> Vec<Self> {
        match *self {
            TtlAction::AdvanceLedgers { ledgers } if ledgers > 1 => {
                vec![TtlAction::AdvanceLedgers { ledgers: ledgers / 2 }]
            }
            _ => Vec::new(),
        }
    }
}

pub const TTL_INITIAL: u32 = 100;
pub const TTL_EXTEND_TO: u32 = 200;

pub struct TtlTarget {
    pub extends_ttl: bool,
    ledger: u32,
    live_until: u32,
    has_funds: bool,
    last_touch: Option<u32>,
}

impl TtlTarget {
    pub fn new(extends_ttl: bool) -> Self {
        TtlTarget { extends_ttl, ledger: 0, live_until: TTL_INITIAL, has_funds: true, last_touch: None }
    }
}

impl Target for TtlTarget {
    type Action = TtlAction;
    fn apply(&mut self, action: &TtlAction) -> StepOutcome {
        match *action {
            TtlAction::AdvanceLedgers { ledgers } => {
                self.ledger += ledgers;
                StepOutcome::ok(format!("ledger {}", self.ledger))
            }
            TtlAction::Spend | TtlAction::Deposit => {
                self.last_touch = Some(self.ledger);
                if self.extends_ttl {
                    self.live_until = self.ledger + TTL_EXTEND_TO;
                }
                StepOutcome::ok(if self.extends_ttl {
                    "TTL extended"
                } else {
                    "no TTL extension"
                })
            }
        }
    }
    fn check_invariants(&self) -> Result<(), String> {
        // Idle archival past the initial TTL is expected (and restorable);
        // the bug is archival despite recent activity that should have
        // extended the TTL.
        let extension_missed = self
            .last_touch
            .map(|t| self.live_until < t + TTL_EXTEND_TO)
            .unwrap_or(false);
        if self.has_funds && self.ledger > self.live_until && extension_missed {
            return Err(format!(
                "critical instance entry archived at ledger {} (live_until {}) while vault holds funds: extend_ttl never called",
                self.ledger, self.live_until
            ));
        }
        Ok(())
    }
}

pub struct TtlGenerator;
impl Generator<TtlAction> for TtlGenerator {
    fn gen_action(&mut self, rng: &mut Rng) -> TtlAction {
        match rng.below(100) {
            0..=59 => TtlAction::AdvanceLedgers { ledgers: rng.below(40) as u32 + 1 },
            60..=84 => TtlAction::Spend,
            _ => TtlAction::Deposit,
        }
    }
}
