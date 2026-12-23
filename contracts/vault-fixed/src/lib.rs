#![no_std]

//! AgentVault (FIXED demo version) — Soroban Siege.
//!
//! DEMO ONLY: this is internal accounting. `deposit`/`spend` only move
//! numbers in instance storage; no external token (SAC/SEP-41) is
//! transferred.
//!
//! Same interface and state layout as `../vault-vuln`, with the four
//! deliberate bugs fixed (each marked `// FIX:`):
//!
//! 1. Init race: `initialize` runs exactly once.
//! 2. `require_auth`: agent for `spend`, admin for `revoke_agent`,
//!    `from` for `deposit`.
//! 3. Spending window only resets once it has actually elapsed.
//! 4. `spend` rejects a revoked agent.
//! Plus instance TTL extension in `initialize` and `spend`.

use soroban_sdk::{contract, contracterror, contractimpl, contracttype, Address, Env};

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum ContractError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    LimitExceeded = 3,
    InsufficientBalance = 4,
    AgentRevoked = 5,
    InvalidAmount = 6,
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Admin,
    Agent,
    Limit,
    WindowLedgers,
    WindowStart,
    SpentInWindow,
    Balance,
    Revoked,
    Initialized,
}

/// FIX (5, TTL): extend instance storage lifetime when it drops below
/// ~1 day of ledgers, out to ~30 days (5s/ledger).
const TTL_THRESHOLD: u32 = 17_280;
const TTL_EXTEND_TO: u32 = 518_400;

#[contract]
pub struct AgentVault;

fn is_initialized(env: &Env) -> bool {
    env.storage()
        .instance()
        .get(&DataKey::Initialized)
        .unwrap_or(false)
}

fn require_initialized(env: &Env) -> Result<(), ContractError> {
    if is_initialized(env) {
        Ok(())
    } else {
        Err(ContractError::NotInitialized)
    }
}

fn get_i128(env: &Env, key: &DataKey) -> i128 {
    env.storage().instance().get(key).unwrap_or(0)
}

fn get_address(env: &Env, key: &DataKey) -> Address {
    env.storage().instance().get(key).expect("not initialized")
}

#[contractimpl]
impl AgentVault {
    /// Set admin/agent/limit/window. Callable exactly once.
    pub fn initialize(
        env: Env,
        admin: Address,
        agent: Address,
        limit: i128,
        window_ledgers: u32,
    ) -> Result<(), ContractError> {
        // FIX (1, init race): refuse to re-initialize. A second call —
        // e.g. an attacker trying to install themselves as admin/agent
        // and raise the limit — fails and changes nothing.
        if is_initialized(&env) {
            return Err(ContractError::AlreadyInitialized);
        }
        if limit <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let storage = env.storage().instance();
        storage.set(&DataKey::Admin, &admin);
        storage.set(&DataKey::Agent, &agent);
        storage.set(&DataKey::Limit, &limit);
        storage.set(&DataKey::WindowLedgers, &window_ledgers);
        storage.set(&DataKey::WindowStart, &env.ledger().sequence());
        storage.set(&DataKey::SpentInWindow, &0i128);
        storage.set(&DataKey::Balance, &0i128);
        storage.set(&DataKey::Revoked, &false);
        storage.set(&DataKey::Initialized, &true);
        // FIX (5, TTL): keep the instance entries alive.
        storage.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(())
    }

    /// Credit the internal balance. Returns the new balance.
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, ContractError> {
        require_initialized(&env)?;
        // FIX (2, missing auth): the credited account must authorize.
        from.require_auth();
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let balance = get_i128(&env, &DataKey::Balance);
        let new_balance = balance
            .checked_add(amount)
            .ok_or(ContractError::InvalidAmount)?;
        env.storage()
            .instance()
            .set(&DataKey::Balance, &new_balance);
        Ok(new_balance)
    }

    /// Agent spends from the vault, capped at `limit` per window of
    /// `window_ledgers` ledgers. Returns the new balance.
    pub fn spend(env: Env, amount: i128) -> Result<i128, ContractError> {
        require_initialized(&env)?;
        // FIX (2, missing auth): only the configured agent can spend.
        get_address(&env, &DataKey::Agent).require_auth();
        // FIX (4, revocation): a revoked agent cannot spend at all.
        let revoked: bool = env
            .storage()
            .instance()
            .get(&DataKey::Revoked)
            .unwrap_or(false);
        if revoked {
            return Err(ContractError::AgentRevoked);
        }
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let storage = env.storage().instance();
        // FIX (3, window reset): reset only once the current window
        // has fully elapsed; spends inside a window accumulate.
        let window_start: u32 = storage.get(&DataKey::WindowStart).unwrap_or(0);
        let window_ledgers: u32 = storage.get(&DataKey::WindowLedgers).unwrap_or(0);
        let now = env.ledger().sequence();
        if now >= window_start.saturating_add(window_ledgers) {
            storage.set(&DataKey::WindowStart, &now);
            storage.set(&DataKey::SpentInWindow, &0i128);
        }

        let limit = get_i128(&env, &DataKey::Limit);
        let spent = get_i128(&env, &DataKey::SpentInWindow);
        let new_spent = spent
            .checked_add(amount)
            .ok_or(ContractError::LimitExceeded)?;
        if new_spent > limit {
            return Err(ContractError::LimitExceeded);
        }
        let balance = get_i128(&env, &DataKey::Balance);
        if amount > balance {
            return Err(ContractError::InsufficientBalance);
        }
        let new_balance = balance - amount;
        storage.set(&DataKey::SpentInWindow, &new_spent);
        storage.set(&DataKey::Balance, &new_balance);
        // FIX (5, TTL): keep the instance entries alive.
        storage.extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
        Ok(new_balance)
    }

    /// Mark the agent as revoked. Admin only.
    pub fn revoke_agent(env: Env) -> Result<(), ContractError> {
        require_initialized(&env)?;
        // FIX (2, missing auth): only the configured admin can revoke.
        get_address(&env, &DataKey::Admin).require_auth();
        env.storage().instance().set(&DataKey::Revoked, &true);
        Ok(())
    }

    pub fn balance(env: Env) -> i128 {
        get_i128(&env, &DataKey::Balance)
    }

    pub fn spent_in_window(env: Env) -> i128 {
        get_i128(&env, &DataKey::SpentInWindow)
    }

    pub fn admin(env: Env) -> Address {
        get_address(&env, &DataKey::Admin)
    }

    pub fn agent(env: Env) -> Address {
        get_address(&env, &DataKey::Agent)
    }

    pub fn is_revoked(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::Revoked)
            .unwrap_or(false)
    }

    pub fn limit(env: Env) -> i128 {
        get_i128(&env, &DataKey::Limit)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _, MockAuth, MockAuthInvoke};
    use soroban_sdk::{vec, IntoVal};

    fn setup(limit: i128, window_ledgers: u32) -> (Env, Address, Address, Address) {
        let env = Env::default();
        let contract_id = env.register(AgentVault, ());
        let client = AgentVaultClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        let agent = Address::generate(&env);
        client.initialize(&admin, &agent, &limit, &window_ledgers);
        (env, contract_id, admin, agent)
    }

    /// Fund the vault authorizing only the deposit itself (no blanket
    /// mock_all_auths), so later unsigned calls stay unsigned.
    fn deposit_exact_auth(env: &Env, contract_id: &Address, from: &Address, amount: i128) -> i128 {
        env.mock_auths(&[MockAuth {
            address: from,
            invoke: &MockAuthInvoke {
                contract: contract_id,
                fn_name: "deposit",
                args: vec![env, from.clone().into_val(env), amount.into_val(env)],
                sub_invokes: &[],
            },
        }]);
        AgentVaultClient::new(env, contract_id).deposit(from, &amount)
    }

    #[test]
    fn happy_path_deposit_and_spend_within_limit() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        env.mock_all_auths();
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(client.deposit(&funder, &500), 500);
        assert_eq!(client.spend(&60), 440);
        assert_eq!(client.spend(&40), 400);
        assert_eq!(client.balance(), 400);
        assert_eq!(client.spent_in_window(), 100);
        assert!(!client.is_revoked());
        assert_eq!(client.limit(), 100);
    }

    #[test]
    fn fix1_second_initialize_is_rejected_and_changes_nothing() {
        let (env, contract_id, admin, agent) = setup(100, 1_000);
        env.mock_all_auths();
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(client.deposit(&funder, &1_000), 1_000);

        // Same takeover attempt that works on vault-vuln.
        let attacker = Address::generate(&env);
        assert_eq!(
            client.try_initialize(&attacker, &attacker, &1_000_000, &1_000),
            Err(Ok(ContractError::AlreadyInitialized))
        );
        assert_eq!(client.admin(), admin);
        assert_eq!(client.agent(), agent);
        assert_eq!(client.limit(), 100);
        assert_eq!(client.balance(), 1_000);
    }

    #[test]
    fn fix2_spend_and_revoke_require_the_right_auth() {
        let (env, contract_id, admin, agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(deposit_exact_auth(&env, &contract_id, &funder, 500), 500);

        // Only the deposit was authorized: unsigned spend/revoke fail.
        assert!(client.try_spend(&100).is_err());
        assert!(client.try_revoke_agent().is_err());
        assert_eq!(client.balance(), 500);
        assert!(!client.is_revoked());

        // The agent's own authorization lets spend through...
        env.mock_auths(&[MockAuth {
            address: &agent,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "spend",
                args: vec![&env, 100i128.into_val(&env)],
                sub_invokes: &[],
            },
        }]);
        assert_eq!(client.spend(&100), 400);

        // ...and the admin's authorization lets revoke through.
        env.mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "revoke_agent",
                args: vec![&env],
                sub_invokes: &[],
            },
        }]);
        client.revoke_agent();
        assert!(client.is_revoked());
    }

    #[test]
    fn fix3_limit_accumulates_inside_window_and_resets_after_it() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        env.mock_all_auths();
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        client.deposit(&funder, &1_000);

        // Window starts at ledger 0 (Env::default). Spends accumulate:
        // the repeat-spend attack from vault-vuln now hits the cap.
        let start = env.ledger().sequence();
        assert_eq!(client.spend(&60), 940);
        assert_eq!(client.try_spend(&60), Err(Ok(ContractError::LimitExceeded)));
        assert_eq!(client.spend(&40), 900);
        assert_eq!(client.spent_in_window(), 100);
        assert_eq!(client.try_spend(&1), Err(Ok(ContractError::LimitExceeded)));

        // One ledger before the window ends: still capped.
        env.ledger().set_sequence_number(start + 999);
        assert_eq!(client.try_spend(&1), Err(Ok(ContractError::LimitExceeded)));

        // Window elapsed: a fresh window opens and spending works again.
        env.ledger().set_sequence_number(start + 1_000);
        assert_eq!(client.spend(&100), 800);
        assert_eq!(client.spent_in_window(), 100);
    }

    #[test]
    fn fix4_revoked_agent_cannot_spend() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        env.mock_all_auths();
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        client.deposit(&funder, &500);
        assert_eq!(client.spend(&10), 490);
        client.revoke_agent();
        assert!(client.is_revoked());
        assert_eq!(client.try_spend(&10), Err(Ok(ContractError::AgentRevoked)));
        assert_eq!(client.balance(), 490);
    }

    #[test]
    fn sanity_amount_and_balance_checks() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        env.mock_all_auths();
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(
            client.try_deposit(&funder, &0),
            Err(Ok(ContractError::InvalidAmount))
        );
        assert_eq!(
            client.try_deposit(&funder, &-5),
            Err(Ok(ContractError::InvalidAmount))
        );
        assert_eq!(client.try_spend(&0), Err(Ok(ContractError::InvalidAmount)));
        client.deposit(&funder, &50);
        assert_eq!(
            client.try_spend(&100),
            Err(Ok(ContractError::InsufficientBalance))
        );
    }

    #[test]
    fn uninitialized_calls_are_rejected() {
        let env = Env::default();
        env.mock_all_auths();
        let contract_id = env.register(AgentVault, ());
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(
            client.try_deposit(&funder, &10),
            Err(Ok(ContractError::NotInitialized))
        );
        assert_eq!(
            client.try_spend(&10),
            Err(Ok(ContractError::NotInitialized))
        );
        assert_eq!(
            client.try_revoke_agent(),
            Err(Ok(ContractError::NotInitialized))
        );
    }
}
