#![no_std]

//! AgentVault (VULNERABLE demo version) — Soroban Siege.
//!
//! DEMO ONLY: this is internal accounting. `deposit`/`spend` only move
//! numbers in instance storage; no external token (SAC/SEP-41) is
//! transferred. The point of this crate is to contain four deliberate,
//! classic Soroban bugs so a fuzzer / test suite can prove them against
//! the fixed twin in `../vault-fixed`:
//!
//! 1. Init race: `initialize` can be called again at any time.
//! 2. Missing `require_auth` on `spend` / `revoke_agent` / `deposit`.
//! 3. Spending window resets on every accepted `spend`.
//! 4. `spend` ignores the `Revoked` flag.
//! Plus: no TTL extension anywhere.
//!
//! DO NOT deploy this version with real funds. Testnet demo only.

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

#[contractimpl]
impl AgentVault {
    /// Set admin/agent/limit/window.
    ///
    /// VULN (1, init race): there is NO `AlreadyInitialized` check, so
    /// anyone can call this again at any time and replace admin, agent
    /// and limit with their own values. `Balance` is deliberately left
    /// untouched (the usual shape of this bug: config fields are
    /// overwritten, the funded balance stays), so an attacker who
    /// re-initializes with themselves as `agent` inherits a funded
    /// vault and can drain it through `spend`.
    pub fn initialize(
        env: Env,
        admin: Address,
        agent: Address,
        limit: i128,
        window_ledgers: u32,
    ) -> Result<(), ContractError> {
        if limit <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let storage = env.storage().instance();
        // VULN: no check of DataKey::Initialized before overwriting.
        storage.set(&DataKey::Admin, &admin);
        storage.set(&DataKey::Agent, &agent);
        storage.set(&DataKey::Limit, &limit);
        storage.set(&DataKey::WindowLedgers, &window_ledgers);
        storage.set(&DataKey::WindowStart, &env.ledger().sequence());
        storage.set(&DataKey::SpentInWindow, &0i128);
        // VULN: re-initializing also clears a previous revocation.
        storage.set(&DataKey::Revoked, &false);
        if !is_initialized(&env) {
            storage.set(&DataKey::Balance, &0i128);
        }
        storage.set(&DataKey::Initialized, &true);
        // VULN (5, TTL): no extend_ttl — instance entries can expire.
        Ok(())
    }

    /// Credit the internal balance. Returns the new balance.
    ///
    /// VULN (2, missing auth): `from.require_auth()` is never called,
    /// so anyone can credit the vault in anyone's name. (Internal
    /// accounting only — no real token moves; see crate docs.)
    pub fn deposit(env: Env, from: Address, amount: i128) -> Result<i128, ContractError> {
        require_initialized(&env)?;
        // VULN: missing `from.require_auth()`.
        let _ = from;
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

    /// Agent spends from the vault, supposedly capped at `limit` per
    /// window of `window_ledgers` ledgers. Returns the new balance.
    pub fn spend(env: Env, amount: i128) -> Result<i128, ContractError> {
        require_initialized(&env)?;
        // VULN (2, missing auth): no `agent.require_auth()` — literally
        // anyone can call spend, no signature needed.
        // VULN (4, revocation ignored): DataKey::Revoked is never read
        // here, so a revoked agent (or anyone) keeps spending.
        if amount <= 0 {
            return Err(ContractError::InvalidAmount);
        }
        let storage = env.storage().instance();
        // VULN (3, window reset): the window is reset on EVERY spend,
        // unconditionally. The limit therefore applies per transaction,
        // not per window: spend `limit`, spend `limit` again in the
        // same ledger/window, repeat until the vault is empty.
        storage.set(&DataKey::WindowStart, &env.ledger().sequence());
        storage.set(&DataKey::SpentInWindow, &0i128);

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
        // VULN (5, TTL): no extend_ttl.
        Ok(new_balance)
    }

    /// Mark the agent as revoked.
    ///
    /// VULN (2, missing auth): no `admin.require_auth()` — anyone can
    /// revoke (griefing). And per bug (4) it does not even stop
    /// `spend`, so the flag is purely cosmetic in this version.
    pub fn revoke_agent(env: Env) -> Result<(), ContractError> {
        require_initialized(&env)?;
        // VULN: missing `admin.require_auth()`.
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
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("not initialized")
    }

    pub fn agent(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Agent)
            .expect("not initialized")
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
    use soroban_sdk::testutils::Address as _;

    // NOTE: no mock_all_auths anywhere in this module. Every call below
    // succeeds with zero signatures, which is itself bug (2).

    fn setup(limit: i128, window_ledgers: u32) -> (Env, Address, Address, Address) {
        let env = Env::default();
        let contract_id = env.register(AgentVault, ());
        let client = AgentVaultClient::new(&env, &contract_id);
        let admin = Address::generate(&env);
        let agent = Address::generate(&env);
        client.initialize(&admin, &agent, &limit, &window_ledgers);
        (env, contract_id, admin, agent)
    }

    #[test]
    fn vuln1_reinitialize_takeover_drains_funded_vault() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(client.deposit(&funder, &1_000), 1_000);

        // Attacker re-initializes: becomes admin+agent, raises the limit.
        let attacker = Address::generate(&env);
        client.initialize(&attacker, &attacker, &1_000_000, &1_000);
        assert_eq!(client.admin(), attacker);
        assert_eq!(client.agent(), attacker);
        assert_eq!(client.limit(), 1_000_000);
        // Balance survived the takeover, and the attacker drains it all
        // in one spend, far above the original limit of 100.
        assert_eq!(client.balance(), 1_000);
        assert_eq!(client.spend(&1_000), 0);
    }

    #[test]
    fn vuln2_spend_and_revoke_need_no_auth() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        // No auths mocked at all: deposit, spend and revoke all succeed
        // unsigned, i.e. callable by anyone.
        assert_eq!(client.deposit(&funder, &500), 500);
        assert_eq!(client.spend(&100), 400);
        client.revoke_agent();
        assert!(client.is_revoked());
    }

    #[test]
    fn vuln3_window_resets_every_spend_limit_is_per_tx() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        client.deposit(&funder, &1_000);

        // Same ledger, same window: limit=100 can be spent over and over.
        assert_eq!(client.spend(&100), 900);
        assert_eq!(client.spend(&100), 800);
        assert_eq!(client.spend(&100), 700);
        // spent_in_window never accumulates past a single transaction.
        assert_eq!(client.spent_in_window(), 100);
        // Only a single transaction above the limit is rejected.
        assert_eq!(
            client.try_spend(&101),
            Err(Ok(ContractError::LimitExceeded))
        );
    }

    #[test]
    fn vuln4_revoked_agent_can_still_spend() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        client.deposit(&funder, &500);
        client.revoke_agent();
        assert!(client.is_revoked());
        // Revocation is ignored by spend.
        assert_eq!(client.spend(&100), 400);
    }

    #[test]
    fn sanity_amount_and_balance_checks_exist() {
        let (env, contract_id, _admin, _agent) = setup(100, 1_000);
        let client = AgentVaultClient::new(&env, &contract_id);
        let funder = Address::generate(&env);
        assert_eq!(
            client.try_deposit(&funder, &0),
            Err(Ok(ContractError::InvalidAmount))
        );
        assert_eq!(client.try_spend(&0), Err(Ok(ContractError::InvalidAmount)));
        client.deposit(&funder, &50);
        assert_eq!(
            client.try_spend(&100),
            Err(Ok(ContractError::InsufficientBalance))
        );
    }
}
