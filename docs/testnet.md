# Testnet deployment

Deployed 2026-12-18 to Stellar **testnet** with `scripts/deploy_testnet.py`
(stellar-cli's RPC client could not connect from the build environment, so
deployment used the Python stellar-sdk against the same testnet RPC).
Deployer (throwaway testnet account): `GAIHJBRIRLM5P4HF2B22WDX5CFOGTP23RJRYFU2XC6RI2FAJPACAXXPT`

| Contract | Contract ID | Create tx |
|---|---|---|
| vault-vuln | `CA6SRP7QIEWXJDHJNWATEMXHFD5W2IB5R3GRSF3GJHPILDQDZ2TSRA45` | `5dc6e716828943e33d8a4961368b64884025cc36dc2a89b7bb5b16d0e3ab00d0` |
| vault-fixed | `CAIONUIVOQBIP2234PMS5GBPEWVSN2N5DRBM4H24KDGQ2N4SP7PZNWLD` | `1788e04f9eefca66d8efb72040b91e6eb3fb9167db86b6126ee1505629f1dbf0` |

Both were initialized (limit 100, window 10 ledgers), funded with an
internal deposit of 1000, and exercised with a spend of 40. Full tx hashes
(upload/create/initialize/deposit/spend) and WASM sha256 are in
`docs/testnet.json`. Verify on any Stellar testnet explorer by contract ID.

Note: the demo vault uses internal accounting, not a real token, and the
same testnet account plays admin and agent in the on-chain exercise. The
adversarial multi-actor campaigns run locally in the Soroban test host
(`./scripts/demo.sh`).
