#!/usr/bin/env python3
"""Deploy Soroban Siege demo vaults to Stellar TESTNET and exercise them.

Uses a throwaway testnet identity created by stellar-cli
(~/.config/stellar/identity/siege-deployer.toml). The secret is read from
that file and never printed. Testnet only.
"""
import hashlib
import json
import pathlib
import re
import sys

from stellar_sdk import Keypair, Network, SorobanServer, StrKey, TransactionBuilder, scval
from stellar_sdk import xdr as stellar_xdr
from stellar_sdk.address import Address
from stellar_sdk.exceptions import PrepareTransactionException

RPC = "https://soroban-testnet.stellar.org"
ROOT = pathlib.Path(__file__).resolve().parent.parent
WASM = {
    "vault-vuln": ROOT / "target/wasm32v1-none/release/vault_vuln.wasm",
    "vault-fixed": ROOT / "target/wasm32v1-none/release/vault_fixed.wasm",
}


def load_keypair() -> Keypair:
    identity = pathlib.Path.home() / ".config/stellar/identity/siege-deployer.toml"
    text = identity.read_text()
    m = re.search(r'seed_phrase\s*=\s*"([^"]+)"', text)
    if m:
        return Keypair.from_mnemonic_phrase(m.group(1))
    m = re.search(r'"(S[A-Z2-7]{55})"', text)
    if not m:
        sys.exit("could not find secret in siege-deployer identity file")
    return Keypair.from_secret(m.group(1))


def submit(server, kp, build_fn, label):
    account = server.load_account(kp.public_key)
    tx = build_fn(
        TransactionBuilder(account, Network.TESTNET_NETWORK_PASSPHRASE, base_fee=100)
    ).set_timeout(300).build()
    try:
        tx = server.prepare_transaction(tx)
    except PrepareTransactionException as e:
        sys.exit(f"{label}: prepare failed: {e}")
    tx.sign(kp)
    resp = server.send_transaction(tx)
    if resp.status.value == "ERROR":
        sys.exit(f"{label}: send error {resp.error_result_xdr}")
    result = server.poll_transaction(resp.hash, max_attempts=30)
    if result.status.value != "SUCCESS":
        sys.exit(f"{label}: tx {resp.hash} status {result.status}")
    print(f"{label}: tx {resp.hash}")
    return resp.hash, result


def derive_contract_id(deployer: str, salt: bytes) -> str:
    network_id = stellar_xdr.Hash(
        Network(Network.TESTNET_NETWORK_PASSPHRASE).network_id()
    )
    preimage = stellar_xdr.HashIDPreimage(
        stellar_xdr.EnvelopeType.ENVELOPE_TYPE_CONTRACT_ID,
        contract_id=stellar_xdr.HashIDPreimageContractID(
            network_id=network_id,
            contract_id_preimage=stellar_xdr.ContractIDPreimage(
                stellar_xdr.ContractIDPreimageType.CONTRACT_ID_PREIMAGE_FROM_ADDRESS,
                from_address=stellar_xdr.ContractIDPreimageFromAddress(
                    address=Address(deployer).to_xdr_sc_address(),
                    salt=stellar_xdr.Uint256(salt),
                ),
            ),
        ),
    )
    return StrKey.encode_contract(hashlib.sha256(preimage.to_xdr_bytes()).digest())


def main():
    kp = load_keypair()
    server = SorobanServer(RPC)
    print("deployer:", kp.public_key)
    print("health:", server.get_health().status)
    record = {"network": "testnet", "deployer": kp.public_key, "contracts": {}}

    for name, wasm_path in WASM.items():
        wasm = wasm_path.read_bytes()
        wasm_hash = hashlib.sha256(wasm).digest()
        print(f"\n{name}: {len(wasm)} bytes sha256={wasm_hash.hex()}")
        upload_tx, _ = submit(
            server, kp,
            lambda b, w=wasm: b.append_upload_contract_wasm_op(w),
            f"{name} upload",
        )
        salt = hashlib.sha256(name.encode()).digest()
        try:
            create_tx, result = submit(
                server, kp,
                lambda b, h=wasm_hash, s=salt: b.append_create_contract_op(
                    wasm_id=h, address=kp.public_key, salt=s
                ),
                f"{name} create",
            )
        except SystemExit:
            # Deterministic salt: contract may already exist from a prior run.
            create_tx = "already-existed"
            print(f"{name} create skipped (already exists)")
        contract_id = derive_contract_id(kp.public_key, salt)
        print(f"{name} contract id: {contract_id}")

        admin = kp.public_key
        agent = kp.public_key  # demo: same testnet account plays both roles
        try:
            init_tx, _ = submit(
                server, kp,
                lambda b, cid=contract_id: b.append_invoke_contract_function_op(
                    contract_id=cid,
                    function_name="initialize",
                    parameters=[
                        scval.to_address(admin),
                        scval.to_address(agent),
                        scval.to_int128(100),
                        scval.to_uint32(10),
                    ],
                ),
                f"{name} initialize",
            )
        except SystemExit:
            init_tx = "already-initialized"
            print(f"{name} initialize skipped (already initialized)")
        deposit_tx, _ = submit(
            server, kp,
            lambda b, cid=contract_id: b.append_invoke_contract_function_op(
                contract_id=cid,
                function_name="deposit",
                parameters=[scval.to_address(admin), scval.to_int128(1000)],
            ),
            f"{name} deposit",
        )
        spend_tx, spend_result = submit(
            server, kp,
            lambda b, cid=contract_id: b.append_invoke_contract_function_op(
                contract_id=cid,
                function_name="spend",
                parameters=[scval.to_int128(40)],
            ),
            f"{name} spend",
        )
        print(f"{name} spend tx confirmed")
        record["contracts"][name] = {
            "contract_id": contract_id,
            "wasm_sha256": wasm_hash.hex(),
            "upload_tx": upload_tx,
            "create_tx": create_tx,
            "initialize_tx": init_tx,
            "deposit_tx": deposit_tx,
            "spend_tx": spend_tx,
        }

    out = ROOT / "docs" / "testnet.json"
    out.write_text(json.dumps(record, indent=2) + "\n")
    print("\nwrote", out)


if __name__ == "__main__":
    main()
