"""End-to-end Interbank Wire Transfer Demo using PQC Banking Vault.

Demonstrates:
1. Hybrid NIST Level 5 Identity Generation (X25519 + ML-KEM-1024 + Ed25519 + PQC Sig)
2. Sealing an ISO 20022 interbank settlement instruction (Encrypt-then-Sign)
3. JSON wire transport, Verify-then-Decapsulate, and decryption
4. Live attack simulations: MITM tampering, replay attack, and key rotation/revocation
"""

from __future__ import annotations

import json
import warnings

from pqc_banking import (
    AuthenticationError,
    BankingPQCVault,
    KeyManagementError,
    KeyRing,
    PQCEnvelope,
    ReplayAttackError,
    SecurityProfile,
    VaultPolicy,
)


def main() -> None:
    print("=" * 72)
    print("  PQC BANKING VAULT — INTERBANK HYBRID POST-QUANTUM WIRE TRANSFER DEMO")
    print("=" * 72)

    # Suppress fallback warning in demo output (printed explicitly below)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        vault = BankingPQCVault(
            VaultPolicy(
                profile=SecurityProfile.BANKING_HIGH_NIST_L5,
                require_native_backend=False,
            )
        )

    print(f"\n[1] Vault Initialized")
    print(f"    Profile      : {vault.policy.profile.value} (NIST Level {vault.suite.nist_level})")
    print(f"    Suite ID     : {vault.suite.suite_id}")
    print(f"    KEMs         : {vault.backends.classical_kem.algorithm} + {vault.backends.pqc_kem.algorithm}")
    print(f"    Signatures   : {vault.backends.classical_sig.algorithm} + {vault.backends.pqc_sig.algorithm}")
    print(f"    AEAD Cascade : {vault.backends.aead_primary.algorithm} -> {vault.backends.aead_secondary.algorithm}")
    print(f"    Native Mode  : {vault.is_native_production_mode}")

    # Generate identities for Originating Bank (Bank A) and Receiving Bank (Bank B)
    bank_a = vault.generate_identity("OriginatingBank-IN")
    bank_b = vault.generate_identity("ReceivingBank-SG")
    bank_b_ring = KeyRing()
    bank_b_ring.register(bank_b, set_active=True)

    sizes = bank_b.public_bundle().size_report()
    print(f"\n[2] Identities Generated (Production Capacity Metrics)")
    print(f"    Sender Key ID    : {bank_a.key_id}")
    print(f"    Recipient Key ID : {bank_b.key_id}")
    print(f"    X25519 PK        : {sizes['kem_classical_pk_bytes']} bytes")
    print(f"    ML-KEM-1024 PK   : {sizes['kem_pqc_pk_bytes']} bytes (FIPS 203 exact)")
    print(f"    Total Public Key : {sizes['total_public_key_bytes']} bytes")

    # Prepare ISO 20022 settlement payload
    wire_transfer = {
        "msg_type": "pacs.008.001.10",
        "uetr": "97ed4827-7b6f-4491-a06f-b548d5a7512d",
        "debtor_bic": "ORGBINBBXXX",
        "creditor_bic": "RCVBSGSGXXX",
        "currency": "INR",
        "amount": "250000000.00",
        "settlement_date": "2026-12-05",
        "remittance_info": "Treasury Liquidity Settlement Q4",
    }
    plaintext = json.dumps(wire_transfer, indent=2).encode("utf-8")

    # Seal transaction
    envelope = vault.seal_transaction(
        plaintext=plaintext,
        sender=bank_a,
        recipient=bank_b.public_bundle(),
        transaction_meta={"uetr": wire_transfer["uetr"], "channel": "RTGS-INTERBANK"},
    )
    wire_json = envelope.to_json()
    print(f"\n[3] Wire Transfer Sealed (Encrypt-then-Sign)")
    print(f"    Message ID       : {envelope.message_id}")
    print(f"    ML-KEM CT Size   : {len(envelope.ct_pqc)} bytes (FIPS 203 exact)")
    print(f"    Wire Envelope    : {len(wire_json)} bytes (JSON transport)")

    # Receive, parse, verify BOTH signatures, decapsulate, and decrypt
    received = PQCEnvelope.from_json(wire_json)
    decrypted = vault.open_transaction(
        envelope=received,
        recipient=bank_b_ring,
        expected_sender=bank_a.public_bundle(),
    )
    assert decrypted == plaintext
    print(f"\n[4] Wire Transfer Verified & Decrypted Successfully!")
    print(f"    Decrypted UETR   : {json.loads(decrypted)['uetr']}")
    print(f"    Amount Verified  : INR {json.loads(decrypted)['amount']}")

    # Live Security Attack Simulations
    print(f"\n[5] Running Live Attack Simulations...")

    # Attack A: Replay Attack
    try:
        vault.open_transaction(
            envelope=received,
            recipient=bank_b_ring,
            expected_sender=bank_a.public_bundle(),
        )
        raise AssertionError("Replay attack should have been blocked!")
    except ReplayAttackError as exc:
        print(f"    [BLOCKED] Replay Attack       -> {exc}")

    # Attack B: MITM Tampering on AAD / Metadata
    tampered_dict = json.loads(wire_json)
    tampered_dict["transaction_meta"]["channel"] = "HIJACKED-CHANNEL"
    tampered_env = PQCEnvelope.from_json(json.dumps(tampered_dict))
    try:
        vault.open_transaction(
            envelope=tampered_env,
            recipient=bank_b_ring,
            expected_sender=bank_a.public_bundle(),
        )
        raise AssertionError("MITM tampering should have been blocked!")
    except AuthenticationError as exc:
        print(f"    [BLOCKED] MITM AAD Tampering  -> {exc}")

    # Attack C: Key Rotation & Revocation
    bank_b_v2 = vault.generate_identity("ReceivingBank-SG")
    bank_b_ring.register(bank_b_v2, set_active=True)
    bank_b_ring.revoke(bank_b.key_id)
    fresh_env_old_key = vault.seal_transaction(
        plaintext=b"Late message to revoked key",
        sender=bank_a,
        recipient=bank_b.public_bundle(),
    )
    try:
        vault.open_transaction(
            envelope=fresh_env_old_key,
            recipient=bank_b_ring,
            expected_sender=bank_a.public_bundle(),
        )
        raise AssertionError("Revoked key should have been rejected!")
    except KeyManagementError as exc:
        print(f"    [BLOCKED] Revoked Key Access  -> {exc}")

    print("\n" + "=" * 72)
    print("  ALL CRYPTOGRAPHIC OPERATIONS & ATTACK DEFENSES VERIFIED")
    print("=" * 72)


if __name__ == "__main__":
    main()
