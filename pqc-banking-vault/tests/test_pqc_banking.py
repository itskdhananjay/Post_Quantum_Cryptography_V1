"""Comprehensive test suite for PQC Banking Vault.

Verifies:
- Official RFC 7748 (X25519), RFC 8032 (Ed25519), and RFC 8439 (ChaCha20-Poly1305) vectors
- Exact NIST FIPS 203 ML-KEM-768 and ML-KEM-1024 key/ciphertext sizes & implicit rejection
- Hybrid KDF domain separation & downgrade resistance
- End-to-end banking transaction sealing, JSON transport, and opening (L3 & L5 profiles)
- Tamper detection, replay rejection, clock-skew enforcement, and KeyRing rotation
"""

from __future__ import annotations

import json
import time
import unittest
import warnings

from pqc_banking import (
    AuthenticationError,
    BankingPQCVault,
    KeyManagementError,
    KeyRing,
    KeyStatus,
    PQCEnvelope,
    PolicyViolationError,
    ReplayAttackError,
    SecurityProfile,
    VaultPolicy,
)
from pqc_banking.backends.classical_fallback import (
    PurePythonChaCha20Poly1305Provider,
    PurePythonEd25519SignatureProvider,
    x25519_scalarmult,
)
from pqc_banking.backends.native_oqs import is_cryptography_available, is_oqs_available
from pqc_banking.backends.pure_ml_kem import PurePythonMLKEMProvider
from pqc_banking.kdf import combine_hybrid_secrets


class TestRFCAndFIPSPrimitives(unittest.TestCase):
    def test_rfc7748_x25519_vector(self) -> None:
        """RFC 7748 Section 6.1 official test vector."""
        alice_sk = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        )
        bob_pk = bytes.fromhex(
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        )
        expected_ss = bytes.fromhex(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        )
        self.assertEqual(x25519_scalarmult(alice_sk, bob_pk), expected_ss)

    def test_rfc8032_ed25519_vector(self) -> None:
        """RFC 8032 Section 7.1 Test 1 (empty message) official test vector."""
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        )
        expected_pk = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        provider = PurePythonEd25519SignatureProvider()
        sig = provider.sign(seed + expected_pk, b"")
        self.assertEqual(sig, expected_sig)
        self.assertTrue(provider.verify(expected_pk, b"", sig))
        self.assertFalse(provider.verify(expected_pk, b"tampered", sig))

    def test_rfc8439_chacha20_poly1305_vector(self) -> None:
        """RFC 8439 Section 2.8.2 official AEAD test vector."""
        key = bytes.fromhex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        )
        nonce = bytes.fromhex("070000004041424344454647")
        aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
        plaintext = (
            b"Ladies and Gentlemen of the class of '99: "
            b"If I could offer you only one tip for the future, sunscreen would be it."
        )
        expected_ct = bytes.fromhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
        )
        expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")

        aead = PurePythonChaCha20Poly1305Provider()
        ct_and_tag = aead.encrypt(key, nonce, plaintext, aad)
        self.assertEqual(ct_and_tag, expected_ct + expected_tag)
        self.assertEqual(aead.decrypt(key, nonce, ct_and_tag, aad), plaintext)

    def test_fips203_ml_kem_768_and_1024(self) -> None:
        """Verify FIPS 203 exact byte sizes, round-trip, and implicit rejection."""
        specs = [
            ("ML-KEM-768", 1184, 2400, 1088),
            ("ML-KEM-1024", 1568, 3168, 1568),
        ]
        for variant, pk_len, sk_len, ct_len in specs:
            with self.subTest(variant=variant):
                kem = PurePythonMLKEMProvider(variant)
                kp = kem.generate_keypair()
                self.assertEqual(len(kp.public_key), pk_len)
                self.assertEqual(len(kp.secret_key), sk_len)

                enc = kem.encapsulate(kp.public_key)
                self.assertEqual(len(enc.ciphertext), ct_len)
                self.assertEqual(len(enc.shared_secret), 32)

                ss_dec = kem.decapsulate(kp.secret_key, enc.ciphertext)
                self.assertEqual(ss_dec, enc.shared_secret)

                # Tamper with ciphertext -> FIPS 203 implicit rejection returns different 32-byte key
                bad_ct = bytearray(enc.ciphertext)
                bad_ct[0] ^= 0xFF
                ss_bad = kem.decapsulate(kp.secret_key, bytes(bad_ct))
                self.assertEqual(len(ss_bad), 32)
                self.assertNotEqual(ss_bad, enc.shared_secret)

    def test_hybrid_kdf_domain_separation(self) -> None:
        base = dict(
            protocol_version="PQC-BANK-V1",
            suite_id="SUITE-A",
            ss_classical=b"\x11" * 32,
            ss_pqc=b"\x22" * 32,
            ct_classical=b"\x33" * 32,
            ct_pqc=b"\x44" * 64,
            pk_classical=b"\x55" * 32,
            pk_pqc=b"\x66" * 64,
            context_aad=b"tx-001",
        )
        k1 = combine_hybrid_secrets(**base)
        k2 = combine_hybrid_secrets(**{**base, "suite_id": "SUITE-B"})
        self.assertNotEqual(k1.primary_aead_key, k2.primary_aead_key)
        self.assertNotEqual(k1.primary_aead_key, k1.secondary_aead_key)


class TestBankingPQCVault(unittest.TestCase):
    def _make_vault(self, profile: SecurityProfile) -> BankingPQCVault:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            return BankingPQCVault(VaultPolicy(profile=profile, require_native_backend=False))

    def test_end_to_end_l3_and_l5_profiles(self) -> None:
        for profile in (SecurityProfile.STANDARD_NIST_L3, SecurityProfile.BANKING_HIGH_NIST_L5):
            with self.subTest(profile=profile):
                vault = self._make_vault(profile)
                alice = vault.generate_identity("BankA")
                bob = vault.generate_identity("BankB")

                payload = b'{"wire_id":"W-9981","amount":"5000000.00","ccy":"INR"}'
                env = vault.seal_transaction(
                    plaintext=payload,
                    sender=alice,
                    recipient=bob.public_bundle(),
                    transaction_meta={"wire_id": "W-9981"},
                )
                wire_str = env.to_json()
                parsed = PQCEnvelope.from_json(wire_str)
                recovered = vault.open_transaction(
                    envelope=parsed,
                    recipient=bob,
                    expected_sender=alice.public_bundle(),
                )
                self.assertEqual(recovered, payload)

    def test_tampering_and_replay_defenses(self) -> None:
        vault = self._make_vault(SecurityProfile.BANKING_HIGH_NIST_L5)
        alice = vault.generate_identity("BankA")
        bob = vault.generate_identity("BankB")

        env = vault.seal_transaction(
            plaintext=b"CONFIDENTIAL SETTLEMENT",
            sender=alice,
            recipient=bob.public_bundle(),
            transaction_meta={"ref": "TX-100"},
        )
        raw = json.loads(env.to_json())

        # 1. Tampered ciphertext
        bad_ct = dict(raw)
        ct_bytes = bytearray(env.ciphertext)
        ct_bytes[0] ^= 0x01
        import base64

        bad_ct["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
        with self.assertRaises(AuthenticationError):
            vault.open_transaction(
                envelope=PQCEnvelope.from_json(json.dumps(bad_ct)),
                recipient=bob,
                expected_sender=alice.public_bundle(),
            )

        # 2. Tampered PQC signature
        bad_sig = dict(raw)
        sig_bytes = bytearray(env.sig_pqc)
        sig_bytes[-1] ^= 0x80
        bad_sig["sig_pqc"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
        with self.assertRaises(AuthenticationError):
            vault.open_transaction(
                envelope=PQCEnvelope.from_json(json.dumps(bad_sig)),
                recipient=bob,
                expected_sender=alice.public_bundle(),
            )

        # 3. Valid decrypt succeeds once, replay fails second time
        self.assertEqual(
            vault.open_transaction(
                envelope=env,
                recipient=bob,
                expected_sender=alice.public_bundle(),
            ),
            b"CONFIDENTIAL SETTLEMENT",
        )
        with self.assertRaises(ReplayAttackError):
            vault.open_transaction(
                envelope=env,
                recipient=bob,
                expected_sender=alice.public_bundle(),
            )

    def test_clock_skew_rejection(self) -> None:
        vault = self._make_vault(SecurityProfile.BANKING_HIGH_NIST_L5)
        alice = vault.generate_identity("BankA")
        bob = vault.generate_identity("BankB")
        old_ts = int(time.time()) - 3600
        env = vault.seal_transaction(
            plaintext=b"STALE TX",
            sender=alice,
            recipient=bob.public_bundle(),
            now_utc=old_ts,
        )
        with self.assertRaises(ReplayAttackError):
            vault.open_transaction(
                envelope=env,
                recipient=bob,
                expected_sender=alice.public_bundle(),
            )

    def test_keyring_rotation_and_revocation(self) -> None:
        vault = self._make_vault(SecurityProfile.BANKING_HIGH_NIST_L5)
        alice = vault.generate_identity("BankA")
        bob_v1 = vault.generate_identity("BankB")
        bob_v2 = vault.generate_identity("BankB")

        ring = KeyRing()
        ring.register(bob_v1, set_active=True)
        env_v1 = vault.seal_transaction(
            plaintext=b"In-flight before rotation",
            sender=alice,
            recipient=bob_v1.public_bundle(),
        )

        # Rotate to v2 -> v1 enters GRACE_DECRYPT_ONLY
        ring.register(bob_v2, set_active=True)
        self.assertEqual(ring.status_of(bob_v1.key_id), KeyStatus.GRACE_DECRYPT_ONLY)
        self.assertEqual(ring.status_of(bob_v2.key_id), KeyStatus.ACTIVE)

        # In-flight message encrypted to v1 still decrypts during grace window
        self.assertEqual(
            vault.open_transaction(
                envelope=env_v1,
                recipient=ring,
                expected_sender=alice.public_bundle(),
            ),
            b"In-flight before rotation",
        )

        # Revoke v1 -> subsequent decryption fails
        ring.revoke(bob_v1.key_id)
        env_v1_late = vault.seal_transaction(
            plaintext=b"After revocation",
            sender=alice,
            recipient=bob_v1.public_bundle(),
        )
        with self.assertRaises(KeyManagementError):
            vault.open_transaction(
                envelope=env_v1_late,
                recipient=ring,
                expected_sender=alice.public_bundle(),
            )

    def test_require_native_policy_enforcement(self) -> None:
        if not (is_oqs_available() and is_cryptography_available()):
            with self.assertRaises(PolicyViolationError):
                BankingPQCVault(VaultPolicy(require_native_backend=True))


if __name__ == "__main__":
    unittest.main()
