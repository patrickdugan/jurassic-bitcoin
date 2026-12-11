"""Check upstream OTS derivation domains and shared identity under sk_prf changes."""
from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest

from wallet import (SHRINCSBackend, SQLiteLedger, Wallet, example_intent,
                    load_reference, make_fixture_key)


class DomainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upstream = Path(os.environ.get(
            "UTXO_HBS_SHRINCS_UPSTREAM",
            str(Path(__file__).resolve().parents[3] / "shrincs-upstream")))
        cls.s = load_reference(cls.upstream)

    def test_shape_is_in_secret_derivation_domain(self):
        s = self.s
        sk_seed, pk_seed = bytes(range(16)), bytes(range(32, 48))
        values = [s.PRF(pk_seed, sk_seed, s.WotsCPrf(254, 1, shape, 1, 0))
                  for shape in (s.FXMSS_SHAPE_BALANCED, s.FXMSS_SHAPE_UNBALANCED)]
        self.assertNotEqual(values[0], values[1])

    def test_depth_separates_same_coordinate_ots_keys(self):
        s = self.s
        sk_seed, pk_seed = bytes(range(16)), bytes(range(32, 48))
        first_secrets = [s.PRF(pk_seed, sk_seed,
                              s.WotsCPrf(254, 1, s.FXMSS_SHAPE_UNBALANCED, d, 0))
                         for d in (2, 3)]
        public_keys = [s.wots_c_pubkey_gen(sk_seed, pk_seed, 254, 1,
                                          s.FXMSS_SHAPE_UNBALANCED, d)
                       for d in (2, 3)]
        self.assertNotEqual(first_secrets[0], first_secrets[1])
        self.assertNotEqual(public_keys[0], public_keys[1])

    def test_sk_prf_variant_keeps_one_shared_key_budget(self):
        key = make_fixture_key(self.upstream, "domain-key", depth=2)
        changed_prf = bytes(value ^ 1 for value in key.secret_key[16:32])
        alternate = replace(key, secret_key=key.secret_key[:16] + changed_prf + key.secret_key[32:])
        self.assertEqual(self.s.shrincs_pubkey_from_seckey(alternate.secret_key), key.public_key)
        self.assertEqual(alternate.key_id, key.key_id)
        with tempfile.TemporaryDirectory(prefix="utxo-hbs-domain-") as directory:
            ledger = SQLiteLedger(Path(directory) / "state.sqlite")
            a = Wallet(SHRINCSBackend(self.upstream, key), ledger).sign_intent(example_intent(0))
            b = Wallet(SHRINCSBackend(self.upstream, alternate), ledger).sign_intent(example_intent(1))
            self.assertEqual((a.counter, b.counter), (0, 1))
            self.assertEqual(ledger.state(key.key_id)["next_counter"], 2)
            verifier = SHRINCSBackend(self.upstream, key)
            self.assertTrue(verifier.verify(a.digest, a.signature))
            self.assertTrue(verifier.verify(b.digest, b.signature))


if __name__ == "__main__":
    unittest.main()
