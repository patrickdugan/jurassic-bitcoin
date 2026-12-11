import unittest
from espresso_bridge import canonical_hash_hex, leaf_reservation_id, reservation_payload


class BridgeEncodingTests(unittest.TestCase):
    def test_hash_identity_requires_exact_canonical_hex(self):
        self.assertEqual(canonical_hash_hex("ab" * 32), bytes.fromhex("ab" * 32))
        for value in ("AB" * 32, "aa" * 31 + "  ", "gg" * 32, "aa" * 31, None):
            with self.assertRaises(ValueError):
                canonical_hash_hex(value)

    def test_slot_identity_depends_on_key_and_leaf(self):
        self.assertNotEqual(leaf_reservation_id("aa" * 32, 0), leaf_reservation_id("aa" * 32, 1))
        self.assertNotEqual(leaf_reservation_id("aa" * 32, 0), leaf_reservation_id("bb" * 32, 0))
        for counter in (-1, True, 2**64):
            with self.assertRaises(ValueError):
                leaf_reservation_id("aa" * 32, counter)

    def test_digest_and_device_change_payload_with_stable_slot_id(self):
        original = reservation_payload("aa" * 32, 0, b"x" * 32, "bb" * 32)
        changed_digest = reservation_payload("aa" * 32, 0, b"y" * 32, "bb" * 32)
        changed_device = reservation_payload("aa" * 32, 0, b"x" * 32, "cc" * 32)
        self.assertNotEqual(original, changed_digest)
        self.assertNotEqual(original, changed_device)


if __name__ == "__main__":
    unittest.main()
