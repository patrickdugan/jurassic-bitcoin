"""Security regression tests for Python parsers, fixture loaders, and Museum JS sanitization."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import analyze_fixture_carriers  # noqa: E402
import scan_coinbase_corpus  # noqa: E402


class SecurityRegressionTests(unittest.TestCase):
    def test_scan_coinbase_parse_tx_rejects_truncated_and_huge_varint(self) -> None:
        # 13-byte tx claiming input_count = u64::MAX must raise ValueError immediately.
        with self.assertRaises(ValueError):
            scan_coinbase_corpus.parse_tx("01000000ffffffffffffffffffff")

        # Truncated 0xfd varint must raise ValueError rather than decoding partial bytes.
        with self.assertRaises(ValueError):
            scan_coinbase_corpus.read_varint(b"\xfd\x01", 0)

        # Truncated script length must raise ValueError.
        tx_bad_script = "0100000001" + ("00" * 32) + "00000000ff" + ("ff" * 8)
        with self.assertRaises(ValueError):
            scan_coinbase_corpus.parse_tx(tx_bad_script)

    def test_analyze_fixture_carriers_blocks_txid_and_blob_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cache"
            cache_dir.mkdir()
            with self.assertRaises(ValueError):
                analyze_fixture_carriers.load_cached_tx_hex(cache_dir, "../escape")
            with self.assertRaises(ValueError):
                analyze_fixture_carriers.load_cached_tx_hex(cache_dir, "short")
            self.assertIsNone(analyze_fixture_carriers.load_cached_tx_hex(cache_dir, "a" * 64))

            manifests = root / "ws" / "fixtures" / "manifests"
            blobs = root / "ws" / "fixtures" / "blobs"
            manifests.mkdir(parents=True)
            blobs.mkdir(parents=True)
            outside = root / "secret.json"
            outside.write_text(json.dumps({"tx_hex": "00"}), encoding="utf-8")
            manifest_path = manifests / "test.json"
            manifest_path.write_text("{}", encoding="utf-8")

            # Absolute path must be rejected.
            with self.assertRaises(RuntimeError):
                analyze_fixture_carriers.summarize_manifest_blob(
                    manifest_path, {"id": "abs", "tx_hex_blob": str(outside)}
                )
            # Traversal above workspace root must be rejected.
            with self.assertRaises(RuntimeError):
                analyze_fixture_carriers.summarize_manifest_blob(
                    manifest_path, {"id": "esc", "tx_hex_blob": "../../../secret.json"}
                )

    def test_vite_museum_ui_sanitizes_links_and_attributes(self) -> None:
        main_js = (REPO_ROOT / "tools" / "quirk-museum-vite" / "src" / "main.js").read_text(
            encoding="utf-8"
        )
        self.assertIn("function safeHttpUrl(", main_js)
        self.assertIn("function safeArtifactHref(", main_js)
        self.assertIn("function safeCssToken(", main_js)
        self.assertIn('rel="noopener noreferrer"', main_js)
        self.assertNotIn('<a href="${specimen.event_path}"', main_js)
        self.assertNotIn('class="class-pill class-${klass}"', main_js)


if __name__ == "__main__":
    unittest.main()
