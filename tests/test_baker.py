#!/usr/bin/env python3
"""Schema, coherence and human-safety tests for the offline baker."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "baker"))

import bake  # noqa: E402


class BakerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "worlds"
        cls.worlds = bake.generate(cls.out, 3, "deterministic", Path("/nonexistent"), None, True)
        cls.schema = bake.load_schema()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_every_ledger_validates_against_schema(self) -> None:
        self.assertEqual(len(self.worlds), 3)
        for seed in range(1, 4):
            ledger_path = self.out / f"seed_{seed:02d}" / "ledger.json"
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
            bake.validate_world(ledger, self.schema)
            self.assertEqual(ledger["chain"], bake.CHAIN)
            self.assertTrue(ledger["staging_host"].endswith(".mirage.invalid"))
            self.assertTrue(ledger["synthetic"])

    def test_synthetic_jwt_is_expired_and_explicitly_invalid(self) -> None:
        for world in self.worlds:
            exp = datetime.strptime(world["synthetic_jwt_expires_at"], "%Y-%m-%dT%H:%M:%SZ")
            exp = exp.replace(tzinfo=timezone.utc)
            self.assertLess(exp, datetime.now(timezone.utc))
            signature = base64.urlsafe_b64decode(world["synthetic_jwt"].split(".")[2] + "==")
            self.assertIn(b"invalid-signature", signature)
            self.assertTrue(world["synthetic_api_token"].startswith("mgt_staging_"))

    def test_manifest_hashes_match_every_artifact(self) -> None:
        root_manifest = json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(len(root_manifest["worlds"]), 3)
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            manifest = json.loads((seed_dir / "manifest.json").read_text(encoding="utf-8"))
            files = manifest["files"]
            self.assertGreaterEqual(len(files), 10)
            self.assertNotIn("manifest.json", files)
            for rel, digest in files.items():
                payload = (seed_dir / rel).read_bytes()
                self.assertEqual(hashlib.sha256(payload).hexdigest(), digest, rel)

    def test_permissions_let_edge_read(self) -> None:
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            self.assertEqual(stat.S_IMODE(seed_dir.stat().st_mode), 0o755)
            for path in seed_dir.rglob("*"):
                if path.is_dir():
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755, path)
                else:
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644, path)

    def test_human_exit_links_are_normal_dom(self) -> None:
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            for page in ("index.html", "login.html", "404.html"):
                html = (seed_dir / page).read_text(encoding="utf-8")
                self.assertIn('href="/">Return to Main Site</a>', html, page)
                self.assertNotIn("<img", html.lower())

    def test_decoy_content_does_not_announce_itself(self) -> None:
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            for path in seed_dir.rglob("*"):
                if path.suffix not in (".json", ".html", ".txt"):
                    continue
                # Ledger/manifest are edge-internal metadata, never served.
                if path.name in ("ledger.json", "manifest.json"):
                    continue
                text = path.read_text(encoding="utf-8").lower()
                for marker in ("synthetic credential", "this is a decoy", "miragegate"):
                    self.assertNotIn(marker, text, f"{path}: {marker}")
            robots = (seed_dir / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Disallow: /api/v2/debug/", robots)
            self.assertNotIn("Allow: /", robots)

    def test_deterministic_generation_is_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as other:
            worlds = bake.generate(Path(other), 3, "deterministic", Path("/nonexistent"), None, True)
        self.assertEqual(
            [json.dumps(w, sort_keys=True) for w in self.worlds],
            [json.dumps(w, sort_keys=True) for w in worlds],
        )

    def test_incoherent_world_is_rejected(self) -> None:
        bad = dict(self.worlds[0])
        bad["chain"] = ["/api/v2/debug/config", "/wrong", "/internal-staging/deploy-status"]
        with self.assertRaises(ValueError):
            bake.validate_world(bad, self.schema)
        bad2 = dict(self.worlds[0])
        bad2["staging_host"] = "prod.example.com"
        with self.assertRaises(ValueError):
            bake.validate_world(bad2, self.schema)

    def test_slm_without_model_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            self.assertIsNone(bake.slm_slots(1, Path(empty), None))


if __name__ == "__main__":
    unittest.main()
