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


class CleanupTests(unittest.TestCase):
    """The unprivileged baker must replace stale seed_* directories."""

    @unittest.skipIf(os.geteuid() == 0, "root bypasses mode bits")
    def test_unreplaceable_seed_dir_names_owner_and_fix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "worlds"
            stale = out / "seed_01"
            stale.mkdir(parents=True)
            (stale / "index.html").write_text("stale", encoding="utf-8")
            stale.chmod(0o000)
            try:
                with self.assertRaises(OSError) as raised:
                    bake.generate(out, 1, True)
            finally:
                stale.chmod(0o700)
            message = str(raised.exception)
            self.assertIn("seed_01", message)
            self.assertIn("uid", message)
            self.assertIn("baker runs as uid", message)
            self.assertIn("make clean", message)


class BakerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "worlds"
        cls.worlds = bake.generate(cls.out, 3, True)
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
            self.assertTrue(ledger["staging_host"].endswith(".internal.invalid"))
            self.assertTrue(ledger["synthetic"])

    def test_synthetic_jwt_is_expired_and_opaque(self) -> None:
        forbidden = (
            "miragegate", "mirage", "mgt_", "invalid-signature",
            "decoy", "honeypot", "tarpit", "synthetic", "notvalid", "fallback",
        )
        for world in self.worlds:
            exp = datetime.strptime(world["synthetic_jwt_expires_at"], "%Y-%m-%dT%H:%M:%SZ")
            exp = exp.replace(tzinfo=timezone.utc)
            self.assertLess(exp, datetime.now(timezone.utc))
            parts = world["synthetic_jwt"].split(".")
            self.assertEqual(len(parts), 3)
            signature = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
            self.assertEqual(len(signature), 32)
            for part in parts:
                decoded = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "ignore").lower()
                for marker in forbidden:
                    self.assertNotIn(marker, decoded)
            self.assertTrue(world["synthetic_api_token"].startswith("stg_api_"))
            self.assertNotIn("mgt_", world["synthetic_api_token"].lower())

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
        forbidden = (
            "synthetic credential", "this is a decoy", "miragegate", "mirage",
            "mgt_staging", "openui", "decoy", "honeypot", "tarpit",
            "invalid-signature", "notvalid", "staging-fallback",
        )
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            for path in seed_dir.rglob("*"):
                if path.suffix not in (".json", ".html", ".txt"):
                    continue
                # Ledger/manifest are edge-internal metadata, never served.
                if path.name in ("ledger.json", "manifest.json"):
                    continue
                text = path.read_text(encoding="utf-8").lower()
                for marker in forbidden:
                    self.assertNotIn(marker, text, f"{path}: {marker}")
            robots = (seed_dir / "robots.txt").read_text(encoding="utf-8")
            self.assertIn("Disallow: /api/v2/debug/", robots)
            self.assertNotIn("Allow: /", robots)
            self.assertNotIn("#", robots)

    def test_deterministic_generation_is_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as other:
            worlds = bake.generate(Path(other), 3, True)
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


class WorldRealismTests(unittest.TestCase):
    """Operator branding/zone (configs/world.json) behavior and safety."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "worlds"
        cls.config = {"domain": "example.com", "organization": "Acme Corp"}
        cls.worlds = bake.generate(cls.out, 3, True, cls.config)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_custom_domain_confines_every_host(self) -> None:
        for world in self.worlds:
            self.assertEqual(world["world_zone"], "example.com")
            self.assertTrue(world["staging_host"].endswith(".example.com"), world["staging_host"])
            self.assertNotIn(".invalid", json.dumps(world))
        for seed in range(1, 4):
            seed_dir = self.out / f"seed_{seed:02d}"
            appsettings = json.loads((seed_dir / "config" / "appsettings.json").read_text())
            self.assertTrue(appsettings["Database"]["Host"].endswith(".example.com"))
            self.assertTrue(appsettings["Cache"]["Host"].endswith(".example.com"))
            for path in seed_dir.rglob("*"):
                if path.suffix not in (".json", ".html", ".txt") or path.name in ("ledger.json", "manifest.json"):
                    continue
                self.assertNotIn(".invalid", path.read_text(encoding="utf-8").lower(), str(path))

    def test_custom_branding_appears_in_pages_and_hosts(self) -> None:
        for world in self.worlds:
            self.assertEqual(world["organization_alias"], "Acme Corp")
            self.assertIn("acme-corp", world["staging_host"])
        portal = (self.out / "seed_01" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Acme Corp", portal)

    def test_custom_worlds_validate_and_are_reproducible(self) -> None:
        schema = bake.load_schema()
        for world in self.worlds:
            bake.validate_world(world, schema, base_zone="example.com")
        with tempfile.TemporaryDirectory() as other:
            again = bake.generate(Path(other), 3, True, self.config)
        self.assertEqual([json.dumps(w, sort_keys=True) for w in self.worlds],
                         [json.dumps(w, sort_keys=True) for w in again])

    def test_host_outside_configured_zone_is_rejected(self) -> None:
        bad = dict(self.worlds[0])
        bad["staging_host"] = "stage-01.attacker.example.net"
        with self.assertRaises(ValueError):
            bake.validate_world(bad, bake.load_schema(), base_zone="example.com")
        # Self-consistency check (no base_zone) still catches the zone mismatch.
        with self.assertRaises(ValueError):
            bake.validate_world(bad, bake.load_schema())

    def test_bare_zone_is_not_a_valid_host(self) -> None:
        bad = dict(self.worlds[0])
        bad["staging_host"] = "example.com"
        with self.assertRaises(ValueError):
            bake.validate_world(bad, bake.load_schema())

    def test_invalid_domains_rejected(self) -> None:
        for domain in ("Example.com", "example", "http://example.com", "example.com/path",
                       "example.com:443", "example.com.", "localhost", "-bad.example.com",
                       "exa mple.com"):
            with self.assertRaises(ValueError, msg=domain):
                bake.validate_zone(domain)

    def test_invalid_organization_rejected(self) -> None:
        for org in ("AB", "<script>alert(1)</script>", "Acme \"Corp\"", "x" * 65):
            with self.assertRaises(ValueError, msg=org):
                bake.validate_organization(org)

    def test_missing_config_uses_reserved_zone(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            cfg = bake.load_world_config(Path(empty) / "missing.json")
        self.assertEqual(cfg, {})
        with tempfile.TemporaryDirectory() as other:
            worlds = bake.generate(Path(other), 1, True, cfg)
        self.assertEqual(worlds[0]["world_zone"], bake.DEFAULT_ZONE)
        self.assertTrue(worlds[0]["staging_host"].endswith(".internal.invalid"))

    def test_world_config_file_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "world.json"
            path.write_text(json.dumps({"domain": "corp.example.net",
                                        "organization": "Example Holdings",
                                        "_comment": "operator note"}))
            cfg = bake.load_world_config(path)
        self.assertEqual(cfg["domain"], "corp.example.net")
        self.assertEqual(cfg["organization"], "Example Holdings")

    def test_operator_config_overrides_procedural_defaults(self) -> None:
        custom = dict(self.config, staging_host="edge-blue", service="gateway")
        world = bake.build_world(7, custom)
        self.assertEqual(world["organization_alias"], "Acme Corp")
        self.assertEqual(world["staging_host"], "edge-blue.acme-corp.example.com")
        self.assertEqual(world["service"]["name"], "gateway")

    def test_world_config_rejects_bad_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "world.json"
            path.write_text("{not json")
            with self.assertRaises(ValueError):
                bake.load_world_config(path)
            path.write_text(json.dumps({"domain": "not a domain"}))
            with self.assertRaises(ValueError):
                bake.load_world_config(path)
            path.write_text(json.dumps({"service": "rm -rf"}))
            with self.assertRaises(ValueError):
                bake.load_world_config(path)


class RouteRandomizationTests(unittest.TestCase):
    """Optional per-seed route leaf randomization and edge route maps."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls.tmp.name) / "worlds"
        cls.config = {
            "domain": "example.com",
            "organization": "Acme Corp",
            "route_randomization": True,
        }
        cls.worlds = bake.generate(cls.out, 3, True, cls.config)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_route_maps_are_complete_unique_and_valid(self) -> None:
        schema = bake.load_schema()
        for world in self.worlds:
            bake.validate_world(world, schema, base_zone="example.com")
            routes = world["routes"]
            files = world["route_files"]
            self.assertEqual(set(routes), set(bake.ROUTE_POOLS))
            self.assertEqual(set(files), set(bake.ROUTE_POOLS))
            self.assertEqual(len(set(routes.values())), len(routes))
            self.assertEqual(world["chain"], [
                routes["debug_config"],
                routes["debug_tokens"],
                routes["deploy_status"],
            ])
            disk = json.loads((self.out / world["world_id"] / "ledger.json").read_text())
            self.assertEqual(disk["routes"], routes)

    def test_artifacts_and_links_follow_the_route_map(self) -> None:
        for world in self.worlds:
            seed_dir = self.out / world["world_id"]
            routes = world["routes"]
            files = world["route_files"]
            for logical, rel in files.items():
                self.assertTrue((seed_dir / rel).is_file(), f"{logical}: {rel}")
            portal = (seed_dir / "index.html").read_text(encoding="utf-8")
            for logical in ("debug_config", "debug_tokens", "deploy_status"):
                self.assertIn(routes[logical], portal)
            config = json.loads((seed_dir / files["debug_config"]).read_text(encoding="utf-8"))
            self.assertEqual(config["debug"]["tokens_endpoint"], routes["debug_tokens"])
            self.assertEqual(config["debug"]["deploy_status_endpoint"], routes["deploy_status"])
            deploy = json.loads((seed_dir / files["deploy_status"]).read_text(encoding="utf-8"))
            self.assertIn(routes["deploy_status"], deploy["next_action"])
            # The issue filename is not a route map entry.
            self.assertTrue((seed_dir / "api" / "v2" / "debug").is_dir())

    def test_route_randomization_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as other:
            again = bake.generate(Path(other), 3, True, self.config)
        self.assertEqual(
            [json.dumps(w, sort_keys=True) for w in self.worlds],
            [json.dumps(w, sort_keys=True) for w in again],
        )

    def test_default_is_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as other:
            worlds = bake.generate(Path(other), 1, True)
        self.assertNotIn("routes", worlds[0])
        self.assertEqual(worlds[0]["chain"], bake.CHAIN)

    def test_env_route_flag_is_parsed(self) -> None:
        self.assertEqual(
            bake.env_world_config({"WORLD_ROUTE_RANDOMIZATION": "true"}),
            {"route_randomization": True},
        )
        self.assertEqual(
            bake.env_world_config({"WORLD_ROUTE_RANDOMIZATION": "false"}),
            {"route_randomization": False},
        )
        with self.assertRaises(ValueError):
            bake.env_world_config({"WORLD_ROUTE_RANDOMIZATION": "sometimes"})


class EnvWorldConfigTests(unittest.TestCase):
    """WORLD_DOMAIN / WORLD_ORGANIZATION (.env) defaults and precedence."""

    def test_env_values_are_validated(self) -> None:
        cfg = bake.env_world_config({"WORLD_DOMAIN": "example.com",
                                     "WORLD_ORGANIZATION": "Example Holdings"})
        self.assertEqual(cfg, {"domain": "example.com", "organization": "Example Holdings"})

    def test_empty_env_means_defaults(self) -> None:
        self.assertEqual(bake.env_world_config({}), {})
        self.assertEqual(bake.env_world_config({"WORLD_DOMAIN": "",
                                                "WORLD_ORGANIZATION": "  "}), {})

    def test_invalid_env_domain_is_rejected(self) -> None:
        for domain in ("Example.com", "localhost", "http://example.com", "example.com/path"):
            with self.assertRaises(ValueError, msg=domain):
                bake.env_world_config({"WORLD_DOMAIN": domain})

    def test_invalid_env_organization_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            bake.env_world_config({"WORLD_ORGANIZATION": "<script>"})

    def test_config_file_overrides_environment_per_key(self) -> None:
        merged = bake.merge_world_config(
            {"domain": "file.example.net"},
            {"WORLD_DOMAIN": "env.example.com", "WORLD_ORGANIZATION": "Env Brand"},
        )
        # File wins where it sets a value; env fills the gaps.
        self.assertEqual(merged["domain"], "file.example.net")
        self.assertEqual(merged["organization"], "Env Brand")

    def test_environment_only_config_bakes_custom_zone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = bake.merge_world_config({}, {"WORLD_DOMAIN": "corp.example.net",
                                               "WORLD_ORGANIZATION": "Example Holdings"})
            out = Path(tmp) / "worlds"
            worlds = bake.generate(out, 2, True, cfg)
            self.assertEqual(worlds[0]["world_zone"], "corp.example.net")
            self.assertTrue(worlds[0]["staging_host"].endswith(".corp.example.net"))
            self.assertEqual(worlds[0]["organization_alias"], "Example Holdings")

    def test_cli_reads_environment_and_config_precedence(self) -> None:
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "worlds"
            config = Path(tmp) / "world.json"
            config.write_text(json.dumps({"organization": "File Brand"}))
            env = dict(os.environ, WORLD_DOMAIN="cli.example.net",
                       WORLD_ORGANIZATION="Env Brand")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "baker" / "bake.py"), "--mode=deterministic",
                 "--out", str(out), "--seeds=1", "--clean", "--config", str(config)],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("zone=cli.example.net", proc.stdout)
            ledger = json.loads((out / "seed_01" / "ledger.json").read_text())
            self.assertEqual(ledger["world_zone"], "cli.example.net")
            # File branding overrides the env default.
            self.assertEqual(ledger["organization_alias"], "File Brand")


class WorldThemeTests(unittest.TestCase):
    def test_auto_theme_rotates_and_preserves_safety_invariants(self) -> None:
        seen_themes = set()
        for seed in range(1, 5):
            w = bake.build_world(seed, world_config={"theme": "auto"})
            bake.validate_world(w)
            theme = w.get("world_theme") or "deploy_console"
            seen_themes.add(theme)
            files = bake.world_files(w)
            portal = files["index.html"]
            login = files["login.html"]
            self.assertIn('href="/">Return to Main Site</a>', portal)
            self.assertIn('method="post"', login.lower())
            self.assertIn('action="/legacy-admin/login"', login)
            self.assertNotIn("<script", portal.lower())
        self.assertEqual(seen_themes, set(bake.WORLD_THEMES))

    def test_theme_env_and_invalid_rejected(self) -> None:
        cfg = bake.env_world_config({"WORLD_THEME": "api_gateway"})
        self.assertEqual(cfg["theme"], "api_gateway")
        w = bake.build_world(1, world_config=cfg)
        self.assertEqual(w["world_theme"], "api_gateway")
        files = bake.world_files(w)
        self.assertIn("API Gateway Console", files["index.html"])
        self.assertIn("#4f46e5", files["index.html"])
        with self.assertRaises(ValueError):
            bake.env_world_config({"WORLD_THEME": "nonexistent"})


class EdgeSurfaceStealthTests(unittest.TestCase):
    """Edge fallback world, responses and nginx routes must not leak product tells."""

    def test_edge_fallback_world_has_no_deception_markers(self) -> None:
        import re

        init_lua = (ROOT / "edge" / "lua" / "init.lua").read_text(encoding="utf-8")
        jwt_match = re.search(r'synthetic_jwt\s*=\s*"([^"]+)"', init_lua)
        self.assertIsNotNone(jwt_match, "fallback synthetic_jwt missing")
        jwt = jwt_match.group(1)
        parts = jwt.split(".")
        self.assertEqual(len(parts), 3)
        sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
        self.assertEqual(len(sig), 32)
        forbidden = (
            "miragegate", "mirage", "mgt_", "invalid-signature",
            "decoy", "honeypot", "notvalid", "fallback",
        )
        for part in parts:
            decoded = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "ignore").lower()
            for marker in forbidden:
                self.assertNotIn(marker, decoded)

        tok_match = re.search(r'synthetic_api_token\s*=\s*"([^"]+)"', init_lua)
        self.assertIsNotNone(tok_match, "fallback synthetic_api_token missing")
        tok = tok_match.group(1)
        self.assertTrue(tok.startswith("stg_api_"), tok)
        tok_tail = tok.removeprefix("stg_api_")
        tok_decoded = base64.urlsafe_b64decode(tok_tail + "=" * (-len(tok_tail) % 4)).decode("utf-8", "ignore").lower()
        for marker in forbidden:
            self.assertNotIn(marker, tok.lower())
            self.assertNotIn(marker, tok_decoded)

        kid_match = re.search(r'synthetic_jwt_kid\s*=\s*"([^"]+)"', init_lua)
        self.assertIsNotNone(kid_match)
        self.assertNotIn("fallback", kid_match.group(1).lower())
        self.assertNotIn("mirage.invalid", init_lua)

    def test_edge_content_and_nginx_hide_internal_names(self) -> None:
        import re

        content_lua = (ROOT / "edge" / "lua" / "content.lua").read_text(encoding="utf-8")
        self.assertNotIn("mirage.invalid", content_lua)
        self.assertNotIn("hint_endpoint", content_lua)
        self.assertNotIn("next_endpoint", content_lua)

        nginx_conf = (ROOT / "edge" / "nginx.conf").read_text(encoding="utf-8")
        self.assertNotIn("/__mirage_", nginx_conf)
        # Every /_err/* handler must be marked internal so external probes cannot hit them.
        for block in re.findall(r"location\s*=\s*/_err/\d+\s*\{[^}]*\}", nginx_conf, re.S):
            self.assertIn("internal;", block, f"missing internal; in {block}")


if __name__ == "__main__":
    unittest.main()
