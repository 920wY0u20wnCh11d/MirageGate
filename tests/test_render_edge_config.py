#!/usr/bin/env python3
"""Renderer parity tests: the edge JSON view must match real YAML semantics.

Regression coverage for the policy-drift bug where an inline comment
(`t4_policy: volume # ...`) reached the edge verbatim and silently fell back
to exploit_only while the Go engine saw "volume".
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import render_edge_config as rec  # noqa: E402

try:
    import yaml  # noqa: F401
    HAVE_PYYAML = True
except ImportError:
    HAVE_PYYAML = False


class RendererTests(unittest.TestCase):
    def render(self, body: str, env: dict | None = None) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "config.yaml"
            out = Path(tmp) / "edge.json"
            src.write_text(body, encoding="utf-8")
            run_env = {k: v for k, v in os.environ.items() if not k.startswith("MIRAGE_")}
            run_env.update(env or {})
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                capture_output=True, text=True, env=run_env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(out.read_text(encoding="utf-8"))

    @unittest.skipUnless(HAVE_PYYAML, "PyYAML not installed")
    def test_inline_comment_matches_real_yaml(self) -> None:
        view = self.render("t4_policy: volume # legacy containment\n")
        self.assertEqual(view["t4_policy"], "volume")
        self.assertEqual(yaml.safe_load("t4_policy: volume # legacy\n")["t4_policy"], view["t4_policy"])

    @unittest.skipUnless(HAVE_PYYAML, "PyYAML not installed")
    def test_inline_comments_on_thresholds(self) -> None:
        view = self.render("thresholds:\n  cadence_threshold: 12 # reqs per window\n")
        self.assertEqual(view["thresholds"]["cadence_threshold"], 12)

    def test_fallback_rejects_inline_comments_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            src.write_text("t4_policy: volume # comment\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                rec._subset_parse(str(src))

    def test_fallback_rejects_floats_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            src.write_text("thresholds:\n  t1_score: 2.5\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                rec._subset_parse(str(src))

    def test_example_config_renders(self) -> None:
        view = self.render((ROOT / "configs" / "miragegate.example.yaml").read_text(encoding="utf-8"))
        self.assertEqual(view["t4_policy"], "exploit_only")
        self.assertEqual(view["thresholds"]["t3_min_turns"], 10)
        self.assertIn("127.0.0.1/32", view["allowlist_cidrs"])
        self.assertEqual(view["exit_url"], "/")
        self.assertFalse(view["webhook_configured"])

    def test_exit_url_passthrough(self) -> None:
        view = self.render('exit_url: "https://www.example.com/"\n')
        self.assertEqual(view["exit_url"], "https://www.example.com/")

    def test_base_path_default_and_normalization(self) -> None:
        view = self.render("t4_policy: exploit_only\n")
        self.assertEqual(view["base_path"], "/")
        view = self.render("base_path: /staging/\n")
        self.assertEqual(view["base_path"], "/staging")
        view = self.render("base_path: /internal/staging\n")
        self.assertEqual(view["base_path"], "/internal/staging")

    def test_base_path_invalid_rejected(self) -> None:
        for bad in ("staging", "/a..b", "/staging;evil", '"/staging x"'):
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "c.yaml"
                out = Path(tmp) / "e.json"
                src.write_text(f"base_path: {bad}\n", encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected rejection of {bad!r}")

    def test_host_guard_defaults(self) -> None:
        view = self.render("t4_policy: exploit_only\n")
        self.assertEqual(view["host_guard"], "enforce")
        self.assertEqual(view["allowed_hosts"], [])

    def test_host_guard_normalization(self) -> None:
        view = self.render(
            "host_guard: enforce\n"
            "allowed_hosts:\n"
            "  - Decoy.Example.COM.\n"
            "  - decoy.example.com:443\n"
            "  - 127.0.0.1\n"
            "  - decoy.example.com\n"
        )
        self.assertEqual(view["host_guard"], "enforce")
        self.assertEqual(view["allowed_hosts"], ["decoy.example.com", "127.0.0.1"])

    def test_host_guard_disabled_aliases(self) -> None:
        # PyYAML resolves "off" to False (YAML 1.1); both spellings and the
        # canonical "disabled" must render identically.
        for body in ("host_guard: off\n", "host_guard: false\n", "host_guard: disabled\n"):
            view = self.render(body)
            self.assertEqual(view["host_guard"], "disabled", body)

    def test_host_guard_invalid_rejected(self) -> None:
        for body in (
            "host_guard: strict\n",
            "host_guard: 1\n",
            "allowed_hosts:\n  - https://example.com\n",
            "allowed_hosts:\n  - '*.example.com'\n",
            "allowed_hosts:\n  - exa_mple.com\n",
            "allowed_hosts:\n  - -bad.example\n",
            "allowed_hosts:\n  - a..b\n",
            "allowed_hosts:\n  - '[::1]'\n",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "c.yaml"
                out = Path(tmp) / "e.json"
                src.write_text(body, encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected rejection of {body!r}")

    def test_threshold_type_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            out = Path(tmp) / "e.json"
            src.write_text('thresholds:\n  t1_score: "2"\n', encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_invalid_t4_policy_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            out = Path(tmp) / "e.json"
            src.write_text("t4_policy: persistence\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_env_base_path_and_exit_url_override_yaml(self) -> None:
        view = self.render(
            "base_path: /\nexit_url: /\n",
            {"MIRAGE_BASE_PATH": "/staging/", "MIRAGE_EXIT_URL": "https://www.example.com/"},
        )
        self.assertEqual(view["base_path"], "/staging")
        self.assertEqual(view["exit_url"], "https://www.example.com/")

    def test_env_trust_proxy_is_rendered_and_unioned(self) -> None:
        view = self.render(
            "trust_proxy_cidrs:\n  - 10.0.0.0/8\n",
            {"MIRAGE_TRUST_PROXY_CIDRS": "10.0.0.0/8,192.168.0.0/16"},
        )
        self.assertEqual(view["trust_proxy_cidrs"], ["10.0.0.0/8", "192.168.0.0/16"])

    def test_env_allowlist_is_unioned(self) -> None:
        view = self.render(
            "allowlist_cidrs:\n  - 127.0.0.1/32\n",
            {"MIRAGE_ALLOWLIST_CIDRS": "127.0.0.1/32,203.0.113.0/24"},
        )
        self.assertEqual(view["allowlist_cidrs"], ["127.0.0.1/32", "203.0.113.0/24"])

    def test_env_allowed_hosts_replaces_yaml(self) -> None:
        view = self.render(
            "allowed_hosts:\n  - yaml.example\n",
            {"MIRAGE_ALLOWED_HOSTS": "a.example,b.example"},
        )
        self.assertEqual(view["allowed_hosts"], ["a.example", "b.example"])

    def test_env_host_guard_override(self) -> None:
        view = self.render("host_guard: enforce\n", {"MIRAGE_HOST_GUARD": "disabled"})
        self.assertEqual(view["host_guard"], "disabled")

    def test_empty_env_keeps_yaml(self) -> None:
        view = self.render(
            "base_path: /staging\ntrust_proxy_cidrs:\n  - 10.0.0.0/8\n",
            {"MIRAGE_BASE_PATH": "", "MIRAGE_TRUST_PROXY_CIDRS": ""},
        )
        self.assertEqual(view["base_path"], "/staging")
        self.assertEqual(view["trust_proxy_cidrs"], ["10.0.0.0/8"])

    def test_env_invalid_base_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            out = Path(tmp) / "e.json"
            src.write_text("base_path: /\n", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if not k.startswith("MIRAGE_")}
            env["MIRAGE_BASE_PATH"] = "/bad path"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(proc.returncode, 0)

    def test_env_session_ttl_override(self) -> None:
        view = self.render(
            "thresholds:\n  session_ttl_seconds: 3600\n",
            {"MIRAGE_SESSION_TTL_SECONDS": "86400"},
        )
        self.assertEqual(view["thresholds"]["session_ttl_seconds"], 86400)

    def test_env_session_ttl_invalid_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "c.yaml"
            out = Path(tmp) / "e.json"
            src.write_text("thresholds:\n  session_ttl_seconds: 3600\n", encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if not k.startswith("MIRAGE_")}
            env["MIRAGE_SESSION_TTL_SECONDS"] = "soon"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "render_edge_config.py"), str(src), str(out)],
                capture_output=True, text=True, env=env,
            )
            self.assertNotEqual(proc.returncode, 0)



if __name__ == "__main__":
    unittest.main()
