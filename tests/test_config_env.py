#!/usr/bin/env python3
"""`.env` deployment knobs must survive `make init` into the edge config.

Regression coverage for two reported bugs:

- a base-path deployment reverted to `/` after `make setup`, because the
  renderer only read the YAML;
- `MIRAGE_TRUST_PROXY_CIDRS` edits in `.env` never appeared in
  `configs/edge-config.json`.

Both are now folded into the rendered JSON by ``scripts/init-secrets.sh``.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WANTED = (
    ("scripts", "init-secrets.sh"),
    ("scripts", "render_edge_config.py"),
    ("configs", "miragegate.example.yaml"),
    ("configs", "valkey.acl.tmpl"),
    ("configs", "world.example.json"),
)
# Parent-process values must not leak into the renderer under test.
SCRUB = {
    "DEPLOY_MODE", "BASE_PATH", "EXIT_URL", "HOST_GUARD", "ALLOWED_HOSTS",
    "MIRAGE_BASE_PATH", "MIRAGE_EXIT_URL", "MIRAGE_HOST_GUARD",
    "MIRAGE_ALLOWED_HOSTS", "MIRAGE_ALLOWLIST_CIDRS", "MIRAGE_TRUST_PROXY_CIDRS",
    "MIRAGE_SESSION_TTL_SECONDS", "MIRAGE_T4_POLICY", "MIRAGE_PIVOT_PREFIXES",
    "MIRAGE_CRAWLER_ALLOWLIST", "MIRAGE_DISABLE_CRAWLER_ALLOWLIST",
    "MIRAGE_IPV6_PREFIX_LEN", "MIRAGE_JA4_HEADER", "MIRAGE_TLS_STRICT_SNI",
    "MIRAGE_ROTATE_SECRETS", "MGMT_PORT",
}


@unittest.skipUnless(shutil.which("sh") and shutil.which("openssl"), "needs sh + openssl")
class EnvRenderTests(unittest.TestCase):
    def render(self, updates: dict[str, str], yaml_text: str | None = None) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("scripts", "configs", "certs"):
                (root / sub).mkdir()
            for sub, name in WANTED:
                shutil.copy2(ROOT / sub / name, root / sub / name)

            if yaml_text is not None:
                (root / "configs" / "miragegate.yaml").write_text(yaml_text, encoding="utf-8")

            env_lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
            keys = {line.split("=", 1)[0] for line in env_lines if "=" in line and not line.startswith("#")}
            for line in range(len(env_lines)):
                key = env_lines[line].split("=", 1)[0]
                if "=" in env_lines[line] and key in updates:
                    env_lines[line] = f"{key}={updates[key]}"
            for key, value in updates.items():
                if key not in keys:
                    env_lines.append(f"{key}={value}")
            (root / ".env").write_text("\n".join(env_lines) + "\n", encoding="utf-8")

            run_env = {k: v for k, v in os.environ.items() if k not in SCRUB}
            proc = subprocess.run(
                ["sh", str(root / "scripts" / "init-secrets.sh")],
                capture_output=True, text=True, env=run_env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads((root / "configs" / "edge-config.json").read_text(encoding="utf-8"))

    def test_base_path_and_proxy_env_are_rendered(self) -> None:
        view = self.render({
            "DEPLOY_MODE": "base_path",
            "BASE_PATH": "/staging",
            "EXIT_URL": "https://www.example.com/",
            "ALLOWED_HOSTS": "www.example.com",
            "MIRAGE_TRUST_PROXY_CIDRS": "10.30.0.10/32",
            "MIRAGE_SESSION_TTL_SECONDS": "86400",
        })
        self.assertEqual(view["base_path"], "/staging")
        self.assertEqual(view["exit_url"], "https://www.example.com/")
        self.assertEqual(view["allowed_hosts"], ["www.example.com"])
        self.assertEqual(view["trust_proxy_cidrs"], ["10.30.0.10/32"])
        self.assertEqual(view["thresholds"]["session_ttl_seconds"], 86400)

    def test_empty_base_path_keeps_yaml(self) -> None:
        yaml_text = (
            (ROOT / "configs" / "miragegate.example.yaml")
            .read_text(encoding="utf-8")
            .replace("base_path: /", "base_path: /from-yaml", 1)
        )
        view = self.render({"BASE_PATH": "", "DEPLOY_MODE": "direct"}, yaml_text=yaml_text)
        self.assertEqual(view["base_path"], "/from-yaml")

    def test_unknown_deploy_mode_is_rejected(self) -> None:
        with self.assertRaises(AssertionError) as raised:
            self.render({"DEPLOY_MODE": "sideways"})
        self.assertIn("DEPLOY_MODE", str(raised.exception))

    def test_new_policy_env_knobs_rendered(self) -> None:
        view = self.render({
            "MIRAGE_T4_POLICY": "volume",
            "MIRAGE_PIVOT_PREFIXES": "/admin,/internal-api",
            "MIRAGE_DISABLE_CRAWLER_ALLOWLIST": "true",
            "MIRAGE_IPV6_PREFIX_LEN": "48",
            "MIRAGE_JA4_HEADER": "X-JA4",
            "MIRAGE_TLS_STRICT_SNI": "true",
        })
        self.assertEqual(view["t4_policy"], "volume")
        self.assertEqual(view["pivot_prefixes"], ["/admin", "/internal-api"])
        self.assertEqual(view["crawler_allowlist"], [])
        self.assertEqual(view["ipv6_prefix_len"], 48)
        self.assertEqual(view["ja4_header"], "X-JA4")
        self.assertTrue(view["tls_strict_sni"])

    def test_render_preserves_strong_secrets_and_rotate_changes_them(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("scripts", "configs", "certs"):
                (root / sub).mkdir()
            for sub, name in WANTED:
                shutil.copy2(ROOT / sub / name, root / sub / name)
            shutil.copy2(ROOT / ".env.example", root / ".env")
            run_env = {k: v for k, v in os.environ.items() if k not in SCRUB}

            p1 = subprocess.run(["sh", str(root / "scripts" / "init-secrets.sh")], capture_output=True, text=True, env=run_env)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            env1 = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line and not line.startswith("#"))

            # Re-running init/render preserves existing strong secrets.
            p2 = subprocess.run(["sh", str(root / "scripts" / "init-secrets.sh")], capture_output=True, text=True, env=run_env)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            env2 = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line and not line.startswith("#"))
            for key in ("VALKEY_PASS", "IOC_VALKEY_PASS", "IOC_API_BEARER_TOKEN", "WEBHOOK_HMAC_SECRET", "MIRAGE_SESSION_SALT"):
                self.assertEqual(env1[key], env2[key], f"{key} should be preserved on render")

            # --rotate explicitly rotates credentials while keeping salt.
            p3 = subprocess.run(["sh", str(root / "scripts" / "init-secrets.sh"), "--rotate"], capture_output=True, text=True, env=run_env)
            self.assertEqual(p3.returncode, 0, p3.stderr)
            env3 = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line and not line.startswith("#"))
            for key in ("VALKEY_PASS", "IOC_VALKEY_PASS", "IOC_API_BEARER_TOKEN", "WEBHOOK_HMAC_SECRET"):
                self.assertNotEqual(env1[key], env3[key], f"{key} should rotate with --rotate")
            self.assertEqual(env1["MIRAGE_SESSION_SALT"], env3["MIRAGE_SESSION_SALT"])

    def test_verbose_env_default_and_preserved_on_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sub in ("scripts", "configs", "certs"):
                (root / sub).mkdir()
            for sub, name in WANTED:
                shutil.copy2(ROOT / sub / name, root / sub / name)
            # Simulate an older .env missing MIRAGE_VERBOSE.
            lines = [
                line for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
                if not line.startswith("MIRAGE_VERBOSE=")
            ]
            (root / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
            run_env = {k: v for k, v in os.environ.items() if k not in SCRUB and k != "MIRAGE_VERBOSE"}

            p1 = subprocess.run(["sh", str(root / "scripts" / "init-secrets.sh")], capture_output=True, text=True, env=run_env)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            env1 = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line and not line.startswith("#"))
            self.assertEqual(env1.get("MIRAGE_VERBOSE"), "false")

            # Operator sets MIRAGE_VERBOSE=true; re-running init must preserve it.
            (root / ".env").write_text(
                (root / ".env").read_text(encoding="utf-8").replace("MIRAGE_VERBOSE=false", "MIRAGE_VERBOSE=true"),
                encoding="utf-8",
            )
            p2 = subprocess.run(["sh", str(root / "scripts" / "init-secrets.sh")], capture_output=True, text=True, env=run_env)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            env2 = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if "=" in line and not line.startswith("#"))
            self.assertEqual(env2.get("MIRAGE_VERBOSE"), "true")

    def test_all_compose_and_example_env_vars_documented(self) -> None:
        import re

        env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
        documented = set(re.findall(r"^(?:#\s*)?([A-Z][A-Z0-9_]+)=", env_text, re.M))

        missing: dict[str, list[str]] = {}
        compose_files = (
            "compose.yaml",
            "compose.notify.yaml",
            "compose.waf-sync.yaml",
            "compose.baker.yaml",
        )
        for name in compose_files:
            txt = (ROOT / name).read_text(encoding="utf-8")
            for var in sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]+)(?:[:\-?][^}]*)?\}", txt))):
                if var not in documented:
                    missing.setdefault(var, []).append(name)

        example_configs = (
            "configs/notify.example.toml",
            "configs/waf-sync.example.toml",
            "configs/vector.yaml",
        )
        for rel in example_configs:
            txt = (ROOT / rel).read_text(encoding="utf-8")
            for var in sorted(set(re.findall(r"(?:env:|\$\{)([A-Z][A-Z0-9_]+)", txt))):
                if var == "NAME":
                    continue
                if var not in documented:
                    missing.setdefault(var, []).append(rel)

        self.assertEqual(
            missing,
            {},
            f"Undocumented env vars missing from .env.example: {missing}",
        )


if __name__ == "__main__":
    unittest.main()
