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


if __name__ == "__main__":
    unittest.main()
