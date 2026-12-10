#!/usr/bin/env python3
"""Docker credential-helper fallback tests.

Regression coverage for a fresh `make setup` aborting during `docker compose
build` with::

    error getting credentials - err: exit status 1, out: `Cannot autolaunch
    D-Bus without X11 $DISPLAY`

The cause is `credsStore`/`credHelpers` in `~/.docker/config.json`: the helper
needs a desktop session.  Public base images need no credentials, so the
compose wrapper must fall back to a config with a neutral helper instead of
failing.  compose/buildx probes *a* helper even when the config names none,
so simply deleting the keys is not enough.
"""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import docker_auth_fallback as daf  # noqa: E402


def write_helper(directory: Path, name: str, code: int, message: str = "") -> None:
    body = "#!/bin/sh\n"
    if message:
        body += f"printf '%s\\n' {message!r} >&2\n"
    body += f"exit {code}\n"
    path = directory / f"docker-credential-{name}"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class HelperProbeTests(unittest.TestCase):
    def test_missing_helper_is_unusable(self) -> None:
        with tempfile.TemporaryDirectory() as empty:
            with mock.patch.dict(os.environ, {"PATH": empty}):
                usable, reason = daf.helper_works("miragegate-missing")
        self.assertFalse(usable)
        self.assertIn("not found", reason)

    def test_failing_helper_is_unusable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            write_helper(Path(tmp), "broken", 1, "Cannot autolaunch D-Bus without X11 $DISPLAY")
            with mock.patch.dict(os.environ, {"PATH": tmp}):
                usable, reason = daf.helper_works("broken")
        self.assertFalse(usable)
        self.assertIn("D-Bus", reason)

    def test_working_helper_is_usable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            write_helper(Path(tmp), "good", 0)
            with mock.patch.dict(os.environ, {"PATH": tmp}):
                self.assertEqual(daf.helper_works("good"), (True, ""))


class ConfigTests(unittest.TestCase):
    def test_lists_store_and_per_registry_helpers_once(self) -> None:
        names = daf.helper_names({
            "credsStore": "pass",
            "credHelpers": {"docker.io": "secretservice", "ghcr.io": "pass"},
        })
        self.assertEqual(names, ["pass", "secretservice"])

    def test_ignores_empty_values(self) -> None:
        self.assertEqual(daf.helper_names({"credsStore": "", "credHelpers": {}}), [])
        self.assertEqual(daf.helper_names({"credHelpers": {"x": 5}}), [])

    def test_fallback_copy_uses_neutral_helper_and_keeps_auth(self) -> None:
        config = {
            "auths": {"registry.example": {"auth": "dXNlcjpwYXNz"}},
            "credsStore": "pass",
            "credHelpers": {"docker.io": "secretservice"},
            "currentContext": "rootless",
        }
        clean = daf.fallback_config(config)
        self.assertEqual(clean["credsStore"], daf.NEUTRAL_HELPER)
        self.assertNotIn("credHelpers", clean)
        self.assertEqual(clean["auths"], config["auths"])
        self.assertEqual(clean["currentContext"], "rootless")
        # The source mapping is never mutated.
        self.assertEqual(config["credsStore"], "pass")


class FallbackTests(unittest.TestCase):
    def run_main(self, docker_config: Path, path: str, extra_env: dict | None = None):
        env = {
            "DOCKER_CONFIG": str(docker_config),
            "PATH": path,
            "MIRAGE_DOCKER_AUTH_FALLBACK": "",
        }
        env.update(extra_env or {})
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, env):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = daf.main()
        return stdout.getvalue().strip(), stderr.getvalue(), code

    def test_broken_store_yields_fallback_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as bin_dir:
            source = Path(tmp)
            (source / "config.json").write_text(json.dumps({
                "auths": {"https://index.docker.io/v1/": {"auth": "dXNlcjpwYXNz"}},
                "credsStore": "broken",
                "currentContext": "rootless",
            }), encoding="utf-8")
            (source / "cli-plugins").mkdir()
            (source / "contexts").mkdir()
            write_helper(Path(bin_dir), "broken", 1, "Cannot autolaunch D-Bus without X11 $DISPLAY")

            out, err, code = self.run_main(source, bin_dir)

            self.assertEqual(code, 0)
            destination = Path(out)
            self.assertEqual(destination, source / daf.FALLBACK_DIRNAME)
            self.assertIn("D-Bus", err)
            self.assertIn("helper", err)

            clean = json.loads((destination / "config.json").read_text(encoding="utf-8"))
            self.assertEqual(clean["credsStore"], daf.NEUTRAL_HELPER)
            self.assertIn("https://index.docker.io/v1/", clean["auths"])
            self.assertEqual(clean["currentContext"], "rootless")
            self.assertTrue((destination / "cli-plugins").is_symlink())
            self.assertTrue((destination / "contexts").is_symlink())

            shim = destination / "bin" / daf.SHIM_NAME
            self.assertTrue(shim.is_file())
            self.assertTrue(os.access(shim, os.X_OK))
            probe = subprocess.run([shim, "get"], capture_output=True, text=True)
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertEqual(probe.stdout.strip(), "{}")
            self.assertNotEqual(subprocess.run([shim, "store"], capture_output=True).returncode, 0)

            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)
            self.assertEqual(
                stat.S_IMODE((destination / "config.json").stat().st_mode), 0o600
            )

    def test_healthy_helper_keeps_normal_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as bin_dir:
            source = Path(tmp)
            (source / "config.json").write_text(
                json.dumps({"credsStore": "good"}), encoding="utf-8"
            )
            write_helper(Path(bin_dir), "good", 0)
            out, err, code = self.run_main(source, bin_dir)
            self.assertEqual((out, err, code), ("", "", 0))
            self.assertFalse((source / daf.FALLBACK_DIRNAME).exists())

    def test_no_helper_configured_is_a_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            (source / "config.json").write_text(json.dumps({"auths": {}}), encoding="utf-8")
            self.assertEqual(self.run_main(source, "")[:2], ("", ""))

    def test_missing_config_is_a_noop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_main(Path(tmp), "")[:2], ("", ""))

    def test_opt_out_skips_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as bin_dir:
            source = Path(tmp)
            (source / "config.json").write_text(
                json.dumps({"credsStore": "broken"}), encoding="utf-8"
            )
            write_helper(Path(bin_dir), "broken", 1, "Cannot autolaunch D-Bus without X11 $DISPLAY")
            out, err, code = self.run_main(
                source, bin_dir, {"MIRAGE_DOCKER_AUTH_FALLBACK": "disabled"}
            )
            self.assertEqual((out, err, code), ("", "", 0))

    def test_existing_fallback_dir_is_not_wrapped_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / daf.FALLBACK_DIRNAME
            source.mkdir()
            (source / "config.json").write_text(
                json.dumps({"credsStore": "broken"}), encoding="utf-8"
            )
            self.assertEqual(self.run_main(source, "")[:2], ("", ""))


if __name__ == "__main__":
    unittest.main()
