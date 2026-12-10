#!/usr/bin/env python3
"""Coverage for the anonymous public-image pull list.

`make pull` must cover every pinned public base/runtime image, keep the digest
pins, and never try to pull build-stage aliases or locally built tags.
"""
from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "pull-images.sh"
WRAPPER = ROOT / "scripts" / "docker.sh"

EXPECTED_PREFIXES = (
    "busybox:1.36@sha256:",
    "gcr.io/distroless/static-debian12:nonroot@sha256:",
    "golang:1.27-alpine@sha256:",
    "openresty/openresty:1.31-alpine@sha256:",
    "python:3.13-slim-trixie@sha256:",
    "timberio/vector:0.63.0-distroless-libc@sha256:",
    "valkey/valkey:9.2.1-alpine@sha256:",
)


class PullImageListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        proc = subprocess.run(
            ["sh", str(SCRIPT), "--list"], capture_output=True, text=True
        )
        if proc.returncode != 0:
            raise AssertionError(proc.stderr)
        cls.images = [line for line in proc.stdout.splitlines() if line.strip()]

    def test_every_public_image_is_listed(self) -> None:
        self.assertTrue(self.images)
        for prefix in EXPECTED_PREFIXES:
            self.assertTrue(
                any(image.startswith(prefix) for image in self.images),
                f"missing {prefix}",
            )

    def test_images_are_digest_pinned(self) -> None:
        for image in self.images:
            self.assertIn("@sha256:", image, image)

    def test_build_stages_and_local_tags_are_skipped(self) -> None:
        for image in self.images:
            self.assertNotIn(image, {"scratch", "deterministic"})
            self.assertFalse(image.startswith("miragegate-"), image)

    def test_docker_wrapper_is_executable(self) -> None:
        self.assertTrue(WRAPPER.is_file())
        self.assertTrue(os.access(WRAPPER, os.X_OK))


if __name__ == "__main__":
    unittest.main()
