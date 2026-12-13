#!/usr/bin/env python3
"""Contract tests for the OpenUI-rendered decoy templates.

The HTML in baker/templates is generated from the OpenUI Lang programs in
baker/openui/programs by `npm run render`. These tests keep the generated
pages safe to serve and in sync with the programs.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "baker"))

import bake  # noqa: E402

TEMPLATES = ROOT / "baker" / "templates"
OPENUI = ROOT / "baker" / "openui"

PLACEHOLDERS = {
    "portal.html.tpl": {"ORG", "HOST", "VERSION", "ISSUE", "WINDOW"},
    "login.html.tpl": {"ORG", "HOST", "VERSION", "ISSUE"},
    "404.html.tpl": {"ORG"},
}

EXIT_LINK = 'href="/">Return to Main Site</a>'


def placeholder_names(text: str) -> set[str]:
    return set(re.findall(r"\{\{([A-Z_]+)\}\}", text))


class OpenUITemplateTests(unittest.TestCase):
    def test_templates_are_static_and_human_safe(self) -> None:
        for name in PLACEHOLDERS:
            with self.subTest(template=name):
                text = (TEMPLATES / name).read_text(encoding="utf-8")
                self.assertTrue(text.startswith("<!doctype html>\n<html lang=\"en\">"))
                self.assertIn('<meta name="robots" content="noindex, nofollow">', text)
                self.assertIn(EXIT_LINK, text)
                # Static files served directly by the edge: no behaviour, no
                # images, no external resources, no event handlers.
                for marker in ("<script", "<img", "<link", "<iframe", "<object"):
                    self.assertNotIn(marker, text.lower())
                self.assertNotRegex(text, r"\son[a-z]+\s*=")
                self.assertNotRegex(text, r"(?:src|href)=[\"']https?://")
                for word in ("miragegate", "openui", "synthetic", "decoy"):
                    self.assertNotIn(word, text.lower())

    def test_exact_placeholder_set(self) -> None:
        for name, expected in PLACEHOLDERS.items():
            with self.subTest(template=name):
                self.assertEqual(placeholder_names((TEMPLATES / name).read_text()), expected)

    def test_login_keeps_the_legacy_admin_post_route(self) -> None:
        text = (TEMPLATES / "login.html.tpl").read_text(encoding="utf-8")
        self.assertIn('action="/legacy-admin/login"', text)
        self.assertIn('method="post"', text)
        self.assertIn('name="username"', text)
        self.assertIn('type="password"', text)

    def test_portal_keeps_the_staging_chain(self) -> None:
        text = (TEMPLATES / "portal.html.tpl").read_text(encoding="utf-8")
        for route in bake.CHAIN:
            self.assertIn(f'href="{route}"', text)

    def test_bake_fills_every_placeholder_without_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "worlds"
            worlds = bake.generate(out, 2, True)
            for world in worlds:
                seed_dir = out / world["world_id"]
                for page in ("index.html", "login.html", "404.html"):
                    html = (seed_dir / page).read_text(encoding="utf-8")
                    self.assertNotIn("{{", html, page)
                    self.assertIn(EXIT_LINK, html, page)
                    self.assertIn(world["organization_alias"], html, page)
                portal = (seed_dir / "index.html").read_text(encoding="utf-8")
                self.assertIn(world["staging_host"], portal)
                self.assertIn(world["version_banner"], portal)
                self.assertIn(world["fake_issue_id"], portal)

    def test_committed_templates_match_openui_programs(self) -> None:
        if shutil.which("node") is None or not (OPENUI / "node_modules").is_dir():
            self.skipTest("node or baker/openui/node_modules not installed")
        result = subprocess.run(
            ["node", "render.mjs", "--check"],
            cwd=OPENUI,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)

    def test_render_is_deterministic(self) -> None:
        if shutil.which("node") is None or not (OPENUI / "node_modules").is_dir():
            self.skipTest("node or baker/openui/node_modules not installed")
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "first"
            second = Path(tmp) / "second"
            for target in (first, second):
                result = subprocess.run(
                    ["node", "render.mjs", "--out", str(target)],
                    cwd=OPENUI,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
            for name in PLACEHOLDERS:
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_world_design_prompt_carries_contracts(self) -> None:
        prompt_text = (OPENUI / "WORLD_DESIGN_PROMPT.md").read_text(encoding="utf-8")
        for component in ("DeployConsole", "SignIn", "NotFound", "NavItem", "Stat", "Check", "Fact"):
            self.assertIn(component, prompt_text)
        for placeholder in ("{{ORG}}", "{{HOST}}", "{{VERSION}}", "{{WINDOW}}", "{{ISSUE}}"):
            self.assertIn(placeholder, prompt_text)
        for route in bake.CHAIN:
            self.assertIn(route, prompt_text)
        self.assertIn("/legacy-admin/login", prompt_text)
        self.assertIn("Return to Main Site", prompt_text)

    def test_world_design_prompt_generator_and_check(self) -> None:
        if shutil.which("node") is None or not (OPENUI / "node_modules").is_dir():
            self.skipTest("node or baker/openui/node_modules not installed")
        check = subprocess.run(
            ["node", "prompt.mjs", "--check"],
            cwd=OPENUI,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(check.returncode, 0, check.stderr or check.stdout)

        page_prompt = subprocess.run(
            ["node", "prompt.mjs", "--page", "portal"],
            cwd=OPENUI,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(page_prompt.returncode, 0, page_prompt.stderr)
        self.assertIn("root = DeployConsole(", page_prompt.stdout)
        self.assertIn("/api/v2/debug/config", page_prompt.stdout)

        scenario = subprocess.run(
            ["node", "prompt.mjs", "--scenario", "Fintech staging portal on northstar.example"],
            cwd=OPENUI,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(scenario.returncode, 0, scenario.stderr)
        self.assertIn("Fintech staging portal on northstar.example", scenario.stdout)


if __name__ == "__main__":
    unittest.main()