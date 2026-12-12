#!/usr/bin/env python3
"""The three documentation languages must stay structurally mirrored.

Every English document that has Chinese editions is checked for heading,
fenced-code-block and table-row parity. This is the automated half of
"consolidate and verify the docs": prose can differ by language, structure
cannot drift.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {"report", ".git", "node_modules", "__pycache__", ".agents"}
LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


def markdown_files() -> list[Path]:
    found = []
    for path in ROOT.glob("**/*.md"):
        if SKIP_DIRS & set(path.parts):
            continue
        found.append(path)
    return sorted(found)


def trios() -> list[tuple[Path, Path, Path]]:
    found = []
    for cn in ROOT.glob("**/*.zh-CN.md"):
        if SKIP_DIRS & set(cn.parts):
            continue
        en = Path(str(cn).replace(".zh-CN.md", ".md"))
        tw = Path(str(cn).replace(".zh-CN.md", ".zh-TW.md"))
        if en.is_file():
            found.append((en, cn, tw))
    return sorted(found)


def stats(path: Path) -> tuple[int, int, list[int], int]:
    lines = path.read_text(encoding="utf-8").splitlines()
    h2 = sum(1 for line in lines if line.startswith("## "))
    h3 = sum(1 for line in lines if line.startswith("### "))
    tables: list[int] = []
    current = 0
    for line in lines:
        if line.startswith("|"):
            current += 1
        elif current:
            tables.append(current)
            current = 0
    if current:
        tables.append(current)
    fences = sum(1 for line in lines if line.startswith("```"))
    return h2, h3, tables, fences


class DocsParityTests(unittest.TestCase):
    def test_every_chinese_doc_has_both_siblings(self) -> None:
        pairs = trios()
        self.assertTrue(pairs, "no translated documents found")
        for en, cn, tw in pairs:
            with self.subTest(doc=en.name):
                self.assertTrue(en.is_file(), en)
                self.assertTrue(cn.is_file(), cn)
                self.assertTrue(tw.is_file(), tw)

    def test_heading_code_and_table_structure_matches(self) -> None:
        for en, cn, tw in trios():
            en_stats, cn_stats, tw_stats = stats(en), stats(cn), stats(tw)
            with self.subTest(doc=en.name):
                self.assertEqual(en_stats[0], cn_stats[0], "## heading count")
                self.assertEqual(en_stats[0], tw_stats[0], "## heading count")
                self.assertEqual(en_stats[1], cn_stats[1], "### heading count")
                self.assertEqual(en_stats[1], tw_stats[1], "### heading count")
                self.assertEqual(en_stats[2], cn_stats[2], "table row layout")
                self.assertEqual(en_stats[2], tw_stats[2], "table row layout")
                self.assertEqual(en_stats[3], cn_stats[3], "code fence count")
                self.assertEqual(en_stats[3], tw_stats[3], "code fence count")
                self.assertEqual(en_stats[3] % 2, 0, "unbalanced code fences")

    def test_no_broken_relative_links(self) -> None:
        broken: list[str] = []
        for path in markdown_files():
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for match in LINK_RE.finditer(line):
                    target = match.group(2)
                    if target.startswith(("http://", "https://", "#", "mailto:")):
                        continue
                    target_path = target.split("#", 1)[0]
                    if not target_path:
                        continue
                    resolved = (path.parent / target_path).resolve()
                    if not resolved.exists():
                        broken.append(f"{path.relative_to(ROOT)}:{lineno}: {target}")
        self.assertEqual(broken, [], f"broken relative links:\n" + "\n".join(broken))

    def test_no_duplicate_language_switchers(self) -> None:
        for path in markdown_files():
            lines = path.read_text(encoding="utf-8").splitlines()[:8]
            switchers = [line for line in lines if line.startswith("> ") and "English" in line]
            with self.subTest(doc=str(path.relative_to(ROOT))):
                self.assertLessEqual(len(switchers), 1, f"duplicate language switcher: {switchers}")

    def test_chinese_docs_link_to_localized_siblings(self) -> None:
        unlocalized: list[str] = []
        for lang in ("zh-CN", "zh-TW"):
            suffix = f".{lang}.md"
            for path in markdown_files():
                if not path.name.endswith(suffix):
                    continue
                for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    if "English" in line and any(
                        tok in line for tok in ("简体中文", "繁體中文", "简中", "繁中")
                    ):
                        continue
                    for match in LINK_RE.finditer(line):
                        target_path = match.group(2).split("#", 1)[0]
                        if target_path.endswith(".md") and not target_path.endswith(suffix):
                            sibling = (path.parent / target_path.replace(".md", suffix)).resolve()
                            if sibling.exists():
                                unlocalized.append(
                                    f"{path.relative_to(ROOT)}:{lineno}: {match.group(2)}"
                                )
        self.assertEqual(
            unlocalized, [], "unlocalized links in Chinese docs:\n" + "\n".join(unlocalized)
        )


if __name__ == "__main__":
    unittest.main()
