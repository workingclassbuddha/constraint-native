"""Dotenv exclusions are opt-in for copies. Preview and execution must agree on the exact entries omitted."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from runtime import path_safety
from runtime.path_safety import WorkspaceCopyError, is_env_file, plan_copy, safe_copy_tree


class TestEnvFileCopy(unittest.TestCase):
    def setUp(self) -> None:
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.src = Path(folder) / "project"
        self.src.mkdir()
        self.dst = Path(folder) / "copy"

    def _file(self, name: str) -> Path:
        path = self.src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("example fixture", encoding="utf-8")
        return path

    def _check(self, kept: set[str], omitted: set[str]) -> None:
        preview: list[Path] = []
        copied: list[Path] = []
        plan = plan_copy(self.src, exclude_env_files=True, excluded_env=preview)
        self.assertEqual({str(entry.relative) for entry in plan}, kept)
        self.assertEqual(preview, sorted(map(Path, omitted)))
        self.assertIsNone(safe_copy_tree(self.src, self.dst, exclude_env_files=True, excluded_env=copied))
        self.assertEqual(copied, preview)
        self.assertEqual({str(path.relative_to(self.dst)) for path in self.dst.rglob("*")}, kept)

    def test_exact_names_at_every_depth_without_excluding_real_directories(self):
        names = {".env", ".ENV.local", ".Env.example", ".env.", ".env.staging.template"}
        ordinary = {".envrc", ".environment", "app.env", "env", ".env-local"}
        for name in names | ordinary:
            self.assertEqual(is_env_file(name), name in names)
            self._file(name)
        self._file("nested/.env.prod")
        self._file(".env.directory/main.py")
        self._file("node_modules/.env")
        (self.src / "docs").symlink_to(".env.directory", target_is_directory=True)
        self._check(ordinary | {"nested", ".env.directory", ".env.directory/main.py", "docs"}, names | {"nested/.env.prod"})

    def test_non_agent_copy_still_preserves_dotenv_and_ordinary_aliases(self):
        env = self._file(".env")
        (self.src / "link").symlink_to(env)
        os.link(env, self.src / "linked")
        excluded: list[Path] = []
        safe_copy_tree(self.src, self.dst, excluded_env=excluded)
        self.assertEqual(excluded, [])
        self.assertTrue((self.dst / "link").is_symlink())
        for name in (".env", "link", "linked"):
            self.assertEqual((self.dst / name).read_bytes(), env.read_bytes())

    def test_aliases_are_omitted_even_when_sorted_before_the_env_file(self):
        source = self._file("z/.env.LOCAL")
        os.link(source, self.src / "a")
        (self.src / "b").symlink_to("a")
        (self.src / "c").symlink_to("b")
        (self.src / "d").symlink_to(source)
        (self.src / "dangling").symlink_to(".env.missing")
        safe = self._file("ordinary")
        os.link(safe, self.src / "ordinary2")
        (self.src / "link").symlink_to("ordinary")
        self._check({"z", "ordinary", "ordinary2", "link"}, {"a", "b", "c", "d", "z/.env.LOCAL", "dangling"})

    def test_env_symlink_backing_data_is_omitted_without_opening_it(self):
        target = self._file("local/config")
        (self.src / ".env").symlink_to("local/config")
        (self.src / "reference").symlink_to(".env")
        os.link(target, self.src / "configuration")
        (self.src / ".env.private").symlink_to(self.src.parent / "outside")
        with patch.object(path_safety, "_copy_regular_file", side_effect=AssertionError("attempted a read")):
            self._check({"local"}, {"local/config", ".env", "reference", "configuration", ".env.private"})

    def test_unrelated_external_links_still_refuse_the_copy_without_listing_env_files(self):
        self._file(".env.private")
        external = self.src.parent / ".env.outside"
        external.write_text("sensitive fixture", encoding="utf-8")
        link = self.src / "external"
        link.symlink_to(external)
        for link_type in ("symlink", "hardlink"):
            with self.assertRaises(WorkspaceCopyError) as raised:
                safe_copy_tree(self.src, self.dst, exclude_env_files=True)
            self.assertEqual(raised.exception.code, f"workspace_{link_type}_rejected")
            self.assertNotIn(".env", str(raised.exception))
            self.assertNotIn("sensitive fixture", str(raised.exception))
            self.assertFalse(self.dst.exists())
            if link_type == "symlink":
                link.unlink()
                os.link(external, link)

    def test_newly_protected_file_discards_the_copy_on_the_final_check(self):
        src = self._file("config")
        original = path_safety._copy_regular_file

        def copy_then_link(*args, **kwargs):
            original(*args, **kwargs)
            os.link(src, self.src / ".env.private")

        withheld: list[Path] = []
        with patch.object(path_safety, "_copy_regular_file", copy_then_link), self.assertRaises(WorkspaceCopyError) as raised:
            safe_copy_tree(self.src, self.dst, exclude_env_files=True, excluded_env=withheld)
        self.assertEqual(raised.exception.code, "workspace_copy_rejected")
        self.assertNotIn(".env.private", str(raised.exception))
        self.assertEqual(withheld, [])
        self.assertFalse(self.dst.exists())
