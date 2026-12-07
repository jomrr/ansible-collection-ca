# Copyright (c) 2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
"""Additional ordered batch and atomic replacement edge cases."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from ansible_collections.jomrr.ca.plugins.modules import certificate_links
from ansible_collections.jomrr.ca.tests.unit.plugins.module_fixture import (
    module_transport,
)


class CertificateLinkTests(unittest.TestCase):
    """Use the module entry point on a real temporary filesystem."""

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def invoke(self, items: list[dict[str, Any]], check: bool) -> dict[str, Any]:
        """Run with actual Ansible argument validation and diff serialization."""
        args = {
            "certificates": items,
            "_ansible_check_mode": check,
            "_ansible_diff": True,
        }
        with module_transport(args) as (output, _log), self.assertRaises(SystemExit):
            certificate_links.main()
        result: dict[str, Any] = json.loads(output.getvalue())
        return result

    def test_validate_names_and_paths(self) -> None:
        """Duplicate names and relative paths cannot mutate the filesystem."""
        for check in (True, False):
            for link in (
                {"path": "relative", "src": "/source"},
                {"path": str(self.root / "link"), "src": "relative"},
            ):
                result = self.invoke([{"name": "a", "links": [link]}], check)
                self.assertTrue(result["failed"])
                self.assertFalse(result["changed"])
            result = self.invoke([{"name": "a"}, {"name": "a"}], check)
            self.assertIn("Duplicate certificate name", result["msg"])
            self.assertFalse(result["changed"])
            self.assertFalse(self.invoke([], check)["changed"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_planned_parent_and_repeated_path(self) -> None:
        """Later links observe earlier changes in both modes, even via a parent link."""
        alias = self.root / "service"
        store = self.root / "store"
        store.mkdir()
        original = {"path": str(alias / "cert"), "src": "/one"}
        items = [
            {"name": "parent", "links": [{"path": str(alias), "src": str(store)}]},
            {"name": "first", "links": [original]},
            {"name": "alias", "links": [{**original, "path": str(store / "cert")}]},
            {"name": "last", "links": [{**original, "src": "/two"}]},
        ]
        prediction = self.invoke(items, True)
        self.assertFalse(alias.is_symlink())
        actual = self.invoke(items, False)
        self.assertEqual(actual["changed_certificates"], ["parent", "first", "last"])
        self.assertEqual(actual["diff"], prediction["diff"])
        self.assertEqual(actual["diff"][-1]["before"], {"src": "/one"})
        self.assertEqual(os.readlink(alias / "cert"), "/two")

    def test_rename_failure_preserves_old_link_and_cleans_up(self) -> None:
        """An atomic replacement error also cleans up a dangling temporary link."""
        dest = self.root / "link"
        dest.symlink_to("/old")
        with patch.object(os, "replace", side_effect=PermissionError("rename denied")):
            result = self.invoke(
                [{"name": "cert", "links": [{"path": str(dest), "src": "/missing"}]}],
                False,
            )
        self.assertTrue(result["failed"])
        self.assertFalse(result["changed"])
        self.assertIn(str(dest), result["msg"])
        self.assertEqual(os.readlink(dest), "/old")
        self.assertEqual(list(self.root.iterdir()), [dest])
