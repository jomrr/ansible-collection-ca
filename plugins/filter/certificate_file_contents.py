# Copyright (c) 2024-2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
# Source notice: LICENSES/certificates-role.txt
"""Attach base64 content to certificate installation files"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ansible.plugins import AnsiblePlugin

DOCUMENTATION = r"""
name: certificate_file_contents
short_description: Attach base64 content to certificate installation files
version_added: "1.7.0"
author:
- Jonas Mauer (@jomrr)
description:
- Copy each file specification, replacing C(src) with the corresponding C(content).
  Other attributes and the original order are preserved.
- Runs on the controller. Content may include private keys. Use C(no_log=true) on tasks
  exposing the result.
positional: [content]
options:
  _input:
    description: Installation files from the C(files) result of
      P(jomrr.ca.certificate_layout#filter).
    type: list
    elements: dict
    required: true
  content:
    description: Mapping of each source path to its original base64-encoded contents.
    type: dict
    required: true
"""

EXAMPLES = r"""
files_to_write: "{{ layout.files | jomrr.ca.certificate_file_contents(slurped.content) }}"
"""

RETURN = r"""
_value:
  description: Installation specifications containing the original base64 content and
    destination attributes.
  type: list
  elements: dict
"""


def certificate_file_contents(
    files: list[dict[str, Any]], content: dict[str, str]
) -> list[dict[str, Any]]:
    """Replace source paths with their original base64 content."""
    result = []
    for spec in files:
        attributes = spec.copy()
        attributes["content"] = content[attributes.pop("src")]
        result.append(attributes)
    return result


class FilterModule(AnsiblePlugin):
    """Ansible filter plugin entry point."""

    @staticmethod
    def filters() -> dict[str, Callable[..., Any]]:
        """Return the public filter."""
        return {"certificate_file_contents": certificate_file_contents}
