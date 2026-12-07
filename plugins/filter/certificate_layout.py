# Copyright (c) 2024-2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
# Source notice: LICENSES/certificates-role.txt
"""Resolve files, service links and handlers for consumer certificates"""

from __future__ import annotations

import os.path
import re
from collections.abc import Callable
from typing import Any, TypedDict

from ansible.errors import AnsibleFilterError
from ansible.plugins import AnsiblePlugin

DOCUMENTATION = r"""
name: certificate_layout
short_description: Resolve files, service links and handlers for consumer certificates
version_added: "1.7.0"
author:
- Jonas Mauer (@jomrr)
description:
- Build the installation plan on the controller, preserving certificate and artifact
  order.
- Source paths and service link paths must be absolute. Duplicate destination paths are
  rejected across all entries.
positional: [directories, defaults]
options:
  _input:
    description:
    - Certificate definitions with a filename stem C(name) and a list of handler names
      C(notify).
      Names must start with an ASCII letter or digit and may also contain dots,
      underscores and hyphens.
    - Declare C(certificate) and optionally C(chain), C(fullchain), C(private_key) and
      C(bundle).
      Each artifact has C(src) and may override C(owner), C(group), C(mode) or supply
      C(acl).
    - Optional C(links) entries provide C(path) and the declared C(artifact) to link to.
    type: list
    elements: dict
    required: true
  directories:
    description:
    - Consumer installation directories keyed by C(public) and C(private).
    - Public filenames end in C(.crt), C(-chain.pem) or C(-fullchain.pem).
      Keys and bundles use C(.key) and C(-bundle.pem) in the private directory.
    type: dict
    required: true
  defaults:
    description: Default C(owner), C(group), and C(public) and C(private) file modes. An
      explicit ACL omits the default mode.
    type: dict
    required: true
"""

EXAMPLES = r"""
layout: "{{ entries | jomrr.ca.certificate_layout(directories, permissions) }}"
entries:
  - name: web
    certificate: {src: /srv/tls/web.pem}
    links: [{path: /etc/service/tls.crt, artifact: certificate}]
    notify: [reload web]
directories: {public: /etc/ssl/certs, private: /etc/ssl/private}
permissions: {owner: root, group: root, public: '0644', private: '0600'}
"""

RETURN = r"""
_value:
  description:
  - C(files) contains source and destination paths and installation attributes.
    C(links) contains per-certificate batches accepted by M(jomrr.ca.certificate_links).
  - C(sources) maps names to artifact source paths by kind. C(destinations) maps
    normalized
    file and link paths to names. C(handlers) maps names to their notification lists.
  type: dict
"""


SUFFIXES = {
    "certificate": ".crt",
    "chain": "-chain.pem",
    "fullchain": "-fullchain.pem",
    "private_key": ".key",
    "bundle": "-bundle.pem",
}


def _artifacts(
    name: str,
    entry: dict[str, Any],
    directories: dict[str, str],
    defaults: dict[str, str],
) -> dict[str, dict[str, Any]]:
    files = {}
    for kind, artifact in entry.items():
        if kind not in SUFFIXES:
            continue
        if not os.path.isabs(artifact["src"]):
            raise AnsibleFilterError(
                f"{name}: {kind} source must be absolute: {artifact['src']}"
            )
        access = "private" if kind in ("private_key", "bundle") else "public"
        spec = {"owner": defaults["owner"], "group": defaults["group"], **artifact}
        if "acl" not in artifact:
            spec.setdefault("mode", defaults[access])
        spec["src"] = os.path.normpath(artifact["src"])
        spec["path"] = os.path.join(directories[access], name + SUFFIXES[kind])
        files[kind] = spec
    return files


def _links(
    name: str, declared: list[dict[str, str]], files: dict[str, dict[str, Any]]
) -> list[dict[str, str]]:
    links = []
    for link in declared:
        path, kind = link["path"], link["artifact"]
        if not os.path.isabs(path) or kind not in files:
            raise AnsibleFilterError(
                f"{name}: link {path} needs an absolute path and a declared "
                f"{kind} artifact."
            )
        links.append({"path": path, "src": files[kind]["path"]})
    return links


class CertificateLayout(TypedDict):
    """Files, links and ownership maps for one consumer."""

    files: list[dict[str, Any]]
    links: list[dict[str, Any]]
    sources: dict[str, dict[str, str]]
    destinations: dict[str, str]
    handlers: dict[str, list[str]]


def certificate_layout(
    entries: list[dict[str, Any]],
    directories: dict[str, str],
    defaults: dict[str, str],
) -> CertificateLayout:
    """Build file and link batches without reading or retaining any PEM contents."""
    layout: CertificateLayout = {
        "files": [],
        "links": [],
        "sources": {},
        "destinations": {},
        "handlers": {},
    }
    destinations = layout["destinations"]
    for entry in entries:
        name = str(entry["name"])
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
            raise AnsibleFilterError(
                f"Invalid certificate filename stem: {name!r}."
            )
        files = _artifacts(name, entry, directories, defaults)
        links = _links(name, entry.get("links", []), files)
        for item in [*files.values(), *links]:
            path = os.path.normpath(item["path"])
            if path in destinations:
                raise AnsibleFilterError(
                    f"{name}: destination {path} is already declared by "
                    f"{destinations[path]}."
                )
            destinations[path] = name
        layout["sources"][name] = {
            kind: file["src"] for kind, file in files.items()
        }
        layout["handlers"][name] = entry["notify"]
        layout["files"].extend(files.values())
        layout["links"].append({"name": name, "links": links})
    return layout


class FilterModule(AnsiblePlugin):
    """Ansible filter plugin entry point."""

    @staticmethod
    def filters() -> dict[str, Callable[..., Any]]:
        """Return the public filter."""
        return {"certificate_layout": certificate_layout}
