# Copyright (c) 2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
# GNU General Public License v3.0+
# (see LICENSE or https://www.gnu.org/licenses/gpl-3.0.txt)
"""Manage certificate artifact symlinks on a consumer host."""

from __future__ import annotations

DOCUMENTATION = r"""
module: certificate_links
author: [Jonas Mauer (@jomrr)]
short_description: Link installed certificate artifacts into service directories
version_added: "1.6.0"
description:
  - Process certificates and their symbolic links in input order on the consumer host.
  - Report changed paths and certificate names so callers can reload affected services.
  - Existing directories are required for link placement. Link targets may be absent.
  - Only symbolic links can be replaced. The module compares the stored target literally.
  - New links use the same SELinux context handling as M(ansible.builtin.file) with C(follow=false). Ownership and mode are unmanaged.
  - On failure, earlier changes remain in place and the error identifies them by certificate.
  - Requires only Ansible and the Python standard library on the consumer host.
options:
  certificates:
    description: Certificates and their service links, in processing order.
    type: list
    elements: dict
    required: true
    suboptions:
      name:
        description: Certificate identifier, unique within this invocation.
        type: str
        required: true
      links:
        description: Links belonging to this certificate.
        type: list
        elements: dict
        default: []
        suboptions:
          path:
            description: Absolute path of the symbolic link to manage.
            type: str
            required: true
          src:
            description: Absolute target path to store in the link.
            type: str
            required: true
attributes:
  check_mode:
    support: full
    description: Predict link changes without writing to disk.
  diff_mode:
    support: full
    description: Show the previous and requested target of each changed link.
"""

EXAMPLES = r"""
- name: Activate certificates on this host
  jomrr.ca.certificate_links:
    certificates:
      - name: web
        links:
          - path: /etc/nginx/tls/server.pem
            src: /etc/pki/web/web-fullchain.pem
          - path: /etc/nginx/tls/server.key
            src: /etc/pki/web/web.key
      - name: mail
        links: []
  register: service_links

- name: Reload nginx when one of its links changed
  ansible.builtin.service:
    name: nginx
    state: reloaded
  when: "'web' in service_links.changed_certificates"
"""

RETURN = r"""
changed_paths:
  description: Paths changed or predicted to change in processing order.
  type: list
  elements: str
  returned: success or partial failure
changed_certificates:
  description: Names with at least one changed or predicted link, in input order.
  type: list
  elements: str
  returned: success or partial failure
"""

# Ansible requires DOCUMENTATION, EXAMPLES and RETURN before normal imports.
# pylint: disable=wrong-import-position
import errno
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property
from typing import Any, NoReturn, cast
from uuid import uuid4

from ansible.module_utils.basic import AnsibleModule

# pylint: enable=wrong-import-position


@dataclass(frozen=True)
class LinkChange:
    """One completed or predicted change, including the previous link text."""

    certificate: str
    path: str
    before: str | None
    after: str


def _target(path: str) -> str | None:
    """Read only the link itself and distinguish absence from a non-link."""
    try:
        return os.readlink(path)
    except FileNotFoundError:
        # A missing parent cannot accommodate a link, including in check mode.
        if not stat.S_ISDIR(os.stat(os.path.dirname(path)).st_mode):
            raise NotADirectoryError(os.path.dirname(path)) from None
        return None
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            raise ValueError(f"Refusing to replace non-symlink at {path}") from exc
        raise


def _planned_directory(path: str, planned: dict[str, str], depth: int = 0) -> str:
    """Resolve a parent directory through both actual and predicted links."""
    if not planned:
        return os.path.realpath(path, strict=True)
    if depth > 40:
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
    parent = "/"
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            parent = os.path.dirname(parent)
            continue
        child = os.path.join(parent, part)
        target = planned.get(child)
        if target is None:
            mode = os.lstat(child).st_mode
            if stat.S_ISDIR(mode):
                parent = child
                continue
            if not stat.S_ISLNK(mode):
                raise NotADirectoryError(child)
            target = os.readlink(child)
        parent = _planned_directory(os.path.join(parent, target), planned, depth + 1)
    return parent


def _write_link(path: str, src: str, previous: str | None) -> None:
    """Create links in their destination directory, as ansible.builtin.file does."""
    if previous is None:
        os.symlink(src, path)
        return
    temporary = os.path.join(os.path.dirname(path), f".ansible-link-{uuid4().hex}")
    os.symlink(src, temporary)
    try:
        os.replace(temporary, path)
    except OSError:
        os.unlink(temporary)
        raise


class CertificateLinksModule(AnsibleModule):
    """Include completed links even when Ansible filesystem helpers call fail_json."""

    @cached_property
    def changes(self) -> list[LinkChange]:
        """Keep a journal for this invocation, including during argument validation."""
        return []

    def result(self) -> dict[str, Any]:
        """Serialize applied or predicted changes in processing order."""
        result: dict[str, Any] = {
            "changed": bool(self.changes),
            "changed_paths": [change.path for change in self.changes],
            "changed_certificates": list(
                dict.fromkeys(c.certificate for c in self.changes)
            ),
        }
        if self._diff:
            result["diff"] = [
                {
                    "before_header": change.path,
                    "after_header": change.path,
                    "before": {"src": change.before},
                    "after": {"src": change.after},
                }
                for change in self.changes
            ]
        return result

    def fail_json(self, msg: str, **kwargs: Any) -> NoReturn:
        """Attach partial results to operation and SELinux errors."""
        if self.changes:
            earlier = ", ".join(f"{c.certificate}: {c.path}" for c in self.changes)
            phase = "Predicted changes" if self.check_mode else "Completed changes"
            msg = f"{msg}. {phase}: {earlier}"
        super().fail_json(msg=msg, **{**kwargs, **self.result()})

    def apply_link(
        self, name: str, path: str, src: str, planned: dict[str, str]
    ) -> None:
        """Reconcile a link and record the mutation before applying its context."""
        if not os.path.isabs(path) or not os.path.isabs(src):
            raise ValueError(f"Expected absolute path and src, got {path!r}, {src!r}")
        if not os.path.basename(path):
            raise ValueError(f"Expected a link filename at {path!r}")
        # Resolve only the parent. The final component and stored target stay literal.
        dest = path
        if self.check_mode:
            parent = _planned_directory(os.path.dirname(path), planned)
            dest = os.path.join(parent, os.path.basename(path))
        previous = planned[dest] if dest in planned else _target(dest)
        if previous == src:
            return
        if self.check_mode:
            planned[dest] = src
        else:
            _write_link(dest, src, previous)
        self.changes.append(LinkChange(name, path, previous, src))
        if not self.check_mode:
            # Unspecified context components keep the kernel-created label; Ansible
            # also handles filesystems with a mount-wide context here.
            set_context: Callable[[str, list[None], bool], bool] = (
                self.set_context_if_different
            )
            set_context(dest, [None, None, None, None], True)


def main() -> None:
    """Process certificates on the host which consumes their artifacts."""
    module = cast(Callable[..., CertificateLinksModule], CertificateLinksModule)(
        argument_spec={
            "certificates": {
                "type": "list",
                "elements": "dict",
                "required": True,
                "options": {
                    "name": {"type": "str", "required": True},
                    "links": {
                        "type": "list",
                        "elements": "dict",
                        "default": [],
                        "options": {
                            "path": {"type": "str", "required": True},
                            "src": {"type": "str", "required": True},
                        },
                    },
                },
            }
        },
        supports_check_mode=True,
    )
    certificates = module.params["certificates"]
    names: set[str] = set()
    for item in certificates:
        name = item["name"]
        if name in names:
            module.fail_json(msg=f"Duplicate certificate name {name!r}")
        names.add(name)

    planned: dict[str, str] = {}
    for item in certificates:
        for link in item["links"] or []:
            try:
                module.apply_link(item["name"], link["path"], link["src"], planned)
            except (OSError, ValueError) as exc:
                module.fail_json(msg=f"{item['name']}: {link['path']}: {exc}")
    module.exit_json(**module.result())


if __name__ == "__main__":
    main()
