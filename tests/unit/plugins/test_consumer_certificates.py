# Copyright (c) 2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
"""Consumer path resolution, content substitution and scoped parser diagnostics."""

import warnings
from base64 import b64encode
from unittest import TestCase
from unittest.mock import patch

from ansible.errors import AnsibleFilterError
from ansible.utils.display import Display
from ansible_collections.jomrr.ca.plugins.filter import (
    certificate_check,
    certificate_file_contents,
    certificate_layout,
)
from jinja2 import Environment


class ConsumerCertificateTests(TestCase):
    """Cover the controller filter contracts used by the certificates role."""

    def test_layout_and_contents(self) -> None:
        """Keep ordered files and links, explicit ACLs, modes and handler ownership."""
        layout = certificate_layout.FilterModule.filters()["certificate_layout"]
        embed = certificate_file_contents.FilterModule.filters()[
            "certificate_file_contents"
        ]
        acl = ["user::rw-", "group::---", "other::---"]
        entries = [
            {
                "name": "19443",
                "notify": ["reload mail"],
                "certificate": {"src": "/source/./mail.pem", "mode": "0640"},
                "private_key": {
                    "src": "/source/mail.key",
                    "acl": acl,
                    "owner": "nobody",
                },
                "bundle": {"src": "/source/bundle.pem"},
                "links": [{"path": "/service/proxy.pem", "artifact": "bundle"}],
            },
            {
                "name": "public-only",
                "notify": [],
                "certificate": {"src": "/source/mail.pem"},
            },
        ]
        dirs = {"public": "/certs", "private": "/keys"}
        defaults = {
            "owner": "root",
            "group": "root",
            "private": "0600",
            "public": "0644",
        }
        result = layout(entries, dirs, defaults)
        self.assertEqual(
            result["handlers"], {"19443": ["reload mail"], "public-only": []}
        )
        self.assertEqual(
            result["links"],
            [
                {
                    "name": "19443",
                    "links": [
                        {"path": "/service/proxy.pem", "src": "/keys/19443-bundle.pem"}
                    ],
                },
                {"name": "public-only", "links": []},
            ],
        )
        self.assertEqual(
            result["destinations"],
            {
                "/certs/19443.crt": "19443",
                "/keys/19443.key": "19443",
                "/keys/19443-bundle.pem": "19443",
                "/service/proxy.pem": "19443",
                "/certs/public-only.crt": "public-only",
            },
        )
        self.assertEqual(
            result["files"][1],
            {
                "src": "/source/mail.key",
                "path": "/keys/19443.key",
                "owner": "nobody",
                "group": "root",
                "acl": acl,
            },
        )
        self.assertEqual(
            [f.get("mode") for f in result["files"]], ["0640", None, "0600", "0644"]
        )
        self.assertEqual(
            result["sources"]["19443"],
            {
                "certificate": "/source/mail.pem",
                "private_key": "/source/mail.key",
                "bundle": "/source/bundle.pem",
            },
        )
        files = result["files"]
        content = {f["src"]: b64encode(f["src"].encode()).decode() for f in files}
        written = embed(files, content)
        self.assertEqual(
            [f["content"] for f in written], [content[f["src"]] for f in files]
        )
        for before, after in zip(files, written, strict=True):
            self.assertEqual(
                {k: v for k, v in before.items() if k != "src"},
                {k: v for k, v in after.items() if k != "content"},
            )
            self.assertNotIn("src", after)
            self.assertNotIn("content", before)
        self.assertEqual(embed([], {}), [])
        with self.assertRaises(KeyError):
            embed(files, {})

    def test_layout_errors(self) -> None:
        """Reject conflicting paths, unsafe stems and invalid link declarations."""
        layout = certificate_layout.FilterModule.filters()["certificate_layout"]
        dirs = {"public": "/certs", "private": "/keys"}
        defaults = {
            "owner": "root",
            "group": "root",
            "private": "0600",
            "public": "0644",
        }
        entry = {"name": "web", "certificate": {"src": "/web.pem"}, "notify": []}
        for overrides, message in (
            ({"name": ".web"}, "Invalid certificate filename stem"),
            ({"certificate": {"src": "web.pem"}}, "source must be absolute"),
            (
                {"links": [{"path": "relative", "artifact": "certificate"}]},
                "absolute path",
            ),
            (
                {"links": [{"path": "/key", "artifact": "private_key"}]},
                "declared private_key",
            ),
            (
                {"links": [{"path": "/certs/./web.crt", "artifact": "certificate"}]},
                "already declared",
            ),
        ):
            with (
                self.subTest(overrides=overrides),
                self.assertRaisesRegex(AnsibleFilterError, message),
            ):
                layout([{**entry, **overrides}], dirs, defaults)
        self.assertEqual(
            layout([], dirs, defaults),
            {
                "files": [],
                "links": [],
                "handlers": {},
                "sources": {},
                "destinations": {},
            },
        )

    def test_parser_diagnostics(self) -> None:
        """Warnings and parser exceptions can contain the PEM that caused them."""
        marker = "sensitive parser input"

        def reject(pem: bytes) -> None:
            warnings.warn(pem.decode(), UserWarning)
            raise AnsibleFilterError(pem.decode())

        env = Environment()
        env.filters["community.crypto.x509_certificate_info"] = reject
        check = certificate_check.FilterModule.filters()["certificate_check"]
        with patch.object(Display, "warning") as warn:
            self.assertEqual(
                check(
                    env,
                    {"web": {"certificate": "/leaf"}},
                    {"/leaf": b64encode(marker.encode()).decode()},
                ),
                ["Cannot parse certificate for web."],
            )
            warn.assert_called_once_with("PEM parser warning for web.")
        self.assertEqual(check(env, {}, {}), [])
