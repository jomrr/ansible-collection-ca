# Copyright (c) 2024-2026 Jonas Mauer
# SPDX-License-Identifier: GPL-3.0-or-later
# Source notice: LICENSES/certificates-role.txt
"""Check consumer certificate artifacts and matching keys"""

from __future__ import annotations

import warnings
from base64 import b64decode
from collections.abc import Callable
from typing import Any

from ansible.errors import AnsibleError, AnsibleFilterError
from ansible.plugins import AnsiblePlugin
from ansible.utils.display import Display
from jinja2 import Environment, pass_environment

DOCUMENTATION = r"""
name: certificate_check
short_description: Check consumer certificate artifacts and matching keys
version_added: "1.7.0"
author:
- Jonas Mauer (@jomrr)
description:
- Check the first certificate of each declared PEM certificate, chain and fullchain.
  The first fullchain certificate must match the leaf. The private key must match the
  leaf public key.
- A bundle must have the same first certificate and exactly one matching unencrypted
  private key.
- Checks artifact consistency only. Chain signatures, trust and expiration are outside
  the scope of this filter.
requirements:
- community.crypto >= 3.0.0 and its Python cryptography dependency on the controller
positional: [content]
options:
  _input:
    description: Mapping of certificate names to artifact source paths by kind, as
      returned in C(sources) by P(jomrr.ca.certificate_layout#filter).
    type: dict
    required: true
  content:
    description: Mapping of all declared source paths to their base64-encoded PEM
      contents.
    type: dict
    required: true
"""

EXAMPLES = r"""
errors: "{{ layout.sources | jomrr.ca.certificate_check(slurped.content) }}"
"""

RETURN = r"""
_value:
  description: First error per failing certificate, in declaration order. An empty list
    means all checks passed.
  type: list
  elements: str
  sample: ["Certificate and private key do not match for web."]
"""


def _info(env: Environment, plugin: str, pem: str | bytes) -> dict[str, Any]:
    result = env.call_filter(f"community.crypto.{plugin}", pem)
    if not isinstance(result, dict):
        raise AnsibleFilterError("Invalid PEM data")
    return result


def _bundle_matches(env: Environment, pem: bytes, leaf: dict[str, Any]) -> bool:
    blocks = env.call_filter("community.crypto.split_pem", pem)
    if not isinstance(blocks, list):
        return False
    keys = [
        block for block in blocks if block.splitlines()[0].endswith("PRIVATE KEY-----")
    ]
    cert = next(
        (block for block in blocks if block.startswith("-----BEGIN CERTIFICATE-----")),
        None,
    )
    return (
        cert is not None
        and len(keys) == 1
        and _info(env, "x509_certificate_info", cert)["fingerprints"]["sha256"]
        == leaf["fingerprints"]["sha256"]
        and _info(env, "openssl_privatekey_info", keys[0])["public_key"]
        == leaf["public_key"]
    )


def _check_certificate(
    env: Environment, sources: dict[str, str], content: dict[str, str]
) -> str:
    """Check only the first public certificate in each artifact and the declared
    keys."""
    public = {}
    kind = "certificate"
    try:
        for kind in ("certificate", "chain", "fullchain"):
            if kind in sources:
                public[kind] = _info(
                    env, "x509_certificate_info", b64decode(content[sources[kind]])
                )
                if not public[kind]["public_key"]:
                    return f"Missing public key in {kind}"
        leaf = public["certificate"]
        if (
            "fullchain" in public
            and public["fullchain"]["fingerprints"]["sha256"]
            != leaf["fingerprints"]["sha256"]
        ):
            return "Fullchain does not start with the certificate"
        if "private_key" in sources:
            kind = "private_key"
            key = _info(
                env, "openssl_privatekey_info", b64decode(content[sources[kind]])
            )
            if key["public_key"] != leaf["public_key"]:
                return "Certificate and private key do not match"
        if "bundle" in sources:
            kind = "bundle"
            if not _bundle_matches(env, b64decode(content[sources[kind]]), leaf):
                return "Bundle certificate or private key does not match"
    except (AnsibleError, ValueError):
        # Parser diagnostics may contain input bytes. Only forward public identifiers.
        return f"Cannot parse {kind}"
    return ""


@pass_environment
def certificate_check(
    env: Environment, sources: dict[str, dict[str, str]], content: dict[str, str]
) -> list[str]:
    """Report the first artifact error per certificate, in declaration order."""
    errors = []
    for name, artifacts in sources.items():
        with warnings.catch_warnings(record=True) as notices:
            error = _check_certificate(env, artifacts, content)
        for _notice in notices:
            Display().warning(f"PEM parser warning for {name}.")
        if error:
            errors.append(f"{error} for {name}.")
    return errors


class FilterModule(AnsiblePlugin):
    """Ansible filter plugin entry point."""

    @staticmethod
    def filters() -> dict[str, Callable[..., Any]]:
        """Return the public filter."""
        return {"certificate_check": certificate_check}
