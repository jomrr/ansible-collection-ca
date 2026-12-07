# Ansible Collection: jomrr.ca

![GitHub](https://img.shields.io/github/license/jomrr/ansible-collection-ca)
![GitHub last commit](https://img.shields.io/github/last-commit/jomrr/ansible-collection-ca)
![GitHub issues](https://img.shields.io/github/issues-raw/jomrr/ansible-collection-ca)
[![dev](https://img.shields.io/github/actions/workflow/status/jomrr/ansible-collection-ca/dev.yml?branch=dev&label=dev)](https://github.com/jomrr/ansible-collection-ca/actions/workflows/dev.yml?query=branch%3Adev)
[![main](https://img.shields.io/github/actions/workflow/status/jomrr/ansible-collection-ca/main.yml?branch=main&label=main)](https://github.com/jomrr/ansible-collection-ca/actions/workflows/main.yml?query=branch%3Amain)

Manage private certificate authorities, certificates and revocation lists.

## Purpose

Manage a private PKI through independent Ansible modules: root and issuing
authorities, certificate profiles, external CSR signing, renewal, certificate
chains, revocation lists, public artifact publishing and FRITZ!Box deployment.

## Requirements

- ansible-core >=2.20.0

## Dependencies

Required collections are installed automatically by Ansible Galaxy:

| Collection | Version |
| ---------- | ------- |
| `community.crypto` | `>=3.0.0` |

## Installation

```console
ansible-galaxy collection install jomrr.ca
```

## Contents

### Modules

| Name | idempotent | check_mode | Description |
| ---- | ---------- | ---------- | ----------- |
| [`jomrr.ca.authority`](plugins/modules/authority.py) | yes | no | Manage a CA authority certificate |
| [`jomrr.ca.authority_batch`](plugins/modules/authority_batch.py) | yes | yes | Manage authorities and chains in one parent-first batch |
| [`jomrr.ca.certificate`](plugins/modules/certificate.py) | yes | no | Dispatch one managed CA collection certificate to the built-in X.509 profiles |
| [`jomrr.ca.certificate_batch`](plugins/modules/certificate_batch.py) | yes | yes | Dispatch managed CA collection certificates in one batch |
| [`jomrr.ca.certificate_links`](plugins/modules/certificate_links.py) | yes | yes | Link installed certificate artifacts into service directories |
| [`jomrr.ca.chain`](plugins/modules/chain.py) | yes | no | Manage an ordered PEM certificate chain on the managed host |
| [`jomrr.ca.crl`](plugins/modules/crl.py) | yes | no | Manage CA collection certificate revocation lists |
| [`jomrr.ca.crl_batch`](plugins/modules/crl_batch.py) | yes | yes | Manage authority CRLs in one batch |
| [`jomrr.ca.fritzbox_deploy`](plugins/modules/fritzbox_deploy.py) | yes | no | Deploy a FritzBox PEM certificate bundle to FRITZ!OS |
| [`jomrr.ca.publish`](plugins/modules/publish.py) | yes | yes | Publish public AIA/CDP files directly on the CA host |
| [`jomrr.ca.publish_archive`](plugins/modules/publish_archive.py) | yes | no | Create deterministic public AIA/CDP publish archives on the managed host |

### Documentation Fragments

| Name | idempotent | check_mode | Description |
| ---- | ---------- | ---------- | ----------- |
| [`jomrr.ca.authority_definition`](plugins/doc_fragments/authority_definition.py) | n/a | n/a | Shared authority fields for single-module and nested batch documentation. |
| [`jomrr.ca.certificate`](plugins/doc_fragments/certificate.py) | n/a | n/a | Shared certificate dispatch arguments and X.509 return values. |
| [`jomrr.ca.certificate_definition`](plugins/doc_fragments/certificate_definition.py) | n/a | n/a | Static nested certificate schemas for single and batch documentation. |
| [`jomrr.ca.context`](plugins/doc_fragments/context.py) | n/a | n/a | Shared CA execution and file context documentation. |
| [`jomrr.ca.fritzbox`](plugins/doc_fragments/fritzbox.py) | n/a | n/a | Certificate definitions and credential-aware deployment settings. |
| [`jomrr.ca.publication`](plugins/doc_fragments/publication.py) | n/a | n/a | Authority definitions accepted by public artifact publishers. |

### Filter Plugins

| Name | idempotent | check_mode | Description |
| ---- | ---------- | ---------- | ----------- |
| [`jomrr.ca.artifacts`](plugins/filter/artifacts.py) | n/a | n/a | List configured public and opted-in private certificate files |
| [`jomrr.ca.authority_map`](plugins/filter/authority_map.py) | n/a | n/a | Index and validate certificate authorities by name |
| [`jomrr.ca.certificate_check`](plugins/filter/certificate_check.py) | n/a | n/a | Check consumer certificate artifacts and matching keys |
| [`jomrr.ca.certificate_file_contents`](plugins/filter/certificate_file_contents.py) | n/a | n/a | Attach base64 content to certificate installation files |
| [`jomrr.ca.certificate_layout`](plugins/filter/certificate_layout.py) | n/a | n/a | Resolve files, service links and handlers for consumer certificates |
| [`jomrr.ca.host_certificates`](plugins/filter/host_certificates.py) | n/a | n/a | Build certificate definitions from inventory hosts |

## Execution and Requirements

Modules run on the selected managed Linux host, including when delegated
to a dedicated CA host. For CA operations install Python 3.12 and `cryptography>=43` in that
host's Ansible interpreter. PKCS#12 exports (`pfx` and `p12`) additionally
require `asn1crypto>=1.5.1,<2` there to inspect encryption settings.
The controller uses ansible-core 2.20 and
Python 3.12. All filters run on the controller. `certificate_check` uses
the `community.crypto` collection and requires `cryptography` in the
controller's Ansible interpreter.

For consumer deployments, `certificate_layout` resolves source files,
installation paths, service links and handlers. Pass its `sources` and a
mapping of source paths to base64 content to `certificate_check`.
An empty result means that every declared artifact passed the checks.
Apply `certificate_file_contents` to the layout's `files` with that same
mapping to prepare the verified bytes for installation.

Run `jomrr.ca.certificate_links` on each consumer host to link its installed
artifacts into service directories. It needs only Ansible and the Python
standard library there. Use `changed_certificates` to select services to
reload. Check mode predicts the same changes, and diff mode shows link targets.

The modules retain the source role's file layout and certificate profiles.
`authority_batch`, `certificate_batch` and `crl_batch` support check mode:
they predict creation, renewal, `force` and artifact repairs without
writing keys, certificates, CRLs, inventory, sequence numbers or locks.
`publish` predicts directory, content and permission changes without
writes; its source artifacts must already exist.
Other modules are skipped in check mode; diff mode is not implemented.
Repeated execution is idempotent unless
renewal is due, requested attributes differ, or `force` is set.

Check mode reads existing state under shared locks where lock files exist.
It does not create missing locks, so first-run predictions are snapshots.
A missing issuer is reported as pending creation; validation that needs
its future material or inventory is deferred. CRL generation paths remain
empty until that issuer exists. Predicted CRL numbers are not reserved.
Stored inventory contains stable metadata and policies. Time-dependent
validity, remaining days and renewal status are calculated in read views,
so a new day alone does not change the inventory or a batch result.

## Authority and Certificate Lifecycle

`jomrr.ca.authority_batch` creates or renews the authority graph and its
chains in one invocation, sorting parents before children and resolving
parent credentials from the same authority list. It shares issuance and
chain logic with the standalone `jomrr.ca.authority` and `jomrr.ca.chain`
modules. With the single modules, create parents before children and
generate issuing chains before issuing leaf certificates.
`jomrr.ca.certificate` and `jomrr.ca.certificate_batch` share profiles for
TLS servers and clients, EAP-TLS, identity, MSKDC, FRITZ!Box and issuing CA
certificates. To sign an external issuing CA CSR, use `type: issuing_ca`
with `csr_path` or `csr_content` and set
`certificate_types.issuing_ca.issuer` to the managed root. The profile
supplies CA constraints and signing usages, with no EKU or SAN defaults;
the private key stays with the external CA. See the
[external issuing CA example](docs/certificate.md#sign-an-external-issuing-ca-with-the-root).
Supply `certificate_types` and `authorities` explicitly; these modules do
not load the standalone role's defaults.

`jomrr.ca.crl_batch` manages all configured authority CRLs in one call,
independently of authority issuance. Each authority retains its own locks,
lifetime, renewal window and digest; `revocations` maps authority names to
their declarations. It shares the generation and revocation engine with
`jomrr.ca.crl`, resolving names, fingerprints and serials from inventory. `jomrr.ca.publish` writes public AIA/CDP files
directly into a webroot on the CA host. `jomrr.ca.publish_archive` builds
a deterministic archive for transfer to other hosts. Both select the same
retained issuer generations. Transfer and web serving are separate tasks.
Direct publication manages the webroot, `aia` and `crl` directories with
`owner`, `group` and `directory_mode` (default `0755`).

Certificate and CRL comparisons use public material; issuer keys are
decrypted only when signing is needed. Batch modules share signer material
per issuer. Private-file fingerprints in the inventory allow unchanged
CA runs without key decryption after a normal run has recorded existing
keys. RSA validation is skipped for unchanged keys inside `base_dir` with
a receipt from generation or full validation. Unknown keys, changed bytes
and keys outside `base_dir` retain validation. See
[lazy private keys](docs/x509.md#lazy-private-keys).

Keep issuer passphrases and optional PKCS#12 passwords in Ansible Vault.
Renewal and revocation state lives below `base_dir`; preserve this state
together with the CA keys and certificates. FRITZ!Box deployment requires
network access from the managed host and an account allowed to import
certificates. FRITZ!Box uses a self-signed certificate by default, so
`validate_certs` defaults to `false`, as in the source role. Set it to
`true` when the managed host trusts the device certificate.

## Certificates from Inventory Hosts

Build certificate definitions from short inventory host names:

```yaml
ca_certificates: >-
  {{ groups['webservers'] | jomrr.ca.host_certificates(hostvars, 'example.test') }}
```

Each selected host needs an IPv4 or IPv6 `ansible_host`. The result is
sorted by name and includes the full and short DNS names plus the IP SAN.
Defaults are `key_type: P-384` and
`formats: [pem, der, txt, fullchain]`; both can be overridden.
A host's `fqdn` variable replaces `<host>.<domain>`; omit the domain
argument when every selected host has `fqdn`. Host-specific
`ca_certificate` dictionaries override defaults such as `type`,
`key_type` or `formats`, and forward additional certificate options.
Choose different host-variable names with the keyword parameters
`fqdn_var='inventory_fqdn'` and `overrides_var='pki_certificate'`.
Their `san` lists extend the automatic SANs without duplicates.
Other lists and dictionaries replace the corresponding value completely.
Pass the result to `certificate_batch.certificates`, with
`certificate_types.<type>.issuer` selecting the CA for each resulting type.
See [host_certificates](docs/host_certificates.md) for the full output.

## Artifact Manifests

Use the definitions passed to the issuance modules to list their files:

```yaml
ca_files: "{{ ca_certificates | jomrr.ca.artifacts(ca_authorities) }}"
```

Each entry contains `src` (relative to `base_dir`), `owner` (the object
name), `format` and `secret`. Authorities contribute PEM and requested
DER, CER and TXT exports; certificates contribute PEM, chain and selected
public formats. Set `publish_private: true` on a certificate to include
its local key and requested private exports with `secret: true`.
This only controls the manifest; it does not create or publish files.
The filter requires the default layout without a custom `output_dir`.
See [artifacts](docs/artifacts.md) for defaults, aliases and examples.

## Example

```yaml
- name: Create a root authority on the CA host
  hosts: ca
  tasks:
    - name: Create root authority
      jomrr.ca.authority:
        base_dir: /srv/pki/example
        name: root
        common_name: Example Root CA
        days: 3650
        key_passphrase: "{{ vault_root_passphrase }}"
```

Use `ansible-doc jomrr.ca.authority` for parameters and examples. Each
module has its own documentation and can be called without a role.

The complete port of the source role's module and utility documentation
starts at [docs/index.md](docs/index.md). For certificate modules, pass
`owner` and `group` explicitly, as the standalone role does.

## Source

Extracted from the `jomrr.ca` standalone role and licensed under
GPL-3.0-or-later.
The consumer layout, file content and PEM inspection filters originate
from the standalone `jomrr.certificates` role.

## References

- [Collection documentation](https://github.com/jomrr/ansible-collection-ca)

## Author

- Jonas Mauer

## License

License: GPL-3.0-or-later.
See [LICENSE](LICENSE) for the full license text.

Copyright (c) 2026 Jonas Mauer.
