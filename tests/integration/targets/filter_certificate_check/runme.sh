#!/usr/bin/env bash
set -euo pipefail

ansible-galaxy collection install -r ../../requirements.yml -p ./collections
export ANSIBLE_COLLECTIONS_PATH="$PWD/collections:${ANSIBLE_COLLECTIONS_PATH}"
ansible-playbook -i "$INVENTORY_PATH" test.yml "$@"
