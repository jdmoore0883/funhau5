#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# Funhau5 bootstrap: on the main server, installs ansible-core, runs the base
# and midway sections (what the Midway needs), then hands the rest to the
# Midway: it writes the setup queue (/var/lib/funhau5/setup/queue.json), which
# the Midway's job worker runs one section at a time, with its progress on the
# Midway's Setup page and in the VM's Notes in Proxmox. Started by Stage 1's
# first boot, or by hand as root:
#
#   bash /opt/funhau5/src/setup/bootstrap.sh [--sections LIST]
#
# --sections: the sections to queue, comma-separated, in setup's order
# (default: every one after the Midway). Running it again queues them again.
# Needs /etc/funhau5/install.json (written by Stage 1).

set -Eeuo pipefail
export LC_ALL=C.UTF-8

readonly QUEUE_DIR=/var/lib/funhau5/setup
# portspoof: the opening act, Portspoof built and started by the Midway itself.
readonly ORDER=(tools firewall resolver logs exports desktop portspoof)
readonly INSTALL=/etc/funhau5/install.json
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly HERE

die() {
  printf 'ERROR: %s\n' "$1" >&2
  exit "${2:-1}"
}

# The sections asked for, checked and put in setup's order.
sections_of() {
  local asked=",$1," name out=()
  for name in "${ORDER[@]}"; do
    if [[ $asked == *",$name,"* ]]; then
      out+=("$name")
      asked=${asked//,$name,/,}
    fi
  done
  [[ ${asked//,/} == "" ]] || die "Unknown sections: ${asked//,/ }(use: ${ORDER[*]})" 2
  ((${#out[@]})) || die "No sections given." 2
  printf '%s\n' "${out[@]}"
}

write_queue() {
  local id=$1 tmp json="" name
  shift
  for name in "$@"; do json+="${json:+, }\"$name\""; done
  install -d -m 0755 "$QUEUE_DIR"
  tmp=$(mktemp "$QUEUE_DIR/.queue.XXXXXX")
  printf '{"id": "%s", "sections": [%s]}\n' "$id" "$json" >"$tmp"
  chmod 0644 "$tmp"
  mv "$tmp" "$QUEUE_DIR/queue.json"
}

main() {
  local list sections=() id address
  list=$(
    IFS=,
    echo "${ORDER[*]}"
  )
  while (($#)); do
    case $1 in
      --sections)
        [[ ${2:-} =~ ^[a-z,]+$ ]] || die "--sections needs a comma-separated list." 2
        list=$2
        shift
        ;;
      -h | --help)
        sed -n '5,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        return 0
        ;;
      *) die "Unknown option: $1 (see --help)" 2 ;;
    esac
    shift
  done
  local checked
  checked=$(sections_of "$list") || exit 2
  mapfile -t sections <<<"$checked"

  ((EUID == 0)) || die "Run bootstrap.sh as root."
  [[ -f $INSTALL ]] || die "$INSTALL is missing (Stage 1 writes it)."

  if ! command -v ansible-playbook >/dev/null; then
    echo "Installing ansible-core..."
    DEBIAN_FRONTEND=noninteractive apt-get -q -o DPkg::Lock::Timeout=600 update
    DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=600 \
      install --no-install-recommends ansible-core
  fi

  bash "$HERE/setup.sh" --tags base,midway

  id="$(tr -d '[:space:]' <"$HERE/VERSION")-$(date -u +%Y%m%dT%H%M%SZ)"
  write_queue "$id" "${sections[@]}"
  address=$(ip -4 -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  echo ""
  echo "The Midway takes it from here: ${sections[*]}."
  echo "Follow it on its Setup page: https://${address:-<this VM>}/setup"
  echo "From a shell: funhau5-setup --status"
}

main "$@"
