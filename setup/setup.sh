#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# Funhau5 setup: runs the setup's sections (Ansible) on the main server, from
# the folder this script is in: the setup/ folder of the install's checkout
# (normally /opt/funhau5/src/setup), with the Midway in ../midway. Run as
# root:
#
#   bash /opt/funhau5/src/setup/setup.sh [--tags LIST] [--check] [--delete-failed-vm]
#
# Needs /etc/funhau5/install.json (written by Stage 1: the operator's name,
# the channel, the release, where it comes from) and ansible-core. Appends to
# the log /var/log/funhau5/setup.log (root only; secrets never go into it).
# Each section's summary is kept in /var/lib/funhau5/setup/ and shown at the
# end. Running it again applies everything again (safe to repeat).

set -Eeuo pipefail
# C.UTF-8: plain C behaviour, but Ansible refuses to run without UTF-8.
export LC_ALL=C.UTF-8

readonly LOG=/var/log/funhau5/setup.log
readonly INSTALL=/etc/funhau5/install.json
readonly SUMMARIES=/var/lib/funhau5/setup
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly HERE

usage() {
  cat <<EOF
Funhau5 setup: runs the setup's sections on the main server.

Usage: setup.sh [--tags LIST] [--check] [--delete-failed-vm]

  --tags LIST  run only these sections, comma-separated, in this order:
               base, midway (both: bootstrap), tools, firewall, logs,
               resolver, exports, desktop
  --check      dry run: show what would change, change nothing
  --delete-failed-vm
               if the firewall section fails after building the firewall VM,
               delete it and undo everything that run made (default for now:
               keep the VM for diagnostics)
  -h, --help   show this help
EOF
}

log() {
  printf '%s\n' "$*"
  printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG"
}

# Exit codes: 1 a failure, 2 a wrong option, 3 a code problem (the playbooks
# fail their syntax check: running again won't help).
die() {
  printf 'ERROR: %s\n' "$1" >&2
  [[ -w $LOG ]] && printf '%s ERROR: %s\n' "$(date '+%F %T')" "$1" >>"$LOG"
  exit "${2:-1}"
}

# The release: setup/VERSION, plus as semantic versioning's build metadata
# the dev sync's mark when the files were pushed rather than checked out, or
# on dev (no release tags, T-099) the checkout's commit.
release() {
  local version commit
  version=$(tr -d '[:space:]' <"$HERE/VERSION")
  if [[ -f $HERE/../.pushed ]]; then
    version+="+$(tr -d '[:space:]' <"$HERE/../.pushed")"
  elif [[ $version == *-dev ]] && commit=$(git -C "$HERE/.." rev-parse --short=7 HEAD 2>/dev/null); then
    version+="+$commit"
  fi
  printf '%s' "$version"
}

summary() {
  local part
  log ""
  log "Setup ($1) is done."
  for part in base midway firewall resolver; do
    [[ -f $SUMMARIES/$part-summary.txt ]] || continue
    log ""
    while IFS= read -r line; do log "$line"; done <"$SUMMARIES/$part-summary.txt"
  done
  log ""
  if [[ -f /run/reboot-required ]]; then
    log "A reboot is needed to finish the upgrade (not done automatically): reboot"
  fi
  log "Log: $LOG"
}

main() {
  local check="" args=() version
  while (($#)); do
    case $1 in
      --tags)
        [[ ${2:-} =~ ^[a-z0-9_,]+$ ]] || {
          usage >&2
          return 2
        }
        args+=(--tags "$2")
        shift
        ;;
      --check)
        check=yes
        args+=(--check --diff)
        ;;
      --delete-failed-vm) args+=(-e firewall_keep_failed_vm=false) ;;
      -h | --help) usage && return 0 ;;
      *) usage >&2 && return 2 ;;
    esac
    shift
  done

  ((EUID == 0)) || die "Run setup.sh as root."
  [[ -f $INSTALL ]] || die "$INSTALL is missing (Stage 1 writes it)."
  [[ -f $HERE/site.yml && -f $HERE/VERSION ]] || die "$HERE is not a setup folder (no site.yml or VERSION)."
  [[ -f $HERE/../midway/funhau5_midway/__init__.py ]] || die "The Midway is missing from $(dirname "$HERE")/midway."
  command -v ansible-playbook >/dev/null || die "ansible-playbook not found (install ansible-core)."

  mkdir -p "$(dirname "$LOG")" # its owner and mode come from the midway section
  [[ -f $LOG ]] || install -m 0600 /dev/null "$LOG"
  version=$(release)
  log "Funhau5 setup $version, from $HERE${args[*]:+ (${args[*]})}"

  args+=(-e "funhau5_log=$LOG" -e "funhau5_version=$version")
  export ANSIBLE_CONFIG="$HERE/ansible.cfg" ANSIBLE_LOG_PATH="$LOG"
  cd "$HERE"
  ansible-playbook --syntax-check "${args[@]}" site.yml >>"$LOG" 2>&1 ||
    die "The playbooks failed their syntax check. Details are in $LOG" 3
  ansible-playbook "${args[@]}" site.yml ||
    die "Setup stopped: a step failed (see above). Details are in $LOG"
  if [[ -n $check ]]; then
    log "Dry run done: nothing was changed. Log: $LOG"
  else
    summary "$version"
  fi
}

main "$@"
