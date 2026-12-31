#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 jdmoore0883
#
# Funhau5 Rollout: turns an empty Proxmox VE host into a host running one
# Debian base VM. Run it as root on the Proxmox host (web shell or SSH).
#
# What it changes on your host, and nothing else:
#   - keeps its files in /var/lib/funhau5-stage1/: saved answers
#     (stage1.conf), progress (stage1.state), a log (stage1.log) and a copy of
#     itself (rollout.sh) for its work, which runs after the settings screen as
#     the systemd unit "funhau5-stage1": closing the window doesn't stop it;
#   - fetches the host's tools (the repo's rigging/ folder, at this release's
#     tag) into /var/lib/funhau5-stage1/rigging/ before changing anything, and
#     installs them from there (the scripts and units named below); what each
#     needs to know about this install is in a file in /etc/funhau5/;
#   - keeps the Debian cloud image on the "local" storage, where the web UI
#     shows it (local > Import) for reuse: turns on that storage's "Import"
#     content type if it is off, and saves the image in its import/ folder;
#   - turns on the "Backup" content type on "local" if it is off: each
#     honeypot's clean backup is kept there, restored when it is reset;
#   - turns on the "Snippets" content type on "local" if it is off, and saves
#     a small cloud-init file there (snippets/funhau5-stage1.yaml) that
#     installs the QEMU guest agent in the VM (so Proxmox can show its
#     address) and git, allows SSH password logins in the VM, writes
#     /etc/funhau5/install.json there (the operator, channel and release) and
#     a service, funhau5-bootstrap, that once first boot is done fetches this
#     release of Funhau5 from GitHub into /opt/funhau5/src and runs its
#     bootstrap: the VM then sets itself up as the main server, followed in
#     its web UI, the Midway. It also hands the VM its Proxmox API access
#     (below), so the file is readable by root only;
#   - API access for the VM (Stage 2 and the Midway, the Funhau5 web UI, use it): a pool
#     "funhau5" for every Funhau5 guest; a Proxmox user "stagemanager@pve"
#     with no password (it can't log in) and one API token, "main"; five
#     roles "Funhau5-*" giving it only what it needs, on its pool, this node
#     (network bridges), the "local" storage, the VM storage and the local
#     network zone; and a read-only user "midway@pve" (no password, no login)
#     with one API token, "readonly", that can see (not change) the whole
#     host, for the Midway's figures. Both tokens are replaced each time the
#     VM is built;
#   - your own Proxmox web UI login, "ringmaster@pam", with the same password
#     as the VM's user: a Linux user "ringmaster" on the host with no home and
#     no shell (/usr/sbin/nologin), kept out of SSH by
#     /etc/ssh/sshd_config.d/funhau5-ringmaster.conf (DenyUsers). It can
#     manage the guests in the "funhau5" pools, use the bridges and the
#     "local" and VM storages, and see (not change) the rest of the host; one
#     more role, "Funhau5-Operator-Storage". Its password follows the VM's:
#     /usr/local/sbin/funhau5-ringmaster-sync, every minute
#     (funhau5-ringmaster-sync.timer), reads the hash from the VM through its
#     guest agent and sets it here when it changed. A ringmaster@pve login
#     from an earlier Rollout is removed;
#   - a standby way out for the host: /usr/local/sbin/funhau5-standby-route,
#     at boot and every minute (funhau5-standby-route.timer), keeps a default
#     route through the gatekeeper (203.0.113.1) on the LAN 1 bridge, at
#     metric 2048, below the host's own, once the setup has made that bridge;
#   - the back gate, the recovery way in: /usr/local/sbin/funhau5-backgate
#     (state in
#     /var/lib/funhau5-backgate/) closes it (the host's own address off the
#     bridge: everything through WAN 1, the normal state) and opens it again;
#     funhau5-backgate-watch.timer, every 15 seconds, opens it again after an
#     unconfirmed close (10 minutes) and keeps the console's login screen
#     (/etc/issue.d/funhau5.issue) up to date. A fresh install leaves it open;
#   - IPv6 off on every interface but loopback
#     (/etc/sysctl.d/90-funhau5-no-ipv6.conf);
#   - creates one VM, named "b1g70p" (also its hostname), tagged "funhau5" and
#     in the "funhau5" pool, with its disk and cloud-init
#     drive on the storage you choose and one network card on the bridge you
#     choose; starts it now and at every boot.
#   - host settings, each one optional (a checklist, all ticked by default):
#     - switches to Proxmox's free "no-subscription" package repository:
#       adds /etc/apt/sources.list.d/proxmox.sources (and a Ceph entry if Ceph
#       is configured), adds "Enabled: no" to the enterprise entries, then
#       runs apt-get update (no upgrade), with rigging/funhau5-repos (run, not
#       installed);
#     - removes the "No valid subscription" pop-up: patches proxmoxlib.js with
#       /usr/local/sbin/funhau5-no-nag, which /etc/apt/apt.conf.d/86funhau5-no-nag
#       runs again after upgrades;
#     - only if the host has a lid switch (a laptop): keeps running with the
#       lid closed, via /etc/systemd/logind.conf.d/funhau5-lid.conf. If the
#       setting isn't in effect at the end, it offers to reboot the host.
#     Hosts with an active subscription keep their repositories and pop-up.
#
# Running it again follows the work while it runs, or resumes. Once
# everything is complete it offers the summary again, reset
# (build the VM again) or uninstall. Both also remove the rest of Funhau5:
# what the main server's setup made, found by its marks (see --help).
# "rollout.sh --uninstall" removes the VM,
# Rollout's files, its cloud-init file, the API access (users, tokens, roles;
# the pool only if empty) and the ringmaster login (with its Linux user, the
# sync and the SSH drop-in), the standby route, the back gate's tool and the
# IPv6 setting at any time (opening the back gate first); "--purge" also removes
# the Debian image. The host settings and the content types are left as they are.
# As the base VM, it only ever touches a VM that has the "funhau5" tag AND the
# VM ID it recorded itself; other guests only with the tag, in its pools.
#
# Unattended use: see --help. FUNHAU5_PASSWORD_FILE sets the password from a
# root-only file; otherwise unattended runs generate one.

set -Eeuo pipefail
export LC_ALL=C

readonly STAGE1_VERSION="0.1.0-dev"
readonly CHANNEL="dev"
# What this install fetches (T-083): this release's tag in the public repo;
# on dev, which has no tags (T-099), the dev branch's newest commit, asked
# for once at the start (release_ref) so the host's tools and the VM's
# checkout are the same build.
readonly STAGE1_RELEASE="v$STAGE1_VERSION"
readonly REPO_URL="https://github.com/jdmoore0883/funhau5.git"
readonly BRANCH_API="https://api.github.com/repos/jdmoore0883/funhau5/commits/$CHANNEL"
# The host's own tools (rigging/ in the repo, T-096), fetched from that
# release at the start, before any change, and kept in $WORKDIR/rigging.
readonly RAW_URL="https://raw.githubusercontent.com/jdmoore0883/funhau5"
RELEASE_REF="" # the tag or commit fetched, from release_ref
readonly RIGGING_FILES=(funhau5-backgate funhau5-backgate-watch.service funhau5-backgate-watch.timer
  funhau5-ringmaster-sync funhau5-ringmaster-sync.service funhau5-ringmaster-sync.timer
  funhau5-standby-route funhau5-standby-route.service funhau5-standby-route.timer
  funhau5-no-nag funhau5-repos)
readonly SRC_DIR="/opt/funhau5/src"               # in the VM
readonly INSTALL_FILE="/etc/funhau5/install.json" # in the VM
readonly BOOTSTRAP_UNIT="funhau5-bootstrap"       # in the VM
readonly UNIT="funhau5-stage1"                    # Rollout's work, on the host
readonly RUN_DIR="/run/funhau5-stage1"            # the password, until used (RAM only)
readonly TAG="funhau5"
readonly VM_NAME="b1g70p"
readonly VM_USER="ringmaster"
readonly MIN_PVE_MAJOR=9
readonly MIN_CORES=4
readonly MIN_HOST_RAM_MIB=7000 # an "8 GB" host reports a little less
readonly DEBIAN_URL="https://cloud.debian.org/images/cloud/trixie/latest"
readonly PVE_JS="/usr/share/javascript/proxmox-widget-toolkit/proxmoxlib.js"
readonly NAG_SCRIPT="/usr/local/sbin/funhau5-no-nag"
readonly NAG_HOOK="/etc/apt/apt.conf.d/86funhau5-no-nag"
readonly LID_CONF="/etc/systemd/logind.conf.d/funhau5-lid.conf"
readonly IMAGE_STORE="local"
readonly SNIPPET="funhau5-stage1.yaml"
readonly POOL="funhau5"
# The firewall VM's own pool (T-034): only there may the token run commands
# in a guest through its agent (Stage 2's guest_exec, for set_login).
readonly FW_POOL="funhau5-firewall"
readonly API_USER="stagemanager@pve"
readonly API_TOKEN="main"
readonly API_PORT=8006
readonly API_FILE="/etc/funhau5/secrets/proxmox-token" # in the VM
# The Midway's read-only access: sees the whole host, changes nothing. Stage 2
# moves its file to the Midway's own folder.
readonly RO_USER="midway@pve"
readonly RO_TOKEN="readonly"
readonly RO_ROLE="PVEAuditor"
readonly RO_FILE="/etc/funhau5/secrets/proxmox-readonly" # in the VM
# The operator's own Proxmox web UI login (T-034): a Linux user on the host
# (PAM), its password taken from the VM's. Runs the pools' guests, uses the
# bridges and the two storages, sees the host; can't make bridges.
readonly OP_USER="$VM_USER@pam"
readonly OLD_OP_USER="$VM_USER@pve" # before T-034: removed
readonly OP_COMMENT="Funhau5 operator (Proxmox web UI only)"
readonly OP_ROLE="Funhau5-Operator-Storage"
readonly OP_ROLE_PRIVS="Datastore.AllocateSpace,Datastore.AllocateTemplate,Datastore.Audit"
readonly OP_ACLS=("/pool/$POOL PVEAdmin" "/pool/$FW_POOL PVEAdmin" "/ PVEAuditor"
  "/storage/local $OP_ROLE" "/storage/<disks> $OP_ROLE" "/sdn/zones/localnetwork PVESDNUser")
readonly SYNC_SCRIPT="/usr/local/sbin/funhau5-ringmaster-sync"
readonly SYNC_CONF="/etc/funhau5/ringmaster-sync.conf"
readonly SYNC_UNIT="/etc/systemd/system/funhau5-ringmaster-sync"
readonly SSH_DROPIN="/etc/ssh/sshd_config.d/funhau5-ringmaster.conf"
# The host's standby way out (T-094): a default route through the gatekeeper
# on LAN 1, below the bridge's own (a higher metric), kept by a timer since
# the setup makes the LAN 1 bridge later. Zone 1's addresses are fixed.
readonly STANDBY_SCRIPT="/usr/local/sbin/funhau5-standby-route"
readonly STANDBY_CONF="/etc/funhau5/standby-route.conf"
readonly STANDBY_UNIT="/etc/systemd/system/funhau5-standby-route"
readonly LAN1_HOST="203.0.113.5"
readonly LAN1_GATEKEEPER="203.0.113.1"
readonly STANDBY_METRIC=2048
# The back gate (T-094): its settings in a file Rollout writes, a timer for
# the self-undo and the login screen.
readonly BACKGATE_SCRIPT="/usr/local/sbin/funhau5-backgate"
readonly BACKGATE_CONF="/etc/funhau5/backgate.conf"
readonly BACKGATE_UNIT="/etc/systemd/system/funhau5-backgate-watch"
readonly BACKGATE_DIR="/var/lib/funhau5-backgate"
readonly BACKGATE_ISSUE="/etc/issue.d/funhau5.issue"
readonly GK_NAME="g473k33p3r" # the gatekeeper, as the setup names it
# IPv6 off on every interface but loopback (2026-12-27).
readonly NO_IPV6_CONF="/etc/sysctl.d/90-funhau5-no-ipv6.conf"
readonly PASSWORD_MIN=8 # Proxmox's limits for its own users' passwords
readonly PASSWORD_MAX=64
# Roles and what each may do. A role is one set of privileges, so each path
# gets its own: "<role> <path> <privileges>" (<node> and <disks> are filled in).
readonly API_ROLES=(
  "Funhau5-Node /nodes/<node> Sys.Audit,Sys.Modify"
  "Funhau5-Guests /pool/$POOL VM.Allocate,VM.Audit,VM.PowerMgmt,VM.Config.Disk,VM.Config.CDROM,VM.Config.CPU,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.Config.Cloudinit,VM.Config.HWType,VM.GuestAgent.Audit,VM.Backup"
  "Funhau5-Firewall /pool/$FW_POOL VM.Allocate,VM.Audit,VM.PowerMgmt,VM.Config.Disk,VM.Config.CDROM,VM.Config.CPU,VM.Config.Memory,VM.Config.Network,VM.Config.Options,VM.Config.Cloudinit,VM.Config.HWType,VM.GuestAgent.Audit,VM.Backup,VM.GuestAgent.Unrestricted"
  "Funhau5-Images /storage/local Datastore.AllocateTemplate,Datastore.Audit,Datastore.Allocate,Datastore.AllocateSpace"
  "Funhau5-Disks /storage/<disks> Datastore.AllocateSpace,Datastore.Audit"
  "Funhau5-Network /sdn/zones/localnetwork SDN.Use"
)
readonly AGENT_WAIT=300 # seconds to wait for the guest agent to report an address
readonly SETUP_WAIT=900 # seconds to wait for the VM's setup to start

readonly WORKDIR="/var/lib/funhau5-stage1"
readonly OLD_WORKDIR="$PWD/funhau5-stage-1" # before T-083: moved once
readonly CONF="$WORKDIR/stage1.conf"
readonly STATE="$WORKDIR/stage1.state"
readonly LOG="$WORKDIR/stage1.log"
readonly RESULT="$WORKDIR/stage1.result"
readonly RIG_DIR="$WORKDIR/rigging"

readonly ANSWER_KEYS=(FUNHAU5_STORAGE FUNHAU5_BRIDGE FUNHAU5_CORES
  FUNHAU5_MEMORY FUNHAU5_BALLOON FUNHAU5_SHARES FUNHAU5_DISK FUNHAU5_SSH_KEY
  FUNHAU5_HOST_REPO FUNHAU5_HOST_NAG FUNHAU5_HOST_LID)
readonly OPTION_KEYS=(FUNHAU5_UNATTENDED FUNHAU5_ALLOW_DESTROY FUNHAU5_ACTION
  FUNHAU5_REMOVE_LOG FUNHAU5_ALLOW_REBOOT FUNHAU5_PASSWORD_FILE FUNHAU5_SOURCE
  FUNHAU5_HOST_SRC)

ARCH=""
IMAGE_PATH=""
VM_PASSWORD="" # entered on the settings screen, or generated; never saved
PASSWORD_GENERATED=no
LID_REBOOT=no
ERRORS=""
NODE=""
API_HOST=""
API_FINGERPRINT=""
API_SECRET="" # handed to the VM in the cloud-init file only; never logged
RO_SECRET=""  # the same, for the read-only token
TOKEN_SECRET="" # add_token's answer
STATE_VMID=""
STATE_STATUS=""
SETUP_STATE=""
RESULT_STATUS=""
RESULT_SETUP=""
RESULT_LID_REBOOT=""

usage() {
  cat <<'EOF'
Funhau5 Rollout: creates the Funhau5 base VM on this Proxmox VE host.

Usage: rollout.sh [--uninstall [--purge] | --help]

  (no option)   build the base VM, follow a run still going, or resume
  --uninstall   remove the base VM, the rest of Funhau5 (below), Rollout's
                files, its cloud-init file, the API access (users
                stagemanager@pve and midway@pve, their tokens, the Funhau5-*
                roles, the funhau5 and funhau5-firewall pools if empty) and
                the Proxmox login ringmaster@pam (its Linux user, sync and SSH
                drop-in). The log can stay; the Debian image stays on the
                "local" storage (local > Import) and host settings are left as
                they are.
  --purge       with --uninstall: also remove the Debian image
  --help        show this help

The rest of Funhau5, removed on a reset and on uninstall: the guests tagged
"funhau5" in its pools (gatekeeper, firewall, resolver, honeypots), the
bridges whose comment is "Funhau5" or starts with "Funhau5 ", the honeypots'
clean backups, the VM honeypots' image and the setup's leftover files on
"local". Nothing without those marks is touched; other downloaded images stay.

Its files are in /var/lib/funhau5-stage1/. After the settings screen its work
runs as the systemd unit funhau5-stage1: closing the window doesn't stop it,
and running rollout.sh again follows it. The VM gets the next free VM ID.

Answers can come from environment variables or from KEY="value" lines in
/var/lib/funhau5-stage1/stage1.conf (environment wins). Defaults in brackets.

  FUNHAU5_STORAGE        storage for the VM disks [local-lvm, or the first suitable]
  FUNHAU5_BRIDGE         network bridge, DHCP [vmbr0, or the first bridge]
  FUNHAU5_CORES          vCPUs [2]
  FUNHAU5_MEMORY         RAM in MiB [4096]
  FUNHAU5_BALLOON        minimum RAM in MiB (ballooning) [2048]
  FUNHAU5_SHARES         memory shares [2000]
  FUNHAU5_DISK           disk size in GiB [20]
  FUNHAU5_SSH_KEY        SSH public key for user ringmaster [none]
  FUNHAU5_HOST_REPO      yes/no: use the no-subscription repository [yes]
  FUNHAU5_HOST_NAG       yes/no: remove the subscription pop-up [yes]
  FUNHAU5_HOST_LID       yes/no: ignore the laptop lid, if there is one [yes]

  FUNHAU5_UNATTENDED     yes = no menus
  FUNHAU5_ACTION         summary, reset or uninstall, when Rollout is already complete
  FUNHAU5_ALLOW_DESTROY  yes = unattended runs may remove the base VM
  FUNHAU5_REMOVE_LOG     yes = uninstall also removes the log and the folder
  FUNHAU5_ALLOW_REBOOT   yes = unattended runs may reboot the host if the lid
                         setting needs it
  FUNHAU5_PASSWORD_FILE  a file owned by root, readable by root only, whose
                         first line is the password (VM user and Proxmox
                         login) [none: generated]; read, never saved
  FUNHAU5_SOURCE         github = the VM fetches this release from GitHub;
                         push = it waits for a copy put in /opt/funhau5/src
                         by hand (development) [github]
  FUNHAU5_HOST_SRC       a folder holding the host's tools (rigging/), used
                         instead of fetching them from GitHub (development)
                         [none: fetched]
EOF
}

# ---------------------------------------------------------------- helpers

log() {
  printf '%s\n' "$*"
  if [[ -d $WORKDIR ]]; then
    printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG"
  fi
}

die() {
  log "ERROR: $*"
  exit 1
}

cancelled() {
  log "Cancelled."
  exit 1
}

on_error() {
  log "ERROR: a command failed (line $1). Details are in $LOG"
}
trap 'on_error $LINENO' ERR

# Run a command, logging it and its output.
run() {
  log "+ $*"
  "$@" >>"$LOG" 2>&1
}

interactive() { [[ ${FUNHAU5_UNATTENDED:-} != yes ]]; }

wt() { whiptail --backtitle "Funhau5 Rollout ($STAGE1_VERSION)" "$@" 3>&1 1>&2 2>&3; }

int_between() { [[ $1 =~ ^[0-9]+$ ]] && ((10#$1 >= $2 && 10#$1 <= $3)); }

# Read KEY="value" lines without executing the file. Only the listed keys are
# accepted; a variable that already has a value (e.g. from the environment) wins.
read_kv() {
  local file=$1 line key value
  shift
  [[ -f $file ]] || return 0
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    if [[ $line != *=* ]]; then
      log "Ignoring a line without '=' in $file"
      continue
    fi
    key=${line%%=*}
    key=${key//[[:space:]]/}
    value=${line#*=}
    value=${value#\"}
    value=${value%\"}
    if [[ $key =~ ^[A-Z0-9_]+$ && " $* " == *" $key "* ]]; then
      [[ -n ${!key:-} ]] || printf -v "$key" '%s' "$value"
    else
      log "Ignoring unknown setting '$key' in $file"
    fi
  done <"$file"
}

write_answers() {
  local key
  {
    printf '# Funhau5 Rollout answers, saved %s\n' "$(date '+%F %T')"
    for key in "${ANSWER_KEYS[@]}"; do
      printf '%s="%s"\n' "$key" "${!key}"
    done
  } >"$CONF"
}

write_state() {
  STATE_VMID=$1
  STATE_STATUS=$2
  printf 'STATE_VMID="%s"\nSTATE_STATUS="%s"\n' "$1" "$2" >"$STATE"
}

# ---------------------------------------------------------------- host facts

storage_list() { pvesm status --content images 2>/dev/null | awk 'NR > 1 && $3 == "active" {print $1}'; }
storage_free_gib() { pvesm status --storage "$1" 2>/dev/null | awk 'NR == 2 {print int($6 / 1048576)}'; }
bridge_list() { ip -o link show type bridge | awk -F': ' '{print $2}'; }
host_ram_mib() { awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo; }
free_ram_mib() { awk '/^MemAvailable:/ {a = $2} /^MemFree:/ {f = $2} END {print int((a ? a : f) / 1024)}' /proc/meminfo; }

pick_default() { # preferred, then candidates on stdin
  local list
  list=$(cat)
  if grep -qx -- "$1" <<<"$list"; then printf '%s\n' "$1"; else head -n1 <<<"$list"; fi
}

image_name() { printf 'debian-13-genericcloud-%s.qcow2' "$ARCH"; }
image_volid() { printf '%s:import/%s' "$IMAGE_STORE" "$(image_name)"; }
image_path() { pvesm path "$(image_volid)"; }
snippet_volid() { printf '%s:snippets/%s' "$IMAGE_STORE" "$SNIPPET"; }

has_subscription() { grep -qi '^status: *active' <<<"$(pvesubscription get 2>/dev/null)"; }

# A lid switch is an input device with the SW_LID bit (bit 0 of the "SW"
# bitmap): exactly what systemd-logind reacts to. No such device, no lid.
has_lid() {
  awk 'BEGIN { RS = "" }
    match($0, /B: SW=[0-9a-f]+/) {
      v = substr($0, RSTART + 5, RLENGTH - 5)
      if (index("13579bdf", substr(v, length(v), 1))) found = 1
    }
    END { exit !found }' /proc/bus/input/devices 2>/dev/null
}

# What systemd-logind is actually using now, not just what the files say.
lid_in_effect() {
  local p v
  for p in HandleLidSwitch HandleLidSwitchExternalPower HandleLidSwitchDocked; do
    v=$(busctl get-property org.freedesktop.login1 /org/freedesktop/login1 \
      org.freedesktop.login1.Manager "$p" 2>/dev/null) || return 1
    [[ $v == 's "ignore"' ]] || return 1
  done
}

# ---------------------------------------------------------------- VM facts

vm_exists() { [[ -n $1 ]] && qm status "$1" >/dev/null 2>&1; }
vm_running() { [[ $(qm status "$1" 2>/dev/null) == "status: running" ]]; }
vm_mac() { sed -n 's/^net0: [a-z0-9]*=\([0-9A-Fa-f:]*\),.*/\1/p' <<<"$(qm config "$1" 2>/dev/null)"; }

# First IPv4 address the guest agent reports, other than loopback.
vm_ipv4() {
  qm guest cmd "$1" network-get-interfaces 2>/dev/null |
    grep -Eo '"ip-address" *: *"[0-9]+(\.[0-9]+){3}"' | grep -Eo '[0-9]+(\.[0-9]+){3}' |
    grep -v '^127\.' | head -n1 || true
}

has_tag() { grep -Eq "^tags: (.*;)?$TAG(;|\$)" <<<"$(qm config "$1" 2>/dev/null)"; }

# Ours = the VM ID recorded in the progress file AND the funhau5 tag.
vm_is_ours() { [[ -n $STATE_VMID && $1 == "$STATE_VMID" ]] && has_tag "$1"; }

tagged_vms() {
  local id
  while read -r id; do
    if has_tag "$id"; then printf '%s ' "$id"; fi
  done < <(qm list | awk 'NR > 1 {print $1}')
}

cfg_get() { # config, key, default
  local v
  v=$(sed -n "s/^$2: //p" <<<"$1")
  printf '%s' "${v:-${3:-}}"
}

vm_matches_answers() {
  local cfg
  cfg=$(qm config "$1" 2>/dev/null) || return 1
  [[ $(cfg_get "$cfg" name) == "$VM_NAME" &&
    $(cfg_get "$cfg" cores) == "$FUNHAU5_CORES" &&
    $(cfg_get "$cfg" memory) == "$FUNHAU5_MEMORY" &&
    $(cfg_get "$cfg" balloon) == "$FUNHAU5_BALLOON" &&
    $(cfg_get "$cfg" shares 1000) == "$FUNHAU5_SHARES" &&
    $(cfg_get "$cfg" onboot) == 1 &&
    ",$(cfg_get "$cfg" net0)," == *",bridge=$FUNHAU5_BRIDGE,"* &&
    $(cfg_get "$cfg" scsi0) == "$FUNHAU5_STORAGE:"* ]]
}

# ---------------------------------------------------------------- step 1: preflight

preflight() {
  local major cmd ram
  [[ $(id -u) -eq 0 ]] || die "Please run this as root on the Proxmox host."
  command -v pveversion >/dev/null || die "This doesn't look like a Proxmox VE host (pveversion not found)."
  major=$(pveversion | sed -n 's|^pve-manager/\([0-9]*\)\..*|\1|p')
  [[ $major =~ ^[0-9]+$ ]] || die "Could not read the Proxmox VE version."
  ((major >= MIN_PVE_MAJOR)) ||
    die "Proxmox VE $MIN_PVE_MAJOR.0 or newer is needed (found $major.x). See https://pve.proxmox.com/wiki/Upgrade_from_8_to_9"

  ARCH=$(dpkg --print-architecture)
  case $ARCH in
    amd64) ;;
    *) die "Architecture '$ARCH' is not supported yet (amd64 only for now)." ;;
  esac

  for cmd in curl qm pvesm pvesh pveum pvesubscription whiptail sha512sum sha256sum openssl ip apt-get dpkg systemctl systemd-run journalctl busctl; do
    command -v "$cmd" >/dev/null || die "Required command '$cmd' not found."
  done
  NODE=$(hostname -s)
  [[ -n $NODE && -d /etc/pve/nodes/$NODE ]] || die "Could not find this host's Proxmox node name (tried '$NODE')."

  [[ $(pvesm status --storage "$IMAGE_STORE" 2>/dev/null | awk 'NR == 2 {print $2}') == dir ]] ||
    die "Rollout keeps the Debian image on the '$IMAGE_STORE' storage, which is missing or not a directory storage."

  (($(nproc) >= MIN_CORES)) || die "At least $MIN_CORES CPU cores are needed (found $(nproc))."
  ram=$(host_ram_mib)
  ((ram >= MIN_HOST_RAM_MIB)) || die "At least 8 GB of RAM is needed (found $ram MiB)."

  if interactive && [[ ! -t 0 ]]; then
    die "No terminal for the menus. Run it in the web shell or over SSH, or set FUNHAU5_UNATTENDED=yes."
  fi
}

# ---------------------------------------------------------------- step 2: questions

apply_defaults() {
  : "${FUNHAU5_STORAGE:=$(storage_list | pick_default local-lvm)}"
  : "${FUNHAU5_BRIDGE:=$(bridge_list | pick_default vmbr0)}"
  : "${FUNHAU5_CORES:=2}" "${FUNHAU5_MEMORY:=4096}" "${FUNHAU5_BALLOON:=2048}"
  : "${FUNHAU5_SHARES:=2000}" "${FUNHAU5_DISK:=20}" "${FUNHAU5_SSH_KEY:=}"
  : "${FUNHAU5_HOST_REPO:=yes}" "${FUNHAU5_HOST_NAG:=yes}" "${FUNHAU5_HOST_LID:=yes}"
}

validate_answers() {
  local key_re='^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]+( [^"]*)?$'
  local need_ram free_gib
  ERRORS=""
  grep -qx -- "$FUNHAU5_STORAGE" <<<"$(storage_list)" ||
    ERRORS+="- Storage '$FUNHAU5_STORAGE' isn't active or can't hold VM disks.\n"
  grep -qx -- "$FUNHAU5_BRIDGE" <<<"$(bridge_list)" ||
    ERRORS+="- Network bridge '$FUNHAU5_BRIDGE' not found.\n"
  int_between "$FUNHAU5_CORES" 1 "$(nproc)" ||
    ERRORS+="- vCPUs must be between 1 and $(nproc).\n"
  int_between "$FUNHAU5_MEMORY" 1024 "$(host_ram_mib)" ||
    ERRORS+="- RAM must be between 1024 and $(host_ram_mib) MiB.\n"
  if ! int_between "$FUNHAU5_BALLOON" 0 "$(host_ram_mib)" ||
    { [[ $FUNHAU5_MEMORY =~ ^[0-9]+$ ]] && ((10#$FUNHAU5_BALLOON > 10#$FUNHAU5_MEMORY)); }; then
    ERRORS+="- Minimum RAM must be between 0 (no ballooning) and the RAM size.\n"
  fi
  int_between "$FUNHAU5_SHARES" 0 50000 ||
    ERRORS+="- Memory shares must be between 0 and 50000.\n"
  int_between "$FUNHAU5_DISK" 4 65536 ||
    ERRORS+="- Disk size must be at least 4 GiB.\n"
  if [[ -n $FUNHAU5_SSH_KEY && ! $FUNHAU5_SSH_KEY =~ $key_re ]]; then
    ERRORS+="- That doesn't look like an SSH public key (one line, e.g. 'ssh-ed25519 AAAA... name').\n"
  fi
  [[ "$FUNHAU5_HOST_REPO $FUNHAU5_HOST_NAG $FUNHAU5_HOST_LID" =~ ^(yes|no)\ (yes|no)\ (yes|no)$ ]] ||
    ERRORS+="- FUNHAU5_HOST_REPO, FUNHAU5_HOST_NAG and FUNHAU5_HOST_LID must be yes or no.\n"
  [[ ${FUNHAU5_SOURCE:-github} =~ ^(github|push)$ ]] ||
    ERRORS+="- FUNHAU5_SOURCE must be github or push.\n"
  [[ -z $ERRORS ]] || return 1

  # Normalise numbers (no leading zeros), then check free space and RAM.
  FUNHAU5_CORES=$((10#$FUNHAU5_CORES))
  FUNHAU5_MEMORY=$((10#$FUNHAU5_MEMORY)) FUNHAU5_BALLOON=$((10#$FUNHAU5_BALLOON))
  FUNHAU5_SHARES=$((10#$FUNHAU5_SHARES)) FUNHAU5_DISK=$((10#$FUNHAU5_DISK))
  free_gib=$(storage_free_gib "$FUNHAU5_STORAGE")
  ((${free_gib:-0} >= FUNHAU5_DISK)) ||
    ERRORS+="- Not enough free space on '$FUNHAU5_STORAGE' for a $FUNHAU5_DISK GiB disk.\n"
  if ! vm_exists "$STATE_VMID"; then
    need_ram=$FUNHAU5_BALLOON
    ((need_ram > 0)) || need_ram=$FUNHAU5_MEMORY
    (($(free_ram_mib) >= need_ram)) ||
      ERRORS+="- Not enough free RAM: $need_ram MiB needed, $(free_ram_mib) MiB available.\n"
  fi
  [[ -z $ERRORS ]]
}

yn() { if [[ $1 == yes ]]; then echo "[x]"; else echo "[ ]"; fi; }
flip() { if [[ ${!1} == yes ]]; then printf -v "$1" no; else printf -v "$1" yes; fi; }
line() { printf '%-15s %s' "$1" "$2"; }

ask_value() { # variable, prompt: keeps the old value on Cancel
  local v
  if v=$(wt --title "Base VM" --inputbox "$2" 10 72 "${!1}"); then printf -v "$1" '%s' "$v"; fi
}

ask_list() { # variable, prompt, then tag/description pairs
  local var=$1 text=$2 v
  shift 2
  if v=$(wt --title "Base VM" --notags --default-item "${!var}" --menu "$text" 16 70 6 "$@"); then
    printf -v "$var" '%s' "$v"
  fi
}

# Why a password can't be used, or nothing if it can.
password_problem() {
  if [[ $1 =~ ^[[:space:]] || $1 =~ [[:space:]]$ ]]; then
    echo "The password can't start or end with a space."
  elif ((${#1} < PASSWORD_MIN || ${#1} > PASSWORD_MAX)); then
    echo "The password must be $PASSWORD_MIN to $PASSWORD_MAX characters long (Proxmox's limits)."
  fi
}

# FUNHAU5_PASSWORD_FILE: the first line of a root-only file. The file is left
# in place; the password is never logged or saved.
read_password_file() {
  local f=$FUNHAU5_PASSWORD_FILE p="" problem
  [[ -f $f ]] || die "FUNHAU5_PASSWORD_FILE: '$f' is not a file."
  [[ $(stat -c '%u' -- "$f") == 0 && $(($(stat -c '0%a' -- "$f") & 077)) == 0 ]] ||
    die "FUNHAU5_PASSWORD_FILE: '$f' must be owned by root and readable by root only (chmod 600)."
  IFS= read -r p <"$f" || [[ -n $p ]] || die "FUNHAU5_PASSWORD_FILE: '$f' is empty."
  p=${p%$'\r'}
  problem=$(password_problem "$p")
  [[ -z $problem ]] || die "FUNHAU5_PASSWORD_FILE: $problem"
  VM_PASSWORD=$p
  log "Password: from $f (not logged)."
}

# Typed twice, masked. Empty means generated. Cancel keeps the old value.
ask_password() {
  local p1 p2 problem
  p1=$(wt --title "Base VM" --passwordbox "Password for user '$VM_USER' (SSH and RDP), or leave this empty\nto have one generated and shown at the end. Also your Proxmox web UI\npassword (user '$OP_USER'): $PASSWORD_MIN to $PASSWORD_MAX characters. A generated\npassword has no / + = characters, which can mistype over RDP when\nthe keyboard layouts differ." 13 72) || return 0
  if [[ -z $p1 ]]; then
    VM_PASSWORD=""
    return 0
  fi
  problem=$(password_problem "$p1")
  if [[ -n $problem ]]; then
    wt --title "Please check" --msgbox "$problem Nothing was changed." 8 72 || true
    return 0
  fi
  p2=$(wt --title "Base VM" --passwordbox "Type the password again:" 8 72) || return 0
  if [[ $p1 != "$p2" ]]; then
    wt --title "Please check" --msgbox "The passwords don't match. Nothing was changed." 8 72 || true
    return 0
  fi
  VM_PASSWORD=$p1
}

# Every question on one screen, which is also the confirmation: pick a line
# to change it, or the last line to go ahead.
ask_answers() { # go-ahead label, note
  local go=$1 note=$2 item=go items list s key pw sub=no lid=no
  if has_subscription; then sub=yes; fi
  if has_lid; then lid=yes; fi
  while true; do
    key="none (password only)"
    [[ -z $FUNHAU5_SSH_KEY ]] || key="${FUNHAU5_SSH_KEY:0:40}..."
    pw="generated (shown at the end)"
    [[ -z $VM_PASSWORD ]] || pw="set by you (not shown)"
    items=(storage "$(line Storage: "$FUNHAU5_STORAGE ($(storage_free_gib "$FUNHAU5_STORAGE") GiB free)")"
      bridge "$(line Network: "$FUNHAU5_BRIDGE (address by DHCP)")"
      cores "$(line vCPUs: "$FUNHAU5_CORES")"
      memory "$(line RAM: "$FUNHAU5_MEMORY MiB")"
      balloon "$(line "Minimum RAM:" "$FUNHAU5_BALLOON MiB (ballooning; 0 = off)")"
      shares "$(line "Memory shares:" "$FUNHAU5_SHARES")"
      disk "$(line Disk: "$FUNHAU5_DISK GiB")"
      sshkey "$(line "SSH key:" "$key")"
      password "$(line "Password:" "$pw")")
    if [[ $sub == no ]]; then
      items+=(repo "$(line "Host:" "$(yn "$FUNHAU5_HOST_REPO") use the free no-subscription repository")"
        nag "$(line "Host:" "$(yn "$FUNHAU5_HOST_NAG") remove the 'No valid subscription' pop-up")")
    fi
    if [[ $lid == yes ]]; then
      items+=(lid "$(line "Host:" "$(yn "$FUNHAU5_HOST_LID") keep running with the lid closed")")
    fi
    items+=(go ">>> $go")
    item=$(wt --title "Funhau5 base VM" --notags --ok-button Select --default-item "$item" --menu \
      "${note}Rollout will download Debian 13 and create VM '$VM_NAME' (next free VM ID),\nstarted now and at every boot. Pick a line to change it." \
      $((10 + ${#note} / 70 + ${#items[@]} / 2)) 78 $((${#items[@]} / 2)) "${items[@]}") || cancelled
    case $item in
      storage)
        list=()
        while read -r s; do list+=("$s" "$s ($(storage_free_gib "$s") GiB free)"); done < <(storage_list)
        ask_list FUNHAU5_STORAGE "Where should the base VM's disks go?" "${list[@]}"
        ;;
      bridge)
        list=()
        while read -r s; do list+=("$s" "$s"); done < <(bridge_list)
        ask_list FUNHAU5_BRIDGE "Which bridge connects the base VM to your network?" "${list[@]}"
        ;;
      cores) ask_value FUNHAU5_CORES "vCPUs:" ;;
      memory) ask_value FUNHAU5_MEMORY "RAM in MiB:" ;;
      balloon) ask_value FUNHAU5_BALLOON "Minimum RAM in MiB (ballooning; 0 = off):" ;;
      shares) ask_value FUNHAU5_SHARES "Memory shares (higher keeps more RAM when the host runs short):" ;;
      disk) ask_value FUNHAU5_DISK "Disk size in GiB:" ;;
      sshkey) ask_value FUNHAU5_SSH_KEY "Paste an SSH public key for user '$VM_USER', or leave this empty.\nThe password (yours or generated) works either way." ;;
      password) ask_password ;;
      repo) flip FUNHAU5_HOST_REPO ;;
      nag) flip FUNHAU5_HOST_NAG ;;
      lid) flip FUNHAU5_HOST_LID ;;
      go)
        if validate_answers; then return 0; fi
        wt --title "Please check" --msgbox "$(printf '%b' "$ERRORS")" 16 76 || true
        ;;
    esac
  done
}

# ---------------------------------------------------------------- ride at your own risk

# Sections 15 to 17 of the licence, word for word (T-097).
risk_notice() {
  cat <<'NOTICE'
The fine print is on the ticket: Funhau5 is provided as is. Sections 15 to 17 of its licence (the GNU AGPL v3, in LICENSE in the repository) apply in full, and are quoted here word for word.

15. Disclaimer of Warranty.

THERE IS NO WARRANTY FOR THE PROGRAM, TO THE EXTENT PERMITTED BY APPLICABLE LAW.  EXCEPT WHEN OTHERWISE STATED IN WRITING THE COPYRIGHT HOLDERS AND/OR OTHER PARTIES PROVIDE THE PROGRAM "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.  THE ENTIRE RISK AS TO THE QUALITY AND PERFORMANCE OF THE PROGRAM IS WITH YOU.  SHOULD THE PROGRAM PROVE DEFECTIVE, YOU ASSUME THE COST OF ALL NECESSARY SERVICING, REPAIR OR CORRECTION.

16. Limitation of Liability.

IN NO EVENT UNLESS REQUIRED BY APPLICABLE LAW OR AGREED TO IN WRITING WILL ANY COPYRIGHT HOLDER, OR ANY OTHER PARTY WHO MODIFIES AND/OR CONVEYS THE PROGRAM AS PERMITTED ABOVE, BE LIABLE TO YOU FOR DAMAGES, INCLUDING ANY GENERAL, SPECIAL, INCIDENTAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF THE USE OR INABILITY TO USE THE PROGRAM (INCLUDING BUT NOT LIMITED TO LOSS OF DATA OR DATA BEING RENDERED INACCURATE OR LOSSES SUSTAINED BY YOU OR THIRD PARTIES OR A FAILURE OF THE PROGRAM TO OPERATE WITH ANY OTHER PROGRAMS), EVEN IF SUCH HOLDER OR OTHER PARTY HAS BEEN ADVISED OF THE POSSIBILITY OF SUCH DAMAGES.

17. Interpretation of Sections 15 and 16.

If the disclaimer of warranty and limitation of liability provided above cannot be given local legal effect according to their terms, reviewing courts shall apply local law that most closely approximates an absolute waiver of all civil liability in connection with the Program, unless a warranty or assumption of liability accompanies a copy of the Program in return for a fee.
NOTICE
}

# Shown before the settings; unattended runs print it, log it and go on.
show_risk_notice() {
  if interactive; then
    wt --title "Ride at your own risk" --scrolltext --yes-button "I understand" --no-button Cancel \
      --yesno "$(risk_notice)" 22 78 || cancelled
    log "Ride at your own risk: the notice was shown and accepted."
  else
    printf 'Ride at your own risk\n\n%s\n\n' "$(risk_notice | fold -s -w 78)"
    if [[ -d $WORKDIR ]]; then risk_notice >>"$LOG"; fi
    log "Ride at your own risk: the notice was printed (unattended run)."
  fi
}

get_answers() { # go-ahead label, note (interactive only)
  show_risk_notice
  apply_defaults
  if [[ -n ${FUNHAU5_PASSWORD_FILE:-} ]]; then read_password_file; fi
  if interactive; then
    ask_answers "$1" "${2:-}"
  else
    validate_answers || die "Please check the settings:"$'\n'"$(printf '%b' "$ERRORS")"
  fi
}

# Interactive runs confirm on their own screen; unattended runs need a setting.
confirm_destroy() {
  interactive && return 0
  [[ ${FUNHAU5_ALLOW_DESTROY:-} == yes ]] || die "$1 Unattended runs need FUNHAU5_ALLOW_DESTROY=yes for this."
}

# ---------------------------------------------------------------- the host's tools (rigging)

# What this run fetches, in RELEASE_REF: the release tag, or on dev the dev
# branch's newest commit, asked GitHub for once (the background unit is
# given the same one, in FUNHAU5_STAGE1_COMMIT).
release_ref() {
  [[ -z $RELEASE_REF ]] || return 0
  if [[ $CHANNEL != dev ]]; then
    RELEASE_REF=$STAGE1_RELEASE
    return 0
  fi
  if [[ -n ${FUNHAU5_STAGE1_COMMIT:-} ]]; then
    RELEASE_REF=$FUNHAU5_STAGE1_COMMIT
  else
    log "Asking GitHub for the dev branch's newest commit ..."
    RELEASE_REF=$(curl -fsSL --retry 3 -H "Accept: application/vnd.github.sha" "$BRANCH_API" 2>>"$LOG") || RELEASE_REF=""
  fi
  [[ $RELEASE_REF =~ ^[0-9a-f]{40}$ ]] ||
    die "Couldn't find the dev branch's newest commit on GitHub. Check the host's internet access and try again."
  log "This is the dev build ${RELEASE_REF:0:7} (commit $RELEASE_REF)."
}

# rigging/ from this release (or FUNHAU5_HOST_SRC), all files or none,
# into $RIG_DIR. A fresh install stops if that fails; a rerun keeps the copy
# it has (what is installed) and says so.
fetch_rigging() {
  local tmp f src=${FUNHAU5_HOST_SRC:-} url=""
  tmp="$WORKDIR/rigging.new"
  rm -rf "$tmp"
  install -d -m 0700 "$tmp"
  if [[ -n $src ]]; then
    log "Taking the host's tools from $src (FUNHAU5_HOST_SRC) ..."
  else
    release_ref
    url="$RAW_URL/$RELEASE_REF/rigging"
    log "Fetching the host's tools ($url) ..."
  fi
  for f in "${RIGGING_FILES[@]}"; do
    if [[ -n $src ]]; then
      cp "$src/$f" "$tmp/$f" 2>>"$LOG" || break
    else
      curl -fsSL --retry 3 -o "$tmp/$f" "$url/$f" 2>>"$LOG" || break
    fi
    [[ -s $tmp/$f ]] || break
    f=""
  done
  if [[ -z ${f:-} ]]; then
    rm -rf "$RIG_DIR"
    mv "$tmp" "$RIG_DIR"
    log "The host's tools are ready (${#RIGGING_FILES[@]} files)."
    return 0
  fi
  rm -rf "$tmp"
  if [[ -d $RIG_DIR ]]; then
    log "WARNING: couldn't get $f; keeping the host's tools from the last run."
  else
    die "Couldn't get the host's tools ($f from ${src:-$url}). Check the host's internet access and try again."
  fi
}

# Installs one of rigging's files; 0 when it changed something.
rig_install() { # file destination mode
  [[ -s $RIG_DIR/$1 ]] || die "The host's tools are missing $1 ($RIG_DIR): run Rollout again."
  if cmp -s "$RIG_DIR/$1" "$2" && [[ $(stat -c %a "$2") == "${3#0}" ]]; then return 1; fi
  install -D -m "$3" "$RIG_DIR/$1" "$2"
}

# Writes a file Rollout builds; 0 when it changed something.
write_if_differs() { # path mode content
  if [[ -f $1 && $(cat "$1") == "$3" && $(stat -c %a "$1") == "${2#0}" ]]; then return 1; fi
  mkdir -p "${1%/*}"
  printf '%s\n' "$3" >"$1"
  chmod "$2" "$1"
}

# Runs a command, its output shown and logged.
run_shown() {
  log "+ $*"
  "$@" 2>&1 | while IFS= read -r line; do log "  $line"; done
}

# ---------------------------------------------------------------- host settings

setup_repos() {
  log "Switching to the no-subscription repository ..."
  run_shown bash "$RIG_DIR/funhau5-repos"
}

# The pop-up remover (rigging/funhau5-no-nag); apt runs it after every package
# change, so it is applied again when an upgrade restores the original file.
remove_nag() {
  log "Removing the subscription pop-up ..."
  rig_install funhau5-no-nag "$NAG_SCRIPT" 0755 || true
  printf 'DPkg::Post-Invoke { "%s"; };\n' "$NAG_SCRIPT" >"$NAG_HOOK"
  log "Added $NAG_SCRIPT and $NAG_HOOK"
  "$NAG_SCRIPT"
  if grep -qs NoMoreNagging "$PVE_JS"; then
    log "Patched $PVE_JS (refresh the browser with Ctrl+F5 to see it)."
  else
    log "WARNING: the pop-up patch did not apply; Proxmox may have changed its web UI. Nothing else is affected."
  fi
}

ignore_lid() {
  log "Setting the host to keep running with the lid closed ..."
  mkdir -p "${LID_CONF%/*}"
  printf '[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\nHandleLidSwitchDocked=ignore\n' >"$LID_CONF"
  run systemctl restart systemd-logind
  log "Added $LID_CONF"
}

# At the end of a build: make sure the lid setting is really in effect.
# Sets LID_REBOOT=yes if only a reboot can apply it.
check_lid() {
  if [[ $FUNHAU5_HOST_LID != yes ]] || ! has_lid; then return 0; fi
  if lid_in_effect; then
    log "Lid setting is in effect: the host keeps running with the lid closed."
    return 0
  fi
  run systemctl restart systemd-logind || true
  sleep 2
  if lid_in_effect; then
    log "Lid setting is in effect (after restarting systemd-logind)."
    return 0
  fi
  log "WARNING: the lid setting is not in effect yet; a reboot of the host applies it."
  LID_REBOOT=yes
}

# Shown after the summary, so the password stays on screen.
offer_reboot() {
  local answer=n first=""
  [[ $PASSWORD_GENERATED != yes ]] || first="Write the password down first. "
  if interactive; then
    read -r -p "  The lid setting needs a host reboot. The base VM starts again by itself.
  ${first}Reboot the host now? [y/N] " answer || true
  elif [[ ${FUNHAU5_ALLOW_REBOOT:-} == yes ]]; then
    answer=y
  fi
  if [[ $answer == [yY]* ]]; then
    log "Rebooting the host to apply the lid setting ..."
    systemctl reboot
  else
    log "Reboot the host later to apply the lid setting (until then, closing the lid may suspend it)."
  fi
}

host_settings() {
  if has_subscription; then
    log "This host has an active subscription: leaving its repositories and pop-up as they are."
  else
    if [[ $FUNHAU5_HOST_REPO == yes ]]; then setup_repos; fi
    if [[ $FUNHAU5_HOST_NAG == yes ]]; then remove_nag; fi
  fi
  if ! has_lid; then
    log "No lid switch found: lid settings not needed."
  elif [[ $FUNHAU5_HOST_LID == yes ]]; then
    ignore_lid
  fi
}

# ---------------------------------------------------------------- step 3: Debian image

expected_checksum() { # prints: <tool> <hash>
  local algo sums hash
  for algo in 512 256; do
    sums="$WORKDIR/SHA${algo}SUMS"
    curl -fsSL --retry 3 -o "$sums" "$DEBIAN_URL/SHA${algo}SUMS" || continue
    hash=$(awk -v f="$(image_name)" '$2 == f {print $1}' "$sums")
    if [[ -n $hash ]]; then
      printf 'sha%ssum %s\n' "$algo" "$hash"
      return 0
    fi
  done
  return 1
}

# Turn on a content type on the "local" storage: "import" lets it hold disk
# images for new VMs (the web UI's Import tab), "snippets" cloud-init files.
enable_content() {
  local content
  content=$(pvesh get "/storage/$IMAGE_STORE" --output-format json | sed -n 's/.*"content":"\([^"]*\)".*/\1/p')
  [[ -n $content ]] || die "Could not read the '$IMAGE_STORE' storage's settings."
  [[ ",$content," != *,$1,* ]] || return 0
  run pvesm set "$IMAGE_STORE" --content "$content,$1"
  log "Turned on the '$1' content type on the '$IMAGE_STORE' storage."
}

get_image() {
  local name tool hash part
  name=$(image_name)
  enable_content import
  IMAGE_PATH=$(image_path)
  part="$WORKDIR/$name.part" # kept out of the web UI until verified
  log "Getting Debian's checksum list ..."
  read -r tool hash < <(expected_checksum) || die "Could not get Debian's checksum list from $DEBIAN_URL"
  rm -f "$WORKDIR"/SHA*SUMS
  if [[ -f $IMAGE_PATH ]] && echo "$hash  $IMAGE_PATH" | "$tool" -c --status; then
    log "Image in $(image_volid) is current and verified ($tool)."
    return 0
  fi
  log "Downloading Debian's image (about 400 MB) ..."
  log "+ curl $DEBIAN_URL/$name"
  curl -fsSL --retry 3 -o "$part" "$DEBIAN_URL/$name" ||
    die "Download failed. Check the host's internet access and try again."
  if ! echo "$hash  $part" | "$tool" -c --status; then
    rm -f "$part"
    die "The downloaded image failed its checksum check. Please try again."
  fi
  mkdir -p "${IMAGE_PATH%/*}"
  mv "$part" "$IMAGE_PATH"
  log "Image downloaded and verified ($tool), saved as $(image_volid)."
}

# ---------------------------------------------------------------- API access

# pveum's lists, as JSON: is <id> there under <key>?
pve_listed() { # list (user, role or pool), key, id
  grep -Eq "\"$2\" *: *\"$3\"" <<<"$(pveum "$1" list --output-format json 2>/dev/null)"
}

pool_exists() { pve_listed pool poolid "${1:-$POOL}"; }

# The address the VM reaches the host on: the host's own address on the VM's
# bridge, else the one it uses for its default route.
api_host() {
  local ip
  ip=$(ip -4 -o addr show dev "$FUNHAU5_BRIDGE" 2>/dev/null | awk '{sub(/\/.*/, "", $4); print $4; exit}')
  [[ -n $ip ]] || ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  printf '%s' "$ip"
}

# SHA-256 fingerprint of the certificate the web UI and API present (a custom
# one if installed, else Proxmox's own), so the VM can check it's talking to
# this host.
api_fingerprint() {
  local cert=/etc/pve/local/pveproxy-ssl.pem
  [[ -f $cert ]] || cert=/etc/pve/local/pve-ssl.pem
  openssl x509 -in "$cert" -noout -fingerprint -sha256 2>/dev/null | sed -n 's/.*=//p'
}

# The pool, user, roles, permissions and token the VM uses for the Proxmox API.
# The user (and with it its token and permissions) is made fresh on each
# build: Proxmox shows a token's secret only once, and the VM is new anyway.
setup_api_access() {
  local entry role path privs out
  API_HOST=$(api_host)
  [[ -n $API_HOST ]] || die "Could not find the host's address for the VM to reach the Proxmox API."
  API_FINGERPRINT=$(api_fingerprint)
  [[ -n $API_FINGERPRINT ]] || die "Could not read the Proxmox certificate's fingerprint."
  if ! pool_exists; then
    run pveum pool add "$POOL" --comment "Funhau5: every Funhau5 guest"
  fi
  if ! pool_exists "$FW_POOL"; then
    run pveum pool add "$FW_POOL" --comment "Funhau5: the firewall VM (its guest agent may run commands)"
  fi
  enable_content backup # honeypots' clean backups
  if pve_listed user userid "$API_USER"; then
    run pveum user delete "$API_USER"
  fi
  run pveum user add "$API_USER" --comment "Funhau5: API user for the main server (no password, no login)"
  for entry in "${API_ROLES[@]}"; do
    read -r role path privs <<<"$entry"
    path=${path/<node>/$NODE}
    path=${path/<disks>/$FUNHAU5_STORAGE}
    if pve_listed role roleid "$role"; then
      run pveum role modify "$role" --privs "$privs"
    else
      run pveum role add "$role" --privs "$privs"
    fi
    run pveum acl modify "$path" --roles "$role" --users "$API_USER"
  done
  add_token "$API_USER" "$API_TOKEN" "Funhau5: Stage 2 and the Midway's actions"
  API_SECRET=$TOKEN_SECRET
  # The read-only user: its token has the user's rights (no privilege
  # separation), which are only the auditor role on the whole host.
  if pve_listed user userid "$RO_USER"; then
    run pveum user delete "$RO_USER"
  fi
  run pveum user add "$RO_USER" --comment "Funhau5: read-only API user for the Midway (no password, no login)"
  run pveum acl modify / --roles "$RO_ROLE" --users "$RO_USER"
  add_token "$RO_USER" "$RO_TOKEN" "Funhau5: the Midway's figures (read-only)"
  RO_SECRET=$TOKEN_SECRET
  TOKEN_SECRET=""
  log "API access ready: $API_USER!$API_TOKEN (pools '$POOL' and '$FW_POOL') and $RO_USER!$RO_TOKEN (read-only), host $API_HOST:$API_PORT."
}

# Adds an API token with its user's rights; its secret goes in TOKEN_SECRET
# (never logged).
add_token() { # user token comment
  local out
  log "+ pveum user token add $1 $2 --privsep 0 (secret not logged)"
  out=$(pveum user token add "$1" "$2" --privsep 0 \
    --comment "$3" --output-format json 2>>"$LOG")
  TOKEN_SECRET=$(sed -n 's/.*"value" *: *"\([^"]*\)".*/\1/p' <<<"$out")
  [[ -n $TOKEN_SECRET ]] || die "Could not create the API token for $1."
}

remove_api_access() {
  local entry role pool
  if pve_listed user userid "$API_USER"; then
    run pveum user delete "$API_USER" # its token and permissions go with it
    log "Removed the API user $API_USER and its token."
  fi
  if pve_listed user userid "$RO_USER"; then
    run pveum user delete "$RO_USER"
    log "Removed the read-only API user $RO_USER and its token."
  fi
  for entry in "${API_ROLES[@]}"; do
    role=${entry%% *}
    if pve_listed role roleid "$role"; then run pveum role delete "$role"; fi
  done
  for pool in "$POOL" "$FW_POOL"; do
    if pool_exists "$pool"; then
      if run pveum pool delete "$pool"; then
        log "Removed the '$pool' pool."
      else
        log "Kept the '$pool' pool: it still holds other guests."
      fi
    fi
  done
}

# The operator's Proxmox web UI login, same password as the VM's user. Kept
# on a rebuild: its password and permissions are set again. The Linux user
# has no home and no shell; the password goes to chpasswd on stdin (SHA-512)
# and is never logged. A ringmaster@pve from an earlier Rollout is removed.
setup_operator() {
  local entry path role
  if getent passwd "$VM_USER" >/dev/null; then
    [[ $(getent passwd "$VM_USER" | cut -d: -f5) == "$OP_COMMENT" ]] ||
      die "The host already has a Linux user '$VM_USER' that Funhau5 didn't make; Rollout leaves it alone. Remove or rename it, then run Rollout again."
  else
    run useradd --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
      --user-group --comment "$OP_COMMENT" "$VM_USER"
  fi
  if [[ -n $VM_PASSWORD ]]; then
    log "+ chpasswd -c SHA512 ($VM_USER, password not logged)"
    printf '%s:%s\n' "$VM_USER" "$VM_PASSWORD" | chpasswd -c SHA512 >>"$LOG" 2>&1 ||
      die "Could not set the password of the host's user $VM_USER."
  else
    log "No password given: $VM_USER's comes from the main server (the sync, within a minute)."
  fi
  setup_ssh_deny
  if pve_listed user userid "$OLD_OP_USER"; then
    run pveum user delete "$OLD_OP_USER"
    log "Removed the earlier Proxmox login $OLD_OP_USER: $OP_USER replaces it."
  fi
  if ! pve_listed user userid "$OP_USER"; then
    run pveum user add "$OP_USER" --comment "Funhau5: the operator's web UI login (same password as the main server)"
  fi
  if pve_listed role roleid "$OP_ROLE"; then
    run pveum role modify "$OP_ROLE" --privs "$OP_ROLE_PRIVS"
  else
    run pveum role add "$OP_ROLE" --privs "$OP_ROLE_PRIVS"
  fi
  for entry in "${OP_ACLS[@]}"; do
    read -r path role <<<"$entry"
    path=${path/<disks>/$FUNHAU5_STORAGE}
    run pveum acl modify "$path" --roles "$role" --users "$OP_USER"
  done
  log "Proxmox web UI login ready: $OP_USER (PVEAdmin on pools '$POOL' and '$FW_POOL', the bridges, storages 'local' and '$FUNHAU5_STORAGE', PVEAuditor on the host)."
}

# A nologin shell stops a shell but not an SSH tunnel: keep the user out of
# SSH altogether. Checked with sshd -t before the reload; taken back if wrong.
setup_ssh_deny() {
  printf '# Funhau5 (Rollout): ringmaster logs in to the Proxmox web UI only.\nDenyUsers %s\n' "$VM_USER" >"$SSH_DROPIN"
  chmod 0644 "$SSH_DROPIN"
  if ! sshd -t >>"$LOG" 2>&1; then
    rm -f "$SSH_DROPIN"
    die "sshd didn't accept $SSH_DROPIN; it was taken out again. See $LOG."
  fi
  run systemctl reload ssh
  log "SSH: $VM_USER is refused ($SSH_DROPIN)."
}

# A Rollout from before T-034 (ringmaster@pve, no sync): moved over on a
# rerun, the VM kept. No password is asked for: the sync brings the VM's.
upgrade_operator() {
  if ! pve_listed user userid "$OLD_OP_USER" && pve_listed user userid "$OP_USER" &&
    [[ -e $SYNC_SCRIPT ]] && grep -qx "VMID=$STATE_VMID" "$SYNC_CONF" 2>/dev/null; then
    return 0
  fi
  log "Moving the Proxmox web UI login to $OP_USER (VM $STATE_VMID kept)."
  setup_operator
  setup_operator_sync "$STATE_VMID"
}

# On a rerun: the sync's files rewritten where they differ.
refresh_operator_sync() {
  [[ -e $SYNC_SCRIPT ]] || return 0
  setup_operator_sync "$STATE_VMID"
}

sync_conf() { # vmid
  cat <<EOF
# Funhau5 (Rollout): what funhau5-ringmaster-sync needs to know.
VMID=$1
USER_NAME=$VM_USER
TAG=$TAG
COMMENT="$OP_COMMENT"
GATE_TOOL=$BACKGATE_SCRIPT
EOF
}

# The sync (rigging/funhau5-ringmaster-sync): the hash of the VM's user, read
# through the guest agent every minute, set for the host's user when it
# differs.
setup_operator_sync() { # vmid
  local changed=no
  write_if_differs "$SYNC_CONF" 0644 "$(sync_conf "$1")" && changed=yes
  rig_install funhau5-ringmaster-sync "$SYNC_SCRIPT" 0700 && changed=yes
  rig_install funhau5-ringmaster-sync.service "$SYNC_UNIT.service" 0644 && changed=yes
  rig_install funhau5-ringmaster-sync.timer "$SYNC_UNIT.timer" 0644 && changed=yes
  [[ $changed == yes ]] || return 0
  run systemctl daemon-reload
  run systemctl enable --now funhau5-ringmaster-sync.timer
  log "Password sync ready: $SYNC_SCRIPT every minute (funhau5-ringmaster-sync.timer), from VM $1."
}

standby_conf() {
  cat <<EOF
# Funhau5 (Rollout): what funhau5-standby-route needs to know.
ADDR=$LAN1_HOST
GW=$LAN1_GATEKEEPER
METRIC=$STANDBY_METRIC
EOF
}

# The standby route (rigging/funhau5-standby-route), on every build and
# rerun, its files rewritten where they differ. Until the setup makes the
# LAN 1 bridge, the script finds no LAN 1 address and does nothing.
setup_standby_route() {
  local changed=no
  write_if_differs "$STANDBY_CONF" 0644 "$(standby_conf)" && changed=yes
  rig_install funhau5-standby-route "$STANDBY_SCRIPT" 0700 && changed=yes
  rig_install funhau5-standby-route.service "$STANDBY_UNIT.service" 0644 && changed=yes
  rig_install funhau5-standby-route.timer "$STANDBY_UNIT.timer" 0644 && changed=yes
  [[ $changed == yes ]] || return 0
  run systemctl daemon-reload
  run systemctl enable --now funhau5-standby-route.timer
  log "Standby route ready: $STANDBY_SCRIPT every minute (default via $LAN1_GATEKEEPER on LAN 1, metric $STANDBY_METRIC)."
}

remove_standby_route() {
  local dev
  if [[ -e $STANDBY_UNIT.timer ]]; then
    run systemctl disable --now funhau5-standby-route.timer
    rm -f "$STANDBY_UNIT.timer" "$STANDBY_UNIT.service" "$STANDBY_SCRIPT" "$STANDBY_CONF" /run/funhau5-standby-route.last
    run systemctl daemon-reload
    log "Removed the standby route's timer."
  fi
  dev=$(ip -o -4 addr show to "$LAN1_HOST/32" | awk '{print $2; exit}')
  if [[ -n $dev && -n $(ip -4 route show default via "$LAN1_GATEKEEPER" dev "$dev" metric "$STANDBY_METRIC") ]]; then
    run ip -4 route del default via "$LAN1_GATEKEEPER" dev "$dev" metric "$STANDBY_METRIC"
    log "Removed the standby route."
  fi
}

# The back gate (T-094, rigging/funhau5-backgate): the recovery way in on the
# WAN bridge. Closed is the normal state: only WAN 1 and WAN 2 there,
# everything through WAN 1's forwards. What it needs to know about this
# install is in $BACKGATE_CONF.
backgate_conf() { # vmid
  cat <<EOF
# Funhau5 (Rollout): what funhau5-backgate needs to know.
VMID=$1
WAN_BRIDGE=$FUNHAU5_BRIDGE
LAN1_HOST=$LAN1_HOST
LAN1_GW=$LAN1_GATEKEEPER
STANDBY_METRIC=$STANDBY_METRIC
GK_NAME=$GK_NAME
TAG=$TAG
CHECK_URL=https://deb.debian.org/
CONFIRM_SECONDS=600
EOF
}

# On every build and rerun, its files rewritten where they differ.
setup_backgate() { # vmid
  local changed=no
  write_if_differs "$BACKGATE_CONF" 0644 "$(backgate_conf "$1")" && changed=yes
  rig_install funhau5-backgate "$BACKGATE_SCRIPT" 0700 && changed=yes
  rig_install funhau5-backgate-watch.service "$BACKGATE_UNIT.service" 0644 && changed=yes
  rig_install funhau5-backgate-watch.timer "$BACKGATE_UNIT.timer" 0644 && changed=yes
  [[ $changed == yes ]] || return 0
  run systemctl daemon-reload
  run systemctl enable --now funhau5-backgate-watch.timer
  log "The back gate's tool ready: funhau5-backgate (the self-undo and login screen: funhau5-backgate-watch.timer)."
}

backgate_closed() { [[ $(sed -n 's/^STATE=//p' "$BACKGATE_DIR/state" 2>/dev/null) == closed ]]; }

# A reset or uninstall removes the gatekeeper, the only way in while the back
# gate is closed: open it first, with the original settings.
open_backgate_first() {
  backgate_closed || return 0
  log "Opening the back gate first (funhau5-backgate open --restore): the gatekeeper goes."
  run "$BACKGATE_SCRIPT" open --restore --yes ||
    die "Opening the back gate failed (see above); nothing removed. On the host's console: funhau5-backgate open --restore, then run this again."
}

# With the back gate open: a session that came through WAN 1 (the
# gatekeeper's forward, so to the host's LAN 1 address) drops when the
# gatekeeper goes.
stop_if_through_wan1() { # what
  local here addr
  [[ -n ${SSH_CONNECTION:-} ]] || return 0
  here=$(awk '{print $3}' <<<"$SSH_CONNECTION")
  [[ $here == "$LAN1_HOST" ]] || return 0
  addr=$(ip -o -4 addr show dev "$FUNHAU5_BRIDGE" scope global 2>/dev/null | awk '{print $4; exit}')
  die "This session came through WAN 1, which goes with the gatekeeper: $1 would drop it part way. The back gate is open: connect to ${addr%/*} (ssh root@${addr%/*}) or use the host's console, and run this again."
}

remove_backgate() {
  if [[ -e $BACKGATE_UNIT.timer ]]; then
    run systemctl disable --now funhau5-backgate-watch.timer
    rm -f "$BACKGATE_UNIT.timer" "$BACKGATE_UNIT.service"
    run systemctl daemon-reload
  fi
  if [[ -e $BACKGATE_SCRIPT || -e $BACKGATE_CONF || -e $BACKGATE_ISSUE || -d $BACKGATE_DIR ]]; then
    rm -f "$BACKGATE_SCRIPT" "$BACKGATE_CONF" "$BACKGATE_ISSUE"
    rm -rf "$BACKGATE_DIR"
    agetty --reload >/dev/null 2>&1 || true
    log "Removed funhau5-backgate and its files."
  fi
}

# IPv6 off on every interface but loopback, now and at boot; new interfaces
# (guests' cards, bridges) start with it off.
setup_no_ipv6() {
  local want
  want=$(printf '%s\n' "# Funhau5 (Rollout): no IPv6 on any interface but loopback." \
    "net.ipv6.conf.all.disable_ipv6 = 1" "net.ipv6.conf.default.disable_ipv6 = 1" \
    "net.ipv6.conf.lo.disable_ipv6 = 0")
  if [[ $(cat "$NO_IPV6_CONF" 2>/dev/null) == "$want" ]]; then return 0; fi
  printf '%s\n' "$want" >"$NO_IPV6_CONF"
  run sysctl -q -p "$NO_IPV6_CONF"
  log "IPv6 off on every interface but loopback ($NO_IPV6_CONF)."
}

remove_no_ipv6() {
  [[ -e $NO_IPV6_CONF ]] || return 0
  rm -f "$NO_IPV6_CONF"
  run sysctl -q -w net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.disable_ipv6=0
  log "IPv6 back on ($NO_IPV6_CONF removed)."
}

remove_operator() {
  local user
  for user in "$OP_USER" "$OLD_OP_USER"; do
    if pve_listed user userid "$user"; then
      run pveum user delete "$user" # its permissions go with it
      log "Removed the Proxmox web UI login $user."
    fi
  done
  if pve_listed role roleid "$OP_ROLE"; then run pveum role delete "$OP_ROLE"; fi
  if [[ -e $SYNC_UNIT.timer ]]; then
    run systemctl disable --now funhau5-ringmaster-sync.timer
    rm -f "$SYNC_UNIT.timer" "$SYNC_UNIT.service" "$SYNC_SCRIPT" "$SYNC_CONF" /run/funhau5-ringmaster-sync.last
    run systemctl daemon-reload
    log "Removed the password sync."
  fi
  if [[ -e $SSH_DROPIN ]]; then
    rm -f "$SSH_DROPIN"
    run systemctl reload ssh
    log "Removed $SSH_DROPIN."
  fi
  if [[ $(getent passwd "$VM_USER" | cut -d: -f5) == "$OP_COMMENT" ]]; then
    run userdel "$VM_USER"
    log "Removed the host's Linux user $VM_USER."
  fi
}

# ---------------------------------------------------------------- step 4: base VM

# Cloud-init "vendor" data, applied on first boot: installs and starts the QEMU
# guest agent and installs git, and allows SSH password logins (Debian's cloud
# image turns them off). sshd uses the first value it reads, so the drop-in's
# "01-" name puts it ahead of any other file in sshd_config.d. It writes the
# install's facts (install.json) and the bootstrap service, started once first
# boot is done (the main server's setup refuses to run while cloud-init is
# busy): it fetches this release into /opt/funhau5/src (with FUNHAU5_SOURCE=push
# it waits for a copy put there by hand) and runs its bootstrap, again after a
# failure, up to five times. User, password, SSH key and network still come
# from Proxmox's own cloud-init settings. It also writes the VM's Proxmox API
# access (address, certificate fingerprint, token) to a root-only file, and
# the read-only token to another; the snippet holds both tokens too, so it is
# readable by root only.
write_snippet() {
  local path source=${FUNHAU5_SOURCE:-github} fetch release
  enable_content snippets
  path=$(pvesm path "$(snippet_volid)")
  mkdir -p "${path%/*}"
  : >"$path"
  chmod 600 "$path"
  if [[ $source == push ]]; then
    release=$CHANNEL
    fetch="until test -f $SRC_DIR/setup/bootstrap.sh; do sleep 10; done"
  else
    release_ref
    release=$RELEASE_REF
    fetch="test -d $SRC_DIR || { mkdir -p ${SRC_DIR%/*} && rm -rf $SRC_DIR.new && git init --quiet --initial-branch=funhau5 $SRC_DIR.new && git -C $SRC_DIR.new fetch --quiet --depth 1 $REPO_URL $release && git -C $SRC_DIR.new -c advice.detachedHead=false checkout --quiet FETCH_HEAD && mv $SRC_DIR.new $SRC_DIR; }"
  fi
  cat >>"$path" <<EOF
#cloud-config
# Funhau5 Rollout: guest agent (so Proxmox can show the address), SSH
# password logins, the main server's Proxmox API access, and the bootstrap
# that fetches Funhau5 ($release) and sets the VM up as the main server.
# Holds a secret: keep this file root-only.
ssh_pwauth: true
write_files:
  - path: /etc/ssh/sshd_config.d/01-funhau5.conf
    permissions: "0644"
    content: |
      # Funhau5 Rollout: allow SSH password logins.
      PasswordAuthentication yes
  - path: $INSTALL_FILE
    owner: root:root
    permissions: "0600"
    content: |
      {"operator": "$VM_USER", "channel": "$CHANNEL", "release": "$release", "source": "$source"}
  - path: /etc/systemd/system/$BOOTSTRAP_UNIT.service
    permissions: "0644"
    content: |
      # Funhau5 (Rollout): fetch Funhau5 and set this VM up as the main server.
      [Unit]
      Description=Funhau5 bootstrap (fetch $release, set up the Midway, queue the rest)
      Wants=network-online.target
      After=network-online.target cloud-final.service
      ConditionPathExists=!/var/lib/funhau5/setup/queue.json
      StartLimitIntervalSec=2h
      StartLimitBurst=5

      [Service]
      Type=oneshot
      TimeoutStartSec=infinity
      Restart=on-failure
      RestartSec=2min
      SyslogIdentifier=$BOOTSTRAP_UNIT
      ExecStartPre=-/usr/bin/cloud-init status --wait
      ExecStartPre=/bin/sh -c '$fetch'
      ExecStart=/bin/bash $SRC_DIR/setup/bootstrap.sh

      [Install]
      WantedBy=multi-user.target
  - path: $API_FILE
    owner: root:root
    permissions: "0600"
    content: |
      # Funhau5: Proxmox API access for the main server (from Rollout).
      PVE_HOST=$API_HOST
      PVE_PORT=$API_PORT
      PVE_NODE=$NODE
      PVE_FINGERPRINT=$API_FINGERPRINT
      PVE_TOKEN_ID=$API_USER!$API_TOKEN
      PVE_TOKEN_SECRET=$API_SECRET
  - path: $RO_FILE
    owner: root:root
    permissions: "0600"
    content: |
      # Funhau5: read-only Proxmox API access for the Midway (from Rollout).
      PVE_HOST=$API_HOST
      PVE_PORT=$API_PORT
      PVE_NODE=$NODE
      PVE_FINGERPRINT=$API_FINGERPRINT
      PVE_TOKEN_ID=$RO_USER!$RO_TOKEN
      PVE_TOKEN_SECRET=$RO_SECRET
packages:
  - qemu-guest-agent
  - git
runcmd:
  - [systemctl, try-reload-or-restart, ssh]
  - [systemctl, enable, --now, qemu-guest-agent]
  - [systemctl, daemon-reload]
  - [systemctl, enable, $BOOTSTRAP_UNIT.service]
  - [systemctl, start, --no-block, $BOOTSTRAP_UNIT.service]
EOF
  log "Saved the cloud-init file (guest agent, SSH password logins, API access, the bootstrap of $release from $source) as $(snippet_volid), root-only."
}

create_vm() {
  local id st=$FUNHAU5_STORAGE arch_opts=() keyfile
  case $ARCH in
    amd64) arch_opts=(--machine q35 --cpu x86-64-v2-AES) ;;
    arm64) arch_opts=(--machine virt --cpu host --bios ovmf --efidisk0 "$st:1,efitype=4m") ;;
  esac

  # The password is never written to the log or saved. It is briefly visible
  # in the host's process list while qm and pvesh run.
  [[ -n $VM_PASSWORD ]] || die "No password was handed over."

  setup_api_access
  setup_operator
  id=$(pvesh get /cluster/nextid)
  [[ $id =~ ^[0-9]+$ ]] || die "Could not get a free VM ID from Proxmox."
  write_state "$id" creating
  setup_operator_sync "$id"
  setup_standby_route
  setup_backgate "$id"
  setup_no_ipv6
  log "Creating VM $id ..."
  run qm create "$id" --name "$VM_NAME" --tags "$TAG" --pool "$POOL" --ostype l26 "${arch_opts[@]}" \
    --cores "$FUNHAU5_CORES" --memory "$FUNHAU5_MEMORY" --balloon "$FUNHAU5_BALLOON" \
    --shares "$FUNHAU5_SHARES" --scsihw virtio-scsi-single --agent enabled=1 \
    --net0 "virtio,bridge=$FUNHAU5_BRIDGE" --serial0 socket --vga serial0 --onboot 1
  run qm set "$id" --scsi0 "$st:0,import-from=$(image_volid),discard=on,iothread=1" --boot order=scsi0
  run qm disk resize "$id" scsi0 "${FUNHAU5_DISK}G"
  write_snippet
  run qm set "$id" --scsi1 "$st:cloudinit" --ciuser "$VM_USER" --ipconfig0 ip=dhcp \
    --cicustom "vendor=$(snippet_volid)"

  if [[ -n $FUNHAU5_SSH_KEY ]]; then
    keyfile="$WORKDIR/sshkey.pub"
    printf '%s\n' "$FUNHAU5_SSH_KEY" >"$keyfile"
    run qm set "$id" --sshkeys "$keyfile"
    rm -f "$keyfile"
  fi

  log "+ qm set $id --cipassword (hidden)"
  qm set "$id" --cipassword "$VM_PASSWORD" >>"$LOG" 2>&1

  run qm start "$id"
  write_state "$id" complete
}

# First boot installs the guest agent, then it reports the VM's address.
wait_for_address() {
  local id=$1 waited=0 ip=""
  log "Waiting for the VM to boot and report its address (up to $((AGENT_WAIT / 60)) minutes) ..."
  while ((waited < AGENT_WAIT)); do
    if qm guest cmd "$id" ping >/dev/null 2>&1; then
      ip=$(vm_ipv4 "$id")
      [[ -z $ip ]] || break
    fi
    sleep 5
    waited=$((waited + 5))
  done
  if [[ -n $ip ]]; then log "The VM's address is $ip."; else log "The VM hasn't reported an address yet."; fi
}

# Runs a command in the VM through the guest agent; prints qm's JSON answer.
guest_exec() { qm guest exec "$@" 2>/dev/null || true; }

# The bootstrap starts once first boot is done. Sets SETUP_STATE to started
# (fetching, running or done), failed, timeout or unknown (no guest agent).
wait_for_setup() {
  local id=$1 waited=0 out state
  SETUP_STATE=unknown
  qm guest cmd "$id" ping >/dev/null 2>&1 || return 0
  log "Waiting for the VM's setup to start (up to $((SETUP_WAIT / 60)) minutes) ..."
  SETUP_STATE="timeout"
  while ((waited < SETUP_WAIT)); do
    out=$(guest_exec "$id" -- sh -c "test -e /var/lib/funhau5/setup/queue.json && echo queued || systemctl show -p ActiveState --value $BOOTSTRAP_UNIT")
    state=$(sed -n 's/.*"out-data" *: *"\([a-z]*\).*/\1/p' <<<"$out")
    case $state in
      queued | active | activating | reloading)
        SETUP_STATE=started
        break
        ;;
      failed)
        SETUP_STATE=failed
        break
        ;;
    esac
    sleep 10
    waited=$((waited + 10))
    if ((waited % 120 == 0)); then log "  ... first boot still running ($((waited / 60)) minutes so far)"; fi
  done
  log "The VM's setup: $SETUP_STATE."
}

destroy_vm() {
  local id=$1
  vm_is_ours "$id" || die "Refusing to touch VM $id: it isn't the recorded Funhau5 base VM."
  if vm_running "$id"; then
    log "Shutting down VM $id ..."
    run qm shutdown "$id" --timeout 120 --forceStop 1
  fi
  log "Removing VM $id and its disks ..."
  run qm destroy "$id" --purge 1 --destroy-unreferenced-disks 1
  write_state "" removed
}

# ---------------------------------------------------------------- the rest of Funhau5

# What the main server's setup made on the host, removed on a reset and on
# uninstall, found only by Funhau5's own marks: the guests tagged "funhau5" in
# its two pools (not the base VM), the bridges whose comment is "Funhau5" or
# starts with "Funhau5 ", the honeypots' clean backups on "local" (notes
# starting "Funhau5 clean backup") and the setup's leftover files there
# (vztmpl/, iso/ and import/ files named funhau5-*, the VM honeypots' image
# among them). The other downloaded images stay.
pve_json() { pvesh get "$@" --output-format json 2>/dev/null || echo '[]'; }

rest_guests() { # vmid type name, one per line
  pve_json /cluster/resources --type vm | python3 -c '
import json, sys
node, tag, skip, pools = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
for r in json.load(sys.stdin):
    tags = (r.get("tags") or "").replace(",", ";").split(";")
    if r.get("node") == node and r.get("pool") in pools and tag in tags and str(r.get("vmid")) != skip:
        print(r["vmid"], r.get("type", ""), r.get("name", "-"))
' "$NODE" "$TAG" "${STATE_VMID:-}" "$POOL" "$FW_POOL"
}

rest_bridges() { # iface, one per line
  pve_json "/nodes/$NODE/network" --type bridge | python3 -c '
import json, re, sys
for r in json.load(sys.stdin):
    if re.fullmatch(r"Funhau5( .*)?", (r.get("comments") or "").strip()):
        print(r["iface"])
'
}

rest_files() { # volid, one per line
  pve_json "/nodes/$NODE/storage/$IMAGE_STORE/content" | python3 -c '
import json, re, sys
store = sys.argv[1]
for r in json.load(sys.stdin):
    v = r.get("volid", "")
    if (r.get("content") == "backup" and (r.get("notes") or "").startswith("Funhau5 clean backup")) \
            or re.fullmatch(re.escape(store) + r":(vztmpl|iso|import)/funhau5-[^/]+", v):
        print(v)
' "$IMAGE_STORE"
}

# One line for the confirm screens; empty if there is nothing.
describe_rest() {
  local guests bridges files s=""
  guests=$(rest_guests | awk '{printf "%s%s %s", (NR > 1 ? ", " : ""), $1, $3}')
  bridges=$(rest_bridges | paste -sd' ')
  files=$(rest_files | grep -c . || true)
  [[ -z $guests ]] || s+="the guests $guests"
  [[ -z $bridges ]] || s+="${s:+; }the bridges $bridges"
  ((files == 0)) || s+="${s:+; }$files clean backup(s) and setup file(s) on '$IMAGE_STORE'"
  [[ -z $s ]] || printf 'the rest of Funhau5: %s' "$s"
}

remove_rest() {
  local id type name iface volid bridges=no
  while read -r id type name; do
    log "Removing $type $id '$name' and its disks ..."
    if [[ $type == lxc ]]; then
      run pct destroy "$id" --purge 1 --destroy-unreferenced-disks 1 --force 1
    else
      if vm_running "$id"; then run qm stop "$id" --skiplock 1; fi
      run qm destroy "$id" --purge 1 --destroy-unreferenced-disks 1 --skiplock 1
    fi
  done < <(rest_guests)
  while read -r iface; do
    run pvesh delete "/nodes/$NODE/network/$iface"
    log "Removed the bridge $iface."
    bridges=yes
  done < <(rest_bridges)
  if [[ $bridges == yes ]]; then run pvesh set "/nodes/$NODE/network"; fi
  while read -r volid; do
    run pvesm free "$volid"
    log "Removed $volid."
  done < <(rest_files)
}

# ---------------------------------------------------------------- flows

# ---------------------------------------------------------------- the work, as a unit

unit_running() {
  case $(systemctl show -p ActiveState --value "$UNIT" 2>/dev/null) in
    active | activating | deactivating | reloading) return 0 ;;
  esac
  return 1
}

# The unit runs a copy of this script: from the one-liner (bash -c) or a file.
self_copy() {
  local dest="$WORKDIR/rollout.sh"
  if [[ -n ${BASH_EXECUTION_STRING:-} ]]; then
    printf '%s\n' "$BASH_EXECUTION_STRING" >"$dest.tmp"
  elif [[ -f ${BASH_SOURCE[0]:-} ]]; then
    cat -- "${BASH_SOURCE[0]}" >"$dest.tmp"
  else
    die "Rollout needs a copy of itself for its work: run it with the one-liner or as a file (bash rollout.sh), not through a pipe."
  fi
  chmod 700 "$dest.tmp"
  mv "$dest.tmp" "$dest"
}

# After the settings screen: hand the work to the unit and follow it. The
# password goes over in a root-only file in /run (RAM), deleted by the unit
# once read; a generated one is kept there until the summary has shown it.
start_work() { # build or reset
  local since envs=() key
  write_answers
  self_copy
  if [[ -z $VM_PASSWORD ]]; then
    until ((${#VM_PASSWORD} >= PASSWORD_MIN)); do
      VM_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')
    done
    PASSWORD_GENERATED=yes
  fi
  install -d -m 0700 "$RUN_DIR"
  (umask 077 && printf '%s\n' "$VM_PASSWORD" >"$RUN_DIR/password")
  rm -f "$RUN_DIR/generated" "$RESULT"
  if [[ $PASSWORD_GENERATED == yes ]]; then
    (umask 077 && printf '%s\n' "$VM_PASSWORD" >"$RUN_DIR/generated")
  fi
  envs=(--setenv=FUNHAU5_STAGE1_WORK="$1" --setenv=FUNHAU5_UNATTENDED=yes)
  for key in FUNHAU5_SOURCE FUNHAU5_ALLOW_DESTROY; do
    [[ -z ${!key:-} ]] || envs+=(--setenv="$key=${!key}")
  done
  # The same build for the VM as for the host's tools (dev: one commit).
  if [[ $CHANNEL == dev && ${FUNHAU5_SOURCE:-github} == github ]]; then
    release_ref
    envs+=(--setenv=FUNHAU5_STAGE1_COMMIT="$RELEASE_REF")
  fi
  systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
  since=$(date +%s)
  run systemd-run --unit="$UNIT" --collect --quiet --description="Funhau5 Rollout" \
    --property=SyslogIdentifier="$UNIT" \
    "${envs[@]}" /bin/bash "$WORKDIR/rollout.sh"
  log "Rollout works in the background (unit $UNIT): closing this window doesn't stop it, and running rollout.sh again follows it."
  follow_work --since "@$since"
}

# Shows the unit's own messages (not those Proxmox's tools log from inside it)
# until it ends, then the result.
follow_work() { # journalctl's starting point
  local jp
  journalctl -u "$UNIT" -t "$UNIT" -f -o cat "$@" &
  jp=$!
  trap 'kill "$jp" 2>/dev/null; printf "\nStopped following. Rollout carries on: run rollout.sh again to follow it.\n"; exit 0' INT
  while unit_running; do sleep 2; done
  sleep 2
  kill "$jp" 2>/dev/null || true
  wait "$jp" 2>/dev/null || true
  trap - INT
  read_kv "$RESULT" RESULT_STATUS RESULT_SETUP RESULT_LID_REBOOT
  [[ $RESULT_STATUS == complete ]] ||
    die "Rollout stopped before the end. Details are in $LOG; run rollout.sh again to resume."
  show_summary
  if [[ $RESULT_LID_REBOOT == yes ]]; then LID_REBOOT=yes offer_reboot; fi
}

# In the unit: the host work, then the result for the window.
work() { # build or reset
  [[ -r $RUN_DIR/password ]] || die "No password was handed over: start Rollout from its window, not its unit."
  IFS= read -r VM_PASSWORD <"$RUN_DIR/password" || true
  rm -f "$RUN_DIR/password"
  if [[ -e $RUN_DIR/generated ]]; then PASSWORD_GENERATED=yes; fi
  apply_defaults
  if [[ $1 == reset ]]; then
    if vm_exists "$STATE_VMID"; then destroy_vm "$STATE_VMID"; fi
    remove_rest
  fi
  host_settings
  get_image
  create_vm
  wait_for_address "$STATE_VMID"
  wait_for_setup "$STATE_VMID"
  check_lid
  printf 'RESULT_STATUS="complete"\nRESULT_SETUP="%s"\nRESULT_LID_REBOOT="%s"\n' "$SETUP_STATE" "$LID_REBOOT" >"$RESULT"
  log "Rollout complete: VM $STATE_VMID '$VM_NAME' is running (MAC $(vm_mac "$STATE_VMID")); its setup: $SETUP_STATE."
}

# Shown on screen only; not logged. A generated password once only.
show_summary() {
  local mac ip address password note="" setup ssh_line gate_line="" wan1
  API_HOST=$(api_host)
  mac=$(vm_mac "$STATE_VMID")
  ip=$(vm_ipv4 "$STATE_VMID")
  if [[ -r $RUN_DIR/generated ]]; then
    IFS= read -r password <"$RUN_DIR/generated" || true
    rm -f "$RUN_DIR/generated"
    PASSWORD_GENERATED=yes
    note="Write the password down now: it is shown only this once and is not saved.
  "
  else
    password="the one you entered, or the one shown when it was built (not saved)"
  fi
  address="$ip (by DHCP)"
  [[ -n $ip ]] || address="not reported yet (on the VM's console: ip -4 addr)"
  ssh_line="SSH works
  now (ssh $VM_USER@${ip:-<address>}); RDP (port 3389) once the setup's last
  step, the desktop, is done."
  # The back gate (T-094): closed, the normal state, everything is reached
  # through WAN 1's forwards; only an open one is pointed out.
  if backgate_closed; then
    wan1=$(sed -n 's/^WAN1=//p' "$BACKGATE_DIR/state" 2>/dev/null)
    wan1=${wan1:-<WAN 1>}
    address="through WAN 1, $wan1 (the gatekeeper's forwards)"
    ip=$wan1
    API_HOST=$wan1
    gate_line="  Host SSH: ssh -p 2222 root@$wan1 (the way back is the host's console:
            funhau5-backgate open)
"
    ssh_line="Through
  WAN 1 ($wan1): the Midway, RDP (port 3389), Proxmox and the host's SSH (port
  2222); the main server's own SSH isn't forwarded."
  else
    gate_line="  Back gate: open: the host and the main server also have addresses on
            $FUNHAU5_BRIDGE, the recovery way in. Close it once the setup is
            done: funhau5-backgate close (on the host).
"
  fi
  case ${RESULT_SETUP:-} in
    started)
      setup="started: the VM sets itself up as the main server (about 30 minutes)."
      if [[ ${FUNHAU5_SOURCE:-github} == push ]]; then
        setup="waiting for a copy of Funhau5 in $SRC_DIR (FUNHAU5_SOURCE=push)."
      fi
      ;;
    failed) setup="the bootstrap failed. On the VM: journalctl -u $BOOTSTRAP_UNIT" ;;
    *) setup="not seen yet. On the VM: systemctl status $BOOTSTRAP_UNIT" ;;
  esac
  cat <<EOF

  Main server: VM $STATE_VMID ($VM_NAME), bridge $FUNHAU5_BRIDGE, MAC $mac
  Address:  $address
  User:     $VM_USER
  Password: $password
  Setup:    $setup
  Midway:   https://${ip:-<address>}/ (the web UI; user $VM_USER, same password)
            in a few minutes, with every step of the setup. The VM's Notes
            (Proxmox web UI, VM $STATE_VMID, Summary) and its console show
            the progress too.
  Proxmox:  https://$API_HOST:$API_PORT, user $VM_USER, realm "Linux PAM
            standard authentication", same password, which follows the VM's
            within a minute (runs the $POOL pools' guests)
${gate_line}  API:      $API_USER!$API_TOKEN (pools $POOL, $FW_POOL), handed to the VM in $API_FILE
            for the setup and the Midway's actions; $RO_USER!$RO_TOKEN
            (read-only, whole host) in $RO_FILE for the Midway's figures

  ${note}You can close this window: the rest runs on the main server. $ssh_line

EOF
}

uninstall() { # purge: yes = also remove the Debian image
  local purge=${1:-no} remove_log=${FUNHAU5_REMOVE_LOG:-no} choice what msg snippet rest
  rest=$(describe_rest)
  what="Rollout's saved settings"
  if [[ -n $rest ]]; then what="$rest; $what"; fi
  if vm_exists "$STATE_VMID"; then what="VM $STATE_VMID '$VM_NAME' with all its disks, $what"; fi
  what+=", the API users $API_USER and $RO_USER with their tokens, the Funhau5-* roles (the $POOL and $FW_POOL pools if empty) and the Proxmox login $OP_USER (with the host's user $VM_USER, its password sync and SSH drop-in), the host's standby route, funhau5-backgate, and the host's IPv6 setting (IPv6 back on)"
  msg="Uninstall removes $what. Host settings (repositories, pop-up, lid) stay as they are."
  if interactive; then
    choice=$(wt --title "Uninstall" --ok-button Uninstall --checklist \
      "$msg\n\nThis cannot be undone. Space ticks a box." $((14 + ${#msg} / 70)) 78 2 \
      image "Also remove the Debian image ($(image_volid))" "$([[ $purge == yes ]] && echo ON || echo OFF)" \
      removelog "Also remove the log (and the folder)" OFF) || cancelled
    purge=no
    [[ $choice == *'"image"'* ]] && purge=yes
    [[ $choice == *removelog* ]] && remove_log=yes
  elif vm_exists "$STATE_VMID" || [[ -n $rest ]]; then
    confirm_destroy "$msg"
  fi
  open_backgate_first
  stop_if_through_wan1 "the uninstall"
  if vm_exists "$STATE_VMID"; then destroy_vm "$STATE_VMID"; fi
  remove_rest
  rm -f "$WORKDIR"/debian-*-genericcloud-*.qcow2* "$CONF" "$STATE" "$RESULT" "$WORKDIR/rollout.sh" "$WORKDIR/stage1.sh"
  rm -rf "$RUN_DIR"
  snippet=$(pvesm path "$(snippet_volid)" 2>/dev/null) || snippet=""
  if [[ -n $snippet ]]; then rm -f "$snippet"; fi
  remove_standby_route
  remove_backgate
  remove_no_ipv6
  remove_operator
  remove_api_access
  if [[ $purge == yes ]]; then
    rm -f "$(image_path)"
    log "Removed the Debian image ($(image_volid))."
  else
    log "Kept the Debian image ($(image_volid)); rollout.sh --uninstall --purge removes it."
  fi
  log "Uninstall complete. Host settings (repositories, pop-up, lid) are left as they are."
  if [[ $remove_log == yes ]]; then
    rm -f "$LOG"
    rmdir "$WORKDIR" 2>/dev/null || printf 'Left %s in place: it still holds other files.\n' "$WORKDIR"
  fi
}

# Before T-083 the files were in funhau5-stage-1/ where Rollout ran.
move_old_files() {
  local f
  [[ -d $OLD_WORKDIR && ! -e $STATE && ! -e $CONF ]] || return 0
  [[ -e $OLD_WORKDIR/stage1.state || -e $OLD_WORKDIR/stage1.conf ]] || return 0
  for f in stage1.conf stage1.state stage1.log; do
    if [[ -e $OLD_WORKDIR/$f ]]; then mv "$OLD_WORKDIR/$f" "$WORKDIR/$f"; fi
  done
  rm -f "$OLD_WORKDIR"/SHA*SUMS "$OLD_WORKDIR"/*.part
  rmdir "$OLD_WORKDIR" 2>/dev/null || true
  log "Moved Rollout's files from $OLD_WORKDIR to $WORKDIR."
}

handle_complete() {
  local action=${FUNHAU5_ACTION:-} rest
  if interactive; then
    action=$(wt --title "Already installed" --menu "The base VM ($STATE_VMID) is set up and running. What now?" 15 76 4 \
      exit "Leave everything as it is" \
      summary "Show the summary again (addresses, logins)" \
      reset "Remove the base VM and build it again" \
      uninstall "Remove the base VM and Rollout's files") || action="exit"
  fi
  case $action in
    "" | exit) log "Rollout is already complete (VM $STATE_VMID). Nothing to do." ;;
    summary)
      read_kv "$RESULT" RESULT_STATUS RESULT_SETUP RESULT_LID_REBOOT
      show_summary
      ;;
    reset)
      rest=$(describe_rest)
      get_answers Rebuild "Reset removes VM $STATE_VMID with all its disks${rest:+, and $rest} (cannot be undone).\n"
      confirm_destroy "Reset removes VM $STATE_VMID with all its disks${rest:+, and $rest}, and builds it again."
      open_backgate_first
      start_work reset
      ;;
    uninstall) uninstall ;;
    *) die "Unknown FUNHAU5_ACTION '$action' (use summary, reset or uninstall)." ;;
  esac
}

main() {
  local mode=build purge=no others rest
  case "$*" in
    "") ;;
    --uninstall) mode=uninstall ;;
    "--uninstall --purge" | "--purge --uninstall") mode=uninstall purge=yes ;;
    -h | --help) usage && return 0 ;;
    *) usage >&2 && return 1 ;;
  esac

  preflight
  if [[ $mode == uninstall && ! -d $WORKDIR && ! -d $OLD_WORKDIR ]]; then
    others=$(tagged_vms)
    [[ -z $others ]] || die "No Rollout files in $WORKDIR, but found VM(s) tagged '$TAG' (${others% }). An older Rollout kept its files in funhau5-stage-1/ where it ran (usually /root): run this once from there."
    printf 'Nothing to uninstall: no Rollout files in %s.\n' "$WORKDIR"
    return 0
  fi
  mkdir -p "$WORKDIR"
  chmod 700 "$WORKDIR"
  move_old_files
  read_kv "$CONF" "${ANSWER_KEYS[@]}" "${OPTION_KEYS[@]}"
  read_kv "$STATE" STATE_VMID STATE_STATUS

  # In the unit: the work itself.
  if [[ -n ${FUNHAU5_STAGE1_WORK:-} ]]; then
    log "Funhau5 Rollout $STAGE1_VERSION: working ($FUNHAU5_STAGE1_WORK), unit $UNIT"
    work "$FUNHAU5_STAGE1_WORK"
    return 0
  fi
  if unit_running; then
    [[ $mode == build ]] || die "Rollout is still working (unit $UNIT): wait for it to end, then run this again."
    log "Rollout is still working: following it (Ctrl+C stops following, not the work)."
    follow_work -n 40
    return 0
  fi
  log "Funhau5 Rollout $STAGE1_VERSION in $WORKDIR"
  if [[ $mode == build ]]; then fetch_rigging; fi

  if vm_exists "$STATE_VMID"; then
    vm_is_ours "$STATE_VMID" || die "VM $STATE_VMID (recorded in $STATE) has no '$TAG' tag. Rollout won't touch it."
    if [[ $mode == uninstall ]]; then
      uninstall "$purge"
      return 0
    fi
    apply_defaults
    if [[ $STATE_STATUS == complete ]] && vm_matches_answers "$STATE_VMID"; then
      if ! vm_running "$STATE_VMID"; then run qm start "$STATE_VMID"; fi
      upgrade_operator
      refresh_operator_sync
      setup_standby_route
      setup_backgate "$STATE_VMID"
      setup_no_ipv6
      handle_complete
      return 0
    fi
    log "The base VM ($STATE_VMID) is half-built or doesn't match the saved settings: it will be removed and built again."
    rest=$(describe_rest)
    get_answers Rebuild "VM $STATE_VMID is half-built or doesn't match: it will be removed${rest:+, with $rest,} and built again.\n"
    confirm_destroy "VM $STATE_VMID is half-built or doesn't match the saved settings. It will be removed${rest:+, with $rest,} and built again."
    open_backgate_first
    start_work reset
  elif [[ $mode == uninstall ]]; then
    uninstall "$purge"
  else
    others=$(tagged_vms)
    if [[ -z $STATE_VMID && -n $others ]]; then
      die "Found VM(s) tagged '$TAG' (${others% }) but no Rollout files in $WORKDIR. An older Rollout kept its files in funhau5-stage-1/ where it ran (usually /root): run this once from there. Rollout won't touch these VMs."
    fi
    get_answers Install
    start_work build
  fi
}

main "$@"
