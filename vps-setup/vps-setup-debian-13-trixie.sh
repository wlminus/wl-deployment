#!/usr/bin/env bash
#
# =============================================================================
#  vps-setup-debian13.sh - harden a fresh Debian 13 "trixie" server
# =============================================================================
#
#  HOW TO USE IT
#  -------------
#  1. Take a snapshot of the server in your provider's control panel.
#  2. If the provider has its own firewall, allow your new SSH port (TCP) there.
#  3. Log in as root (or use "su -" / "sudo -i") and run one of these:
#
#       bash vps-setup-debian13.sh            asks you everything
#       bash vps-setup-debian13.sh --help     lists the options
#       bash vps-setup-debian13.sh --user alice --port 24822 \
#            --key-file /root/alice.pub --web
#
#  4. KEEP THIS SESSION OPEN until the script says "Done". When it says
#     "TEST IT NOW", log in from a SECOND terminal, then answer yes or no.
#
#  Nothing is changed before you answer "y" to "Continue?".
#  It is safe to run the script more than once, but that writes its config files
#  again (list below), so changes you made in them by hand are lost.
#
#  WHAT HAPPENS, IN ORDER   (search for "STEP 5" etc. to jump to the code)
#  ----------------------
#    STEP 1  Check that this server is suitable, ask questions, show a summary
#    STEP 2  Update Debian and install the needed packages
#    STEP 3  Create your admin user and install your SSH key
#    STEP 4  Apply safer kernel and network settings
#    STEP 5  Automatic security updates, log limits, timezone, swap
#    STEP 6  Switch from nftables to ufw if needed, and turn on the firewall
#            (the old SSH port stays open for now)
#    STEP 7  Switch SSH to the new port, keys only, and wait for your test
#    STEP 8  Close the old SSH port and lock the root password
#    STEP 9  Turn on fail2ban, which bans addresses that keep failing to log in
#    STEP 10 Print a summary with useful commands
#
#  WHY YOU SHOULD NOT GET LOCKED OUT
#  ---------------------------------
#  Both the old and the new port are open in the firewall during your test. The
#  old SSH setup comes back by itself if you answer "no", do not answer within
#  10 minutes, press Ctrl+C, lose the connection, or if step 6 or 7 hits an
#  error. The firewall then also goes back to how it was before.
#
#  FILES IT WRITES
#  ---------------
#    /etc/ssh/sshd_config.d/00-vps-hardening.conf        SSH settings
#    /etc/ufw/before.rules, before6.rules                a marked "vps-hardening" block
#    /etc/fail2ban/jail.d/zz-vps-hardening.local         ban rules
#    /etc/sysctl.d/99-zz-vps-hardening.conf              kernel settings
#    /etc/apt/apt.conf.d/20auto-upgrades                 switches automatic updates on
#    /etc/apt/apt.conf.d/52vps-hardening                 how they behave (reboots, cleanup)
#    /etc/systemd/journald.conf.d/50-vps-hardening.conf  log size limit
#    /etc/apt/sources.list.d/vps-setup-security.sources  only if it was missing
#    /swapfile, and a line in /etc/fstab                 only if there was no swap
#    /root/vps-setup-backup-DATE/                        backups, apt.log, undo scripts
#
#  It also comments out other "Port" and "AllowUsers" lines in the existing SSH
#  config (marked "# vps-setup:") and disables installation-disc package sources.
#
#  IF YOUR SERVER USES NFTABLES (Debian's own firewall)
#  ----------------------------------------------------
#  Only one firewall should be in charge, so the script asks to switch to ufw. It
#  shows your current rules, offers to keep the open ports open, removes only the
#  tables from /etc/nftables.conf (Docker's rules stay) and blocks the nftables
#  service ("masked"), because starting or stopping it would erase ufw's rules.
#  /etc/nftables.conf itself is not changed. To go back to nftables later:
#    sudo ufw disable && sudo systemctl unmask nftables
#    sudo systemctl enable --now nftables
#  Check first that /etc/nftables.conf allows your new SSH port. If you use
#  Docker, restart it afterwards.
#
#  IF SOMETHING GOES WRONG LATER
#  -----------------------------
#    Use the web console in your provider's control panel. Log in there with
#    your new user and its password (root's password is locked), then:
#      undo the SSH changes:  sudo bash /root/vps-setup-backup-DATE/rollback-ssh.sh
#                             (the firewall stays on; the old SSH port is opened)
#      unban your address:    sudo fail2ban-client unban YOUR_IP
#      check the firewall:    sudo ufw status verbose
#
# =============================================================================
# shellcheck disable=SC2028
# Windows line endings would break the script in confusing ways, so say it clearly.
if grep -q $'\r$' "$0" 2>/dev/null; then echo "This file has Windows line endings. Fix it with:  sed -i 's/\r\$//' '$0'" >&2; exit 1; fi #
# Stop at the first error, treat unset variables as errors, and notice
# failures inside pipelines too. Better to stop than to continue half-done.
set -Eeuo pipefail
# New files are readable by everyone but writable only by their owner.
umask 022
# "su" without a dash keeps a PATH without the admin tools on Debian.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin


# =============================================================================
#  SETTINGS
#  Empty values are asked while the script runs. You can fill them in here or
#  use the option shown on the right instead.
# =============================================================================
NEW_USER=""             # --user NAME
SSH_PORT=""             # --port N
KEY_FILE=""             # --key-file FILE   (public key(s), one per line)
ALLOW_WEB=""            # --web / --no-web  (open 80 and 443)
AUTO_REBOOT=""          # --auto-reboot / --no-auto-reboot
TIMEZONE=""             # --timezone Area/City
SWAP_MB=2048            # --swap-mb N       (0 = never create swap)
REBOOT_TIME="04:30"     # server time, used only with automatic reboots
CONFIRM_SECONDS=600     # how long you have to test the new SSH login
# Handy tools to install. Add or remove Debian package names as you like.
EXTRA_PACKAGES=(curl wget git vim htop tmux unzip rsync ca-certificates)

# Internal values, normally no need to change them.
# The file name starts with 00 because sshd uses the first value it reads.
readonly SSHD_DROPIN=/etc/ssh/sshd_config.d/00-vps-hardening.conf
readonly ROLLBACK_UNIT=vps-ssh-rollback
BACKUP_DIR="/root/vps-setup-backup-$(date +%Y%m%d-%H%M%S)"
readonly BACKUP_DIR
KEYS_TMP=""
SSH_PENDING=0           # 1 while SSH is changed but not yet confirmed
FIREWALL_PENDING=0      # the same for the firewall
NFT_SWITCH=0            # 1 = nftables is in use and will be replaced by ufw
NFT_ENABLED=0           # was the nftables service set to start at boot?
NFT_ACTIVE=0            # was it running?
NFT_TABLES=()           # its tables, for example "inet filter"
KEEP_PORTS=()           # ports it had open that you want to keep, "8080/tcp"
OLD_PORTS=()

# =============================================================================
#  HELPERS
#  Small functions used by the steps below.
# =============================================================================

# Colours, only when the output goes to a screen and not to a file.
if [[ -t 1 ]]; then
  B=$'\e[1m' R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' N=$'\e[0m'
else
  B="" R="" G="" Y="" N=""
fi
# Messages: step = new section, ok = done, warn = worth reading but the script
# goes on, die = print an error and stop.
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
ok()   { printf '%s  ok%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s  !!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }

# Ask a question. Input is read from the terminal itself (/dev/tty). The answer
# is stored in the variable named by the first argument.
ask() { # ask VAR "question" "default"
  local reply
  read -r -p "$2${3:+ [$3]}: " reply </dev/tty || die "No input."
  printf -v "$1" '%s' "${reply:-$3}"
}
# Ask a yes/no question. Pressing Enter picks the capital letter in [Y/n].
ask_yn() { # ask_yn "question" y|n
  local reply hint="y/N"
  [[ $2 == y ]] && hint="Y/n"
  read -r -p "$1 [$hint]: " reply </dev/tty || die "No input."
  [[ ${reply:-$2} =~ ^[Yy] ]]
}
# Copy a file or folder into the backup folder before it is changed, keeping its
# full path: /etc/ufw is saved as /root/vps-setup-backup-DATE/etc/ufw
backup() {
  local item
  for item in "$@"; do
    [[ ! -e $item ]] || cp -a --parents "$item" "$BACKUP_DIR/"
  done
}
usage() {
  cat <<'EOF'
Usage: bash vps-setup-debian13.sh [options]      (anything you omit is asked)

  --user NAME            admin user to create, the only one allowed over SSH
  --port N               new SSH port
  --key-file FILE        file holding your SSH PUBLIC key(s)
  --web | --no-web       open / do not open ports 80 and 443
  --auto-reboot | --no-auto-reboot
                         reboot at 04:30 when an update needs it
  --timezone Area/City   e.g. Europe/Berlin
  --swap-mb N            swap size if the server has none (0 = no swap)
  -h, --help             show this help
EOF
}

# SAFETY NET 1: runs automatically whenever the script ends, for any reason.
# If you have not confirmed the new login yet, SSH and the firewall are restored.
# shellcheck disable=SC2317,SC2329  # called from traps
cleanup() {
  local rc=$?
  trap - EXIT ERR INT TERM HUP
  [[ -z $KEYS_TMP ]] || rm -f "$KEYS_TMP"
  if (( SSH_PENDING )); then
    warn "The new SSH setup was not confirmed. Restoring the previous one."
    rollback_ssh || warn "Rollback failed. Do NOT close this session. Backup: $BACKUP_DIR"
  elif (( FIREWALL_PENDING )); then
    warn "Restoring the previous firewall."
    bash "$BACKUP_DIR/restore-firewall.sh" >/dev/null 2>&1 || warn "That failed. Look at: ufw status verbose"
  fi
  exit "$rc"
}
# Connect that safety net: at every exit, on Ctrl+C (INT), and when the
# connection drops (HUP). The ERR line prints which command failed.
trap cleanup EXIT
trap 'printf "%serror:%s line %s failed: %s\n" "$R" "$N" "$LINENO" "$BASH_COMMAND" >&2' ERR
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# =============================================================================
#  STEP 1 - CHECKS AND QUESTIONS   (nothing is changed on the server yet)
# =============================================================================

# Read the command line options, such as --user alice.
parse_args() {
  while (( $# )); do
    case $1 in
      --user|--port|--key-file|--timezone|--swap-mb)
        [[ -n ${2:-} ]] || die "$1 needs a value."
        case $1 in
          --user)     NEW_USER=$2 ;;
          --port)     SSH_PORT=$2 ;;
          --key-file) KEY_FILE=$2 ;;
          --timezone) TIMEZONE=$2 ;;
          --swap-mb)  SWAP_MB=$2 ;;
        esac
        shift 2 ;;
      --web)            ALLOW_WEB=yes;  shift ;;
      --no-web)         ALLOW_WEB=no;   shift ;;
      --auto-reboot)    AUTO_REBOOT=yes; shift ;;
      --no-auto-reboot) AUTO_REBOOT=no;  shift ;;
      -h|--help)        usage; exit 0 ;;
      *)                usage >&2; die "Unknown option: $1" ;;
    esac
  done
}

# List the tables that /etc/nftables.conf creates. The file is loaded in an empty,
# separate network space, so the real firewall is not touched. If that does not
# work (for example because it names a network card), read the names from the text.
nft_config_tables() {
  local tables
  [[ -r /etc/nftables.conf ]] || return 0
  if tables=$(unshare -n sh -c 'nft -f /etc/nftables.conf && nft list tables' 2>/dev/null); then
    awk '$1 == "table" { print $2, $3 }' <<<"$tables"
  else
    grep -rhsoE '^[[:space:]]*(add[[:space:]]+)?table[[:space:]]+[a-z0-9]+([[:space:]]+[A-Za-z0-9_]+)?' \
      /etc/nftables.conf /etc/nftables.d /etc/nftables |
      awk '{ sub(/^[[:space:]]*(add[[:space:]]+)?table[[:space:]]+/, ""); print (NF == 1 ? "ip " $1 : $1 " " $2) }' |
      sort -u || true
  fi
}

# Show one table. The argument is a family and a name, such as "inet filter".
nft_table() {
  local family name
  read -r family name <<<"$1"
  nft list table "$family" "$name" 2>/dev/null
}

# Does the text of a table contain real rules, or only empty chains? Chains that
# ufw leaves behind when it is switched off do not count.
nft_has_rules() {
  awk '/^[[:space:]]*chain / { ours = ($2 ~ /^ufw6?-/) }
    ours || /ufw6?-/ { next }
    /hook .* priority/ { if (/policy drop/) found = 1; next }
    /(accept|drop|reject|queue|jump|goto|masquerade|snat|dnat|redirect)/ { found = 1 }
    END { exit !found }' <<<"$1"
}

# Two firewalls on one server get in each other's way. Find out what is there:
#   - the nftables service: offer to switch to ufw (done in step 6)
#   - rules from anything else: only warn, because this script cannot know their use
check_other_firewalls() {
  local loaded="" table text rules="" others=() ufw_on=0
  if systemctl is-enabled -q nftables 2>/dev/null; then NFT_ENABLED=1; fi
  if systemctl is-active  -q nftables 2>/dev/null; then NFT_ACTIVE=1; fi
  if (( NFT_ENABLED || NFT_ACTIVE )); then NFT_SWITCH=1; fi
  if command -v ufw >/dev/null && [[ $(LC_ALL=C ufw status) == *"Status: active"* ]]; then ufw_on=1; fi

  if command -v nft >/dev/null; then
    loaded=$(nft list tables | awk '{ print $2, $3 }')
    if (( NFT_SWITCH )); then
      while read -r table; do
        if [[ -n $table ]] && grep -qxF -- "$table" <<<"$loaded"; then NFT_TABLES+=("$table"); fi
      done < <(nft_config_tables)
    fi
    while read -r table; do
      [[ -n $table ]] || continue
      text=$(nft_table "$table") || continue
      nft_has_rules "$text" || continue
      if [[ " ${NFT_TABLES[*]/%/;} " == *" $table; "* ]]; then
        rules+=$text$'\n'
      elif (( ! ufw_on )) && [[ $text != *DOCKER* && $text != *f2b* && $text != *LIBVIRT* && $text != *NETAVARK* ]]; then
        others+=("$table")
      fi
    done <<<"$loaded"
  fi

  if [[ -s /etc/iptables/rules.v4 ]] || (( ${#others[@]} )); then
    warn "Firewall rules from another program are present:"
    [[ ! -s /etc/iptables/rules.v4 ]] || warn "  saved iptables rules in /etc/iptables/rules.v4"
    for table in "${others[@]}"; do warn "  loaded table \"$table\" (to see it: nft list table $table)"; done
    warn "This script does not remove them, and they can conflict with ufw."
    ask_yn "Continue anyway?" n || exit 1
  fi

  (( NFT_SWITCH )) || return 0
  step "This server uses the nftables firewall"
  if [[ -n $rules ]]; then
    echo "Its rules right now:"
    printf '%s' "$rules" | sed 's/^/    /'
  else
    echo "It has no rules that block anything."
  fi
  echo "This script uses ufw instead. Running both would cause conflicts, so nftables is"
  echo "switched off when ufw takes over. If you do not confirm the SSH test, it comes back."
  ask_yn "Switch from nftables to ufw?" y || { echo "Nothing was changed."; exit 0; }
}

# Find the ports that nftables had open and ask whether ufw should open them too.
# Only simple rules ("tcp dport 8080 accept") are taken over. A rule limited to
# certain addresses is only shown: copying it would open the port to everyone.
collect_nft_ports() {
  (( NFT_SWITCH )) || return 0
  local table kind value ports=() special=()
  while IFS=$'\t' read -r kind value; do
    case $kind in
      special) special+=("$value") ;;
      port)
        # Already handled: SSH, and the web ports if you chose them.
        [[ " ${OLD_PORTS[*]/%//tcp} $SSH_PORT/tcp " != *" $value "* ]] || continue
        [[ $ALLOW_WEB != yes || ( $value != 80/tcp && $value != 443/tcp ) ]] || continue
        [[ " ${ports[*]} " == *" $value "* ]] || ports+=("$value") ;;
    esac
  done < <(for table in "${NFT_TABLES[@]}"; do nft_table "$table"; done | awk '
      /^[[:space:]]*chain / { skip = 0 }
      /hook (forward|output|prerouting|postrouting)/ { skip = 1 }
      skip || !/dport/ || !/accept/ { next }
      {
        rule = $0; gsub(/^[[:space:]]+|[[:space:]]+$/, "", rule)
        if (rule !~ /(saddr|daddr|sport|iif|oif|@|mark|skuid|vmap)/ &&
            match(rule, /(tcp|udp) dport (\{[^}]*\}|[0-9]+(-[0-9]+)?)/)) {
          found = substr(rule, RSTART, RLENGTH); proto = substr(found, 1, 3)
          sub(/^... dport /, "", found); gsub(/[{} ]/, "", found); gsub(/-/, ":", found)
          n = split(found, list, ",")
          for (i = 1; i <= n; i++) print "port\t" list[i] "/" proto
        } else print "special\t" rule
      }')

  if (( ${#special[@]} )); then
    warn "These nftables rules are too specific to copy. Add them to ufw yourself afterwards:"
    printf '       %s\n' "${special[@]}"
    echo "     Example: sudo ufw allow from 203.0.113.5 to any port 5432 proto tcp"
  fi
  if (( ${#ports[@]} )); then
    echo "nftables also has these ports open: ${ports[*]}"
    if ask_yn "Keep them open in ufw?" y; then KEEP_PORTS=("${ports[@]}"); fi
  fi
}

# Stop early if the server is not suitable: root rights, Debian 13, systemd, tools.
preflight() {
  (( EUID == 0 )) || die "Run as root: log in as root or use 'su -', then: bash $0"
  # A real terminal is needed, because you must answer the SSH test question.
  { : </dev/tty; } 2>/dev/null || die "An interactive terminal is needed (you must confirm the SSH test)."
  # shellcheck disable=SC1091
  . /etc/os-release
  [[ ${ID:-} == debian && ${VERSION_ID:-} == 13 ]] ||
    die "This script is for Debian 13 only (found: ${PRETTY_NAME:-unknown})."
  [[ -d /run/systemd/system ]] || die "systemd is not running here."
  [[ $SWAP_MB =~ ^[0-9]{1,6}$ ]] || die "--swap-mb must be a number."
  if [[ -n $TIMEZONE && ! -f /usr/share/zoneinfo/$TIMEZONE ]]; then
    die "Unknown timezone: $TIMEZONE"
  fi
  if ! command -v ssh-keygen >/dev/null || ! command -v ss >/dev/null; then
    die "Tools missing. First run: apt update && apt install openssh-server iproute2"
  fi
  check_other_firewalls
}

# Allowed: a normal user name. Refused: root and system accounts such as "daemon".
valid_user() {
  [[ $1 =~ ^[a-z_][a-z0-9_-]{0,31}$ && $1 != root ]] || return 1
  local uid
  uid=$(id -u "$1" 2>/dev/null) || return 0      # does not exist yet: fine
  (( uid >= 1000 && uid < 65534 ))               # never reuse a system account
}

# Allowed: 1-65535, except 80 and 443, which web servers need.
valid_port() {
  [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )) && [[ $1 != 80 && $1 != 443 ]]
}

# Avoid a port that some other program is already using.
port_taken_by_other() { # true if something that is not SSH listens on port $1
  local listeners
  listeners=$(ss -Hltnp "sport = :$1") || return 1
  [[ -n $listeners ]] && grep -qvE '"(sshd|systemd)"' <<<"$listeners"
}

# Collect valid SSH public keys and skip everything else, including duplicates.
add_keys() { # append the valid public keys found in file $1 to KEYS_TMP
  local line
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}
    # Lines starting with options are skipped on purpose: cloud images put a
    # command="echo Please login as ..." prefix on root's key.
    [[ $line =~ ^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]] ]] || continue
    ssh-keygen -l -f /dev/stdin <<<"$line" >/dev/null 2>&1 || continue
    grep -qxF -- "$line" "$KEYS_TMP" || printf '%s\n' "$line" >>"$KEYS_TMP"
  done <"$1"
}

# Find the SSH key(s) for your new user, in this order:
#   1. the file given with --key-file
#   2. keys that already work on this server (you are asked first)
#   3. a key you paste
collect_keys() {
  KEYS_TMP=$(mktemp)
  local home f pasted
  if [[ -n $KEY_FILE ]]; then
    [[ -r $KEY_FILE ]] || die "Cannot read $KEY_FILE"
    add_keys "$KEY_FILE"
    [[ -s $KEYS_TMP ]] || die "No valid public key in $KEY_FILE (use the .pub file)."
    return
  fi

  # Offer keys that already work on this server.
  local who
  for who in "$NEW_USER" "${SUDO_USER:-root}" root; do
    home=$(getent passwd "$who" | cut -d: -f6) || continue
    f=$home/.ssh/authorized_keys
    [[ -r $f ]] && add_keys "$f"
  done
  if [[ -s $KEYS_TMP ]]; then
    echo "SSH keys already on this server:"
    ssh-keygen -l -f "$KEYS_TMP" | sed 's/^/    /'
    ask_yn "Use these for $NEW_USER?" y && return
    : >"$KEYS_TMP"
  fi

  cat <<'EOF'

Paste your SSH PUBLIC key (one line, starts with ssh-ed25519 or ssh-rsa).
No key yet? On your own computer run:   ssh-keygen -t ed25519
and then show the public part:          cat ~/.ssh/id_ed25519.pub
EOF
  while :; do
    ask pasted "Public key" ""
    [[ $pasted != *"PRIVATE KEY"* ]] || die "That is a PRIVATE key. Never share it; paste the .pub file."
    add_keys <(printf '%s\n' "$pasted")
    [[ ! -s $KEYS_TMP ]] || return 0
    warn "Not a valid public key, try again."
  done
}

# Ask for everything not given as an option, then show a summary to confirm.
gather_input() {
  step "Settings"
  while ! valid_user "$NEW_USER"; do
    [[ -z $NEW_USER ]] || warn "'$NEW_USER' cannot be used (lowercase letters, digits, - and _; not a system account)."
    ask NEW_USER "Name of the admin user" ""
  done

  # Step 3 changes these files as root. A link could point it at some other file.
  local home
  home=$(getent passwd "$NEW_USER" | cut -d: -f6) || home=""
  if [[ -n $home && ( -L $home/.ssh || -L $home/.ssh/authorized_keys ) ]]; then
    die "$home/.ssh or its authorized_keys is a symbolic link. Replace it with a real file first."
  fi

  # Remember the current SSH port(s), to keep them open until the new one works.
  mapfile -t OLD_PORTS < <(current_ssh_ports)
  (( ${#OLD_PORTS[@]} )) || OLD_PORTS=(22)
  local suggestion=${OLD_PORTS[0]}
  # Below 32768 so it never collides with outgoing connections.
  [[ $suggestion != 22 ]] || suggestion=$(shuf -i 20000-32000 -n 1)
  while :; do
    [[ -n $SSH_PORT ]] || ask SSH_PORT "New SSH port" "$suggestion"
    if ! valid_port "$SSH_PORT"; then
      warn "Pick a port from 1 to 65535, other than 80 and 443."
    elif port_taken_by_other "$SSH_PORT"; then
      warn "Port $SSH_PORT is used by another program."
    else
      break
    fi
    SSH_PORT=""
  done

  collect_keys

  if [[ -z $ALLOW_WEB ]]; then
    if ask_yn "Open ports 80 and 443 for a web server?" n; then ALLOW_WEB=yes; else ALLOW_WEB=no; fi
  fi
  collect_nft_ports
  if [[ -z $AUTO_REBOOT ]]; then
    if ask_yn "Reboot automatically at $REBOOT_TIME when a security update needs it?" y; then
      AUTO_REBOOT=yes
    else
      AUTO_REBOOT=no
    fi
  fi

  cat <<EOF

${B}About to apply${N}
  Admin user (sudo)   $NEW_USER
  SSH                 port $SSH_PORT, key only, only $NEW_USER, no root
                      (was: port ${OLD_PORTS[*]})
  Firewall            block all incoming except SSH$([[ $ALLOW_WEB == yes ]] && echo ", 80, 443")${KEEP_PORTS[*]:+, ${KEEP_PORTS[*]}}$( ((NFT_SWITCH)) && printf '\n                      (ufw replaces nftables)')
  Automatic updates   security fixes, reboot: $AUTO_REBOOT
  Also                fail2ban, kernel settings, swap if missing, base tools

${Y}If your provider has its own firewall / security group, allow TCP $SSH_PORT there now.${N}
EOF
  ask_yn "Continue?" n || { echo "Nothing was changed."; exit 0; }
}

# =============================================================================
#  STEP 2 - UPDATES AND PACKAGES
# =============================================================================

# Run apt-get without questions. Existing config files are kept, it waits up to
# 5 minutes if another apt is running, and details go to apt.log in the backup folder.
apt_run() {
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -qq -y \
    -o DPkg::Lock::Timeout=300 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" \
    >>"$BACKUP_DIR/apt.log" 2>&1 && return 0
  tail -n 15 "$BACKUP_DIR/apt.log" >&2
  die "apt-get $1 failed. Full log: $BACKUP_DIR/apt.log"
}

# Repair two common Debian problems with package sources before using apt.
check_apt_sources() {
  # Installing from a DVD/ISO leaves a "cdrom:" source that breaks apt update.
  # It can be in the old one-line format (.list) or the new format (.sources).
  local f tmp disc=0
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
    grep -qsE '^[[:space:]]*deb(-src)?[[:space:]].*cdrom:' "$f" || continue
    backup "$f"
    sed -i -E 's/^([[:space:]]*deb(-src)?[[:space:]].*cdrom:)/# \1/' "$f"
    disc=1
  done
  for f in /etc/apt/sources.list.d/*.sources; do
    grep -qsiE '^URIs:.*cdrom:' "$f" || continue
    tmp=$(mktemp)
    # Entries are separated by empty lines. Add "Enabled: no" to the disc entry only.
    awk 'BEGIN { RS = ""; ORS = "\n\n" }
      /(^|\n)URIs:[^\n]*cdrom:/ { gsub(/\nEnabled:[^\n]*/, ""); $0 = $0 "\nEnabled: no" }
      { print }' "$f" >"$tmp"
    if ! cmp -s "$tmp" "$f"; then      # unchanged = already disabled earlier
      backup "$f"
      cat "$tmp" >"$f"
      disc=1
    fi
    rm -f "$tmp"
  done
  (( disc == 0 )) || ok "Disabled the installation disc as a package source"
  # Without this repository there are no security updates at all.
  if ! grep -rqsE '^[^#]*(trixie|stable)-security' /etc/apt/sources.list /etc/apt/sources.list.d; then
    local list=/etc/apt/sources.list.d/vps-setup-security.sources
    local key=/usr/share/keyrings/debian-archive-keyring.gpg
    cat >"$list" <<'EOF'
Types: deb
URIs: http://security.debian.org/debian-security
Suites: trixie-security
Components: main
EOF
    [[ ! -e $key ]] || echo "Signed-By: $key" >>"$list"
    ok "Added the missing Debian security repository"
  fi
}

# Right after boot the system may be running its own update job. Wait for it (up to
# 10 minutes), because two apt processes cannot work at the same time.
wait_for_background_apt() {
  local i
  for ((i = 0; i < 120; i++)); do
    systemctl show -p ActiveState --value apt-daily.service apt-daily-upgrade.service |
      grep -E '^(activating|active)$' >/dev/null || return 0
    (( i > 0 )) || echo "  Waiting for the system's own update job to finish..."
    sleep 5
  done
}

# Keep the clock right: a wrong clock breaks HTTPS and makes logs useless.
# Uses the time service that is already there, or installs systemd-timesyncd.
setup_timesync() {
  local services=(chrony ntpsec openntpd systemd-timesyncd) service found=""
  for service in "${services[@]}"; do
    if systemctl is-active -q "$service"; then ok "Clock is kept in sync by $service"; return 0; fi
    if [[ -z $found ]] && systemctl cat "$service" &>/dev/null; then found=$service; fi
  done
  if [[ -z $found ]]; then
    apt_run install systemd-timesyncd
    found=systemd-timesyncd
  fi
  systemctl enable --now -q "$found" || true
  if systemctl is-active -q "$found"; then
    ok "Clock is kept in sync by $found"
  elif systemd-detect-virt -cq; then
    ok "Container: the clock comes from the host"
  else
    warn "$found does not run, so the clock may drift. Look at: systemctl status $found"
  fi
}

# What gets installed, besides the handy tools:
#   openssh-server          remote login          sudo      run commands as root
#   ufw + iptables          firewall              fail2ban  bans attackers
#   unattended-upgrades     automatic updates     procps    provides sysctl
#   python3-systemd         lets fail2ban read the system log
setup_packages() {
  step "Updating the system (this can take a few minutes)"
  check_apt_sources
  wait_for_background_apt
  apt_run update
  apt_run upgrade
  apt_run install openssh-server sudo ufw fail2ban python3-systemd iptables procps \
    unattended-upgrades "${EXTRA_PACKAGES[@]}"
  setup_timesync
  # The package starts fail2ban with default settings. Keep it off until its
  # own configuration is in place so it cannot ban you halfway through.
  [[ -f /etc/fail2ban/jail.d/zz-vps-hardening.local ]] || systemctl stop fail2ban
  ok "System up to date, packages installed"
}

# =============================================================================
#  STEP 3 - ADMIN USER
#  This user replaces root for daily work and gets root rights through sudo.
# =============================================================================
setup_user() {
  step "Admin user $NEW_USER"
  if id "$NEW_USER" &>/dev/null; then
    ok "User already exists"
  else
    useradd --create-home --shell /bin/bash "$NEW_USER"
    ok "User created"
  fi
  usermod -aG sudo "$NEW_USER"

  # Ask for a password only if the user has none yet ("P" = password is set).
  if [[ $(passwd -S "$NEW_USER" | awk '{print $2}') != P ]]; then
    echo "Choose a password for $NEW_USER. It is needed for sudo and for the provider's"
    echo "console; it can never be used to log in over SSH."
    until passwd "$NEW_USER" </dev/tty; do warn "Try again."; done
  fi

  local home group auth line
  home=$(getent passwd "$NEW_USER" | cut -d: -f6)
  group=$(id -gn "$NEW_USER")
  auth=$home/.ssh/authorized_keys
  # sshd ignores keys if other users could change these files, so owner and
  # permissions must be strict. Keys that are already there are kept.
  chmod go-w "$home"
  install -d -m 700 -o "$NEW_USER" -g "$group" "$home/.ssh"
  touch "$auth"
  while IFS= read -r line; do
    grep -qxF -- "$line" "$auth" || printf '%s\n' "$line" >>"$auth"
  done <"$KEYS_TMP"
  chown "$NEW_USER:$group" "$auth"
  chmod 600 "$auth"
  ok "SSH key installed"
}

# =============================================================================
#  STEP 4 - KERNEL AND NETWORK SETTINGS
#  Makes network tricks (spoofing, redirects, SYN floods) less effective and
#  makes it harder for a hacked program to take over the whole server.
#  To undo: delete the file below and reboot.
# =============================================================================
setup_kernel() {
  step "Kernel and network settings"
  # IP forwarding and IPv6 router advertisements are left alone on purpose:
  # Docker/WireGuard need the first, many providers rely on the second.
  local conf=/etc/sysctl.d/99-zz-vps-hardening.conf
  backup "$conf"
  cat >"$conf" <<'EOF'
# Written by vps-setup-debian13.sh
# SYN flood protection
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_rfc1337 = 1
# Spoofing: loose mode also works with VPNs and containers
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
# Ignore source routing and ICMP redirects (man-in-the-middle)
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
# Smurf attacks
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
# Make local privilege escalation harder
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
EOF
  # Load the settings now. Debian loads the file again at every boot. Some
  # container-based VPS plans do not allow all of them; that is not a problem.
  if sysctl -q -e -p "$conf"; then
    ok "Applied"
  else
    warn "Some settings were refused by this kernel (normal on container-based VPS)."
  fi
}

# =============================================================================
#  STEP 5 - AUTOMATIC UPDATES, LOGS, TIMEZONE, SWAP
# =============================================================================
setup_system() {
  step "Automatic updates, logs, swap"
  # Keep a copy of settings that were already there.
  backup /etc/apt/apt.conf.d/20auto-upgrades /etc/apt/apt.conf.d/52vps-hardening \
    /etc/systemd/journald.conf.d/50-vps-hardening.conf

  # Every day ("1"): refresh the package lists and install updates. Weekly: clean up.
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  # Remove old kernels and unused packages. Reboot only if you agreed to it and
  # an update really needs it.
  local reboot=false
  [[ $AUTO_REBOOT == yes ]] && reboot=true
  cat >/etc/apt/apt.conf.d/52vps-hardening <<EOF
// Written by vps-setup-debian13.sh
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
Unattended-Upgrade::Automatic-Reboot "$reboot";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_TIME";
EOF
  systemctl enable --now -q unattended-upgrades
  # These two timers start the daily jobs. Some providers switch them off.
  systemctl unmask -q apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  systemctl enable --now -q apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
  if systemctl is-active -q apt-daily.timer && systemctl is-active -q apt-daily-upgrade.timer; then
    ok "Security updates install automatically (reboot: $AUTO_REBOOT)"
  else
    warn "The daily update timers do not run. Look at: systemctl status apt-daily.timer apt-daily-upgrade.timer"
  fi

  # Keep logs after a reboot, but never let them fill the disk.
  mkdir -p /etc/systemd/journald.conf.d
  printf '[Journal]\nStorage=persistent\nSystemMaxUse=500M\n' \
    >/etc/systemd/journald.conf.d/50-vps-hardening.conf
  systemctl restart systemd-journald
  ok "Logs survive reboots, limited to 500 MB"

  if [[ -n $TIMEZONE ]]; then
    timedatectl set-timezone "$TIMEZONE"
    ok "Timezone $TIMEZONE"
  fi
  setup_swap
}

# Swap is disk space used when memory runs out, so that small servers do not
# kill programs. Skipped if swap exists, the disk is too full, or the filesystem
# is not ext4 or xfs.
setup_swap() {
  local free_mb fs
  (( SWAP_MB > 0 )) || return 0
  if [[ -n $(swapon --show --noheadings) || -e /swapfile ]]; then
    ok "Swap already present"
    return 0
  fi
  free_mb=$(df --output=avail -m / | tail -n 1 | tr -d ' ')
  fs=$(stat -f -c %T /)
  if [[ $fs != ext2/ext3 && $fs != xfs ]] || (( free_mb < SWAP_MB + 4096 )); then
    warn "Swap skipped (filesystem $fs, ${free_mb} MB free)"
    return 0
  fi
  install -m 600 /dev/null /swapfile
  if dd if=/dev/zero of=/swapfile bs=1M count="$SWAP_MB" status=none &&
     mkswap /swapfile >/dev/null && swapon /swapfile 2>/dev/null; then
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >>/etc/fstab
    ok "${SWAP_MB} MB swap file created"
  else
    rm -f /swapfile
    warn "This VPS does not allow swap files, skipped"
  fi
}

# =============================================================================
#  STEP 6 - FIREWALL (ufw)
#  Everything coming in is blocked, except the ports opened here. Everything
#  going out is allowed. To open a port later: sudo ufw allow 8080/tcp
# =============================================================================
#
# Extra filters against scans and floods, added to ufw's own rules.
firewall_rules() { # firewall_rules CHAIN - rules that ufw does not have itself
  local c=$1
  cat <<EOF
# Impossible TCP flag combinations: NULL, XMAS and similar stealth scans
-A $c -p tcp --tcp-flags ALL NONE -j DROP
-A $c -p tcp --tcp-flags ALL ALL -j DROP
-A $c -p tcp --tcp-flags ALL FIN,PSH,URG -j DROP
-A $c -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
-A $c -p tcp --tcp-flags SYN,RST SYN,RST -j DROP
# New connections must start with SYN
-A $c -p tcp ! --syn -m conntrack --ctstate NEW -j DROP
# One address opening more than 100 connections per second
-A $c -p tcp --syn -m hashlimit --hashlimit-name vps_syn --hashlimit-mode srcip --hashlimit-above 100/second --hashlimit-burst 200 -j DROP
EOF
}

# Put those filters into ufw's rule file, between "BEGIN vps-hardening" and
# "END vps-hardening". Runs once for IPv4 and once for IPv6.
add_firewall_rules() { # FILE CHAIN RESTORE_COMMAND
  local file=$1 chain=$2 restore=$3 tmp
  # Let the kernel check each rule first: one bad rule would stop ufw loading.
  local line rules="" skipped=0
  while IFS= read -r line; do
    if [[ $line == -A* ]] &&
       ! printf '*filter\n:%s - [0:0]\n%s\nCOMMIT\n' "$chain" "$line" |
         "$restore" --test --noflush 2>/dev/null; then
      skipped=$((skipped + 1))
      line="# (rule left out: not supported by this kernel)"
    fi
    rules+=$line$'\n'
  done < <(firewall_rules "$chain")
  (( skipped == 0 )) || warn "$skipped of the extra packet filters not supported by this kernel ($file)"
  tmp=$(mktemp)
  # Drop the block from an earlier run, then insert before the COMMIT of *filter.
  sed '/^# BEGIN vps-hardening$/,/^# END vps-hardening$/d' "$file" |
    awk -v rules="$(echo '# BEGIN vps-hardening'; printf '%s' "$rules"; echo '# END vps-hardening')" '
      /^\*/ { table = $1 }
      /^COMMIT/ && table == "*filter" && !done { print rules; done = 1 }
      { print }' >"$tmp"
  cat "$tmp" >"$file"      # keeps owner and permissions
  rm -f "$tmp"
}

# Used below to make sure the firewall cannot block your new SSH port.
ssh_port_open() { # does the running firewall accept the new SSH port?
  local rules
  rules=$(iptables -S ufw-user-input) || return 1
  grep -qE -- "--dport $SSH_PORT .*-j (ACCEPT|ufw-user-limit-accept)" <<<"$rules"
}

# Save the firewall as it is now and write restore-firewall.sh. It runs only if the
# new login is not confirmed. Afterwards you want to keep the firewall.
prepare_firewall_restore() {
  local status
  status=$(LC_ALL=C ufw status)
  backup /etc/ufw /etc/default/ufw /etc/nftables.conf
  local table
  for table in "${NFT_TABLES[@]}"; do nft_table "$table"; done >"$BACKUP_DIR/nftables-rules.nft"
  {
    echo '#!/usr/bin/env bash'
    echo '# Restores the firewall from before the setup, including on or off'
    echo 'ufw --force disable'
    if (( NFT_SWITCH )); then
      echo 'systemctl unmask nftables'
      (( ! NFT_ENABLED )) || echo 'systemctl enable nftables'
    fi
    if (( NFT_ACTIVE )); then
      for table in "${NFT_TABLES[@]}"; do echo "nft delete table $table 2>/dev/null"; done
      # Load the saved rules, then mark the service as running without letting it
      # load its file, because that would erase the rules of Docker and others.
      cat <<EOF
if nft -f '$BACKUP_DIR/nftables-rules.nft'; then
  mkdir -p /run/systemd/system/nftables.service.d
  printf '[Service]\nExecStart=\nExecStart=/bin/true\n' >/run/systemd/system/nftables.service.d/vps-setup.conf
  systemctl daemon-reload
  systemctl start nftables
  rm -rf /run/systemd/system/nftables.service.d
  systemctl daemon-reload
else
  systemctl restart nftables
fi
EOF
    fi
    echo "rm -rf /etc/ufw && cp -a '$BACKUP_DIR/etc/ufw' /etc/ufw || exit 1"
    echo "cp -a '$BACKUP_DIR/etc/default/ufw' /etc/default/ufw || exit 1"
    if [[ $status == *"Status: active"* ]]; then echo 'ufw --force enable'; fi
  } >"$BACKUP_DIR/restore-firewall.sh"
  chmod 700 "$BACKUP_DIR/restore-firewall.sh"
}

# Switch nftables off without disturbing the rules of other programs.
switch_off_nftables() {
  (( NFT_SWITCH )) || return 0
  local table family name text
  if (( NFT_ACTIVE )); then
    # Stopping the service normally erases ALL loaded rules, also Docker's. This
    # temporary setting (in /run, gone in a moment) makes it stop quietly.
    mkdir -p /run/systemd/system/nftables.service.d
    printf '[Service]\nExecStop=\n' >/run/systemd/system/nftables.service.d/vps-setup.conf
    systemctl daemon-reload
    systemctl stop nftables
    rm -rf /run/systemd/system/nftables.service.d
    systemctl daemon-reload
  fi
  # "mask" keeps it off for good, even if an update or a program tries to start it.
  systemctl disable -q nftables 2>/dev/null || true
  systemctl mask -q nftables 2>/dev/null || warn "Could not block the nftables service, it is only disabled"
  for table in "${NFT_TABLES[@]}"; do
    read -r family name <<<"$table"
    text=$(nft_table "$table") || continue
    nft delete table "$family" "$name"
    if [[ $text == *DOCKER* ]]; then
      warn "Docker shared the table \"$table\". Restart Docker when this script is done."
    fi
  done
  ok "nftables switched off, ufw takes over"
}

setup_firewall() {
  step "Firewall"
  prepare_firewall_restore
  FIREWALL_PENDING=1      # from here on, stopping early restores the firewall
  add_firewall_rules /etc/ufw/before.rules  ufw-before-input  iptables-restore
  add_firewall_rules /etc/ufw/before6.rules ufw6-before-input ip6tables-restore

  ufw default deny incoming >/dev/null
  ufw default allow outgoing >/dev/null
  local p
  for p in "${OLD_PORTS[@]}"; do     # stays open until the new login works
    [[ $p == "$SSH_PORT" ]] || ufw allow "$p/tcp" >/dev/null
  done
  # "limit" = allow, but block an address that connects 6 times in 30 seconds.
  ufw limit "$SSH_PORT/tcp" comment 'SSH' >/dev/null
  if [[ $ALLOW_WEB == yes ]]; then
    ufw allow 80/tcp comment 'HTTP' >/dev/null
    ufw allow 443/tcp comment 'HTTPS' >/dev/null
  fi
  for p in "${KEEP_PORTS[@]}"; do
    ufw allow "$p" comment 'kept from nftables' >/dev/null
  done
  ufw logging low >/dev/null
  # As late as possible, so the server is without a firewall for only a moment.
  switch_off_nftables
  # Turn it on. If the extra filters cause trouble, retry with ufw's standard
  # rules. If that fails too, switch ufw off and stop.
  if ! ufw --force enable >/dev/null || ! ufw reload >/dev/null; then
    warn "ufw did not start with the extra packet filters, using its standard rules"
    sed -i '/^# BEGIN vps-hardening$/,/^# END vps-hardening$/d' /etc/ufw/before.rules /etc/ufw/before6.rules
    if ! ufw --force enable >/dev/null || ! ufw reload >/dev/null; then
      ufw --force disable >/dev/null || true
      die "ufw cannot run on this server. It was switched off again and SSH was not changed."
    fi
  fi
  # On kernels without rate limiting ufw skips a "limit" rule but still reports
  # success, which would leave SSH blocked. Look at the rules really loaded.
  if ! ssh_port_open; then
    ufw allow "$SSH_PORT/tcp" comment 'SSH' >/dev/null
    ssh_port_open || die "The firewall does not let port $SSH_PORT through. SSH was not changed."
    warn "No connection rate limit on this kernel; fail2ban still protects SSH"
  fi
  ok "Active, incoming traffic blocked by default"
}

# =============================================================================
#  STEP 7 - SSH   (the step that could lock you out, so it is guarded twice)
#
#  Order of events in setup_ssh, further down:
#    a. back up the current SSH config and write a rollback script
#    b. start a timer that runs the rollback after 15 minutes
#    c. write the new config and check it
#    d. restart SSH on the new port (sessions already open stay open)
#    e. wait for you to test the new login
#    f. "yes" cancels the timer; anything else restores the old setup
# =============================================================================

# Print the port(s) SSH uses right now. Asked in three ways, because the config file
# alone can be wrong: systemd may hold the port, or sshd was not restarted yet.
current_ssh_ports() {
  command -v sshd >/dev/null || return 0
  mkdir -p /run/sshd               # missing when SSH is socket activated
  {
    # 1. what the config says
    sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }'
    # 2. where sshd really listens (127.x and ::1 are only tunnels)
    ss -Hltnp | awk '/"sshd"/ && $4 !~ /^(127\.|\[::1\])/ { sub(/.*:/, "", $4); print $4 }'
    # 3. where systemd listens on behalf of SSH
    if systemctl is-active -q ssh.socket; then
      systemctl show -p Listen --value ssh.socket | grep -oE '[0-9]+ \(Stream\)' | cut -d' ' -f1
    fi
  } | sort -un || true
}

# Stop the SSH server that accepts new logins. Sessions that are open stay open.
# When SSH was started by systemd's socket, systemd can lose track of the old
# server. It would keep running with the OLD settings and block its port, so look
# for such a left-over (only within ssh.service) and end it too.
# This function is also copied into rollback-ssh.sh.
stop_ssh() {
  local pid
  systemctl stop ssh.service
  for pid in $(ss -Hltnp | grep -oE '"sshd",pid=[0-9]+' | grep -oE '[0-9]+$' | sort -u || true); do
    if grep -q '/ssh\.service$' "/proc/$pid/cgroup" 2>/dev/null &&
       tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -F '[listener]' >/dev/null; then
      kill "$pid" 2>/dev/null
    fi
  done
  sleep 1
}

# Save the SSH config and write rollback-ssh.sh. That script also works later:
# run it yourself if you ever want the old SSH setup back.
prepare_rollback() {
  tar -C / -czf "$BACKUP_DIR/ssh-config.tar.gz" etc/ssh/sshd_config etc/ssh/sshd_config.d
  # Remember exactly how SSH was started: by its service or by systemd's socket.
  local socket_active=0 socket_enabled=0 service_enabled=0 p
  if systemctl is-active  -q ssh.socket  2>/dev/null; then socket_active=1; fi
  if systemctl is-enabled -q ssh.socket  2>/dev/null; then socket_enabled=1; fi
  if systemctl is-enabled -q ssh.service 2>/dev/null; then service_enabled=1; fi
  {
    echo '#!/usr/bin/env bash'
    echo '# Restores the SSH configuration from before the setup.'
    echo '# With --with-firewall it restores the old firewall too (used automatically).'
    echo 'rm -rf /etc/ssh/sshd_config.d'
    echo "tar -C / -xzf '$BACKUP_DIR/ssh-config.tar.gz' || exit 1"
    # shellcheck disable=SC2016  # ${1} belongs to the generated script
    echo 'if [[ ${1:-} == --with-firewall ]]; then'
    echo "  bash '$BACKUP_DIR/restore-firewall.sh'"
    echo 'else'
    for p in "${OLD_PORTS[@]}"; do echo "  ufw allow $p/tcp"; done
    echo 'fi'
    echo 'mkdir -p /run/sshd'
    echo 'systemctl daemon-reload'
    (( service_enabled )) || echo 'systemctl disable ssh.service'
    (( ! socket_enabled )) || echo 'systemctl enable ssh.socket'
    declare -f stop_ssh
    echo 'stop_ssh'
    if (( socket_active )); then
      # If the socket does not come back, start SSH the normal way. A working
      # login matters more than the exact way it was started.
      echo 'if ! systemctl restart ssh.socket || ! systemctl is-active -q ssh.socket; then'
      echo '  systemctl disable --now ssh.socket'
      echo '  systemctl enable ssh.service'
      echo '  systemctl restart ssh.service'
      echo 'fi'
    else
      echo 'systemctl restart ssh.service'
    fi
  } >"$BACKUP_DIR/rollback-ssh.sh"
  chmod 700 "$BACKUP_DIR/rollback-ssh.sh"
}

# Run the rollback script now. Used by safety net 1.
# shellcheck disable=SC2317,SC2329  # called from cleanup
rollback_ssh() {
  cancel_rollback_timer
  bash "$BACKUP_DIR/rollback-ssh.sh" --with-firewall >/dev/null 2>&1 || return 1
  SSH_PENDING=0
  FIREWALL_PENDING=0
  warn "Previous SSH and firewall configuration restored (SSH port ${OLD_PORTS[*]}). Fix the problem and run the script again."
}

# Stop the 15-minute timer (safety net 2).
cancel_rollback_timer() {
  systemctl stop "$ROLLBACK_UNIT.timer" 2>/dev/null || true
  systemctl reset-failed "$ROLLBACK_UNIT.service" 2>/dev/null || true
}

# Write the new SSH settings.
write_ssh_config() {
  mkdir -p /etc/ssh/sshd_config.d /run/sshd
  grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config ||
    sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config

  # sshd uses the FIRST value it finds, so our 00- file wins over cloud-init's
  # 50-cloud-init.conf. Port and AllowUsers add up instead: disable the others.
  local f
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [[ -f $f && $f != "$SSHD_DROPIN" ]] || continue
    sed -i -E 's/^([[:space:]]*(Port|AllowUsers)[[:space:]=])/# vps-setup: \1/I' "$f"
  done

  # What the settings below mean:
  #   AllowUsers               only your admin user may log in
  #   PermitRootLogin no       root can never log in over SSH
  #   PubkeyAuthentication     log in with an SSH key ...
  #   AuthenticationMethods    ... and with nothing else, so passwords cannot be guessed
  #   MaxAuthTries             wrong attempts allowed per connection
  #   LoginGraceTime           seconds to finish logging in
  #   MaxStartups              limits how many unfinished logins can be open at once
  #   ClientAlive...           closes dead connections after about 10 minutes
  #   AllowTcpForwarding       "local" allows ssh -L tunnels; use "no" to forbid all
  #   LogLevel VERBOSE         also logs which key was used
  cat >"$SSHD_DROPIN" <<EOF
# Written by vps-setup-debian13.sh
Port $SSH_PORT
AllowUsers $NEW_USER
PermitRootLogin no

# Keys only
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
HostbasedAuthentication no

# Limits
MaxAuthTries 4
LoginGraceTime 30
MaxStartups 10:30:60
ClientAliveInterval 300
ClientAliveCountMax 2

# "local" keeps ssh -L tunnels and VS Code Remote working, blocks ssh -R
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no
PermitUserEnvironment no
LogLevel VERBOSE
EOF
  chmod 600 "$SSHD_DROPIN"
}

# Ask sshd which settings are really in effect, and stop if any is not as planned.
verify_ssh_config() { # check what sshd will really do, not just what we wrote
  sshd -t || die "sshd rejects the new configuration."
  local effective want
  effective=$(sshd -T -C "user=$NEW_USER,host=localhost,addr=127.0.0.1")
  for want in "port $SSH_PORT" "permitrootlogin no" "passwordauthentication no" \
              "kbdinteractiveauthentication no" "pubkeyauthentication yes" "allowusers $NEW_USER"; do
    grep -qxiF -- "$want" <<<"$effective" ||
      die "Another setting in /etc/ssh overrides '$want'."
  done
  [[ $(grep -c '^port ' <<<"$effective") == 1 ]] || die "sshd would listen on more than one port."

  # "Match" blocks set exceptions for some users or addresses. The check above
  # cannot try every address, so point them out.
  local exceptions
  exceptions=$(grep -lisE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf |
    tr '\n' ' ') || true
  if [[ -n $exceptions ]]; then
    warn "Your SSH config has \"Match\" blocks that can override these settings. Please check: $exceptions"
  fi
}

# Address to show in the login command. Prints YOUR_SERVER_IP when the server only
# knows a private address.
server_address() {
  local ip
  ip=$(awk '{print $3}' <<<"${SSH_CONNECTION:-}")
  [[ -n $ip ]] || ip=$(hostname -I | awk '{print $1}')
  case $ip in
    ""|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.*|127.*) echo YOUR_SERVER_IP ;;
    *) echo "$ip" ;;
  esac
}

# The SSH switch itself. The letters match the list at the start of step 7.
setup_ssh() {
  step "SSH"
  # a. Back up and prepare the rollback.
  prepare_rollback
  cancel_rollback_timer
  # b. SAFETY NET 2: a system timer. It works even if this script is killed or
  #    your connection drops before you can answer.
  systemd-run -q --unit="$ROLLBACK_UNIT" --on-active=$((CONFIRM_SECONDS + 300)) \
    /bin/bash "$BACKUP_DIR/rollback-ssh.sh" --with-firewall
  SSH_PENDING=1      # from here on, any exit restores the old setup

  # c. Write the new config and check it before using it.
  write_ssh_config
  verify_ssh_config

  # d. Restart SSH on the new port.
  # Debian uses the plain ssh.service. If someone switched this server to
  # ssh.socket, systemd would own the port and ignore sshd_config: undo that.
  # Sessions that are already open survive this.
  systemctl daemon-reload
  if systemctl is-active -q ssh.socket || systemctl is-enabled -q ssh.socket 2>/dev/null; then
    systemctl disable --now ssh.socket &>/dev/null || true
  fi
  stop_ssh || true
  systemctl enable -q ssh.service
  systemctl restart ssh.service
  sleep 1
  [[ -n $(ss -Hltn "sport = :$SSH_PORT") ]] || die "sshd is not listening on port $SSH_PORT."
  ok "sshd now listens on port $SSH_PORT"

  # e. Your turn: test the login from a second terminal.
  local reply
  cat <<EOF

${B}TEST IT NOW - keep this window open.${N}
In a second terminal on your own computer, run:

    ssh -p $SSH_PORT $NEW_USER@$(server_address)

and there check that this works too:   sudo whoami
If it times out, allow TCP $SSH_PORT in your provider's firewall and retry.

EOF
  # Wait for the answer. Anything other than yes or no asks again.
  local deadline=$((SECONDS + CONFIRM_SECONDS)) left
  while :; do
    left=$((deadline - SECONDS))
    (( left > 0 )) || die "No confirmation in time."
    read -r -t "$left" -p "Did the login work? Type yes to keep it, no to undo: " reply </dev/tty ||
      die "No confirmation in time."
    case ${reply,,} in
      yes) break ;;
      no)  die "SSH login was not confirmed." ;;
    esac
  done
  # f. You said yes: cancel both safety nets and keep the new setup.
  cancel_rollback_timer
  SSH_PENDING=0
  FIREWALL_PENDING=0
  ok "New SSH setup is permanent"
}

# =============================================================================
#  STEP 8 - CLOSE THE OLD WAY IN   (only reached after you typed "yes")
# =============================================================================
finish_lockdown() {
  step "Closing the old way in"
  local p
  for p in "${OLD_PORTS[@]}"; do
    [[ $p != "$SSH_PORT" ]] || continue
    ufw delete allow "$p/tcp" >/dev/null 2>&1 || true
    ufw delete limit "$p/tcp" >/dev/null 2>&1 || true
    ufw delete allow "$p"     >/dev/null 2>&1 || true
    if [[ $p == 22 ]]; then
      ufw delete allow OpenSSH >/dev/null 2>&1 || true
      ufw delete limit OpenSSH >/dev/null 2>&1 || true
    fi
    ok "Port $p closed"
  done
  # No one can log in with root's password any more. "sudo -i" still gives a root shell.
  passwd -l root >/dev/null
  ok "Root password locked (use sudo)"
}

# =============================================================================
#  STEP 9 - FAIL2BAN
#  Reads the SSH log and blocks addresses that fail too often.
#    findtime + maxretry   5 failures within 10 minutes lead to a ban
#    bantime               the first ban lasts 1 hour, repeat bans get longer
#    ignoreip              addresses that are never banned (only the server itself)
#  After editing the file: sudo systemctl restart fail2ban
# =============================================================================
setup_fail2ban() {
  step "fail2ban"
  # The journal is matched by unit name because newer OpenSSH logs from a
  # separate process (sshd-session) that the stock rule misses.
  local jail=/etc/fail2ban/jail.d/zz-vps-hardening.local
  local temporary=/etc/fail2ban/jail.d/zzz-vps-setup-temporary.local
  backup "$jail"
  rm -f "$temporary"

  # fail2ban also reads the last minutes of the log when it starts. Failed
  # attempts from your own login test must not get you banned, so addresses that
  # just logged in with your key are ignored, but only while it reads the old log.
  local trusted
  trusted=$(journalctl -q -u ssh.service --since "-1 hour" -o cat 2>/dev/null |
    awk -v u="$NEW_USER" '$1 == "Accepted" && $2 == "publickey" && $4 == u { print $6 }' |
    sort -u | tr '\n' ' ') || trusted=""
  cat >"$jail" <<EOF
# Written by vps-setup-debian13.sh
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
banaction = iptables-multiport
banaction_allports = iptables-allports
findtime = 10m
maxretry = 5
bantime = 1h
# Repeat offenders: 1h, 2h, 4h ... up to 4 weeks
bantime.increment = true
bantime.maxtime = 4w

[sshd]
enabled = true
port = $SSH_PORT
backend = systemd
filter = sshd[mode=aggressive]
journalmatch = _SYSTEMD_UNIT=ssh.service
EOF
  if [[ -n $trusted ]]; then
    printf '[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 %s\n' "$trusted" >"$temporary"
  fi

  # Check the config, start fail2ban, and wait up to 10 seconds until it is ready.
  local check i address
  check=$(fail2ban-client -t 2>&1) || { rm -f "$temporary"; die "fail2ban rejects its configuration: $check"; }
  systemctl enable -q fail2ban
  systemctl restart fail2ban
  for i in {1..10}; do
    ! fail2ban-client status sshd &>/dev/null || break
    sleep 1
  done
  rm -f "$temporary"
  if ! fail2ban-client status sshd &>/dev/null; then
    warn "fail2ban did not start after ${i}s. Look at: journalctl -u fail2ban"
    return 0
  fi

  # The old log is read within moments. From now on the normal rules apply to you too.
  if [[ -n $trusted ]]; then
    sleep 5
    for address in $trusted; do
      fail2ban-client set sshd delignoreip "$address" >/dev/null || true
    done
  fi
  ok "Watching SSH on port $SSH_PORT"
}

# =============================================================================
#  STEP 10 - SUMMARY
# =============================================================================
summary() {
  step "Done"
  cat <<EOF
  Log in:             ssh -p $SSH_PORT $NEW_USER@$(server_address)
  Firewall status:    sudo ufw status verbose
  Open another port:  sudo ufw allow 8080/tcp
  Banned addresses:   sudo fail2ban-client status sshd
  Unban yourself:     sudo fail2ban-client unban YOUR_IP
  Undo SSH changes:   sudo bash $BACKUP_DIR/rollback-ssh.sh

  Docker bypasses ufw for published ports. Use  -p 127.0.0.1:8080:80  unless a
  container really should be public.
EOF
  # Debian does not always leave a reboot-required flag, so compare kernels too.
  local newest
  newest=$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' | sed 's/^vmlinuz-//' | sort -V | tail -n 1)
  if [[ -f /run/reboot-required || ( -n $newest && $newest != "$(uname -r)" ) ]]; then
    warn "A reboot is needed to finish the updates: sudo reboot"
  fi
}

# =============================================================================
#  THE SCRIPT STARTS HERE
#  Everything above only defines functions. This list is the real order.
# =============================================================================
main() {
  parse_args "$@"                     # STEP 1   read the options
  preflight                           #          is this server suitable?
  gather_input                        #          questions, summary, "Continue?"

  # ---- From here on the server is changed ----
  install -d -m 700 "$BACKUP_DIR"     #          folder for backups and logs
  setup_packages                      # STEP 2   updates and packages
  setup_user                          # STEP 3   admin user and SSH key
  setup_kernel                        # STEP 4   kernel and network settings
  setup_system                        # STEP 5   auto updates, logs, swap
  setup_firewall                      # STEP 6   firewall on, old port still open
  setup_ssh                           # STEP 7   new SSH setup, waits for your test
  finish_lockdown                     # STEP 8   close the old port, lock root
  setup_fail2ban                      # STEP 9   ban attackers
  summary                             # STEP 10  useful commands
}

main "$@"