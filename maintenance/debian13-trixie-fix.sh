#!/usr/bin/env bash
#
# debian13-fix.sh - fixes for problems found by debian13-report.sh
#
# By default it only PREVIEWS. Add --apply to make changes; it then asks
# before each fix. Changed files are backed up in /var/backups/server-fix/
# and actions are logged in /var/log/server-fix.log.
#
#   sudo bash debian13-fix.sh [--apply] [--yes] FIX [FIX...]
#   (no sudo on this server? become root with "su -" and leave out "sudo")

set -uo pipefail
export LC_ALL=C.UTF-8 PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 022

APPLY=0 YES=0
ME="${SUDO_USER:-$(logname 2>/dev/null)}"   # who is really running this
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUPS="/var/backups/server-fix/$STAMP"
LOG=/var/log/server-fix.log
SSH_DROPIN=/etc/ssh/sshd_config.d/00-server-fix.conf

usage() {
  cat <<'EOF'
Usage: sudo bash debian13-fix.sh [--apply] [--yes] FIX [FIX...]

  Without --apply, nothing is changed: you only see what would happen.
  --yes skips the question before each fix.

Fixes:
  security-updates    Install security updates
  all-updates         Install all updates
  auto-updates        Turn on automatic security updates
  fail2ban            Install fail2ban and ban repeated SSH failures for 1 hour
  block-ip=ADDRESS    Block one address with ufw
  firewall=PORTS      Turn on ufw. SSH stays open, plus the ports you list,
                      e.g. firewall=80/tcp,443/tcp or firewall=none
  ssh-root-login      Stop root logging in with a password (keys still work)
  ssh-keys-only       Turn off SSH passwords for everyone
  lock-user=NAME      Lock an account and end its sessions
  restart-failed      Restart failed services
  time-sync           Turn on clock synchronisation
  clean-packages      Remove unneeded packages and downloaded package files
  clean-journal       Shrink the system journal to 500 MB (deletes old logs)
EOF
}
info() { printf '  %s\n' "$*"; }
log()  { if (( APPLY )); then printf '%s %s\n' "$(date '+%F %T')" "$*" >>"$LOG"; fi; }
fail() { printf '  NOT DONE: %s\n' "$*"; log "NOT DONE $*"; return 1; }
have() { command -v "$1" >/dev/null 2>&1; }

run() { # run a command, or only show it in preview mode
  if (( APPLY )); then
    printf '  running: %s\n' "$*"; log "run: $*"
    "$@" </dev/null || { local rc=$?; log "failed ($rc): $*"; return $rc; }
  else printf '  would run: %s\n' "$*"; fi
}
confirm() {
  (( APPLY )) || return 0
  (( YES )) && return 0
  local a
  if ! { printf '  Go ahead? Type yes: ' >/dev/tty && read -r a </dev/tty; } 2>/dev/null; then
    fail "no terminal to ask on. Connect with 'ssh -t', or add --yes"; return 1; fi
  [[ "$a" == yes ]] || fail "skipped by you"
}
backup() {
  [[ -e "$1" ]] || return 0
  mkdir -p "$BACKUPS" && chmod 700 "${BACKUPS%/*}" "$BACKUPS" && cp -a --parents -- "$1" "$BACKUPS/" || { fail "could not back up $1"; return 1; }
  info "backup: $BACKUPS$1"; log "backup $1 -> $BACKUPS$1"
}
write_file() { # path, content
  if (( APPLY )); then
    backup "$1" || return 1
    printf '%s\n' "$2" >"$1" && chmod 644 "$1" || { fail "could not write $1"; return 1; }
    info "wrote $1"; log "wrote $1"
  else info "would write $1:"; printf '%s\n' "$2" | sed 's/^/      /'; fi
}
apt_run() {
  run env DEBIAN_FRONTEND=noninteractive apt-get -y -o DPkg::Lock::Timeout=120 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}
apt_update() {
  run apt-get -o DPkg::Lock::Timeout=120 -o APT::Update::Error-Mode=any update || fail "could not refresh the package lists"
}
reboot_note() { # Debian does not always create /run/reboot-required
  local newest; newest="$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' 2>/dev/null | sed 's/^vmlinuz-//' | sort -V | tail -n1)"
  if [[ -e /run/reboot-required || ( -n "$newest" && "$newest" != "$(uname -r)" ) ]]; then info "A reboot is needed to use the new kernel or libraries."; fi
}

# ---- SSH facts, used to avoid locking you out ------------------------------
ssh_opt()   { mkdir -p /run/sshd 2>/dev/null; sshd -T 2>/dev/null | awk -v k="$1" '$1==k{print $2}'; }
ssh_ports() { { ssh_opt port; systemctl show ssh.socket -p Listen --value 2>/dev/null | grep -oE ':[0-9]+ ' | tr -d ': '; } | sort -un | sed '/^$/d'; }
ssh_peers() { ss -Htnp state established 2>/dev/null | grep '"sshd' | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/[][]//g; s/^::ffff://' | sort -u; }
admins()    { # root, sudo members, and users who recently became root with su
  { echo root; getent group sudo | cut -d: -f4 | tr ',' '\n'
    journalctl -q --no-pager -o cat --since '90 days ago' SYSLOG_IDENTIFIER=su 2>/dev/null | awk '$1=="(to" && $2=="root)"{print $3}'
  } | sed '/^$/d' | awk '!s[$0]++'; }
accepted()  { # prints "user method" for each login in the last 90 days
  journalctl -q --no-pager -o cat --since '90 days ago' _UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session \
    --grep '^Accepted ' 2>/dev/null | awk '$1=="Accepted" && $3=="for"{print $4, $2}' | sort -u; }
has_keys()  { local h; h="$(getent passwd "$1" | cut -d: -f6)"; [[ -n "$h" ]] && ssh-keygen -lf "$h/.ssh/authorized_keys" >/dev/null 2>&1; }
key_admin() { # an administrator who still has a key AND has really used one
  local u rootok; rootok="$(ssh_opt permitrootlogin)"
  while read -r u; do
    if [[ "$u" == root && "$rootok" != yes && "$rootok" != without-password && "$rootok" != prohibit-password ]]; then continue; fi
    if accepted | grep -qx "$u publickey" && has_keys "$u"; then echo "$u"; return 0; fi
  done < <(admins)
  return 1
}
ssh_apply() { # "Key value" lines. Tests them, reloads, and undoes on any problem
  local new old="" line key val existed=0
  if [[ -f "$SSH_DROPIN" ]]; then existed=1; old="$(cat "$SSH_DROPIN")"; fi
  new="$old"
  while read -r key val; do new="$(printf '%s\n' "$new" | grep -viE "^$key ")"; new+=$'\n'"$key $val"; done <<<"$1"
  new="$(printf '%s\n' "$new" | sed '/^$/d')"
  write_file "$SSH_DROPIN" "$new" || return 1
  if (( ! APPLY )); then info "would test the SSH configuration, then reload SSH"; return 0; fi
  undo() { if (( existed )); then printf '%s\n' "$old" >"$SSH_DROPIN"; else rm -f "$SSH_DROPIN"; fi; }
  mkdir -p /run/sshd
  if ! sshd -t; then undo; fail "SSH rejected the new configuration, so it was undone"; return 1; fi
  while read -r key val; do
    line="$(ssh_opt "${key,,}")"; [[ "$line" == without-password ]] && line=prohibit-password
    if [[ "$line" != "$val" ]]; then undo; fail "$key is still '$line' because of another setting, so the change was undone"; return 1; fi
  done <<<"$1"
  if systemctl is-active --quiet ssh.service && ! run systemctl reload ssh.service; then
    undo; systemctl reload ssh.service; fail "SSH did not reload, so the change was undone"; return 1; fi
  info "DONE. Keep this session open and test a new login in a second window."
  info "Undo: sudo rm $SSH_DROPIN && sudo systemctl reload ssh"
}

# ---- Fixes -----------------------------------------------------------------
fix_ssh_root_login() {
  info "Root will only be able to log in with an SSH key."
  if [[ "$(ssh_opt permitrootlogin)" =~ ^(no|prohibit-password|without-password|forced-commands-only)$ ]]; then info "Already done."; return 0; fi
  local u ok=""
  if has_keys root; then ok="root (key)"; else
    while read -r u; do if [[ "$u" != root ]] && accepted | grep -q "^$u "; then ok="$u"; break; fi; done < <(admins); fi
  if [[ -z "$ok" ]]; then fail "root has no SSH key and no other administrator has logged in lately, so you could be locked out"; return 1; fi
  info "Way back in: $ok"
  confirm && ssh_apply "PermitRootLogin prohibit-password"
}
fix_ssh_keys_only() {
  info "Nobody will be able to log in over SSH with a password."
  if [[ "$(ssh_opt passwordauthentication)" == no && "$(ssh_opt kbdinteractiveauthentication)" == no ]]; then info "Already done."; return 0; fi
  local u pw
  if ! u="$(key_admin)"; then
    fail "no administrator has logged in with an SSH key in the last 90 days, so you could be locked out"
    info "First run this on your own computer: ssh-copy-id USER@SERVER, then log in once with the key."; return 1; fi
  info "Way back in: $u (key login seen in the logs)"
  pw="$(accepted | awk '$2!="publickey"{print $1}' | sort -u | while read -r x; do has_keys "$x" || echo "$x"; done | paste -sd' ' -)"
  if [[ -n "$pw" ]]; then info "WARNING: these users log in with a password, have no key, and will lose access: $pw"; fi
  confirm && ssh_apply $'PasswordAuthentication no\nKbdInteractiveAuthentication no'
}
fix_block_ip() {
  local ip="$1"
  if ! python3 -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); sys.exit(a.is_loopback or a.is_unspecified or a.is_multicast)' "$ip" 2>/dev/null; then
    fail "'$ip' is not a single address that can be blocked"; return 1; fi
  if ssh_peers | grep -qxF -- "$ip"; then fail "$ip has an open SSH session right now, possibly yours"; return 1; fi
  if hostname -I | tr ' ' '\n' | grep -qxF -- "$ip"; then fail "$ip belongs to this server"; return 1; fi
  if ! have ufw || ! ufw status | grep -q '^Status: active'; then
    fail "ufw is not active, so a block would do nothing. Use the 'firewall' fix first"; return 1; fi
  info "All traffic from $ip will be blocked."
  confirm || return 1
  # Block rules must come before allow rules. "prepend" also handles IPv6.
  run ufw prepend deny from "$ip" || { fail "ufw refused the rule"; return 1; }
  info "Undo: sudo ufw delete deny from $ip"
}
fix_firewall() {
  local -a allow=() sshp=(); local p spec="$1"
  if have ufw && ufw status | grep -q '^Status: active'; then info "ufw is already active. Current rules:"; ufw status | sed 's/^/    /'; return 0; fi
  if systemctl is-enabled --quiet nftables 2>/dev/null || systemctl is-enabled --quiet netfilter-persistent 2>/dev/null; then
    fail "another firewall service is enabled (nftables or netfilter-persistent); two firewalls would conflict"; return 1; fi
  if [[ "$spec" != none ]]; then
    local -a parts; IFS=, read -ra parts <<<"$spec"
    for p in "${parts[@]}"; do
      [[ "$p" =~ ^([0-9]{1,5})(/(tcp|udp))?$ ]] && (( 10#${BASH_REMATCH[1]} >= 1 && 10#${BASH_REMATCH[1]} <= 65535 )) ||
        { fail "'$p' is not a port. Use for example 443/tcp"; return 1; }
      allow+=("$p"); done; fi
  mapfile -t sshp < <(ssh_ports)
  (( ${#sshp[@]} )) || { fail "could not find the SSH port, so you could be locked out"; return 1; }
  info "Incoming traffic will be blocked, except: SSH (${sshp[*]}) ${allow[*]-}"
  local lost
  lost="$(ss -H -tuln | awk '{n=split($5,a,":"); addr=substr($5,1,length($5)-length(a[n])-1); if (addr !~ /127\.|\[::1\]/) print a[n] "/" $1}' | sort -nu |
    while read -r x; do
      for p in "${sshp[@]/%//tcp}" ${allow[@]+"${allow[@]}"}; do [[ "$x" == "$p" || "${x%/*}" == "$p" ]] && continue 2; done; echo "$x"; done | paste -sd' ' -)"
  if [[ -n "$lost" ]]; then info "WARNING: these ports are in use now and will be blocked: $lost"; fi
  if have docker; then info "Note: ports published by Docker are not covered by ufw."; fi
  confirm || return 1
  have ufw || { apt_update && apt_run install ufw; } || { fail "could not install ufw"; return 1; }
  # Every allow rule must be in place before the firewall is switched on.
  for p in "${sshp[@]}"; do run ufw allow "$p/tcp" comment SSH || { fail "could not allow SSH; the firewall was left off"; return 1; }; done
  for p in ${allow[@]+"${allow[@]}"}; do run ufw allow "$p" || { fail "could not allow $p; the firewall was left off"; return 1; }; done
  run ufw default deny incoming && run ufw default allow outgoing && run ufw --force enable || { fail "ufw did not start"; return 1; }
  info "Keep this session open and test a new login in a second window. Undo: sudo ufw disable"
}
fix_fail2ban() {
  info "Addresses that fail SSH login 5 times in 10 minutes will be banned for 1 hour."
  confirm || return 1
  # Without the nft tool, fail2ban lists bans but does not actually block anyone.
  if ! have fail2ban-client || ! have nft; then
    apt_update || return 1
    apt_run install fail2ban nftables python3-systemd || { fail "could not install fail2ban and nftables"; return 1; }; fi
  write_file /etc/fail2ban/jail.d/server-fix.local $'[sshd]\nenabled = true\nbackend = systemd\nmaxretry = 5\nfindtime = 10m\nbantime = 1h' || return 1
  if (( APPLY )) && ! fail2ban-client -t >/dev/null 2>&1; then
    rm -f /etc/fail2ban/jail.d/server-fix.local; fail "fail2ban rejected the settings, so they were removed"; return 1; fi
  run systemctl enable fail2ban && run systemctl restart fail2ban || { fail "fail2ban did not start"; return 1; }
  if (( APPLY )); then
    local i; for i in 1 2 3 4 5 6 7 8 9 10; do fail2ban-client status sshd >/dev/null 2>&1 && { info "DONE. The sshd jail is running."; break; }; sleep 1; done
    (( i < 10 )) || { fail "the sshd jail did not start; see: journalctl -u fail2ban"; return 1; }; fi
  info "If you ban yourself: sudo fail2ban-client set sshd unbanip ADDRESS"
}
fix_security_updates() {
  local -a pkgs=() auto=()
  info "Security updates will be installed. Services may restart; the server is not rebooted."
  confirm || return 1
  apt_update || return 1
  # Already installed packages whose new version comes from the security source
  mapfile -t pkgs < <(apt-get -s dist-upgrade 2>/dev/null | awk '/^Inst / && $3 ~ /^\[/ && /-security/{print $2}')
  if (( ! ${#pkgs[@]} )); then info "No security updates are waiting."; return 0; fi
  info "Packages: ${pkgs[*]}"
  mapfile -t auto < <(apt-mark showauto "${pkgs[@]}" 2>/dev/null)
  apt_run --only-upgrade install "${pkgs[@]}" || { fail "apt reported an error"; return 1; }
  # Naming packages marks them as wanted by you; restore the original marks
  if (( ${#auto[@]} )); then run apt-mark auto "${auto[@]}" >/dev/null; fi
  reboot_note
}
fix_all_updates() {
  info "All updates will be installed. Your changed configuration files are kept. Services may restart."
  confirm || return 1
  apt_update || return 1
  apt_run --with-new-pkgs upgrade || { fail "apt reported an error"; return 1; }
  reboot_note
}
fix_auto_updates() {
  info "Security updates, and fixes from Debian point releases, will be installed automatically every day."
  confirm || return 1
  dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed' ||
    { apt_update && apt_run install unattended-upgrades; } || { fail "could not install it"; return 1; }
  write_file /etc/apt/apt.conf.d/20auto-upgrades $'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";' || return 1
  run systemctl enable --now apt-daily.timer apt-daily-upgrade.timer || fail "could not turn on the timers"
}
fix_lock_user() {
  local u="$1" others
  if [[ ! "$u" =~ ^[a-z_][a-z0-9_.-]*$ ]] || ! getent passwd "$u" >/dev/null; then fail "no such user: $u"; return 1; fi
  if [[ "$u" == root ]]; then fail "root cannot be locked with this script"; return 1; fi
  if [[ "$u" == "$ME" ]]; then fail "$u is the account you are using"; return 1; fi
  others="$(admins | grep -vxF -- "$u" | grep -vx root | paste -sd' ' -)"
  if admins | grep -qxF -- "$u" && [[ -z "$others" && -n "$ME" && "$ME" != root ]]; then fail "$u is the only administrator"; return 1; fi
  info "'$u' will not be able to log in, with a password or a key, and their sessions will end. Files are kept."
  confirm || return 1
  run usermod --lock --expiredate 1970-01-02 "$u" || { fail "usermod failed"; return 1; }
  run loginctl terminate-user "$u"
  # Also stop anything left over, such as background jobs. Never for UID 0.
  if (( $(id -u "$u") != 0 )) && { (( ! APPLY )) || pgrep -u "$u" >/dev/null; }; then run pkill -KILL -u "$u"; fi
  info "Undo: sudo usermod --unlock --expiredate '' $u"
}
fix_restart_failed() {
  local -a units; mapfile -t units < <(systemctl list-units --failed --plain --no-legend | awk '{print $1}')
  if (( ! ${#units[@]} )); then info "No failed services."; return 0; fi
  info "Will restart: ${units[*]}"
  confirm || return 1
  local u bad=0
  for u in "${units[@]}"; do run systemctl restart "$u" || { info "$u failed again; see: journalctl -u $u -n 50"; bad=1; }; done
  return $bad
}
fix_time_sync() { info "The clock will be kept in sync over the network."; confirm && { run timedatectl set-ntp true || fail "no time service could be enabled; try: apt install systemd-timesyncd"; }; }
fix_clean_packages() {
  info "These packages are no longer needed and will be removed:"
  apt-get -s autoremove 2>/dev/null | awk '/^Remv/{print "    " $2}'
  confirm && apt_run autoremove && run apt-get clean
}
fix_clean_journal() {
  info "Old logs will be DELETED until 500 MB remain. This includes old login records and cannot be undone."
  info "Do not do this if you are investigating a break-in."
  confirm && run journalctl --vacuum-size=500M
}

main() {
  local -a todo=(); local a
  for a in "$@"; do
    case "$a" in
      --apply) APPLY=1;; --yes) YES=1;; -h|--help) usage; exit 0;;
      block-ip=?*|firewall=?*|lock-user=?*|security-updates|all-updates|auto-updates|fail2ban|ssh-root-login|ssh-keys-only|restart-failed|time-sync|clean-packages|clean-journal) todo+=("$a");;
      *) usage >&2; printf '\nERROR: unknown fix or option: %s\n' "$a" >&2; exit 2;;
    esac
  done
  if (( ! ${#todo[@]} )); then usage; exit 2; fi
  (( EUID == 0 )) || { echo "ERROR: run this as root (with sudo, or after 'su -')" >&2; exit 1; }
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != debian || "${VERSION_ID:-}" != 13* ]]; then echo "ERROR: made for Debian 13 (Trixie), this is ${PRETTY_NAME:-unknown}" >&2; exit 1; fi
  if (( APPLY )); then touch "$LOG" && chmod 640 "$LOG"; else echo "PREVIEW ONLY - nothing will be changed. Add --apply to make changes."; fi

  local rc=0 name
  for a in "${todo[@]}"; do
    printf '\n== %s ==\n' "$a"; log "== $a (by ${ME:-root})"
    name="${a%%=*}"; name="fix_${name//-/_}"
    if [[ "$a" == *=* ]]; then "$name" "${a#*=}" || rc=1; else "$name" || rc=1; fi
  done
  if (( APPLY )); then printf '\nLog: %s\n' "$LOG"; fi
  exit $rc
}
main "$@"