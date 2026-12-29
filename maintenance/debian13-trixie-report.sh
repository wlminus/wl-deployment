#!/usr/bin/env bash
#
# debian13-report.sh - READ-ONLY security and health report for Debian 13 (Trixie)
#
# The report is written to standard output. The script creates no files,
# changes no settings, installs nothing and restarts nothing.
#
#   sudo bash debian13-report.sh [options] > report.txt
#   (no sudo on this server? become root with "su -" and leave out "sudo")
#
# Options:
#   --days N          Period to cover, 1-365 (default: 7)
#   --hours HH-HH     Normal working hours, server time, e.g. 07-20.
#                     Logins outside them are flagged (default: off)
#   --backup-dir DIR  Warn if the newest file in DIR is over 2 days old
#   --full-commands   Show sudo commands with arguments. Off by default,
#                     because arguments can contain passwords
#   --help            Show this help

set -uo pipefail
export LC_ALL=C.UTF-8 PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# ---- Thresholds you may want to tune ---------------------------------------
DISK_WARN=80          # % used
DISK_CRIT=90
MEM_WARN=10           # % available memory left
CERT_WARN_DAYS=21
BACKUP_MAX_DAYS=2
APT_INDEX_MAX_DAYS=3
BRUTE_WARN=50         # rejected SSH connections, when fail2ban is not running
BREACH_FAILS=5        # failures before a success from the same IP
BLOCK_SUGGEST=20      # rejected connections before an IP is suggested for blocking
LIST_MAX=25           # max rows per table
# Ports that should rarely be reachable from outside
RISKY_PORTS=" 21 23 111 139 445 2049 2375 3306 5432 5900 6379 9200 11211 27017 "

DAYS=7 HOURS="" BACKUP_DIR="" FULL_CMDS=0
BODY="" ; SECTION="" ; declare -a SECTIONS=() FINDINGS=() FIXES=() MANUAL=()
declare -A STATUS=()

# ---- Helpers ---------------------------------------------------------------
usage() {
  cat <<'EOF'
Usage: sudo bash debian13-report.sh [options] > report.txt
  --days N          Period to cover, 1-365 (default: 7)
  --hours HH-HH     Flag logins outside these hours, e.g. 07-20 (server time)
  --backup-dir DIR  Warn if the newest file in DIR is over 2 days old
  --full-commands   Show sudo commands with their arguments
EOF
}
die()   { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
have()  { command -v "$1" >/dev/null 2>&1; }
say()   { BODY+="$*"$'\n'; }
block() { # indent multi-line text; second argument is shown when it is empty
  if [[ -n "$1" ]]; then BODY+="$(printf '%s\n' "$1" | sed 's/^/    /')"$'\n'
  else BODY+="    ${2:-(none)}"$'\n'; fi
}
section() {
  SECTION="$1"; SECTIONS+=("$1"); STATUS["$1"]=OK
  BODY+=$'\n'"======================================================================"$'\n'"$1"$'\n'"======================================================================"$'\n'
  printf '  checking: %s\n' "$1" >&2
}
rank() { case "$1" in CRIT) echo 3;; WARN) echo 2;; INFO) echo 1;; *) echo 0;; esac; }
finding() { # LEVEL "message" ["fix action"] ["manual advice"]
  FINDINGS+=("$1|$2")
  if (( $(rank "$1") > $(rank "${STATUS[$SECTION]}") )); then STATUS[$SECTION]="$1"; fi
  say "  [$1] $2"
  if [[ -n "${3:-}" && " ${FIXES[*]-} " != *" $3 "* ]]; then FIXES+=("$3"); fi
  if [[ -n "${4:-}" ]]; then MANUAL+=("$4"); fi
}
lines() { if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }
table() { if [[ -n "$1" ]]; then printf '%s\n' "$1" | awk -v n="$LIST_MAX" 'NR<=n{print} END{if(NR>n) printf "... and %d more\n", NR-n}'; fi; }
jr()    { timeout 180 journalctl --quiet --no-pager "$@" 2>/dev/null; }

# ---- SSH log parsing -------------------------------------------------------
# OpenSSH 10 logs as sshd, sshd-session and sshd-auth. _UID=0 is set by
# journald itself, so ordinary local users cannot fake these entries.
ssh_journal() {
  jr -o short-iso _UID=0 SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session \
     SYSLOG_IDENTIFIER=sshd-auth "$@"
}
# Output, tab separated: TYPE time ip port user detail
#   A accepted (detail=method)   F failed auth   I invalid user
#   C closed before login        D dropped by PerSourcePenalties
# User names are chosen by the attacker, so the address is always taken from
# the LAST " from " in the line.
parse_ssh() {
  awk '
  function clean(s) { gsub(/[\t|]/, "_", s); if (length(s) > 32) s = substr(s,1,29) "..."; return s == "" ? "(empty)" : s }
  function lastpos(s, t,   p, q, off) { off = 0; q = 0
    while ((p = index(substr(s, off+1), t)) > 0) { q = off + p; off = q } return q }
  function out(type, user, ip, port, d) {
    if (ip !~ /^[0-9a-fA-F.:]+(%[a-zA-Z0-9]+)?$/) return
    print type "\t" ts "\t" ip "\t" port "\t" clean(user) "\t" d }
  { i = index($0, "]: "); if (!i) next
    ts = $1; m = substr($0, i+3); pre = sub(/ \[preauth\]$/, "", m) }
  m ~ /^Accepted [^ ]+ for [^ ]+ from [^ ]+ port [0-9]+/ {
    split(m, a, " "); out("A", a[4], a[6], a[8], a[2]); next }
  m ~ /^Failed [^ ]+ for / || m ~ /^Invalid user / {
    p = lastpos(m, " from "); if (!p) next
    head = substr(m, 1, p-1); split(substr(m, p+6), a, " ")
    if (m ~ /^Invalid/) { t = "I"; d = "invalid"; sub(/^Invalid user ?/, "", head) }
    else { t = "F"; sub(/^Failed [^ ]+ for ?/, "", head)
           d = sub(/^invalid user ?/, "", head) ? "invalid" : "valid" }
    out(t, head, a[1], a[3], d); next }
  m ~ /^(Connection (closed|reset) by|Disconnected from|Disconnecting) (authenticating|invalid) user / {
    d = (m ~ /^(Connection (closed|reset) by|Disconnected from|Disconnecting) invalid/) ? "invalid" : "valid"
    sub(/^(Connection (closed|reset) by|Disconnected from|Disconnecting) (authenticating|invalid) user /, "", m)
    p = lastpos(m, " port "); if (!p) next
    port = substr(m, p+6); sub(/[^0-9].*$/, "", port); head = substr(m, 1, p-1)
    q = lastpos(head, " "); out("C", substr(head, 1, q-1), substr(head, q+1), port, d); next }
  m ~ /^drop connection .* from \[/ {
    p = index(m, " from ["); r = substr(m, p+7); q = index(r, "]"); out("D", "-", substr(r, 1, q-1), 0, "-") }
  '
}
# Reads parsed events. A connection counts once, however many log lines it has.
reject_stats() { awk -F'\t' '
  $1=="F"||$1=="I"||$1=="C" { k=$3 ":" $4; if (!(k in s)) { s[k]=1; n++ } if ($1=="F") f++; ip[$3]=1 }
  $1=="D" { d++; ip[$3]=1 }
  END { for (x in ip) u++; print n+0, f+0, u+0, d+0 }'; }

# ---- 1 + 2. SSH ------------------------------------------------------------
EVENTS="" ACCEPTED_IPS="" F2B_ACTIVE=0 PWAUTH="" PEERS=""
check_logins() {
  section "1. SUCCESSFUL SSH LOGINS"
  EVENTS="$(ssh_journal --since "@$START" | parse_ssh)"
  local acc; acc="$(printf '%s\n' "$EVENTS" | awk -F'\t' '$1=="A"')"
  ACCEPTED_IPS="$(printf '%s\n' "$acc" | cut -f3 | sort -u)"
  say "  Logins in this period: $(lines "$acc")"
  say ""
  say "  Grouped by user, address and method:"
  block "$(table "$(printf '%s\n' "$acc" | awk -F'\t' 'NF { k=$5 "\t" $3 "\t" $6; c[k]++; l[k]=$2 }
      END { for (k in c) { split(k,a,"\t"); printf "%5d x  %-16s %-39s %-20s last %s\n", c[k], a[1], a[2], a[3], l[k] } }' | sort -rn)")"
  say "  Most recent:"
  block "$(printf '%s\n' "$acc" | tail -n "$LIST_MAX" | awk -F'\t' 'NF { printf "%s  %-16s %-39s %s\n", $2, $5, $3, $6 }')"

  local r p
  p="$(printf '%s\n' "$acc" | awk -F'\t' '$5=="root" && ($6 ~ /^password|^keyboard/)' )"
  r="$(printf '%s\n' "$acc" | awk -F'\t' '$5=="root"')"
  if [[ -n "$p" ]]; then finding CRIT "root logged in with a password $(lines "$p") time(s)" "ssh-root-login"
  elif [[ -n "$r" ]]; then finding INFO "root logged in directly with a key $(lines "$r") time(s); a personal account with sudo is easier to audit"; fi
  p="$(printf '%s\n' "$acc" | awk -F'\t' '$5!="root" && ($6 ~ /^password|^keyboard/){print $5}' | sort -u | paste -sd, -)"
  if [[ -n "$p" ]]; then finding WARN "Password logins by: $p (SSH keys are safer)" "ssh-keys-only"; fi

  # New addresses, compared with the older part of the journal
  if (( JOURNAL_START > 0 && JOURNAL_START < START - 86400 )); then
    local old new
    old="$(ssh_journal --until "@$START" --grep '^Accepted ' | parse_ssh | cut -f3 | sort -u)"
    if [[ -n "$old" ]]; then
      new="$(comm -13 <(printf '%s\n' "$old") <(printf '%s\n' "$ACCEPTED_IPS") | sed '/^$/d' | paste -sd' ' -)"
      if [[ -n "$new" ]]; then finding WARN "Logins from addresses not seen before this period: $new" "" "Confirm that you recognise these login addresses: $new"
      else say "  All login addresses were also seen before this period."; fi
    else say "  New-address check skipped: no logins recorded before this period."; fi
  else say "  New-address check skipped: the journal has no older logins to compare with."; fi

  if [[ -n "$HOURS" ]]; then
    local odd; odd="$(printf '%s\n' "$acc" | awk -F'\t' -v a="${HOURS%-*}" -v b="${HOURS#*-}" 'NF {
      h=substr($2,12,2)+0; a+=0; b+=0; ok=(a<=b) ? (h>=a && h<b) : (h>=a || h<b)
      if (!ok) print $2 "  " $5 "  " $3 }')"
    if [[ -n "$odd" ]]; then finding WARN "$(lines "$odd") login(s) outside $HOURS:"; block "$(table "$odd")"; fi
  fi
}

check_attacks() {
  section "2. UNAUTHORIZED LOGIN ATTEMPTS"
  local conns fails ips drops prev pc=""
  read -r conns fails ips drops <<<"$(printf '%s\n' "$EVENTS" | reject_stats)"
  say "  Rejected connections:     $conns"
  say "  Failed login tries:       $fails"
  say "  Source addresses:         $ips"
  say "  Dropped by SSH penalties: $drops (OpenSSH slows down repeat offenders itself)"
  if (( JOURNAL_START > 0 && JOURNAL_START <= PREV_START )); then
    prev="$(ssh_journal --since "@$PREV_START" --until "@$START" | parse_ssh | reject_stats)"; pc="${prev%% *}"
    say "  Previous $DAYS day(s):       $pc rejected connections"
  else say "  Previous period:          not available, the journal does not go back far enough"; fi

  local top
  top="$(printf '%s\n' "$EVENTS" | awk -F'\t' '$1=="F"||$1=="I"||$1=="C" { k=$3 ":" $4; if (!(k in s)) { s[k]=1; c[$3]++ } l[$3]=$2 }
      END { for (i in c) printf "%7d  %-39s last %s\n", c[i], i, l[i] }' | sort -rn)"
  say ""; say "  Top source addresses (rejected connections):"
  block "$(printf '%s\n' "$top" | head -n 15)"
  local names
  names="$(printf '%s\n' "$EVENTS" | awk -F'\t' '$1=="F"||$1=="I"||$1=="C" { k=$3 ":" $4 "\t" $5; if (!(k in s)) { s[k]=1; print $5 } }' |
    sort | uniq -c | sort -rn)"
  local real="" fake="" c u
  while read -r c u; do
    [[ -n "$c" ]] || continue
    if [[ -n "${ACCOUNTS[$u]+x}" ]]; then real+="$(printf '%7d  %s' "$c" "$u")"$'\n'; else fake+="$(printf '%7d  %s' "$c" "$u")"$'\n'; fi
  done < <(printf '%s\n' "$names" | head -n 3000)
  say "  Targeted accounts that EXIST on this server:"; block "$(printf '%s' "$real" | head -n 15)"
  say "  Targeted names that do not exist (top 10):";    block "$(printf '%s' "$fake" | head -n 10)"

  # The important one: repeated failures, then success, from one address
  local breach
  breach="$(printf '%s\n' "$EVENTS" | awk -F'\t' -v n="$BREACH_FAILS" '
    $1=="F" { f[$3]++ }
    $1=="F"||$1=="I"||$1=="C" { k=$3 ":" $4; if (!(k in s)) { s[k]=1; c[$3]++ } }
    $1=="A" { x = f[$3]+0; if (c[$3] > x) x = c[$3]
              if (x >= n && !($3 SUBSEP $5 in d)) { d[$3,$5]=1; print $3, $5, $6, x, $2 } }')"
  if [[ -n "$breach" ]]; then
    local ip user meth cnt when lvl
    while read -r ip user meth cnt when; do
      lvl=WARN; if [[ "$meth" != publickey ]]; then lvl=CRIT; fi
      finding "$lvl" "$ip failed $cnt times, then logged in as '$user' by $meth at $when" "" \
        "Ask '$user' whether the login from $ip was theirs. If not: cut network access, run the fix 'lock-user=$user', and treat the server as compromised"
    done <<<"$breach"
  else say "  [OK] No address failed $BREACH_FAILS or more times and then got in."; fi

  if have fail2ban-client && systemctl is-active --quiet fail2ban; then
    F2B_ACTIVE=1; say "  Fail2ban (sshd jail):"
    block "$(timeout 20 fail2ban-client status sshd 2>&1 | sed 's/^[|` -]*//' | cut -c1-300)"
    if ! timeout 20 fail2ban-client status sshd >/dev/null 2>&1; then
      F2B_ACTIVE=0; finding WARN "Fail2ban is running, but its sshd jail is not" "fail2ban"; fi
    if timeout 20 fail2ban-client get sshd actions 2>/dev/null | grep -q nftables && ! have nft; then
      F2B_ACTIVE=0; finding WARN "Fail2ban lists bans but cannot block anyone: the nft tool is missing" "fail2ban"; fi
  elif (( conns >= BRUTE_WARN )); then
    finding WARN "$conns rejected connections and fail2ban is not running" "fail2ban"
  else say "  Fail2ban is not running."; fi
  if [[ -n "$pc" ]] && (( conns >= BRUTE_WARN && conns > pc * 3 )); then
    finding WARN "Rejected connections more than tripled compared with the previous period"; fi

  # Suggest blocking only heavy sources that never logged in and are not connected
  local n addr k=0
  while read -r n addr _; do
    [[ -n "$n" ]] || continue
    if (( n < BLOCK_SUGGEST || k >= 5 )); then break; fi
    if grep -qxF -- "$addr" <(printf '%s\n%s\n' "$ACCEPTED_IPS" "$PEERS"); then continue; fi
    if (( k == 0 && F2B_ACTIVE == 0 )); then finding INFO "Persistent sources can be blocked, see the suggested fixes"; fi
    if (( F2B_ACTIVE == 0 )); then FIXES+=("block-ip=$addr"); fi
    k=$((k+1))
  done <<<"$top"
}

# ---- 3. Accounts -----------------------------------------------------------
check_accounts() {
  section "3. PRIVILEGES AND ACCOUNTS"
  local s cmds v
  s="$(jr -o short-iso --since "@$START" SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=sudo-rs SYSLOG_IDENTIFIER=sudo.ws |
       awk '{ i=index($0,"]: "); if (i) print $1 "\t" substr($0,i+3) }')"
  cmds="$(printf '%s\n' "$s" | awk -F'\t' -v full="$FULL_CMDS" '{
      p=index($2," ; COMMAND="); u=index($2," : "); if (!p || !u || $2 ~ /NOT in sudoers|not allowed|incorrect password/) next
      usr=substr($2,1,u-1); gsub(/ /,"",usr); c=substr($2,p+11); if (!full) sub(/ .*/,"",c)
      printf "%-14s %s\n", usr, substr(c,1,160) }' | sort | uniq -c | sort -rn)"
  say "  sudo commands (count, user, program):"; block "$(table "$cmds")"
  v="$(printf '%s\n' "$s" | awk -F'\t' '
      $2 ~ /^pam_unix\(sudo[^)]*:auth\): authentication failure/ { x=$2; if (!sub(/.* user=/,"",x)) x="?"; sub(/ .*/,"",x); print x }' |
      sort | uniq -c | sort -rn)"
  if [[ -n "$v" ]]; then
    if awk '$1>=5{f=1} END{exit !f}' <(printf '%s\n' "$v"); then finding WARN "Repeated failed sudo passwords:"; else say "  Failed sudo passwords:"; fi
    block "$v"
  else say "  [OK] No failed sudo passwords."; fi
  v="$(printf '%s\n' "$s" | awk -F'\t' '$2 ~ /NOT in sudoers|command not allowed/ { print $1 "  " substr($2,1,100) }')"
  if [[ -n "$v" ]]; then finding WARN "sudo was refused $(lines "$v") time(s):"; block "$(table "$v")"; fi
  if ! have sudo; then say "  Note: sudo is not installed, so root work is done through su or a root login."; fi
  v="$(jr -o short-iso --since "@$START" SYSLOG_IDENTIFIER=su | grep -E '\(to |FAILED SU' | cut -d' ' -f1,4- | cut -c1-120)"
  say "  su use:"; block "$(table "$v")"
  if grep -q 'FAILED SU' <<<"$v"; then finding WARN "There were failed su attempts, listed above"; fi

  v="$(jr -o short-iso --since "@$START" SYSLOG_IDENTIFIER=useradd SYSLOG_IDENTIFIER=usermod SYSLOG_IDENTIFIER=userdel \
        SYSLOG_IDENTIFIER=gpasswd SYSLOG_IDENTIFIER=passwd SYSLOG_IDENTIFIER=chpasswd SYSLOG_IDENTIFIER=chage |
        grep -vE 'pam_|gkr-pam' | cut -d' ' -f1,3- | cut -c1-150)"
  say "  Account changes in this period:"; block "$(table "$v")"
  local n
  n="$(grep -oE 'new user: name=[^,]+, UID=[0-9]+' <<<"$v" | sed -E 's/.*name=([^,]+), UID=([0-9]+)/\1 \2/' | awk '$2>=1000 && $2<60000{print $1}' | paste -sd, -)"
  if [[ -n "$n" ]]; then finding WARN "New user account(s): $n" "" "Confirm that you created: $n"; fi
  if grep -qE "(add '[^']+' to group '(sudo|admin|docker|lxd)'|to group (sudo|admin|docker|lxd)\b)" <<<"$v"; then
    finding WARN "A user was added to a group that gives root power (sudo, docker, lxd)" "" "Confirm the group changes in section 3"; fi

  n="$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | paste -sd, -)"
  if [[ -n "$n" ]]; then finding CRIT "Extra account(s) with full root power (UID 0): $n" "" "Find out who created the UID 0 account(s) $n. This is a common backdoor"
  else say "  [OK] root is the only UID 0 account."; fi
  n="$(awk -F: '$2==""{print $1}' /etc/shadow | paste -sd, -)"
  if [[ -n "$n" ]]; then finding CRIT "Account(s) without a password: $n" "" "Set a password or lock: $n"; fi

  say "  Members of root-level groups:"
  block "$(for g in sudo admin docker lxd; do getent group "$g" | awk -F: '$4!=""{print $1 ": " $4}'; done)"
  say "  Accounts that can log in:"
  block "$(getent passwd | awk -F: '$7 !~ /(nologin|false|sync)$/ && $7!="" {printf "%-16s uid %-6s %s\n",$1,$3,$7}' | head -n 50)"

  say "  SSH keys that can log in:"
  local user home f k m keys="" changed=""
  while IFS=: read -r user _ _ _ _ home _; do
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [[ -f "$f" && -s "$f" ]] || continue
      m="$(stat -c %Y -- "$f" 2>/dev/null || echo 0)"
      k="$(timeout 10 ssh-keygen -lf "$f" 2>/dev/null | cut -c1-120)"
      keys+="$user (file changed $(date -d "@$m" +%F)):"$'\n'"$(printf '%s\n' "${k:-could not be read as keys}" | sed 's/^/  /')"$'\n'
      if (( m >= START )); then changed+=" $user"; fi
    done
  done < <(getent passwd | sort -t: -u -k6,6)
  block "${keys%$'\n'}"
  if [[ -n "$changed" ]]; then finding WARN "authorized_keys changed in this period for:$changed" "" "Check that every SSH key in section 3 is yours, for:$changed"; fi

  v="$(find /etc/sudoers /etc/sudoers.d -type f -newermt "@$START" 2>/dev/null)"
  if [[ -n "$v" ]]; then finding WARN "sudo rules changed in this period:"; block "$v"; fi
  v="$(find /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /etc/systemd/system \
        -type f -newermt "@$START" 2>/dev/null)"
  if [[ -n "$v" ]]; then finding INFO "Scheduled jobs or services changed in this period (updates can cause this):"; block "$(table "$v")"; fi
  if [[ -s /etc/ld.so.preload ]]; then finding WARN "/etc/ld.so.preload is in use, which is rare and sometimes malicious" "" "Check the library named in /etc/ld.so.preload"; fi
}

# ---- 4. Exposure -----------------------------------------------------------
check_exposure() {
  section "4. EXPOSURE"
  local socks pub cfg v
  socks="$(ss -H -tulnp 2>/dev/null | awk '{ a=$5; n=split(a,p,":"); port=p[n]; addr=substr(a,1,length(a)-length(port)-1)
      proc="-"; if (match($0,/\(\("[^"]+"/)) proc=substr($0,RSTART+3,RLENGTH-4)
      sub(/%.*/,"",addr); gsub(/[\[\]]/,"",addr)
      local_=(addr ~ /^127\./ || addr=="::1" || addr ~ /^::ffff:127\./)
      print (local_?"local":"PUBLIC") "\t" $1 "\t" port "\t" addr "\t" proc }' | sort -u | sort -t$'\t' -k1,1 -k3,3n)"
  pub="$(printf '%s\n' "$socks" | awk -F'\t' '$1=="PUBLIC"')"
  say "  Listening on network addresses:"
  block "$(printf '%s\n' "$pub" | awk -F'\t' 'NF{printf "%-4s %-6s %-39s %s\n",$2,$3,$4,$5}')"
  say "  Listening on this machine only: $(printf '%s\n' "$socks" | awk -F'\t' '$1=="local"{print $3 "/" $2}' | sort -nu | paste -sd' ' -)"

  local ssh_ports="" ok_ports="" risky="" proto port proc
  cfg="$(sshd -T 2>/dev/null)"
  ssh_ports=" $(printf '%s\n' "$cfg" | awk '$1=="port"{print $2}' | paste -sd' ' -) "
  while IFS=$'\t' read -r _ proto port _ proc; do
    [[ -n "${port:-}" ]] || continue
    if [[ "$ssh_ports" == *" $port "* && $proto == tcp ]]; then continue; fi
    if [[ "$RISKY_PORTS" == *" $port "* ]]; then risky+="$port/$proto($proc) "
    elif [[ $proto == udp && ( "$port" =~ ^(68|546|5353)$ || $port -ge 32768 ) ]]; then :
    elif [[ ",$ok_ports," != *",$port/$proto,"* ]]; then ok_ports+="${ok_ports:+,}$port/$proto"; fi
  done <<<"$pub"
  if [[ -n "$risky" ]]; then
    risky="$(printf '%s\n' $risky | sort -u | paste -sd' ' -)"
    finding WARN "Services that should rarely face the network: $risky" "" "Bind these services to 127.0.0.1 unless other machines need them: $risky"; fi

  if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
    say "  Firewall: ufw is active"; block "$(ufw status 2>/dev/null | sed '1,2d;/^$/d' | head -n 40)" "(no rules)"
  elif have nft && nft list ruleset 2>/dev/null | grep -qE 'hook input .*policy drop'; then
    say "  Firewall: ufw is off, but nftables has its own input filter"
  else
    finding WARN "No active firewall on this server (a cloud provider firewall is not visible from here)" "firewall=${ok_ports:-none}"; fi
  if have docker; then say "  Note: ports published by Docker bypass ufw rules."; fi

  if [[ -n "$cfg" ]]; then
    opt() { printf '%s\n' "$cfg" | awk -v k="$1" '$1==k{print $2; exit}'; }
    PWAUTH="$(opt passwordauthentication)"
    say "  SSH settings: port$ssh_ports| root login: $(opt permitrootlogin) | passwords: $PWAUTH | keyboard-interactive: $(opt kbdinteractiveauthentication)"
    if [[ "$(opt permitemptypasswords)" == yes ]]; then finding CRIT "SSH accepts empty passwords" "" "Set 'PermitEmptyPasswords no' in the SSH configuration"; fi
    if [[ "$(opt permitrootlogin)" == yes ]]; then finding WARN "SSH allows root to log in with a password" "ssh-root-login"; fi
    if [[ "$PWAUTH" == yes || "$(opt kbdinteractiveauthentication)" == yes ]]; then finding WARN "SSH accepts password logins" "ssh-keys-only"; fi
    v="$(grep -rliE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null | paste -sd' ' -)"
    if [[ -n "$v" ]]; then say "  Note: 'Match' blocks can override these settings: $v"; fi
  else say "  SSH settings could not be read (sshd -T failed)."; fi
}

# ---- 5. Updates ------------------------------------------------------------
check_updates() {
  section "5. UPDATES"
  local sim sec all age v d
  # -s only simulates. The empty cache paths stop apt writing its cache files.
  sim="$(timeout 120 apt-get -s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= dist-upgrade 2>&1)" ||
    finding WARN "apt reports a problem: $(printf '%s\n' "$sim" | grep '^E:' | head -n1)"
  all="$(printf '%s\n' "$sim" | awk '/^Inst /{ s=($0 ~ /-security/) ? "SECURITY" : "        "; o=$3; n=$4
      if (o !~ /^\[/) { n=$3; o="new" } gsub(/[\[\]()]/,"",o); gsub(/[()]/,"",n); printf "%s %-34s %s -> %s\n", s, $2, o, n }' | sort -r)"
  sec="$(printf '%s\n' "$all" | grep '^SECURITY')"
  say "  Pending updates: $(lines "$all"), of which security: $(lines "$sec")"
  if [[ -n "$sec" ]]; then finding WARN "$(lines "$sec") security update(s) waiting" "security-updates"
  elif [[ -n "$all" ]]; then finding INFO "$(lines "$all") normal update(s) waiting" "all-updates"
  else say "  [OK] No updates waiting."; fi
  block "$(table "$all")"

  age="$(find /var/lib/apt/lists -maxdepth 1 -type f -name '*Release' -printf '%T@\n' 2>/dev/null | sort -rn | head -n1)"; age="${age%%.*}"
  v="$(stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || echo 0)"
  if (( v > ${age:-0} )); then age="$v"; fi
  if [[ -z "$age" ]]; then finding WARN "Package lists were never downloaded, so the update count is unreliable" "security-updates"
  else d=$(( (NOW - age) / 86400 )); say "  Package lists last refreshed: $(date -d "@$age" '+%F %H:%M')"
    if (( d >= APT_INDEX_MAX_DAYS )); then finding WARN "Package lists are $d days old, so the update count may be too low" "security-updates"; fi; fi

  local running newest
  running="$(uname -r)"; newest="$(find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' 2>/dev/null | sed 's/^vmlinuz-//' | sort -V | tail -n1)"
  if [[ -e /run/reboot-required ]]; then
    finding WARN "A reboot is needed for: $(sort -u /run/reboot-required.pkgs 2>/dev/null | paste -sd' ' - | cut -c1-200)" "" "Reboot at a quiet time: sudo reboot"
  elif [[ -n "$newest" && "$newest" != "$running" ]]; then
    finding INFO "Running kernel $running, newest installed is $newest" "" "Reboot at a quiet time to use the new kernel: sudo reboot"
  else say "  [OK] No reboot needed (kernel $running)."; fi

  v="$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | grep -oE '"[^"]*"' | tr -d '"')"
  if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'ok installed' || [[ "${v:-0}" == 0 ]] ||
     ! systemctl is-enabled --quiet apt-daily-upgrade.timer 2>/dev/null; then
    finding WARN "Automatic security updates are off" "auto-updates"
  else
    say "  [OK] Automatic security updates are on."
    if [[ -f /var/log/unattended-upgrades/unattended-upgrades.log ]]; then
      v="$(awk -v d="$(date -d "@$START" +%F)" '$1>=d && / ERROR /' /var/log/unattended-upgrades/unattended-upgrades.log | tail -n 5 | cut -c1-200)"
      if [[ -n "$v" ]]; then finding WARN "Automatic updates logged errors:"; block "$v"; fi; fi; fi
  v="$(apt-mark showhold 2>/dev/null | paste -sd' ' -)"; if [[ -n "$v" ]]; then finding INFO "Packages held back from updates: $v"; fi
  v="$(dpkg --audit 2>/dev/null | head -n 20)"; if [[ -n "$v" ]]; then finding WARN "Some packages are half-installed:" "" "Repair packages: sudo dpkg --configure -a && sudo apt -f install"; block "$v"; fi

  # Without the security source, "no updates waiting" would be misleading
  v="$(cat /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources 2>/dev/null | grep -vE '^[[:space:]]*#')"
  if grep -qE '(trixie|stable)-security' <<<"$v"; then say "  [OK] The Debian security source is configured."
  else finding CRIT "No Debian security source is configured, so security updates never arrive" "" \
    "Add this line to /etc/apt/sources.list, then run apt update: deb http://security.debian.org/debian-security trixie-security main"; fi
  if grep -qE '\b(buster|bullseye|bookworm)\b' <<<"$v"; then finding WARN "A package source still points to an older Debian release" "" "Check for bookworm or older in /etc/apt/sources.list and /etc/apt/sources.list.d/"; fi
}

# ---- 6. Health -------------------------------------------------------------
usage_check() { # reads "percent mount", $1 = label
  local pct mnt
  while read -r pct mnt; do
    [[ "$pct" =~ ^[0-9]+$ ]] || continue
    if   (( pct >= DISK_CRIT )); then finding CRIT "$1 on $mnt are $pct% used" "clean-packages" "Find what fills $mnt: sudo du -xh --max-depth=2 $mnt | sort -h | tail"
    elif (( pct >= DISK_WARN )); then finding WARN "$1 on $mnt are $pct% used" "clean-packages"; fi
  done
}
check_health() {
  section "6. SYSTEM HEALTH"
  local v f x
  x=(-l -P -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x iso9660)
  say "  Disk space:"; block "$(timeout 30 df -h "${x[@]}" 2>/dev/null)"
  usage_check "Disk blocks" < <(timeout 30 df "${x[@]}" 2>/dev/null | awk 'NR>1{p=$5; sub(/%/,"",p); m=$6; for(i=7;i<=NF;i++) m=m " " $i; print p, m}')
  usage_check "Inodes"      < <(timeout 30 df -i "${x[@]}" 2>/dev/null | awk 'NR>1{p=$5; sub(/%/,"",p); m=$6; for(i=7;i<=NF;i++) m=m " " $i; print p, m}')

  # On Debian 13, /tmp is kept in memory by default, so it can fill up on its own
  if [[ "$(stat -f -c %T /tmp 2>/dev/null)" == tmpfs ]]; then
    v="$(df -P /tmp | awk 'NR==2{sub(/%/,"",$5); print $5}')"; say "  /tmp (in memory): $v% used"
    if (( v >= DISK_WARN )); then finding WARN "/tmp is $v% full and uses memory" "" "See what fills /tmp: sudo du -ah /tmp | sort -h | tail"; fi; fi
  # Debian 13 no longer reads this file at boot
  if grep -qE '^[[:space:]]*[a-z]' /etc/sysctl.conf 2>/dev/null && [[ ! /etc/sysctl.d/99-sysctl.conf -ef /etc/sysctl.conf ]]; then
    finding WARN "/etc/sysctl.conf has settings, but Debian 13 ignores that file" "" "Move your kernel settings from /etc/sysctl.conf to a file such as /etc/sysctl.d/90-local.conf"; fi

  local mt ma st sf cpus l15
  read -r mt ma st sf <<<"$(awk '/^MemTotal/{a=$2}/^MemAvailable/{b=$2}/^SwapTotal/{c=$2}/^SwapFree/{d=$2} END{print a,b,c+0,d+0}' /proc/meminfo)"
  say "  Memory: $((mt/1024)) MiB total, $((ma/1024)) MiB available ($((ma*100/mt))%). Swap: $(((st-sf)/1024)) of $((st/1024)) MiB used"
  if (( ma*100/mt < MEM_WARN )); then finding WARN "Only $((ma*100/mt))% of memory is available" "" "Look at the largest processes in section 6"; fi
  if (( st > 0 && (st-sf)*100/st >= 80 )); then finding WARN "Swap is $(( (st-sf)*100/st ))% used"; fi
  cpus="$(nproc)"; read -r _ _ l15 _ </proc/loadavg
  say "  Load (1/5/15 min): $(cut -d' ' -f1-3 /proc/loadavg) on $cpus CPU(s)"
  if awk -v l="$l15" -v c="$cpus" 'BEGIN{exit !(l>c*1.5)}'; then finding WARN "Load has been high for 15 minutes ($l15 on $cpus CPUs)"; fi
  say "  Largest processes by memory:"; block "$(ps -eo pid,user:14,%mem,%cpu,comm --sort=-%mem 2>/dev/null | head -n 6)"

  v="$(systemctl list-units --failed --plain --no-legend 2>/dev/null | awk '{print $1}')"
  if [[ -n "$v" ]]; then finding CRIT "Failed services: $(paste -sd' ' - <<<"$v")" "restart-failed" "Read why a service failed: journalctl -u NAME -n 50"
  else say "  [OK] No failed services."; fi
  v="$(jr -k -o short-iso --since "@$START" --grep 'Out of memory: Killed|oom-kill:' | grep 'Killed process' | cut -c1-170)"
  if [[ -n "$v" ]]; then finding WARN "The kernel killed $(lines "$v") process(es) for lack of memory:" "" "Add memory or swap, or limit the service that was killed"; block "$(printf '%s\n' "$v" | tail -n 5)"; fi
  v="$(jr -k -o short-iso --since "@$START" --grep 'I/O error|critical medium error|EXT4-fs error|XFS.*[Cc]orruption|BTRFS.*(error|corrupt)|nvme.*(timeout|abort)' | cut -c1-170)"
  if [[ -n "$v" ]]; then finding CRIT "$(lines "$v") disk error message(s) from the kernel:" "" "Back up now, then check the disk"; block "$(printf '%s\n' "$v" | tail -n 5)"
  else say "  [OK] No kernel disk errors."; fi

  if have smartctl; then
    while read -r f _; do
      [[ "$f" == /dev/* ]] || continue
      v="$(timeout 30 smartctl -n standby -H "$f" 2>/dev/null | grep -iE 'overall-health|SMART Health Status')"
      if [[ -z "$v" ]]; then say "  SMART $f: not available (normal on virtual machines)"
      elif grep -qE 'PASSED|OK' <<<"$v"; then say "  [OK] SMART $f: healthy"
      else finding CRIT "SMART $f: ${v##*: }" "" "Back up now and replace $f"; fi
    done < <(timeout 30 smartctl --scan 2>/dev/null)
  else say "  SMART: smartctl is not installed (only useful on physical servers)"; fi
  if grep -qE '\[[U_]*_[U_]*\]' /proc/mdstat 2>/dev/null; then finding CRIT "A software RAID array has a missing disk" "" "See: cat /proc/mdstat"; fi
  if have zpool; then v="$(timeout 20 zpool status -x 2>/dev/null)"; if [[ -n "$v" && "$v" != *"healthy"* && "$v" != *"no pools"* ]]; then finding CRIT "ZFS reports a problem:"; block "$(head -n 15 <<<"$v")"; fi; fi

  local end left any=0
  for f in /etc/letsencrypt/live/*/fullchain.pem; do
    [[ -f "$f" ]] || continue; any=1
    end="$(openssl x509 -enddate -noout -in "$f" 2>/dev/null | cut -d= -f2)"; [[ -n "$end" ]] || continue
    left=$(( ($(date -d "$end" +%s) - NOW) / 86400 )); v="$(basename "$(dirname "$f")")"
    if   (( left < 0 )); then finding CRIT "Certificate $v has expired" "" "Renew certificates: sudo certbot renew"
    elif (( left < CERT_WARN_DAYS )); then finding WARN "Certificate $v expires in $left days" "" "Check renewal: sudo certbot renew --dry-run"
    else say "  [OK] Certificate $v: $left days left"; fi
  done
  if (( any == 0 )); then say "  Certificates: none from Let's Encrypt found"; fi

  v="$(timeout 20 timedatectl show -p NTPSynchronized --value 2>/dev/null)"
  if [[ "$v" == yes ]]; then say "  [OK] Clock is synchronised."; else finding WARN "Clock is not synchronised, so log times may be wrong" "time-sync"; fi
  if [[ ! -d /var/log/journal ]]; then finding WARN "Logs are kept in memory only and vanish at reboot" "" "Keep logs across reboots: sudo mkdir -p /var/log/journal && sudo systemctl restart systemd-journald"; fi

  if have docker && systemctl is-active --quiet docker; then
    v="$(timeout 30 docker ps -a --format '{{.Names}}: {{.Status}}' 2>/dev/null)"
    say "  Docker containers:"; block "$(table "$v")"
    if grep -qE 'unhealthy|Restarting' <<<"$v"; then finding WARN "A Docker container is unhealthy or keeps restarting" "" "Check it: sudo docker logs --tail 50 NAME"; fi; fi

  if [[ -z "$BACKUP_DIR" ]]; then say "  Backups: not checked (use --backup-dir DIR)"
  elif [[ ! -d "$BACKUP_DIR" ]]; then finding CRIT "Backup folder $BACKUP_DIR does not exist"
  else
    v="$(timeout 120 find "$BACKUP_DIR" -type f -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n1)"
    if [[ -z "$v" ]]; then finding CRIT "Backup folder $BACKUP_DIR is empty"
    else left=$(( (NOW - ${v%%.*}) / 86400 ))
      if (( left > BACKUP_MAX_DAYS )); then finding CRIT "Newest backup is $left days old"; else say "  [OK] Newest backup is $left day(s) old: ${v#* }"; fi; fi; fi
}

# ---- 7. Cleanup ------------------------------------------------------------
check_cleanup() {
  section "7. SPACE THAT COULD BE FREED"
  local v n
  n="$(timeout 120 apt-get -s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= autoremove 2>/dev/null | grep -c '^Remv')"
  say "  Packages no longer needed: $n"
  say "  Downloaded package files:  $(du -sh /var/cache/apt/archives 2>/dev/null | cut -f1)"
  say "  System journal:            $(jr --disk-usage | grep -oE '[0-9.]+[KMGT]' | head -n1)"
  if (( n > 0 )); then finding INFO "$n unneeded package(s) can be removed" "clean-packages"; fi
}

# ---- Output ----------------------------------------------------------------
print_report() {
  local s f lvl overall=OK n pre="sudo "
  have sudo || pre=""
  for s in "${SECTIONS[@]}"; do if (( $(rank "${STATUS[$s]}") > $(rank "$overall") )); then overall="${STATUS[$s]}"; fi; done
  echo "SERVER REPORT: $(hostname)"
  echo "======================================================================"
  echo "Result:     $overall"
  echo "Created:    $(date '+%F %H:%M:%S %Z')"
  echo "Period:     last $DAYS day(s), since $(date -d "@$START" '+%F %H:%M')"
  echo "System:     $PRETTY_NAME, kernel $(uname -r)"
  echo "Addresses:  $(hostname -I 2>/dev/null)"
  echo "Running:    $(uptime -p 2>/dev/null || uptime)"
  if (( JOURNAL_START == 0 )); then echo "WARNING:    the system journal is empty or unreadable; sections 1-3 are incomplete"
  elif (( JOURNAL_START > START )); then echo "NOTE:       logs only go back to $(date -d "@$JOURNAL_START" '+%F %H:%M'), so the period is only partly covered"; fi
  echo; echo "SUMMARY"
  for s in "${SECTIONS[@]}"; do printf '  %-6s %s\n' "${STATUS[$s]}" "$s"; done
  echo; echo "NEEDS ATTENTION"
  n=0
  for lvl in CRIT WARN INFO; do for f in "${FINDINGS[@]+"${FINDINGS[@]}"}"; do
    if [[ "${f%%|*}" == "$lvl" ]]; then printf '  [%s] %s\n' "$lvl" "${f#*|}"; n=$((n+1)); fi; done; done
  if (( n == 0 )); then echo "  Nothing unusual found."; fi

  echo; echo "SUGGESTED FIXES (nothing has been changed)"
  if (( ${#FIXES[@]} )); then
    echo "  Preview one with debian13-fix.sh, then add --apply to make the change:"
    # block-ip needs an active firewall, so it is listed last
    { printf '%s\n' "${FIXES[@]}" | grep -v '^block-ip='; printf '%s\n' "${FIXES[@]}" | grep '^block-ip='; } |
      sed "s/^/    ${pre}bash debian13-fix.sh /"
  else echo "  None."; fi
  if (( ${#MANUAL[@]} )); then
    echo; echo "CHECK YOURSELF (not safe to automate)"
    printf '%s\n' "${MANUAL[@]}" | awk -v nosudo="${pre:-1}" '!s[$0]++{ if (nosudo == 1) gsub(/sudo /, ""); print "  - " $0 }'; fi
  printf '%s' "$BODY"
  echo; echo "End of report."
}

main() {
  while (( $# )); do
    case "$1" in
      --days) DAYS="${2:-}"; shift 2 || die "--days needs a number";;
      --hours) HOURS="${2:-}"; shift 2 || die "--hours needs a range";;
      --backup-dir) BACKUP_DIR="${2:-}"; shift 2 || die "--backup-dir needs a folder";;
      --full-commands) FULL_CMDS=1; shift;;
      -h|--help) usage; exit 0;;
      *) usage >&2; die "unknown option: $1";;
    esac
  done
  [[ "$DAYS" =~ ^[1-9][0-9]{0,2}$ ]] && (( DAYS <= 365 )) || die "--days must be 1-365"
  [[ -z "$HOURS" || "$HOURS" =~ ^([01][0-9]|2[0-4])-([01][0-9]|2[0-4])$ ]] || die "--hours must look like 07-20"
  (( EUID == 0 )) || die "run this as root (with sudo, or after 'su -'); the logs are only readable by root"
  # shellcheck disable=SC1091
  . /etc/os-release
  if [[ "${ID:-}" != debian || "${VERSION_ID:-}" != 13* ]]; then
    printf 'NOTE: written for Debian 13 (Trixie), this is %s. Some checks may be wrong.\n' "${PRETTY_NAME:-unknown}" >&2; fi

  NOW="$(date +%s)"; START=$((NOW - DAYS*86400)); PREV_START=$((START - DAYS*86400))
  JOURNAL_START="$(jr --system -o short-unix -n +1 | head -n1 | cut -d. -f1)"
  [[ "$JOURNAL_START" =~ ^[0-9]+$ ]] || JOURNAL_START=0
  PEERS="$(ss -Htnp state established 2>/dev/null | grep -E '"sshd' | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/[][]//g; s/^::ffff://' | sort -u)"
  declare -gA ACCOUNTS=(); local u
  while IFS=: read -r u _; do ACCOUNTS["$u"]=1; done < <(getent passwd)

  check_logins; check_attacks; check_accounts; check_exposure
  check_updates; check_health; check_cleanup
  # Log text can come from attackers: strip control characters so that viewing
  # the report cannot send escape codes to your terminal.
  print_report | LC_ALL=C tr -d '\000-\010\013-\037\177'
}
# </dev/null lets the script itself be piped in: ssh host 'sudo bash -s' < file
main "$@" </dev/null