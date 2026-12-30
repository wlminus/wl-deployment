#!/usr/bin/env bash
#
# ==============================================================================
#  origin-ca-install-debian-13-trixie.sh
#  HTTPS with a Cloudflare Origin certificate + web traffic only from Cloudflare
#  Made for: Debian 13 (Trixie)          Firewall: ufw
# ==============================================================================
#
#  WHAT IT DOES
#    1. Checks your Origin certificate and private key, and installs them.
#    2. Finds the Nginx sites whose server_name is covered by the certificate,
#       and adds HTTPS (port 443) to them. Your app settings stay as they are.
#    3. Makes Nginx log the real visitor IP address instead of Cloudflare's.
#    4. Locks the web ports: 80 and 443 accept only Cloudflare.
#    5. Refreshes Cloudflare's IP list once a week.
#
#  THE FIREWALL
#    Everything is done with ufw, which vps-setup turned on. The lock puts these
#    rules at the top of the list, each with the comment "cloudflare-origin":
#
#      ALLOW  80,443   from each Cloudflare address range
#      DENY   80,443   from everyone else
#
#    ufw uses the first rule that matches. So a rule like "80/tcp ALLOW Anywhere"
#    may stay further down: it has no effect while the lock is on. That is also why
#    running vps-setup again does not remove the lock.
#
#    SSH and all other ports are never touched. To open another port:
#      sudo ufw allow 51820/udp
#    Docker containers on this server count as "everyone else". They reach your
#    sites through the public domain name, like any visitor.
#
#  SAFETY
#    - It shows a plan and asks before changing anything.
#    - If Nginx rejects the new config, the old config is put back.
#    - After locking it opens your site through Cloudflare. If Cloudflare cannot
#      reach this server any more, the lock is undone by itself.
#
#  BEFORE YOU START
#    - The server was set up with vps-setup, so that ufw is on.
#    - Nginx runs directly on this server (not in Docker), with your sites on
#      port 80. nextjs-github-deploy-setup.sh makes such a site.
#    - Each site has your real domain in server_name. "server_name _;" is not
#      enough, because the script uses the names to find the right sites.
#
#  STEP BY STEP
#    1. Cloudflare dashboard: SSL/TLS > Origin Server > Create Certificate.
#       Save the two texts on this server, for example as:
#         origin.pem   (the Origin Certificate)
#         origin.key   (the Private Key, shown only once)
#
#    2. Run:
#         sudo bash origin-ca-install-debian-13-trixie.sh setup \
#              --cert origin.pem --key origin.key
#
#    3. Cloudflare dashboard: SSL/TLS > Overview: choose "Full (strict)".
#    4. Cloudflare dashboard: DNS > Records: set your A/AAAA/CNAME records to
#       "Proxied" (orange cloud).
#
#    5. If step 2 said the firewall is not locked yet (because the records were
#       not proxied at that moment), wait a few minutes and run:
#         sudo cloudflare-origin lock
#
#    6. Cloudflare dashboard: SSL/TLS > Edge Certificates: turn on
#       "Always Use HTTPS". This is what redirects http:// to https://.
#    7. When everything works, delete your copies: origin.pem and origin.key.
#
#  COMMANDS (after the first setup, "cloudflare-origin" works from any folder)
#    sudo cloudflare-origin status       show sites, certificate and firewall
#    sudo cloudflare-origin lock         accept web traffic only from Cloudflare
#    sudo cloudflare-origin unlock       remove the lock, your own ufw rules count again
#    sudo cloudflare-origin update-ips   refresh Cloudflare's IP list now
#    sudo cloudflare-origin undo         unlock and remove HTTPS from the sites
#    sudo cloudflare-origin help         all options
#
#  RUN "setup" AGAIN WHEN YOU
#    - add a new app: create its Nginx site on port 80 first, then run setup
#    - have a new certificate: it replaces the old one
#    - add a second domain: use that domain's own certificate
#
#  FILES IT CREATES OR CHANGES
#    /etc/ssl/cloudflare/DOMAIN.pem and .key           certificate, private key
#    /etc/nginx/snippets/cloudflare-origin-DOMAIN.conf the HTTPS settings
#    /etc/nginx/conf.d/cloudflare-realip.conf          real visitor IP addresses
#    your Nginx site files                             one added line per site,
#                                                      ending "# cloudflare-origin"
#    /etc/cloudflare-origin.conf                       saved settings
#    /usr/local/sbin/cloudflare-origin                 a copy of this script
#    /etc/systemd/system/cloudflare-origin-ips.*       the weekly refresh
#    /var/backups/cloudflare-origin/                   the files before changes
#    ufw                                               the rules described above
#
#  SITE DOWN AFTER THE LOCK?
#    sudo cloudflare-origin unlock
#
#  HOW TO READ THIS FILE
#    Start at main() at the very bottom. It picks the function for your command.
#    Sections: 1 Settings, 2 Helpers, 3 Certificate, 4 Nginx, 5 Cloudflare IPs,
#              6 Firewall, 7 Commands, 8 Start
#
# ==============================================================================

# Safety settings: stop on errors (-e), on undefined variables (-u), and when any
# command in a pipe fails (pipefail).
set -Eeuo pipefail
export LC_ALL=C    # makes other programs answer in English, so we can read them

# ==============================================================================
#  1. SETTINGS
# ==============================================================================

readonly BIN=/usr/local/sbin/cloudflare-origin
readonly CONF=/etc/cloudflare-origin.conf
readonly SSL_DIR=/etc/ssl/cloudflare
readonly SNIPPETS=/etc/nginx/snippets
readonly REALIP=/etc/nginx/conf.d/cloudflare-realip.conf
readonly UNIT=/etc/systemd/system/cloudflare-origin-ips
readonly TAG='# cloudflare-origin'       # marks the lines added to your site files
BACKUP=/var/backups/cloudflare-origin/$(date +%Y%m%d-%H%M%S)
readonly BACKUP

# Remembered between runs in $CONF
SITES=""          # site names that use the certificate
LOCKED=no         # do ports 80 and 443 accept only Cloudflare?
                  # (nextjs-github-deploy-setup.sh reads this one too)

ASSUME_YES=no     # --yes
CHECK_PROXY=yes   # --skip-proxy-check turns this off

# ==============================================================================
#  2. HELPERS
# ==============================================================================

# Messages:  [+] progress   [!] warning, continues   [x] error, stops the script
log()  { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
cloudflare-origin - HTTPS with a Cloudflare Origin certificate, and web traffic
                    only from Cloudflare (Debian 13)

COMMANDS
  setup        Add HTTPS to your Nginx sites, then lock ports 80 and 443
  lock         Only lock ports 80 and 443, so that they accept only Cloudflare
  unlock       Remove the lock, so that your own ufw rules count again
  update-ips   Refresh Cloudflare's IP list (runs weekly by itself)
  status       Show sites, certificate and firewall
  undo         Unlock, and remove HTTPS from the sites (keeps the certificate)
  help         Show this text

OPTIONS FOR setup
  --cert FILE          Origin Certificate from the Cloudflare dashboard
  --key FILE           Private Key that belongs to it
  --no-lock            Only set up HTTPS, do not lock ports 80 and 443

OPTIONS FOR setup AND lock
  --skip-proxy-check   Lock without checking that your site goes through
                       Cloudflare, before and after the lock
  --yes                Do not ask questions

SSH and all other ports are not changed. Use ufw for those, for example:
  sudo ufw allow 51820/udp

EXAMPLE
  sudo bash origin-ca-install-debian-13-trixie.sh setup --cert origin.pem --key origin.key
EOF
}

# Ask a yes/no question. Anything but "yes" or "y" means no.
confirm() {
  local answer=""
  if [[ $ASSUME_YES == yes ]]; then return 0; fi
  [[ -t 0 ]] || die "No terminal to ask questions. Add --yes if you are sure."
  read -rp "$1 [y/N] " answer || true
  [[ ${answer,,} == y || ${answer,,} == yes ]]
}

# Read and write the saved settings. %q keeps special characters safe.
load_conf() {
  # shellcheck source=/dev/null
  if [[ -f $CONF ]]; then . "$CONF"; fi
}
save_conf() {
  local v
  for v in SITES LOCKED; do
    printf '%s=%q\n' "$v" "${!v}"
  done > "$CONF"
  chmod 600 "$CONF"
}

# --- Undo support for files -------------------------------------------------
# put_file replaces a file with the text it receives, and remembers the old
# version. If something goes wrong later, rollback_files restores all of them.
# The list is a file, not a variable: put_file runs in a pipe, and variables that
# are set inside a pipe are lost.
CHANGED_LIST=$(mktemp)
readonly CHANGED_LIST
put_file() {      # usage: ... | put_file PATH MODE
  local path=$1 mode=$2 new
  new=$(mktemp)
  cat > "$new"
  if [[ -e $path ]]; then
    if cmp -s "$new" "$path"; then rm -f "$new"; return 0; fi
    install -d -m 700 "$BACKUP"
    if [[ ! -e $BACKUP$path ]]; then
      mkdir -p "$(dirname "$BACKUP$path")"
      cp -p "$path" "$BACKUP$path"
    fi
    echo "$path" >> "$CHANGED_LIST"
    cat "$new" > "$path"           # keeps the owner and any symlink
  else
    echo "$path" >> "$CHANGED_LIST"
    install -D -m "$mode" "$new" "$path"
  fi
  rm -f "$new"
}
rollback_files() {
  local path
  while IFS= read -r path; do
    if [[ -e $BACKUP$path ]]; then cat "$BACKUP$path" > "$path"; else rm -f "$path"; fi
  done < "$CHANGED_LIST"
}

# Runs whenever the script ends. If it ended in the middle of a change (an error,
# Ctrl+C, a lost connection), the unfinished change is undone.
NGINX_PENDING=no
FIREWALL_PENDING=no
on_exit() {
  local code=$?
  set +e
  if [[ $NGINX_PENDING == yes ]]; then
    warn "Putting the previous Nginx config back."
    rollback_files
    nginx -t -q && systemctl reload nginx
  fi
  if [[ $FIREWALL_PENDING == yes ]]; then
    firewall_restore
  fi
  rm -f "$CHANGED_LIST"
  exit "$code"
}
trap on_exit EXIT
trap 'exit 130' INT TERM HUP

# ==============================================================================
#  3. CERTIFICATE
# ==============================================================================

CERT_NAMES=()     # names on the certificate, such as example.com, *.example.com
CERT_ID=""        # short file name for it, such as example.com

fingerprint() { openssl x509 -noout -fingerprint -sha256 2>/dev/null; }

# Stop early if the files are wrong: not a certificate, not a pair, or expired.
check_certificate() {
  local cert=$1 key=$2 n
  [[ -r $cert ]] || die "Cannot read the certificate file: $cert"
  [[ -r $key ]]  || die "Cannot read the key file: $key"
  openssl x509 -in "$cert" -noout 2>/dev/null \
    || die "$cert is not a certificate. Copy it again, including the BEGIN and END lines."
  openssl pkey -in "$key" -passin pass: -noout 2>/dev/null \
    || die "$key is not a usable private key. Copy it again, including the BEGIN and END lines."
  [[ $(openssl x509 -in "$cert" -noout -pubkey) == "$(openssl pkey -in "$key" -passin pass: -pubout)" ]] \
    || die "This key does not belong to this certificate."
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null \
    || die "This certificate has expired."
  grep -qi cloudflare <<<"$(openssl x509 -in "$cert" -noout -issuer)" \
    || warn "This certificate was not issued by Cloudflare. Continuing anyway."

  mapfile -t CERT_NAMES < <(openssl x509 -in "$cert" -noout -ext subjectAltName \
    | grep -o 'DNS:[^, ]*' | cut -d: -f2 | tr '[:upper:]' '[:lower:]')
  ((${#CERT_NAMES[@]})) || die "The certificate contains no domain names."

  # Name the files after the first normal name, or the first wildcard without "*."
  CERT_ID=${CERT_NAMES[0]#\*.}
  for n in "${CERT_NAMES[@]}"; do
    if [[ $n != \** ]]; then CERT_ID=$n; break; fi
  done
  [[ $CERT_ID =~ ^[a-z0-9.-]+$ ]] || die "Unexpected name on the certificate: $CERT_ID"
}

# Is this server_name covered by the certificate?
# "*.example.com" covers app.example.com, but not a.b.example.com.
is_covered() {
  local name=$1 n
  if [[ $name == .* ]]; then name=${name#.}; fi     # ".example.com" in Nginx
  for n in "${CERT_NAMES[@]}"; do
    if [[ $name == "$n" ]]; then return 0; fi
    if [[ $n == \*.* && $name == *.* && $name != \** && ${name#*.} == "${n#\*.}" ]]; then
      return 0
    fi
  done
  return 1
}

# ==============================================================================
#  4. NGINX
# ==============================================================================

# A small reader for Nginx config files. It understands comments, quotes and
# nested blocks, and has two modes:
#   mode=scan  print one line per "server { }" block:
#              number, state, listen info, server names
#   mode=edit  print the file again, with a line added at the start of the
#              server blocks whose numbers are given in "want"
nginx_blocks() {   # usage: nginx_blocks FILE scan   |  FILE edit "1 3" SNIPPET
  awk -v mode="$2" -v want=" ${3:-} " -v snippet="${4:-}" -v tag="$TAG" '
    function word_end() { if (w != "") { word[++n] = w; w = "" } }
    function statement(   i, p) {
      if (inserver && depth == sdepth) {
        if (word[1] == "server_name")
          for (i = 2; i <= n; i++) names = names " " tolower(word[i])
        if (word[1] == "listen") {
          haslisten = 1; p = word[2]
          if (p !~ /^unix:/) {
            if (p !~ /^[0-9]+$/) { if (p ~ /:[0-9]+$/) sub(/^.*:/, "", p); else p = "80" }
            if (p == "80") has80 = 1
            if (p == "443") has443 = 1
          }
          for (i = 3; i <= n; i++) if (word[i] == "ssl") has443 = 1
        }
        if (word[1] == "include" && word[2] ~ /\/cloudflare-origin-/) managed = 1
      }
      n = 0
    }
    { text = text $0 "\n" }
    END {
      len = length(text); depth = 0; n = 0; w = ""; out = ""; count = 0
      for (i = 1; i <= len; i++) {
        c = substr(text, i, 1); out = out c
        if (c == "\\")          { i++; d = substr(text, i, 1); out = out d; w = w c d; continue }
        if (quote != "")        { if (c == quote) { quote = ""; word_end() } else w = w c; continue }
        if (c == "#" && w == "") {
          while (i < len && substr(text, i + 1, 1) != "\n") { i++; out = out substr(text, i, 1) }
          continue
        }
        if ((c == "\"" || c == "\047") && w == "") { quote = c; continue }
        if (c == "{" && substr(w, length(w), 1) == "$") { invar = 1; w = w c; continue }
        if (c == "}" && invar)  { invar = 0; w = w c; continue }
        if (c ~ /[ \t\r\n]/)    { word_end(); continue }
        if (c == ";")           { word_end(); statement(); continue }
        if (c == "{") {
          word_end(); depth++
          if (!inserver && n == 1 && word[1] == "server") {
            inserver = 1; sdepth = depth; count++
            names = ""; has80 = has443 = haslisten = managed = 0
            if (mode == "edit" && index(want, " " count ":")) {
              add = "\n    "
              if (index(want, " " count ":nolisten ")) add = add "listen 80; "
              out = out add "include " snippet "; " tag
              if (substr(text, i + 1, 1) != "\n") out = out "\n"
            }
          }
          n = 0; continue
        }
        if (c == "}") {
          word_end(); n = 0
          if (inserver && depth == sdepth) {
            inserver = 0
            if (mode == "scan") {
              state = managed ? "managed" : has443 ? "https" : has80 ? "http" : haslisten ? "other" : "nolisten"
              print count "\t" state "\t" names
            }
          }
          depth--; continue
        }
        w = w c
      }
      if (mode == "edit") printf "%s", out
    }' "$1"
}

# Look at every config file Nginx really loads, and sort its sites into groups.
declare -A EDITS=()     # file -> blocks to change
DONE_NAMES=()           # sites that will have (or already have) this HTTPS setup
OTHER_HTTPS=()          # covered sites with their own HTTPS settings
NOT_COVERED=()          # names that are not on the certificate
scan_sites() {
  local file num state names n covered found="" own_https=" "
  EDITS=(); DONE_NAMES=(); OTHER_HTTPS=(); NOT_COVERED=()
  while IFS= read -r file; do
    found+=$(nginx_blocks "$file" scan | awk -v file="$file" '{ print file "\t" $0 }')$'\n'
  done < <(nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p' \
           | xargs -d '\n' -r readlink -f | sort -u)

  # Names that have HTTPS from somewhere else. Certbot, for example, makes two
  # blocks for one site: HTTPS, and a redirect on port 80. That second block must
  # not get our HTTPS, because then two blocks would answer for the same name.
  while IFS=$'\t' read -r file num state names; do
    if [[ $state == https ]]; then own_https+="$names "; fi
  done <<<"$found"

  while IFS=$'\t' read -r file num state names; do
    covered=()
    set -f      # server names may contain "*"; do not expand it to file names
    for n in $names; do
      if [[ $n == _ || $n == localhost || $n == \~* ]]; then continue; fi
      if is_covered "$n"; then covered+=("$n"); else NOT_COVERED+=("$n"); fi
      if [[ $state == http && $own_https == *" $n "* ]]; then state=https; fi
    done
    set +f
    ((${#covered[@]})) || continue
    case $state in
      http|nolisten)
        EDITS[$file]+="$num:$state "
        DONE_NAMES+=("${covered[@]}") ;;
      managed) DONE_NAMES+=("${covered[@]}") ;;
      https)
        n="${covered[*]} (in $file)"
        if [[ " ${OTHER_HTTPS[*]} " != *" $n "* ]]; then OTHER_HTTPS+=("$n"); fi ;;
      *) ;;     # listens only on another port or socket: leave it alone
    esac
  done <<<"$found"
}

# The HTTPS settings, shared by all sites that use this certificate.
https_snippet() {
  echo "# Created by cloudflare-origin. Included by your Nginx sites."
  echo "listen 443 ssl;"
  if [[ -e /proc/net/if_inet6 ]]; then echo "listen [::]:443 ssl;"; fi
  echo "ssl_certificate     $SSL_DIR/$CERT_ID.pem;"
  echo "ssl_certificate_key $SSL_DIR/$CERT_ID.key;"
  echo "ssl_protocols       TLSv1.2 TLSv1.3;"
}

# Tell Nginx to take the visitor's address from Cloudflare's header, but only
# when the connection really comes from Cloudflare.
write_realip() {
  local ip
  if nginx -T 2>/dev/null | awk -v ours="$REALIP" '
       /^# configuration file / { file = $4; sub(/:$/, "", file) }
       $1 == "real_ip_header" && file != ours { found = 1 }
       END { exit !found }'; then
    log "You already have a real_ip_header setting. Leaving it as it is."
    return 0
  fi
  { echo "# Created by cloudflare-origin. Refreshed weekly."
    for ip in "${CF4[@]}" "${CF6[@]}"; do echo "set_real_ip_from $ip;"; done
    echo "real_ip_header CF-Connecting-IP;"
  } | put_file "$REALIP" 644
}

# Ask the web server on this machine for a site, and compare its certificate
# with the installed one. Tries a few times, because a reload takes a moment.
serves_our_cert() {
  local want got try
  want=$(fingerprint < "$SSL_DIR/$CERT_ID.pem")
  for try in 1 2 3 4 5; do
    got=$(timeout 10 openssl s_client -connect 127.0.0.1:443 -servername "$1" \
          </dev/null 2>/dev/null | fingerprint || true)
    if [[ $got == "$want" ]]; then return 0; fi
    sleep "$((try < 5 ? 1 : 0))"
  done
  return 1
}

# Change Nginx: certificate, snippet, site files, reload, test.
# While NGINX_PENDING is "yes", any failure puts the old config back (on_exit).
apply_nginx() {
  local cert=$1 key=$2 file name snippet=$SNIPPETS/cloudflare-origin-$CERT_ID.conf
  NGINX_PENDING=yes
  install -d -m 700 "$SSL_DIR"
  # tr removes the Windows line endings that copy and paste can add
  tr -d '\r' < "$cert" | put_file "$SSL_DIR/$CERT_ID.pem" 644
  tr -d '\r' < "$key"  | put_file "$SSL_DIR/$CERT_ID.key" 600
  chmod 600 "$SSL_DIR/$CERT_ID.key"
  https_snippet | put_file "$snippet" 644
  write_realip
  for file in "${!EDITS[@]}"; do
    log "Adding HTTPS in $file"
    nginx_blocks "$file" edit "${EDITS[$file]}" "$snippet" | put_file "$file" 644
  done

  nginx -t -q || die "Nginx does not accept the new config (see the message above)."
  systemctl reload nginx || die "Nginx could not reload."
  for name in "${DONE_NAMES[@]}"; do
    if [[ $name == *\** || $name == .* ]]; then continue; fi
    serves_our_cert "$name" || die "HTTPS test failed for $name. See /var/log/nginx/error.log"
    log "HTTPS works on this server for $name"
  done
  NGINX_PENDING=no
}

# ==============================================================================
#  5. CLOUDFLARE IP ADDRESSES
# ==============================================================================

CF4=()     # IPv4 ranges
CF6=()     # IPv6 ranges

# Download the official lists and check every line. A broken download must never
# reach the firewall, so anything unexpected stops the script.
fetch_ips() {
  local text ip
  text=$(curl -fsS -m 30 --retry 3 https://www.cloudflare.com/ips-v4) \
    || die "Cannot download Cloudflare's IPv4 list. Nothing was changed."
  mapfile -t CF4 < <(tr -d '\r' <<<"$text" | sed '/^$/d')
  text=$(curl -fsS -m 30 --retry 3 https://www.cloudflare.com/ips-v6) \
    || die "Cannot download Cloudflare's IPv6 list. Nothing was changed."
  mapfile -t CF6 < <(tr -d '\r' <<<"$text" | sed '/^$/d')

  ((${#CF4[@]} >= 5 && ${#CF6[@]} >= 3)) || die "Cloudflare's IP list looks incomplete."
  for ip in "${CF4[@]}"; do
    [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([89]|[12][0-9]|3[0-2])$ ]] \
      || die "Unexpected line in Cloudflare's IP list: $ip"
  done
  for ip in "${CF6[@]}"; do
    [[ $ip =~ ^[0-9a-f:]+:[0-9a-f:]*/(1[6-9]|[2-9][0-9]|1[01][0-9]|12[0-8])$ ]] \
      || die "Unexpected line in Cloudflare's IP list: $ip"
  done
}

# Does this name go through Cloudflare's proxy (orange cloud)?
# /cdn-cgi/trace is a page that Cloudflare itself answers on every proxied site.
# --doh-url looks the name up online, so /etc/hosts cannot give a wrong answer.
#   returns 0 = proxied, 1 = not proxied, 2 = name does not exist in DNS
proxy_state() {
  local page code=0
  page=$(curl -sSL -m 15 --doh-url https://cloudflare-dns.com/dns-query \
         "http://$1/cdn-cgi/trace" 2>/dev/null) || code=$?
  if ((code == 6)); then return 2; fi
  grep -q '^colo=' <<<"$page"
}

# Locking the firewall while a site is not proxied would take it offline.
all_proxied() {
  local name state ok=no
  if [[ $CHECK_PROXY == no ]]; then return 0; fi
  set -f
  for name in $SITES; do
    if [[ $name == *\** || $name == .* ]]; then continue; fi
    state=0; proxy_state "$name" || state=$?
    case $state in
      0) log "$name is proxied by Cloudflare"; ok=yes ;;
      1) warn "$name is NOT proxied by Cloudflare yet"; set +f; return 1 ;;
      2) warn "$name has no DNS record yet. Skipping it." ;;
    esac
  done
  set +f
  [[ $ok == yes ]]
}

# Can Cloudflare still reach this server? Open every site the way a visitor does.
# Cloudflare answers 521, 522 or 523 when it cannot connect to the server.
reachable_through_cloudflare() {
  local name code try
  if [[ $CHECK_PROXY == no ]]; then return 0; fi
  set -f
  for name in $SITES; do
    if [[ $name == *\** || $name == .* ]]; then continue; fi
    for try in 1 2 3; do
      code=$(curl -s -o /dev/null -m 30 -w '%{http_code}' \
             --doh-url https://cloudflare-dns.com/dns-query "https://$name/") || code=000
      if [[ $code != 52[123] ]]; then break; fi
      sleep "$((try < 3 ? 2 : 0))"
    done
    case $code in
      52[123]) warn "Cloudflare cannot reach this server for $name (error $code)"; set +f; return 1 ;;
      000) warn "Could not open https://$name to test it. Please try it in a browser." ;;
      52[56]) warn "$name: Cloudflare does not accept the certificate (error $code). Try it in a browser." ;;
      *)   log "$name answers through Cloudflare (code $code)" ;;
    esac
  done
  set +f
}

# ==============================================================================
#  6. FIREWALL
#  The lock is a group of ufw rules with the comment "cloudflare-origin". They are
#  at the top of the list: first Cloudflare is allowed, then everyone else denied.
# ==============================================================================

readonly RULE_NAME=cloudflare-origin     # the comment that marks our ufw rules

ufw_is_on() { command -v ufw >/dev/null && [[ $(ufw status) == *"Status: active"* ]]; }

# The ports SSH uses: from its config, and from the running program.
find_ssh_ports() {
  { sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' || true
    ss -Hltnp 2>/dev/null | awk '/"sshd"/ { sub(/^.*:/, "", $4); print $4 }' || true
  } | sort -nu | xargs
}

# Show that SSH stays as it is, and stop in the one case where it would not:
# when SSH itself uses port 80 or 443.
check_ssh() {
  local port ports rules
  ports=$(find_ssh_ports)
  rules=$(ufw status)
  for port in $ports; do
    if [[ $port == 80 || $port == 443 ]]; then
      die "SSH uses port $port here. The lock would shut you out. Move SSH to another port first."
    fi
    if grep -qE "^$port(/tcp)?[[:space:]]+(ALLOW|LIMIT)" <<<"$rules"; then
      printf '  %-18s not changed, open in ufw\n' "SSH port $port"
    else
      printf '  %-18s not changed\n' "SSH port $port"
      warn "I see no ufw rule for SSH port $port. If you need it: sudo ufw limit $port/tcp"
    fi
  done
}

# Our rules, one per line, written the way ufw lists them:
#   ufw allow from 173.245.48.0/20 to any port 80,443 proto tcp comment 'cloudflare-origin'
#   ufw deny 80,443/tcp comment 'cloudflare-origin'
our_rules() { ufw show added | grep " comment '$RULE_NAME'\$" || true; }

# Put one rule at the top of the list.   usage: add_rule allow from RANGE | add_rule deny
add_rule() {
  local action=$1; shift
  ufw prepend "$action" proto tcp "$@" to any port 80,443 comment "$RULE_NAME" >/dev/null \
    || die "ufw did not accept the rule: $action $*"
}
delete_rule() {
  local action=$1; shift
  ufw delete "$action" proto tcp "$@" to any port 80,443 >/dev/null
}

# Make the rules match Cloudflare's current list. Only differences are changed, so
# the weekly refresh normally does nothing here.
firewall_apply() {
  local ip ranges=("${CF4[@]}") old=() all ours
  ufw_is_on || die "ufw is off, so the rules would do nothing. Turn it on with vps-setup first."
  # With IPv6 switched off in ufw, it blocks all IPv6 traffic by itself.
  if grep -qiE '^IPV6="?yes' /etc/default/ufw; then ranges+=("${CF6[@]}"); fi

  # Every new rule goes on top, so the deny rule has to be there first. For the few
  # seconds this takes, visitors wait: their connection is tried again by itself.
  # If only the deny rule is gone, start again: on top it would block Cloudflare too.
  if [[ $(our_rules) != *"ufw deny "* ]]; then firewall_remove; fi
  all=$(ufw show added)
  ours=$(our_rules)
  if [[ $ours != *"ufw deny "* ]]; then
    # The same rule made by hand could be too low in the list. Replace it.
    if grep -q '^ufw deny 80,443/tcp' <<<"$all"; then delete_rule deny; fi
    add_rule deny
  fi
  for ip in "${ranges[@]}"; do
    if [[ $ours == *" from $ip to "* ]]; then continue; fi
    if [[ $all == *"ufw allow from $ip to any port 80,443 proto tcp"* ]]; then delete_rule allow from "$ip"; fi
    add_rule allow from "$ip"
  done

  # Ranges that Cloudflare no longer uses
  mapfile -t old < <(awk '$2 == "allow" { print $4 }' <<<"$ours")
  for ip in "${old[@]}"; do
    if [[ " ${ranges[*]} " != *" $ip "* ]]; then delete_rule allow from "$ip"; fi
  done
}

# Remove our rules. All other ufw rules stay.
firewall_remove() {
  local ip old=() ours
  ours=$(our_rules)
  if [[ $ours == *"ufw deny "* ]]; then delete_rule deny; fi
  mapfile -t old < <(awk '$2 == "allow" { print $4 }' <<<"$ours")
  for ip in "${old[@]}"; do delete_rule allow from "$ip"; done
}

# Used when a lock fails halfway.
firewall_restore() {
  if [[ $LOCKED == yes ]]; then
    warn "Ports 80 and 443 stay locked, as they were before. To open them: sudo cloudflare-origin unlock"
  else
    warn "Undoing the lock."
    firewall_remove
  fi
}

# ==============================================================================
#  7. COMMANDS
# ==============================================================================

check_system() {
  local id="" version=""
  if [[ -r /etc/os-release ]]; then
    # shellcheck source=/dev/null
    id=$(. /etc/os-release && echo "${ID:-}")
    # shellcheck source=/dev/null
    version=$(. /etc/os-release && echo "${VERSION_ID:-}")
  fi
  [[ $id == debian && $version == 13 ]] \
    || die "This script is for Debian 13."
  command -v nginx >/dev/null \
    || die "Nginx is not installed on this server. (Nginx inside Docker is not supported.)"
  [[ -d /run/systemd/system ]] || die "This script needs systemd."
}

install_packages() {
  local pkg missing=()
  for pkg in curl openssl ca-certificates iproute2; do
    [[ $(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null) == installed ]] || missing+=("$pkg")
  done
  ((${#missing[@]})) || return 0
  log "Installing: ${missing[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 update </dev/null
  DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 install "${missing[@]}" </dev/null
}

# Copy this script to $BIN, and create the weekly job that refreshes the IP list.
install_command() {
  if [[ ! ${BASH_SOURCE[0]} -ef $BIN ]]; then
    install -m 755 "${BASH_SOURCE[0]}" "$BIN"
  fi
  cat > "$UNIT.service" <<EOF
[Unit]
Description=Refresh Cloudflare IP addresses
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN update-ips
EOF
  cat > "$UNIT.timer" <<'EOF'
[Unit]
Description=Weekly refresh of Cloudflare IP addresses

[Timer]
OnCalendar=weekly
RandomizedDelaySec=6h
Persistent=true

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable -q --now "$(basename "$UNIT").timer"
}

# Read the options that follow a command.
CERT_FILE=""; KEY_FILE=""; WANT_LOCK=yes
parse_options() {
  while (($#)); do
    case $1 in
      --cert|--key)
        [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value." ;;&
      --cert) CERT_FILE=$2; shift 2 ;;
      --key)  KEY_FILE=$2; shift 2 ;;
      --no-lock) WANT_LOCK=no; shift ;;
      --skip-proxy-check) CHECK_PROXY=no; shift ;;
      --yes) ASSUME_YES=yes; shift ;;
      *) die "Unknown option: $1 (see: help)" ;;
    esac
  done
}

# COMMAND: setup
cmd_setup() {
  local item
  load_conf
  parse_options "$@"
  [[ -n $CERT_FILE && -n $KEY_FILE ]] || die "setup needs --cert FILE and --key FILE (see: help)"
  [[ -f ${BASH_SOURCE[0]} ]] || die "Save the script to a file first, then run it."

  # --- Step 1: checks. Nothing is changed yet, except missing tools. ---
  check_system
  install_packages
  check_certificate "$CERT_FILE" "$KEY_FILE"
  systemctl is-active --quiet nginx || die "Nginx is not running. Start it first: sudo systemctl start nginx"
  nginx -t -q || die "Your current Nginx config has an error. Fix it first, then run this again."
  fetch_ips
  scan_sites

  # --- Step 2: show the plan ---
  echo
  echo "CERTIFICATE  ${CERT_NAMES[*]}"
  echo "             valid until $(openssl x509 -in "$CERT_FILE" -noout -enddate | cut -d= -f2)"
  if ((${#DONE_NAMES[@]})); then
    echo "HTTPS FOR    ${DONE_NAMES[*]}"
  fi
  for item in "${!EDITS[@]}"; do echo "WILL EDIT    $item"; done
  for item in "${OTHER_HTTPS[@]}"; do echo "NOT CHANGED  $item already has its own HTTPS settings"; done
  if ((${#NOT_COVERED[@]})); then
    echo "NOT ON CERT  ${NOT_COVERED[*]}"
    echo "             After the lock, these also work only through Cloudflare."
  fi
  echo
  if ((${#DONE_NAMES[@]} == 0)); then
    if ((${#OTHER_HTTPS[@]})); then
      die "All matching sites already have their own HTTPS settings. Point ssl_certificate and ssl_certificate_key at your Origin files by hand, or remove the old port 443 settings and run this again."
    fi
    die "No Nginx site on port 80 matches this certificate. Put your domain in the site, for example: server_name $CERT_ID; then reload Nginx and run this again."
  fi
  confirm "Add HTTPS to these sites?" || die "Stopped. Nothing was changed."

  # --- Step 3: change and test Nginx, then save the settings ---
  apply_nginx "$CERT_FILE" "$KEY_FILE"
  SITES=$(printf '%s\n' "${SITES// /$'\n'}" "${DONE_NAMES[@]}" | sort -u | xargs)
  save_conf
  install_command
  log "HTTPS is ready."

  # --- Step 4: lock the web ports, if the sites already go through Cloudflare ---
  if [[ $WANT_LOCK == no ]]; then
    log "Lock not changed (--no-lock)."
  elif all_proxied; then
    lock_firewall
  elif [[ $LOCKED == yes ]]; then
    warn "Ports 80 and 443 are still locked from before. A site that is not proxied cannot be"
    warn "reached until you set its DNS record to Proxied. Or run: sudo cloudflare-origin unlock"
  else
    warn "Ports 80 and 443 are NOT locked yet, because that would take your site offline."
    warn "First set your DNS records to Proxied, wait a few minutes, then run: sudo cloudflare-origin lock"
  fi
  cat <<'EOF'

LAST STEPS in the Cloudflare dashboard (if not done yet)
  1. SSL/TLS > Overview            choose Full (strict)
  2. DNS > Records                 set your records to Proxied (orange)
  3. SSL/TLS > Edge Certificates   turn on Always Use HTTPS
EOF
}

# COMMAND: lock
cmd_lock() {
  load_conf
  parse_options "$@"
  check_system
  install_packages
  [[ -n $SITES ]] || die "Run setup first."
  fetch_ips
  all_proxied || die "Not locked, because that would take your site offline. Set the DNS records to Proxied, wait a few minutes and try again. If you are sure they are, add --skip-proxy-check."
  lock_firewall
}

# The lock itself. While FIREWALL_PENDING is "yes", on_exit undoes it.
lock_firewall() {
  ufw_is_on || die "ufw is off, so ports 80 and 443 cannot be locked. Turn it on with vps-setup, then run: sudo cloudflare-origin lock"
  echo
  echo "FIREWALL PLAN (ufw)"
  echo "  Ports 80 and 443   only Cloudflare can connect"
  check_ssh
  echo "  Other ports        not changed"
  echo
  confirm "Lock ports 80 and 443?" || die "Firewall not changed. HTTPS stays set up."

  FIREWALL_PENDING=yes
  log "Adding the ufw rules. This takes a few seconds."
  firewall_apply
  reachable_through_cloudflare \
    || die "Does your provider have its own firewall? It must allow TCP 80 and 443."
  LOCKED=yes
  save_conf
  FIREWALL_PENDING=no
  log "Locked. Ports 80 and 443 now accept only Cloudflare."
}

# COMMAND: unlock
cmd_unlock() {
  load_conf
  if [[ $LOCKED != yes && -z $(our_rules) ]]; then log "The firewall is not locked."; return 0; fi
  firewall_remove
  LOCKED=no
  save_conf
  log "Unlocked. Your own ufw rules decide about ports 80 and 443 again (see: sudo ufw status)."
}

# COMMAND: update-ips (runs weekly by itself)
# The firewall comes first: an unrelated error in your Nginx config must not keep
# new Cloudflare addresses out.
cmd_update_ips() {
  load_conf
  fetch_ips
  if [[ $LOCKED == yes ]]; then firewall_apply; fi
  NGINX_PENDING=yes
  if [[ -e $REALIP ]]; then write_realip; fi
  nginx -t -q || die "Nginx config test failed."
  if [[ -s $CHANGED_LIST ]]; then systemctl reload nginx; fi
  NGINX_PENDING=no
  log "Cloudflare IP list is up to date (${#CF4[@]} IPv4 and ${#CF6[@]} IPv6 ranges)."
}

# COMMAND: status (changes nothing)
cmd_status() {
  local cert
  load_conf
  echo "Sites:       ${SITES:-none}"
  for cert in "$SSL_DIR"/*.pem; do
    [[ -e $cert ]] || continue
    echo "Certificate: $cert, valid until $(openssl x509 -in "$cert" -noout -enddate | cut -d= -f2)"
    openssl x509 -in "$cert" -noout -checkend $((30 * 86400)) >/dev/null \
      || warn "This certificate ends within 30 days. Make a new one in Cloudflare and run setup again."
  done
  echo "Locked:      $LOCKED"
  if [[ $LOCKED == yes ]] && ! ufw_is_on; then
    warn "ufw is off, so nothing is blocked. Turn it on: sudo ufw enable"
  elif [[ $LOCKED == yes && $(our_rules) != *"ufw deny "* ]]; then
    warn "The ufw rules of the lock are missing. Run: sudo cloudflare-origin lock"
  fi
  if systemctl is-failed -q "$(basename "$UNIT").service"; then
    warn "The last weekly refresh failed. Look at: sudo journalctl -u $(basename "$UNIT") -n 20"
  fi
  systemctl list-timers --all --no-pager "$(basename "$UNIT").timer" || true
  ufw status
}

# COMMAND: undo
cmd_undo() {
  local file
  load_conf
  parse_options "$@"
  confirm "Remove HTTPS from your sites and open the firewall for web traffic?" || die "Nothing was changed."
  NGINX_PENDING=yes
  while IFS= read -r file; do
    log "Removing HTTPS from $file"
    sed "/$TAG\$/d" "$file" | put_file "$file" 644
  done < <(nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p' \
           | xargs -d '\n' -r readlink -f | sort -u | xargs -d '\n' -r grep -l "$TAG\$" || true)
  nginx -t -q || die "Nginx config test failed."
  NGINX_PENDING=no
  rm -f "$REALIP"      # nothing refreshes this list any more
  systemctl reload nginx
  cmd_unlock
  systemctl disable -q --now "$(basename "$UNIT").timer" || true
  rm -f "$UNIT.service" "$UNIT.timer" "$SNIPPETS"/cloudflare-origin-*.conf "$CONF" "$BIN"
  systemctl daemon-reload
  log "Done. The certificate is still in $SSL_DIR"
  warn "Full (strict) no longer works for these sites. Set up HTTPS another way, or they show error 525/526."
}

# ==============================================================================
#  8. START (the script begins here and picks the function for your command)
# ==============================================================================

main() {
  local cmd=${1:-help}
  if (($#)); then shift; fi
  case $cmd in
    help|-h|--help) usage; return 0 ;;
    setup|lock|unlock|update-ips|status|undo) ;;
    *) die "Unknown command: $cmd (see: help)" ;;
  esac
  [[ $EUID -eq 0 ]] || die "Run this with sudo."
  case $cmd in
    setup)      cmd_setup "$@" ;;
    lock)       cmd_lock "$@" ;;
    unlock)     cmd_unlock ;;
    update-ips) cmd_update_ips ;;
    status)     cmd_status ;;
    undo)       cmd_undo "$@" ;;
  esac
}

main "$@"