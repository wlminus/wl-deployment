#!/usr/bin/env bash
#
# =============================================================================
#  nextjs-github-deploy-setup.sh
#  Prepares a server to receive a Next.js STATIC site from GitHub Actions
#  Made for: Debian 13 "trixie" and Ubuntu 26.04
# =============================================================================
#
#  WHAT IT DOES
#  ------------
#  It sets up Nginx, a deploy user and the folders for ONE static site. It does
#  not deploy anything: your own GitHub workflow does that (see "HOW A DEPLOY
#  WORKS" below).
#
#  A new server should be secured first, with one of the scripts in vps-setup/
#  (SSH, firewall, updates). Run this script after that.
#
#  It is for static sites only: next.config must contain output: "export".
#  No Node.js runs on the server, Nginx just sends the finished files.
#
#  BEFORE YOU START
#  ----------------
#  1. On your own computer, make a key pair just for deploying:
#
#       ssh-keygen -t ed25519 -f deploy_key -N "" -C "github-actions-deploy"
#
#     deploy_key       PRIVATE key: goes into GitHub, never onto this server
#     deploy_key.pub   PUBLIC key:  this script installs it on the server
#
#  2. Copy the script and the PUBLIC key to the server. If SSH does not use port
#     22, add -P and the port (capital P) after "scp":
#
#       scp nextjs-github-deploy-setup.sh deploy_key.pub YOU@SERVER:
#
#  HOW TO USE IT
#  -------------
#  Log in to the server and run one of these:
#
#    sudo bash nextjs-github-deploy-setup.sh            asks you everything
#    sudo bash nextjs-github-deploy-setup.sh --help     lists the options
#    sudo bash nextjs-github-deploy-setup.sh --app myapp \
#         --domain "example.com www.example.com" --key-file deploy_key.pub
#
#  Nothing is changed before you answer "y" to "Continue?". At the end it tests
#  the result and prints the values that your GitHub workflow needs. The exit
#  code is 0 only if everything worked, the tests included.
#
#  WHAT HAPPENS, IN ORDER   (search for "STEP 5" etc. to jump to the code)
#  ----------------------
#    STEP 1  Check this server, ask questions, show a summary
#    STEP 2  Install Nginx (web server), rsync (receives uploads) and curl
#    STEP 3  Create the deploy user: key login only, no password, no sudo
#    STEP 4  Create the folders that GitHub uploads into, and a test page
#    STEP 5  Add the Nginx site
#    STEP 6  Open ports 80 and 443, if the ufw firewall is on
#    STEP 7  Let the deploy user through SSH, if SSH only allows certain users
#    STEP 8  Test the site and the login, then print the values for GitHub
#
#  HOW A DEPLOY WORKS
#  ------------------
#    /var/www/myapp/
#      releases/20261229101500-a1b2c3d/          one folder per deploy
#      releases/20261229143000-d4e5f6a/
#      current -> releases/20261229143000-d4e5f6a    Nginx serves this link
#
#    A deploy uploads the site into a new folder under releases/ and then
#    switches the link, so visitors never see a half-uploaded site. To go back
#    to an older version, point the link at its folder. Do that as the deploy
#    user: Nginx refuses a link that belongs to somebody else, such as root.
#
#      sudo -u nextjs-deploy ln -sfn releases/OLDER_FOLDER /var/www/myapp/current
#
#  RUNNING IT AGAIN
#  ----------------
#  This is safe: the live site, existing keys and the Nginx site file are kept
#  (Certbot, for example, stores its HTTPS settings in that file).
#  Run it again when you:
#    - want another site on this server: use another --app and --domain. Add
#      another --user as well if one stolen key must not reach both sites
#    - have a new deploy key: it is added. Then delete the old line from
#      /home/nextjs-deploy/.ssh/authorized_keys
#    - ran a vps-setup script again: those allow only your admin user over SSH,
#      which locks GitHub out until you repeat this script
#
#  FILES IT WRITES   (myapp = your --app name)
#  ---------------
#    /var/www/myapp/                                   the site
#    /home/nextjs-deploy/.ssh/authorized_keys          the public deploy key
#    /etc/nginx/sites-available/myapp                  the Nginx site
#    /etc/nginx/sites-enabled/myapp                    link that switches it on
#    /etc/ssh/sshd_config.d/10-allow-nextjs-deploy.conf   only if SSH allows only
#                                                      certain users (AllowUsers)
#  On a server without IPv6 it also switches off the IPv6 line in Nginx's example
#  site (sites-available/default), because Nginx cannot start with it.
#
#  HOW TO REMOVE A SITE
#  --------------------
#    sudo rm /etc/nginx/sites-enabled/myapp /etc/nginx/sites-available/myapp
#    sudo nginx -t && sudo systemctl reload nginx
#    sudo rm -r /var/www/myapp                         deletes every release
#  And if no other site uses the deploy user:
#    sudo userdel --remove nextjs-deploy
#    sudo rm -f /etc/ssh/sshd_config.d/10-allow-nextjs-deploy.conf
#    sudo sshd -t && sudo systemctl reload ssh
#
#  IF THE PRIVATE DEPLOY KEY WAS STOLEN
#  ------------------------------------
#    Whoever has it can run commands as the deploy user, so they may have left
#    their own key, a scheduled job or changed files behind. Delete the user:
#      sudo crontab -u nextjs-deploy -r       (an error is fine: no jobs, no cron)
#      sudo pkill -KILL -u nextjs-deploy
#      sudo userdel --remove nextjs-deploy
#    Then run this script with a NEW key, for every site of that user. It makes
#    the user again and gives it the site folder. Deploy the site again and do not
#    go back to older releases, because they may have been changed.
#
#  IF SOMETHING GOES WRONG
#  -----------------------
#    The script stops at the first error and says what failed. Fix the cause and
#    run it again. A rejected Nginx or SSH change is taken back by itself.
#      check the Nginx config:   sudo nginx -t
#      see Nginx errors:         sudo tail /var/log/nginx/error.log
#      see refused SSH logins:   sudo journalctl -u ssh -n 30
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
# Makes other programs answer in English, so that the script can read them.
export LC_ALL=C

# =============================================================================
#  SETTINGS
#  Empty values are asked while the script runs. You can fill them in here or
#  use the option shown on the right instead.
# =============================================================================
APP_NAME=""             # --app NAME        (folder under /var/www)
DOMAIN=""               # --domain "NAMES"  (separated by spaces)
KEY_FILE=""             # --key-file FILE   (the PUBLIC key, deploy_key.pub)
DEPLOY_USER=""          # --user NAME       (empty = see DEFAULT_USER)
ASSUME_YES=no           # --yes             (do not ask "Continue?")

# Not simply "deploy": other tools often use that name, and may give that user
# extra rights that a key stored in GitHub should not have.
readonly DEFAULT_USER=nextjs-deploy

# Internal values, filled in by the script.
PUBLIC_KEY=""           # the key itself: type, key and comment
APP_DIR=""              # /var/www/APP_NAME
SITE_CONF=""            # /etc/nginx/sites-available/APP_NAME
SITE_LINK=""            # /etc/nginx/sites-enabled/APP_NAME
SSH_PORT=""             # the port SSH uses now
KEYS_FILE=""            # the deploy user's authorized_keys
TEST_DIR=""             # temporary files for the tests in step 8
TESTS_FAILED=0          # 1 = a test in step 8 failed
readonly TEST_MARK=nextjs-setup-temporary-test    # marks the temporary test key
readonly HOST_KEY=/etc/ssh/ssh_host_ed25519_key.pub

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
ask() { # ask VAR "question"
  local reply
  { read -r -p "$2: " reply </dev/tty; } 2>/dev/tty || die "No input."
  printf -v "$1" '%s' "$reply"
}
# Ask a yes/no question. Pressing Enter means no.
ask_yn() { # ask_yn "question"
  local reply
  { read -r -p "$1 [y/N]: " reply </dev/tty; } 2>/dev/tty || die "No input."
  [[ $reply =~ ^[Yy] ]]
}

# Run a command as the deploy user. That user owns the site folders and could put
# a link there. As root we would follow it and overwrite some other file.
as_deploy() { runuser -u "$DEPLOY_USER" -- "$@"; }

usage() {
  cat <<'EOF'
Usage: sudo bash nextjs-github-deploy-setup.sh [options]   (anything you omit is asked)

  --app NAME          name of the site; its files go into /var/www/NAME
  --domain "NAMES"    domain(s) separated by spaces, or the server's IPv4 address
  --key-file FILE     file with the PUBLIC deploy key (deploy_key.pub)
  --user NAME         user that GitHub logs in as (default: nextjs-deploy, or
                      the current owner if the site already exists). Give each
                      site its own user to keep the sites apart
  --yes               do not ask "Continue?"
  -h, --help          show this help
EOF
}

# Runs automatically whenever the script ends: removes the temporary test files
# and the temporary test key from step 8.
# shellcheck disable=SC2317,SC2329  # called from a trap
cleanup() {
  local rc=$?
  trap - EXIT ERR
  set +e
  if [[ -n $TEST_DIR ]]; then
    as_deploy sed -i "/$TEST_MARK\$/d" "$KEYS_FILE"
    rm -rf "$TEST_DIR"
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
# Prints which command failed.
trap 'printf "%serror:%s line %s failed: %s\n" "$R" "$N" "$LINENO" "$BASH_COMMAND" >&2' ERR

# =============================================================================
#  STEP 1 - CHECKS AND QUESTIONS   (nothing is changed on the server yet)
# =============================================================================

# Read the command line options, such as --app myapp.
parse_args() {
  while (( $# )); do
    case $1 in
      --app|--domain|--key-file|--user)
        [[ -n ${2:-} ]] || die "$1 needs a value."
        case $1 in
          --app)      APP_NAME=$2 ;;
          --domain)   DOMAIN=$2 ;;
          --key-file) KEY_FILE=$2 ;;
          --user)     DEPLOY_USER=$2 ;;
        esac
        shift 2 ;;
      --yes)     ASSUME_YES=yes; shift ;;
      -h|--help) usage; exit 0 ;;
      *)         usage >&2; die "Unknown option: $1" ;;
    esac
  done
}

# Stop early if the server is not suitable.
preflight() {
  (( EUID == 0 )) || die "Run as root: sudo bash $0"
  # shellcheck disable=SC1091
  . /etc/os-release
  case "${ID:-} ${VERSION_ID:-}" in
    "debian 13"|"ubuntu 26.04") ;;
    debian\ *|ubuntu\ *) warn "Tested on Debian 13 and Ubuntu 26.04 only. This is ${PRETTY_NAME:-unknown}." ;;
    *) die "This script is for Debian 13 and Ubuntu 26.04 (found: ${PRETTY_NAME:-unknown})." ;;
  esac
  [[ -d /run/systemd/system ]] || die "systemd is not running here."
  if ! command -v sshd >/dev/null || ! command -v ssh >/dev/null || ! command -v ss >/dev/null; then
    die "Tools missing. First run: apt update && apt install openssh-server iproute2"
  fi
  # GitHub uses this key to be sure it talks to YOUR server.
  [[ -f $HOST_KEY ]] || die "$HOST_KEY is missing. Run 'ssh-keygen -A', then this script again."

  # Nginx needs port 80. Installing it fails when another program has that port.
  local other
  other=$(ss -Hltnp "sport = :80" | grep -v '"nginx"' | grep -oE '"[^"]+"' | sort -u | tr '\n' ' ') || true
  [[ -z $other ]] || die "Port 80 is already used by $other- stop that program first."

  mkdir -p /run/sshd      # sshd -T needs it; missing when systemd starts SSH on demand
  # The first port. awk must read to the end: sshd fails if the pipe closes early.
  SSH_PORT=$(sshd -T | awk '$1 == "port" && !port { port = $2 } END { print port }')
}

# Allowed: letters, digits, - and _. Refused: names that Debian's Nginx uses
# itself ("default" is its example site, /var/www/html its welcome page).
valid_app() {
  [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$ && $1 != default && $1 != html ]]
}

# Allowed: one or more plain names such as example.com, or an IPv4 address.
valid_domains() {
  local name label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?' names
  read -ra names <<<"$1"
  (( ${#names[@]} )) || return 1
  for name in "${names[@]}"; do
    [[ $name =~ ^$label(\.$label)*$ ]] || return 1
  done
}

# Read the public key from file $1 into PUBLIC_KEY. Exactly one key is expected.
read_key() {
  local line found=()
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}      # Windows line ending
    [[ $line != *"PRIVATE KEY"* ]] ||
      die "That is a PRIVATE key. It belongs in GitHub only. Use the .pub file here."
    [[ $line =~ ^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521))[[:space:]] ]] || continue
    # ssh-keygen notices a key that was cut off while copying.
    ssh-keygen -l -f /dev/stdin <<<"$line" >/dev/null 2>&1 || continue
    found+=("$line")
  done <"$1"
  (( ${#found[@]} == 1 )) || return 1
  PUBLIC_KEY=${found[0]}
}

# Use the file given with --key-file, or let you paste the key.
collect_key() {
  local pasted
  if [[ -n $KEY_FILE ]]; then
    [[ -r $KEY_FILE ]] || die "Cannot read $KEY_FILE"
    read_key "$KEY_FILE" || die "$KEY_FILE must hold exactly one valid public key (use deploy_key.pub)."
    return
  fi
  cat <<'EOF'

Paste the PUBLIC deploy key (one line, starts with ssh-ed25519).
On your own computer, this shows it:   cat deploy_key.pub
EOF
  while :; do
    ask pasted "Public key"
    ! read_key <(printf '%s\n' "$pasted") || return 0
    warn "Not a valid public key, try again."
  done
}

# Find out which user GitHub should log in as, and refuse unsafe choices.
choose_user() {
  local owner=""
  # A site that already exists stays with the user that GitHub uses for it now.
  if [[ -d $APP_DIR ]]; then
    owner=$(stat -c %U "$APP_DIR")
    # Made by root, or by a user that was deleted since (stat says UNKNOWN):
    # step 4 gives the folder to the deploy user.
    [[ $owner != root && $owner != UNKNOWN ]] || owner=""
  fi
  DEPLOY_USER=${DEPLOY_USER:-${owner:-$DEFAULT_USER}}
  [[ -z $owner || $owner == "$DEPLOY_USER" ]] ||
    die "$APP_DIR belongs to user '$owner'. Leave out --user, or choose another --app."
  [[ $DEPLOY_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ && $DEPLOY_USER != root ]] ||
    die "User '$DEPLOY_USER' cannot be used (lowercase letters, digits, - and _; not root)."

  # The rest is about users that exist already.
  local uid
  uid=$(id -u "$DEPLOY_USER" 2>/dev/null) || return 0
  (( uid >= 1000 && uid < 65534 )) || die "'$DEPLOY_USER' is a system account. Choose another --user."
  # Whoever has the key from GitHub can do everything this user can do, so refuse
  # users that can become root: through a group ...
  local group rights=""
  for group in $(id -nG "$DEPLOY_USER"); do
    case $group in
      root|sudo|admin|wheel|docker|lxd|incus-admin|libvirt|disk|shadow)
        die "'$DEPLOY_USER' is in the group '$group', which gives admin rights. That is too much for a key stored in GitHub. Choose another --user." ;;
    esac
  done
  # ... or through sudo. Asking sudo itself also finds rules for groups.
  if command -v sudo >/dev/null; then
    rights=$(sudo -l -U "$DEPLOY_USER" 2>/dev/null) || true
  fi
  [[ $rights == *"may run the following"* ]] || return 0
  if grep -qE '\)( [A-Z_]+:)* (.*, )?ALL(,|$)' <<<"$rights"; then
    die "'$DEPLOY_USER' may run everything as root with sudo. That is too much for a key stored in GitHub. Choose another --user."
  fi
  warn "'$DEPLOY_USER' may run some commands with sudo, and the key in GitHub would get that"
  warn "right too. A separate user is safer: --user $DEFAULT_USER"
  warn "For a site that already exists, first give its files to the new user:"
  warn "  sudo adduser --disabled-password --gecos '' $DEFAULT_USER"
  warn "  sudo chown -hR $DEFAULT_USER:$DEFAULT_USER $APP_DIR"
  warn "Then run this script again, and change the user name in GitHub."
}

# Is there something in the way that this script did not make?
check_existing() {
  if [[ -e $APP_DIR/current && ! -L $APP_DIR/current ]]; then
    die "$APP_DIR/current is a real file or folder, but must be a link. Move it away first."
  fi
  if [[ -e $SITE_CONF ]] && ! grep -qF "$APP_DIR/current" "$SITE_CONF"; then
    die "$SITE_CONF belongs to something else. Choose another --app name."
  fi
  if [[ -e $SITE_LINK && ! -L $SITE_LINK ]]; then
    die "$SITE_LINK is a real file, but must be a link. Move it away first."
  fi
}

# SSH can be limited to certain users ("AllowUsers"); vps-setup/ does that.
# True if such a limit exists and the deploy user is not on the list.
ssh_blocks_deploy_user() {
  local allowed name
  allowed=$(sshd -T | awk '$1 == "allowusers" { $1 = ""; print }')
  [[ -n $allowed ]] || return 1          # no list: everyone may log in
  set -f                                 # the list may contain "*"
  for name in $allowed; do
    # The right side is a pattern on purpose: "deploy*" allows deploy1.
    # shellcheck disable=SC2053
    if [[ $DEPLOY_USER == $name ]]; then set +f; return 1; fi
  done
  set +f
}

# Ask for everything not given as an option, then show a summary to confirm.
gather_input() {
  step "Settings"
  while ! valid_app "$APP_NAME"; do
    [[ -z $APP_NAME ]] || warn "'$APP_NAME' cannot be used (letters, digits, - and _; not 'default' or 'html')."
    ask APP_NAME "Short name for the site, for example myapp"
  done
  APP_DIR=/var/www/$APP_NAME
  SITE_CONF=/etc/nginx/sites-available/$APP_NAME
  SITE_LINK=/etc/nginx/sites-enabled/$APP_NAME

  DOMAIN=${DOMAIN,,}      # domain names are written in lowercase
  while ! valid_domains "$DOMAIN"; do
    [[ -z $DOMAIN ]] || warn "Use plain names such as example.com, without https:// or slashes."
    ask DOMAIN "Domain(s) separated by spaces, or the server's IP address"
    DOMAIN=${DOMAIN,,}
  done
  local names
  read -ra names <<<"$DOMAIN"
  DOMAIN="${names[*]}"    # exactly one space between the names

  choose_user
  check_existing
  collect_key
  cd /                    # the deploy user may not enter the folder you are in

  local folder_note="new" site_note="new" ssh_note="no change needed"
  if [[ -d $APP_DIR ]]; then
    folder_note="exists, releases are kept"
    [[ $(stat -c %U "$APP_DIR") == "$DEPLOY_USER" ]] || folder_note+=", will be given to $DEPLOY_USER"
  fi
  [[ ! -e $SITE_CONF ]] || site_note="exists, will not be changed"
  ! ssh_blocks_deploy_user || ssh_note="add $DEPLOY_USER to the users that may log in (AllowUsers)"
  cat <<EOF

${B}About to apply${N}
  Site folder    $APP_DIR ($folder_note)
  Domain(s)      $DOMAIN
  Nginx site     $SITE_CONF ($site_note)
  Deploy user    $DEPLOY_USER (key login only, no password)
  Deploy key     $(ssh-keygen -l -f /dev/stdin <<<"$PUBLIC_KEY")
  SSH            port $SSH_PORT, $ssh_note
  Packages       nginx, rsync, curl
EOF
  [[ $ASSUME_YES == yes ]] || ask_yn "Continue?" || { echo "Nothing was changed."; exit 0; }
}

# =============================================================================
#  STEP 2 - PACKAGES
# =============================================================================

# Run apt-get without questions. Existing config files are kept, and it waits up
# to 5 minutes if another apt is running (often the case right after boot).
apt_run() {
  DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -qq -y \
    -o DPkg::Lock::Timeout=300 \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" >/dev/null ||
    die "apt-get $1 failed, see the messages above."
}

setup_packages() {
  step "Installing Nginx, rsync and curl"
  apt_run update
  apt_run install nginx rsync curl
  # Debian and Ubuntu load sites from this folder. The packages from nginx.org
  # do not, and the site would silently be ignored.
  grep -qE '^[^#]*include[[:space:]]+/etc/nginx/sites-enabled/' /etc/nginx/nginx.conf ||
    die "/etc/nginx/nginx.conf does not load /etc/nginx/sites-enabled/. Add this inside http { }: include /etc/nginx/sites-enabled/*;"
  ok "Packages installed"
}

# =============================================================================
#  STEP 3 - DEPLOY USER
#  GitHub logs in as this user. It can write the site files and nothing else.
# =============================================================================
setup_user() {
  step "Deploy user $DEPLOY_USER"
  if id "$DEPLOY_USER" &>/dev/null; then
    ok "User already exists"
  else
    useradd --create-home --shell /bin/bash "$DEPLOY_USER"
    # "*" matches no password at all, so only the SSH key works. (A LOCKED
    # password, "!", would make some SSH setups refuse the key as well.)
    usermod --password '*' "$DEPLOY_USER"
    ok "User created"
  fi

  local home key_body installed others
  home=$(getent passwd "$DEPLOY_USER" | cut -d: -f6)
  KEYS_FILE=$home/.ssh/authorized_keys
  # sshd ignores keys if other users could change these files, so the
  # permissions must be strict. Keys that are already there are kept.
  as_deploy mkdir -p "$home/.ssh"
  as_deploy chmod 700 "$home/.ssh"
  as_deploy touch "$KEYS_FILE"
  as_deploy chmod 600 "$KEYS_FILE"

  # Compare only the key itself (the second word), because the comment behind it
  # may differ. Lines that start with # do not count.
  key_body=$(awk '{ print $2 }' <<<"$PUBLIC_KEY")
  installed=$(grep -v '^[[:space:]]*#' "$KEYS_FILE" | grep -F -- "$key_body") || installed=""
  if [[ -n $installed ]]; then
    ok "Deploy key was already installed"
    # The options of a key, such as "restrict", are written in front of it.
    [[ ${installed%%"$key_body"*} == *restrict* ]] ||
      warn "It has no limits. Safer: write \"restrict \" in front of its line in $KEYS_FILE"
  else
    # "restrict" switches off terminals, tunnels and forwarding for this key.
    # Running commands and uploading files still work; the workflow needs no more.
    # The empty line first protects against a last line without a line ending.
    printf '\nrestrict %s\n' "$PUBLIC_KEY" | as_deploy tee -a "$KEYS_FILE" >/dev/null
    ok "Deploy key installed"
  fi
  others=$(grep -vE '^[[:space:]]*(#|$)' "$KEYS_FILE" | grep -cvF -- "$key_body") || true
  (( others == 0 )) || warn "$others other key(s) can also log in as $DEPLOY_USER. Delete the ones you do not need from $KEYS_FILE"
}

# =============================================================================
#  STEP 4 - SITE FOLDERS
# =============================================================================
setup_folders() {
  step "Site folder $APP_DIR"
  [[ -d /var/www ]] || install -d -m 755 /var/www
  [[ -d $APP_DIR ]] || install -d -m 755 "$APP_DIR"
  local group
  group=$(id -gn "$DEPLOY_USER")
  # New, made by root, or left behind by a deleted user: hand over everything in
  # it. -h changes links themselves, never the files they point to.
  if [[ $(stat -c %U "$APP_DIR") != "$DEPLOY_USER" ]]; then
    chown -hR "$DEPLOY_USER:$group" "$APP_DIR"
  fi
  # If root switched the link by hand, Nginx refuses it (see disable_symlinks).
  [[ ! -L $APP_DIR/current ]] || chown -h "$DEPLOY_USER:$group" "$APP_DIR/current"
  as_deploy mkdir -p "$APP_DIR/releases"

  # A test page, so that you can check Nginx before the first deploy. The zeros
  # sort it before every real release, and "-initial" shows that it is not one.
  if [[ ! -L $APP_DIR/current ]]; then
    local first=releases/00000000000000-initial
    as_deploy mkdir -p "$APP_DIR/$first"
    echo "<h1>Server is ready. Waiting for the first deploy.</h1>" |
      as_deploy tee "$APP_DIR/$first/index.html" >/dev/null
    as_deploy ln -s "$first" "$APP_DIR/current"
    ok "Created, with a test page"
  else
    ok "Already there, live version: $(readlink "$APP_DIR/current")"
  fi
}

# =============================================================================
#  STEP 5 - NGINX SITE
#  Sends the files in /var/www/APP_NAME/current to visitors, over HTTP for now.
#  HTTPS is added later, for example by Certbot.
# =============================================================================

# Print the site file. "\$uri" is a variable of Nginx itself; $APP_DIR and
# $DOMAIN are filled in now.
nginx_site() {
  # Listen on IPv6 only if this server has it; Nginx does not start otherwise.
  local listen_ipv6="# (this server has no IPv6)"
  [[ ! -e /proc/net/if_inet6 ]] || listen_ipv6="listen [::]:80;"
  cat <<EOF
# Written by nextjs-github-deploy-setup.sh, which never overwrites this file.
# After changing it:  sudo nginx -t && sudo systemctl reload nginx
server {
    listen 80;
    $listen_ipv6
    server_name $DOMAIN;

    root $APP_DIR/current;
    server_tokens off;            # do not tell visitors the Nginx version

    # Follow a link only if it has the same owner as its target. Otherwise a stolen
    # deploy key could publish files that only Nginx may read, such as its logs.
    disable_symlinks if_not_owner from=$APP_DIR;

    # Treat /about/ like /about, so that links with a slash at the end work too.
    rewrite ^(.+)/\$ \$1;

    # Pages. For /about, try these files in order, otherwise show the 404 page:
    #   about    about.html    about/index.html
    location / {
        try_files \$uri \$uri.html \$uri/index.html =404;
        # Browsers must check for a new version, so deploys show up at once.
        add_header Cache-Control "no-cache" always;
        # Do not let browsers guess file types.
        add_header X-Content-Type-Options "nosniff" always;
        # Tell other websites only your domain, not the full page address.
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        # Other websites may not show yours inside a frame. Remove this line if
        # you want your site to be embedded elsewhere.
        add_header X-Frame-Options "SAMEORIGIN" always;
    }

    # Scripts, styles and fonts. Their names change when their content changes,
    # so browsers may keep them for a year. (An add_header here replaces those
    # above, so nosniff is repeated.)
    location /_next/static/ {
        try_files \$uri =404;
        add_header Cache-Control "public, max-age=31536000, immutable";
        add_header X-Content-Type-Options "nosniff" always;
    }

    # Next.js makes 404.html from your not-found page.
    error_page 404 /404.html;

    # Never send hidden files such as .env (.well-known is allowed).
    location ~ /\.(?!well-known/) {
        return 404;
    }

    # Send text files compressed. HTML is always included.
    gzip on;
    gzip_vary on;
    gzip_proxied any;             # also when a proxy like Cloudflare is in front
    gzip_min_length 1024;
    gzip_types text/plain text/css text/xml application/javascript text/javascript application/json application/xml image/svg+xml;
}
EOF
}

# True if the output of "nginx -t" ($1) says that another site has one of our
# domains. Conflicts between other sites are not our business.
domain_conflict() {
  local name
  for name in $DOMAIN; do
    [[ $1 != *"conflicting server name \"$name\""* ]] || return 0
  done
  return 1
}

setup_nginx() {
  step "Nginx site"
  local output new=0 name active="" example=/etc/nginx/sites-available/default
  # Nginx's example site always asks for IPv6, so on a server without IPv6 Nginx
  # does not start at all. Switch off that one line in the example site.
  if [[ ! -e /proc/net/if_inet6 && -f $example ]]; then
    sed -i -E 's/^([[:space:]]*listen \[::\])/# no IPv6 here: \1/' "$example"
  fi
  # If the config is broken already, say so instead of blaming the new site.
  output=$(nginx -t 2>&1) || die "The Nginx config was already broken before this script changed it:"$'\n'"$output"

  if [[ -e $SITE_CONF ]]; then
    ok "Kept the existing $SITE_CONF"
    for name in $DOMAIN; do
      if grep -E '^[[:space:]]*server_name[[:space:]]' "$SITE_CONF" | tr -s ' ;\t' '\n' | grep -xF -- "$name" >/dev/null; then
        active+=" $name"
      else
        warn "$name is not in that file. Add it to the server_name line(s) by hand, then: sudo nginx -t && sudo systemctl reload nginx"
      fi
    done
  else
    nginx_site >"$SITE_CONF"
    new=1
    active=" $DOMAIN"
  fi
  ln -sfn "$SITE_CONF" "$SITE_LINK"

  # Check before using it. A broken file left behind would stop ALL sites at the
  # next restart, so take a new one away again. The same if another site already
  # has this domain, because Nginx would ignore ours.
  if ! output=$(nginx -t 2>&1) || { (( new )) && domain_conflict "$output"; }; then
    (( ! new )) || rm -f "$SITE_LINK" "$SITE_CONF"
    die "Nginx does not accept the site (a new one was removed again):"$'\n'"$output"
  fi
  systemctl enable -q nginx
  systemctl reload-or-restart nginx
  [[ -z $active ]] || ok "Site is on:$active"
}

# =============================================================================
#  STEP 6 - FIREWALL
#  Only opens ports in a firewall that is already on. It never turns one on,
#  because doing that carelessly can lock you out. vps-setup/ does it safely.
# =============================================================================
setup_firewall() {
  step "Firewall"
  if grep -qsE '^(declare -- )?LOCKED=.?yes' /etc/cloudflare-origin.conf; then
    # Written by the separate tool cloudflare-origin. Opening the ports here would
    # undo that protection.
    ok "Left alone: cloudflare-origin lets only Cloudflare reach ports 80 and 443"
  elif command -v ufw >/dev/null && [[ $(ufw status) == *"Status: active"* ]]; then
    ufw allow 80/tcp comment 'HTTP' >/dev/null
    ufw allow 443/tcp comment 'HTTPS' >/dev/null
    ok "Ports 80 and 443 are open in ufw"
  elif command -v nft >/dev/null && nft list ruleset 2>/dev/null | grep -E 'hook input .*policy drop' >/dev/null; then
    warn "nftables blocks incoming traffic. Allow the web ports in /etc/nftables.conf yourself:"
    warn "  tcp dport { 80, 443 } accept"
  else
    warn "No active firewall found. To secure this server, use a script from vps-setup/ and then run this again."
  fi
  echo "     If your provider has its own firewall, open TCP 80 and 443 there too."
}

# =============================================================================
#  STEP 7 - SSH ACCESS
#  Only needed when SSH has a list of allowed users. The deploy user is added to
#  that list. Nobody is removed, and nothing else about SSH changes.
# =============================================================================
setup_ssh_access() {
  step "SSH access for $DEPLOY_USER"
  if ! ssh_blocks_deploy_user; then
    ok "No change needed"
    return 0
  fi
  # AllowUsers lines in several files add up, so one extra file is enough.
  # Important: without an existing list, this line would lock everyone ELSE out.
  # That is why the check above comes first.
  local conf=/etc/ssh/sshd_config.d/10-allow-$DEPLOY_USER.conf before after
  before=$(sshd -T | grep '^allowusers ')
  cat >"$conf" <<EOF
# Written by nextjs-github-deploy-setup.sh
# Lets GitHub Actions log in as this user, with its SSH key.
AllowUsers $DEPLOY_USER
EOF
  chmod 600 "$conf"
  # Ask sshd what it would really do now: the config must be valid, the deploy
  # user allowed, and everyone who was allowed before still on the list.
  after=$(sshd -T 2>/dev/null | grep '^allowusers ') || after=""
  if ! sshd -t || ssh_blocks_deploy_user || grep -qvxF -- "$after" <<<"$before"; then
    rm -f "$conf"
    die "Could not add $DEPLOY_USER to AllowUsers. The SSH config is back as it was. Add the user by hand in /etc/ssh/sshd_config, then run this again."
  fi
  # "reload" keeps open sessions. If systemd starts SSH on demand (Ubuntu) and it
  # is not running now, there is nothing to reload: it reads the new file later.
  systemctl try-reload-or-restart ssh.service
  ok "Added $DEPLOY_USER to the users that may log in"
}

# =============================================================================
#  STEP 8 - TEST AND SUMMARY
# =============================================================================

# Ask Nginx on this server for the site and compare the answer with the file.
# HTTPS is tried too, because a site may have port 80 switched off by now; the
# certificate is not checked (-k). After a reload Nginx may use its old settings
# for a moment, so try 5 times.
test_site() {
  local name=${DOMAIN%% *} scheme code answers _
  for _ in {1..5}; do
    answers=""
    for scheme in http https; do
      code=$(curl -sk -o "$TEST_DIR/page" -w '%{http_code}' --max-time 5 --noproxy '*' \
        --connect-to "::127.0.0.1:" "$scheme://$name/") || code="no answer"
      if [[ $code == 30[1278] ]]; then
        ok "Nginx answers for $name (redirect, normal once HTTPS is on)"
        return 0
      elif [[ $code == 200 ]] && cmp -s "$TEST_DIR/page" "$APP_DIR/current/index.html"; then
        ok "Nginx serves the site for $name ($scheme)"
        return 0
      fi
      answers+=" $scheme: $code"
    done
    sleep 1
  done
  TESTS_FAILED=1
  warn "Nginx does not serve the site for $name (answers:$answers). Look at: sudo tail /var/log/nginx/error.log"
}

# Log in the way GitHub will, but from this server and with a temporary key. This
# finds anything in the SSH config that would keep the deploy user out. The key
# works only from this server and is removed right after (also by cleanup).
test_login() {
  ssh-keygen -q -t ed25519 -N "" -C "$TEST_MARK" -f "$TEST_DIR/key"
  printf 'restrict,from="127.0.0.1" %s\n' "$(cat "$TEST_DIR/key.pub")" |
    as_deploy tee -a "$KEYS_FILE" >/dev/null
  printf 'server %s\n' "$(cut -d' ' -f1,2 "$HOST_KEY")" >"$TEST_DIR/known_hosts"
  if ssh -F /dev/null -i "$TEST_DIR/key" -p "$SSH_PORT" -o IdentitiesOnly=yes -o BatchMode=yes \
       -o ConnectTimeout=10 -o HostKeyAlias=server -o StrictHostKeyChecking=yes \
       -o UserKnownHostsFile="$TEST_DIR/known_hosts" \
       "$DEPLOY_USER@127.0.0.1" "test -w '$APP_DIR/releases'" </dev/null 2>"$TEST_DIR/error"; then
    ok "$DEPLOY_USER can log in with a key and write to the site folder"
  else
    TESTS_FAILED=1
    warn "The test login as $DEPLOY_USER failed: $(tail -n 1 "$TEST_DIR/error")"
    warn "GitHub will probably fail too. Look at: sudo journalctl -u ssh -n 30"
  fi
  as_deploy sed -i "/$TEST_MARK\$/d" "$KEYS_FILE"
}

# Address of this server. Prints YOUR_SERVER_IP when the server only knows
# a private address.
server_address() {
  local ip
  ip=$(hostname -I | awk '{ print $1 }')
  case $ip in
    ""|10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.*|127.*) echo YOUR_SERVER_IP ;;
    *) echo "$ip" ;;
  esac
}

print_summary() {
  local address result="${G}${B}Done.${N} The server is ready."
  address=$(server_address)
  (( ! TESTS_FAILED )) ||
    result="${R}${B}Not ready yet:${N} a test failed, see \"!!\" above. Fix that and run this script again."
  cat <<EOF

$result

${B}Values for your GitHub workflow${N}
Store them in your repo under Settings > Secrets and variables > Actions. The
names are suggestions: use the names that your workflow expects.

    DEPLOY_PATH    $APP_DIR
    DEPLOY_USER    $DEPLOY_USER
    VPS_HOST       $address   (the public IP address of this server)
    SSH_PORT       $SSH_PORT
    VPS_SSH_KEY    everything in your PRIVATE deploy_key file (on your computer)
    VPS_HOST_KEY   the next line (lets the workflow check that it is this server):

$(cut -d' ' -f1,2 "$HOST_KEY")

${B}What next${N}
  1. Test the key from your own computer. It must print "ok":
       ssh -i deploy_key -p $SSH_PORT $DEPLOY_USER@$address "echo ok"
  2. Open http://${DOMAIN%% *} in a browser (your domain must point to this server).
  3. Let your workflow upload the site to $APP_DIR/releases/NEW_FOLDER
     and then point the link $APP_DIR/current at that folder.
  4. Turn on HTTPS, for example with Certbot.
EOF
}

finish() {
  step "Testing"
  TEST_DIR=$(mktemp -d)      # from here on, cleanup also removes the test key
  test_site
  test_login
  print_summary
  (( ! TESTS_FAILED )) || exit 1
}

# =============================================================================
#  START   (the steps in order; STEP 1 is the first three lines)
# =============================================================================
main() {
  parse_args "$@"
  preflight
  gather_input
  setup_packages        # STEP 2
  setup_user            # STEP 3
  setup_folders         # STEP 4
  setup_nginx           # STEP 5
  setup_firewall        # STEP 6
  setup_ssh_access      # STEP 7
  finish                # STEP 8
}

main "$@"
