#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# Secure Localhost Loophole (SLL): stop it and remove it (docs/DESIGN.md 11). Adapted from smgw's scripts/uninstall.sh
# (37d8c24), with no installed copy of itself, launchers or staged builds to remove.
#
#   scripts/uninstall.sh [--purge] [--dry-run]
#
# Run it in your own terminal, as yourself. It:
#   1. boots the LaunchAgent out of your GUI session, as you;
#   2. sudo: removes loophole's application-firewall entry, /Library/LaunchAgents/local.secure-local-loophole.plist and
#      /usr/local/libexec/secure-local-loophole/; then sudo -k;
#   3. deletes every generic-password item of service local.secure-local-loophole in your login keychain, as you: the
#      Secure Enclave keys' blobs, accounts device-signing and ca-<n>. They're found by the service alone, so items no
#      config.json names any more go too. Without them the CAs and the device signer are gone for good;
#   4. --purge: deletes the state folder and the logs.
# Then it says what's left: on each device, its profiles, to remove in Settings.
#
#   --purge     also ~/Library/Application Support/secure-local-loophole/ and ~/Library/Logs/secure-local-loophole/
#   --dry-run   print every command, root or not, and run none of them
#
# Each step goes ahead even if an earlier one failed, and removing what isn't there is no error, so it can be re-run.
# Exit status: 0 removed (or nothing was there), 1 something couldn't be removed or it refused, 2 usage.
#
# For the tests only: SLL_TEST_ROOT=<folder> with --dry-run puts every system path (tools included) under that folder.

set -euo pipefail
shopt -s nullglob

readonly MAX_KEYCHAIN_ITEMS=64

usage() {
    cat <<'EOF'
usage: scripts/uninstall.sh [--purge] [--dry-run]

  --purge     also delete the state folder and the logs
  --dry-run   print every command, root or not, and run none of them
EOF
}

SCRIPT_NAME=uninstall.sh
src=${BASH_SOURCE[0]}
[[ $src == */* ]] || src=./$src
HERE=$(cd "${src%/*}" && pwd -P)
unset src
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

parse_args() {
    while (($#)); do
        case $1 in
        --purge) PURGE=1 ;;
        --dry-run) DRY_RUN=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) usage_error "unknown argument: $1" ;;
        esac
        shift
    done
}

# ------------------------------------------------------------------------------------------------------------ steps

stop_agent() {
    section "1. Stop the daemon (as you: an agent in your GUI session)"
    if agent_pid "$AGENT_LABEL"; then
        try "$LAUNCHCTL" bootout "gui/$MY_UID/$AGENT_LABEL"
    else
        info "not loaded"
    fi
}

remove_root_files() {
    section "2. sudo: the firewall entry, the LaunchAgent and $LIB; then sudo -k"
    if ! ask_sudo; then
        warn "sudo refused: the firewall entry, $PLIST and $LIB stay"
        FAILED=1
        return 0
    fi
    # Before the binary goes: socketfilterfw names the entry by its path.
    if [[ -e $LOOPHOLE ]]; then
        try "$SUDO" "$SOCKETFILTERFW" --remove "$LOOPHOLE"
    else
        info "no $LOOPHOLE, so no firewall entry by that path"
    fi
    guard "$PLIST"
    try "$SUDO" "$RM" -f "$PLIST"
    guard "$LIB"
    guard "$LIB.new"
    try "$SUDO" "$RM" -rf "$LIB" "$LIB.new"
    forget_sudo
}

delete_keychain_items() { # every item of the service, one at a time, until security finds none
    local n=0 rc out deleted=() account='"acct"<blob>="([A-Za-z0-9_.-]+)"'
    section "3. Delete the keychain items, as you: service $KEYCHAIN_SERVICE, in your login keychain"
    info "The keychain may ask for your login password, or whether security may delete them: they belong to"
    info "loophole's build."
    show_note "until none is left, at most $MAX_KEYCHAIN_ITEMS times" \
        "$SECURITY" delete-generic-password -s "$KEYCHAIN_SERVICE" "$KEYCHAIN"
    if ((DRY_RUN)); then return 0; fi
    while ((n < MAX_KEYCHAIN_ITEMS)); do
        rc=0
        out=$("$SECURITY" delete-generic-password -s "$KEYCHAIN_SERVICE" "$KEYCHAIN" 2>&1) || rc=$?
        case $rc in
        0)
            n=$((n + 1))
            if [[ $out =~ $account ]]; then deleted+=("${BASH_REMATCH[1]}"); fi
            ;;
        44) break ;; # errSecItemNotFound: none (left)
        *)
            warn "couldn't delete a $KEYCHAIN_SERVICE item (security exit $rc): delete it in Keychain Access, in" \
                "the login keychain"
            FAILED=1
            return 0
            ;;
        esac
    done
    if ((n >= MAX_KEYCHAIN_ITEMS)); then
        warn "deleted $n items and stopped: delete any left in Keychain Access (login keychain, $KEYCHAIN_SERVICE)"
        FAILED=1
    elif ((n == 0)); then
        info "none"
    else
        info "deleted $n: ${deleted[*]-}"
    fi
}

purge() {
    section "4. --purge: the state folder and the logs"
    guard "$STATE_DIR"
    try "$RM" -rf "$STATE_DIR"
    guard "$LOG_DIR"
    try "$RM" -rf "$LOG_DIR"
}

remains() {
    section "Left"
    say "On each iPad and iPhone you enrolled, its profiles stay until you remove them, in Settings › General › VPN &"
    say "Device Management: one per CA (\"<host label>, SLL CA <n>\") and the device's own"
    say "(\"<host label>, SLL device (<name>)\"). They're useless now: the keys behind them are gone."
    if ((PURGE == 0)); then
        say "On this Mac, kept: $STATE_DIR and $LOG_DIR. Its CAs and device signer"
        say "need the keys just deleted: uninstall.sh --purge deletes both folders, for a fresh start."
    fi
    if ((DRY_RUN)); then say "That was the plan; nothing ran."; fi
}

main() {
    DRY_RUN=0 PURGE=0 FAILED=0 SUDO_ASKED=0 REPLY=""
    parse_args "$@"
    choose_root
    trap on_exit EXIT
    if ((DRY_RUN)); then
        say "SLL uninstall, dry run: nothing below runs. Each command is printed after \"+\"; those that start with"
        say "/usr/bin/sudo would run as root, all others as you."
    else
        say "SLL uninstall: each command is printed after \"+\" as it runs; those that start with /usr/bin/sudo run"
        say "as root."
    fi
    show_note "first: whatever sudo had cached for this terminal goes" "$SUDO" -k
    "$SUDO" -k || die "sudo -k failed: nothing was done"
    who_am_i 0
    stop_agent
    remove_root_files
    delete_keychain_items
    if ((PURGE)); then purge; fi
    remains
    if ((FAILED)); then
        printf '\nuninstall.sh: some steps failed (above); fix them and run uninstall.sh again.\n' >&2
        exit 1
    fi
}

on_exit() {
    if ((SUDO_ASKED)); then forget_sudo; fi
}

# Every function is read before main starts, and exit is on main's line: nothing written to this file while it runs is
# ever read.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; exit; fi
