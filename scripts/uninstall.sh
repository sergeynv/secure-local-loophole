#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# Secure Localhost Loophole (SLL): stop it and remove it (docs/DESIGN.md 11). Adapted from smgw's scripts/uninstall.sh
# (37d8c24), with no installed copy of itself, launchers or staged builds to remove.
#
#   scripts/uninstall.sh [--purge] [--dry-run]
#
# Run it in your own terminal, as yourself. It:
#   1. boots the LaunchAgent out of your GUI session, as you;
#   2. sudo: removes loophole's application-firewall entry (the app's; an install of the old layout's, its bare
#      loophole's), /Library/LaunchAgents/local.secure-local-loophole.plist and
#      /usr/local/libexec/secure-local-loophole/, whichever layout is in it; then sudo -k;
#   3. --purge: deletes the state folder and the logs, as you;
#   4. --purge: deletes every generic-password item of service local.secure-local-loophole in your login keychain, as
#      you: the Secure Enclave keys' blobs, accounts device-signing and ca-<n>. They're found by the service alone, so
#      items no config.json names any more go too. Without them the CAs and the device signer are gone for good.
# Without --purge, the state, the logs and the keychain items all stay: the state needs those keys, which can't be made
# again, so they're kept or deleted together, the state first (docs/DESIGN.md 11). A later install picks up where this
# one left off. Then it says what's left: on each device, its profiles; on this Mac, the app's Location permission, if
# it was ever given, which only System Settings can take back.
#
#   --purge     also the state folder, the logs and the keychain items: ~/Library/Application Support/
#               secure-local-loophole/, ~/Library/Logs/secure-local-loophole/, service local.secure-local-loophole
#   --dry-run   print every command, root or not, and run none of them
#
# Each step goes ahead even if an earlier one failed, and removing what isn't there is no error, so it can be re-run.
# Exit status: 0 removed (or nothing was there), 1 something couldn't be removed or it refused, 2 usage.
#
# For the tests only: SLL_TEST_ROOT=<folder> with --dry-run puts every system path (tools included) under that folder.

set -euo pipefail
shopt -s nullglob

usage() {
    cat <<'EOF'
usage: scripts/uninstall.sh [--purge] [--dry-run]

  --purge     also delete the state folder, the logs and the keychain items (without it, all three stay)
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
    # Before the files go: socketfilterfw names an entry by its path, the file there. This layout's entry is the app's;
    # an install of the old layout had one for its bare loophole, and none for its setup app.
    if [[ -e $LOOPHOLE ]]; then try "$SUDO" "$SOCKETFILTERFW" --remove "$APP"; fi
    if [[ -e $OLD_LOOPHOLE ]]; then try "$SUDO" "$SOCKETFILTERFW" --remove "$OLD_LOOPHOLE"; fi
    if [[ ! -e $LOOPHOLE && ! -e $OLD_LOOPHOLE ]]; then
        info "no $LOOPHOLE, nor the old layout's $OLD_LOOPHOLE, so no firewall entry by their paths"
    fi
    guard "$PLIST"
    try "$SUDO" "$RM" -f "$PLIST"
    guard "$LIB"
    guard "$LIB.new"
    try "$SUDO" "$RM" -rf "$LIB" "$LIB.new"
    forget_sudo
}

purge() { # the state first, then the keys: a failure halfway leaves keys without state, which are harmless
    section "3. --purge: the state folder and the logs, as you"
    delete_state_and_logs
    section "4. --purge: the keychain items, as you: service $KEYCHAIN_SERVICE, in your login keychain"
    delete_keychain_items
}

remains() {
    section "Left"
    if ((PURGE)); then
        say "On each iPad and iPhone you enrolled, its profiles stay until you remove them, in Settings › General ›"
        say "VPN & Device Management: one per CA (\"<host label>, SLL CA <n>\") and the device's own"
        say "(\"<host label>, SLL device (<name>)\"). They're useless now: the keys behind them are gone."
    else
        say "On this Mac, kept together: $STATE_DIR, $LOG_DIR, and the keychain items"
        say "(service $KEYCHAIN_SERVICE) the state needs. install.sh picks up where this left off: the same CAs and"
        say "devices, whose profiles go on working."
        say "To remove it for good: uninstall.sh --purge deletes all three; then, on each iPad and iPhone you enrolled,"
        say "remove its profiles in Settings › General › VPN & Device Management: one per CA and the device's own."
    fi
    say "macOS keeps the app's Location permission, if it was ever given, and no script can remove it: turn it off"
    say "in System Settings › Privacy & Security › Location Services (Secure Localhost Loophole). The entry may stay"
    say "listed after the app is gone, and does nothing then."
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
