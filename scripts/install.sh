#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# Secure Localhost Loophole (SLL): build, sign, install and start it (docs/DESIGN.md 11). README.md says what comes
# next. Adapted from smgw's scripts/install.sh (37d8c24), cut down: SLL builds as you, with the normal toolchain, from
# the checkout, and uses sudo only to put the files in place. No root build, bare repository, tree hashing, self-export,
# installed installers or launchers, web manifests, CA or host label (docs/DESIGN.md 15).
#
#   scripts/install.sh [--dry-run] [--yes]
#
# Run it in your own terminal, as yourself. It:
#   checks   macOS 26 on arm64; you, not root or sudo, at this Mac's screen; Swift 6.2 or later on PATH; uncommitted
#            files (a warning, never a refusal); smgw: a refusal while its LaunchAgent is loaded or installed (it has
#            RunAtLoad, so it would come back at the next login and take port 9171), a note if anything else of it is
#            installed; a refusal while anything but SLL's own daemon listens on port 9171; what's installed: nothing,
#            an install of this layout, or one of the old layout (the daemon a bare loophole beside the setup app),
#            with a note on what an upgrade from it replaces and keeps; your state folder and the keychain items its
#            files need (their attributes only, so no dialog): if any is missing, it says what and why, and offers a
#            fresh start (default no; --yes answers no); then it asks, once
#   1. as you   swift build -c release of loophole, from the checkout, with the pinned dependencies
#   2. as you   assembles what gets installed in the checkout's .build/install/: Secure Localhost Loophole.app, whose
#               main executable is loophole (the daemon, the CLI and the setup window), web/ (web/device and web/ui
#               only), the LaunchAgent with your log folder filled in, and installer-uid, your uid (the LaunchAgent
#               loads in every account's session; only yours serves); signs the app ad hoc with the hardened runtime
#               and its one entitlement, Location: the keychain items' ACL and the firewall entry depend on it
#   3. sudo -v; stops the running daemon (launchctl bootout, as you: it's an agent in your GUI session); the fresh
#               start if you chose it, as you: the state folder and the logs, then the keychain items left
#   4. sudo     copies that tree to /usr/local/libexec/secure-local-loophole.new, root:wheel, 755 for folders and
#               executables and 644 otherwise; checks it (root's alone, no symlink, every file there and none of the
#               old layout's, installer-uid naming you), then swaps it in: the old copy, of either layout, is removed
#               only once the new one is whole and checked; an old layout's firewall entry goes just before, while
#               its bare loophole is still there to name it
#   5. sudo     /Library/LaunchAgents/local.secure-local-loophole.plist, root:wheel 644, from the installed copy
#   6. sudo     the application firewall: the app's old entry out, the app in and unblocked; then sudo -k
#   7. as you   your log folder; the installed loophole keys, so the keychain's dialogs after a rebuild (or the
#               upgrade from the old layout) come up here
#   8. as you   launchctl bootstrap gui/<uid>; waits until loophole status answers
#   9. as you   Location, only if macOS hides the Wi-Fi's name: ipconfig getsummary of each interface getiflist lists;
#               when a connected Wi-Fi's SSID is <redacted> or missing, open -W -n launches the app through
#               LaunchServices with location-request (the only way it gets macOS's prompt, and then the name), which
#               writes macOS's answer to a temporary file of yours. Each install signs the app anew, so on such a Mac
#               macOS asks again after every install. A failure here is a warning: the install is done
#
#   --dry-run   print every command, root or not, and run none of them. Only read-only checks run: id, uname, sw_vers,
#               stat, find, swift --version, git status, launchctl print, lsof, security find-generic-password
#               (without -g or -w: an item's attributes, never its data), ipconfig getiflist and getsummary
#   --yes       install without asking; no fresh start
#
# Exit status: 0 installed (or the dry run printed), 1 failed or refused, 2 usage.
#
# For the tests only: SLL_TEST_ROOT=<folder> with --dry-run puts every system path (tools included) under that folder.

set -euo pipefail
shopt -s nullglob

# The app's code-signing identifier, its CFBundleIdentifier (Support/Info.plist): the daemon's too, as its executable.
readonly BUNDLE_IDENTIFIER=local.secure-local-loophole
readonly MIN_MACOS=26
readonly MAX_LISTED=20
STATUS_WAIT_SECONDS=90 # not readonly: the tests shorten it

usage() {
    cat <<'EOF'
usage: scripts/install.sh [--dry-run] [--yes]

  --dry-run   print every command, root or not, and run none of them
  --yes       install without asking
EOF
}

# The helpers both scripts share: output, the commands they print and run, the system paths, the ownership checks, sudo.
SCRIPT_NAME=install.sh
src=${BASH_SOURCE[0]}
[[ $src == */* ]] || src=./$src
HERE=$(cd "${src%/*}" && pwd -P)
unset src
# shellcheck source=lib/common.sh
source "$HERE/lib/common.sh"

parse_args() {
    while (($#)); do
        case $1 in
        --dry-run) DRY_RUN=1 ;;
        --yes) YES=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        *) usage_error "unknown argument: $1" ;;
        esac
        shift
    done
}

# -------------------------------------------------------------------------------------------------------- preflight

check_toolchain() { # sets SWIFT: the swift on PATH, 6.2 or later (swift-tools-version 6.2)
    local sv
    SWIFT=$(command -v swift) || SWIFT=""
    [[ $SWIFT == /* ]] ||
        die "no swift on PATH: install Xcode or the Command Line Tools (xcode-select --install), Swift 6.2 or later"
    sv=$("$SWIFT" --version 2>&1) || die "$SWIFT --version failed: $sv"
    [[ $sv =~ Swift\ version\ ([0-9]+)\.([0-9]+) ]] || die "can't read the Swift version from: $sv"
    if ((BASH_REMATCH[1] < 6 || (BASH_REMATCH[1] == 6 && BASH_REMATCH[2] < 2))); then
        die "$SWIFT is Swift ${BASH_REMATCH[1]}.${BASH_REMATCH[2]}; 6.2 or later is needed (swift-tools-version 6.2)"
    fi
    info "toolchain  $SWIFT, Swift ${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
}

check_uncommitted() { # warns about anything git status lists in the package; never refuses
    local out line n=0
    if ! out=$("$GIT" -C "$PKG" status --porcelain=v1 --untracked-files=all -- . 2>/dev/null); then
        warn "git status failed in $PKG (not a git checkout?): can't tell whether anything is uncommitted"
        return 0
    fi
    if [[ -z $out ]]; then
        info "git        nothing uncommitted"
        return 0
    fi
    warn "the checkout has uncommitted files; they're built and installed as they are on disk:"
    while IFS= read -r line; do
        n=$((n + 1))
        if ((n <= MAX_LISTED)); then printf '      %s\n' "$line" >&2; fi
    done <<<"$out"
    if ((n > MAX_LISTED)); then printf '      … and %d more: git status\n' $((n - MAX_LISTED)) >&2; fi
}

web_files() { # sets WEB_DIRS and WEB_FILES: web/device and web/ui, relative to web/, sorted. Nothing else of web/ (its
    # tests, tools, fixtures, api, node_modules). Plain files and folders only; dotfiles are left out
    local d f left=()
    WEB_DIRS=() WEB_FILES=()
    for d in device ui; do
        [[ -d $PKG/web/$d && ! -L $PKG/web/$d ]] ||
            die "$PKG/web/$d isn't a folder, and the daemon needs it (web/device: the setup pages; web/ui: the admin" \
                "page). Nothing was done."
    done
    while IFS= read -r -d '' f; do
        case /$f in */.*)
            left+=("$f")
            continue
            ;;
        esac
        if [[ -L $PKG/web/$f ]]; then
            die "$PKG/web/$f is a symlink: the web folder takes plain files only; nothing was done"
        elif [[ -d $PKG/web/$f ]]; then
            WEB_DIRS+=("$f")
        elif [[ -f $PKG/web/$f ]]; then
            WEB_FILES+=("$f")
        else
            die "$PKG/web/$f is neither a plain file nor a folder; nothing was done"
        fi
    done < <(cd "$PKG/web" && "$FIND" device ui -print0 | LC_ALL=C /usr/bin/sort -z)
    ((${#WEB_FILES[@]})) || die "$PKG/web/device and web/ui hold no files; nothing was done"
    info "web        ${#WEB_FILES[@]} files from web/device and web/ui"
    if ((${#left[@]})); then info "           left out: ${left[*]}"; fi
}

check_smgw() { # the predecessor: refused while it runs, or while its LaunchAgent is installed; a note if anything else
    # of it is
    local p found=()
    if agent_pid "$SMGW_LABEL"; then
        die "smgw, the predecessor, is running: its LaunchAgent $SMGW_LABEL is loaded, and it holds port $ADMIN_PORT." \
            "Run /usr/local/bin/smgw-uninstall --purge first: it stops smgw, frees the port, and removes its" \
            "LaunchAgent, keychain items and firewall entry. Then, on each device, remove both of its profiles in" \
            "Settings › General › VPN & Device Management. Nothing was done."
    fi
    # Not loaded isn't enough: its plist has RunAtLoad, so smgw starts again at the next login and takes the port first.
    if [[ -e $SMGW_PLIST || -L $SMGW_PLIST ]]; then
        die "smgw, the predecessor, is installed: its LaunchAgent $SMGW_PLIST has RunAtLoad, so smgw starts again at" \
            "your next login and takes port $ADMIN_PORT before SLL can." \
            "Run /usr/local/bin/smgw-uninstall --purge first: it removes that LaunchAgent, and smgw's keychain items" \
            "and firewall entry. If smgw-uninstall is gone, remove the LaunchAgent yourself: sudo rm '$SMGW_PLIST'." \
            "Then, on each device, remove both of its profiles in Settings › General › VPN & Device Management." \
            "Nothing was done."
    fi
    for p in "${SMGW_PATHS[@]}"; do
        if [[ -e $p || -L $p ]]; then found+=("$p"); fi
    done
    if ((${#found[@]} == 0)); then
        info "smgw       not installed"
        return 0
    fi
    SMGW_NOTE=("${found[@]}")
    info "smgw       its LaunchAgent gone, but not all of it: see the note below"
}

smgw_note() {
    section "Before the first install: remove smgw, the predecessor"
    info "Found: ${SMGW_NOTE[*]}"
    info "1. Run /usr/local/bin/smgw-uninstall --purge, if it's there. It removes what's left of smgw, its keychain"
    info "   items and firewall entry among them; this installer and SLL's uninstaller can't, since the names differ."
    info "2. On each iPad and iPhone, remove both of its profiles in Settings › General › VPN & Device Management:"
    info "   its CA can vouch for every private address range, so it shouldn't stay trusted."
    info "Stop here to do that first, or go on: with its LaunchAgent gone, smgw can't start again and take port"
    info "$ADMIN_PORT, and SLL doesn't need the rest of it gone."
}

check_port() { # refuses while anything but SLL's own daemon (the LaunchAgent's pid) listens on 9171. lsof as you sees
    # only your own processes, which is where smgw ran; another user's listener would stop the daemon's bind, and its
    # log says so
    local out line pid="" sll_pid="" others=()
    if agent_pid "$AGENT_LABEL"; then sll_pid=$REPLY; fi
    out=$("$LSOF" -nP "-iTCP:$ADMIN_PORT" -sTCP:LISTEN -Fpc 2>/dev/null) || out=""
    while IFS= read -r line; do
        case $line in
        p*) pid=${line#p} ;;
        c*) if [[ -n $pid && $pid != "$sll_pid" ]]; then others+=("${line#c} (pid $pid)"); fi ;;
        esac
    done <<<"$out"
    if ((${#others[@]})); then
        die "port $ADMIN_PORT, the admin page's, is taken: ${others[*]} listens on it." \
            "If it's smgw, run /usr/local/bin/smgw-uninstall --purge first; otherwise stop it. Nothing was done."
    fi
    if [[ -n $sll_pid ]]; then
        info "port $ADMIN_PORT  SLL's own daemon (pid $sll_pid), stopped before the files are replaced"
    else
        info "port $ADMIN_PORT  free"
    fi
}

check_targets() { # where it goes: root-only all the way up, as the daemon and its setup window check; and what's there
    # now: nothing, an install of this layout (the daemon the app's executable), or one of the old layout (the daemon a
    # bare loophole beside the setup app). Each layout's firewall entry goes by its own path (steps 4 and 6)
    local p
    check_root_chain "$LIBEXEC_PARENT"
    check_root_chain "$AGENTS_DIR"
    for p in "$LIB" "$PLIST"; do
        [[ ! -L $p ]] || die "$p is a symlink: remove it (sudo rm '$p'), then run install.sh again"
    done
    if [[ -e $LIB && ! -d $LIB ]]; then die "$LIB isn't a folder: remove it, then run install.sh again"; fi
    HAD_INSTALL=0 HAD_OLD_LAYOUT=0
    if [[ -e $LOOPHOLE ]]; then HAD_INSTALL=1; fi
    if [[ -e $OLD_LOOPHOLE || -L $OLD_LOOPHOLE ]]; then HAD_OLD_LAYOUT=1; fi
    if ((HAD_OLD_LAYOUT)); then
        info "install    $LIB, upgrading an install of the old layout: see the note below"
    elif ((HAD_INSTALL)); then
        info "install    $LIB, replacing the installed copy"
    else
        info "install    $LIB, a first install"
    fi
}

upgrade_note() { # an install of the old layout: what the upgrade replaces, and what it keeps
    section "Upgrading from the old layout: the daemon moves into the app"
    info "Found: $OLD_LOOPHOLE, the daemon as a bare binary beside the setup app."
    info "From now on the daemon is the app's own executable, so what it's granted (Location) is the app's:"
    info "$LOOPHOLE."
    info "- The old loophole and the old setup app go with the old folder, when the new one is swapped in (step 4);"
    info "  the old loophole's firewall entry goes just before, and the app gets one instead (step 6)."
    info "- The LaunchAgent is replaced by one that runs the app's executable (step 5)."
    info "- The binary's signature is new, so the keychain asks for your login password once per key (the device"
    info "  signer's, each CA's), as after any rebuild (step 7): enter it and choose Always Allow."
    info "- The keychain items, the state folder (CAs, rules, devices) and the devices' profiles stay as they are: no"
    info "  fresh start is needed."
    info "- If macOS hides the Wi-Fi network's name from the daemon, the install asks, at its end, whether Secure"
    info "  Localhost Loophole may use Location (step 9): choose Allow."
}

check_state() { # your state folder and the keys its files need (lib/common.sh): a fresh start is offered when any is
    # missing from the keychain. Only the items' attributes are read, never their data, so the keychain asks nothing
    local a rc missing=() unknown=()
    STATE_MISSING=()
    if [[ ! -e $STATE_DIR && ! -L $STATE_DIR ]]; then
        info "state      none yet: the daemon makes it when it first starts"
        return 0
    fi
    if [[ -L $STATE_DIR || ! -d $STATE_DIR ]]; then
        warn "$STATE_DIR isn't a folder: the daemon will refuse it; uninstall.sh --purge removes it"
        return 0
    fi
    state_needs
    if ((${#NEEDED[@]} == 0)); then
        info "state      $STATE_DIR, nothing in it needs a key yet"
        return 0
    fi
    for a in "${NEEDED[@]}"; do
        rc=0
        keychain_has "$a" || rc=$?
        case $rc in
        0) ;;
        1) missing+=("$a") ;;
        *) unknown+=("$a ($REPLY)") ;;
        esac
    done
    if ((${#unknown[@]})); then
        warn "can't tell whether your login keychain holds ${unknown[*]}: the daemon says, if it can't read one"
    fi
    if ((${#missing[@]} == 0)); then
        info "state      $STATE_DIR, and the keychain items it needs: ${NEEDED[*]}"
        return 0
    fi
    STATE_MISSING=("${missing[@]}")
    info "state      $STATE_DIR, but keychain items it needs are missing: see the note below"
}

state_note() { # the state without its keys: what was found, why it matters, what a fresh start deletes
    local a
    section "Your state needs keys your keychain doesn't have"
    info "Found: $STATE_DIR, whose files need these items of service $KEYCHAIN_SERVICE,"
    info "missing from your login keychain: ${STATE_MISSING[*]}."
    for a in "${STATE_MISSING[@]}"; do
        case $a in
        device-signing)
            info "- device-signing, the device signer's key: no enrolled device can be checked without it, so the"
            info "  daemon refuses to start while devices.json lists any."
            ;;
        ca-*) info "- $a, CA ${a#ca-}'s key: that CA can't be used, so its addresses stay shut." ;;
        esac
    done
    info "The keys lived in this Mac's Secure Enclave: they can't be made again. The likely cause is an uninstall that"
    info "deleted the keys and kept the state, or a reset keychain."
    info "A fresh start deletes the state folder, the logs and any $KEYCHAIN_SERVICE item left, as"
    info "uninstall.sh --purge does, once the daemon has stopped. Then trust your networks and enroll each device"
    info "again; on each device, remove the old profiles. Without it, nothing is deleted, and the daemon says what it"
    info "can't use."
}

preflight() {
    local ver arch w
    if ((DRY_RUN)); then
        say "SLL install, dry run: nothing below runs. Each command is printed after \"+\"; those that start with"
        say "/usr/bin/sudo would run as root, all others as you."
    else
        say "SLL install: each command is printed after \"+\" as it runs; those that start with /usr/bin/sudo run as"
        say "root."
    fi
    show_note "first: whatever sudo had cached for this terminal goes" "$SUDO" -k
    "$SUDO" -k || die "sudo -k failed: nothing was done"
    section "Checks"

    who_am_i 1
    ver=$("$SW_VERS" -productVersion)
    arch=$("$UNAME" -m)
    if ! [[ ${ver%%.*} =~ ^[0-9]+$ ]] || ((${ver%%.*} < MIN_MACOS)); then
        die "macOS $MIN_MACOS or later is needed (Package.swift); this is $ver"
    fi
    [[ $arch == arm64 ]] || die "SLL is built and run on arm64 Macs only; this one is $arch"
    info "macOS      $ver, $arch"
    info "you        $ME (uid $MY_UID), at this Mac's screen; home $USER_HOME"
    check_toolchain

    PKG=$(cd "$HERE/.." && pwd -P)
    for w in Package.swift "Support/$AGENT_LABEL.plist" Support/Info.plist Support/loophole.entitlements; do
        [[ -f $PKG/$w ]] || die "$PKG isn't the secure-local-loophole package (it has no $w)"
    done
    STAGE=$PKG/.build/install
    TREE=$STAGE/secure-local-loophole
    info "checkout   $PKG"
    check_uncommitted
    web_files
    check_smgw
    check_port
    check_targets
    check_state
    if ((${#SMGW_NOTE[@]})); then smgw_note; fi
    if ((HAD_OLD_LAYOUT)); then upgrade_note; fi
    if ((${#STATE_MISSING[@]})); then
        state_note
        say ""
        if ask "Start fresh: delete the state folder, the logs and the keychain items left?"; then PURGE=1; fi
    fi
    say ""
    if ((PURGE)); then
        confirm "Start fresh, then build $PKG and install it into $LIB?"
    else
        confirm "Build $PKG and install it into $LIB?"
    fi
}

# ------------------------------------------------------------------------------------------------------------ steps

step_build() {
    CURRENT_STEP="the build (1)"
    section "1. Build, as you, from the checkout, with the dependencies pinned in Package.resolved"
    info "the first build fetches the dependencies from github.com and takes a few minutes"
    run "$SWIFT" build -c release --package-path "$PKG" --force-resolved-versions --product loophole
    capture BIN "$PKG/.build/release" \
        "$SWIFT" build -c release --package-path "$PKG" --force-resolved-versions --show-bin-path ||
        die "swift build --show-bin-path failed"
    if ((DRY_RUN == 0)); then
        [[ -x $BIN/loophole ]] || die "the build has no loophole in $BIN"
    fi
}

step_assemble() {
    CURRENT_STEP="assembling and signing (2)"
    local app=$TREE/$APP_NAME plist=$TREE/$AGENT_LABEL.plist f dirs=()
    section "2. Assemble what gets installed, as you, in $STAGE; sign the app ad hoc, with the hardened runtime"
    guard "$STAGE"
    run "$RM" -rf "$STAGE"
    for f in "${WEB_DIRS[@]}"; do dirs+=("$TREE/web/$f"); done
    run "$INSTALL" -d -m 755 "$TREE" "$app" "$app/Contents" "$app/Contents/MacOS" "$TREE/web" "${dirs[@]}"
    # The daemon is the app's main executable (Info.plist's CFBundleExecutable), so what it's granted (Location) is the
    # app's; the CLI and the setup window are the same binary.
    run "$INSTALL" -m 755 "$BIN/loophole" "$app/Contents/MacOS/loophole"
    run "$INSTALL" -m 644 "$PKG/Support/Info.plist" "$app/Contents/Info.plist"
    for f in "${WEB_FILES[@]}"; do run "$INSTALL" -m 644 "$PKG/web/$f" "$TREE/web/$f"; done
    # One signature, the bundle's: it seals Info.plist and names the one entitlement, Location, which Core Location
    # needs under the hardened runtime. The app holds no nested code (one binary, no frameworks or helpers), so
    # nothing inside it is signed first.
    run "$CODESIGN" --force --sign - --options runtime --entitlements "$PKG/Support/loophole.entitlements" \
        --identifier "$BUNDLE_IDENTIFIER" "$app"
    run "$CODESIGN" --verify --strict --verbose=2 "$app"
    # The LaunchAgent, with your log folder filled in, in the tree: root installs it from its root-owned copy (step 5),
    # never from a file you own.
    run "$INSTALL" -m 644 "$PKG/Support/$AGENT_LABEL.plist" "$plist"
    run "$PLUTIL" -replace StandardOutPath -string "$LOG_DIR/launchd.log" "$plist"
    run "$PLUTIL" -replace StandardErrorPath -string "$LOG_DIR/launchd.log" "$plist"
    run "$PLUTIL" -lint "$plist"
    # Whose install it is: the LaunchAgent loads in every account's session, and only yours serves (docs/DESIGN.md 11).
    write_line "$MY_UID" "$TREE/${INSTALLER_UID##*/}"
}

step_stop() {
    CURRENT_STEP="stopping the running daemon (3)"
    local title="3. sudo, for the root steps; then stop the running daemon (as you: an agent in your GUI session)"
    if ((${#STATE_MISSING[@]})); then title+="; the fresh start, if you chose it"; fi
    section "$title"
    ask_sudo || die "sudo refused: nothing was installed, and the daemon runs on if it did"
    if agent_pid "$AGENT_LABEL"; then
        run "$LAUNCHCTL" bootout "gui/$MY_UID/$AGENT_LABEL"
    else
        info "not loaded: nothing to stop"
    fi
    # With the daemon stopped, so nothing writes the state back: the state and the logs, then the keychain items.
    if ((PURGE)); then
        info "the fresh start, as you: the state folder and the logs, then the keychain items left"
        purge_user_data
    elif ((DRY_RUN && !YES && ${#STATE_MISSING[@]})); then
        info "only if you chose the fresh start above, as you: the state folder and the logs, then the keychain items"
        purge_user_data
    fi
}

step_install() {
    CURRENT_STEP="installing (4)"
    local d
    section "4. Install into $LIB, root:wheel, 755 for folders and executables, 644 otherwise"
    for d in "${LIBEXEC_PARENT%/*}" "$LIBEXEC_PARENT"; do
        if [[ ! -e $d ]]; then run "$SUDO" "$INSTALL" -d -o root -g wheel -m 755 "$d"; fi
    done
    info "a new folder beside the old one, then swapped in: the old copy goes only once the new one is whole"
    guard "$LIB.new"
    run "$SUDO" "$RM" -rf "$LIB.new"
    run "$SUDO" "$CP" -R "$TREE" "$LIB.new"
    run "$SUDO" "$CHOWN" -R root:wheel "$LIB.new"
    run "$SUDO" "$CHMOD" -R u=rwX,go=rX "$LIB.new"
    # Checked before the swap, so a failure leaves the old install as it was.
    if ((DRY_RUN)); then
        info "(a real run checks $LIB.new here, before the old copy goes: root-owned, closed to others, no symlink," \
            "every file there and none of the old layout's)"
    else
        verify_new_tree "$LIB.new"
        info "$LIB.new: root-owned, closed to others, no symlink, every file there and none of the old layout's"
    fi
    guard "$LIB"
    if ((HAD_OLD_LAYOUT)); then
        info "the old layout goes with the old folder: its bare loophole, and the setup app with its loophole-setup"
        # Its firewall entry first, while the bare loophole is still there: socketfilterfw finds an entry by the file at
        # its path. If this fails, the entry is left naming a file that's gone, and does nothing.
        try "$SUDO" "$SOCKETFILTERFW" --remove "$OLD_LOOPHOLE"
    fi
    run "$SUDO" "$RM" -rf "$LIB"
    run "$SUDO" "$MV" "$LIB.new" "$LIB"
    run "$CODESIGN" --verify --strict --verbose=2 "$APP"
}

verify_new_tree() { # DIR: the copy, before it's swapped in. What the daemon checks when it starts, and its setup window
    # before it asks for Touch ID (SLLSetup's TrustedPath): DIR a folder, nothing in it anyone else's or writable by
    # others, no symlink (cp -R copies a symlink you staged as a symlink: refused here, so root never reads through it),
    # every file there, as the kind it should be, and the uid file naming you, as loophole serve reads it. And none of
    # the old layout's files: a bare loophole beside the app, or a second executable in it (its loophole-setup). The
    # signature isn't looked at here: codesign --verify checks it after the swap. The folders above it were checked
    # before the build (check_targets)
    local dir=$1 app=$1/$APP_NAME bad uid_file
    uid_file=$1/${INSTALLER_UID##*/}
    [[ -d $dir && ! -L $dir ]] || die "$dir isn't a folder after the copy; the installed copy stays as it was"
    bad=$(tree_violation "$dir")
    [[ -z $bad ]] || die "$bad isn't root-owned and closed to others after the copy; the installed copy stays as it was"
    bad=$("$FIND" "$dir" -type l -print -quit)
    [[ -z $bad ]] || die "$bad is a symlink: nothing in $LIB may point elsewhere; the installed copy stays as it was"
    check_root_only "$dir" dir
    check_root_only "$app" dir
    check_root_only "$app/Contents" dir
    check_root_only "$app/Contents/MacOS" dir
    check_root_only "$app/Contents/MacOS/loophole" file
    check_root_only "$app/Contents/Info.plist" file
    check_root_only "$dir/web" dir
    check_root_only "$dir/$AGENT_LABEL.plist" file
    check_root_only "$uid_file" file
    if [[ -e $dir/loophole || -L $dir/loophole ]]; then
        die "$dir/loophole is there: a bare daemon beside the app is the old layout's, and the daemon is the app's" \
            "executable now; the installed copy stays as it was"
    fi
    bad=$("$FIND" "$app/Contents/MacOS" -mindepth 1 -maxdepth 1 ! -name loophole -print -quit)
    [[ -z $bad ]] || die "$bad is there: the app's only executable is loophole (the old layout's setup app had" \
        "loophole-setup); the installed copy stays as it was"
    if [[ $(<"$uid_file") != "$MY_UID" || $("$STAT" -f %z "$uid_file") != $((${#MY_UID} + 1)) ]]; then
        die "$uid_file doesn't hold your uid ($MY_UID) and a newline: loophole serve would serve no one;" \
            "the installed copy stays as it was"
    fi
}

step_agent() {
    CURRENT_STEP="the LaunchAgent (5)"
    local from=$LIB/$AGENT_LABEL.plist
    section "5. The LaunchAgent, root:wheel 644, from the installed copy"
    # From the root-owned tree, checked in step 4: no file you own, and nothing a symlink points at, is read as root.
    if ((DRY_RUN)); then
        info "(a real run checks here that $from is a plain file, not a symlink)"
    elif [[ ! -f $from || -L $from ]]; then
        die "$from isn't a plain file: the LaunchAgent is installed only from the installed copy"
    fi
    if [[ ! -e $AGENTS_DIR ]]; then run "$SUDO" "$INSTALL" -d -o root -g wheel -m 755 "$AGENTS_DIR"; fi
    run "$SUDO" "$INSTALL" -o root -g wheel -m 644 "$from" "$PLIST"
}

step_firewall() {
    CURRENT_STEP="the firewall (6)"
    section "6. The application firewall: the app allowed, so the daemon's first listen raises no prompt; then sudo -k"
    if ((HAD_INSTALL)); then
        # The entry remembers the old build's signature: it goes before the new one is added. An old layout's entry,
        # its bare loophole's, went at the swap (step 4).
        try "$SUDO" "$SOCKETFILTERFW" --remove "$APP"
    fi
    run "$SUDO" "$SOCKETFILTERFW" --add "$APP"
    run "$SUDO" "$SOCKETFILTERFW" --unblockapp "$APP"
    forget_sudo
}

step_keys() {
    CURRENT_STEP="the keys (7)"
    local rc=0
    section "7. Your log folder, and the keys read once, as you"
    run "$MKDIR" -p -m 700 "$LOG_DIR"
    if ((HAD_OLD_LAYOUT)); then
        info "After this upgrade from the old layout, as after any rebuild, the daemon's signature is new, so the"
        info "keychain asks for your login password once per key (the device signer's, each CA's): enter it and choose"
        info "Always Allow."
    else
        info "A new build has a new signature, so the keychain asks for your login password once per key (the device"
        info "signer's, each CA's): enter it and choose Always Allow. A first install has no keys yet, so nothing to ask."
    fi
    show "$LOOPHOLE" keys
    if ((DRY_RUN == 0)); then
        "$LOOPHOLE" keys || rc=$?
        if ((rc != 0)); then
            warn "loophole keys failed (exit $rc, above): the daemon will ask for those keys again"
            FAILED=1
        fi
    fi
}

bootstrap() {
    local target="gui/$MY_UID" i rc=0
    show "$LAUNCHCTL" bootstrap "$target" "$PLIST"
    if ((DRY_RUN)); then return 0; fi
    # Right after a bootout, launchd can refuse for a moment (Input/output error).
    for i in 1 2 3 4 5; do
        rc=0
        "$LAUNCHCTL" bootstrap "$target" "$PLIST" || rc=$?
        if ((rc == 0)); then return 0; fi
        if ((i < 5)); then "$SLEEP" 1; fi
    done
    die "launchctl bootstrap failed (exit $rc)." \
        "If System Settings › General › Login Items & Extensions shows Secure Localhost Loophole (or loophole)" \
        "turned off, turn it on, then run install.sh again. launchctl print gui/$MY_UID/$AGENT_LABEL says more."
}

wait_for_status() {
    local out="" line deadline
    show_note "every 2 s until it answers, up to $STATUS_WAIT_SECONDS s" "$LOOPHOLE" status
    if ((DRY_RUN)); then return 0; fi
    deadline=$((SECONDS + STATUS_WAIT_SECONDS))
    while :; do
        if out=$("$LOOPHOLE" status 2>&1); then
            while IFS= read -r line; do info "$line"; done <<<"$out"
            return 0
        fi
        ((SECONDS < deadline)) || break
        "$SLEEP" 2
    done
    die "loophole status didn't answer within $STATUS_WAIT_SECONDS s. It said:" "$out" \
        "Look at $LOG_DIR/loophole.log and launchd.log, and launchctl print gui/$MY_UID/$AGENT_LABEL."
}

step_start() {
    CURRENT_STEP="starting (8)"
    section "8. Start the LaunchAgent in your GUI session, and wait until it answers"
    run "$LAUNCHCTL" enable "gui/$MY_UID/$AGENT_LABEL"
    bootstrap
    wait_for_status
}

# The Wi-Fi's name and Location (docs/DESIGN.md 4). Some macOS releases hide the SSID, from ipconfig and every other
# tool, unless the app may use Location, and a rule can't trust a Wi-Fi without its name. Only the app launched through
# LaunchServices gets macOS's prompt, and then the name: not a command in a terminal, nor the same executable started by
# another process (launchd's agent among them). Each install signs the app anew, ad hoc, and a grant given to the old
# signature doesn't carry over to the new one. So the install asks, at its end, whenever the name is hidden.

wifi_names() { # sets WIFI_SHOWN, WIFI_HIDDEN and WIFI_UNREAD: the connected Wi-Fi interfaces (InterfaceType WiFi and
    # LinkStatusActive TRUE at ipconfig getsummary's top level, two spaces in) whose name ipconfig shows, those whose
    # name it hides (<redacted>, or no SSID line), and the interfaces it couldn't summarize. The name itself is never
    # kept. Read-only, so a dry run asks it too. Fails if ipconfig getiflist does, REPLY saying how
    local out list=() i line type link named
    WIFI_SHOWN=() WIFI_HIDDEN=() WIFI_UNREAD=()
    REPLY=""
    if ! out=$("$IPCONFIG" getiflist 2>&1); then
        REPLY="ipconfig getiflist failed${out:+: ${out%%$'\n'*}}"
        return 1
    fi
    read -r -a list <<<"${out//$'\n'/ }"
    if ((${#list[@]} == 0)); then return 0; fi
    for i in "${list[@]}"; do
        if ! out=$("$IPCONFIG" getsummary "$i" 2>/dev/null); then
            WIFI_UNREAD+=("$i")
            continue
        fi
        type="" link="" named=0
        while IFS= read -r line; do
            case $line in
            "  InterfaceType : "*) type=${line#"  InterfaceType : "} ;;
            "  LinkStatusActive : "*) link=${line#"  LinkStatusActive : "} ;;
            "  SSID : "*) if [[ -n ${line#"  SSID : "} && ${line#"  SSID : "} != "<redacted>" ]]; then named=1; fi ;;
            esac
        done <<<"$out"
        if [[ $type != WiFi || $link != TRUE ]]; then continue; fi
        if ((named)); then WIFI_SHOWN+=("$i"); else WIFI_HIDDEN+=("$i"); fi
    done
}

step_location() {
    CURRENT_STEP="Location (9)"
    section "9. Location, only if macOS hides the Wi-Fi's name, as you"
    if ! wifi_names; then
        warn "$REPLY: can't tell whether macOS hides the Wi-Fi's name, so Location isn't asked for. If the admin page" \
            "says it does, its Ask for Location asks."
        LOCATION_SUMMARY="not asked: ipconfig couldn't say whether macOS hides the Wi-Fi's name (above)"
    elif ((${#WIFI_HIDDEN[@]})); then
        ask_location
    elif ((${#WIFI_UNREAD[@]})); then
        warn "ipconfig getsummary failed for ${WIFI_UNREAD[*]}: can't tell whether macOS hides the Wi-Fi's name" \
            "there, so Location isn't asked for. If the admin page says it does, its Ask for Location asks."
        LOCATION_SUMMARY="not asked: ipconfig couldn't say whether macOS hides the Wi-Fi's name (above)"
    elif ((${#WIFI_SHOWN[@]})); then
        info "macOS shows the Wi-Fi's name (${WIFI_SHOWN[*]}), so Location isn't needed: nothing to ask"
        LOCATION_SUMMARY="not needed: macOS shows the Wi-Fi's name"
    else
        info "no Wi-Fi connected, so no name to read now: nothing to ask. If macOS hides one later, the admin page"
        info "offers Ask for Location."
        LOCATION_SUMMARY="not asked: no Wi-Fi is connected"
    fi
}

ask_location() { # macOS's prompt, from the app: open -W -n waits until loophole location-request exits, then the
    # answer it wrote is read. The file is a temporary one of yours, never in the checkout: under ~/Documents or
    # ~/Desktop, the app writing there would raise a folder-access prompt of its own. Removed once read, and at exit
    local dir=${TMPDIR:-/tmp} report rc=0
    dir=${dir%/}
    if [[ $dir != /* || ! -d $dir ]]; then dir=/tmp; fi
    case $dir/ in "${PKG:-/nonexistent}"/*) dir=/tmp ;; esac
    info "macOS hides the Wi-Fi's name (${WIFI_HIDDEN[*]}) from every app that may not use Location, and SLL needs it"
    info "to tell a trusted Wi-Fi from another. So macOS asks now, on this screen, whether Secure Localhost Loophole"
    info "may use Location: choose Allow. SLL reads only the Wi-Fi's name and security, never where the Mac is. This"
    info "waits up to 2 minutes for your answer. Every install gives the app a new signature, so on a Mac that hides"
    info "the name, macOS asks again after each one."
    if ((DRY_RUN)); then
        report=$dir/sll-location.XXXXXX
    elif ! report=$("$MKTEMP" "$dir/sll-location.XXXXXX"); then
        warn "mktemp failed in $dir, so Location wasn't asked for: the admin page's Ask for Location asks"
        FAILED=1
        LOCATION_SUMMARY="not asked: no temporary file for the answer (above)"
        return 0
    else
        LOCATION_REPORT=$report
    fi
    show_note "waits until it exits, up to 2 minutes; the answer comes back in that temporary file, removed after" \
        "$OPEN" -W -n "$APP" --args location-request --out "$report"
    if ((DRY_RUN)); then
        LOCATION_SUMMARY="a real run asks (step 9), since macOS hides the Wi-Fi's name"
        return 0
    fi
    "$OPEN" -W -n "$APP" --args location-request --out "$report" || rc=$?
    if ((rc == 0)); then
        location_outcome "$report"
    else
        warn "open failed (exit $rc, above), so macOS didn't ask: the admin page's Ask for Location asks, on the" \
            "Wi-Fi's row in Networks"
        FAILED=1
        LOCATION_SUMMARY="not asked: open failed (above)"
    fi
    forget_report
}

location_outcome() { # REPORT: what location-request wrote, one line of JSON (format sll/location-request/1): status
    # and ssid_readable, never the name. Says what macOS answered, and sets LOCATION_SUMMARY. plutil reads JSON
    local format="" status="" readable="" why="its answer was unreadable"
    if [[ ! -s $1 ]]; then
        why="location-request wrote no answer"
    else
        format=$("$PLUTIL" -extract format raw -o - "$1" 2>/dev/null) || format=""
        if [[ $format == sll/location-request/1 ]]; then
            status=$("$PLUTIL" -extract status raw -o - "$1" 2>/dev/null) || status=""
            readable=$("$PLUTIL" -extract ssid_readable raw -o - "$1" 2>/dev/null) || readable=""
        fi
    fi
    case $status in
    authorized)
        if [[ $readable == true ]]; then
            info "Location: allowed, and the daemon reads the Wi-Fi's name."
            LOCATION_SUMMARY="allowed, and the daemon reads the Wi-Fi's name"
        else
            info "Location: allowed, but the Wi-Fi's name still isn't readable here: the admin page says more."
            LOCATION_SUMMARY="allowed, but the Wi-Fi's name still isn't readable (the admin page says more)"
        fi
        ;;
    denied)
        info "Location: denied, and macOS won't ask again. To allow it, turn it on in System Settings › Privacy &"
        info "Security › Location Services (Secure Localhost Loophole). Until then, no rule trusts a Wi-Fi whose name"
        info "macOS hides."
        LOCATION_SUMMARY="denied: turn it on in System Settings › Privacy & Security › Location Services"
        ;;
    off)
        info "Location Services are off for the whole Mac. Turn them on in System Settings › Privacy & Security ›"
        info "Location Services, then run install.sh again, or use Ask for Location on the admin page."
        LOCATION_SUMMARY="Location Services are off for the whole Mac (above)"
        ;;
    restricted)
        info "Location: restricted by a configuration profile or parental controls, so it can't be allowed here."
        LOCATION_SUMMARY="restricted by a configuration profile or parental controls"
        ;;
    not_determined)
        info "Location: no answer within 2 minutes. Ask for Location on the admin page asks again."
        LOCATION_SUMMARY="no answer: Ask for Location on the admin page asks again"
        ;;
    *) # unknown, or no report, or one this install can't read
        if [[ $status == unknown ]]; then why="Core Location gave location-request no answer"; fi
        warn "macOS didn't say whether Secure Localhost Loophole may use Location ($why). If the admin page says" \
            "macOS hides the Wi-Fi's name, its Ask for Location asks again; or run install.sh again."
        FAILED=1
        LOCATION_SUMMARY="macOS didn't say (above)"
        ;;
    esac
}

forget_report() { # the file location-request answered in, if any: removed once read, and at exit
    if [[ -z ${LOCATION_REPORT:-} ]]; then return 0; fi
    "$RM" -f "$LOCATION_REPORT" || warn "couldn't remove $LOCATION_REPORT: remove it yourself"
    LOCATION_REPORT=""
}

step_done() {
    CURRENT_STEP=""
    section "Done"
    if ((FAILED)); then warn "a step failed and the install carried on: see the warnings above"; fi
    if ((DRY_RUN)); then
        say "That was the plan; nothing ran. Without --dry-run, loophole would end up running from $LIB."
    else
        say "loophole is running from $LIB, as a LaunchAgent in your session."
    fi
    say "Location: the install asks for it at its end, only when macOS hides the Wi-Fi's name. This time:"
    say "  ${LOCATION_SUMMARY:-not asked}."
    say "Next:"
    say "  1. Open http://localhost:$ADMIN_PORT/ on this Mac."
    say "  2. Trust a network: connect everything you'll use there first (Wi-Fi and Ethernet, say). Nothing opens"
    say "     until a network is trusted."
    say "  3. Add a device: Touch ID, then scan the QR code with the iPad's or iPhone's camera (README.md, Enrolling"
    say "     a device)."
    say "  4. Expose the services you want; each is simply on or off."
    quote_word "$LOOPHOLE"
    say "Check on it with loophole status. loophole is the app's executable, a path with spaces, so type it quoted:"
    say "  $REPLY status"
    say "or add this line to your shell's startup file (~/.zshrc, say), and type just loophole:"
    say "  alias loophole='\"$LOOPHOLE\"'"
}

main() {
    DRY_RUN=0 YES=0 FAILED=0 SUDO_ASKED=0 HAD_INSTALL=0 HAD_OLD_LAYOUT=0 PURGE=0 CURRENT_STEP="" REPLY=""
    LOCATION_REPORT="" LOCATION_SUMMARY=""
    SMGW_NOTE=() STATE_MISSING=() NEEDED=() WIFI_SHOWN=() WIFI_HIDDEN=() WIFI_UNREAD=()
    parse_args "$@"
    choose_root
    trap on_exit EXIT
    preflight
    step_build
    step_assemble
    step_stop
    step_install
    step_agent
    step_firewall
    step_keys
    step_start
    step_location
    step_done
}

on_exit() {
    local rc=$?
    forget_report
    if ((SUDO_ASKED)); then forget_sudo; fi
    if ((rc != 0 && rc != 2)) && [[ -n $CURRENT_STEP ]]; then
        printf '\ninstall.sh: stopped in %s; nothing after it ran. Fix the cause, then run install.sh again.\n' \
            "$CURRENT_STEP" >&2
    fi
}

# Sourced by the tests for its functions; run, it installs. Every function is read before main starts, and exit is on
# main's line, so nothing written to this file while it runs is ever read.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; exit; fi
