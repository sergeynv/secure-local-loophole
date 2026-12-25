#!/bin/bash
# Secure Localhost Loophole (SLL): what install.sh and uninstall.sh share (docs/DESIGN.md 11). Sourced, never run: each
# script sets SCRIPT_NAME first, and defines usage and its own steps. Adapted from smgw's scripts/lib/install-common.sh
# (37d8c24): its output, the commands as they're shown and run, the system paths with the tests' fake root, the
# ownership checks and sudo. Its git hardening, root build, web manifests and installed installers are gone
# (docs/DESIGN.md 15): they guarded the build against the user's own processes.
#
#   output      say, info, section, warn, die, usage_error, confirm
#   running     show, show_note, run, try, capture: each prints the command, then runs it unless a dry run
#   paths       choose_root (SLL_TEST_ROOT, for the tests' dry runs only), the system paths, and yours from the
#               password database (who_am_i), never from $HOME
#   ownership   check_root_only, check_root_chain, tree_violation, guard
#   launchd     agent_pid: whether a LaunchAgent is loaded in your GUI session, and its pid
#   sudo        forget_sudo (sudo -k), ask_sudo (sudo -v, once, before the root steps)

# shellcheck disable=SC2034 # the scripts' settings, read by the functions below and by the scripts
readonly ALNUM=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789
# The names the Swift code compiles in (SLLSetup's InstallPaths, SLLDaemon's DaemonIdentity): the tests check they agree.
readonly AGENT_LABEL=local.secure-local-loophole
readonly KEYCHAIN_SERVICE=local.secure-local-loophole
readonly APP_NAME="Secure Localhost Loophole.app"
readonly ADMIN_PORT=9171
# The predecessor's (smgw's) LaunchAgent, which held port 9171.
readonly SMGW_LABEL=local.secure-mac-gateway

# ------------------------------------------------------------------------------------------------------------ output

say() { printf '%s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
section() { printf '\n== %s\n' "$*"; }
warn() { printf '%s: warning: %s\n' "$SCRIPT_NAME" "$*" >&2; }

die() { # LINE...: the first line is the error, the others its detail
    printf '%s: %s\n' "$SCRIPT_NAME" "$1" >&2
    shift
    local line
    for line in "$@"; do printf '   %s\n' "$line" >&2; done
    exit 1
}

usage_error() {
    printf '%s: %s\n' "$SCRIPT_NAME" "$*" >&2
    usage >&2
    exit 2
}

quote_word() { # WORD: sets REPLY to WORD as a shell would need it typed
    local escaped="'\\''"
    case $1 in
    '') REPLY="''" ;;
    *[!${ALNUM}_./:=@%+,-]*) REPLY="'${1//\'/$escaped}'" ;;
    *) REPLY=$1 ;;
    esac
}

fmt() { # WORD...: sets REPLY to the command line
    local out="" w
    for w in "$@"; do
        quote_word "$w"
        out="${out:+$out }$REPLY"
    done
    REPLY=$out
}

show() {
    fmt "$@"
    printf '+ %s\n' "$REPLY"
}

show_note() { # NOTE CMD...
    local note=$1
    shift
    fmt "$@"
    printf '+ %s   # %s\n' "$REPLY" "$note"
}

confirm() { # QUESTION: asks it, unless --yes or a dry run; anything but yes stops the script, having done nothing
    local answer
    if ((YES)); then
        info "--yes: not asking \"$1\""
    elif ((DRY_RUN)); then
        info "(a real run asks here: \"$1 [y/N]\"; --yes doesn't)"
    else
        [[ -t 0 ]] || die "no terminal to ask: run it in your own terminal, or pass --yes"
        read -r -p "$1 [y/N] " answer
        case $answer in
        y | Y | yes | Yes) ;;
        *) die "nothing done" ;;
        esac
    fi
}

# ----------------------------------------------------------------------------------------------------------- running

run() { # CMD...: print it, then run it (unless a dry run); a failure stops the script
    show "$@"
    if ((DRY_RUN)); then return 0; fi
    local rc=0
    "$@" || rc=$?
    if ((rc != 0)); then
        fmt "$@"
        die "this failed (exit $rc): $REPLY"
    fi
}

try() { # CMD...: like run, but a failure is only a warning, and sets FAILED
    show "$@"
    if ((DRY_RUN)); then return 0; fi
    local rc=0
    "$@" || rc=$?
    if ((rc != 0)); then
        warn "that failed (exit $rc); carrying on"
        FAILED=1
    fi
    return 0
}

capture() { # NAME PLACEHOLDER CMD...: print CMD, put its stdout in NAME (PLACEHOLDER in a dry run); CMD's status
    local _name=$1 _placeholder=$2 _out _rc=0
    shift 2
    show "$@"
    if ((DRY_RUN)); then
        printf -v "$_name" '%s' "$_placeholder"
        return 0
    fi
    _out=$("$@") || _rc=$?
    printf -v "$_name" '%s' "$_out"
    return "$_rc"
}

# ------------------------------------------------------------------------------------------------------------- paths

set_paths() { # [ROOT]: every system path; ROOT is only ever set by the tests' dry runs
    R=${1:-}
    SUDO=$R/usr/bin/sudo
    INSTALL=$R/usr/bin/install
    CP=$R/bin/cp
    RM=$R/bin/rm
    MV=$R/bin/mv
    MKDIR=$R/bin/mkdir
    CHMOD=$R/bin/chmod
    CHOWN=$R/usr/sbin/chown
    STAT=$R/usr/bin/stat
    FIND=$R/usr/bin/find
    ID=$R/usr/bin/id
    UNAME=$R/usr/bin/uname
    SW_VERS=$R/usr/bin/sw_vers
    PLUTIL=$R/usr/bin/plutil
    CODESIGN=$R/usr/bin/codesign
    GIT=$R/usr/bin/git
    LSOF=$R/usr/sbin/lsof
    SECURITY=$R/usr/bin/security
    SLEEP=$R/bin/sleep
    LAUNCHCTL=$R/bin/launchctl
    SOCKETFILTERFW=$R/usr/libexec/ApplicationFirewall/socketfilterfw
    CONSOLE=$R/dev/console
    # Installed, root-owned (SLLSetup's InstallPaths).
    LIBEXEC_PARENT=$R/usr/local/libexec
    LIB=$LIBEXEC_PARENT/secure-local-loophole
    LOOPHOLE=$LIB/loophole
    APP=$LIB/$APP_NAME
    AGENTS_DIR=$R/Library/LaunchAgents
    PLIST=$AGENTS_DIR/$AGENT_LABEL.plist
    # smgw's, if it's installed: its LaunchAgent (RunAtLoad), its folder, its uninstaller.
    SMGW_PLIST=$AGENTS_DIR/$SMGW_LABEL.plist
    SMGW_PATHS=("$SMGW_PLIST" "$LIBEXEC_PARENT/secure-mac-gateway" "$R/usr/local/bin/smgw-uninstall")
}

choose_root() {
    local root=""
    if [[ -n ${SLL_TEST_ROOT:-} ]]; then
        if ((DRY_RUN == 0)); then
            die "SLL_TEST_ROOT is set: it is for the tests, with --dry-run only. Unset it to run $SCRIPT_NAME."
        fi
        [[ $SLL_TEST_ROOT == /* && -d $SLL_TEST_ROOT ]] || die "SLL_TEST_ROOT must be an absolute path to a folder"
        root=${SLL_TEST_ROOT%/}
    fi
    set_paths "$root"
    # Who counts as root for the ownership checks: the tests' fake root belongs to whoever runs them.
    if [[ -n $root ]]; then ROOT_UID=$("$ID" -u); else ROOT_UID=0; fi
}

who_am_i() { # STRICT (1 or 0): sets ME, MY_UID, USER_HOME and your folders; refuses root and sudo. Not at the Mac's
    # screen: refused if STRICT, else a warning
    local entry dir console
    MY_UID=$("$ID" -u)
    if [[ $MY_UID == 0 || -n ${SUDO_USER:-} ]]; then
        die "run $SCRIPT_NAME as yourself, not as root or with sudo: it runs sudo itself, for the root-owned files" \
            "only, and the build, the keychain and the LaunchAgent are yours."
    fi
    [[ $("$UNAME" -s) == Darwin ]] || die "this is for macOS only"
    ME=$("$ID" -un)
    # Your home from the password database, as the daemon finds it (SLLCore's StatePaths), not $HOME, which whoever
    # started this script could have pointed anywhere.
    entry=$("$ID" -P) || die "id -P failed: can't find your home folder in the password database"
    # name:password:uid:gid:class:change:expire:gecos:home:shell
    IFS=: read -r _ _ _ _ _ _ _ _ dir _ <<<"$entry"
    [[ $dir == /* && -d $dir ]] || die "the password database gives no home folder for $ME (it says \"$dir\")"
    USER_HOME=$dir
    STATE_DIR=$USER_HOME/Library/Application\ Support/secure-local-loophole
    LOG_DIR=$USER_HOME/Library/Logs/secure-local-loophole
    KEYCHAIN=$USER_HOME/Library/Keychains/login.keychain-db
    console=$("$STAT" -f %Su "$CONSOLE" 2>/dev/null) || console="?"
    if [[ $console != "$ME" ]]; then
        if ((${1:-1})); then
            die "you ($ME) aren't the user at this Mac's screen ($console): Touch ID, the keychain and the LaunchAgent" \
                "need your own login session"
        fi
        warn "you ($ME) aren't the user at this Mac's screen ($console): the LaunchAgent and the keychain items may" \
            "be out of reach"
    fi
}

# --------------------------------------------------------------------------------------------------- ownership checks

check_root_only() { # PATH dir|file: owned by root, not a symlink, writable by nobody else (as SLLSetup's TrustedPath)
    local p=$1 want=$2 facts uid mode type
    facts=$("$STAT" -f '%u|%Lp|%HT' "$p") || die "can't stat $p"
    IFS='|' read -r uid mode type <<<"$facts"
    case $want in
    dir) [[ $type == Directory ]] || die "$p isn't a folder (it's a $type)" ;;
    file) [[ $type == "Regular File" ]] || die "$p isn't a plain file (it's a $type)" ;;
    esac
    [[ $uid == "$ROOT_UID" ]] ||
        die "$p isn't owned by root (uid $uid), and the daemon trusts only root-owned folders above its files" \
            "fix it with: sudo chown root:wheel '$p'"
    if (((8#$mode & 8#022) != 0)); then
        die "$p is writable by its group or by others (mode $mode)" "fix it with: sudo chmod go-w '$p'"
    fi
}

check_root_chain() { # PATH: PATH and every folder above it that exists must be root-only
    local p=$1
    while :; do
        if [[ -e $p || -L $p ]]; then check_root_only "$p" dir; fi
        if [[ $p == / || $p == "$R" ]]; then return 0; fi
        p=${p%/*}
        [[ -n $p ]] || p=/
    done
}

tree_violation() { # DIR: prints the first file in DIR that isn't root's, or that others can write; symlinks by owner
    "$FIND" "$1" \( -type l ! -user "$ROOT_UID" \) \
        -o \( ! -type l \( ! -user "$ROOT_UID" -o -perm -0020 -o -perm -0002 \) \) -print -quit 2>/dev/null || true
}

guard() { # PATH: refuses to remove or replace anything but SLL's own files and folders
    case $1 in
    "$LIB" | "$LIB.new" | "$PLIST" | "$STATE_DIR" | "$LOG_DIR") ;;
    "${STAGE:-/nonexistent}") ;;
    *) die "internal error: refusing to remove $1" ;;
    esac
}

# ----------------------------------------------------------------------------------------------------------- launchd

agent_pid() { # LABEL: succeeds if the LaunchAgent LABEL is loaded in your GUI session; sets REPLY to its pid, or empty
    # when it isn't running. launchctl print is read-only, so a dry run asks it too.
    local out line pid='^[[:space:]]*pid = ([0-9]+)$'
    REPLY=""
    out=$("$LAUNCHCTL" print "gui/$MY_UID/$1" 2>/dev/null) || return 1
    while IFS= read -r line; do
        if [[ $line =~ $pid ]]; then
            REPLY=${BASH_REMATCH[1]}
            return 0
        fi
    done <<<"$out"
    return 0
}

# ------------------------------------------------------------------------------------------------------------- sudo

forget_sudo() { # sudo -k: what sudo cached for this terminal goes. Runs for real, dry run or not
    show "$SUDO" -k
    "$SUDO" -k || warn "sudo -k failed: run sudo -k yourself"
    SUDO_ASKED=0
}

ask_sudo() { # sudo -v, once, before the first root step
    SUDO_ASKED=1
    show "$SUDO" -v
    if ((DRY_RUN == 0)); then "$SUDO" -v || return 1; fi
    return 0
}
