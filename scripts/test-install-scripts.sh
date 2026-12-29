#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# The tests of install.sh and uninstall.sh (docs/PLAN.md step 10), which run anywhere. Adapted from smgw's
# scripts/test-install-scripts.sh (37d8c24). Only dry runs, each in a world of its own: a fake home, a throwaway git
# checkout of the package, and a fake root (SLL_TEST_ROOT) whose system tools are stubs that record any call and fail
# (sudo -k alone succeeds, recorded). Nothing real runs: no sudo, launchctl bootstrap or bootout, socketfilterfw,
# codesign, security, swift build, open or loophole, and nothing touches the keychain, /usr/local or /Library. The
# read-only probes a dry run makes are stubs that answer from the world's files (launchctl print, lsof, sw_vers, uname,
# swift --version, security find-generic-password without -g or -w, ipconfig getiflist and getsummary), logged apart,
# or the real tools behind wrappers (git, stat, find, id; id -P names the fake home).
# A few functions also run as on a real install, sourced, against stubs in the fake root: the keychain loop, the
# status wait, launchctl bootstrap's retries, the check of the installed tree, step 9's Location request and its answer.
#
#   scripts/test-install-scripts.sh     one line per check; exit 1 if any fails
#
# Then the plist templates and the entitlements, the names the Swift code compiles in, bash -n, and shellcheck if it's
# installed.

set -euo pipefail
shopt -s nullglob

src=${BASH_SOURCE[0]}
[[ $src == */* ]] || src=./$src
PACKAGE=$(cd "${src%/*}/.." && pwd -P)
unset src
T=$(mktemp -d "${TMPDIR:-/tmp}/sll-install-tests.XXXXXX")
T=$(cd "$T" && pwd -P)
cleanup() { case $T in */sll-install-tests.*) /bin/rm -rf -- "$T" ;; esac; }
trap cleanup EXIT
wipe() { # PATH...: removes each, only ever inside this run's temporary folder
    local p
    for p in "$@"; do
        case $p in
        "$T"/?*) /bin/rm -rf -- "$p" ;;
        *)
            printf 'internal error: wipe outside %s: %s\n' "$T" "$p" >&2
            exit 3
            ;;
        esac
    done
}

gitx() { GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 /usr/bin/git "$@"; }
ME_UID=$(/usr/bin/id -u)
IDIR=/usr/local/libexec/secure-local-loophole
STAGE='<repo>/.build/install'
TREE=$STAGE/secure-local-loophole
LABEL=local.secure-local-loophole
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
APP_NAME="Secure Localhost Loophole.app"
# As the plan prints them, quoted for their spaces: the installed app and its executable, loophole; the staged app.
APP_Q="'$IDIR/$APP_NAME'"
EXE_Q="'$IDIR/$APP_NAME/Contents/MacOS/loophole'"
TAPP_Q="'$TREE/$APP_NAME'"

PASS=0
FAIL=0
ok() {
    PASS=$((PASS + 1))
    printf 'ok    %s\n' "$1"
}
not_ok() {
    FAIL=$((FAIL + 1))
    printf 'FAIL  %s\n' "$1"
    if [[ -n ${2:-} ]]; then printf '%s\n' "$2" | /usr/bin/sed 's/^/      | /'; fi
}

# -------------------------------------------------------------------------------------------------------- the worlds

STUB_TOOLS="usr/bin/install bin/cp bin/rm bin/mv bin/mkdir bin/chmod usr/sbin/chown usr/bin/plutil usr/bin/codesign
usr/libexec/ApplicationFirewall/socketfilterfw bin/sleep usr/bin/open usr/bin/mktemp"

# shellcheck disable=SC2016 # the stubs' own code, expanded when they run
write_stub() { # PATH [PRELUDE]: a tool that runs PRELUDE (which may answer and exit), then records its call and fails
    /bin/mkdir -p "${1%/*}"
    {
        printf '#!/bin/bash\n'
        printf '%s\n' "${2:-}"
        printf 'printf "%%s" "${0#"$SLL_TEST_ROOT"}" >>"$SLL_TEST_CALLS"\n'
        printf 'printf " %%q" "$@" >>"$SLL_TEST_CALLS"\n'
        printf 'printf "\\n" >>"$SLL_TEST_CALLS"\n'
        printf 'exit 97\n'
    } >"$1"
    /bin/chmod 755 "$1"
}

write_script() { # PATH LINE...: a script of those lines
    local path=$1
    shift
    /bin/mkdir -p "${path%/*}"
    { printf '#!/bin/bash\n'; printf '%s\n' "$@"; } >"$path"
    /bin/chmod 755 "$path"
}

# shellcheck disable=SC2016 # the stubs' own code, expanded when they run
world() { # NAME: a fresh world; sets W, R (the fake root), H (the fake home), REPO (the checkout), SCRIPTS, CALLS,
    # PROBES (the read-only probes' log), TOOLCHAIN (a swift on PATH) and TEST_PATH
    local t
    W=$T/$1
    R=$W/root
    H=$W/home
    REPO=$W/repo
    CALLS=$W/calls.log
    PROBES=$W/probes.log
    TOOLCHAIN=$W/toolchain/bin
    TEST_PATH=$TOOLCHAIN:/usr/bin:/bin
    /bin/mkdir -p "$W" "$R" "$W/tmp"
    /bin/chmod 755 "$W" "$R"
    : >"$CALLS"
    : >"$PROBES"
    for t in $STUB_TOOLS; do write_stub "$R/$t"; done
    write_stub "$R/usr/bin/sudo" 'if [[ $* == -k ]]; then printf "/usr/bin/sudo -k\n" >>"$SLL_TEST_CALLS"; exit 0; fi'
    # The probes: each answers from a file in the fake root (absent: the default), and logs itself.
    write_stub "$R/bin/launchctl" 'if [[ $1 == print ]]; then
    printf "launchctl %s\n" "$*" >>"$SLL_TEST_PROBES"
    f=$SLL_TEST_ROOT/.launchd/${2//\//_}
    if [[ -f $f ]]; then cat "$f"; exit 0; fi
    printf "Could not find service \"%s\" in domain\n" "$2" >&2
    exit 113
fi'
    write_stub "$R/usr/sbin/lsof" 'printf "lsof %s\n" "$*" >>"$SLL_TEST_PROBES"
if [[ -f $SLL_TEST_ROOT/.lsof ]]; then cat "$SLL_TEST_ROOT/.lsof"; exit 0; fi
exit 1'
    # security find-generic-password without -g or -w (an item's attributes, never its data) is a probe: the accounts
    # the keychain holds are the lines of .keychain; .keychain-error makes it fail otherwise. Anything else is a call.
    write_stub "$R/usr/bin/security" 'if [[ $1 == find-generic-password && " $* " != *" -w "* && " $* " != *" -g "* ]]; then
    printf "security %s\n" "$*" >>"$SLL_TEST_PROBES"
    if [[ -f $SLL_TEST_ROOT/.keychain-error ]]; then exit 51; fi
    a="" prev=""
    for w in "$@"; do if [[ $prev == -a ]]; then a=$w; fi; prev=$w; done
    if [[ -n $a && -f $SLL_TEST_ROOT/.keychain ]] && /usr/bin/grep -qxF -- "$a" "$SLL_TEST_ROOT/.keychain"; then exit 0; fi
    exit 44
fi'
    write_stub "$R/usr/bin/sw_vers" \
        'if [[ $* == -productVersion ]]; then cat "$SLL_TEST_ROOT/.macos" 2>/dev/null || echo 26.2; exit 0; fi'
    write_stub "$R/usr/bin/uname" 'case $* in
-s) echo Darwin; exit 0 ;;
-m) cat "$SLL_TEST_ROOT/.arch" 2>/dev/null || echo arm64; exit 0 ;;
esac'
    write_stub "$TOOLCHAIN/swift" 'if [[ $* == --version ]]; then
    printf "swift-driver version: 1.148.6 Swift version %s\n" \
        "$(cat "$SLL_TEST_ROOT/.swift" 2>/dev/null || echo 6.2.1)"
    exit 0
fi'
    # ipconfig getiflist and getsummary <if>: the interfaces are .ipconfig/iflist's words, each one's summary
    # .ipconfig/<if> (none: it fails, as ipconfig does for an interface that's gone); .ipconfig/error makes getiflist
    # fail. The world's network is iface's (below): by default an Ethernet, and no Wi-Fi.
    write_stub "$R/usr/sbin/ipconfig" 'if [[ $1 == getiflist || $1 == getsummary ]]; then
    printf "ipconfig %s\n" "$*" >>"$SLL_TEST_PROBES"
    d=$SLL_TEST_ROOT/.ipconfig
    if [[ $1 == getiflist ]]; then
        if [[ -f $d/error ]]; then echo "ipconfig: not available" >&2; exit 1; fi
        cat "$d/iflist"
        exit 0
    fi
    if [[ $# == 2 && -f $d/$2 ]]; then cat "$d/$2"; exit 0; fi
    printf "ipconfig_get_summary(%s) failed: no such interface\n" "${2-}" >&2
    exit 1
fi'
    # The real tools, behind wrappers: id -P (your password-database entry) names the fake home, and the console's
    # owner and id -u can be faked by a file.
    write_script "$R/usr/bin/id" \
        "if [[ \$* == -P ]]; then printf 'alice:********:%s:20::0:0:Alice:%s:/bin/zsh\n' \"\$(/usr/bin/id -u)\" $(printf %q "$H"); exit 0; fi" \
        'if [[ $* == -u && -f $SLL_TEST_ROOT/.uid ]]; then cat "$SLL_TEST_ROOT/.uid"; exit 0; fi' \
        'exec /usr/bin/id "$@"'
    write_script "$R/usr/bin/stat" \
        'if [[ $* == *"/dev/console" && -f $SLL_TEST_ROOT/.console ]]; then cat "$SLL_TEST_ROOT/.console"; exit 0; fi' \
        'exec /usr/bin/stat "$@"'
    write_script "$R/usr/bin/find" 'exec /usr/bin/find "$@"'
    write_script "$R/usr/bin/git" 'GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 exec /usr/bin/git "$@"'
    /bin/mkdir -p "$R/usr/local/libexec" "$R/Library/LaunchAgents" "$R/dev" "$R/.launchd"
    : >"$R/dev/console"
    no_ifaces
    iface en8 Ethernet TRUE
    /bin/chmod -R go-w "$R"
    /bin/mkdir -p "$H/Library/Application Support" "$H/Library/Logs" "$H/Library/Keychains"

    # The checkout: the package's scripts and templates, its device pages, an admin page of its own, and what web/
    # holds besides (tests, tools, fixtures, api, node_modules), which no install takes.
    /bin/mkdir -p "$REPO/web/ui/lib" "$REPO/web/ui/model" "$REPO/web/ui/views"
    /bin/cp -R "$PACKAGE/scripts" "$PACKAGE/Support" "$PACKAGE/Package.swift" "$PACKAGE/Package.resolved" "$REPO/"
    /bin/cp -R "$PACKAGE/web/device" "$REPO/web/"
    for t in ui/index.html ui/ui.css ui/app.js ui/lib/dom.js ui/model/store.js ui/views/devices.js \
        ui/.DS_Store test/page.test.js tools/shot fixtures/v1/state.json api/v1/schema.json package.json \
        node_modules/happy-dom/index.js; do
        t=$REPO/web/$t
        /bin/mkdir -p "${t%/*}"
        printf '// %s\n' "${t#"$REPO"/}" >"$t"
    done
    gitx -C "$REPO" init -q
    gitx -C "$REPO" add -A
    gitx -C "$REPO" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false \
        commit -qm "the package"
    SCRIPTS=$REPO/scripts
}

installed() { # [old]: this world has an install: the files in place, the plist, and the daemon loaded and running
    # (pid 4242). This layout's by default, the daemon the app's executable; old: the old layout's, the daemon a bare
    # loophole beside the setup app, whose executable is loophole-setup
    local lib=$R/usr/local/libexec/secure-local-loophole
    /bin/mkdir -p "$lib/$APP_NAME/Contents/MacOS" "$lib/web/device" "$lib/web/ui"
    if [[ ${1:-} == old ]]; then
        write_stub "$lib/loophole"
        write_stub "$lib/$APP_NAME/Contents/MacOS/loophole-setup"
    else
        write_stub "$lib/$APP_NAME/Contents/MacOS/loophole"
    fi
    printf '<plist/>\n' >"$lib/$APP_NAME/Contents/Info.plist"
    printf '// x\n' >"$lib/web/device/setup.html"
    printf '<plist/>\n' >"$lib/$LABEL.plist"
    printf '%s\n' "$ME_UID" >"$lib/installer-uid"
    printf '<plist/>\n' >"$R/Library/LaunchAgents/$LABEL.plist"
    loaded "$LABEL" 4242
    /bin/chmod -R go-w "$R"
}

loaded() { # LABEL [PID]: launchctl print finds LABEL in your GUI domain, running as PID if given
    printf 'gui/%s/%s = {\n\tactive count = 1\n%s}\n' "$ME_UID" "$1" "${2:+	pid = $2
}" >"$R/.launchd/gui_${ME_UID}_$1"
}

# A Wi-Fi's name as ipconfig shows it: no output may ever have it.
SSID="Example Wi-Fi"
no_ifaces() { # this world's ipconfig lists no interface
    wipe "$R/.ipconfig"
    /bin/mkdir -p "$R/.ipconfig"
    : >"$R/.ipconfig/iflist"
}
iface() { # IF TYPE LINK [SSID]: ipconfig lists IF, and its summary says InterfaceType TYPE (WiFi, Ethernet, ...),
    # LinkStatusActive LINK (TRUE, FALSE, or - for no such line) and, if given, SSID, at the top level, two spaces in,
    # as ipconfig prints them. A Wi-Fi's has a BSSID too, <redacted>. Deeper in, before the top level's keys and after
    # them, every summary has decoys a looser reading would take for them: InterfaceType WiFi, LinkStatusActive TRUE,
    # SSID <redacted>
    local list=""
    {
        printf '<dictionary> {\n'
        if [[ $2 == WiFi ]]; then printf '  BSSID : <redacted>\n'; fi
        printf '  IPv4 : <array> {\n    0 : <dictionary> {\n      Addresses : <array> {\n        0 : 10.0.0.5\n'
        printf '      }\n      InterfaceType : WiFi\n      LinkStatusActive : TRUE\n      SSID : <redacted>\n'
        printf '    }\n  }\n  InterfaceType : %s\n' "$2"
        if [[ $3 != - ]]; then printf '  LinkStatusActive : %s\n' "$3"; fi
        if (($# > 3)); then printf '  SSID : %s\n' "$4"; fi
        printf '  Other : <dictionary> {\n    InterfaceType : WiFi\n    LinkStatusActive : TRUE\n'
        printf '    SSID : <redacted>\n  }\n}\n'
    } >"$R/.ipconfig/$1"
    list=$(<"$R/.ipconfig/iflist")
    if [[ " $list " != *" $1 "* ]]; then printf '%s\n' "${list:+$list }$1" >"$R/.ipconfig/iflist"; fi
}

# SCRIPT [--real] ARGS...: run it with this world's HOME, TMPDIR, PATH and root, with no terminal; sets OUT, PLAN (its
# "+" lines) and RCODE. OUT has the root taken out of every path, the home as ~, the checkout as <repo> and the
# toolchain as <toolchain>, so it reads like the real plan.
invoke() {
    local script=$1 dry=--dry-run raw rc=0
    shift
    if [[ ${1:-} == --real ]]; then
        dry=""
        shift
    fi
    raw=$(cd "$W" && /usr/bin/env -u SUDO_USER HOME="${TEST_HOME:-$H}" TMPDIR="$W/tmp" PATH="$TEST_PATH" \
        SLL_TEST_ROOT="$R" SLL_TEST_CALLS="$CALLS" SLL_TEST_PROBES="$PROBES" ${TEST_ENV:+"$TEST_ENV"} \
        /bin/bash "$SCRIPTS/$script" ${dry:+"$dry"} "$@" 2>&1 </dev/null) || rc=$?
    OUT=$(printf '%s\n' "$raw" | R="$R" H="$H" REPO="$REPO" TC="$TOOLCHAIN" \
        /usr/bin/perl -pe 's/\Q$ENV{R}\E//g; s/\Q$ENV{H}\E/~/g; s/\Q$ENV{REPO}\E/<repo>/g; s/\Q$ENV{TC}\E/<toolchain>/g')
    PLAN=$(printf '%s\n' "$OUT" | /usr/bin/grep '^+ ' || true)
    RCODE=$rc
}

# ------------------------------------------------------------------------------------------------------ expectations

expect() { # NAME CMD...
    if "${@:2}"; then ok "$1"; else not_ok "$1"; fi
}

expect_rc() { # NAME CODE
    if [[ $RCODE == "$2" ]]; then ok "$1"; else not_ok "$1: exit $RCODE, expected $2" "$OUT"; fi
}

expect_has() { # NAME FRAGMENT...: every fragment appears in OUT
    local f missing=""
    for f in "${@:2}"; do [[ $OUT == *"$f"* ]] || missing+="missing: $f"$'\n'; done
    if [[ -z $missing ]]; then ok "$1"; else not_ok "$1" "$missing--- output:"$'\n'"$OUT"; fi
}

expect_lacks() { # NAME FRAGMENT...: none appears in OUT
    local f found=""
    for f in "${@:2}"; do [[ $OUT != *"$f"* ]] || found+="present: $f"$'\n'; done
    if [[ -z $found ]]; then ok "$1"; else not_ok "$1" "$found--- output:"$'\n'"$OUT"; fi
}

expect_plan_lacks() { # NAME FRAGMENT...: no command in the plan has any of them
    local f found=""
    for f in "${@:2}"; do [[ $PLAN != *"$f"* ]] || found+="present: $f"$'\n'; done
    if [[ -z $found ]]; then ok "$1"; else not_ok "$1" "$found--- plan:"$'\n'"$PLAN"; fi
}

expect_order() { # NAME FRAGMENT...: each fragment is on a line after the one where the fragment before it was found
    local lines=() line i from=0 f found prev_f="the start"
    while IFS= read -r line; do lines+=("$line"); done <<<"$OUT"
    for f in "${@:2}"; do
        found=-1
        for ((i = from; i < ${#lines[@]}; i++)); do
            if [[ ${lines[i]} == *"$f"* ]]; then
                found=$i
                break
            fi
        done
        if ((found < 0)); then
            not_ok "$1" "not found after \"$prev_f\": $f"$'\n'"--- output:"$'\n'"$OUT"
            return 0
        fi
        from=$((found + 1))
        prev_f=$f
    done
    ok "$1"
}

expect_no_calls() { # NAME: no stub ran, but sudo -k
    local others
    others=$(/usr/bin/grep -v '^/usr/bin/sudo -k$' "$CALLS" || true)
    if [[ -z $others ]]; then ok "$1"; else not_ok "$1" "$others"; fi
}

expect_no_plan() { # NAME: it stopped before printing any command but the first sudo -k
    local plan
    plan=$(printf '%s\n' "$PLAN" | /usr/bin/grep -v '^+ /usr/bin/sudo -k ' || true)
    if [[ -z $plan ]]; then ok "$1"; else not_ok "$1" "$OUT"; fi
}

expect_probed() { # NAME FRAGMENT...: each was asked of a read-only probe
    local f missing="" probes
    probes=$(<"$PROBES")
    for f in "${@:2}"; do [[ $probes == *"$f"* ]] || missing+="not probed: $f"$'\n'; done
    if [[ -z $missing ]]; then ok "$1"; else not_ok "$1" "$missing--- probes:"$'\n'"$probes"; fi
}

expect_sudo_k_around() { # NAME: sudo -k ran first and last (the calls), and the plan's first command is sudo -k
    local first last plan_first
    first=$(/usr/bin/head -n 1 "$CALLS")
    last=$(/usr/bin/tail -n 1 "$CALLS")
    plan_first=$(printf '%s\n' "$PLAN" | /usr/bin/head -n 1)
    if [[ $first == "/usr/bin/sudo -k" && $last == "/usr/bin/sudo -k" && $plan_first == "+ /usr/bin/sudo -k"* ]]; then
        ok "$1"
    else
        not_ok "$1" "calls: first $first, last $last"$'\n'"plan: first $plan_first"
    fi
}

expect_sudo_lines() { # NAME LINE...: the plan's sudo commands are exactly these, in this order
    local got want
    got=$(printf '%s\n' "$PLAN" | /usr/bin/grep '^+ /usr/bin/sudo' | /usr/bin/sed 's/   # .*//' || true)
    want=$(printf '%s\n' "${@:2}")
    if [[ $got == "$want" ]]; then ok "$1"; else not_ok "$1" "want:"$'\n'"$want"$'\n'"got:"$'\n'"$got"; fi
}

# Every command that changes a system path runs under sudo, sudo runs only the tools that put files in place and the
# firewall, only on SLL's own paths, and nothing that is yours (the build, loophole, the keychain, launchd) runs as root.
expect_privilege_split() { # NAME
    local line cmd rest w bad="" words
    while IFS= read -r line; do
        [[ $line == "+ "* ]] || continue
        line=${line#+ }
        line=${line%%   \#*}
        cmd=${line%% *}
        rest=${line#"$cmd"}
        if [[ $cmd == /usr/bin/sudo ]]; then
            rest=${rest# }
            case ${rest%% *} in
            -k | -v | /bin/cp | /usr/sbin/chown | /bin/chmod | /bin/rm | /bin/mv | /usr/bin/install | "$FW") ;;
            *) bad+="sudo for something else: $line"$'\n' ;;
            esac
            read -r -a words <<<"${rest#* }"
            for w in "${words[@]}"; do
                w=${w#\'}
                case $w in
                "$IDIR" | "$IDIR/"* | "$IDIR.new" | "/Library/LaunchAgents/$LABEL.plist") ;;
                /usr/local | /usr/local/libexec | /Library/LaunchAgents) ;;
                "$STAGE/"*) ;;
                /* | '~'* | '<'*) bad+="sudo on a path that isn't SLL's: $line"$'\n' ;;
                esac
            done
        else
            case $cmd in
            /usr/bin/install | /bin/cp | /bin/rm | /bin/mv | /bin/mkdir | /bin/chmod | /usr/sbin/chown | "$FW")
                if [[ $rest == *" /usr/local"* || $rest == *" /Library/"* ]]; then
                    bad+="changes a system path without sudo: $line"$'\n'
                fi
                ;;
            /usr/bin/codesign | /usr/bin/plutil)
                if [[ ($rest == *" --force "* || $rest == *" -replace "*) &&
                    ($rest == *" /usr/local"* || $rest == *" /Library/"*) ]]; then
                    bad+="changes a system path without sudo: $line"$'\n'
                fi
                ;;
            esac
        fi
    done <<<"$PLAN"
    if [[ -z $bad ]]; then ok "$1"; else not_ok "$1" "$bad"; fi
}

# ------------------------------------------------------------------------------------------------- install: the plan

world control
rc=0
SLL_TEST_ROOT=$R SLL_TEST_CALLS=$CALLS "$R/usr/bin/sudo" -v 2>/dev/null || rc=$?
if [[ $rc == 97 && $(<"$CALLS") == "/usr/bin/sudo -v" ]]; then
    ok "control: a stub records its call and fails, so \"nothing ran\" means something"
else
    not_ok "control: a stub records its call and fails" "exit $rc, calls: $(<"$CALLS")"
fi

world first
invoke install.sh
expect_rc "first install: the dry run succeeds" 0
expect_no_calls "first install: nothing ran"
expect_sudo_k_around "first install: sudo -k runs first and last, dry run or not"
expect_privilege_split "first install: root steps under sudo, on SLL's paths only; the rest as you"
expect_sudo_lines "first install: sudo only to copy into place, for the plist and the firewall, and -k/-v" \
    "+ /usr/bin/sudo -k" \
    "+ /usr/bin/sudo -v" \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR.new" \
    "+ /usr/bin/sudo /bin/cp -R $TREE $IDIR.new" \
    "+ /usr/bin/sudo /usr/sbin/chown -R root:wheel $IDIR.new" \
    "+ /usr/bin/sudo /bin/chmod -R u=rwX,go=rX $IDIR.new" \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR" \
    "+ /usr/bin/sudo /bin/mv $IDIR.new $IDIR" \
    "+ /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 $IDIR/$LABEL.plist /Library/LaunchAgents/$LABEL.plist" \
    "+ /usr/bin/sudo $FW --add $APP_Q" \
    "+ /usr/bin/sudo $FW --unblockapp $APP_Q" \
    "+ /usr/bin/sudo -k"
from_you=$(printf '%s\n' "$PLAN" | /usr/bin/grep '^+ /usr/bin/sudo .*<repo>' |
    /usr/bin/grep -v "^+ /usr/bin/sudo /bin/cp -R $TREE $IDIR.new\$" || true)
if [[ -z $from_you ]]; then
    ok "first install: root reads nothing of yours but the tree it copies (cp -R copies a symlink as a symlink)"
else
    not_ok "first install: root reads nothing of yours but the tree it copies" "$from_you"
fi
expect_order "first install: the new copy is checked before the old one goes; the LaunchAgent from the installed copy" \
    "+ /usr/bin/sudo /bin/chmod -R u=rwX,go=rX $IDIR.new" \
    "(a real run checks $IDIR.new here, before the old copy goes: root-owned, closed to others, no symlink," \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR" "+ /usr/bin/sudo /bin/mv $IDIR.new $IDIR" \
    "(a real run checks here that $IDIR/$LABEL.plist is a plain file, not a symlink)" \
    "+ /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 $IDIR/$LABEL.plist /Library/LaunchAgents/$LABEL.plist"
expect_has "first install: your uid in the tree, as you: only your account's loophole serve serves" \
    "+ printf '%s\n' $ME_UID >$TREE/installer-uid"
expect_order "first install: the uid file is written before root copies the tree" "plutil -lint" \
    "+ printf '%s\n' $ME_UID >$TREE/installer-uid" "+ /usr/bin/sudo /bin/cp -R $TREE $IDIR.new"
expect_has "first install: the checks" "macOS      26.2, arm64" "you        " ", at this Mac's screen; home ~" \
    "toolchain  <toolchain>/swift, Swift 6.2" "checkout   <repo>" "git        nothing uncommitted" \
    "smgw       not installed" "port 9171  free" "install    $IDIR, a first install"
expect_lacks "first install: no upgrade note" "== Upgrading from the old layout" "upgrading an install of the old layout"
expect_has "first install: builds loophole alone, as you, from the checkout, with the pinned dependencies" \
    "+ <toolchain>/swift build -c release --package-path <repo> --force-resolved-versions --product loophole"$'\n'"+ <toolchain>/swift build -c release --package-path <repo> --force-resolved-versions --show-bin-path"$'\n'
build_count=$(printf '%s\n' "$PLAN" | /usr/bin/grep -c '^+ <toolchain>/swift build .* --product ' || true)
if [[ $build_count == 1 ]]; then ok "first install: one product built, loophole"; else
    not_ok "first install: one product built, loophole" "$build_count products"$'\n'"$PLAN"; fi
expect_plan_lacks "first install: no loophole-setup, no bare loophole at the tree's root, no setup identifier" \
    "loophole-setup" "$TREE/loophole"$'\n' "local.secure-local-loophole.setup"
expect_plan_lacks "first install: the build never runs under sudo, nor as root" "sudo <toolchain>" "sudo /usr/bin/swift" \
    "sudo /usr/bin/env" "HOME=/var/root"
expect_has "first install: assembles the app, the daemon its executable, as you, in a staging folder you own" \
    "+ /bin/rm -rf $STAGE"$'\n' \
    "+ /usr/bin/install -d -m 755 $TREE $TAPP_Q '$TREE/$APP_NAME/Contents' '$TREE/$APP_NAME/Contents/MacOS' $TREE/web $TREE/web/device $TREE/web/ui $TREE/web/ui/lib $TREE/web/ui/model $TREE/web/ui/views" \
    "+ /usr/bin/install -m 755 <repo>/.build/release/loophole '$TREE/$APP_NAME/Contents/MacOS/loophole'" \
    "+ /usr/bin/install -m 644 <repo>/Support/Info.plist '$TREE/$APP_NAME/Contents/Info.plist'"
expect_has "first install: signs the app once, ad hoc, with the hardened runtime, its entitlements and its identifier; verifies it staged and installed" \
    "+ /usr/bin/codesign --force --sign - --options runtime --entitlements <repo>/Support/loophole.entitlements --identifier local.secure-local-loophole $TAPP_Q"$'\n' \
    "+ /usr/bin/codesign --verify --strict --verbose=2 $TAPP_Q"$'\n' \
    "+ /usr/bin/codesign --verify --strict --verbose=2 $APP_Q"$'\n'
sign_count=$(printf '%s\n' "$PLAN" | /usr/bin/grep -c '^+ /usr/bin/codesign --force ' || true)
verify_count=$(printf '%s\n' "$PLAN" | /usr/bin/grep -c '^+ /usr/bin/codesign --verify ' || true)
if [[ $sign_count == 1 && $verify_count == 2 ]]; then
    ok "first install: one signature, the bundle's (no nested code), verified twice"
else
    not_ok "first install: one signature, the bundle's" "$sign_count signed, $verify_count verified"$'\n'"$PLAN"
fi
expect_has "first install: web/ holds web/device and web/ui, each file 644" \
    "+ /usr/bin/install -m 644 <repo>/web/device/setup.html $TREE/web/device/setup.html" \
    "+ /usr/bin/install -m 644 <repo>/web/device/enroll.js $TREE/web/device/enroll.js" \
    "+ /usr/bin/install -m 644 <repo>/web/ui/index.html $TREE/web/ui/index.html" \
    "+ /usr/bin/install -m 644 <repo>/web/ui/ui.css $TREE/web/ui/ui.css" \
    "+ /usr/bin/install -m 644 <repo>/web/ui/lib/dom.js $TREE/web/ui/lib/dom.js" \
    "+ /usr/bin/install -m 644 <repo>/web/ui/model/store.js $TREE/web/ui/model/store.js" \
    "+ /usr/bin/install -m 644 <repo>/web/ui/views/devices.js $TREE/web/ui/views/devices.js" \
    "left out: ui/.DS_Store"
web_count=$(printf '%s\n' "$PLAN" | /usr/bin/grep -c "^+ /usr/bin/install -m 644 <repo>/web/" || true)
want_count=$( (cd "$REPO/web" && /usr/bin/find device ui -type f ! -name '.*') | /usr/bin/grep -c '')
if [[ $web_count == "$want_count" ]]; then
    ok "first install: every file of web/device and web/ui, and nothing else ($web_count)"
else
    not_ok "first install: every file of web/device and web/ui, and nothing else" "$web_count staged, $want_count wanted"
fi
expect_plan_lacks "first install: no tests, tools, fixtures, api, node_modules or dotfiles of web/" "web/test" \
    "web/tools" "web/fixtures" "web/api" "node_modules" "package.json" ".DS_Store"
expect_has "first install: replaces the installed folder whole: a new one, root-owned, then a rename" \
    "a new folder beside the old one, then swapped in"
expect_has "first install: the LaunchAgent, your log folder filled in as you, in the tree root copies" \
    "+ /usr/bin/install -m 644 <repo>/Support/$LABEL.plist $TREE/$LABEL.plist" \
    "+ /usr/bin/plutil -replace StandardOutPath -string ~/Library/Logs/secure-local-loophole/launchd.log $TREE/$LABEL.plist" \
    "+ /usr/bin/plutil -replace StandardErrorPath -string ~/Library/Logs/secure-local-loophole/launchd.log $TREE/$LABEL.plist" \
    "+ /usr/bin/plutil -lint $TREE/$LABEL.plist"
expect_lacks "first install: no firewall entry to remove yet, no daemon to stop" "socketfilterfw --remove" \
    "launchctl bootout"
expect_has "first install: nothing loaded, so nothing to stop" "not loaded: nothing to stop"
expect_has "first install: your log folder, then loophole keys, as you, from the installed app" \
    "+ /bin/mkdir -p -m 700 ~/Library/Logs/secure-local-loophole" "+ $EXE_Q keys"$'\n'
expect_lacks "first install: no word of an upgrade at the keys" "upgrade from the old layout"
expect_has "first install: the keychain's prompts after a rebuild, and none on a first install" \
    "A new build has a new signature, so the keychain asks" "A first install has no keys yet, so nothing to ask."
expect_has "first install: starts in your GUI session and waits for loophole status" \
    "+ /bin/launchctl enable gui/$ME_UID/$LABEL" \
    "+ /bin/launchctl bootstrap gui/$ME_UID /Library/LaunchAgents/$LABEL.plist" \
    "+ $EXE_Q status   # every 2 s until it answers, up to 90 s" "Open http://localhost:9171/ on this Mac"
expect_has "first install: how to run the CLI, quoted, and an alias for it, made by nobody" \
    "loophole is the app's executable, a path with spaces, so type it quoted:"$'\n'"  $EXE_Q status"$'\n' \
    "  alias loophole='\"$IDIR/$APP_NAME/Contents/MacOS/loophole\"'"
expect_plan_lacks "first install: no symlink made, anywhere" "/bin/ln" "ln -s"
expect_order "first install: the order (docs/DESIGN.md 11)" "+ /usr/bin/sudo -k" "== Checks" \
    "(a real run asks here" "--product loophole" "codesign --force" "plutil -lint" \
    "+ /usr/bin/sudo -v" "not loaded: nothing to stop" "/bin/cp -R" "/bin/mv $IDIR.new $IDIR" \
    "/Library/LaunchAgents/$LABEL.plist" "socketfilterfw --add" "socketfilterfw --unblockapp" "+ /usr/bin/sudo -k" \
    "mkdir -p -m 700" "+ $EXE_Q keys" "launchctl enable" "launchctl bootstrap" "+ $EXE_Q status" \
    "== 9. Location, only if macOS hides the Wi-Fi's name, as you" "== Done"
expect_plan_lacks "first install: none of smgw's root build, launchers, web manifests, CA or host label" \
    "/usr/local/bin" "/usr/local/src" "--bare" "archive" "manifest" "CURRENT" "init-ca" "--permit-ipv4" \
    "--host-label" "presence-key" "DEVELOPER_DIR"
expect_probed "first install: asks launchd about smgw and SLL, and lsof about port 9171 (read-only)" \
    "launchctl print gui/$ME_UID/local.secure-mac-gateway" "launchctl print gui/$ME_UID/$LABEL" \
    "lsof -nP -iTCP:9171 -sTCP:LISTEN -Fpc"
expect_probed "first install: asks ipconfig for the interfaces and each one's summary (read-only)" \
    "ipconfig getiflist" "ipconfig getsummary en8"
expect_has "first install: an Ethernet and no Wi-Fi, so Location isn't asked for, and Done says so" \
    "no Wi-Fi connected, so no name to read now: nothing to ask. If macOS hides one later, the admin page"$'\n'"   offers Ask for Location." \
    "Location: the install asks for it at its end, only when macOS hides the Wi-Fi's name. This time:"$'\n'"  not asked: no Wi-Fi is connected."$'\n'"Next:"
expect_plan_lacks "first install: no open, and no ipconfig in the plan" "/usr/bin/open" "location-request" "ipconfig"
TEST_HOME=/nonexistent
invoke install.sh
TEST_HOME=""
expect_rc "\$HOME elsewhere: the dry run succeeds" 0
expect_has "\$HOME elsewhere: your folders still come from the password database" \
    "home ~" "-string ~/Library/Logs/secure-local-loophole/launchd.log"
invoke install.sh --yes
expect_has "--yes: doesn't ask" "--yes: not asking"
expect_lacks "--yes: no question" "(a real run asks here"

world libexec
/bin/rm -rf "$R/usr/local/libexec"
invoke install.sh
expect_rc "no /usr/local/libexec yet: the dry run succeeds" 0
expect_order "no /usr/local/libexec yet: made root-owned first" "+ /usr/bin/sudo -v" \
    "+ /usr/bin/sudo /usr/bin/install -d -o root -g wheel -m 755 /usr/local/libexec" "/bin/cp -R"

world reinstall
installed
printf 'p4242\ncloophole\nf7\nf8\n' >"$R/.lsof"
invoke install.sh
expect_rc "reinstall: the dry run succeeds" 0
expect_no_calls "reinstall: nothing ran"
expect_privilege_split "reinstall: root steps under sudo, the rest as you"
expect_has "reinstall: the running daemon on 9171 is SLL's own, and the install replaces the installed copy" \
    "port 9171  SLL's own daemon (pid 4242)" "install    $IDIR, replacing the installed copy"
expect_has "reinstall: boots the daemon out as you, and drops the app's old firewall entry before adding it again" \
    "+ /bin/launchctl bootout gui/$ME_UID/$LABEL"$'\n' "+ /usr/bin/sudo $FW --remove $APP_Q"$'\n'"+ /usr/bin/sudo $FW --add $APP_Q"$'\n'
expect_plan_lacks "reinstall: launchctl never under sudo; no old layout's entry to remove" "sudo /bin/launchctl" \
    "--remove $IDIR/loophole"
expect_lacks "reinstall: no upgrade note" "== Upgrading from the old layout" "the old layout goes with the old folder"
expect_order "reinstall: sudo -v, the bootout, then the files; the firewall's old entry, then the new" \
    "+ /usr/bin/sudo -v" "launchctl bootout" "/bin/cp -R" "socketfilterfw --remove" "socketfilterfw --add" \
    "+ /usr/bin/sudo -k" "+ $EXE_Q keys" "launchctl bootstrap"

# ------------------------------------------------------------------------------------------- install: what it warns

world dirty
printf '// edited\n' >>"$REPO/Package.swift"
printf '// new\n' >"$REPO/web/ui/views/new.js"
invoke install.sh
expect_rc "uncommitted files: the install goes ahead" 0
expect_has "uncommitted files: warned about, each named" "warning: the checkout has uncommitted files" \
    " M Package.swift" "?? web/ui/views/new.js"
expect_has "uncommitted files: built and installed as they are on disk" \
    "--product loophole" "+ /usr/bin/install -m 644 <repo>/web/ui/views/new.js $TREE/web/ui/views/new.js"
expect_no_calls "uncommitted files: nothing ran"
/bin/rm -rf "$REPO/.git"
invoke install.sh
expect_rc "not a git checkout: the install goes ahead" 0
expect_has "not a git checkout: says it can't tell" "can't tell whether anything is uncommitted"

for variant in folder uninstaller; do
    world "smgw-$variant"
    case $variant in
    folder) /bin/mkdir "$R/usr/local/libexec/secure-mac-gateway" && p=/usr/local/libexec/secure-mac-gateway ;;
    uninstaller) /bin/mkdir -p "$R/usr/local/bin" && printf '#!/bin/bash\n' >"$R/usr/local/bin/smgw-uninstall" && p=/usr/local/bin/smgw-uninstall ;;
    esac
    invoke install.sh
    expect_rc "smgw's $variant left, its LaunchAgent gone: the install goes ahead" 0
    expect_has "smgw's $variant left: the note, before the question" \
        "smgw       its LaunchAgent gone, but not all of it" "== Before the first install: remove smgw, the predecessor" \
        "Found: $p" "Run /usr/local/bin/smgw-uninstall --purge" "remove both of its profiles" \
        "Settings › General › VPN & Device Management" "with its LaunchAgent gone, smgw can't start again"
    expect_lacks "smgw's $variant left: no word that only the port matters" "SLL doesn't need smgw gone, only port"
    expect_order "smgw's $variant left: the note comes before the question and the build" \
        "== Before the first install" "(a real run asks here" "--product loophole"
done

# ------------------------------------------------------------------------------ install: your state and its keys

state_files() { # FILE...: these files in the fake home's state folder (relative to it)
    local f s="$H/Library/Application Support/secure-local-loophole"
    for f in "$@"; do
        /bin/mkdir -p "$(/usr/bin/dirname "$s/$f")"
        printf 'x\n' >"$s/$f"
    done
}
# shellcheck disable=SC2088 # the home as the output shows it, not a path to expand
ST="~/Library/Application Support/secure-local-loophole"
FRESH="Start fresh: delete the state folder, the logs and the keychain items left?"

world state-none
invoke install.sh
expect_has "no state folder: nothing to check" "state      none yet: the daemon makes it when it first starts"
if [[ ! -s $PROBES ]] || ! /usr/bin/grep -q '^security' "$PROBES"; then
    ok "no state folder: the keychain isn't asked"
else
    not_ok "no state folder: the keychain isn't asked" "$(<"$PROBES")"
fi
state_files config.json
invoke install.sh
expect_has "a state that needs no key yet: no offer" "state      $ST, nothing in it needs a key yet"
expect_lacks "a state that needs no key yet: no question" "$FRESH"

world state-without-keys
state_files config.json devices.json device-signing/issuer.pem cas/1/ca.pem cas/2/ca.pem cas/2/server.pem
/bin/mkdir -p "$H/Library/Application Support/secure-local-loophole/cas/3" # no ca.pem: nothing to need
invoke install.sh
expect_rc "state without its keys: the dry run succeeds" 0
expect_no_calls "state without its keys: nothing ran (the keychain only asked, never read)"
expect_probed "state without its keys: asks the keychain for each item the files need, by service and account" \
    "security find-generic-password -s local.secure-local-loophole -a device-signing $H/Library/Keychains/login.keychain-db" \
    "security find-generic-password -s local.secure-local-loophole -a ca-1 " \
    "security find-generic-password -s local.secure-local-loophole -a ca-2 "
probes=$(<"$PROBES")
if [[ $probes != *" -w"* && $probes != *" -g"* && $probes != *"-a ca-3"* ]]; then
    ok "state without its keys: never -w or -g (no item's data, so no dialog), and only the items the files need"
else
    not_ok "state without its keys: never -w or -g" "$probes"
fi
expect_has "state without its keys: says what it found and why it matters" \
    "state      $ST, but keychain items it needs are missing: see the note below" \
    "== Your state needs keys your keychain doesn't have" "Found: $ST, whose files need these items of service" \
    "missing from your login keychain: device-signing ca-1 ca-2." \
    "- device-signing, the device signer's key: no enrolled device can be checked without it" \
    "daemon refuses to start while devices.json lists any" "- ca-1, CA 1's key: that CA can't be used" \
    "- ca-2, CA 2's key" "they can't be made again" "as" "uninstall.sh --purge does"
expect_has "state without its keys: offers a fresh start, default no" "(a real run asks here: \"$FRESH [y/N]\"; --yes doesn't, and that's a no)"
expect_order "state without its keys: the note and the offer before the install's question; the fresh start once the daemon has stopped, the state before the keys" \
    "== Your state needs keys" "(a real run asks here: \"$FRESH" "(a real run asks here: \"Build " "--product loophole" \
    "+ /usr/bin/sudo -v" "not loaded: nothing to stop" "only if you chose the fresh start above" \
    "+ /bin/rm -rf '$ST'" "+ /bin/rm -rf ~/Library/Logs/secure-local-loophole" \
    "+ /usr/bin/security delete-generic-password -s local.secure-local-loophole ~/Library/Keychains/login.keychain-db" \
    "/bin/cp -R"
expect_plan_lacks "state without its keys: the fresh start runs as you" "sudo /bin/rm -rf '~" "sudo /usr/bin/security"
invoke install.sh --yes
expect_has "state without its keys, --yes: not asked, and that's a no" "--yes: not asking \"$FRESH\"; that's a no"
expect_plan_lacks "state without its keys, --yes: nothing of yours deleted" "Application Support" \
    "-rf ~/Library/Logs" "delete-generic-password"
expect_lacks "state without its keys, --yes: no fresh start in the plan" "only if you chose the fresh start"

printf 'device-signing\nca-1\n' >"$R/.keychain"
invoke install.sh
expect_has "state missing one key: names only that one" "missing from your login keychain: ca-2." "- ca-2, CA 2's key"
expect_lacks "state missing one key: not the ones there" "- device-signing, the device signer's key" "- ca-1, CA 1's key"
printf 'device-signing\nca-1\nca-2\n' >"$R/.keychain"
invoke install.sh
expect_has "state with all its keys: says so" "state      $ST, and the keychain items it needs: device-signing ca-1 ca-2"
expect_lacks "state with all its keys: no note, no offer" "== Your state needs keys" "$FRESH" "only if you chose"
expect_plan_lacks "state with all its keys: nothing of yours deleted" "Application Support" "delete-generic-password"
: >"$R/.keychain-error"
invoke install.sh
expect_rc "the keychain can't be asked: the install goes ahead" 0
expect_has "the keychain can't be asked: says so, and offers nothing" \
    "can't tell whether your login keychain holds device-signing (security exit 51) ca-1 (security exit 51)"
expect_lacks "the keychain can't be asked: no offer" "$FRESH"
expect_no_calls "your state and its keys: nothing ran"

#-------------------------------------------------------------------------------------- install: from the old layout

# An install of the old layout: the daemon a bare loophole beside the setup app. Your state and all its keys are there.
world upgrade
installed old
printf 'p4242\ncloophole\nf7\nf8\n' >"$R/.lsof"
state_dir="$H/Library/Application Support/secure-local-loophole"
/bin/mkdir -p "$state_dir/device-signing" "$state_dir/cas/1"
printf 'x\n' >"$state_dir/config.json"
printf 'x\n' >"$state_dir/devices.json"
printf 'x\n' >"$state_dir/device-signing/issuer.pem"
printf 'x\n' >"$state_dir/cas/1/ca.pem"
printf 'device-signing\nca-1\n' >"$R/.keychain"
invoke install.sh
expect_rc "upgrade from the old layout: the dry run succeeds" 0
expect_no_calls "upgrade from the old layout: nothing ran"
expect_privilege_split "upgrade from the old layout: root steps under sudo, the rest as you"
expect_has "upgrade from the old layout: says which, and that the state has its keys" \
    "install    $IDIR, upgrading an install of the old layout: see the note below" \
    "and the keychain items it needs: device-signing ca-1"
expect_has "upgrade from the old layout: the note: what goes, what's replaced, the keychain's prompts, what stays" \
    "== Upgrading from the old layout: the daemon moves into the app" \
    "Found: $IDIR/loophole, the daemon as a bare binary beside the setup app."$'\n' \
    "From now on the daemon is the app's own executable, so what it's granted (Location) is the app's:"$'\n'"   $IDIR/$APP_NAME/Contents/MacOS/loophole."$'\n' \
    "- The old loophole and the old setup app go with the old folder, when the new one is swapped in (step 4);" \
    "- The LaunchAgent is replaced by one that runs the app's executable (step 5)." \
    "the keychain asks for your login password once per key (the device" "signer's, each CA's), as after any rebuild" \
    "choose Always Allow" \
    "- The keychain items, the state folder (CAs, rules, devices) and the devices' profiles stay as they are: no" \
    "fresh start is needed." "- If macOS hides the Wi-Fi network's name from the daemon, the install asks, at its end, whether Secure"$'\n'"     Localhost Loophole may use Location (step 9): choose Allow."
expect_has "upgrade from the old layout: the keys step says the keychain asks once per key" \
    "After this upgrade from the old layout, as after any rebuild, the daemon's signature is new, so the"$'\n' \
    "keychain asks for your login password once per key (the device signer's, each CA's): enter it and choose"$'\n' \
    "   Always Allow."$'\n'
expect_lacks "upgrade from the old layout: no fresh start offered, nothing of yours deleted" "$FRESH" \
    "== Your state needs keys" "only if you chose the fresh start"
expect_plan_lacks "upgrade from the old layout: the state, the logs and the keychain items stay" "Application Support" \
    "-rf ~/Library/Logs" "delete-generic-password"
expect_sudo_lines "upgrade from the old layout: the old entry goes by the old path, before the whole folder's swap; the app's comes in" \
    "+ /usr/bin/sudo -k" \
    "+ /usr/bin/sudo -v" \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR.new" \
    "+ /usr/bin/sudo /bin/cp -R $TREE $IDIR.new" \
    "+ /usr/bin/sudo /usr/sbin/chown -R root:wheel $IDIR.new" \
    "+ /usr/bin/sudo /bin/chmod -R u=rwX,go=rX $IDIR.new" \
    "+ /usr/bin/sudo $FW --remove $IDIR/loophole" \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR" \
    "+ /usr/bin/sudo /bin/mv $IDIR.new $IDIR" \
    "+ /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 $IDIR/$LABEL.plist /Library/LaunchAgents/$LABEL.plist" \
    "+ /usr/bin/sudo $FW --add $APP_Q" \
    "+ /usr/bin/sudo $FW --unblockapp $APP_Q" \
    "+ /usr/bin/sudo -k"
expect_order "upgrade from the old layout: the note before the question; the daemon stopped; the old files go at the swap, the LaunchAgent from the installed copy, then the keys and the status by the new path" \
    "== Upgrading from the old layout" "(a real run asks here: \"Build " "--product loophole" \
    "+ /usr/bin/sudo -v" "+ /bin/launchctl bootout gui/$ME_UID/$LABEL" \
    "(a real run checks $IDIR.new here, before the old copy goes" \
    "the old layout goes with the old folder: its bare loophole, and the setup app with its loophole-setup" \
    "+ /usr/bin/sudo $FW --remove $IDIR/loophole" "+ /usr/bin/sudo /bin/rm -rf $IDIR" \
    "+ /usr/bin/sudo /bin/mv $IDIR.new $IDIR" "+ /usr/bin/codesign --verify --strict --verbose=2 $APP_Q" \
    "+ /usr/bin/sudo /usr/bin/install -o root -g wheel -m 644 $IDIR/$LABEL.plist /Library/LaunchAgents/$LABEL.plist" \
    "+ /usr/bin/sudo $FW --add $APP_Q" "After this upgrade from the old layout, as after any rebuild" \
    "+ $EXE_Q keys" "+ /bin/launchctl bootstrap gui/$ME_UID /Library/LaunchAgents/$LABEL.plist" "+ $EXE_Q status"
old_path=$(printf '%s\n' "$PLAN" | /usr/bin/grep -F "$IDIR/loophole" |
    /usr/bin/grep -vxF "+ /usr/bin/sudo $FW --remove $IDIR/loophole" || true)
if [[ -z $old_path ]]; then
    ok "upgrade from the old layout: nothing runs against the old bare loophole but its firewall entry's removal"
else
    not_ok "upgrade from the old layout: nothing runs against the old bare loophole but its firewall entry's removal" \
        "$old_path"
fi
expect_plan_lacks "upgrade from the old layout: the app had no firewall entry to remove; no loophole-setup anywhere" \
    "--remove $APP_Q" "loophole-setup"

# ------------------------------------------------------------- install: Location, only if macOS hides the Wi-Fi's name

# Step 9 decides from ipconfig, read-only, so a dry run decides too: a connected Wi-Fi (InterfaceType WiFi and
# LinkStatusActive TRUE, at the top level) whose SSID is <redacted> or missing gets the app's location-request; a Wi-Fi
# that shows its name, one whose link is down, and no Wi-Fi at all, don't.
LOC_OPEN="+ /usr/bin/open -W -n $APP_Q --args location-request --out "
LOC_DONE="Location: the install asks for it at its end, only when macOS hides the Wi-Fi's name. This time:"$'\n'
world location
located_dry() { # NAME IF...: a dry run in this world's network, and the checks every case shares: ipconfig asked,
    # read-only, for the interfaces and each IF's summary; nothing run, under sudo or not; the Wi-Fi's name never shown
    local i probed=("ipconfig getiflist")
    for i in "${@:2}"; do probed+=("ipconfig getsummary $i"); done
    : >"$PROBES"
    : >"$CALLS"
    invoke install.sh
    expect_rc "$1: the dry run succeeds" 0
    expect_no_calls "$1: nothing ran (ipconfig neither under sudo nor as a command; no open, no mktemp)"
    expect_probed "$1: ipconfig asked, read-only, for the interfaces and each one's summary" "${probed[@]}"
    expect_plan_lacks "$1: ipconfig isn't a command in the plan" "ipconfig"
    expect_lacks "$1: the Wi-Fi's name is never shown" "$SSID"
}

no_ifaces
iface en0 WiFi TRUE '<redacted>'
iface en8 Ethernet TRUE
located_dry "Location, a connected Wi-Fi whose name is <redacted>" en0 en8
expect_has "Location, <redacted>: asks through the app, in step 9, with a placeholder for the temporary file" \
    "$LOC_OPEN$W/tmp/sll-location.XXXXXX   # waits until it exits, up to 2 minutes; the answer comes back in that temporary file, removed after"$'\n'
expect_has "Location, <redacted>: says which interface, why, what to choose, how long, and that each install asks again" \
    "macOS hides the Wi-Fi's name (en0) from every app that may not use Location, and SLL needs it" \
    "So macOS asks now, on this screen, whether Secure Localhost Loophole" "may use Location: choose Allow." \
    "never where the Mac is" "waits up to 2 minutes for your answer" "Every install gives the app a new signature" \
    "macOS asks again after each one."
expect_order "Location, <redacted>: once the daemon answers, as the install's last step; Done says a real run asks" \
    "+ $EXE_Q status" "== 9. Location, only if macOS hides the Wi-Fi's name, as you" "$LOC_OPEN" "== Done" \
    "${LOC_DONE%$'\n'}" "  a real run asks (step 9), since macOS hides the Wi-Fi's name."
made=("$W/tmp"/*)
if ((${#made[@]} == 0)) && [[ $PLAN != *"--out <repo>"* && $PLAN != *"--out ~"* ]]; then
    ok "Location, <redacted>: no temporary file made in a dry run, and the placeholder isn't in the checkout"
else
    not_ok "Location, <redacted>: no temporary file made, the placeholder outside the checkout" \
        "made: ${made[*]-}"$'\n'"$PLAN"
fi
open_count=$(printf '%s\n' "$PLAN" | /usr/bin/grep -c '^+ /usr/bin/open ' || true)
if [[ $open_count == 1 ]]; then ok "Location, <redacted>: one open, the app's"; else
    not_ok "Location, <redacted>: one open, the app's" "$open_count"$'\n'"$PLAN"; fi

no_ifaces
iface en0 WiFi TRUE
located_dry "Location, a connected Wi-Fi with no SSID line" en0
expect_has "Location, no SSID line: asks, as for <redacted>" "macOS hides the Wi-Fi's name (en0)" \
    "$LOC_OPEN$W/tmp/sll-location.XXXXXX   # "

no_ifaces
iface en0 WiFi TRUE "$SSID"
iface en8 Ethernet TRUE
located_dry "Location, the Wi-Fi's name shown" en0 en8
expect_has "Location, the name shown: not needed, naming the interface, and Done says so" \
    "macOS shows the Wi-Fi's name (en0), so Location isn't needed: nothing to ask"$'\n' \
    "${LOC_DONE}  not needed: macOS shows the Wi-Fi's name."
expect_plan_lacks "Location, the name shown: no open" "/usr/bin/open" "location-request"

no_ifaces
iface en0 WiFi FALSE
iface en1 WiFi -
located_dry "Location, a Wi-Fi whose link is down and another with no link line, neither with an SSID" en0 en1
expect_has "Location, no link up: no connected Wi-Fi, so nothing to ask; the admin page asks later" \
    "no Wi-Fi connected, so no name to read now: nothing to ask. If macOS hides one later, the admin page"$'\n'"   offers Ask for Location." \
    "${LOC_DONE}  not asked: no Wi-Fi is connected."
expect_plan_lacks "Location, no link up: no open" "/usr/bin/open" "location-request"

no_ifaces
iface en8 Ethernet TRUE
iface bridge0 Bridge -
located_dry "Location, no Wi-Fi: an Ethernet and a bridge" en8 bridge0
expect_has "Location, no Wi-Fi: nothing to ask" "no Wi-Fi connected, so no name to read now: nothing to ask."
expect_plan_lacks "Location, no Wi-Fi: no open" "/usr/bin/open" "location-request"
no_ifaces
located_dry "Location, no interface listed at all"
expect_has "Location, no interface: nothing to ask" "no Wi-Fi connected, so no name to read now: nothing to ask."
expect_plan_lacks "Location, no interface: no open" "/usr/bin/open"

no_ifaces
iface en0 WiFi TRUE "$SSID"
iface en1 WiFi TRUE '<redacted>'
located_dry "Location, two Wi-Fi interfaces, en0 showing its name and en1 hiding it" en0 en1
expect_has "Location, two Wi-Fi, one hiding its name: asks, naming the one that hides it" \
    "macOS hides the Wi-Fi's name (en1) from" "$LOC_OPEN$W/tmp/sll-location.XXXXXX   # "
expect_lacks "Location, two Wi-Fi: the one that shows its name isn't called hidden, nor skipped" "(en0 en1)" \
    "macOS shows the Wi-Fi's name"

: >"$R/.ipconfig/error"
located_dry "Location, ipconfig getiflist failing"
expect_has "Location, ipconfig failing: a warning, and nothing asked" \
    "warning: ipconfig getiflist failed: ipconfig: not available: can't tell whether macOS hides the Wi-Fi's name, so Location isn't asked for" \
    "${LOC_DONE}  not asked: ipconfig couldn't say whether macOS hides the Wi-Fi's name (above)."
expect_plan_lacks "Location, ipconfig failing: no open" "/usr/bin/open"
expect_lacks "Location, ipconfig failing: a read-only check, so no step failed" "a step failed"
wipe "$R/.ipconfig/error"
no_ifaces
iface en0 WiFi TRUE "$SSID"
printf 'en0 en7\n' >"$R/.ipconfig/iflist"
located_dry "Location, getsummary failing for one interface, the other showing its name" en0 en7
expect_has "Location, getsummary failing: a warning naming the interface, and nothing asked" \
    "warning: ipconfig getsummary failed for en7: can't tell whether macOS hides the Wi-Fi's name there"
expect_plan_lacks "Location, getsummary failing: no open" "/usr/bin/open"
iface en0 WiFi TRUE '<redacted>'
located_dry "Location, getsummary failing for one interface, the other hiding its name" en0 en7
expect_has "Location, getsummary failing, another hiding the name: asks all the same" \
    "macOS hides the Wi-Fi's name (en0)" "$LOC_OPEN"
expect_lacks "Location, getsummary failing, another hiding the name: no warning" "getsummary failed"

# ------------------------------------------------------------------------------------------- install: refusals

world smgw-running
loaded local.secure-mac-gateway 999
invoke install.sh
expect_rc "smgw's LaunchAgent loaded: refused" 1
expect_has "smgw's LaunchAgent loaded: says what to do" "smgw, the predecessor, is running" \
    "Run /usr/local/bin/smgw-uninstall --purge first" "Nothing was done."
expect_no_plan "smgw's LaunchAgent loaded: no command printed"
expect_no_calls "smgw's LaunchAgent loaded: nothing ran"

world smgw-plist
printf '<plist/>\n' >"$R/Library/LaunchAgents/local.secure-mac-gateway.plist"
/bin/mkdir -p "$R/usr/local/bin"
printf '#!/bin/bash\n' >"$R/usr/local/bin/smgw-uninstall"
invoke install.sh
expect_rc "smgw's LaunchAgent installed, not loaded: refused" 1
expect_has "smgw's LaunchAgent installed, not loaded: says why (RunAtLoad) and what to do" \
    "smgw, the predecessor, is installed: its LaunchAgent /Library/LaunchAgents/local.secure-mac-gateway.plist" \
    "has RunAtLoad, so smgw starts again at" "takes port 9171 before SLL can" \
    "Run /usr/local/bin/smgw-uninstall --purge first" \
    "sudo rm '/Library/LaunchAgents/local.secure-mac-gateway.plist'" "Nothing was done."
expect_no_plan "smgw's LaunchAgent installed, not loaded: no command printed"
expect_no_calls "smgw's LaunchAgent installed, not loaded: nothing ran"
expect_probed "smgw's LaunchAgent installed, not loaded: launchd was asked, and said it isn't loaded" \
    "launchctl print gui/$ME_UID/local.secure-mac-gateway"
wipe "$R/Library/LaunchAgents/local.secure-mac-gateway.plist"
/bin/ln -s /nonexistent "$R/Library/LaunchAgents/local.secure-mac-gateway.plist"
invoke install.sh
expect_rc "smgw's LaunchAgent a dangling symlink: still refused" 1

world port-taken
printf 'p777\ncpython3\nf5\n' >"$R/.lsof"
invoke install.sh
expect_rc "another process on 9171: refused" 1
expect_has "another process on 9171: names it" "port 9171, the admin page's, is taken: python3 (pid 777)" \
    "Nothing was done."
expect_no_plan "another process on 9171: no command printed"
printf 'p888\ncloophole\nf5\n' >"$R/.lsof"
invoke install.sh
expect_rc "a loophole on 9171 that the LaunchAgent didn't start: refused" 1
expect_has "a loophole on 9171 that the LaunchAgent didn't start: names it" "loophole (pid 888) listens on it"
loaded "$LABEL" 4242
invoke install.sh
expect_rc "a loophole on 9171 beside the LaunchAgent's own: still refused" 1
expect_no_calls "port refusals: nothing ran"

world checks
printf '0\n' >"$R/.uid"
invoke install.sh
expect_rc "as root: refused" 1
expect_has "as root: says why" "run install.sh as yourself, not as root or with sudo"
expect_no_plan "as root: no command printed"
/bin/rm -f "$R/.uid"
TEST_ENV=SUDO_USER=alice
invoke install.sh
TEST_ENV=""
expect_rc "under sudo: refused" 1
printf '15.5\n' >"$R/.macos"
invoke install.sh
expect_rc "macOS 15: refused" 1
expect_has "macOS 15: says so" "macOS 26 or later is needed (Package.swift); this is 15.5"
/bin/rm -f "$R/.macos"
printf 'x86_64\n' >"$R/.arch"
invoke install.sh
expect_rc "an Intel Mac: refused" 1
expect_has "an Intel Mac: says so" "arm64 Macs only; this one is x86_64"
/bin/rm -f "$R/.arch"
printf 'bob\n' >"$R/.console"
invoke install.sh
expect_rc "not the user at the Mac's screen: refused" 1
expect_has "not the user at the Mac's screen: says so" "aren't the user at this Mac's screen (bob)"
/bin/rm -f "$R/.console"
printf '6.1.2\n' >"$R/.swift"
invoke install.sh
expect_rc "Swift 6.1: refused" 1
expect_has "Swift 6.1: says so" "is Swift 6.1; 6.2 or later is needed"
/bin/rm -f "$R/.swift"
/bin/mkdir -p "$W/empty"
TEST_PATH=$W/empty
invoke install.sh
TEST_PATH=$TOOLCHAIN:/usr/bin:/bin
expect_rc "no swift on PATH: refused" 1
expect_has "no swift on PATH: says what to install" "no swift on PATH: install Xcode or the Command Line Tools"
/bin/chmod g+w "$R/usr/local"
invoke install.sh
expect_rc "a group-writable /usr/local: refused" 1
expect_has "a group-writable /usr/local: names it and the fix" "/usr/local is writable by its group or by others" \
    "sudo chmod go-w"
/bin/chmod g-w "$R/usr/local"
/bin/mkdir -p "$W/elsewhere"
/bin/ln -s "$W/elsewhere" "$R/usr/local/libexec/secure-local-loophole"
invoke install.sh
expect_rc "a symlinked install folder: refused" 1
expect_has "a symlinked install folder: names it" "/usr/local/libexec/secure-local-loophole is a symlink"
/bin/rm -f "$R/usr/local/libexec/secure-local-loophole"
/bin/mv "$REPO/web/ui" "$W/ui.aside"
invoke install.sh
expect_rc "no web/ui: refused" 1
expect_has "no web/ui: says the daemon needs it" "<repo>/web/ui isn't a folder, and the daemon needs it"
/bin/mv "$W/ui.aside" "$REPO/web/ui"
/bin/ln -s /etc/hosts "$REPO/web/ui/lib/hosts.js"
invoke install.sh
expect_rc "a symlink in web/ui: refused" 1
expect_has "a symlink in web/ui: names it" "<repo>/web/ui/lib/hosts.js is a symlink"
/bin/rm -f "$REPO/web/ui/lib/hosts.js"
expect_no_calls "refusals: nothing ran"
invoke install.sh
expect_rc "the checks world, put back: the dry run succeeds" 0

world testroot
invoke install.sh --real
expect_rc "SLL_TEST_ROOT without --dry-run: refused" 1
expect_has "SLL_TEST_ROOT without --dry-run: says it's for the tests" "it is for the tests, with --dry-run only"
invoke uninstall.sh --real
expect_rc "uninstall, SLL_TEST_ROOT without --dry-run: refused" 1
if [[ ! -s $CALLS ]]; then
    ok "SLL_TEST_ROOT without --dry-run: nothing ran, not even sudo -k"
else
    not_ok "SLL_TEST_ROOT without --dry-run: nothing ran, not even sudo -k" "$(<"$CALLS")"
fi

world usage
invoke install.sh --frobnicate
expect_rc "install, an unknown argument: usage" 2
expect_has "install, an unknown argument: says which, and the usage" "unknown argument: --frobnicate" \
    "usage: scripts/install.sh [--dry-run] [--yes]"
invoke install.sh --help
expect_rc "install --help: exits 0" 0
expect_has "install --help: prints the usage" "usage: scripts/install.sh"
invoke uninstall.sh --nope
expect_rc "uninstall, an unknown argument: usage" 2
invoke uninstall.sh -h
expect_rc "uninstall -h: exits 0" 0
expect_has "uninstall -h: prints the usage" "usage: scripts/uninstall.sh [--purge] [--dry-run]"
expect_no_calls "usage: nothing ran"

# --------------------------------------------------------------------------------------------------------- uninstall

world uninstall
installed
invoke uninstall.sh
expect_rc "uninstall: the dry run succeeds" 0
expect_no_calls "uninstall: nothing ran"
expect_sudo_k_around "uninstall: sudo -k runs first and last"
expect_privilege_split "uninstall: root steps under sudo, the keychain and launchd yours"
expect_sudo_lines "uninstall: sudo only for the app's firewall entry, the plist and the folder, and -k/-v" \
    "+ /usr/bin/sudo -k" "+ /usr/bin/sudo -v" "+ /usr/bin/sudo $FW --remove $APP_Q" \
    "+ /usr/bin/sudo /bin/rm -f /Library/LaunchAgents/$LABEL.plist" "+ /usr/bin/sudo /bin/rm -rf $IDIR $IDIR.new" \
    "+ /usr/bin/sudo -k"
expect_has "uninstall: boots the daemon out as you" "+ /bin/launchctl bootout gui/$ME_UID/$LABEL"$'\n'
expect_plan_lacks "uninstall without --purge: keeps the keychain items, the state and the logs, all three" \
    "security" "Application Support" "Library/Logs"
expect_has "uninstall without --purge: says all three are kept together, and how to remove them for good" \
    "On this Mac, kept together: ~/Library/Application Support/secure-local-loophole, ~/Library/Logs/secure-local-loophole," \
    "and the keychain items" "(service local.secure-local-loophole) the state needs" \
    "install.sh picks up where this left off" "uninstall.sh --purge deletes all three" \
    "Settings › General › VPN & Device Management"
expect_lacks "uninstall without --purge: doesn't call the profiles useless" "They're useless now"
LOCATION_NOTE=("macOS keeps the app's Location permission, if it was ever given, and no script can remove it" \
    "in System Settings › Privacy & Security › Location Services (Secure Localhost Loophole). The entry may stay" \
    "listed after the app is gone, and does nothing then.")
expect_has "uninstall: the app's Location permission stays, and where to turn it off" "${LOCATION_NOTE[@]}"
expect_order "uninstall: the Location note is among what's left, at the end" "== Left" "${LOCATION_NOTE[0]}" \
    "That was the plan; nothing ran."
expect_order "uninstall: the order" "+ /usr/bin/sudo -k" "launchctl bootout" "+ /usr/bin/sudo -v" \
    "socketfilterfw --remove" "rm -f /Library/LaunchAgents" "rm -rf $IDIR" "+ /usr/bin/sudo -k" "== Left"
invoke uninstall.sh --purge
expect_rc "uninstall --purge: succeeds" 0
expect_has "uninstall --purge: the state and the logs, then the keychain items by their service, as you" \
    "+ /bin/rm -rf '~/Library/Application Support/secure-local-loophole'" \
    "+ /bin/rm -rf ~/Library/Logs/secure-local-loophole" \
    "+ /usr/bin/security delete-generic-password -s local.secure-local-loophole ~/Library/Keychains/login.keychain-db   # until none is left"
expect_order "uninstall --purge: the root files, then the state, then the keys (never state left without its keys)" \
    "rm -rf $IDIR" "+ /usr/bin/sudo -k" "== 3. --purge: the state folder and the logs" \
    "rm -rf '~/Library/Application Support/secure-local-loophole'" "rm -rf ~/Library/Logs/secure-local-loophole" \
    "== 4. --purge: the keychain items" "security delete-generic-password" "== Left"
expect_has "uninstall --purge: says what's left on the devices" "Settings › General ›" "VPN & Device Management" \
    "\"<host label>, SLL CA <n>\"" "SLL device (<name>)" "They're useless now: the keys behind them are gone."
expect_plan_lacks "uninstall --purge: nothing of yours under sudo" "sudo /bin/rm -rf '~" "sudo /bin/rm -rf ~" \
    "sudo /usr/bin/security"
expect_lacks "uninstall --purge: no word about kept folders" "On this Mac, kept"
expect_has "uninstall --purge: the Location note too" "${LOCATION_NOTE[@]}"
expect_no_calls "uninstall --purge: nothing ran"
printf 'bob\n' >"$R/.console"
invoke uninstall.sh
expect_rc "uninstall, not the user at the Mac's screen: a warning only" 0
expect_has "uninstall, not the user at the Mac's screen: warns" "warning: you (" "(bob)"

world uninstall-old
installed old
invoke uninstall.sh
expect_rc "uninstall, the old layout: the dry run succeeds" 0
expect_no_calls "uninstall, the old layout: nothing ran"
expect_sudo_lines "uninstall, the old layout: its bare loophole's firewall entry, none for its setup app; the whole folder" \
    "+ /usr/bin/sudo -k" "+ /usr/bin/sudo -v" "+ /usr/bin/sudo $FW --remove $IDIR/loophole" \
    "+ /usr/bin/sudo /bin/rm -f /Library/LaunchAgents/$LABEL.plist" "+ /usr/bin/sudo /bin/rm -rf $IDIR $IDIR.new" \
    "+ /usr/bin/sudo -k"
expect_has "uninstall, the old layout: the Location note all the same" "${LOCATION_NOTE[0]}"
# Both: the old layout's bare loophole left beside this layout's app.
write_stub "$R/usr/local/libexec/secure-local-loophole/$APP_NAME/Contents/MacOS/loophole"
invoke uninstall.sh
expect_order "uninstall, both layouts' executables there: both entries go, before the files" \
    "+ /usr/bin/sudo $FW --remove $APP_Q" "+ /usr/bin/sudo $FW --remove $IDIR/loophole" \
    "+ /usr/bin/sudo /bin/rm -f /Library/LaunchAgents/$LABEL.plist" "+ /usr/bin/sudo /bin/rm -rf $IDIR $IDIR.new"

world uninstall-nothing
invoke uninstall.sh
expect_rc "uninstall, nothing installed: the dry run succeeds" 0
expect_has "uninstall, nothing installed: no daemon, no firewall entry by either layout's path; the rest as ever" \
    "not loaded" \
    "no $IDIR/$APP_NAME/Contents/MacOS/loophole, nor the old layout's $IDIR/loophole, so no firewall entry by their paths" \
    "+ /usr/bin/sudo /bin/rm -rf $IDIR $IDIR.new"
expect_plan_lacks "uninstall, nothing installed: no bootout, no socketfilterfw, no keychain" "launchctl bootout" \
    "socketfilterfw" "security"

# --------------------------------------------------------------------- sourced: the steps a dry run only prints

# Each runs in a subshell, with the fake root's paths and DRY_RUN=0, against stubs written into this world. The
# counts go to a file, since the subshells can't change PASS and FAIL.
world sourced
printf '%d %d\n' "$PASS" "$FAIL" >"$T/counts"
sourced_install() {
    set +e
    read -r PASS FAIL <"$T/counts"
    # shellcheck source=install.sh
    source "$SCRIPTS/install.sh"
    set_paths "$R"
    ROOT_UID=$ME_UID MY_UID=$ME_UID DRY_RUN=0 FAILED=0 LOG_DIR=$H/Library/Logs/secure-local-loophole
    HAD_INSTALL=0 HAD_OLD_LAYOUT=0

    counter_stub() { # PATH OK_AFTER LINE: fails until its OK_AFTER-th call (0: never), then prints LINE and succeeds
        write_script "$1" "n=\$((\$(cat $(printf %q "$1.n") 2>/dev/null || echo 0) + 1))" \
            "printf '%s\n' \"\$n\" >$(printf %q "$1.n")" \
            "if (($2 > 0 && n >= $2)); then printf '%s\n' $(printf %q "$3"); exit 0; fi" \
            "echo 'loophole 0.1.0: not answering on 127.0.0.1:9171'; exit 1"
    }
    calls_of() { cat "$1.n" 2>/dev/null || echo 0; }
    write_script "$W/nap" '/bin/sleep 0.05'

    # wait_for_status: polls until loophole status answers, then shows what it said; gives up at the deadline.
    counter_stub "$W/status3" 3 "loophole 0.1.0, on 127.0.0.1:9171: running"
    out=$(LOOPHOLE=$W/status3 SLEEP=$W/nap wait_for_status 2>&1) && rc=0 || rc=$?
    if ((rc == 0)) && [[ $out == *"running"* && $(calls_of "$W/status3") == 3 ]]; then
        ok "wait_for_status: polls loophole status until it answers, then shows it"
    else
        not_ok "wait_for_status: polls until it answers" "exit $rc, calls $(calls_of "$W/status3"): $out"
    fi
    counter_stub "$W/status0" 0 ""
    out=$(LOOPHOLE=$W/status0 SLEEP=$W/nap STATUS_WAIT_SECONDS=1 wait_for_status 2>&1) && rc=0 || rc=$?
    if ((rc == 1)) && [[ $out == *"didn't answer within 1 s"* && $out == *"not answering"* ]]; then
        ok "wait_for_status: gives up at the deadline, with what status said and where to look"
    else
        not_ok "wait_for_status: gives up at the deadline" "exit $rc: $out"
    fi

    # bootstrap: launchd can refuse just after a bootout; it tries again, five times in all.
    counter_stub "$W/launchctl3" 3 ""
    out=$(LAUNCHCTL=$W/launchctl3 SLEEP=$W/nap PLIST=/nonexistent.plist bootstrap 2>&1) && rc=0 || rc=$?
    if ((rc == 0)) && [[ $(calls_of "$W/launchctl3") == 3 ]]; then
        ok "bootstrap: tries again when launchd refuses at first"
    else
        not_ok "bootstrap: tries again" "exit $rc, calls $(calls_of "$W/launchctl3"): $out"
    fi
    counter_stub "$W/launchctl0" 0 ""
    out=$(LAUNCHCTL=$W/launchctl0 SLEEP=$W/nap PLIST=/nonexistent.plist bootstrap 2>&1) && rc=0 || rc=$?
    if ((rc == 1)) && [[ $(calls_of "$W/launchctl0") == 5 && $out == *"launchctl bootstrap failed"* ]]; then
        ok "bootstrap: stops after five refusals, and says where to look"
    else
        not_ok "bootstrap: stops after five refusals" "exit $rc, calls $(calls_of "$W/launchctl0"): $out"
    fi

    # verify_new_tree: what the daemon checks at start, on a tree "root" (this user, in the fake root) owns.
    tree_of() { # DIR: a whole tree, as install.sh assembles it, closed to others: the app, the daemon its executable
        /bin/mkdir -p "$1/$APP_NAME/Contents/MacOS" "$1/web/device"
        printf 'x\n' >"$1/$APP_NAME/Contents/MacOS/loophole"
        printf '<plist/>\n' >"$1/$APP_NAME/Contents/Info.plist"
        printf 'x\n' >"$1/web/device/setup.html"
        printf '<plist/>\n' >"$1/$LABEL.plist"
        printf '%s\n' "$ME_UID" >"$1/installer-uid"
        /bin/chmod -R u=rwX,go=rX "$1"
    }
    new=$W/checked.new
    exe="$new/$APP_NAME/Contents/MacOS/loophole"
    tree_of "$new"
    verified() { out=$(verify_new_tree "$new" 2>&1) && rc=0 || rc=$?; }
    verified
    if ((rc == 0)); then ok "verify_new_tree: a root-owned tree, closed to others, passes"; else
        not_ok "verify_new_tree: a root-owned tree passes" "$out"; fi
    wipe "$exe"
    verified
    if ((rc == 1)) && [[ $out == *"Contents/MacOS/loophole"* ]]; then
        ok "verify_new_tree: the app's executable, loophole, must be there"
    else
        not_ok "verify_new_tree: the app's executable, loophole, must be there" "exit $rc: $out"
    fi
    /bin/mkdir -m 755 "$exe"
    verified
    if ((rc == 1)) && [[ $out == *"Contents/MacOS/loophole isn't a plain file (it's a Directory)"* ]]; then
        ok "verify_new_tree: the app's executable must be a plain file"
    else
        not_ok "verify_new_tree: the app's executable must be a plain file" "exit $rc: $out"
    fi
    wipe "$exe"
    printf 'x\n' >"$exe"
    printf 'x\n' >"$new/loophole"
    verified
    if ((rc == 1)) && [[ $out == *"checked.new/loophole is there: a bare daemon beside the app is the old layout's"* ]]; then
        ok "verify_new_tree: the old layout's bare loophole at the tree's root is refused"
    else
        not_ok "verify_new_tree: the old layout's bare loophole at the tree's root is refused" "exit $rc: $out"
    fi
    wipe "$new/loophole"
    printf 'x\n' >"$new/$APP_NAME/Contents/MacOS/loophole-setup"
    verified
    if ((rc == 1)) && [[ $out == *"MacOS/loophole-setup is there: the app's only executable is loophole"* ]]; then
        ok "verify_new_tree: the old setup app's loophole-setup beside the executable is refused"
    else
        not_ok "verify_new_tree: the old setup app's loophole-setup is refused" "exit $rc: $out"
    fi
    wipe "$new/$APP_NAME/Contents/MacOS/loophole-setup"
    printf 'x\n' >"$new/$APP_NAME/Contents/MacOS/.helper"
    verified
    if ((rc == 1)) && [[ $out == *"MacOS/.helper is there: the app's only executable is loophole"* ]]; then
        ok "verify_new_tree: any other file beside the executable is refused, a dotfile too"
    else
        not_ok "verify_new_tree: any other file beside the executable is refused" "exit $rc: $out"
    fi
    wipe "$new/$APP_NAME/Contents/MacOS/.helper"
    /bin/mkdir -m 755 "$new/$APP_NAME/Contents/MacOS/Helpers"
    verified
    if ((rc == 1)) && [[ $out == *"MacOS/Helpers is there"* ]]; then
        ok "verify_new_tree: a folder beside the executable is refused"
    else
        not_ok "verify_new_tree: a folder beside the executable is refused" "exit $rc: $out"
    fi
    wipe "$new/$APP_NAME/Contents/MacOS/Helpers"
    verified
    if ((rc == 0)); then ok "verify_new_tree: the app put back, the tree passes"; else
        not_ok "verify_new_tree: the app put back, the tree passes" "$out"; fi
    /bin/chmod g+w "$new/web/device/setup.html"
    verified
    if ((rc == 1)) && [[ $out == *"web/device/setup.html isn't root-owned and closed to others"* ]]; then
        ok "verify_new_tree: a group-writable web file is refused"
    else
        not_ok "verify_new_tree: a group-writable web file is refused" "exit $rc: $out"
    fi
    /bin/chmod g-w "$new/web/device/setup.html"
    /bin/ln -s /etc/hosts "$new/web/device/hosts"
    verified
    if ((rc == 1)) && [[ $out == *"is a symlink"* ]]; then ok "verify_new_tree: a symlink is refused"; else
        not_ok "verify_new_tree: a symlink is refused" "exit $rc: $out"; fi
    wipe "$new/web/device/hosts" "$new/$APP_NAME/Contents/Info.plist"
    verified
    if ((rc == 1)) && [[ $out == *"Info.plist"* ]]; then ok "verify_new_tree: the app's Info.plist must be there"; else
        not_ok "verify_new_tree: the app's Info.plist must be there" "exit $rc: $out"; fi
    printf '<plist/>\n' >"$new/$APP_NAME/Contents/Info.plist"
    wipe "$new/$LABEL.plist"
    /bin/ln -s /etc/hosts "$new/$LABEL.plist"
    verified
    if ((rc == 1)) && [[ $out == *"$LABEL.plist is a symlink"* ]]; then
        ok "verify_new_tree: a symlinked LaunchAgent is refused"
    else
        not_ok "verify_new_tree: a symlinked LaunchAgent is refused" "exit $rc: $out"
    fi
    wipe "$new/$LABEL.plist"
    verified
    if ((rc == 1)) && [[ $out == *"$LABEL.plist"* ]]; then ok "verify_new_tree: the LaunchAgent must be there"; else
        not_ok "verify_new_tree: the LaunchAgent must be there" "exit $rc: $out"; fi
    printf '<plist/>\n' >"$new/$LABEL.plist"
    printf '%s\n' $((ME_UID + 1)) >"$new/installer-uid"
    verified
    if ((rc == 1)) && [[ $out == *"installer-uid doesn't hold your uid ($ME_UID) and a newline"* ]]; then
        ok "verify_new_tree: a uid file naming another account is refused"
    else
        not_ok "verify_new_tree: a uid file naming another account is refused" "exit $rc: $out"
    fi
    printf '%s\n\n' "$ME_UID" >"$new/installer-uid"
    verified
    if ((rc == 1)) && [[ $out == *"installer-uid doesn't hold your uid"* ]]; then
        ok "verify_new_tree: a uid file with more than the uid and a newline is refused, as loophole serve would"
    else
        not_ok "verify_new_tree: a uid file with more than the uid is refused" "exit $rc: $out"
    fi
    printf '%s\n' "$ME_UID" >"$new/installer-uid"
    /bin/chmod g+w "$new/installer-uid"
    verified
    if ((rc == 1)) && [[ $out == *"installer-uid isn't root-owned and closed to others"* ]]; then
        ok "verify_new_tree: a group-writable uid file is refused"
    else
        not_ok "verify_new_tree: a group-writable uid file is refused" "exit $rc: $out"
    fi
    /bin/chmod g-w "$new/installer-uid"
    verified
    if ((rc == 0)); then ok "verify_new_tree: the tree, put back, passes"; else
        not_ok "verify_new_tree: the tree, put back, passes" "$out"; fi
    wipe "$new/installer-uid"
    verified
    if ((rc == 1)) && [[ $out == *"installer-uid"* ]]; then ok "verify_new_tree: the uid file must be there"; else
        not_ok "verify_new_tree: the uid file must be there" "exit $rc: $out"; fi
    printf '%s\n' "$ME_UID" >"$new/installer-uid"
    /bin/mv "$new" "$W/checked.real"
    /bin/ln -s "$W/checked.real" "$new"
    verified
    if ((rc == 1)) && [[ $out == *"checked.new isn't a folder after the copy"* ]]; then
        ok "verify_new_tree: the copy itself a symlink is refused"
    else
        not_ok "verify_new_tree: the copy itself a symlink is refused" "exit $rc: $out"
    fi

    # step_install, run for real against the fake root: sudo runs what it's given, cp, rm and mv are the real ones,
    # chown and chmod record their call and change nothing (so a group-writable file stays one). A bad copy stops it
    # before the installed copy is touched.
    lib=$R/usr/local/libexec/secure-local-loophole
    write_script "$W/sudo-run" "printf 'sudo %s\n' \"\$*\" >>$(printf %q "$W/root.log")" 'exec "$@"'
    write_script "$W/noop" "printf '%s %s\n' \"\${0##*/}\" \"\$*\" >>$(printf %q "$W/root.log")"
    installing() { # [UMASK]: the old install in place, then step_install
        wipe "$lib"
        /bin/mkdir -p "$lib"
        printf 'the old install\n' >"$lib/old"
        : >"$W/root.log"
        out=$(umask "${1:-022}" && SUDO=$W/sudo-run CP=/bin/cp RM=/bin/rm MV=/bin/mv CHOWN=$W/noop CHMOD=$W/noop \
            CODESIGN=$W/noop SOCKETFILTERFW=$W/noop STAGE=$W/stage TREE=$W/stage/secure-local-loophole \
            step_install 2>&1) && rc=0 || rc=$?
    }
    swapped_nothing() { [[ -f $lib/old ]] && ! /usr/bin/grep -q -e "^sudo /bin/rm -rf $lib\$" -e "^sudo /bin/mv " "$W/root.log"; }
    wipe "$lib.new" "$W/stage"
    tree_of "$W/stage/secure-local-loophole"
    /bin/chmod g+w "$W/stage/secure-local-loophole/web/device/setup.html"
    installing 000 # so cp keeps the group's write bit, as if the chmod hadn't taken
    if ((rc == 1)) && [[ $out == *"isn't root-owned and closed to others after the copy"* ]] && swapped_nothing; then
        ok "step_install: a bad copy is refused before the swap, and the installed copy stays as it was"
    else
        not_ok "step_install: a bad copy is refused before the swap" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi
    /bin/chmod g-w "$W/stage/secure-local-loophole/web/device/setup.html"
    /bin/ln -s /etc/hosts "$W/stage/secure-local-loophole/web/device/hosts"
    installing
    if ((rc == 1)) && [[ $out == *"hosts is a symlink"* ]] && swapped_nothing; then
        ok "step_install: a symlink you staged is copied as a symlink, then refused before the swap"
    else
        not_ok "step_install: a staged symlink is refused before the swap" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi
    wipe "$W/stage/secure-local-loophole/web/device/hosts"
    installing
    if ((rc == 0)) && [[ ! -e $lib/old && ! -e $lib.new && -f $lib/$LABEL.plist &&
        -f $lib/$APP_NAME/Contents/MacOS/loophole ]] && ! /usr/bin/grep -q socketfilterfw "$W/root.log"; then
        ok "step_install: a good copy is checked, then swapped in; no firewall entry touched"
    else
        not_ok "step_install: a good copy is swapped in" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi

    # The upgrade from the old layout, for real: the old bare loophole's firewall entry goes while the file is still
    # there (the firewall stub says whether it is), then the whole folder is swapped, the old files with it.
    write_script "$W/fw" "printf 'socketfilterfw %s %s\n' \"\$*\" \"\$([[ -f \$2 ]] && echo there || echo gone)\" >>$(printf %q "$W/root.log")"
    upgrading() {
        wipe "$lib"
        /bin/mkdir -p "$lib/$APP_NAME/Contents/MacOS"
        printf 'the old daemon\n' >"$lib/loophole"
        printf 'the old setup app\n' >"$lib/$APP_NAME/Contents/MacOS/loophole-setup"
        : >"$W/root.log"
        out=$(SUDO=$W/sudo-run CP=/bin/cp RM=/bin/rm MV=/bin/mv CHOWN=$W/noop CHMOD=$W/noop CODESIGN=$W/noop \
            SOCKETFILTERFW=$W/fw HAD_OLD_LAYOUT=1 STAGE=$W/stage TREE=$W/stage/secure-local-loophole \
            step_install 2>&1) && rc=0 || rc=$?
    }
    upgrading
    fw_line=$(/usr/bin/grep -n '^socketfilterfw ' "$W/root.log" | /usr/bin/cut -d: -f1)
    rm_line=$(/usr/bin/grep -nx "sudo /bin/rm -rf $lib" "$W/root.log" | /usr/bin/cut -d: -f1)
    if ((rc == 0)) && /usr/bin/grep -qx "socketfilterfw --remove $lib/loophole there" "$W/root.log" &&
        [[ -n $fw_line && -n $rm_line ]] && ((fw_line < rm_line)) &&
        [[ ! -e $lib/loophole && ! -e $lib/$APP_NAME/Contents/MacOS/loophole-setup &&
        -f $lib/$APP_NAME/Contents/MacOS/loophole && $out == *"the old layout goes with the old folder"* ]]; then
        ok "step_install, the old layout: its firewall entry goes while its loophole is there, then the swap takes the old files"
    else
        not_ok "step_install, the old layout: firewall entry, then the swap" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi

    # step_agent: the LaunchAgent goes into place from the installed copy only, a plain file.
    agent() {
        : >"$W/root.log"
        out=$(SUDO=$W/noop step_agent 2>&1) && rc=0 || rc=$?
    }
    agent
    if ((rc == 0)) && [[ $(<"$W/root.log") == "noop $INSTALL -o root -g wheel -m 644 $lib/$LABEL.plist $PLIST" ]]; then
        ok "step_agent: installs the LaunchAgent from the installed, root-owned copy"
    else
        not_ok "step_agent: installs from the installed copy" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi
    wipe "$lib/$LABEL.plist"
    /bin/ln -s /etc/hosts "$lib/$LABEL.plist"
    agent
    if ((rc == 1)) && [[ $out == *"$LABEL.plist isn't a plain file"* && ! -s $W/root.log ]]; then
        ok "step_agent: a symlinked LaunchAgent is refused, and root reads nothing"
    else
        not_ok "step_agent: a symlinked LaunchAgent is refused" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi
    wipe "$lib/$LABEL.plist"
    agent
    if ((rc == 1)) && [[ $out == *"$LABEL.plist isn't a plain file"* && ! -s $W/root.log ]]; then
        ok "step_agent: a missing LaunchAgent is refused"
    else
        not_ok "step_agent: a missing LaunchAgent is refused" "exit $rc: $out"$'\n'"$(<"$W/root.log")"
    fi

    # step_location (9), for real: ipconfig answers as the world's probe does (en0 a Wi-Fi whose name is <redacted>);
    # open is a stub that writes the report it's given to the --out path it's handed, then exits as told; mktemp,
    # plutil and rm are the real ones. The report must be a temporary file under TMPDIR (given with a trailing /),
    # outside the checkout, made before open ran, and gone afterwards, with nothing else left there.
    export SLL_TEST_ROOT=$R SLL_TEST_CALLS=$CALLS SLL_TEST_PROBES=$PROBES
    no_ifaces
    iface en0 WiFi TRUE '<redacted>'
    loc_tmp=$W/loc-tmp
    /bin/mkdir -p "$loc_tmp"
    # shellcheck disable=SC2016 # the stub's own code, expanded when it runs
    write_script "$W/open" "printf '%s\n' \"\$@\" >$(printf %q "$W/open.argv")" \
        'out=""; prev=""; for a in "$@"; do if [[ $prev == --out ]]; then out=$a; fi; prev=$a; done' \
        "if [[ -f \$out ]]; then echo made >$(printf %q "$W/open.made"); fi" \
        "if [[ -f $(printf %q "$W/open.report") ]]; then /bin/cat $(printf %q "$W/open.report") >\"\$out\"; fi" \
        "exit \$(/bin/cat $(printf %q "$W/open.rc"))"
    loc_report() { # STATUS READABLE: one line of JSON, keys sorted, as location-request writes it
        printf '{"asked":true,"format":"sll/location-request/1","ssid_readable":%s,"status":"%s",' "$2" "$1"
        printf '"wifi_interfaces":["en0"]}'
    }
    located() { # REPORT [OPEN_EXIT]: step_location, open writing REPORT (empty: nothing) and exiting OPEN_EXIT (0)
        wipe "$W/open.argv" "$W/open.made" "$W/open.report"
        if [[ -n $1 ]]; then printf '%s\n' "$1" >"$W/open.report"; fi
        printf '%s\n' "${2:-0}" >"$W/open.rc"
        out=$(FAILED=0 LOCATION_SUMMARY="" LOCATION_REPORT="" &&
            TMPDIR=$loc_tmp/ OPEN=$W/open MKTEMP=/usr/bin/mktemp PLUTIL=/usr/bin/plutil RM=/bin/rm PKG=$REPO \
                step_location 2>&1 &&
            printf 'FAILED=%s\nsummary: %s\n' "$FAILED" "$LOCATION_SUMMARY") && rc=0 || rc=$?
        sent=$(/usr/bin/sed -n 7p "$W/open.argv" 2>/dev/null) || sent=""
    }
    loc_expect() { # NAME FRAGMENT...: the step returned, its report was a temporary file as above, and its output has
        # every FRAGMENT
        local f absent="" in_tmp
        in_tmp=("$loc_tmp"/*)
        for f in "${@:2}"; do [[ $out == *"$f"* ]] || absent+="missing: $f"$'\n'; done
        if ((rc == 0)) && [[ -z $absent && $sent == "$loc_tmp"/sll-location.* && $sent != "$REPO"/* &&
            -f $W/open.made && ! -e $sent ]] && ((${#in_tmp[@]} == 0)); then
            ok "$1"
        else
            not_ok "$1" "${absent}exit $rc, --out ${sent:-none} ($([[ -f $W/open.made ]] && echo made first ||
                echo not made first)), left in TMPDIR: ${in_tmp[*]-nothing}"$'\n'"$out"
        fi
    }
    located "$(loc_report authorized true)"
    loc_expect "step_location, authorized and the name readable: allowed, and the daemon reads it" \
        "Location: allowed, and the daemon reads the Wi-Fi's name." "FAILED=0" \
        "summary: allowed, and the daemon reads the Wi-Fi's name"
    fmt "$W/open" -W -n "$APP" --args location-request --out "$sent"
    if [[ $(<"$W/open.argv") == "-W"$'\n'"-n"$'\n'"$APP"$'\n'"--args"$'\n'"location-request"$'\n'"--out"$'\n'"$sent" &&
        $sent == "$loc_tmp"/sll-location.?????? && $out == *"+ $REPLY   # waits until it exits"* ]]; then
        ok "step_location: open got exactly -W -n <the app> --args location-request --out <the report>, as shown"
    else
        not_ok "step_location: open's argv" "$(<"$W/open.argv")"$'\n'"$out"
    fi
    located "$(loc_report authorized false)"
    loc_expect "step_location, authorized but the name not readable: allowed, and the admin page says more" \
        "Location: allowed, but the Wi-Fi's name still isn't readable here: the admin page says more." "FAILED=0"
    located "$(loc_report denied false)"
    loc_expect "step_location, denied: macOS won't ask again, and where to turn it on" \
        "Location: denied, and macOS won't ask again. To allow it, turn it on in System Settings › Privacy &" \
        "Security › Location Services (Secure Localhost Loophole)." "FAILED=0"
    located "$(loc_report off false)"
    loc_expect "step_location, off: Location Services are off for the whole Mac, where to turn them on, then what" \
        "Location Services are off for the whole Mac. Turn them on in System Settings › Privacy & Security ›" \
        "Location Services, then run install.sh again, or use Ask for Location on the admin page." "FAILED=0"
    located "$(loc_report restricted false)"
    loc_expect "step_location, restricted: by a configuration profile or parental controls" \
        "Location: restricted by a configuration profile or parental controls" "FAILED=0"
    located "$(loc_report not_determined false)"
    loc_expect "step_location, not determined: no answer within 2 minutes, and the admin page asks again" \
        "Location: no answer within 2 minutes. Ask for Location on the admin page asks again." "FAILED=0"
    located "$(loc_report unknown false)"
    loc_expect "step_location, unknown: a warning that macOS didn't say, and what to do; a step failed" \
        "warning: macOS didn't say whether Secure Localhost Loophole may use Location (Core Location gave location-request no answer)." \
        "its Ask for Location asks again; or run install.sh again." "FAILED=1" "summary: macOS didn't say (above)"
    located ""
    loc_expect "step_location, no report written: the same warning" \
        "warning: macOS didn't say whether Secure Localhost Loophole may use Location (location-request wrote no answer)." \
        "FAILED=1"
    located "not a report"
    loc_expect "step_location, an unreadable report: the same warning" \
        "warning: macOS didn't say whether Secure Localhost Loophole may use Location (its answer was unreadable)." \
        "FAILED=1"
    located '{"format":"sll/location-request/2","ssid_readable":true,"status":"authorized"}'
    loc_expect "step_location, a report of another format: unreadable, not taken for an answer" \
        "(its answer was unreadable)" "FAILED=1"
    located "" 1
    loc_expect "step_location, open failing: a warning, the install not failed hard, and the report gone all the same" \
        "warning: open failed (exit 1, above), so macOS didn't ask: the admin page's Ask for Location asks" "FAILED=1" \
        "summary: not asked: open failed (above)"
    loc_report authorized true >"$W/open.report"
    printf '0\n' >"$W/open.rc"
    out=$(FAILED=0 LOCATION_SUMMARY="" LOCATION_REPORT="" &&
        TMPDIR=$loc_tmp OPEN=$W/open MKTEMP=/usr/bin/mktemp PLUTIL=/usr/bin/plutil RM=/bin/rm PKG=$REPO \
            step_location >/dev/null 2>&1 && step_done 2>&1) && rc=0 || rc=$?
    if ((rc == 0)) && [[ $out == *"${LOC_DONE}  allowed, and the daemon reads the Wi-Fi's name."$'\n'"Next:"* ]]; then
        ok "step_done: says the install asks at its end when macOS hides the name, and what step 9's answer was"
    else
        not_ok "step_done: says what step 9's answer was" "exit $rc: $out"
    fi
    leftover=$(/usr/bin/mktemp "$loc_tmp/sll-location.XXXXXX")
    out=$(LOCATION_REPORT=$leftover SUDO_ASKED=0 CURRENT_STEP="" RM=/bin/rm on_exit 2>&1) && rc=0 || rc=$?
    if ((rc == 0)) && [[ ! -e $leftover ]]; then
        ok "on_exit: a report still there (the install stopped while open waited) is removed"
    else
        not_ok "on_exit: a report still there is removed" "exit $rc: $out"
    fi
    if [[ ! -s $CALLS ]]; then ok "step_location: no tool of the fake root's ran but ipconfig, a probe"; else
        not_ok "step_location: no tool of the fake root's ran but ipconfig" "$(<"$CALLS")"; fi
    printf '%d %d\n' "$PASS" "$FAIL" >"$T/counts"
}
sourced_uninstall() {
    set +e
    read -r PASS FAIL <"$T/counts"
    # shellcheck source=uninstall.sh
    source "$SCRIPTS/uninstall.sh"
    set_paths "$R"
    MY_UID=$ME_UID DRY_RUN=0 KEYCHAIN=$H/Library/Keychains/login.keychain-db

    # delete_keychain_items: security deletes one item a call, then says 44 (none found).
    keychain_stub() { # ITEMS LAST_EXIT: a security that deletes ITEMS items (device-signing, ca-1, ...), then exits LAST_EXIT
        write_script "$W/security" "n=\$((\$(cat $(printf %q "$W/security.n") 2>/dev/null || echo 0) + 1))" \
            "printf '%s\n' \"\$n\" >$(printf %q "$W/security.n")" \
            "printf '%s\n' \"\$*\" >>$(printf %q "$W/security.args")" \
            "if ((n == 1 && $1 > 0)); then printf '    \"acct\"<blob>=\"device-signing\"\n'; exit 0; fi" \
            "if ((n <= $1)); then printf '    \"acct\"<blob>=\"ca-%s\"\n' \$((n - 1)); exit 0; fi" \
            "exit $2"
        /bin/rm -f "$W/security.n" "$W/security.args"
    }
    deleted() { out=$(FAILED=0 && SECURITY=$W/security delete_keychain_items 2>&1 && echo "FAILED=$FAILED") && rc=0 || rc=$?; }
    keychain_stub 3 44
    deleted
    if [[ $out == *"deleted 3: device-signing ca-1 ca-2"* && $out == *"FAILED=0"* ]] &&
        [[ $(/usr/bin/sort -u "$W/security.args") == "delete-generic-password -s local.secure-local-loophole $KEYCHAIN" ]]; then
        ok "delete_keychain_items: every item of the service, from the login keychain, until none is left"
    else
        not_ok "delete_keychain_items: every item, until none is left" "$out"$'\n'"$(cat "$W/security.args")"
    fi
    keychain_stub 0 44
    deleted
    if [[ $out == *"   none"* && $out == *"FAILED=0"* ]]; then ok "delete_keychain_items: none there is no error"; else
        not_ok "delete_keychain_items: none there is no error" "$out"; fi
    keychain_stub 1 51
    deleted
    if [[ $out == *"couldn't delete a local.secure-local-loophole item (security exit 51)"* && $out == *"FAILED=1"* ]]; then
        ok "delete_keychain_items: another failure is a warning, and fails the uninstall at the end"
    else
        not_ok "delete_keychain_items: another failure is a warning" "$out"
    fi
    keychain_stub 1000 0
    deleted
    if [[ $out == *"deleted 64 items and stopped"* && $out == *"FAILED=1"* ]]; then
        ok "delete_keychain_items: stops at 64, and says so"
    else
        not_ok "delete_keychain_items: stops at 64" "$out"
    fi
    printf '%d %d\n' "$PASS" "$FAIL" >"$T/counts"
}
( sourced_install ) || true
( sourced_uninstall ) || true
read -r PASS FAIL <"$T/counts"

# ---------------------------------------------------------------------------- the plist templates, the entitlements

AGENT=$PACKAGE/Support/$LABEL.plist
INFO=$PACKAGE/Support/Info.plist
ENTITLEMENTS=$PACKAGE/Support/loophole.entitlements
pl() { /usr/bin/plutil -extract "$1" raw -o - "$2" 2>/dev/null || echo "<missing>"; }
for f in "$AGENT" "$INFO" "$ENTITLEMENTS"; do
    if /usr/bin/plutil -lint "$f" >/dev/null; then ok "plutil -lint ${f##*/}"; else not_ok "plutil -lint ${f##*/}"; fi
done
got="$(pl Label "$AGENT")|$(pl ProgramArguments.0 "$AGENT")|$(pl ProgramArguments.1 "$AGENT")"
got+="|$(pl ProgramArguments.2 "$AGENT")|$(pl LimitLoadToSessionType "$AGENT")|$(pl RunAtLoad "$AGENT")"
got+="|$(/usr/bin/plutil -extract KeepAlive json -o - "$AGENT" 2>/dev/null || echo "<missing>")"
got+="|$(pl ThrottleInterval "$AGENT")|$(pl ProcessType "$AGENT")|$(pl Umask "$AGENT")"
want="$LABEL|$IDIR/$APP_NAME/Contents/MacOS/loophole|serve|<missing>|Aqua|true|{\"SuccessfulExit\":false}|10|Interactive|63"
if [[ $got == "$want" ]]; then
    ok "the LaunchAgent: label, the app's executable serving, Aqua only, run at load, kept alive unless it exits 0, throttled, interactive, umask 077"
else
    not_ok "the LaunchAgent: label, program, Aqua only, ..." "want: $want"$'\n'"got:  $got"
fi
/bin/cp "$AGENT" "$T/agent.plist"
/usr/bin/plutil -replace StandardOutPath -string "/Users/alice/Library/Logs/secure-local-loophole/launchd.log" "$T/agent.plist"
/usr/bin/plutil -replace StandardErrorPath -string "/Users/alice/Library/Logs/secure-local-loophole/launchd.log" "$T/agent.plist"
if [[ $(pl StandardOutPath "$AGENT") == @LOG_DIR@/launchd.log ]] && /usr/bin/plutil -lint "$T/agent.plist" >/dev/null &&
    ! /usr/bin/grep -q '@LOG_DIR@' "$T/agent.plist" &&
    [[ $(pl StandardErrorPath "$T/agent.plist") == /Users/alice/Library/Logs/secure-local-loophole/launchd.log ]]; then
    ok "the LaunchAgent: rendered as install.sh does, no placeholder is left"
else
    not_ok "the LaunchAgent: rendered as install.sh does, no placeholder is left" "$(<"$T/agent.plist")"
fi
got="$(pl CFBundleIdentifier "$INFO")|$(pl CFBundleName "$INFO")|$(pl CFBundleDisplayName "$INFO")"
got+="|$(pl CFBundleExecutable "$INFO")|$(pl CFBundlePackageType "$INFO")|$(pl LSUIElement "$INFO")"
got+="|$(pl LSMinimumSystemVersion "$INFO")"
want="local.secure-local-loophole|Secure Localhost Loophole|Secure Localhost Loophole|loophole|APPL|true|26.0"
if [[ $got == "$want" ]]; then
    ok "the app's Info.plist: identifier, the name the Touch ID sheet and the Location prompt show, the daemon its executable, no Dock icon, macOS 26"
else
    not_ok "the app's Info.plist" "want: $want"$'\n'"got:  $got"
fi
empty=""
for k in NSLocationUsageDescription NSLocationWhenInUseUsageDescription; do
    v=$(pl "$k" "$INFO")
    if [[ $v == "<missing>" || -z ${v//[[:space:]]/} ]]; then empty+=" $k"; fi
done
if [[ -z $empty ]]; then ok "the app's Info.plist: the Location prompt's words, both keys"; else
    not_ok "the app's Info.plist: the Location prompt's words" "missing or empty:$empty"; fi
got=$(/usr/bin/plutil -convert json -o - "$ENTITLEMENTS" 2>/dev/null || echo "<unreadable>")
if [[ $got == '{"com.apple.security.personal-information.location":true}' ]]; then
    ok "the entitlements: Location, true, and nothing else"
else
    not_ok "the entitlements: Location, true, and nothing else" "got: $got"
fi

# --------------------------------------------------------------------- the names the Swift code compiles in

swift_string() { # FILE NAME: the string literal `static let NAME = "..."` holds, with a leading `root + ` resolved
    local line value
    line=$(/usr/bin/grep -E "static let $2 = " "$PACKAGE/$1" | /usr/bin/head -n 1)
    value=${line#*= }
    if [[ $value =~ ^([A-Za-z]+)\ \+\ (.*)$ ]]; then value=$(swift_string "$1" "${BASH_REMATCH[1]}")${BASH_REMATCH[2]}; fi
    value=${value//\"/}
    printf '%s' "$value"
}
if (
    SCRIPT_NAME=test-install-scripts.sh
    # shellcheck source=lib/common.sh
    source "$PACKAGE/scripts/lib/common.sh"
    set_paths ""
    got="$LIB|$LOOPHOLE|$APP|$APP/Contents/Info.plist|$LIB/web|$AGENT_LABEL|$PLIST|$KEYCHAIN_SERVICE"
    got+="|$INSTALLER_UID"
    want="$(swift_string Sources/SLLSetup/TrustedPath.swift root)|$(swift_string Sources/SLLSetup/TrustedPath.swift daemonExecutable)"
    want+="|$(swift_string Sources/SLLSetup/TrustedPath.swift appBundle)|$(swift_string Sources/SLLSetup/TrustedPath.swift appInfoPlist)"
    want+="|$(swift_string Sources/SLLSetup/TrustedPath.swift webRoot)|$(swift_string Sources/SLLDaemon/Paths.swift launchAgentLabel)"
    want+="|$(swift_string Sources/SLLDaemon/Paths.swift launchAgentPlist)|$(swift_string Sources/SLLDaemon/Paths.swift keychainService)"
    want+="|$(swift_string Sources/SLLSetup/TrustedPath.swift installerUID)"
    if [[ $got == "$want" ]]; then exit 0; fi
    printf 'want: %s\ngot:  %s\n' "$want" "$got" >"$T/names"
    exit 1
); then
    ok "the scripts' paths (the uid file's among them), label and keychain service are the ones the Swift code compiles in"
else
    not_ok "the scripts' paths, label and keychain service are the ones the Swift code compiles in" "$(cat "$T/names")"
fi
exe=$(swift_string Sources/SLLSetup/TrustedPath.swift daemonExecutable)
bundle=$(swift_string Sources/SLLSetup/TrustedPath.swift appBundle)
if [[ $(pl CFBundleExecutable "$INFO") == "${exe##*/}" && $exe == "$bundle/Contents/MacOS/${exe##*/}" &&
    "$(pl CFBundleName "$INFO").app" == "${bundle##*/}" ]]; then
    ok "the app's Info.plist: its executable is InstallPaths.daemonExecutable's name, its CFBundleName the bundle's folder's"
else
    not_ok "the app's Info.plist names the executable and the bundle InstallPaths compiles in" \
        "CFBundleExecutable $(pl CFBundleExecutable "$INFO"), CFBundleName $(pl CFBundleName "$INFO");"$'\n'"daemonExecutable $exe, appBundle $bundle"
fi
version=$(swift_string Sources/SLLDaemon/Paths.swift version)
if [[ $(pl CFBundleShortVersionString "$INFO") == "$version" ]]; then
    ok "the app's version is loophole's ($version)"
else
    not_ok "the app's version is loophole's" "Info.plist: $(pl CFBundleShortVersionString "$INFO"), loophole: $version"
fi

# ------------------------------------------------------------------------------------------------- syntax and lint

SCRIPT_FILES="install.sh uninstall.sh test-install-scripts.sh lib/common.sh"
for f in $SCRIPT_FILES; do
    if /bin/bash -n "$PACKAGE/scripts/$f" 2>"$T/syntax"; then ok "bash -n $f"; else not_ok "bash -n $f" "$(<"$T/syntax")"; fi
done
SHELLCHECK=$(command -v shellcheck || true)
[[ -n $SHELLCHECK || ! -x /opt/homebrew/bin/shellcheck ]] || SHELLCHECK=/opt/homebrew/bin/shellcheck
if [[ -n $SHELLCHECK ]]; then
    # shellcheck disable=SC2086 # the list of files
    if (cd "$PACKAGE/scripts" && "$SHELLCHECK" -x -s bash $SCRIPT_FILES) >"$T/lint" 2>&1; then
        ok "shellcheck $("$SHELLCHECK" --version | /usr/bin/sed -n 's/^version: //p'): all four scripts"
    else
        not_ok "shellcheck" "$(<"$T/lint")"
    fi
else
    printf 'skip  shellcheck: not installed\n'
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
((FAIL == 0))
