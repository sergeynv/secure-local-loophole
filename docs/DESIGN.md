# Secure Localhost Loophole: design

Captured 2026-12-24, before any product code. The platform behaviour it relies on was checked by the device spikes ([spikes/README.md](../spikes/README.md)) the same day, on a managed iPad (iPadOS 27.3): everything the design needs held, except port 443 on the Ethernet address ([9](#9-the-home-page-on-8443)). Still to run: B8 (unplugging) and B10 (the iPhone).

SLL is the successor of smgw (secure-mac-gateway), a working prototype. SLL is a new codebase, much smaller, that copies smgw's code where it fits, from its commit `37d8c24` ([Reused from smgw](#14-reused-from-smgw)). Where this document and smgw's own documents disagree, this one describes SLL.

## Contents

1. [Threat model](#1-threat-model)
2. [Components and processes](#2-components-and-processes)
3. [Keys and certificates](#3-keys-and-certificates)
4. [Trusted networks and CAs](#4-trusted-networks-and-cas)
5. [Exposure](#5-exposure)
6. [Enrollment](#6-enrollment)
7. [Revocation](#7-revocation)
8. [The admin page on 9171](#8-the-admin-page-on-9171)
9. [The home page on 8443](#9-the-home-page-on-8443)
10. [Request checks](#10-request-checks)
11. [Install and uninstall](#11-install-and-uninstall)
12. [State on disk](#12-state-on-disk)
13. [Decisions on the recommended points](#13-decisions-on-the-recommended-points)
14. [Reused from smgw](#14-reused-from-smgw)
15. [Dropped, and why](#15-dropped-and-why)
16. [Settled questions](#16-settled-questions)

## 1. Threat model

**The main threat is other people on the same network.** A client certificate on every exposed port, checked against the device list on every request, keeps them out. **Malware running as the user on the Mac is not a main threat**: it can already read the services on `localhost`. A mechanism that only helps against it needs another reason to stay. That rule settles most of the trade-offs below.

| Who | Can | Can't |
|---|---|---|
| **Anyone on a trusted network** | See ports that ask for a client certificate. See the setup listener's plain-HTTP page during an enrollment (10 minutes at most). See the server certificate, so the Mac's addresses in that CA's subnets. Download the CA profile, which the setup window then lists | Get past the TLS handshake without an enrolled device certificate. Guess a 128-bit enrollment code. Tick "CA trusted" in the setup window for an address that didn't download the CA profile |
| **An on-path attacker** there | Tamper with the plain-HTTP setup page: swap the CA profile, or change its script and read the code | Pass the fingerprint comparison on the device. Get anything for a stolen code without the user's Approve: the setup window names the redeemer and its address, warns when that isn't the one address that downloaded the CA profile, and nothing is issued until the user approves; Reject, or no answer in 5 minutes, issues nothing, and the real device gets "code already used" |
| **Anyone on an untrusted network** | Nothing: no listener is open there. Pinned listeners drop packets from other interfaces | |
| **An enrolled device's browser on a hostile site** | Cross-origin top-level GET navigations, which carry the certificate | fetch, POST or WebSocket across origins (Fetch Metadata and `Origin` checks) |
| **Another account on the Mac** | Reach loopback | Use 9171 at all: every request must come from a process of this user |
| **The user's own processes** (out of scope) | Everything the user can, including the CA keys through the daemon | |
| **Someone holding an unlocked device** | Use every exposed service | Keep it once the device is removed: revocation is immediate, needs no Touch ID and never waits |

**Out of scope:** root, the unlocked Mac in someone's hands, the devices' OS, the upstream apps' bugs, IPv6 (IPv4 only, apart from `[::1]:9171`), and one exposed service attacking another: browsers share cookies across ports on one address, so expose only tools you trust.

## 2. Components and processes

```text
 iPad / iPhone (Safari: the CA profiles trusted, the device identity installed)
   │ https://<addr>:8443/      https://<addr>:<service port>/        client certificate REQUIRED
   │ http(s)://<addr>:9171/setup/   only during an enrollment       client certificate OPTIONAL
   ▼ trusted networks only, each listener pinned to its interface (IP_BOUND_IF)
┌──────────────────────────────────────── this Mac ────────────────────────────────────────┐
│ Secure Localhost Loophole.app/Contents/MacOS/loophole: one root-owned binary, three uses   │
│                                                                                            │
│ loophole serve   LaunchAgent in the user's Aqua session; the app's main executable         │
│   netwatch      SCDynamicStore events (60 s poll as a safety net) ─► trust per interface  │
│   CAs           server CA keys in the Secure Enclave, no presence; one server cert per CA  │
│   device signer Secure Enclave key, no presence; signs device certificates only           │
│   listeners     on services × trusted addresses; home on 8443; setup on 9171 while open    │
│   engine        swift-nio-ssl ─► device list on every request ─► HTTP/1.1, SSE, WebSocket  │
│                   └─► 127.0.0.1:<port>  (the service, unchanged)                           │
│   admin         127.0.0.1:9171, [::1]:9171: the page and its API, this user's processes only│
│   Location      checked in as an app at start; Core Location read when ipconfig hides a    │
│                 Wi-Fi's name, never asked; CoreWLAN read on the main thread                │
│                                                                                            │
│ loophole setup-window   the same binary, spawned by the daemon for one enrollment, then    │
│   gone: Touch ID ─► the QR window (sharingType = .none) ─► Approve or Reject; no keys      │
└────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Process | Runs as | Holds | Talks to |
|---|---|---|---|
| `loophole serve` | the user, LaunchAgent (`LimitLoadToSessionType: Aqua`); only the account that installed it, any other exits 0 at once (section 11) | the SE key blobs (through the keychain), server keys on disk, the device list in memory | the network, 9171, the setup window over pipes |
| `loophole setup-window` | the user, spawned by the daemon from its own installed path | the enrollment code, while its window is open | the daemon, JSON lines on stdin and stdout |
| `loophole location-request` | the user, launched through LaunchServices (`open -W -n <the app> --args …`) by install.sh or, for the page, the daemon | nothing: macOS's prompt, a report of the answer | Core Location; a report file |
| `loophole` CLI | the user, in a terminal | nothing | the daemon through 9171 (`status`), or nothing (`keys`, `selftest`, `version`) |

All of them are one binary, `loophole`, the main executable of `Secure Localhost Loophole.app`. The Touch ID sheet and the Location prompt name the app by its `CFBundleName`, and macOS charges what the daemon is granted (Location, [4](#4-trusted-networks-and-cas)) to that app. The daemon never shows a window.

**One app bundle** (decided 2026-12-27, for Location). macOS grants Location to an app, identified by its bundle's main executable: a grant to a separate setup app wouldn't cover a daemon outside its bundle that it didn't start. So the daemon is the bundle's executable, and the LaunchAgent runs it:

```text
 /usr/local/libexec/secure-local-loophole/                 root:wheel, 755, no symlink anywhere
   Secure Localhost Loophole.app/Contents/Info.plist       local.secure-local-loophole; CFBundleExecutable loophole;
                                                           LSUIElement; the Location prompt's words
   Secure Localhost Loophole.app/Contents/MacOS/loophole   the daemon, the CLI and the setup window
   Secure Localhost Loophole.app/Contents/_CodeSignature/  ad hoc, hardened runtime, the Location entitlement
   web/  local.secure-local-loophole.plist  installer-uid  as before
```

**The setup window is the same binary** (`loophole setup-window`), not a helper app nested in the bundle:
- one code identity for everything: the keychain items' ACL, the firewall entry and the Location grant all name one app, and there's no nested code to sign first or second Info.plist to keep in step;
- the Touch ID sheet names the bundle of the process that asks: the window runs as the app's own executable, so the sheet still says "Secure Localhost Loophole";
- a helper would gain nothing: a child the daemon spawns is charged to the daemon's app anyway, and a second executable would be one more file to keep root-owned and check;
- the cost: the daemon's binary links AppKit and LocalAuthentication, which only the window touches. `loophole`'s main hands `setup-window` to `SLLSetupWindow` first, on the main thread, before anything async, and the daemon's own paths never reach AppKit.

The window keeps every property it had as a separate app: it runs only as the installed copy (`TrustedPath`) and only with that one argument; Touch ID first; the code drawn only in the window, `sharingType = .none`, never readable from 9171; Approve and Reject after redemption; the strict JSON-lines protocol both ways. The daemon spawns it with `posix_spawn`: pipe ends moved to fd 16 and up with close-on-exec, nothing else inherited, a reader thread to EOF, bounded writes, SIGTERM then SIGKILL, always reaped.

**Targets** (SwiftPM, the package at the repo's root):

| Target | Does |
|---|---|
| `SLLCore` | IPv4, fingerprints, ids, names; the config (rules, services, CAs, devices) and its files; trust rules; the exposure plan; interface labels |
| `SLLCerts` | Templates, the CA set and its planning, server certificates, the device signer and identities, PKCS#12, profiles, certificate details |
| `SLLNet` | Interfaces, `ipconfig`, classification, the watcher, listener plan, set and factory, the socket scan; a hidden Wi-Fi name: Core Location and CoreWLAN |
| `SLLProxy` | The engine: TLS, the gate, the proxy, the WebSocket relay, limits |
| `SLLWeb` | The home and setup responders, the web folder |
| `SLLAdmin` | `AdminGateway`, the protocol the API calls the daemon through, with typed answers; the 9171 server, router, guards, peer lookup; the API's JSON and the sockets view |
| `SLLDaemon` | The `Gateway` actor, the CLI |
| `SLLSetup` | The setup window's protocol, the daemon's client for it, the session, the Touch ID gate, the QR code |
| `SLLSetupWindow` | The setup window: AppKit, run as `loophole setup-window` |
| `loophole` | The one executable: the daemon, the CLI, or the setup window |

## 3. Keys and certificates

```text
 server CA 1  "Example MacBook Pro, SLL CA 1"       names 10.20.30.0/23, 10.20.40.0/23 (+ sll.invalid)
   └─ server certificate                             SANs 10.20.30.15, 10.20.40.15; every listener on those
 server CA 2  "Example MacBook Pro, SLL CA 2"       names 10.20.60.0/23: a subnet trusted later
   └─ server certificate                             SAN 10.20.60.9
 device signing "Example MacBook Pro, SLL device signing"   never installed on a device
   └─ "Example MacBook Pro, SLL device (My iPad)"   one per device; its SHA-256 on the device list
   └─ "Example MacBook Pro, SLL device (My iPhone)"
```

| Piece | Rules |
|---|---|
| **Server CA** | Made when networks are trusted ([4](#4-trusted-networks-and-cas)). Self-signed, 10 years. Critical `CA:TRUE, pathlen:0`; critical `keyCertSign, cRLSign`. **Critical name constraints:** one permitted iPAddress range per subnet it names; every IPv6 address excluded; DNS, email and URI names permitted only under `sll.invalid`. **Lock:** EKU `serverAuth` only, the counterpart of the device signer's `clientAuth`; a stored CA without exactly that is refused at load. Key: Secure Enclave P-256, usable without asking. CN `<host label>, SLL CA <n>`, `n` never reused, so no two CAs share a name |
| **Server certificate** | One per CA. SANs: the Mac's addresses in that CA's ranges, IP only. EKU `serverAuth`, 397 days. A fresh software P-256 key at each issuance, on disk (0600). Each listener presents the certificate of the CA covering its address |
| **Device-signing key** | Secure Enclave P-256, usable without asking. Signs device certificates and nothing else |
| **Device-signing issuer certificate** | Self-signed, 10 years, CA:TRUE pathlen 0, `keyCertSign`. **Locks**, in case someone trusts it by mistake: EKU `clientAuth` only, and critical name constraints that permit only `sll.invalid` and exclude every IP address. Never on a device. Named in every CertificateRequest (`sendCANameList`), and the only trust root of the handshake's check |
| **Device certificate** | One per device. CN `<host label>, SLL device (<name>)`, which Safari's sheet shows. EKU `clientAuth`, **no SANs**, so no name constraint ever applies to it. 825 days. The key is made on the Mac and sent once in a PKCS#12 (key and certificate only, never an issuer). No copy is kept |
| **Device list** | The enrolled certificates' SHA-256, checked at the handshake and on every request. It decides who gets in: a valid signature alone isn't enough |

**Checked on this Mac** (`sll-spike verify`, 19 of 19 as expected): a CA naming two /23s accepts an address in either and one leaf naming both. It refuses an address outside both, a public name, a `.local` name, IPv6, and a leaf that adds any of those to good names. A later CA can't vouch for the first CA's subnets. A server leaf from the device-signing key is refused even with its issuer trusted, and only because of the locks.

**The EKU locks are defence in depth** (decided after the review). The server CA's `serverAuth` keeps a CA a device trusts from vouching for a client, code or mail, wherever a verifier checks EKUs along the chain: BoringSSL does (`CANameListTests`). The Mac's trust evaluation doesn't check an anchor's EKU, for either lock: `VerifyMatrixTests` runs the 19 cases on CAs with the lock (all as before) and records that a client certificate from a server CA still passes there, and the device signer's server leaf is refused by its name constraints. No SLL port trusts a server CA for clients anyway: the device signer is the handshake's only root. iOS accepting a server CA with an EKU is unverified until the device check (step 11), where installing the CA profile and opening a page show it.

**Checked on the iPad** (spikes B1 to B6 and B9): manual CA and identity profiles install and the CA's trust turns on, on a managed iPad. The one-tap certificate sheet appears under TLS 1.3 and 1.2, naming the device-signing issuer, which the iPad doesn't trust, locks and all. A CA with two ranges is accepted at an address in its second range; two CAs side by side work, each listener presenting its own. Certificates naming a public host name, a `.local` name or an address outside the ranges are refused. fetch, server-sent events and WebSockets all carry the device certificate.

**The platform rules kept** (smgw's device findings): SAN required, CN ignored; EKU `serverAuth`; SHA-2; at most 825 days for a server certificate under a user-added root. No issuer in the PKCS#12, or the identity never shows in Safari. The legacy PBE (`PBE-SHA1-3DES`, MAC SHA-1). No device key whose scalar starts with a zero byte (LibreSSL encodes it in 31 bytes, and the PKCS#12 then holds no identity). The issuer must be named in the CertificateRequest, or Safari offers nothing.

**When to reissue a server certificate** (each CA's on its own):

| Event | Reissue? |
|---|---|
| A trusted address in the CA's ranges that the certificate doesn't name | **Yes**, at once, before its listeners open |
| An address goes away (Ethernet unplugged) | **No** |
| Reissuing anyway | Drop addresses not seen for 24 hours. Last-seen times are kept on disk, so a restart doesn't reset them |
| 300 of its 397 days, expiry, not this CA's, or a SAN outside the CA's ranges | **Yes** |
| The clock's reasons (300 days, expired, not valid yet) on a network that doesn't change | **Yes**: no network event comes for them, so the daemon's tick (every 5 s) recomputes when one holds for a CA with an address present |
| A CA replaced | Its successor issues its own |

Devices never notice: the CA they trust is the same.

**A reissue keeps the sockets open** (decided in step 5): the CA's listeners are rebuilt in place, so every new connection presents the new certificate, and open connections go on under the previous one, which is still valid. Only a previous certificate that's no good at all (another issuer, a SAN outside the ranges, expired) closes its listeners and their connections, and reopens them. Plugging in Ethernet doesn't drop the streams open on Wi-Fi.

**Keys in the Secure Enclave** (decided, [16](#16-settled-questions)):
- each blob is a generic-password item in the login keychain, service `local.secure-local-loophole`, account `ca-<n>` or `device-signing`, ACL'd to the daemon's code signature (smgw's `CAKey.swift`). Not a file: the device-signing key gates enrollment, and with its blob in a file any local process could mint a device certificate without Touch ID;
- one item per key, so the CAs and the device key stay independent;
- after a rebuild the keychain asks once per item, and `install.sh` raises those dialogs in the terminal (`loophole keys`), not later from the LaunchAgent;
- a lost key (Mac erased) means a new CA, or new device certificates;
- **when each key signs** (decided after the review): a server CA's key from the first unlock after a boot on (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), the screen locked included, so a new address's certificate, or a renewal, never waits for someone to unlock the Mac while that address's listeners stay shut. The device-signing key only while the Mac is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`): it signs only for an enrollment, which starts with Touch ID at the Mac, so nothing waits, and a locked Mac can't mint a device certificate. The class is fixed when a key is made; the blobs are read once and kept in memory, so the login keychain's own lock doesn't matter after the start.

**Signatures run off the daemon's actor** (decided after the review). A server certificate, and a new CA's own certificate, are signed on a thread of their own with a deadline (10 s; the Secure Enclave answers in milliseconds), never on the actor: a Secure Enclave that stalls would otherwise stop every recompute, so listeners would stay open after their network goes, and the admin API would answer 503. A stall or a timeout leaves that CA with an issue problem (its listeners keep the old certificate while it's still good, else stay shut) and the 30 s retry signs again; a signature past its deadline isn't started a second time for the same CA until it ends. A new CA whose certificate times out refuses its trust step and leaves nothing behind. And at every recompute, listeners that are no longer wanted close before any signature starts.

## 4. Trusted networks and CAs

**A fresh install has no rule and no CA.** That's a normal state: the page says "Trust a network to start", and exposing a service or enrolling a device waits for one.

**Rules.** The Mac tells networks apart by what each interface reports, so one network may need two rules. All are read from the system when trusting, never typed:

| Kind | A rule holds | Read from |
|---|---|---|
| Wi-Fi | SSID; security class (`PSK\|SAE` for WPA2 or WPA3 Personal, `8021X`); the subnet | `ipconfig getsummary`: on macOS 26 it shows the SSID without Location. Where it hides it, CoreWLAN, once the app may use Location (below) |
| Ethernet | The router's /32 and its hardware address; the subnet; the DHCP domain, when DHCP gave one | `ipconfig getsummary`; the hardware address from macOS's network signature for the interface, else the routing table's ARP entry |
| Never | Open or WEP Wi-Fi; link-local; iPhone and iPad links; Thunderbolt Bridge; tunnels and VPNs | |

**The Wi-Fi's name and Location** (decided 2026-12-27, with the app bundle, [2](#2-components-and-processes); changed 2026-12-29 after a spike). Some macOS releases show the SSID to `ipconfig getsummary` without Location (26.6 here); others redact it everywhere unless the app may use Location: ipconfig, `scutil`, `system_profiler` and `networksetup` all print `<redacted>` (26.0.1). A rule can't trust a network without its name. Per Wi-Fi interface that's up with an address, its link up as ipconfig reports it (a link that's down has no name to hide, though its address may linger a moment):

| ipconfig | Location for the app | The daemon |
|---|---|---|
| Shows the SSID | Never consulted | Uses it, as always. Core Location isn't started |
| Hides it (`<redacted>`, or no `SSID` line) | Unknown, or not answered | Nothing: it never asks from the agent. The install asked (below); the page offers **Ask for Location**, which launches the request through LaunchServices |
| Hides it | Allowed | Reads the SSID in process through CoreWLAN, on the main thread, and the security where ipconfig printed none, in ipconfig's words (`WPA2_PSK`, `WPA3_SAE`, `WPA2_8021X`, `NONE`, …), into the same fields: the classifier and the rules see what they always saw |
| Hides it | Denied, restricted, or Location Services off | Nothing: the name stays hidden, so no rule trusts it (fail closed). The page says why, and where to turn it on |

**What the spike found** (an ad hoc signed, hardened-runtime app with the Location entitlement, on the 26.0.1 Mac):

| Case | The SSID |
|---|---|
| Location Services off for the whole Mac | Nobody gets it |
| C1: the executable as a command in Terminal | No, and it can't even ask |
| C2: the app opened through LaunchServices (`open -W -n <app> --args …`), asking from a thread with its own run loop, waiting up to 120 s for the delegate's answer, then reading CoreWLAN | **Yes**: the prompt appears, the user allows. No check-in needed |
| C3: the same executable spawned by another process | No: it's judged as its parent |
| C4: the same executable as a LaunchAgent | No, though Core Location answers authorized there (C4b, once a grant exists) |
| **C4c: the LaunchAgent, once it checks in as an app** on the main thread (`NSApplication.shared`, `.accessory`, `finishLaunching()`, the main run loop for a second), then reads CoreWLAN on the main thread | **Yes**, under the app's grant |
| C4d: an SMAppService agent without the check-in | No |
| C5: the app re-signed (a new ad hoc cdhash) | The grant is lost until it's given again |
| C6: a second executable in the bundle, its own identifier | No: the grant covers only `CFBundleExecutable` |
| C7: reads from another thread, minutes later, the main thread in `serve`'s run loop | **Not tested yet** |

So:
- **`loophole serve` checks in as an app at start** (`AppCheckIn.swift`): after the gate and before anything reads the Wi-Fi, on the main thread, C4c's steps. The main thread then runs its run loop (`CFRunLoopRun`), never `NSApplication.run()`.
- **Every CoreWLAN read runs on the main thread** (`MainThreadWiFiReader`): the watcher's queue queues the read on the main queue, which the main run loop serves, and waits at most 2 s; a read that doesn't come back in time is no reading (the name stays hidden). That's C4c's way, the only one proven until C7.
- **The prompt comes only from `loophole location-request [--out FILE]`, launched through LaunchServices** (C2), never from the agent, whose fresh prompt is unproven:
  - it refuses unless it's the installed bundle's executable;
  - it asks Core Location from a thread with its own run loop, and waits up to 120 s for the delegate's answer;
  - it reads CoreWLAN once, on the main thread;
  - it writes a one-line JSON report (`format`, `status`, `asked`, `ssid_readable`, `wifi_interfaces`; never the name itself) to FILE, or stdout, and exits.
- **The install raises the prompt** (section 11's step 9), as the user, only where it's needed: when `ipconfig getsummary` hides the name of a connected Wi-Fi interface, it runs `open -W -n <the app> --args location-request --out <a temporary file>`, then says what came of it (granted, denied, Location Services off, restricted, no answer). Where ipconfig shows the name, it skips this with a line. Every install signs the app anew, so macOS forgets the grant (C5) and asks again, on every install that needs it.
- **The page's Ask for Location** makes the daemon run `/usr/bin/open -W -n <the app> --args location-request`, one at a time, on a thread of its own (`-W`: the daemon learns when it's over, and asks Core Location again then, with a fresh manager, since the grant went to another process of the app). The state's `location.asking` says it runs; the page says macOS is asking on the Mac's screen.
- **The status** is what Core Location's delegate said on a running run loop, its first `locationManagerDidChangeAuthorization`: the manager's own property, read just after making it, says "not determined" before locationd has answered, even in runs that read the name. Until the first answer, the status is `unknown`, never read as "not granted". The page tells not determined, denied, restricted, Location Services off and unknown apart.
- **When it's consulted:** in the daemon, only once a name is hidden; never on a Mac whose ipconfig shows the name. The state reads only what's already known, and the page's request is refused (409) when no name is hidden.
- **The signature:** under the hardened runtime, Core Location refuses a process whose signature doesn't name `com.apple.security.personal-information.location`, so the app is signed with that entitlement (`Support/loophole.entitlements`). It isn't a restricted entitlement: ad hoc signing carries it with no provisioning profile. Checked on this Mac: `codesign` signs and verifies the bundle, `codesign -d --entitlements` shows it, and the signed binary launches.
- **What it takes from CoreWLAN:** an SSID of 1 to 32 bytes of UTF-8 with no control, format or invisible character (it would break a log line, or read like another network on the page), never `<redacted>`; anything else stays hidden.
- **The page:** the Network section says, on a hidden Wi-Fi's row, "macOS hides this Wi-Fi's name until Secure Localhost Loophole may use Location", with Ask for Location while unknown or unanswered, that macOS is asking while the request runs, or where to turn it on (System Settings › Privacy & Security › Location Services) once denied or off. The state's JSON has `location` {`needed`, `status`, `asked`, `asking`} and the interface's `ssid_hidden`.
- **Uninstalling can't revoke a grant:** it stays in System Settings, which is the only place to turn it off.
- **Open** (step 11): C7, whether the daemon's reads keep working for minutes, across Wi-Fi off and on; and whether an app that checked in but never runs AppKit's event loop is ever treated as not responding, at logout above all.

**What an Ethernet rule pins** (decided after an office's second DHCP server renewed a lease, 2026-12-27): the subnet, the router's /32 (`router_in`), the router's hardware address (`router_mac`), and the DHCP domain when DHCP gave one. **Not the DHCP server.** Offices run redundant pairs that take turns: a rule that pinned the server seen at trust time stopped matching when the other one renewed the lease, and every port on that Ethernet closed, the subnet, router and domain unchanged.

| Part | Rule |
|---|---|
| `router_mac` | `aa:bb:cc:dd:ee:ff`: six pairs of lowercase hex digits, colon-separated, zero-padded. Any other spelling refuses config.json; all zeros and multicast are refused too. Ethernet only: refused on a Wi-Fi rule |
| Matching | Set: the interface's router's hardware address must be that one. Not known yet: not trusted, "the router's hardware address isn't known yet" (fail closed). Another: "the router's hardware address aa:bb:cc:dd:ee:01 isn't aa:bb:cc:dd:ee:ff" |
| Read from | macOS's network signature, in process: SCDynamicStore's `State:/Network/Service/<id>/IPv4` for the service ipconfig names for the address, `NetworkSignature` `IPv4.Router=<router>;IPv4.RouterHardwareAddress=<mac>` (what System Information shows). It counts only for that interface, address and router. Else the routing table's link-layer entry for the router on that interface (sysctl `NET_RT_FLAGS` with `RTF_LLINFO`, what `arp -n` prints). Two answers that disagree: unknown. One store read and one sysctl per reading, well under a millisecond, no subprocess. A signature's change is a store event netwatch already gets; the routing table's is seen by the 60 s poll |
| Trusting | Sets it from what the interface reports; an Ethernet whose router's hardware address isn't known yet can't be ticked until it is |
| Older rules | `router_mac` is optional, so a config.json from before it loads as it is, and its rule doesn't check the hardware address. `server_in` stays in the format, still checked where a rule has it; trusting never sets it now |

The hardware address has its limits:
- **A new router, or another first hop, stops the rule matching**: a replaced router, a redundant pair whose routers keep their own hardware addresses (VRRP's and HSRP's shared virtual address keeps matching), the port moved behind another router. That fails closed: the Ethernet's listeners close, and the interface's reason names the address seen. Remove the rule and trust the network again; its CA stays, so the devices need nothing.
- **It identifies the network, it authenticates nothing.** Anyone on the wire can answer for the router's address with its hardware address; the rule tells one office's wired network from another, as the subnet and domain do. Every port still asks for an enrolled device certificate.

**Trusting is one step for everything the Mac is on now:**

```text
 Trust a network ─► the dialog lists each Wi-Fi and Ethernet interface with an address, not trusted yet:
                     [x] Wi-Fi "Office Wi-Fi" (en0), WPA2/WPA3 Enterprise, 10.20.30.0/23
                     [x] Ethernet (en8), router 10.20.40.1 (aa:bb:cc:dd:ee:ff), domain office.example, 10.20.40.0/23
                   and what confirming does:
                     "A new CA will name 10.20.30.0/23 and 10.20.40.0/23. Each device installs its profile once."
                     or "10.20.30.0/23 is inside CA 1: no new CA."
                     "Services that are on will answer here: Notes (4280), Logs (4290)."
                   Ethernet unplugged? "Connect it first to have one CA for both."
 Confirm ─────────► the request carries the subnets shown; refused (409) if the Mac now reports others
```

**How confirming picks the CA**, for the subnets of the rules ticked in that step:

| Case | Result |
|---|---|
| Each subnet is inside an existing CA's ranges | Reuse those CAs. No new profile |
| Some aren't inside any CA | **One new CA naming all of those.** One more profile per device |
| One holds an existing CA's range (a /22 around a CA's /23) | Refused. "Replace the CAs" is the only way: no address may be covered by two CAs |
| A subnet wider than /16, or a CA with more than 8 ranges | Refused (the caps, [16](#16-settled-questions)) |

**Never silent.** Nothing replaces or retires a CA on its own.
- **Replace the CAs:** an explicit action. It makes one CA covering a chosen set of subnets (the ranges of some CAs, and the subnets of current rules), retires the CAs it covers, and says plainly that every device must install the new profile before those addresses work again.
- **Remove a CA:** only when no rule uses it. It deletes its key and files, and says to remove its profile from each device.
- **Removing a rule** keeps its CA, so trusting the network again needs nothing on the devices.
- **Naming a rule when trusting** (decided 2026-12-29): Trust a network shows each connection's rule with a field for its name, the id the proposal suggests (made from the SSID or the interface) until another is typed. The page calls a rule's id its name. Confirming sends every name shown, `ids` by interface; each must be an id (else 422 `bad-id`), no rule's yet (else 409 `exists`), and not two the same (else 422 `duplicate-id`); a suggested id that a chosen one takes gives way to the next free one. The page checks the same as each name is typed and says why beneath it, so Confirm waits for names that can be.
- **Renaming a rule** changes its id and nothing else. A rule is known only by its id (lowercase letters, digits and `-`, at most 32, made from the SSID or the interface when trusting, or as typed there): the page's cards, the log and `loophole status` all name it. The new id must be an id and no other rule's (else 422 or 409). config.json keeps it in one place, `rules[].id`, and everything else that names a rule (a CA's rules, the plan's places, the state's interfaces) is worked out from it, so a rename opens and closes no listener, scans nothing again, and leaves every CA, certificate, setup and device as it was. The log has one line, "rule <old> renamed <new>".
- **Switching SLL off on an interface** isn't about trust: the rule keeps trusting it ([5](#5-exposure)). A rule removed takes its switches with it, so the network trusted again starts with SLL on.

**Problems with this model, and what the design does about them:**

| Problem | Answer |
|---|---|
| Trusting Wi-Fi alone, then Ethernet later in another subnet, gives two CAs | The dialog says to connect both first. Replace folds them later |
| Every new subnet (another floor, another building) adds a profile to each device, and a device without it gets a certificate warning there | The home page offers every CA's profile over HTTPS ([9](#9-the-home-page-on-8443)), so no QR and no fingerprint comparison is needed for a later CA. Replace folds them |
| CIDR blocks are nested or disjoint, so a wider subnet around a CA's range can't be added | Refused, with Replace offered |
| One server certificate names every address in a CA's ranges, so a client that starts a handshake learns the Mac's other addresses there | Accepted (the notes chose one certificate). They're in the same office's subnets |
| An office subnet that changes for good | Replace, explicitly |
| An Ethernet rule can be copied: a wired network with the same subnet, router address and hardware address, and domain matches it | Accepted: a rule identifies a network, it authenticates nothing. The device certificate still guards every port |
| A new router stops an Ethernet rule matching | Fails closed, and says why. Remove the rule and trust the network again: the CA stays |

## 5. Exposure

**Each service is on or off.** A service that's on answers at every address the Mac has on a trusted network, each on its own listener pinned to that interface. The port is the same as on `127.0.0.1`.

| Service field | Meaning |
|---|---|
| `id`, `name` | For the page and the log |
| `port` | 1024 to 65535; not 9171, 8443 or 47100 to 47400 (the spikes); listened on at each trusted address, forwarded to `127.0.0.1:<port>` |
| `enabled` | On or off |
| `websocket` | Allow WebSocket upgrades, same-origin only (default off). Safari sends the device certificate on them too (B3, B4) |

Fixed for every service: `Host` and `Origin` rewritten to `localhost:<port>`, `Location` rewritten back, a 16 MiB request body, 60 s for the response head. The upstream is `127.0.0.1` only: a service listening on `::1` alone isn't reached (502).

**A top-level navigation reaches the service as a bookmark's** (decided after the review): a GET or HEAD with `Sec-Fetch-Mode: navigate` and `Sec-Fetch-Dest: document` that the gate admits goes upstream with `Sec-Fetch-Site: none`, whatever the browser sent. A link from the home page on 8443 to a service's port is `same-site` to the browser (one address, another port), and a local tool that takes only `none` or `same-origin` would refuse it, while a bookmark works. The service then can't tell a link from a bookmark: which sites may navigate here is SLL's gate's decision ([10](#10-request-checks)), and cross-site top-level navigations are what the threat model already lets through ([1](#1-threat-model)). Every other request's Fetch Metadata goes up as it came, a frame's navigation, a POST and a fetch included.

```text
 bindings = { (service, interface address) : service on, interface trusted, SLL on there } ∪ home ∪ setup (while open)
 SCDynamicStore event ─(200 ms)─► classify ─► trusted set changed? ─► close what's gone (and its connections), open what's new
                         also every 60 s, as a safety net
```

- **Ports close** at once when an interface leaves the trusted network, connections included. They reopen when it returns.
- **SLL on or off per interface** (decided 2026-12-30): each interface a rule trusts has a switch, on by default. Off, it gives the plan no place: its listeners close with their connections, the home page's too, and an open setup there ends as on a network that's gone. The trust, the CAs and the certificates stay as they are, so switching it on again needs nothing. It's kept in the rule, `rules[].switched_off`, the interfaces' BSD names, sorted, left out when there's none (so an older config.json loads as it is; a version from before it refuses a file that has it, as it does any field it doesn't know). So it holds after the Mac leaves the network and comes back, and after a restart, until it's switched on again; another interface the same rule trusts has its own. Off on every trusted interface, each service that's on waits: "SLL is switched off on every trusted interface".
- **Pinned:** `IP_BOUND_IF` on every listener, read back after the bind. A connection that arrives at another of the Mac's addresses is closed. Never on loopback.
- **The open-port check** (kept from smgw): before opening a listener, the daemon scans the listening sockets once, on a thread of its own with a 10 s deadline, takes out the bindings that conflict and says why, then applies the rest. A conflict is another process's TCP listener on that port that takes IPv4 (`tcp4` or dual-stack), bound to `*` or to that address (`::ffff:a.b.c.d` included); UDP and IPv6-only sockets don't count. Its own sockets are recognised by pid. If the scan fails, it retries every 30 s, and only until those openings are done. There's no regular scan. A scan's finding for a binding holds while the binding stays wanted; a binding that comes back (the network returns) and any change to `config.json` are scanned again.
- **Switching on a service** needs only the ports listening on `127.0.0.1`: the add form scans once when it opens.

## 6. Enrollment

```text
 Mac: localhost:9171       daemon                         Secure Localhost Loophole.app       iPad
 ──────────────────        ──────                         ─────────────────────────────       ────
 Enroll a device ─► spawn the app ──────────────────────► Touch ID: "enroll a new device"
                                                          code = 16 random bytes
                           ◄──────── SHA-256 of the code ─ QR window: http://A:9171/setup/#c=<code>
                           open A:9171 (http + https)     (the covering CA's fingerprint, the steps)
                                                                                              scan ─► setup page
                           ◄───────────────────────────────────────────────────── tap Download: CA profile
                           ── "CA downloaded" ──────────► tick 1                              Settings: install,
                                                                                              COMPARE the SHA-256,
                                                                                              turn trust on
                           ◄───────────────────────────────────────────────── https probe succeeds (every 2 s)
                           ── "CA trusted" ─────────────► tick 2                              ─► https://A:9171/enroll/
                           ◄───────────────────────────────────────────────── POST redeem {code, name}
                           hash matches, single use: the code is spent,
                           the device gets a ticket; nothing issued yet ──────────────────────► "approve on the Mac"
                           ── "redeemed: My iPad, 10.20.30.40,
                               CA downloaded by 10.20.30.40" ► tick 3: Approve or Reject?
                           ◄──────────────────────── approve ─ the user checks the name and the address
                           key, certificate (device signer), PKCS#12, profile;
                           the fingerprint added to the device list ───────────────────────────► status: ready
                                                          tick 4
                           ◄───────────────────────────────────────────────── tap Download: identity (once)
                           ── "profile downloaded" ─────► tick 5                              Settings: install
                                                                              other CAs: offered here, over HTTPS
                           ◄────────────────────────────────── first request with the new certificate, on home
                           ── "enrolled" ───────────────► tick 6, closes after 30 s; A:9171 closes
```

- **Touch ID is the gate** at the start: `LAContext` `.deviceOwnerAuthentication`, so Touch ID or the password, lid closed included. Reuse duration 0. It's a yes or no in the app, not a signature: nothing on disk is signed any more ([15](#15-dropped-and-why)).
- **The code** is 16 random bytes in the URL's fragment, so it never crosses plain HTTP. It's made by the app and shown only in its window: not over HTTP, on 9171, in argv or on the clipboard. The daemon keeps only its SHA-256 and compares in constant time. One use, 10 minutes, 5 wrong tries close the setup.
- **The QR's address** is the Wi-Fi address when Wi-Fi is trusted, else the first trusted interface in the system's order; the window has a picker. The setup page names **the CA covering that address**, its ranges and its fingerprint, and asks prominently for the comparison with the window: it's the only protection against a swapped profile.
- **The setup listener** is a listener of its own on `A:9171`, not the admin page. Plain HTTP and TLS share the port, told apart by the first byte. The client certificate is asked for, not required. It presents the covering CA's server certificate and names the device-signing issuer. It's open only during a setup.
- **The device's name** is typed on the device, on the enroll page, which proposes "iPad" or "iPhone" (decided, [16](#16-settled-questions)). It's cleaned as every certificate name is, and goes into the device certificate's CN.
- **Other CAs**, if any, are offered on the enroll page, which is already HTTPS under a trusted CA. One fingerprint comparison per device, ever.
- **Safari only, from the enroll page on** (decided 2026-12-30, after a look at Chrome 160 on iPadOS 27.4). Only Safari may read the identities a profile installs (the `com.apple.identities` keychain group): Chrome answers the client-certificate request with none, so home and every service refuse it, and no third-party browser can do otherwise unless MDM provisions the identity to it (ManagedApp, which none adopts). And Chrome fetches a configuration profile twice, its web view's GET, then a Safari view's after its own alert, so the first spends the one-time identity download and the second gets 410. So the enroll page, in a browser whose user agent names it as another (`CriOS/`, `FxiOS/`, `EdgiOS/`, `OPT/`, `OPiOS/`, `DuckDuckGo/`, `GSA/`), shows only **Continue in Safari**: a link to `x-safari-https://` the same page, the code (or ticket) in its fragment, which a tap opens in Safari at once. Nothing is redeemed or fetched before it: the code is spent only by the name form's POST. Safari itself can't be named for sure (iPadOS sends a Mac user agent, and in-app browsers look like Safari), so a browser that passes for Safari goes on, and fails as before. The setup page before it, over plain HTTP, works in any browser and can't hand off (Safari registers no `x-safari-http`). Home refuses a browser with no certificate at the handshake, as every port does: no page tells it to use Safari.
- **Re-enrolling:** remove the old identity profile first, or Safari shows a picker. The old entry stays until removed.
- **Moving the setup** to an address under another CA (the window's picker, before redemption) sends the device back to that CA's profile: the setup page follows the setup's address, and the downloads of the other CA's profile no longer count.
- **The Mac approves every redemption** (decided after the review, so that a code read off the plain-HTTP page gets nothing on its own). Redemption only spends the code and hands the device a ticket. The setup window then shows the name typed on the device, its model and address, and the addresses that downloaded the CA profile during this setup, and warns when the redeemer isn't the one address that did: none did (fine only for a device enrolling again, which already trusts the CA), another did, or several did. It asks **Approve** or **Reject**; neither is the default button. Approve runs the issuer, on the setup's own thread: the device is listed and its identity profile made, and the enroll page, which polls, offers the download. Reject, or no answer within 5 minutes, issues nothing and closes the setup. Only the window approves: the admin page shows the wait and offers Cancel.
- **The ticks are per address:** "CA downloaded" at the first download of the CA profile, every downloading address noted (the first 8); "CA trusted" only for an HTTPS request from one of them. Anyone on the network can make an HTTPS request, trusting nothing, so an HTTPS request alone proves nothing. A device enrolling again, which already trusts the CA, ticks neither.
- **The device list first, then the profile:** the approval's issuer writes the device to `devices.json` before it hands over the identity; a write that fails refuses the enrollment. A device listed for a setup that closed before its profile left the Mac (cancelled, past its 120 s to issue, or its profile never downloaded) can never get its key, so the daemon removes it.
- **One setup at a time:** `POST /api/v1/setup` answers 409 `setup-open` while one is open. Each app's callbacks carry a serial, and only the app whose window shows the open setup is heard: an older window closing late, or a refused app's late event, changes nothing.
- **The CAs changing** (a new CA, Replace, Remove) closes an open setup: its pages and window would name the old ones.

**The setup window's protocol** (`loophole setup-window`, JSON lines both ways, at most 64 KiB, strict: an unknown key, a wrong `type` or a line out of turn ends the session):

| From | Lines |
|---|---|
| The daemon, on stdin | `enroll` first: the host label, the QR's address, `expires_in`, and every trusted address with its label and the CA covering it (number, name, ranges, SHA-256). Then events: `ca-downloaded`, `ca-trusted`, `redeemed` (name, model, from, and `ca_from`: the addresses that downloaded the CA profile, at most 8), `profile-fetched`, `enrolled` (port), `address` (where the setup listens now), `closed` (why). EOF ends it too |
| The app, on stdout | After Touch ID, `started` with `code_sha256` and the address, or `error` (`denied`, `cancelled`, `timed-out`, `unavailable`, `bad-request`, `not-installed`, `internal`) and exit. Then the window's events: `cancel`, `address` (the user's pick), `approve` or `reject` (once, and only after `redeemed`: the daemon's client ends the session on one out of turn), and last, once, `closed` |

The daemon spawns its own executable only from the root-owned install (`TrustedPath`), with the pipes of 37d8c24's approver client, and waits for `started` on a thread of its own: 90 s, the app's own 60 s for Touch ID and some, within a 120 s deadline for the whole start (the admin POST's 150 s covers it).

| Setup ends | When |
|---|---|
| Done | 30 s after the first request with the new certificate |
| Cancelled | The window's Cancel, the page's Cancel, or the window closed |
| Rejected | The window's Reject, after a redemption: nothing issued |
| Timed out | 10 minutes with no redemption; 5 minutes after one with no Approve (nothing issued); 120 s after the Approve with no profile made; 10 minutes after the Approve with no profile fetched |
| Refused | 5 wrong codes, or the QR's network no longer trusted |

## 7. Revocation

**Devices › Remove**, on the admin page:

1. It needs no Touch ID, and there's no prompt, queue or rate limit to wait on: one click on the page, with no browser confirm (decided after the review; removing a CA or a service still asks, against a stray click). The daemon acts the moment the request arrives.
2. The fingerprint leaves the in-memory list first, and the daemon closes the device's open connections (`ConnectionRegistry.reauthorize`), idle keep-alives, SSE streams and WebSockets included. Only connections that are a device's: a setup connection made with a certificate the list doesn't know (a device re-enrolling with its old identity) stays.
3. Then `devices.json` is written, with its fsync, which never stands between the removal and the connections (decided after the review). A write that fails is tried again every 30 s, and the page says so; until it's written, the list in memory stays in force, so a reload on SIGHUP, which reads `devices.json` again, doesn't bring the device back. Only a restart before the write would.
4. Its next connection fails at the handshake. A request on a connection that slipped through gets 403.

**Expired** device certificates (825 days) are refused the same way; the home page warns 30 days ahead. The profile stays on the device until the user removes it, and does nothing.

## 8. The admin page on 9171

`127.0.0.1:9171` and `[::1]:9171`: services, networks, CAs, devices. No developer mode and no port 9173: page changes are checked with the screenshot tool, `web/tools/shot`, over fixtures.

**Every request** must meet all of these:
- `Host` is `localhost:9171`, `127.0.0.1:9171` or `[::1]:9171`, else 421 (DNS rebinding);
- both ends of the connection are loopback;
- **the peer is a process of this user**, else 403 `unidentified-peer`. libproc finds the process holding the other end of the socket, and its uid must be this user's; a process it can't find or name, or a lookup that takes over 5 s, is refused. This covers reads too: one rule for every route, and the state names Wi-Fi networks, processes and devices. Only the page's static files under `/ui/` are exempt: they hold nothing of the user's (decided in step 8). The lookup starts at the request's head, while the client is surely connected.

**Every POST** also needs JSON, `X-SLL-CSRF` with the page's token, `Origin` (when sent) equal to the page's own, and `Sec-Fetch-Site` (when sent) `same-origin`, at most 64 KiB. **Every API GET** needs `Origin` (when sent) the page's own and `Sec-Fetch-Site` (when sent) `same-origin` or `none`. Bodies are read strictly: a field a route doesn't take is 400.

**Every answer:** `Cache-Control: no-store`; CSP `default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`; no CORS. Exactly one answer per request, within 30 s for a GET and 150 s for a POST (a setup's start waits on Touch ID), else 503 `timeout`; each answer closes its connection.

| Route | Does |
|---|---|
| `GET /` | The page, with its CSRF token |
| `GET /ui/<file>` | The page's scripts and stylesheet, from the installed `web/ui/`, read when the daemon starts |
| `GET /api/v1/state` | Interfaces and their trust; rules; CAs (ranges, fingerprint, server certificate, in use); services and where each listens or why not, and each one's last connect to its app (`backend`, below); devices; the setup's progress (never the code); banners. A pure function of the daemon's state, never of the clock (the page works out expiry from the dates). `ETag` `"<run>-<generation>"`: the generation moves only when something changed, and the run's token keeps a restarted daemon's count from matching an old tag. A device's last-seen time is a change once a minute at most (the tag would move at every poll while a device is in use), so the page can say which devices connected within the last hour, and how many minutes ago. Nor is a service's newer connect with the same outcome, unless the page has had a socket scan since the time the state gives. The page polls it every 3 s |
| `GET /api/v1/sockets` | Scans the listening sockets now: the tree grouped by interface and address, with **Expose** on `127.0.0.1` TCP sockets. The page asks once when it loads, again after a service changes and when Scan again is clicked, for the Services table's Program column; the pop-up asks every 3 s while it's open. Never on the state's poll |
| `GET /api/v1/networks/proposal` | What Trust a network would do now ([4](#4-trusted-networks-and-cas)) |
| `POST /api/v1/networks/trust` | `{interfaces, subnets, ids}`: confirm, with the subnets shown and each new rule's id by interface ([4](#4-trusted-networks-and-cas)); 409 `changed` or `exists`, 422 `bad-id` or `duplicate-id` |
| `POST /api/v1/networks/<id>/remove` | Remove a rule; its CA stays |
| `POST /api/v1/networks/<id>/rename` | `{id}`: the rule's new id ([4](#4-trusted-networks-and-cas)); 422 `bad-id` or `same-id`, 409 `exists` |
| `POST /api/v1/networks/<id>/sll` | `{interface, on}`: SLL on or off on one interface the rule trusts now ([5](#5-exposure)); 409 `changed` when that interface isn't on that rule any more; nothing written when it's so already |
| `POST /api/v1/cas/replace`, `POST /api/v1/cas/<n>/remove` | The explicit CA actions |
| `POST /api/v1/services`, `/services/<id>`, `/services/<id>/remove` | Add (`{name, port, id?, enabled?, websocket?}`: on by default, as Expose does; the id made from the name when it isn't given), change, remove |
| `POST /api/v1/setup`, `/setup/cancel` | Start an enrollment (`{address?}`; the device's name is typed on the device): the Touch ID is the app's. Answers `{started, expires, address}`, never the code; 409 `setup-open` while a setup is open, `busy` while one starts. Approving a redemption is the setup window's alone |
| `POST /api/v1/devices/<id>/remove`, `/devices/<id>/name` | Revoke; rename (display only) |
| `GET /api/v1/certificates/<id>`, `…/pem` | One certificate taken apart, for the certificate dialog. The id is its kind and SHA-256, `ca-`, `server-`, `signer-` or `device-` and 64 hex digits, as the state gives each; the daemon finds it among what it holds, never by a path from the request. No list route: the state names every certificate |
| `GET /api/v1/log?n=200` | The log's tail, which holds no secrets |
| `POST /api/v1/location/request` | Launches `loophole location-request` through LaunchServices, which asks macOS for Location (its prompt, on the Mac's screen), while a Wi-Fi name is hidden and Location is unknown or unanswered; one at a time; 409 when none is hidden, or when only System Settings can change the answer ([4](#4-trusted-networks-and-cas)) |

**Rename, for a device, is a dialog of the page's own** (decided 2026-12-29), opened by its pencil: never `window.prompt`. Its field holds the name as it is, selected; beneath it, what a name may be and, as it's typed, why the one typed can't be; Rename waits for a new name that can be. The request's waiting words and any refusal show in the dialog, which stays open, where they're seen; once it goes through, the dialog closes and the page's message line says so. A service and a rule are renamed under **Edit**, the same way: checked as it's typed, a refusal in the dialog; a rule's capitals and spaces become lowercase and `-` as they're typed, since its name is its id. The page cancels each form's own submit, so the CSP's `form-action 'none'` never blocks it.

**The page, top to bottom** (redesigned 2026-12-30 and 31):

| Part | Shows |
|---|---|
| Status bar | Three equal columns, each counted, with a chip for each thing: the trusted networks (every rule; an interface on one by its address and its network's name, a rule the Mac isn't on by its name alone), the enrolled devices, the services (all but the home page). On no trusted network, the first says that instead, with **Trust a network** |
| 1 Services | A row each: a switch, the name, `localhost → SLL` ports, the state, the program, **Edit** (its name, WebSockets, the whole command and pid, Remove). The home page last |
| 2 Network | A card for each trust rule, green while an interface passes it, with what it checks in a line and **Edit** (its name, everything it pins, Remove); in it, a row for each interface that passes, headed by its network's own name (a Wi-Fi's SSID, an Ethernet's adapter): its type, its address, a link to the home page there while that's open, and its On switch ([5](#5-exposure)), which turns its row alone white. Then the untrusted interfaces in one grey card, each one's reason its tooltip, those with no network folded in one line. The round **?** beside the heading opens how trust rules work |
| 3 Enrolled devices | One card, headed by the device-signing key and until when it's valid; a row for each device, with Rename, when it was last seen ("14 minutes ago" within the hour) and Remove. An open setup's progress above it |
| 4 Certificates | A card for each CA: its subnets, each with a chip for the interface on it now, or "Not in use"; until when. In it, a row for each server certificate it signed, with the addresses it names, the same way |
| 5 Log | Its last 200 lines, fetched when it's opened |

**A chip's colour means the same everywhere**, and its tooltip says it in words:

| Colour | A network | A device | A service |
|---|---|---|---|
| Green, it works | A listener is open there | Connected within the last hour | Live |
| Amber, a problem | On, but nothing is open there | | Its app isn't there, or a port of it couldn't open |
| Grey, switched off | Switched off | | Switched off |
| White, not in use now | Trusted, but the Mac isn't on it | Not connected within the last hour | On, waiting for a trusted network |

Every certificate is a link by its short fingerprint, always the first two groups and the last two (`F638 CCC8 … ED8A C73F`). It opens a pop-up with the whole fingerprint to compare and copy, its state, its dates, what signed it (a link too) and what it's for; the certificate taken apart is under All details.

**The page asks for a socket scan only when it needs one**, since the daemon runs no regular scan ([5](#5-exposure)). The Services table's Program column shows the app listening on each service's port on this Mac by its command, without a versioned build's tail (`my-dev-server-1.17.1.darwin-arm64` as `my-dev-server`; whole, with its pid and where it listens, in the tooltip and in Edit), or "Nothing on port 4290" (the tooltip says when that was read): another process's TCP socket listening at that port on `127.0.0.1`, else on every address, else on `::1`. For it, the page asks for a scan once when it loads, again after any service change that went through (added, removed, switched on or off, renamed), and when the user clicks **Scan again** in the column's head, whose tooltip says when it was read. It never asks on the state's 3 s poll. The sockets pop-up asks every 3 s while it's open, and not once it's closed.

**A service's state on the page** is a pill, a few words with a dot or a warning triangle, both decorative:

| State | When |
|---|---|
| `Live`, green | The daemon has it live, and nothing says its app is missing. The home page, which the daemon serves itself, whenever it's live |
| `App not running`, `App not reachable`, `App not answering`, amber | The daemon has it live (on, and SLL listening for it), but nothing SLL can reach answers on `127.0.0.1:<port>`: the scan found nobody; it found an app on `::1` alone; a device's request couldn't connect. The tooltip says why and from what source |
| `Waiting for a trusted network` (switched off on every one, too), else `Waiting: <why>`, white | As the daemon says, whose own words are the tooltip |
| `Off`, plain | Switched off, whatever is or isn't listening |

Two sources say whether anybody answers on a live service's port, and the newer decides: the page's last scan (no listener on `127.0.0.1` or every address), and the daemon's record of the service's last connect to its app, a device's request's (`backend: {connect: "ok" | "failed", at}`, absent before the first since the daemon started). Neither saying nobody is there: live. A backend that dies after a scan shows on the next poll after a device's request fails to connect; one that comes back shows live after its next successful connect or scan. The record is the TCP connect only (refused, another error or the 5 s timeout is `failed`; an HTTP status is never looked at), kept in memory, never written, and made only by devices' requests: the daemon adds no timer, no poll and no probe, and never connects to an app just to check it.

`web/api/v1/` holds the routes and the schema of every body. The fixtures in `web/fixtures/v1/` are written by the Swift encoders and compared on every run, and both sides check them against the schema, so the two can't drift; `labels.json` holds the interface label's cases, which both sides check too. `loophole status` reads `/api/v1/state`.

**The server starts before the state loads**, so a refusal shows on the page. If 9171 can't be bound (smgw still holds it), the daemon serves on and tries again every 30 s. A missing or unreadable `web/ui/` gives a compiled-in page that says why; the API answers as usual.

## 9. The home page on 8443

**`https://<address>:8443/`**: one bookmark per Mac address. It lists the services that are on, linked at the host the device used, and shows "this device: My iPad, certificate until …". It offers the profile of every CA, over HTTPS. It's on whenever the Mac is on a trusted network, with no switch, and it requires a device certificate like every port. It listens like a service: one listener per trusted address, pinned to its interface.

Decided in step 9:
- **Routes:** `GET /`, and `GET /ca/<n>.mobileconfig` for each active CA's profile; anything else 404, any other method 405. A static page with no script.
- **What it lists** comes from a board the daemon publishes at every recompute: the services that are on with the addresses where each listener is open, where home is open, and every CA's profile (made again only when the CAs change). A service open at the address the device used is a link there; one that isn't says where it is open. Every address where home is open links to home there, this one marked. The device's name and expiry come from the device list at each request, so a rename shows at once; within 30 days of expiry the page says to set the device up again.
- **No refusal pages:** a device the list doesn't take fails the handshake, as on every port.
- **`loophole selftest --sockets`**, for the user: the socket options as the kernel takes them, a listener pinned to each trusted interface with `IP_BOUND_IF` read back, and TLS 1.3 and 1.2 against the real engine with `openssl s_client` (throwaway keys): the device signer named in the CertificateRequest while the server certificate is a server CA's and names `127.0.0.1` alone; an enrolled identity answered; none, or one from the signer the list doesn't know, refused. LibreSSL may not decode TLS 1.3's `certificate_authorities`: its silence there is inconclusive, not a failure.

**Why not 443** (spikes A2 and B7). Without root, macOS allows a port below 1024 only on `0.0.0.0`, and two `0.0.0.0:443` listeners, each pinned to its interface with `IP_BOUND_IF`, do bind side by side with `SO_REUSEPORT`. But the one pinned to Ethernet never completes a connection from the iPad on the Wi-Fi subnet: the connections stay in `SYN_RCVD`. A pinned wildcard listener doesn't scope its SYN-ACK, which leaves by the on-link route of the iPad's subnet, over Wi-Fi, with the Ethernet address as its source, and the network drops it. Per-address listeners pinned the same way work. So home listens on 8443, the one kind of listener the design has.

## 10. Request checks

Kept from smgw (`RequestGate.swift`, `ClientCertificatePolicy.swift`), on every exposed port, the home page and the setup listener:

| Check | Rule |
|---|---|
| Handshake | TLS 1.2 or 1.3, no cap: Safari's sheet works under both (B2). The device-signing issuer is named. The callback accepts only a leaf the device signer issued: valid now, not a CA, EKU `clientAuth`, no SANs, no unknown critical extension. On required ports, the fingerprint must be on the list. 120 s, since Safari holds the handshake while its sheet is up |
| Device list | Checked again **before every request**, so a removal takes effect on the next one: "device not enrolled" or "device expired", 403 |
| Target | Origin-form only. No `CONNECT`, absolute form, `.` or `..` segments, or control characters |
| `Host` | The connection's local address, on this port, which is never left out (it would mean 443); else 421 |
| `Origin` | When sent, `https://<host>:<port>`; not asked of top-level GET and HEAD navigations, nor on the setup listener, whose plain-HTTP page probes HTTPS across origins |
| `Sec-Fetch-Site` | Cross-site only for top-level GET or HEAD navigations; everything else same-origin, `none`, or absent. An admitted top-level navigation to a document goes upstream as `none` ([5](#5-exposure)) |
| WebSocket | Only if the service's switch is on, a GET, and `Origin` its own. Safari sends the device certificate on WebSockets too (B3, B4), so the switch is about the service, not the browser |
| Headers | Hop-by-hop stripped; the client's `X-Forwarded-*` replaced; no cookie ever set by SLL |

Limits, also kept: 64 KiB of headers, 100 fields; 512 connections, 128 per device, 16 per source before authentication; keepalive drops a vanished device in about a minute; 120 s idle; 60 s write stall.

**The last 128 of the 512 are kept for the devices' addresses** (decided after the review): a connection from an address that hasn't presented an enrolled device's certificate in the last hour (none open from it, and none closed within the hour) is admitted only while fewer than 384 are open. An unfinished handshake holds its place for up to 120 s, so someone on the network with 32 addresses (16 each) could otherwise fill the whole cap, and every device's next connection would be refused. Why a reserve by address, not a cap on unfinished handshakes: a device's new connection is unfinished too when it arrives, just an address, so a cap on unfinished handshakes overall would let the same attacker lock the devices out with fewer addresses. The address is the one thing known before the handshake, and only an enrolled certificate puts an address on the record. A device that hasn't been used for an hour, or comes back from another address, competes with the rest until its first connection gets through.

**The log:** one line per request (device, peer, local address, method, path without the query, status, bytes, time), plus events: trust changes, listeners, certificates issued, enrollments, removals. Never queries, headers, bodies, codes, keys or more than a short fingerprint: its first 16 hex digits, the same in the engine's lines and the daemon's.

## 11. Install and uninstall

**Built as the user, with the normal toolchain, from the checkout. `sudo` only to put files in place.**

```text
 scripts/install.sh [--dry-run] [--yes]   (in your own terminal, as yourself)
   as you    checks: macOS 26, arm64, not root or sudo, the console user, Swift 6.2 or later on PATH
             warns about uncommitted files (doesn't refuse)
             smgw: refused while its agent is loaded or its plist is in /Library/LaunchAgents (RunAtLoad); a note if
               anything else of it is installed; refused while anything but SLL's own daemon listens on 9171
             your state: the keychain items its files need (attributes only, no dialog); if any is missing, says which
               and why, and offers a fresh start (default no; --yes says no); then asks to go ahead
             what's installed: nothing, this layout, or the old one (a bare loophole beside a setup app), with a note
             swift build -c release --product loophole (Package.resolved pinned); assembles the install in the
               checkout's .build/install/: Secure Localhost Loophole.app (Contents/MacOS/loophole, Contents/Info.plist),
               web/ (web/device and web/ui); codesign -s - --options runtime --entitlements loophole.entitlements on
               the bundle; the LaunchAgent with your log folder filled in; installer-uid, your uid
   sudo -v
   as you    launchctl bootout the old agent (an agent in your GUI domain needs no sudo); the fresh start, if chosen:
               the state folder and the logs, then the keychain items
   sudo      cp -R the assembled tree to /usr/local/libexec/secure-local-loophole.new; chown root:wheel;
               chmod u=rwX,go=rX (755 folders and executables, 644 the rest); check it (root's alone, no symlink,
               every file there and none of the old layout's, installer-uid yours); the old layout's firewall entry
               (its bare loophole's); rm the old folder, whichever layout; mv the new one in
             /Library/LaunchAgents/local.secure-local-loophole.plist, root:wheel 644, from the installed copy
             socketfilterfw: the app's old entry out, the app added and unblocked
             sudo -k
   as you    the log folder; the installed loophole keys (the keychain's one-time dialogs after a rebuild, here)
             launchctl enable and bootstrap gui/$UID …; wait (90 s) until loophole status answers
   as you    Location, only if a connected Wi-Fi's name is hidden (ipconfig getiflist, getsummary: <redacted> or no
               SSID line): open -W -n <the app> --args location-request --out <a mktemp file under TMPDIR>; then
               what came of it (allowed, denied, Location Services off, restricted, no answer); else a line, skipped
 scripts/uninstall.sh [--purge] [--dry-run]
   boots it out (as you); sudo removes the firewall entry (the app's, or an old layout's bare loophole's), the plist
     and the folder; sudo -k
   without --purge: keeps the state, the logs and the keychain items, together
   --purge: deletes the state folder and the logs, then the keychain items (as you); says to remove the profiles on
     each device
   either way: says that a Location grant stays, and where to turn it off
```

- **The installed files are root-owned.** It costs nothing once `sudo` copies them. The daemon checks, when it starts, that it runs as the app's executable and that the whole app bundle and the web folder are root's alone (smgw's `TrustedPath`), and refuses otherwise; the setup window checks that it runs as that executable before it asks for Touch ID. `install.sh` checks the same on the new copy before the swap, so a failure leaves the old install as it was, and refuses before the build if a folder above the install isn't root's.
- **The app stays signed** (ad hoc, hardened runtime, the Location entitlement; identifier `local.secure-local-loophole`, the bundle's id): the keychain items' ACL, the firewall entry and the Location grant depend on it. There's no nested code, so one signature, the bundle's.
- **The command** is the app's executable: `"/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app/Contents/MacOS/loophole" status`, quoted for its spaces. No symlink anywhere: the README suggests a shell alias.
- **Location at the install's end** ([4](#4-trusted-networks-and-cas)): every install signs the app anew, and macOS forgets a grant given to the old signature, so on a Mac that hides the Wi-Fi's name every install asks again, from the app launched through LaunchServices, the one process that gets the prompt. Its answer comes back in a temporary file of the user's, never in the checkout (a checkout under ~/Documents would add a folder-access prompt), removed once read. A failure there is a warning: the install is done.
- **Upgrading from the old layout** (a bare `loophole` beside the setup app): the whole folder is swapped as always, so the old binary and the old setup app go with it; the old binary's firewall entry goes just before, while its file is there to name it; the new LaunchAgent runs the app's executable. The state, the keychain items and the devices' profiles stay: the Secure Enclave keys belong to the Mac, not the binary, and only the keychain's ACL notices the new signature, so `loophole keys` raises one "Always Allow" dialog per key, as after any rebuild. No fresh start is needed.
- **One tree, assembled as you, copied by `sudo`.** The build, the app bundle, the signatures, the web files, the rendered plist and the uid file all happen as you in `.build/install/`. Root's part is a copy into `secure-local-loophole.new`, owned by root from the start (`cp` without `-p`), a check, then the swap: the old folder goes only once the new one is whole and checked. `cp -R` copies a symlink as a symlink, and the check refuses it, so root never reads through one. The LaunchAgent goes into `/Library/LaunchAgents` from the installed, root-owned copy, a plain file, never from a file you own.
- **One account serves.** `/Library/LaunchAgents` loads the agent in every account's Aqua session, and each `loophole serve` would race for 9171. The install writes the installing account's uid into `installer-uid` in the installed folder (`InstallPaths.installerUID`: decimal digits, then a newline). `loophole serve` decides first, before the state, the log or any socket, and reads the file only once it and every folder above it are root's alone (`TrustedPath`):
  - its own uid: it serves;
  - another uid: it exits 0;
  - the file missing, malformed (anything but the digits and one newline, 0 included) or not root's alone: no account serves, each exits 0, and says why on stderr. `install.sh` writes the file and checks it before the swap, so this means the install was changed afterwards, and only a new install mends it.

  The agent's `KeepAlive` is `{SuccessfulExit: false}`: launchd starts it again after a failure or a crash (at most every 10 s), never after an exit 0. A clean stop (SIGTERM) also stays stopped until the next login or install.
- **The state and its keys go together.** The state's files need their keychain items, which can't be made again: `device-signing` for `device-signing/issuer.pem`, `ca-<n>` for each `cas/<n>/ca.pem`. State without its keys can't be used: without `device-signing` no enrolled device can be checked, so the daemon refuses to start while `devices.json` lists any; without `ca-<n>` that CA's addresses stay shut. Keys without state are harmless: the next start uses or replaces them. So:
  - `uninstall.sh` keeps the state, the logs and the keys; `--purge` deletes them all, the state first, so a failure halfway never leaves state without its keys;
  - `install.sh` asks the keychain for each item the state needs with `security find-generic-password`, which reads attributes only, so no dialog. When any is missing, it says which and why, and offers the same purge: default no, `--yes` and a dry run say no, and it runs only once the daemon has stopped.
- **The web files** sit in one folder, `web/`, holding exactly the checkout's `web/device/` and `web/ui/`: plain files only (a symlink refuses the install), dotfiles left out, nothing else of `web/` (tests, tools, fixtures, `api/`, `node_modules`). Replaced by each install and read when the daemon starts. An install restarts the daemon.
- **Port 9171:** SLL's own daemon is the pid launchd reports for the agent; any other listener refuses the install, a `loophole serve` started by hand included. `lsof` as the user sees only the user's processes, which is where smgw ran.
- **`loophole keys` failing** (a dialog denied) is a warning: the daemon starts anyway, and its own reads ask again.
- **The keychain items are found by their service alone:** `uninstall.sh --purge` repeats `security delete-generic-password -s local.secure-local-loophole` on the login keychain until none is left (at most 64), so an item `config.json` no longer names goes too.
- **Paths come from the password database,** as the daemon finds them (`StatePaths`), never from `$HOME`.
- **Tested by dry runs:** `scripts/test-install-scripts.sh` runs both scripts in fake roots (`SLL_TEST_ROOT`, honoured only with `--dry-run`), where every tool that changes something is a stub that records its call and fails, and the steps a dry run only prints run against stubs.
- **Before the first install over smgw:** run `/usr/local/bin/smgw-uninstall --purge`, which frees 9171 and removes its agent, keychain items and firewall entry. On each device, remove smgw's two profiles: its CA can vouch for every private range. `install.sh` refuses while smgw's agent is loaded, and while its plist is still in `/Library/LaunchAgents`: it has `RunAtLoad`, so smgw would start again at the next login and take 9171 first. It notes any other smgw file it finds.

## 12. State on disk

`~/Library/Application Support/secure-local-loophole/`, mode 0700. Files are 0600, written atomically (a temp file, then `rename`), and unsigned. Each part is independent: replacing a CA touches only `cas/`.

**Read strictly.** Each JSON file names its format (`sll/config/1`, `sll/devices/1`, `sll/addresses/1`). A field this version doesn't know, anywhere in a file, or a value that doesn't decode or validate, refuses the whole file, and nothing opens on it.

| Path | Holds |
|---|---|
| `config.json` | The host label, the rules, the services, the home port, the CAs in use (id, ranges, retired or not), the next CA number |
| `cas/<n>/ca.pem` | The CA's certificate |
| `cas/<n>/server.pem`, `server.key.pem` | Its server certificate and key |
| `cas/<n>/addresses.json` | The addresses seen in its ranges, with when, for the 24-hour drop |
| `device-signing/issuer.pem` | The device-signing issuer's certificate |
| `devices.json` | The device list: id, name, model, SHA-256, serial, enrolled, not after, last seen. A change (an enrollment, a removal, a rename) is written at once, and a write that fails is tried again every 30 s; a last-seen time alone waits for the minute's save, so it's written at most once a minute |
| `devices/<id>.pem` | Each device's certificate, public, for the page |
| login keychain, service `local.secure-local-loophole` | Accounts `ca-<n>` and `device-signing`: the Secure Enclave key blobs |
| `~/Library/Logs/secure-local-loophole/loophole.log` | 1 MiB × 3 |

**No migration**, ever. When a redesign changes the certificates or what signs them, start fresh and enroll the devices again. Everyday events still never touch a device: a new address, a renewed server certificate, a reissue.

## 13. Decisions on the recommended points

| Notes' point | Decision |
|---|---|
| Restrict host names with a never-usable name (`sll.invalid`) | **Adopted**, and extended to email and URI names, with every IPv6 address excluded. Without those, a name type with no permitted subtree would be unconstrained |
| `loophole` as the command | **Adopted.** The name is fresh, so no rename step |
| One short install script; warn about uncommitted files; installed files root-owned | **Adopted** |
| Tell the user to remove smgw and its profiles first | **Adopted** ([11](#11-install-and-uninstall)) |
| Show the subnet before confirming | **Adopted**: every subnet, in one confirmation |
| Refuse a rule outside the CA; replace only explicitly | **Changed by the user's decision**: a subnet outside every CA gets a new CA. Replace stays explicit, and it can fold CAs together |
| `GET /api/v1/sockets`, scanning when asked; the add form scans once | **Adopted** |
| 443 through pinned `0.0.0.0` listeners, `SO_REUSEPORT` if needed; else 8443 | **Tried and dropped:** the pair binds, but the Ethernet one can't answer a device on the Wi-Fi subnet (B7). Home stays on 8443 ([9](#9-the-home-page-on-8443)) |
| Home on whenever the Mac is on a trusted network | **Adopted** |
| Review findings (notes §7) | **Adopted:** the same-user check on every 9171 request, reads included; no 5 s `ipconfig` poll (events, plus 60 s); the state rebuilt only on change. Pages split across ports stay a README requirement |

**Questioned:**
- **"One server certificate for every listener"** becomes one per CA. That follows from the per-CA decision.
- **"Keep signing, because keychain access depends on it."** Kept. The keychain's per-binary ACL guards only against the user's own processes, which the threat model rules out, and it costs a password dialog per key after every rebuild; but the blobs stay in the keychain for another reason ([16](#16-settled-questions)).

## 14. Reused from smgw

K: copied nearly verbatim. A: copied and changed. N: new.

| SLL | From smgw | |
|---|---|---|
| `SLLCore` | `IPv4`, `Fingerprint`, `Identifiers`, `InterfaceLabel`, `DedicatedThread` (from `SMGApprove`, at `37d8c24`), the read and write helpers of `StateFiles` | K |
| | `NetworkTrust` (no VPN), `Policy` → `Config` (no version chain, signature, `revoked` or pinned CA), `PolicyValidation` → `Ports` and the rule checks, `Exposure` (on/off × trusted interfaces), `DeviceRegistry` (the lookup, unsigned), `Enrollment` (the code only) | A |
| `SLLCerts` | `PKCS12`, `SpawnedTool`, `CertificateDetails` | K |
| | `SMGCertificates` → templates (spikes' `Templates.swift`), `CertificateAuthority` → the CA set and the device signer, `Profiles` (per-CA identifiers), `DeviceIdentity` | A |
| | `CAPlanner`: a trust step → reuse, new or refused; Replace; Remove. `ServerCertificates`: one per CA, the reissue rules over the sightings | N |
| `SLLNet` | `IPConfigSummary`, `HardwarePorts`, `PCBList`, `Subprocess`, `ListenerSet`, `SystemNetworkSource`, `SocketOptions` | K |
| | `NetworkClassifier`, `NetworkWatcher` (no VPN; 60 s poll), `ListenerPlan` (bindings without a source filter), `NIOListenerFactory`, `ListeningSockets` (own pid excluded) | A |
| `SLLProxy` | `GatewayHandler`, `RelayHandler`, `HeaderRewriter`, `Upstream`, `ConnectionRegistry`, `ConnectionState`, `DeviceAuthorizer`, `Configuration`, `GatewayPages`, `ProxyLog` | K |
| | `GatewayEngine` (the issuer is the device signer's), `ClientCertificatePolicy`, `RequestGate` (no path blocklist, no read-only) | A |
| `SLLWeb` | `Replies`, `WebAssets` | K |
| | `SetupResponder`, `EnrollmentSetup` (the covering CA; no signer, no code-derived key), `HomeResponder` (8443, CA downloads), `WebBundle` (one folder, no manifest) | A |
| `SLLAdmin` | `LocalUIServer` → `AdminServer`, `PeerLookup` (the peer's uid checked too), `APIReply` → `Wire` | K |
| | `LocalUI` → `AdminAPI` (new routes; the peer rule on every request), `V1/Requests` (one action per request) | A |
| `SLLDaemon` | `GatewayLog` | K |
| | `Gateway` (no signed state; no CA is normal; per-CA certificates; retries), `GatewayView` (smaller state) → `Gateway+State` and SLLAdmin's `Wire`, `PortsView` → SLLAdmin's `SocketsView` for `/sockets`, `CertificatesView` → `Gateway.certificate` and SLLAdmin, `CAKey` (one item per key), `Paths`, `StateFiles`, `CLI`, `Status`, `Serve` (no socket loop), `Selftest` (`IP_BOUND_IF` read back, the issuer named), `SetupHandoff` | A |
| `SLLSetup`, `SLLSetupWindow` | `QRCode` | K |
| | `SetupWindow` (no revoke, no changes panel), `Commands.setup` (now `loophole setup-window`), `ApproverClient` and `Protocol` (an `enroll` session only), `SecureEnclaveSigner` → an `LAContext` gate, `TrustedPath`, `LoginKeychain` (into the daemon) | A |
| `web/` | `ui/` lib, `iface.js`, `sockets-tree.js`, `cert-dialog.js`, `log.js`, `ui.css`; `device/` pages; `tools/shot` | K |
| | `app.js`, `api.js`, `store.js`, `index.html`; `expose-dialog`, `options` → networks and CAs, `devices`, `sockets-tree` view in a pop-up; `api/v1/` schema and routes, much smaller | A |
| `scripts/` | `install.sh`, `uninstall.sh`, `lib/common.sh` (a few parts of `lib/install-common.sh`: output, the commands as shown and run, ownership checks, sudo), `test-install-scripts.sh` | A |
| `Support/` | The LaunchAgent plist, the app's `Info.plist`; its entitlements (new) | A |
| `spikes/` | `sll-spike` | N |

Tests are ported with their code. smgw's `TrustEvaluationTests` flips from accepting `.local` to refusing it. `CANameListTests` gains the crux: the device signer named while the server certificate is from a server CA.

## 15. Dropped, and why

| Dropped | Why |
|---|---|
| The signed policy: versions, `prev_sha256`, rollback checks, the pinned presence key, `presence-key.pub` | It defended files against the user's own processes (out of scope). Touch ID now gates only enrollment |
| The approver's policy wording (`PolicyDiff`), prompt limits, cancel-both, staging | Nothing else asks for Touch ID |
| Signed grants and device records, the code-derived key | Same: an attacker on the network is stopped by the code's hash, not by signatures on disk |
| The service × interface grid, `if:` and `net:` selectors | Each service is on or off, everywhere trusted. This also removes the old flaw where trusting a network later silently opened cells ticked earlier |
| VPN rules | Not a use case: the devices use their own VPN, and access over it is untested. It also removes SCNetworkConnection |
| `allow_from` (`SourceFilter`), `block_paths` (`PathBlocklist`), `read_only`, a listen port apart from the upstream's | Not needed for one's own dashboards. A source filter would break the office case, where the iPad on Wi-Fi reaches the Mac's Ethernet address in another subnet |
| The root build: the bare repository, tree hashing, the self-exporting bootstrap, refusing git config and hooks, `ui-install.sh`, the `/usr/local/bin` launchers | They guarded the build against the user's own processes |
| Per-commit web folders, `CURRENT` and `PREVIOUS`, the manifest, web-only installs | One install script; the daemon restarts |
| Developer mode, port 9173 | Page changes are checked with the screenshot tool |
| Home on 443: two pinned `0.0.0.0:443` listeners with `SO_REUSEPORT`, the daemon's own pair told apart by pid, `Origin` without its port | The Ethernet one can't answer a device on the Wi-Fi subnet (spike B7, [9](#9-the-home-page-on-8443)) |
| A TLS cap at 1.2 | Safari's certificate sheet works under TLS 1.3 (B2) |
| The 10 s socket loop; the 5 s `ipconfig` poll | Sockets are scanned when asked, or before opening; the network comes as events, plus a 60 s poll |
| `init-ca`, `--permit-ipv4`, the host label asked at install | CAs come from the subnets when trusting |
| Everything that read or accepted smgw's CA, certificates, policy or device records | No migration |

## 16. Settled questions

Decided on 2026-12-24, after the spikes. The user may revisit any of them.

1. **The Secure Enclave blobs stay in keychain items**, as the notes have it ([3](#3-keys-and-certificates)). The device-signing key gates enrollment: with its blob in a file, any local process could mint a device certificate without Touch ID. The price is the keychain's password prompt after each rebuild, which `install.sh` raises in the terminal.
2. **The caps:** /16 per subnet, 8 subnets per CA.
3. **The CA's name:** `<host label>, SLL CA <n>`, with its ranges in the profile's description, not in the name.
4. **The device's name is typed on the device**, on the enroll page, as smgw does ([6](#6-enrollment)).
5. **`spikes/` stays** in the repo, as the record of what was checked.
6. **This document's length** is fine as it is.
