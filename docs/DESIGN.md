# Secure Localhost Loophole: design

Captured 2026-12-24, before any product code. The platform behaviour it relies on is being checked by the device spikes ([spikes/README.md](../spikes/README.md)). Marked **pending** below wherever a spike still has to settle a point.

SLL is the successor of smgw (secure-mac-gateway), a working prototype. SLL is a new codebase, much smaller, that copies smgw's code where it fits ([Reused from smgw](#14-reused-from-smgw)). Where this document and smgw's own documents disagree, this one describes SLL.

## Contents

1. [Threat model](#1-threat-model)
2. [Components and processes](#2-components-and-processes)
3. [Keys and certificates](#3-keys-and-certificates)
4. [Trusted networks and CAs](#4-trusted-networks-and-cas)
5. [Exposure](#5-exposure)
6. [Enrollment](#6-enrollment)
7. [Revocation](#7-revocation)
8. [The admin page on 9171](#8-the-admin-page-on-9171)
9. [The home page on 443](#9-the-home-page-on-443)
10. [Request checks](#10-request-checks)
11. [Install and uninstall](#11-install-and-uninstall)
12. [State on disk](#12-state-on-disk)
13. [Decisions on the recommended points](#13-decisions-on-the-recommended-points)
14. [Reused from smgw](#14-reused-from-smgw)
15. [Dropped, and why](#15-dropped-and-why)
16. [Open questions](#16-open-questions)

## 1. Threat model

**The main threat is other people on the same network.** A client certificate on every exposed port, checked against the device list on every request, keeps them out. **Malware running as the user on the Mac is not a main threat**: it can already read the services on `localhost`. A mechanism that only helps against it needs another reason to stay. That rule settles most of the trade-offs below.

| Who | Can | Can't |
|---|---|---|
| **Anyone on a trusted network** | See ports that ask for a client certificate. See the setup listener's plain-HTTP page during an enrollment (10 minutes at most). See the server certificate, so the Mac's addresses in that CA's subnets | Get past the TLS handshake without an enrolled device certificate. Guess a 128-bit enrollment code |
| **An on-path attacker** there | Tamper with the plain-HTTP setup page: swap the CA profile, or change its script | Pass the fingerprint comparison on the device. Use a stolen code: the real device then gets "code already used", and the Mac's window shows who redeemed it |
| **Anyone on an untrusted network** | Nothing: no listener is open there. Pinned listeners drop packets from other interfaces | |
| **An enrolled device's browser on a hostile site** | Cross-origin top-level GET navigations, which carry the certificate | fetch, POST or WebSocket across origins (Fetch Metadata and `Origin` checks) |
| **Another account on the Mac** | Reach loopback | Use 9171 at all: every request must come from a process of this user |
| **The user's own processes** (out of scope) | Everything the user can, including the CA keys through the daemon | |
| **Someone holding an unlocked device** | Use every exposed service | Keep it once the device is removed: revocation is immediate, needs no Touch ID and never waits |

**Out of scope:** root, the unlocked Mac in someone's hands, the devices' OS, the upstream apps' bugs, IPv6 (IPv4 only, apart from `[::1]:9171`), and one exposed service attacking another: browsers share cookies across ports on one address, so expose only tools you trust.

## 2. Components and processes

```text
 iPad / iPhone (Safari: the CA profiles trusted, the device identity installed)
   │ https://<addr>/           https://<addr>:<service port>/        client certificate REQUIRED
   │ http(s)://<addr>:9171/setup/   only during an enrollment       client certificate OPTIONAL
   ▼ trusted networks only, each listener pinned to its interface (IP_BOUND_IF)
┌──────────────────────────────────────── this Mac ────────────────────────────────────────┐
│ loophole serve   LaunchAgent in the user's Aqua session; root-owned binary                │
│   netwatch      SCDynamicStore events (60 s poll as a safety net) ─► trust per interface  │
│   CAs           server CA keys in the Secure Enclave, no presence; one server cert per CA  │
│   device signer Secure Enclave key, no presence; signs device certificates only           │
│   listeners     on services × trusted addresses; home on 443; setup on 9171 while open     │
│   engine        swift-nio-ssl ─► device list on every request ─► HTTP/1.1, SSE, WebSocket  │
│                   └─► 127.0.0.1:<port>  (the service, unchanged)                           │
│   admin         127.0.0.1:9171, [::1]:9171: the page and its API, this user's processes only│
│                                                                                            │
│ Secure Localhost Loophole.app (loophole-setup)   spawned for one enrollment, then gone:    │
│   Touch ID (LocalAuthentication) ─► the QR window (sharingType = .none); holds no keys     │
└────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Process | Runs as | Holds | Talks to |
|---|---|---|---|
| `loophole serve` | the user, LaunchAgent (`LimitLoadToSessionType: Aqua`) | the SE key blobs (through the keychain), server keys on disk, the device list in memory | the network, 9171, the setup app over pipes |
| `loophole-setup` in `Secure Localhost Loophole.app` | the user, spawned by the daemon | the enrollment code, while its window is open | the daemon, JSON lines on stdin and stdout |
| `loophole` CLI | the user, in a terminal | nothing | the daemon through 9171 (`status`), or nothing (`keys`, `selftest`, `version`) |

The Touch ID sheet names the app by its `CFBundleName`, hence the app bundle. The daemon never shows a window.

**Targets** (SwiftPM, the package at the repo's root):

| Target | Does |
|---|---|
| `SLLCore` | IPv4, fingerprints, ids, names; the config (rules, services, CAs, devices) and its files; trust rules; the exposure plan; interface labels |
| `SLLCerts` | Templates, the CA set and its planning, server certificates, the device signer and identities, PKCS#12, profiles, certificate details |
| `SLLNet` | Interfaces, `ipconfig`, classification, the watcher, listener plan, set and factory, the socket scan |
| `SLLProxy` | The engine: TLS, the gate, the proxy, the WebSocket relay, limits |
| `SLLWeb` | The home and setup responders, the web folder |
| `SLLAdmin` | The 9171 server, router, guards, peer lookup |
| `SLLDaemon` | The `Gateway` actor, the CLI |
| `loophole`, `loophole-setup` | Executables |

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
| **Server CA** | Made when networks are trusted ([4](#4-trusted-networks-and-cas)). Self-signed, 10 years. Critical `CA:TRUE, pathlen:0`; critical `keyCertSign, cRLSign`. **Critical name constraints:** one permitted iPAddress range per subnet it names; every IPv6 address excluded; DNS, email and URI names permitted only under `sll.invalid`. Key: Secure Enclave P-256, usable without asking. CN `<host label>, SLL CA <n>`, `n` never reused, so no two CAs share a name |
| **Server certificate** | One per CA. SANs: the Mac's addresses in that CA's ranges, IP only. EKU `serverAuth`, 397 days. A fresh software P-256 key at each issuance, on disk (0600). Each listener presents the certificate of the CA covering its address |
| **Device-signing key** | Secure Enclave P-256, usable without asking. Signs device certificates and nothing else |
| **Device-signing issuer certificate** | Self-signed, 10 years, CA:TRUE pathlen 0, `keyCertSign`. **Locks**, in case someone trusts it by mistake: EKU `clientAuth` only, and critical name constraints that permit only `sll.invalid` and exclude every IP address. Never on a device. Named in every CertificateRequest (`sendCANameList`), and the only trust root of the handshake's check |
| **Device certificate** | One per device. CN `<host label>, SLL device (<name>)`, which Safari's sheet shows. EKU `clientAuth`, **no SANs**, so no name constraint ever applies to it. 825 days. The key is made on the Mac and sent once in a PKCS#12 (key and certificate only, never an issuer). No copy is kept |
| **Device list** | The enrolled certificates' SHA-256, checked at the handshake and on every request. It decides who gets in: a valid signature alone isn't enough |

**Checked on this Mac** (`sll-spike verify`, 19 of 19 as expected): a CA naming two /23s accepts an address in either and one leaf naming both. It refuses an address outside both, a public name, a `.local` name, IPv6, and a leaf that adds any of those to good names. A later CA can't vouch for the first CA's subnets. A server leaf from the device-signing key is refused even with its issuer trusted, and only because of the locks. **Pending on iOS:** B9 and B5 (the same, in Safari), B2b (Safari offers an identity whose issuer has the locks and isn't trusted).

**The platform rules kept** (smgw's device findings): SAN required, CN ignored; EKU `serverAuth`; SHA-2; at most 825 days for a server certificate under a user-added root. No issuer in the PKCS#12, or the identity never shows in Safari. The legacy PBE (`PBE-SHA1-3DES`, MAC SHA-1). No device key whose scalar starts with a zero byte (LibreSSL encodes it in 31 bytes, and the PKCS#12 then holds no identity). The issuer must be named in the CertificateRequest, or Safari offers nothing.

**When to reissue a server certificate** (each CA's on its own):

| Event | Reissue? |
|---|---|
| A trusted address in the CA's ranges that the certificate doesn't name | **Yes**, at once, before its listeners open |
| An address goes away (Ethernet unplugged) | **No** |
| Reissuing anyway | Drop addresses not seen for 24 hours. Last-seen times are kept on disk, so a restart doesn't reset them |
| 300 of its 397 days, expiry, not this CA's, or a SAN outside the CA's ranges | **Yes** |
| A CA replaced | Its successor issues its own |

Devices never notice: the CA they trust is the same.

**Keys in the Secure Enclave:**
- each blob is a generic-password item in the login keychain, service `local.secure-local-loophole`, account `ca-<n>` or `device-signing`, ACL'd to the daemon's code signature (smgw's `CAKey.swift`);
- one item per key, so the CAs and the device key stay independent;
- after a rebuild the keychain asks once per item, and `install.sh` raises those dialogs in the terminal (`loophole keys`), not later from the LaunchAgent;
- a lost key (Mac erased) means a new CA, or new device certificates.

## 4. Trusted networks and CAs

**A fresh install has no rule and no CA.** That's a normal state: the page says "Trust a network to start", and exposing a service or enrolling a device waits for one.

**Rules.** The Mac tells networks apart by what each interface reports, so one network may need two rules. All are read from the system when trusting, never typed:

| Kind | A rule holds | Read from |
|---|---|---|
| Wi-Fi | SSID; security class (`PSK\|SAE` for WPA2 or WPA3 Personal, `8021X`); the subnet | `ipconfig getsummary`: it shows the SSID without Location permission |
| Ethernet | The router's /32; the subnet; the DHCP server's /32 and domain, when DHCP gave them | `ipconfig getsummary` |
| Never | Open or WEP Wi-Fi; link-local; iPhone and iPad links; Thunderbolt Bridge; tunnels and VPNs | |

**Trusting is one step for everything the Mac is on now:**

```text
 Trust networks ─► the dialog lists each Wi-Fi and Ethernet interface with an address, not trusted yet:
                     [x] Wi-Fi "Office Wi-Fi" (en0), WPA2/WPA3 Enterprise, 10.20.30.0/23
                     [x] Ethernet (en8), router 10.20.40.1, 10.20.40.0/23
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
| A subnet wider than /16, or a CA with more than 8 ranges | Refused |

**Never silent.** Nothing replaces or retires a CA on its own.
- **Replace the CAs:** an explicit action. It makes one CA covering a chosen set of subnets (the ranges of some CAs, and the subnets of current rules), retires the CAs it covers, and says plainly that every device must install the new profile before those addresses work again.
- **Remove a CA:** only when no rule uses it. It deletes its key and files, and says to remove its profile from each device.
- **Removing a rule** keeps its CA, so trusting the network again needs nothing on the devices.

**Problems with this model, and what the design does about them:**

| Problem | Answer |
|---|---|
| Trusting Wi-Fi alone, then Ethernet later in another subnet, gives two CAs | The dialog says to connect both first. Replace folds them later |
| Every new subnet (another floor, another building) adds a profile to each device, and a device without it gets a certificate warning there | The home page offers every CA's profile over HTTPS ([9](#9-the-home-page-on-443)), so no QR and no fingerprint comparison is needed for a later CA. Replace folds them |
| CIDR blocks are nested or disjoint, so a wider subnet around a CA's range can't be added | Refused, with Replace offered |
| One server certificate names every address in a CA's ranges, so a client that starts a handshake learns the Mac's other addresses there | Accepted (the notes chose one certificate). They're in the same office's subnets |
| An office subnet that changes for good | Replace, explicitly |

## 5. Exposure

**Each service is on or off.** A service that's on answers at every address the Mac has on a trusted network, each on its own listener pinned to that interface. The port is the same as on `127.0.0.1`.

| Service field | Meaning |
|---|---|
| `id`, `name` | For the page and the log |
| `port` | 1024 to 65535; not 9171, 8443 or 47100 to 47400 (the spikes); listened on at each trusted address, forwarded to `127.0.0.1:<port>` |
| `enabled` | On or off |
| `websocket` | Allow `Upgrade: websocket` (default off) |

Fixed for every service: `Host` and `Origin` rewritten to `localhost:<port>`, `Location` rewritten back, a 16 MiB request body, 60 s for the response head.

```text
 bindings = { (service, interface address) : service on, interface trusted } ∪ home ∪ setup (while open)
 SCDynamicStore event ─(200 ms)─► classify ─► trusted set changed? ─► close what's gone (and its connections), open what's new
                         also every 60 s, as a safety net
```

- **Ports close** at once when an interface leaves the trusted network, connections included. They reopen when it returns.
- **Pinned:** `IP_BOUND_IF` on every listener, read back after the bind. A connection that arrives at another of the Mac's addresses is closed. Never on loopback.
- **The open-port check** (kept from smgw): before opening a listener, the daemon scans the listening sockets once. It refuses a port that another process holds on `0.0.0.0` or on that address. Its own sockets are recognised by pid, including the `*.443` pair. If the scan fails, it retries every 30 s, and only until those openings are done. There's no regular scan.
- **Switching on a service** needs only the ports listening on `127.0.0.1`: the add form scans once when it opens.

## 6. Enrollment

```text
 Mac: localhost:9171       daemon                         Secure Localhost Loophole.app       iPad
 ──────────────────        ──────                         ─────────────────────────────       ────
 Devices › Add a device ─► spawn the app ───────────────► Touch ID: "enroll a new device"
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
                           hash matches, single use; key, certificate (device signer), PKCS#12, profile;
                           the fingerprint added to the device list
                           ── "redeemed: My iPad, 10.20.30.40" ► tick 3
                           ◄───────────────────────────────────────────────── tap Download: identity (once)
                                                                                              Settings: install
                                                                              other CAs: offered here, over HTTPS
                           ◄────────────────────────────────── first request with the new certificate, on home
                           ── "enrolled" ───────────────► tick 4, closes after 30 s; A:9171 closes
```

- **Touch ID is the gate** at the start: `LAContext` `.deviceOwnerAuthentication`, so Touch ID or the password, lid closed included. Reuse duration 0. It's a yes or no in the app, not a signature: nothing on disk is signed any more ([15](#15-dropped-and-why)).
- **The code** is 16 random bytes in the URL's fragment, so it never crosses plain HTTP. It's made by the app and shown only in its window: not over HTTP, on 9171, in argv or on the clipboard. The daemon keeps only its SHA-256 and compares in constant time. One use, 10 minutes, 5 wrong tries close the setup.
- **The QR's address** is the Wi-Fi address when Wi-Fi is trusted, else the first trusted interface in the system's order; the window has a picker. The setup page names **the CA covering that address**, its ranges and its fingerprint, and asks prominently for the comparison with the window: it's the only protection against a swapped profile.
- **The setup listener** is a listener of its own on `A:9171`, not the admin page. Plain HTTP and TLS share the port, told apart by the first byte. The client certificate is asked for, not required. It presents the covering CA's server certificate and names the device-signing issuer. It's open only during a setup.
- **Other CAs**, if any, are offered on the enroll page, which is already HTTPS under a trusted CA. One fingerprint comparison per device, ever.
- **Re-enrolling:** remove the old identity profile first, or Safari shows a picker. The old entry stays until removed.

| Setup ends | When |
|---|---|
| Done | 30 s after the first request with the new certificate |
| Cancelled | The window's Cancel, the page's Cancel, or the window closed |
| Timed out | 10 minutes with no redemption, or 10 minutes after one with no profile fetched |
| Refused | 5 wrong codes, or the QR's network no longer trusted |

## 7. Revocation

**Devices › Remove**, on the admin page:

1. It needs no Touch ID, and there's no prompt, queue or rate limit to wait on.
2. The fingerprint leaves the in-memory list first, then `devices.json`.
3. The daemon closes the device's open connections (`ConnectionRegistry.reauthorize`), idle keep-alives and SSE streams included.
4. Its next connection fails at the handshake. A request on a connection that slipped through gets 403.

**Expired** device certificates (825 days) are refused the same way; the home page warns 30 days ahead. The profile stays on the device until the user removes it, and does nothing.

## 8. The admin page on 9171

`127.0.0.1:9171` and `[::1]:9171`: services, networks, CAs, devices. No developer mode and no port 9173: page changes are checked with the screenshot tool, `web/tools/shot`, over fixtures.

**Every request** must meet all of these:
- `Host` is `localhost:9171`, `127.0.0.1:9171` or `[::1]:9171`, else 421 (DNS rebinding);
- both ends of the connection are loopback;
- **the peer is a process of this user**, found through libproc, else 403. This covers reads too: one rule for every route, and the state names Wi-Fi networks, processes and devices.

**Every POST** also needs JSON, `X-SLL-CSRF` with the page's token, `Origin` (when sent) equal to the page's own, and `Sec-Fetch-Site` (when sent) `same-origin`.

**Every answer:** `Cache-Control: no-store`; CSP `default-src 'self'; frame-ancestors 'none'`; no CORS.

| Route | Does |
|---|---|
| `GET /` | The page, with its CSRF token |
| `GET /api/v1/state` | Interfaces and their trust; rules; CAs (ranges, fingerprint, server certificate, in use); services and where each listens or why not; devices; the setup's progress (never the code); banners. `ETag`; built only when something changed (a generation counter). The page polls it every 3 s |
| `GET /api/v1/sockets` | Scans the listening sockets now: the tree grouped by interface and address, with **Expose** on `127.0.0.1` TCP sockets. Only the pop-up calls it, every 3 s while it's open |
| `GET /api/v1/networks/proposal` | What Trust networks would do now ([4](#4-trusted-networks-and-cas)) |
| `POST /api/v1/networks/trust` | `{interfaces, subnets}`: confirm, with the subnets shown |
| `POST /api/v1/networks/<id>/remove` | Remove a rule; its CA stays |
| `POST /api/v1/cas/replace`, `POST /api/v1/cas/<n>/remove` | The explicit CA actions |
| `POST /api/v1/services`, `/services/<id>`, `/services/<id>/remove` | Add (on by default, as Expose does), change, remove |
| `POST /api/v1/setup`, `/setup/cancel` | Start an enrollment (`{name?, address?}`): the Touch ID is the app's. Answers `{started, expires, address}`, never the code |
| `POST /api/v1/devices/<id>/remove`, `/devices/<id>/name` | Revoke; rename (display only) |
| `GET /api/v1/certificates/<id>`, `…/pem` | One certificate taken apart, for the certificate dialog |
| `GET /api/v1/log?n=200` | The log's tail, which holds no secrets |

`web/api/v1/` holds the routes and the schema of every body. Fixtures are checked by both the Swift tests and the page's tests, so the two sides can't drift. `loophole status` reads `/api/v1/state`.

## 9. The home page on 443

**`https://<address>/`, no port**: one bookmark per Mac address. It lists the services that are on, linked at the host the device used, and shows "this device: My iPad, certificate until …". It offers the profile of every CA, over HTTPS. It's on whenever the Mac is on a trusted network, with no switch, and it requires a device certificate like every port.

**Listening on 443 without root** (**pending:** A2, B7):
- macOS allows a port below 1024 without root only on `0.0.0.0`. So there's one listener per trusted interface, on `0.0.0.0:443`, pinned with `IP_BOUND_IF`, with `SO_REUSEADDR` and `SO_REUSEPORT` so two can coexist.
- Each one closes a connection whose local address isn't its interface's trusted address. That, and the pin, keep it off other networks and off loopback.
- The daemon doesn't run as root.
- **If the spikes refuse the pair:** home listens on 8443 at each address, like a service, and the README changes.

What changes with 443:
- the `Origin` check treats `https://a` and `https://a:443` as equal;
- the listener plan allows `0.0.0.0` for home on 443 only, keyed by interface, with a bind address separate from the expected local address;
- the open-port check recognises the daemon's own pinned `*.443` pair by pid, and still reports another app's `*.443` or `<address>:443`: an app on the specific address would win the connections silently. Home then stays closed, and the page says why.

## 10. Request checks

Kept from smgw (`RequestGate.swift`, `ClientCertificatePolicy.swift`), on every exposed port, the home page and the setup listener:

| Check | Rule |
|---|---|
| Handshake | TLS 1.2 or 1.3 (**pending B2:** a cap at 1.2 if Safari misbehaves under 1.3). The device-signing issuer is named. The callback accepts only a leaf the device signer issued: valid now, not a CA, EKU `clientAuth`, no SANs, no unknown critical extension. On required ports, the fingerprint must be on the list. 120 s, since Safari holds the handshake while its sheet is up |
| Device list | Checked again **before every request**, so a revocation takes effect on the next one |
| Target | Origin-form only. No `CONNECT`, absolute form, `.` or `..` segments, or control characters |
| `Host` | The connection's local address, on this port (443 may be left out); else 421 |
| `Origin` | When sent, `https://<host>[:port]`, port 443 left out |
| `Sec-Fetch-Site` | Cross-site only for top-level GET or HEAD navigations; everything else same-origin, `none`, or absent |
| WebSocket | Only if the service's switch is on, a GET, and `Origin` its own |
| Headers | Hop-by-hop stripped; the client's `X-Forwarded-*` replaced; no cookie ever set by SLL |

Limits, also kept: 64 KiB of headers, 100 fields; 512 connections, 128 per device, 16 per source before authentication; keepalive drops a vanished device in about a minute; 120 s idle; 60 s write stall.

**The log:** one line per request (device, peer, local address, method, path without the query, status, bytes, time), plus events: trust changes, listeners, certificates issued, enrollments, removals. Never queries, headers, bodies, codes, keys or more than a short fingerprint.

## 11. Install and uninstall

**Built as the user, with the normal toolchain, from the checkout. `sudo` only to put files in place.**

```text
 scripts/install.sh   (in your own terminal, as yourself)
   as you    checks: macOS 26, arm64, not root, the console user, Swift 6.2
             warns about uncommitted files (doesn't refuse)
             swift build -c release; assembles Secure Localhost Loophole.app; codesign -s - --options runtime
   sudo      launchctl bootout the old agent
             install root:wheel 755/644 into /usr/local/libexec/secure-local-loophole/ (loophole, the app, web/)
             /Library/LaunchAgents/local.secure-local-loophole.plist, root-owned
             socketfilterfw: remove the old entry, add and unblock the new binary
             sudo -k
   as you    loophole keys        (the keychain's one-time dialogs after a rebuild, here rather than later)
             launchctl bootstrap gui/$UID …; wait until loophole status answers
 scripts/uninstall.sh [--purge]
   boots it out; sudo removes the files, the plist and the firewall entry; deletes the keychain items;
   --purge also deletes the state folder and the logs; says to remove the profiles on each device
```

- **The installed files are root-owned.** It costs nothing once `sudo` copies them. The daemon checks, when it starts, that its binary, the app and the web folder are root-owned (smgw's `TrustedPath`) and refuses otherwise.
- **The binaries stay signed** (ad hoc, hardened runtime): the keychain items' ACL and the firewall entry depend on it.
- **The web files** sit in one folder, replaced by each install and read when the daemon starts. An install restarts the daemon.
- **Before the first install over smgw:** run `/usr/local/bin/smgw-uninstall --purge`, which frees 9171 and removes its agent, keychain items and firewall entry. On each device, remove smgw's two profiles: its CA can vouch for every private range.

## 12. State on disk

`~/Library/Application Support/secure-local-loophole/`, mode 0700. Files are 0600, written atomically (a temp file, then `rename`), and unsigned. Each part is independent: replacing a CA touches only `cas/`.

| Path | Holds |
|---|---|
| `config.json` | The host label, the rules, the services, the home port, the CAs in use (id, ranges, retired or not), the next CA number |
| `cas/<n>/ca.pem` | The CA's certificate |
| `cas/<n>/server.pem`, `server.key.pem` | Its server certificate and key |
| `cas/<n>/addresses.json` | The addresses seen in its ranges, with when, for the 24-hour drop |
| `device-signing/issuer.pem` | The device-signing issuer's certificate |
| `devices.json` | The device list: id, name, model, SHA-256, serial, enrolled, not after, last seen (written at most once a minute) |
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
| 443 through pinned `0.0.0.0` listeners, `SO_REUSEPORT` if needed; else 8443 | **Adopted, pending A2 and B7** |
| Home on whenever the Mac is on a trusted network | **Adopted** |
| Review findings (notes §7) | **Adopted:** the same-user check on every 9171 request, reads included; no 5 s `ipconfig` poll (events, plus 60 s); the state rebuilt only on change. Pages split across ports stay a README requirement |

**Questioned:**
- **"One server certificate for every listener"** becomes one per CA. That follows from the per-CA decision.
- **"Keep signing, because keychain access depends on it."** Kept, but the keychain's per-binary ACL guards only against the user's own processes, which the threat model rules out. It costs a password dialog per key after every rebuild. See [16](#16-open-questions).

## 14. Reused from smgw

K: copied nearly verbatim. A: copied and changed. N: new.

| SLL | From smgw | |
|---|---|---|
| `SLLCore` | `IPv4`, `Fingerprint`, `Identifiers`, `InterfaceLabel` | K |
| | `NetworkTrust` (no VPN), `Policy` → `Config` (no version chain, signature, `revoked` or pinned CA), `PolicyValidation` → `Ports` and the rule checks, `Exposure` (on/off × trusted interfaces), `DeviceRegistry` (the lookup, unsigned), `Enrollment` (the code only) | A |
| | The CA plan: a trust step → reuse, new or refused | N |
| `SLLCerts` | `PKCS12`, `SpawnedTool`, `CertificateDetails` | K |
| | `SMGCertificates` → templates (spikes' `Templates.swift`), `CertificateAuthority` → the CA set and the device signer, `Profiles` (per-CA identifiers), `DeviceIdentity` | A |
| `SLLNet` | `IPConfigSummary`, `HardwarePorts`, `PCBList`, `Subprocess`, `ListenerSet`, `SystemNetworkSource` | K |
| | `NetworkClassifier`, `NetworkWatcher` (no VPN; 60 s poll), `ListenerPlan` (pinned wildcard keyed by interface), `NIOListenerFactory` (bind address apart from the expected one), `SocketOptions` (`SO_REUSEPORT`), `ListeningSockets` (own pid excluded) | A |
| `SLLProxy` | `GatewayHandler`, `RelayHandler`, `HeaderRewriter`, `Upstream`, `ConnectionRegistry`, `ConnectionState`, `DeviceAuthorizer`, `Configuration`, `GatewayPages`, `ProxyLog` | K |
| | `GatewayEngine` (the issuer is the device signer's), `ClientCertificatePolicy`, `RequestGate` (Origin at 443) | A |
| `SLLWeb` | `Replies`, `WebAssets` | K |
| | `SetupResponder`, `EnrollmentSetup` (the covering CA; no signer, no code-derived key), `HomeResponder` (443, CA downloads), `WebBundle` (one folder, no manifest) | A |
| `SLLAdmin` | `LocalUIServer`, `PeerLookup`, `APIReply` | K |
| | `LocalUI` (new routes; the peer rule on every request), `V1/Requests` (one action per request) | A |
| `SLLDaemon` | `GatewayLog` | K |
| | `Gateway` (no signed state; no CA is normal; per-CA certificates; retries), `GatewayView` (smaller state), `PortsView` → `/sockets`, `CAKey` (one item per key), `Paths`, `StateFiles`, `CLI`, `Status`, `Serve` (no socket loop), `Selftest` (the 443 pair), `SetupHandoff` | A |
| `loophole-setup` | `QRCode` | K |
| | `SetupWindow` (no revoke, no changes panel), `Commands.setup`, `ApproverClient` and `Protocol` (an `enroll` session only), `SecureEnclaveSigner` → an `LAContext` gate, `TrustedPath`, `LoginKeychain` (into the daemon) | A |
| `web/` | `ui/` lib, `iface.js`, `sockets-tree.js`, `cert-dialog.js`, `log.js`, `ui.css`; `device/` pages; `tools/shot` | K |
| | `app.js`, `api.js`, `store.js`, `index.html`; `expose-dialog`, `options` → networks and CAs, `devices`, `sockets-tree` view in a pop-up; `api/v1/` schema and routes, much smaller | A |
| `scripts/` | `install.sh`, `uninstall.sh`, a few parts of `lib/install-common.sh` (output, ownership checks, sudo, the web files), `test-install-scripts.sh` | A |
| `Support/` | The LaunchAgent plist, the app's `Info.plist` | A |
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
| The 10 s socket loop; the 5 s `ipconfig` poll | Sockets are scanned when asked, or before opening; the network comes as events, plus a 60 s poll |
| `init-ca`, `--permit-ipv4`, the host label asked at install | CAs come from the subnets when trusting |
| Everything that read or accepted smgw's CA, certificates, policy or device records | No migration |

## 16. Open questions

1. **Keychain items or files for the Secure Enclave blobs?** Files (0600, beside each CA) would still be non-exportable and useless off this Mac. They'd drop the dialogs after every rebuild, and the keys' dependence on the code signature. They lose only the per-binary ACL, which guards against the user's own processes. The notes keep the keychain; this design follows them until the user says otherwise.
2. **The width cap:** /16 per subnet and 8 subnets per CA. Is an office ever wider?
3. **The CA's name:** `<host label>, SLL CA <n>`, its ranges in the profile's description. Or the ranges in the name itself, for Certificate Trust Settings? Long ranges hit the name's 64-character limit.
4. **Ask for the device's name on the Mac, or on the device** (as smgw did)? On the device, the enroll page proposes "iPad" or "iPhone".
