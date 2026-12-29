# Secure Localhost Loophole: plan

Captured 2026-12-24. The implementation in agent-sized steps, built from the bottom up, since SLL is a new codebase. Each step names what it ports from smgw (`main` at `37d8c24`; [DESIGN.md](DESIGN.md) section 14 has the file list), its tests, and when it's done. Port from `37d8c24`, not `91cd15e`: it bounds every blocking call (`DedicatedThread`, deadlines), reads a child's pipes to EOF, bounds the local API's answers, and starts the peer lookup at a request's head.

**Order.** The notes' section 8 order assumed changing smgw in place. Here:
- its "split the CA and the device-signing key" is step 2;
- "on/off services" is step 5;
- "Touch ID only for enrollment" is step 7;
- "the sockets pop-up, no developer mode" is step 8;
- "simplify the build and install" is step 10;
- the docs are step 12;
- the rename has no step: the codebase starts with its name.

**Rules for every step:**
- Swift 6.2 tools, macOS 26, strict concurrency. Build and test with `swift build --disable-sandbox` and `swift test --disable-sandbox`.
- **No test binds a socket**: EmbeddedChannels and fakes, as smgw's tests do. Anything that needs a socket goes into `loophole selftest --sockets` (step 9), which the user runs.
- Commits are small, unsigned, on `main`, with titles starting `sll: `.
- Generic wording in the repo: sample data from private and documentation ranges, "Home Wi-Fi", "My iPad".
- A step changes [DESIGN.md](DESIGN.md) where it decides something new.

## Step 0. The device spikes: done

**The user** ran [spikes/README.md](../spikes/README.md) on 2026-12-24 on a managed iPad (iPadOS 27.3), Wi-Fi and Ethernet both connected. Its results table has the details; DESIGN.md has the consequences.

| Result | Decided |
|---|---|
| A2 passes, B7 fails: the pinned `0.0.0.0:443` pair binds, but its Ethernet listener never answers a device on the Wi-Fi subnet (`SYN_RCVD`) | **Home on 8443**, one listener per address, like every service. No 443 machinery |
| B1 to B6 and B9 pass | No TLS cap. The issuer keeps its locks. A CA names several ranges, and several CAs coexist |
| B3 and B4: WebSockets carry the device certificate | WebSockets work; each service keeps its WebSocket switch |
| B8 (unplugging) and B10 (the iPhone) | Not run yet. B8 failing would make step 5 reopen listeners when an interface's index changes |

## Step 1. Core types and the config files (`SLLCore`)

- **Port:** `IPv4`, `Fingerprint`, `Identifiers` and `InterfaceLabel` without VPN, with their tests. Also smgw's `StateFiles` read and atomic-write helpers (lines 66-127).
- **New:** `Config` (host label, rules, services, CAs in use with their ranges and number, home port), `DeviceList`, and the files of DESIGN.md section 12. Strict decoding: an unknown field or a bad value refuses the whole file.
- **Tests:**
  - round trips;
  - strict decoding;
  - writes are atomic and 0600, in a 0700 folder;
  - a fresh state is valid and holds no rule, no CA and no device.
- **Done when** they pass and nothing reads, signs or verifies a signature.

## Step 2. Certificates and the CA set (`SLLCerts`)

- **Port:**
  - `PKCS12`, `SpawnedTool` and `CertificateDetails` as they are;
  - `Profiles`, with each CA's own identifier;
  - `DeviceIdentity`, issued by the device signer;
  - the templates from `spikes/SpikeKit/Templates.swift`, with the design's validity (10 years, 397 days, 825 days).
- **New:**
  - `SigningKey`, a protocol: software keys in tests, the Secure Enclave in step 5;
  - `CASet`: the CAs and their ranges, `covering(address)`, and the planner. A trust step's subnets become reuse, one new CA, or refused. Replace and remove are explicit;
  - `ServerCertificates`: one per CA, with DESIGN.md section 3's reissue rules and last-seen times;
  - `DeviceSigner`: the issuer certificate with its locks, issuing device identities.
- **Tests:**
  - every row of DESIGN.md section 4's case table, and its invariant that no address is covered by two CAs;
  - the reissue table, event by event, on a virtual clock;
  - the templates' extensions;
  - **the `security verify-cert` matrix of `sll-spike verify`, as a test** (it needs no socket);
  - the PKCS#12 holds only the device certificate;
  - port smgw's `CANameListTests`: the device signer named in the CertificateRequest while the server certificate comes from a server CA, under TLS 1.2 and 1.3, required and optional.
- **Done when** they pass, the 19 cases included.

## Step 3. The network (`SLLNet`)

- **Port as they are:** `IPConfigSummary`, `HardwarePorts`, `PCBList`, `Subprocess`, `SystemNetworkSource`, `ListenerSet`, and the fixtures.
- **Also port as they are:** `SocketOptions` and `NIOListenerFactory`: one listener per address, pinned, its local address compared on every accept.
- **Adapt:**
  - `NetworkClassifier` and `NetworkWatcher`: no VPN; a 60 s poll;
  - `ListenerPlan`: bindings without a source filter; `0.0.0.0`, loopback and link-local refused;
  - `ListeningSockets`, for the open-port check: its own sockets known by pid, and another process's `*.<port>` or `<address>:<port>` as a conflict.
- **Tests:**
  - the classifier over the fixtures;
  - the plan: `0.0.0.0` refused, loopback refused, a port wanted twice on one address refused;
  - the socket table with its own pid, another process's wildcard and its specific address.
- **Done when** they pass.

## Step 4. The engine (`SLLProxy`)

- **Port as they are:** `GatewayHandler`, `RelayHandler`, `HeaderRewriter`, `Upstream`, `ConnectionRegistry`, `ConnectionState`, `DeviceAuthorizer`, `Configuration`, `GatewayPages`, `ProxyLog`.
- **Adapt:**
  - `GatewayEngine`: the trust root and the client check are the device signer's; each listener has its CA's server certificate; no TLS cap;
  - `ClientCertificatePolicy`;
  - `RequestGate`: no path blocklist, no read-only;
  - drop `SourceFilter`, the path blocklist and read-only.
- **Tests:** port `ProxyTests`, `StreamingTests`, `TLSTests` and `UnitTests`, and add:
  - a certificate from a server CA refused as a client's;
  - one signed by the device signer but not on the list, refused;
  - a revocation mid-connection closes it, keep-alive and SSE included;
  - WebSocket only with the switch on.
- **Done when** they pass.

## Step 5. The daemon's core (`SLLDaemon`): done

Built on 2026-12-25, with the trust step and enrollment. Decided on the way: a reissue rebuilds its CA's listeners in place, the sockets staying open ([DESIGN.md](DESIGN.md) section 3); the admin API's seam is `SLLAdmin`'s `AdminGateway`, with typed answers, whose JSON is step 8's. `loophole status` prints only the daemon's health until step 8 gives the state its JSON.

- **Port:** `Gateway`, without the signed state, the approver or dev mode:
  - "no CA" is a normal state;
  - each CA's certificate is ensured before its listeners open;
  - failed scans and issuances are retried every 30 s, until they succeed.
- **Also port:** `GatewayLog`, `Paths`, `Serve` (no socket loop), `Status`, `CLI` (`serve`, `status`, `version`, `keys`), `Adapters`.
- **Keys:** `CAKey` becomes one keychain item per key, service `local.secure-local-loophole`.
- **Tests,** with the environment injected (fakes for the network, the factory, the keys and the clock):
  - a fresh start opens nothing and says "trust a network";
  - with a CA and a service on: a listener on each trusted address, presenting its CA's certificate;
  - unplugging Ethernet closes its listeners and reissues nothing;
  - a new address in the ranges reissues once;
  - removing a device closes its connections at once;
  - a failed scan is retried, and only while it's needed.
- **Done when** they pass, and DESIGN.md sections 5 and 7 hold as written.

## Step 6. Trusting networks and the CA actions: done

- **New** (`SLLDaemon` and the API's request types): the proposal, the trust step's confirmation (409 if the subnets changed), removing a rule, replacing CAs, removing a CA.
- **Tests:**
  - Wi-Fi and Ethernet in two subnets, trusted together: one CA, both ranges;
  - a later rule inside it: reused;
  - another subnet: a second CA;
  - a wider subnet around a CA's: refused, with replace offered;
  - replace: the old CAs retired, the new one's certificate issued, the page's warning;
  - no path that retires or replaces a CA silently;
  - the proposal lists the services that will open.
- **Done when** they pass.

## Step 7. Enrollment: done

The setup app's protocol and the enrollment's edge cases are in [DESIGN.md](DESIGN.md) section 6. Not run yet: the app's window and Touch ID (no test drives AppKit or `LAContext`), and the device pages' scripts in a browser. Changed after the review (2026-12-25): every redemption waits for the setup window's Approve or Reject, and nothing is issued before it; the trust tick and the window's warning go by the addresses that downloaded the CA profile; one setup at a time.

- **Port:**
  - the setup app `loophole-setup`: `QRCode`, `SetupWindow` (no revoke, no changes panel), an `LAContext` gate (from `SecureEnclaveSigner`: no biometry-only, reuse 0, the error mapping), and a four-message protocol (from `Protocol` and `ApproverClient`);
  - `SetupResponder` and `EnrollmentSetup`, with the CA covering the QR's address, no signer and no code-derived key;
  - `web/device/`, the setup page showing the CA's ranges, and the enroll page asking for the device's name;
  - `SetupHandoff`.
- **The enroll page** offers the other CAs' profiles over HTTPS.
- **Tests,** in memory, end to end with a fake app:
  - the plain page and the right CA's profile;
  - the probe;
  - a wrong code, a used one, an expired one, and 5 wrong ones;
  - the profile served once;
  - the device list written;
  - the setup closed when the network goes;
  - the code never in any answer or log.
- **Done when** they pass and a setup runs in memory from start to "enrolled".

## Step 8. The admin page and its API (`SLLAdmin`, `web/ui`): done

Built on 2026-12-25. The server, router, guards and peer lookup are `SLLAdmin`'s `AdminServer`, `AdminAPI` and `PeerLookup`; the JSON is `Wire` and `SocketsView`, from the typed answers of `AdminGateway`; the daemon starts the server before the state loads. The fixtures in `web/fixtures/v1/` are written by the Swift encoders (`SLL_WRITE_FIXTURES=1 swift test --filter FixtureTests`) and compared on every run, and both sides check them against the schema. Decided on the way ([DESIGN.md](DESIGN.md) section 8): the static files under `/ui/` are the peer rule's one exemption; the peer's uid is checked, not only libproc's view; the ETag carries a token of the daemon's run; certificate ids are a kind and a SHA-256, with no list route; the add-service body may leave the id to the daemon; the state is never a function of the clock. Not run yet: the page in Safari against a live daemon.


- **Port:**
  - `LocalUIServer` and `PeerLookup`, the peer now checked on every request;
  - `LocalUI`, with DESIGN.md section 8's routes and the state's generation `ETag`;
  - `PortsView`, as `/api/v1/sockets`;
  - `CertificatesView`;
  - `web/ui`: lib, models, the sockets tree in a pop-up, the expose and certificate dialogs, networks and CAs, devices;
  - a small `web/api/v1` schema and routes, the fixtures and the contract tests on both sides;
  - `web/tools/shot`.
- **Tests:**
  - Swift: the guards (Host, loopback, another user's process, CSRF, Origin); every route against the schema; the state unchanged until the generation moves;
  - node with happy-dom: the page over every state fixture; the pop-up scans only while it's open.
- **Done when** both sides pass, the shot tool renders every state, and nothing listens on 9173.
- **The page, decided on the way:**
  - every request has a deadline a little past the daemon's own (35 s for a GET, 160 s for a POST, which covers the setup app's Touch ID), and every answer must be JSON, so no action is left waiting;
  - the poll skips its turn while a state request is still out; the sockets pop-up skips a tick while a scan is out, and opens with loopback unfolded, where the apps to expose are;
  - removing a service, a rule or a CA asks the browser's confirm first; removing a device asked too, until the review: it's one click with no confirm now, since revoking must never wait ([DESIGN.md](DESIGN.md) section 7);
  - Add a device sends `{}`, the daemon picking the address (the setup window has the picker), and is off while a setup is open or no CA is active;
  - Expose sends `{name, port}`, and `websocket: true` only when ticked, never an `id`;
  - `web/test/uncovered.json` lists the schema properties no fixture shows; it isn't under `web/fixtures/v1/`, where the Swift contract test reads every file as an API body.

## Step 9. The home page and the self-test: done

Built on 2026-12-25: `SLLWeb`'s `HomeResponder` and `web/device/home.html`, over a board the daemon publishes at every recompute; `GET /ca/<n>.mobileconfig` for each CA's profile; `loophole selftest --sockets`. Decided on the way ([DESIGN.md](DESIGN.md) section 9): no refusal pages, since a device the list doesn't take fails the handshake; a service is a link where its listener is open, else the page says where it is; the self-test also refuses an identity from the signer that isn't enrolled, and checks the server certificate is a server CA's. Not run yet: `selftest --sockets` on the user's Mac, and the page on a device.


- **Port:**
  - `HomeResponder`: on 8443, at each trusted address; links at the host the device used; every CA's profile over HTTPS;
  - `Selftest`: `IP_BOUND_IF` read back, and the device signer named under TLS 1.3 and 1.2, checked with `openssl s_client`;
  - `loophole selftest --sockets`, for the user.
- **Tests:** the page in memory: links, the device's expiry warning, the CA downloads.
- **Done when** they pass, and `selftest --sockets` passes on the user's Mac.

## Step 10. Install and uninstall: done

Built on 2026-12-25: `scripts/install.sh`, `uninstall.sh` and `lib/common.sh`, the `Support/` plists, and `scripts/test-install-scripts.sh` (142 checks, shellcheck clean). Decided on the way ([DESIGN.md](DESIGN.md) section 11): everything is assembled as the user in `.build/install/`, and root only copies that tree into a new folder and swaps it in; the agent is booted out and in without sudo; port 9171 counts as SLL's own only for the agent's pid; the keychain items are deleted by their service until none is left. Not run yet: a real install.

- **Port, cut down:** `scripts/install.sh` and `uninstall.sh`, with DESIGN.md section 11's steps; parts of `lib/install-common.sh`; `test-install-scripts.sh`; the LaunchAgent plist and the app's `Info.plist`.
- **Tests:** dry runs in fake roots:
  - builds as the user;
  - `sudo` only to copy, and for the plist and the firewall;
  - root-owned files;
  - uncommitted files warned about, not refused;
  - `loophole keys` run as the user;
  - uninstall --purge removes the state, then the keychain items under the service; without it, both stay.
- **Done when** the dry runs pass, and the user's first real install answers `loophole status`.

## Step 10b. One app bundle, and Location: built

Built on 2026-12-27, on the branch `bundle-daemon`. Some macOS releases show the Wi-Fi's name only to a process that may use Location, and macOS grants Location to an app by its bundle's main executable. Decided ([DESIGN.md](DESIGN.md) sections 2, 4, 11):

- **The layout:** the daemon is the main executable of `Secure Localhost Loophole.app` (bundle id `local.secure-local-loophole`); the LaunchAgent runs it with `serve`; the CLI is the same program, at a documented path, with no symlink.
- **The setup window** is the same binary, `loophole setup-window`, spawned by the daemon from its own installed path; the `loophole-setup` target is gone, its window code is `SLLSetupWindow`. One code identity, no nested code to sign.
- **Location** is consulted only when ipconfig hides a Wi-Fi's name, and once allowed the name is read through CoreWLAN into ipconfig's fields; the page says why a name is hidden, with Ask for Location or where to turn it on. The app is signed with the Location entitlement.
- **After the spike** (2026-12-29, a Mac whose macOS redacts the name everywhere; DESIGN.md section 4): `serve` checks in as an accessory app on the main thread at start; every CoreWLAN read runs on the main thread, bounded; the prompt comes only from `loophole location-request`, launched through LaunchServices by install.sh (when the name is hidden, on every install, since each loses the grant) and by the page's Ask for Location through the daemon, never from the agent; the status is Core Location's delegate's first answer, `unknown` until then.
- **The upgrade** from the old layout swaps the whole folder as always, removes the old binary's firewall entry first, and keeps the state and the keys: one keychain dialog per key, as after any rebuild.

- **Tests:**
  - Swift: the install's paths and the bundle's checks (`TrustedPath`, `Serve.installProblem` over a fake tree, the old layout refused); `Support/`'s Info.plist keys, entitlements and LaunchAgent; the setup window spawned as `loophole setup-window` from the bundle's executable, and routed before the CLI; Location consulted only for a hidden name, asked once, CoreWLAN's name and security through a stand-in, matching as on ipconfig's word; the state's `location` and `ssid_hidden`, the request's answers and refusals, the trust dialog's words;
  - web: the hidden name's reason and Ask for Location, the refusal's pointer to System Settings, the new fixtures against the schema;
  - installer: the new tree, signing with the entitlement, the firewall entry the app's, and the upgrade from the old layout in the fake root.
- **Done when** they pass, and step 11's new rows hold on the user's Mac.

## Step 11. On the devices: the notes' "done when"

The user checks each item on the real iPad and iPhone:

| Item | How |
|---|---|
| An enrolled iPad opens an exposed page at both the Ethernet and the Wi-Fi address | Both bookmarks |
| Unplugging Ethernet leaves Wi-Fi working, with no new server certificate | The log: no "issued" line |
| A new address in a trusted subnet works without touching the iPad | Renew the DHCP lease, or another desk |
| A device without an enrolled certificate reaches nothing | A device with no identity |
| A certificate signed by the device-signing key but not on the list is refused | `selftest`, or a removed device |
| A removed device is refused at once and its connections drop, with no Touch ID and no confirm | A page that streams, then Remove |
| Enrolling waits for Approve in the setup window, which names the device and its address; Reject issues nothing, and the device says so | Enroll the iPad; then a second setup, rejected |
| A home-page link opens a service that takes only `Sec-Fetch-Site: none` or `same-origin` (it now gets `none` on a navigation) | The transcript viewer, from home |
| The CA profile installs and is trusted with the server CA's EKU `serverAuth`; a reissue signs with the Mac's screen locked | The iPad; the log after a DHCP renewal while locked |
| In another account's session the LaunchAgent exits at once and leaves 9171 to the installing account; a stopped daemon stays stopped until the next login | Log in as another user; `launchctl print` |
| The install's keychain check raises no dialog; with state but no keys, it offers the fresh start | `scripts/install.sh`, after deleting a key in Keychain Access |
| The CA can't vouch for an address outside its subnets or any usable host name, on iOS | spike B9, and the CA's details |
| The device-signing key can't make a certificate a device accepts for a server | spike A1, case 15 |
| Leaving the trusted network closes every port | `lsof -nP -iTCP -sTCP:LISTEN` after switching Wi-Fi off |
| A fresh install has no CA; trusting the office's Wi-Fi and Ethernet together makes one, naming both subnets; a later rule in them reuses it | The page and its CA list |
| With the sockets pop-up closed, no regular socket scan; a port already open on every address is still refused | The log, and a test app on `0.0.0.0` |
| The home page opens at `https://<address>:8443/` on both connections, lists every service that's on, doesn't answer on an untrusted network; the daemon isn't root; 9171 isn't reachable from the network | The iPad; `ps`; another machine |
| Nothing listens on 9173; no code supports the old CA or records | `lsof`; `git grep` |
| The build runs as the user; `sudo` only puts files in place and adds the firewall entry | The install's output |
| Every Swift, web and installer test passes | `swift test`, `npm test`, the dry runs |
| The upgrade from the old layout keeps the CAs, rules and devices; the keychain asks once per key, and only once | `scripts/install.sh` over the old install; the page; a device's bookmark |
| The Touch ID sheet still names Secure Localhost Loophole; the setup window runs as `loophole setup-window` | Add a device |
| Where macOS hides the Wi-Fi's name: the Location prompt names the app; allowed, the name shows and its rule trusts; denied, the page points to System Settings | A Mac whose ipconfig prints `<redacted>`; the log's "Location for Secure Localhost Loophole" line |
| CoreWLAN reads the name and security under the LaunchAgent; the firewall entry for the app lets the daemon listen without a prompt | The page's Networks table; `socketfilterfw --listapps` |
| C7: the daemon's main-thread reads keep giving the name for minutes: a read every 10 s for 10 minutes, with Wi-Fi turned off and on again in between, the name back each time it reconnects | The log's trust lines; the page's Networks table; `loophole status` |
| `install.sh` on a Mac that hides the name: the prompt comes, Allow is reported as granted and the Wi-Fi then trusts; Don't Allow and Location Services off are reported as such; on a Mac that shows the name, the step is skipped with its line | The install's output; the page |
| Ask for Location on the page: the prompt comes from the app launched through LaunchServices, `asking` shows meanwhile, and the answer reaches the daemon once it's over | The page; the log's "Location asked for" and "Location for Secure Localhost Loophole" lines |
| The daemon checked in as an app but never running AppKit's event loop: never "not responding" in Activity Monitor, and logging out or restarting isn't held up by it | Activity Monitor; log out and back in with the daemon running |

**Done when** every item is ticked.

## Step 12. The docs in line

README: the install section for real. DESIGN.md: B8's, B10's and step 11's results, nothing pending left. spikes/ stays, as the record.
