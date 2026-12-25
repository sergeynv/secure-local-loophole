# Device spikes

Small throwaway tools that check, on a real Mac, iPad and iPhone, the platform behaviour the design depends on, before any product code is written. A failed spike changes the design, so **if one fails, stop and decide before building further**: [What a failure means](#what-a-failure-means) says what each one would change.

All of it is one executable, `sll-spike`, with throwaway keys and certificates. Nothing touches the keychain, the Secure Enclave or an installed gateway.

- **Build** from the repo's root: `swift build --disable-sandbox`. The tool is `.build/debug/sll-spike`.
- **Its files** live in `/tmp/sll-spikes` (mode 0700). `sll-spike clean` deletes them; on each device, also remove the "SLL spike" profiles in Settings › General › VPN & Device Management.
- **Its ports** are 47100, 47280 to 47283, 47291 to 47293, 47380 and 443. They stay clear of 9171, 8443 and the ports a gateway already running on this Mac may use, so the two can run side by side.
- **Its certificates last 30 days**, so a spike CA that's left trusted on a device soon stops mattering.
- **Unlike the design, it serves the identity over plain HTTP**, from the profiles page. It's a throwaway identity that only the spike's listeners accept.

| Command | Does | Needs |
|---|---|---|
| `sll-spike interfaces` | Lists the Wi-Fi and Ethernet interfaces it would use | |
| `sll-spike verify` | Checks the certificate templates with `security verify-cert`, on sample subnets | the Mac only |
| `sll-spike bind443` | Tries each way to listen on port 443 without root, prints the results, serves nothing | the Mac, on the network |
| `sll-spike make [--name "My iPad"] [--interface en0]... [--plain-issuer]` | Makes the CAs, the device identity and the profiles | the Mac, on the network |
| `sll-spike serve` | Serves the profiles page and every test listener, logging each connection, until Ctrl-C | `make` first |
| `sll-spike clean` | Deletes `/tmp/sll-spikes` | |

## What `make` makes

```text
 main CA            names every subnet the Mac is on now: what trusting Wi-Fi and Ethernet in one step makes.
                    With one subnet it also names 198.51.100.0/24 (a documentation range), so it has two ranges.
   └─ server leaf   names all the Mac's addresses; every main listener presents it
   └─ bad leaves    the same plus one name the CA must refuse: www.example.com, <this Mac>.local, 192.0.2.10
 split CAs          one per subnet, only with two or more: a subnet trusted later gets a CA of its own
   └─ server leaf   that subnet's address only; presented on 47380
 device signing     issues the device identity; named in every CertificateRequest; never installed on a device.
                    EKU clientAuth and name constraints that permit nothing usable (--plain-issuer leaves them out)
   └─ device leaf   "SLL spike device (My iPad)", no SANs; one identity profile, usable on the iPad and the iPhone
```

## Already checked here

| Check | Result |
|---|---|
| `swift test --disable-sandbox`: the certificates, profiles and PKCS#12; TLS 1.2 and 1.3 handshakes in memory, with and without the identity; the device-signing issuer in the TLS 1.2 CertificateRequest; the split listener's certificate; the pages, server-sent events, a WebSocket upgrade and echo; the QR code | 18 of 18 pass |
| `sll-spike verify` on this Mac (macOS 26.6) | **all 19 cases as the design expects.** A CA naming two /23s accepts a leaf for an address in either, and one naming both. It refuses an address outside both ranges, a public host name, a `.local` name, an IPv6 address, and any leaf that adds one of those to good names. A later subnet's CA can't vouch for the first CA's subnets. A server leaf from the device-signing key is refused even with its issuer trusted, but accepted from the same issuer without its locks. |

Nothing that listens could be run here: the sandbox refuses every listening socket.

## The runs

### A. On the Mac alone

1. `.build/debug/sll-spike verify`. Look for `all 19 as the design expects`. It should match the result above.
2. Connect Wi-Fi and Ethernet both. Run `.build/debug/sll-spike bind443`. It prints each step and its result. Look for:

   | Step | Expected | Meaning if not |
   |---|---|---|
   | 1. One address, port 443 | `EACCES`: a port below 1024 can't be bound to one address without root | It's allowed after all: 443 can use ordinary per-address listeners |
   | 2. `0.0.0.0:443`, pinned to the first interface | bound, and `IP_BOUND_IF` reads that interface's index | Port 443 is out: home stays on 8443 |
   | 3. A second `0.0.0.0:443`, pinned to the other, without `SO_REUSEPORT` | `EADDRINUSE` | |
   | 4, 5. Both, with `SO_REUSEPORT` | both bound | Only one interface can have 443: home stays on 8443 |
   | 6. Another `0.0.0.0:443` without `SO_REUSEPORT` (another app) | `EADDRINUSE` | |
   | 7. Another `0.0.0.0:443` with `SO_REUSEPORT` | probably bound | Shows that an app of yours could join the pair. That's out of the threat model, but the design must still notice it |
   | 8. A connection from this Mac to each address | Informational: it travels over loopback, so a pinned listener may not take it | |

### B. With the iPad (and then the iPhone)

At the office, with Wi-Fi and Ethernet both connected, so their two subnets are both tested. At home, with one subnet, every step but B5's second address and B6 still runs.

1. On the Mac: `.build/debug/sll-spike make --name "My iPad"`, then `.build/debug/sll-spike serve`. It lists every listener (`listening` or `FAILED`), the CAs' SHA-256 fingerprints and a QR code. If macOS asks whether `sll-spike` may accept incoming connections, allow it. Leave it running: each connection's handshake is logged there.
2. On the iPad: scan the QR code with the Camera, or open `http://<the Mac's Wi-Fi address>:47100/`. The profiles page opens.
3. Then, in order:

| # | Do on the device | Look for |
|---|---|---|
| B1 | Download **the main CA**, then install it in Settings › General › VPN & Device Management. Compare its SHA-256 under More Details with the Mac's terminal. Turn it on in Settings › General › About › Certificate Trust Settings. Then download and install **the identity** | The profile installs. The trust toggle is there and turns on. The identity installs without asking for a password. On a managed iPad, a refusal names the restriction |
| B2 | Open `https://<Wi-Fi address>:47282/`, the TLS 1.3 port, **first** | The one-tap sheet: "… requires a client certificate. Use the certificate 'SLL spike device (My iPad)'…". It offers only that identity, even if the device holds other identities. Tap Continue: the page says **TLS 1.3** and your certificate |
| B3 | On the same page, the three lines | fetch, server-sent events and WebSocket each green and naming your certificate. If the WebSocket line is red, the Mac's log shows a handshake failure (`PEER_DID_NOT_RETURN_A_CERTIFICATE`) |
| B4 | Open `:47283/` (certificate asked for, not required) | The same three lines. Each says whether that request carried the certificate: the clearest answer for WebSocket |
| B5 | Open `:47281/` (TLS 1.2 only) and `:47280/`. Then the same ports on the **Ethernet** address | A sheet once per port, then the page. Each page names the interface that served it. The Ethernet address is accepted under the same CA: its second range |
| B6 | Install and trust the two **split CAs** (optional section of the profiles page). Open `:47380/` on each address | Each page names the split CA of its own subnet: two CA profiles, each listener presenting its own |
| B7 | Open `https://<Wi-Fi address>/` and `https://<Ethernet address>/`, **no port** | The sheet, then the page, naming `0.0.0.0:443 on en0` (or `en8`) to match the address. A page naming the other interface means the kernel handed the connection to the wrong listener |
| B8 | Unplug Ethernet. Reload the Wi-Fi pages (`:47280/` and `/`). Plug it back in, reload the Ethernet ones. Then switch Wi-Fi off and reload the Ethernet ones | The other connection keeps working each time. If the Ethernet pages don't come back, restart `serve`: note whether that was needed (an adapter can return with a new interface index) |
| B9 | Open `:47291/`, `:47292/`, `:47293/` on the Wi-Fi address | "This Connection Is Not Private" on each: the CA can't vouch for a public name, a `.local` name or an address outside its ranges, even next to the right address |
| B10 | Repeat B2 to B4 and B7 on the iPhone, with the same two profiles | The same |

**Afterwards:** stop `serve` with Ctrl-C and run `.build/debug/sll-spike clean`. On each device, remove the "SLL spike" profiles: the main CA, the split CAs and the identity.

**Safari remembers** its certificate choice per address and port, across relaunches. A sheet that has been answered doesn't come back on that port, so open the TLS 1.3 port first.

## Results

Fill in ✅, ❌ or a short note. The notes' test numbers are in brackets.

| # | Check | iPad | iPhone | Notes |
|---|---|---|---|---|
| A1 | `verify`: 19 of 19 as expected | ✅ here, this Mac | n/a | |
| A2 | `bind443`: step 1 `EACCES`; 2 bound and pinned; 4 and 5 both bound | ✅ | n/a | Step 3 `EADDRINUSE` without `SO_REUSEPORT`; 4 and 5 bound, `IP_BOUND_IF` reading each interface's index. Step 8 (from the Mac to itself): no listener took it, as expected over loopback |
| A2b | `bind443`: steps 6 and 7 | ✅ | n/a | 6 `EADDRINUSE`; 7 bound (unpinned, `IP_BOUND_IF` 0): an app of the same user can join the pair, so the gateway must notice it |
| B1 | [1] A manual CA profile installs and its trust turns on; the identity installs with no password | ✅ | | On a managed iPad (iPadOS 27.3): the CA's trust toggle is offered beside the managed roots; the identity installed with no password |
| B2 | [4] The one-tap sheet under TLS 1.3, offering only the spike identity | ✅ | | "Use the certificate 'SLL spike device (Dev iPad)'", Continue, the page over TLS 1.3. No TLS cap needed |
| B2b | The device-signing issuer is named while the device doesn't trust it, and the identity still works | ✅ | | With the issuer's locks (EKU clientAuth, nothing permitted); `--plain-issuer` not needed |
| B3 | [3] fetch, SSE and WebSocket carry the certificate on a required port | ✅ | | All three green and naming the certificate, over TLS 1.3 and 1.2 |
| B4 | [3] The same on the optional port: which of them carried it | ✅ | | All three carried it, the WebSocket included |
| B5 | [4] The sheet and the page under TLS 1.2; the Ethernet address under the same CA's second range | ✅ | | iOS takes a CA with two IP ranges: the Ethernet address (the second range) was accepted on :47282 |
| B6 | Two CA profiles, each listener presenting its own | ✅ | | Both split CAs installed and trusted beside the main one; :47380 named its own subnet's CA on each address |
| B7 | [5] `https://<address>/` with no port, on both interfaces at once, each by its own listener | ❌ | | Wi-Fi address: ✅, by `0.0.0.0:443 on en0`. Ethernet address, from the iPad on the Wi-Fi subnet: never loads; the Mac holds the connections in `SYN_RCVD`. The listener pinned to en8 doesn't scope its SYN-ACK, which leaves by the on-link route of the iPad's subnet (en0) with the Ethernet address as its source, and the network drops it. The per-address listeners on the same address, pinned the same way, work. So the home page stays on 8443, one listener per address |
| B8 | [2] Each connection keeps working when the other is unplugged or off | skipped | | Left to PLAN.md step 11, on the installed product ("unplugging Ethernet leaves the Wi-Fi address working, with no new server certificate"), where it matters |
| B8b | Whether `serve` had to restart after replugging | | | |
| B9 | The CA refused for a public name, a `.local` name and an outside address | ✅ | | "This Connection Is Not Private" on :47291, :47292 and :47293, while the CA's good leaf is accepted everywhere |

## What a failure means

| If this fails | Then |
|---|---|
| B1: profiles or trust blocked by device management | The design doesn't work on these devices. Stop |
| B2 under TLS 1.3, while B5's TLS 1.2 works | Cap TLS at 1.2 (`maximumTLSVersion`) |
| B2b: the identity isn't offered, or a picker shows instead of the sheet | Run `make --plain-issuer` and serve again (re-install the identity). Offered then: drop the issuer's locks and rely on the device never trusting it. Still not offered: Safari needs the issuer trusted or the CA names differently, so stop |
| B3: the WebSocket fails on a required port, and B4 says it carried no certificate | WebSockets can't use the device certificate. A service that needs them won't work. The README's limit stands, and the per-service WebSocket switch stays off by default |
| B5: the Ethernet address is refused under the main CA | iOS doesn't take a CA with two ranges. Go back to one CA per subnet, the split CAs, as the default |
| B6: two CA profiles conflict | Every later subnet means replacing the CA instead of adding one |
| A2 or B7: no pair of 443 listeners | The home page stays on 8443, on each address |
| B8: a connection stops when the other goes | Reopen listeners on every network change. The design does that anyway; note it |
| B9: a bad leaf is accepted | The name constraints don't hold on iOS. Stop: the CA could vouch for more than its subnets |
