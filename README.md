# Secure Localhost Loophole

Open the pages running on your Mac's `localhost` from your own iPad and iPhone, and from nothing else.

Secure Localhost Loophole (SLL) is a small macOS daemon. It puts HTTPS and per-device certificates in front of plain HTTP services on `127.0.0.1`. And yes, the abbreviation is deliberate: it brings TLS to places that never had it.

> **Status: built, not yet checked on the devices.** This README describes the finished app. The design ([docs/DESIGN.md](docs/DESIGN.md)), the plan ([docs/PLAN.md](docs/PLAN.md)) and the device spikes that checked the platform first ([spikes/README.md](spikes/README.md)) are here, and so are the plan's steps 1 to 10: the daemon, enrollment with its setup window, the admin page on `localhost:9171`, the home page on 8443, and the installer; and step 10b, which makes the daemon the app's own program, so it can use Location where macOS hides the Wi-Fi's name. What's left is step 11: the first real install, and the checks on the iPad and iPhone.

## Why

Many useful tools are just a web page on `localhost`: a dashboard, or a viewer for a tool's logs. They have no encryption and no login, because only the Mac itself can reach them.

That stops working when you want to read the same page on an iPad in a meeting room. Binding the service to the network would show it to everyone there. A mesh VPN would solve it, but it isn't an option on devices that already depend on a work VPN.

SLL opens a narrow way through. The service stays on `localhost`, unchanged, and only devices you've enrolled can reach it.

## What it does

- **Exposes the services you choose.** Each one is simply on or off.
- **Lets in only your devices.** A device without an enrolled certificate gets nothing.
- **Works only on networks you trust.** Ports close when the Mac leaves the network, and reopen when it's back.
- **Follows the Mac around.** A service answers on every trusted connection, so unplugging Ethernet and moving to Wi-Fi needs no changes.
- **Revokes at once.** Remove a device and its next request is refused.

## How it works

```text
 iPad or iPhone                     Mac
 ┌──────────────┐   HTTPS, both     ┌─────────────────────┐   plain HTTP   ┌────────────────┐
 │ Safari       │   sides show a    │ SLL                 │                │ your service   │
 │ + its own    │ ────────────────► │ 192.168.1.20:4280   │ ─────────────► │ 127.0.0.1:4280 │
 │   certificate│   certificate     │ checks the device   │                │ (unchanged)    │
 └──────────────┘                   └─────────────────────┘                └────────────────┘
```

When you switch on a service on port 4280, SLL listens on the same port at the Mac's addresses on the trusted networks. For each connection:

1. The Mac proves who it is with its server certificate.
2. The device proves who it is with its own certificate.
3. On every request, SLL looks up that certificate's fingerprint in its list of enrolled devices.
4. If it's listed, the request goes to the service on `127.0.0.1`. If not, it's refused.

### The certificates

| Piece | What it's for |
|---|---|
| **Certificate authority (CA)** | Signs the Mac's server certificate. Your devices trust it, so it's limited to the subnets of the networks you trusted, and to no host name: it can't vouch for anything else |
| **Server certificate** | Proves the Mac to your devices. One per CA, naming the Mac's addresses in that CA's subnets. It's reissued when a new address appears, not when one goes away, and devices don't notice |
| **Device-signing key** | Signs the certificates given to your devices. It's separate from the CAs, and devices never trust it, so it can't be used to impersonate a server |
| **Device certificates** | One per device. Each proves that device to the Mac |
| **Device list** | The fingerprints of enrolled devices. This list decides who gets in; a valid signature alone isn't enough |

The CA keys and the device-signing key are kept in the Mac's Secure Enclave.

## Trusting a network

A fresh install trusts no network and has no CA. You trust networks from the page on `localhost:9171`:

1. Connect everything you'll use there: Wi-Fi and Ethernet, say.
2. Choose **Trust a network**. The page lists each connection with what the Mac reads from it (the Wi-Fi's name and security; the Ethernet's router and the router's hardware address; the subnet) and shows the subnets the new CA will name.
3. Confirm. One CA now names all those subnets, so each device installs a single CA profile.

**The Wi-Fi's name.** On some macOS releases the Mac reads it without asking. Where macOS hides it from SLL, SLL needs Location, which the install asks for (see [Location](#location)), and until it's allowed that Wi-Fi can't be trusted: the page's Network section says why.

Each network you trust becomes a rule with a name, its id, such as `office-wifi`: **Trust a network** suggests one from its Wi-Fi's name or its interface, and you can type another there before confirming. The page, the log and `loophole status` name the rule by it. A name is lowercase letters, digits and `-`; the page lowercases capitals and turns spaces into `-` as you type. Rename a rule later from the page, under its **Edit**, to give it a name that says more, `floor-3-wifi` say: nothing else changes, and nothing closes.

**Switching SLL off on one connection.** Each connection a rule lets through has a switch of its own on the page. Off, nothing is served there and its ports close at once, the home page's included; the rule still trusts the network, and your other connections go on. It stays off, after you leave and come back or restart the Mac too, until you switch it on again.

An Ethernet rule pins the router's hardware address, not the DHCP server, which an office's redundant pair hands over between renewals. A new router stops the rule matching, and that Ethernet's ports close: remove the rule and trust the network again. The subnet's CA stays, so the devices need nothing.

A network you trust later in a subnet that a CA already names uses that CA. One in a new subnet, another floor's Wi-Fi say, gets a new CA, and each device installs one more profile, over HTTPS from the home page. To fold several CAs into one, replace them explicitly; every device then installs the new profile. Nothing replaces a CA on its own.

## Enrolling a device

You do this once per device, with both on a trusted network.

**Use Safari, on the device, for SLL.** On iPad and iPhone only Safari can use the certificate a profile installs: Chrome and the other browsers can't present it, so the home page and every service refuse them. If the QR code opens in another browser (your default one), the setup goes as far as trusting the CA there, then shows **Continue in Safari**: tap it, and the setup goes on in Safari with the same code.

1. On the Mac, start a device setup and confirm with Touch ID. A QR code appears.
2. Scan it with the device's camera, and install the CA profile from the page that opens.
3. **Compare the CA's fingerprint on the device with the one on the Mac.** This first download is plain HTTP, and the comparison is what rules out a swapped certificate.
4. Turn on trust for the CA in Settings.
5. Back on the page, name the device and ask for its certificate.
6. **On the Mac, the setup window names the device and its address: choose Approve if it's yours.** It warns when that address isn't the one that downloaded the CA profile. Reject anything you don't recognise: nothing is issued until you approve.
7. On the device, download and install its own certificate. This step is over HTTPS, and so is any other CA's profile it offers.

The Mac creates the device's key, sends it once and doesn't keep a copy.

Safari asks to use the certificate the first time you open each address and port, then remembers your answer.

## Every day

Bookmark `https://<the Mac's address>:8443/`. That's the home page: it lists every service that's on, and it needs your device's certificate like every other port.

## What a service needs

- It speaks plain HTTP on `127.0.0.1`. SLL connects to `127.0.0.1` only: a service that listens on `::1` alone (some servers do, given `localhost`) gets a 502 until it listens on `127.0.0.1` too.
- It isn't already listening on every network interface.
- Its pages don't hard-code `http://localhost:…` links, which would point at the iPad itself.
- Its page and API share one port.
- It sees every page you open as if from a bookmark. SLL sends `Sec-Fetch-Site: none` with each top-level page load, a link from the home page included, so a service that refuses navigations from other sites still opens. Its fetches, forms and frames keep the browser's own `Sec-Fetch-Site`, and SLL has already refused any that came from another origin.

## Security

SLL is built to keep out **other people on the same network**. Without an enrolled device certificate, they can't get past the connection setup. Even a setup code read off your device's screen or its plain-HTTP setup page gets nothing without your Approve on the Mac.

It is not built to stop:

- **Malware running as you on the Mac.** It can already read your local services directly.
- **Someone holding your unlocked device.** Remove the device. Removing never needs Touch ID and is never delayed.
- **One exposed service snooping on another.** Browsers share cookies between ports on the same address, so expose only tools you trust.

## Limits

- **Web pages only.** SSH and other non-HTTP protocols won't work.
- **Trusted subnets only.** On a subnet no CA names, the Mac needs a new CA, and each device installs its profile. The device certificates stay valid.
- **Addresses, not names.** Bookmarks use the Mac's IP address, so Ethernet and Wi-Fi each need their own, and a bookmark breaks if that address changes.
- **WebSockets only where you allow them.** Safari sends the device certificate on WebSockets too, but each service has its own WebSocket switch, off until you turn it on. Polling and server-sent events need no switch.

## Install

You need macOS 26 on an arm64 Mac, and Swift 6.2 or later (Xcode, or the Command Line Tools). In your own terminal, as yourself, from the checkout:

```sh
scripts/install.sh --dry-run   # what it would do; runs nothing
scripts/install.sh             # build, sign, install, start
```

It builds as you, with the normal toolchain, and uses `sudo` only to put the files in place. It prints every command before it runs it; those that start with `/usr/bin/sudo` run as root. It asks once (twice when it offers a fresh start, below), then:

1. builds `loophole`, and puts it in an app, `Secure Localhost Loophole.app`, as the app's own executable; signs the app;
2. asks for your password, installs it root-owned into `/usr/local/libexec/secure-local-loophole/` with the web pages and a LaunchAgent, and lets the app through the firewall. The new copy is checked before it replaces the old one, so a failed install leaves the old one as it was;
3. reads the keys once. After a rebuild, the keychain asks for your login password once per key: choose **Always Allow**;
4. starts the daemon, and waits until `loophole status` answers;
5. only if macOS hides the Wi-Fi's name: opens the app, and macOS asks whether Secure Localhost Loophole may use your location (see [Location](#location)).

Then open `http://localhost:9171/`. Run it again after every change: it replaces the whole install and restarts the daemon. Uncommitted files get a warning, not a refusal.

**What's installed:**

```text
/usr/local/libexec/secure-local-loophole/
  Secure Localhost Loophole.app/Contents/MacOS/loophole   the daemon, its commands, and its setup window: one program
  Secure Localhost Loophole.app/Contents/Info.plist       the app's name, and why it may ask for Location
  web/                                                    the admin page and the device pages
  local.secure-local-loophole.plist                       the LaunchAgent, also in /Library/LaunchAgents
  installer-uid                                           the account that installed it
```

The daemon is the app's own program, so macOS names the app in the Touch ID sheet and in the Location prompt, and what you allow is the app's.

**The command** is that program. Its path has spaces, so quote it:

```sh
"/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app/Contents/MacOS/loophole" status
```

or add an alias to your shell's startup file (`~/.zshrc`, say), and type `loophole status`, `loophole keys`, `loophole selftest --sockets`:

```sh
alias loophole='"/usr/local/libexec/secure-local-loophole/Secure Localhost Loophole.app/Contents/MacOS/loophole"'
```

**One account.** The LaunchAgent loads for every account on this Mac, but only the account that installed it runs the daemon: in any other, `loophole serve` exits at once, and launchd leaves it stopped.

**Your state and its keys stay together.** The CAs and the device signer live in your state folder and in their keychain items, and the keys can't be made again. If `install.sh` finds the state without a key it needs (after a reset keychain, say), it says which and why, and offers a fresh start: it deletes the state, the logs and any key left, as `uninstall.sh --purge` does. The answer defaults to no.

### Upgrading from an install before the app

Installs before the app had the daemon as a bare `loophole` beside a separate setup app. Run the same commands, from the checkout:

```sh
scripts/install.sh --dry-run   # says "upgrading an install of the old layout", and what it replaces and keeps
scripts/install.sh
```

What you'll see:

1. the checks, with a note: the old `loophole` and the old setup app go, the LaunchAgent is replaced by one that runs the app's program, and your state, keys and devices stay;
2. your password, once, for `sudo`;
3. one keychain dialog per key, as after any rebuild, since the program's signature is new: the device signer's, then each CA's. Enter your login password and choose **Always Allow**;
4. `loophole status` answering.

Your CAs, rules, services and devices are kept, and the devices' profiles go on working: no fresh start, and nothing to do on the devices. If macOS hides the Wi-Fi's name from SLL, the install ends by asking for Location (below).

### Location

Some macOS releases show SLL the Wi-Fi's name without asking. Others hide it everywhere unless the app may use Location, and SLL needs the name to tell a trusted Wi-Fi from another. So, and only when macOS hides it:

- **At the end of every install**, `install.sh` checks whether macOS hides the name of the Wi-Fi you're connected to. If it does, it says so, opens the app, and macOS asks whether Secure Localhost Loophole may use your location, with SLL's reason. Choose **Allow**. The install waits up to 2 minutes, then says what came of it: allowed, refused, or Location Services off. Where macOS shows the name, it skips this, and says so.
- **Every install asks again** on such a Mac: each build has a new signature, and macOS forgets what it allowed the old one.
- SLL reads only the Wi-Fi's name and security, never where the Mac is.
- Until it's allowed, the Networks table says on that Wi-Fi's row that macOS hides its name, with **Ask for Location**, which opens the app the same way and asks again.
- Once you've chosen **Don't Allow**, macOS won't ask again: turn it on in System Settings › Privacy & Security › Location Services, under Secure Localhost Loophole. The same goes for Location Services, if they're off for the whole Mac.

To take Location back, turn the app off in System Settings › Privacy & Security › Location Services. Uninstalling can't do it for you: macOS keeps the switch, and the entry may stay listed after the app is gone, where it does nothing.

### Removing it

```sh
scripts/uninstall.sh           # the daemon, its files and its firewall entry; keeps your state, logs and keys
scripts/uninstall.sh --purge   # and deletes the state, the logs and the keys
```

Without `--purge`, a later install picks up where this one left off: the same CAs and devices, and the devices' profiles go on working. After `--purge`, on each device, remove its profiles in Settings › General › VPN & Device Management: one per CA, and the device's own. Either way, a Location grant stays until you turn it off in System Settings (above).

**If you used its predecessor, secure-mac-gateway:** before the first install, run `/usr/local/bin/smgw-uninstall --purge`, which stops it, frees port 9171, and removes its LaunchAgent, keychain items and firewall entry. On each device, remove both of its profiles in Settings › General › VPN & Device Management. Its CA can vouch for every private address range, so it shouldn't stay trusted. `install.sh` reminds you when it finds smgw, and won't go ahead while smgw runs or its LaunchAgent is still installed: that would start smgw again at the next login, on port 9171.
