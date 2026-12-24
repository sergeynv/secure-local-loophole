// The spikes' two pages. Plain HTML and a little script, no assets: the profiles page (plain HTTP, the
// profiles to install and a link to every test) and the test page (HTTPS: who served it, over which TLS, with which
// client certificate, and whether fetch, server-sent events and a WebSocket carried that certificate too).

import Foundation

enum Pages {
    static func escape(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
    }

    static func json(_ object: [String: String]) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])) ?? Data("{}".utf8)
    }

    static let style = """
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
        body { font: 16px system-ui, sans-serif; margin: 1.2em; max-width: 46em; line-height: 1.4 }
        code, .fp { font: 13px ui-monospace, monospace } .fp { word-spacing: 0.3em }
        .ok { color: #0a7a2a } .bad { color: #b3261e } .dim { color: #666 } li { margin: 0.35em 0 }
        a.button { display: inline-block; padding: 0.4em 0.8em; border: 1px solid #888; border-radius: 0.5em; text-decoration: none }
        </style>
        """

    static func profiles(_ page: PageFacts) -> String {
        let m = page.material
        let here = page.spec.interface
        func item(_ ca: SpikeMaterial.ServerCA) -> String {
            let fp = (try? ca.certificate.groupedSHA256()) ?? "?"
            return """
                <li><a class="button" href="/ca-\(ca.id).mobileconfig">Download \(escape(ca.certificate.commonName))</a><br>
                Names \(escape(ca.rangesText)). SHA-256 <span class="fp">\(fp)</span></li>
                """
        }
        var tests = ""
        for i in m.manifest.interfaces {
            tests += "<li><b>\(escape(i.bsdName)) (\(escape(i.label))) \(i.address)</b><ul>"
            for spec in ListenerSpec.all(for: [i], localHostName: m.manifest.localHostName, split: !m.split.isEmpty)
            where spec.isTLS {
                tests += "<li><a href=\"\(spec.url)\">\(spec.url)</a>: \(escape(spec.title)).<br><span class=\"dim\">Expect \(escape(spec.expect)).</span></li>"
            }
            tests += "</ul></li>"
        }
        let splitPart = m.split.isEmpty ? "" : """
            <p>Optional, for the split test (a subnet trusted later gets a CA of its own, so a device holds two CA
            profiles): install and trust these too.</p>
            <ol>\(m.split.map(item).joined())</ol>
            """
        let signing = escape(m.deviceSigning.commonName)
        return """
            <!doctype html><html><head><title>SLL spike: profiles</title>\(style)</head><body>
            <h1>SLL spike: profiles and tests</h1>
            <p>On <b>\(escape(m.manifest.localHostName))</b>, served by \(escape(here.bsdName)) (\(escape(here.label))) at
            <code>\(here.address):\(SpikePorts.profiles)</code>. Throwaway certificates, valid for \(Templates.spikeValidityDays) days.</p>
            <h2>1. The server CA</h2>
            <p>One CA naming every subnet this Mac is on, as trusting Wi-Fi and Ethernet in one step makes it:</p>
            <ol>\(item(m.main))</ol>
            <p>Tap Download and Allow; then <b>Settings › General › VPN &amp; Device Management</b> › the profile ›
            <b>Install</b>, and check its SHA-256 under More Details against the one above and in the Mac's terminal. Then
            <b>Settings › General › About › Certificate Trust Settings</b>: turn it on.</p>
            \(splitPart)
            <h2>2. The device's identity</h2>
            <p><a class="button" href="/device.mobileconfig">Download the identity</a> and install it the same way. Settings
            shouldn't ask for a password. Its issuer, <b>\(signing)</b>, is <b>not</b> installed or trusted on this device,
            on purpose.\(m.manifest.plainIssuer ? " (This run's issuer has no constraints: `make --plain-issuer`.)" : "")</p>
            <h2>3. The tests</h2>
            <p>Safari asks once per address and port, so open the TLS 1.3 one first. Note what each shows in
            spikes/README.md's results table.</p>
            <ul>\(tests)</ul>
            <h2>4. Afterwards</h2>
            <p>Remove every "\(escape(SpikeMaterial.label))" profile in Settings › General › VPN &amp; Device Management.</p>
            </body></html>
            """
    }

    static func test(_ page: PageFacts, _ facts: ConnectionFacts) -> String {
        let s = page.spec
        return """
            <!doctype html><html><head><title>SLL spike: \(escape(s.title))</title>\(style)</head><body>
            <h1>\(escape(s.title))</h1>
            <p>Served by <b>\(escape(s.interface.bsdName)) (\(escape(s.interface.label)))</b>, listening on
            <code>\(escape(s.place))</code>, with the leaf of <b>\(escape(page.ca.certificate.commonName))</b>, which names
            \(escape(page.ca.rangesText)).</p>
            <p>This page came over <b>TLS \(escape(facts.tls ?? "?"))</b>, with your certificate
            <b>\(escape(facts.certificate ?? "none"))</b>.</p>
            <ul>
            <li>fetch: <span id="fetch">waiting</span></li>
            <li>server-sent events: <span id="sse">waiting</span></li>
            <li>WebSocket: <span id="ws">waiting</span></li>
            </ul>
            <p class="dim">A line in red: see the Mac's terminal, where each connection's handshake is logged.</p>
            <script>
            function show(id, ok, text) { const e = document.getElementById(id); e.textContent = text; e.className = ok ? "ok" : "bad" }
            fetch("/info", { cache: "no-store" }).then(r => r.json())
              .then(j => show("fetch", true, "ok over TLS " + j.tls + ", certificate: " + j.certificate))
              .catch(e => show("fetch", false, "failed: " + e))
            let n = 0
            const es = new EventSource("/events")
            es.onmessage = m => { n++; const j = JSON.parse(m.data); show("sse", true, n + " of 3 events, certificate: " + j.certificate); if (n >= 3) es.close() }
            es.onerror = () => { if (n < 3) { show("sse", false, "failed after " + n + " events"); es.close() } }
            let opened = false
            const ws = new WebSocket("wss://" + location.host + "/ws")
            ws.onopen = () => { opened = true; ws.send("hello") }
            ws.onmessage = m => { const j = JSON.parse(m.data); show("ws", true, "open, echo \\"" + j.echo + "\\" over TLS " + j.tls + ", certificate: " + j.certificate); ws.close() }
            ws.onerror = () => show("ws", false, opened ? "error after it opened" : "failed before it opened: see the Mac's terminal")
            ws.onclose = e => { if (!opened) show("ws", false, "closed before it opened, code " + e.code) }
            </script>
            </body></html>
            """
    }
}
