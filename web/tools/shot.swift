// web/tools/shot.swift: the admin page rendered offscreen (docs/DESIGN.md 8), for scripted and headless checks of page
// changes, which have no developer mode: a PNG of the page and what it did. Adapted from smgw's web/tools/shot.swift:
// SLL's routes and fixtures; no --live mode, so it never reaches a daemon.
//
//   web/tools/shot [--fixture NAME] [--proposal NAME] [--width W] [--height H] [--dark] [--run DRIVER.js] --out FILE.png
//
// WebKit, offscreen, with a custom URL scheme (sll-shot://) that serves the working tree's web/ui/ with the daemon's
// headers (its CSP among them) and answers the API's GETs from web/fixtures/v1/: --fixture desk is state/desk.json (the
// default), /api/v1/sockets is sockets/desk.json, the proposal is proposal/<--proposal>.json (new-ca by default), a
// certificate is certificates/<its kind>.json, the log is log.json. Every other request is refused (a POST with 403
// {"error": "shot"}, any other GET with 404) and recorded: the shot tool changes nothing. It listens on nothing. It
// prints JSON: the console's messages (CSP violations among them), every request the page made, those it refused, and
// the driver's result.

import AppKit
import Foundation
import WebKit

// MARK: Arguments

struct Options {
    var fixture = "desk"
    var proposal = "new-ca"
    var width = 1280.0
    var height: Double? = nil
    var dark = false
    var driver: String? = nil
    var out = ""
}

func usage(_ why: String) -> Never {
    FileHandle.standardError.write(Data("""
        shot: \(why)
        usage: web/tools/shot [--fixture NAME] [--proposal NAME] [--width W] [--height H] [--dark] [--run DRIVER.js] --out FILE.png

        """.utf8))
    exit(2)
}

var options = Options()
var argv = Array(CommandLine.arguments.dropFirst())
while !argv.isEmpty {
    let a = argv.removeFirst()
    func value() -> String {
        if argv.isEmpty { usage("\(a) needs a value") }
        return argv.removeFirst()
    }
    func number() -> Double {
        guard let n = Double(value()), n > 0 else { usage("\(a) needs a positive number") }
        return n
    }
    switch a {
    case "--fixture": options.fixture = value()
    case "--proposal": options.proposal = value()
    case "--width": options.width = number()
    case "--height": options.height = number()
    case "--dark": options.dark = true
    case "--run": options.driver = value()
    case "--out": options.out = value()
    case "-h", "--help": usage("the admin page, offscreen, over the fixtures")
    default: usage("unknown argument \(a)")
    }
}
guard !options.out.isEmpty else { usage("--out is needed") }
for name in [options.fixture, options.proposal] where name.contains("/") || name.hasPrefix(".") {
    usage("a fixture's name is a file's under web/fixtures/v1/state or proposal, such as desk")
}

let web = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
let fixtures = web.appendingPathComponent("fixtures/v1")
guard FileManager.default.fileExists(atPath: fixtures.appendingPathComponent("state/\(options.fixture).json").path) else {
    usage("no fixture state/\(options.fixture).json")
}

// MARK: The scheme

/// What the page asked for, what was refused, and what it logged.
final class Record: @unchecked Sendable {
    var requests: [[String: Any]] = []
    var refused: [[String: Any]] = []
    var console: [String] = []
}
let record = Record()

/// The daemon's headers on every answer (Sources/SLLAdmin/AdminAPI.swift).
let csp = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

final class Handler: NSObject, WKURLSchemeHandler {
    static let types = ["js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8", "svg": "image/svg+xml"]

    func answer(_ task: any WKURLSchemeTask, _ status: Int, _ type: String, _ body: Data, extra: [String: String] = [:]) {
        var headers = [
            "Content-Type": type, "Cache-Control": "no-store", "Content-Security-Policy": csp, "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin",
        ]
        headers.merge(extra) { _, new in new }
        let response = HTTPURLResponse(url: task.request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        task.didReceive(response)
        task.didReceive(body)
        task.didFinish()
    }

    func json(_ task: any WKURLSchemeTask, _ status: Int, _ error: String, _ message: String) {
        let body = try! JSONSerialization.data(withJSONObject: ["error": error, "message": message], options: [.sortedKeys])
        answer(task, status, "application/json", body)
    }

    func fixture(_ path: String) -> Data? { try? Data(contentsOf: fixtures.appendingPathComponent(path)) }

    func webView(_ webView: WKWebView, start task: any WKURLSchemeTask) {
        let url = task.request.url!
        let method = task.request.httpMethod ?? "GET"
        let path = url.path.isEmpty ? "/" : url.path
        let query = url.query.map { "?" + $0 } ?? ""
        record.requests.append(["method": method, "url": path + query])
        guard method == "GET" else {
            record.refused.append(["method": method, "url": path + query])
            return json(task, 403, "shot", "the shot tool changes nothing")
        }
        if path == "/" {
            let html = (try? String(contentsOf: web.appendingPathComponent("ui/index.html"), encoding: .utf8)) ?? ""
            return answer(task, 200, "text/html; charset=utf-8", Data(html.replacingOccurrences(of: "{{csrf}}", with: "shot").utf8))
        }
        if path.hasPrefix("/ui/") {
            let name = String(path.dropFirst(4))
            guard !name.split(separator: "/").contains(where: { $0.hasPrefix(".") || $0.isEmpty }),
                let type = Self.types[String(name.split(separator: ".").last ?? "")],
                let data = try? Data(contentsOf: web.appendingPathComponent("ui/" + name))
            else { return json(task, 404, "not-found", "there's nothing here") }
            return answer(task, 200, type, data)
        }
        switch path {
        case "/api/v1/state":
            guard let data = fixture("state/\(options.fixture).json") else { return json(task, 404, "not-found", "no fixture") }
            let generation = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any])?["generation"] as? Int ?? 0
            let tag = "\"shot-\(generation)\""
            if task.request.value(forHTTPHeaderField: "If-None-Match") == tag {
                return answer(task, 304, "application/json", Data(), extra: ["ETag": tag])
            }
            return answer(task, 200, "application/json", data, extra: ["ETag": tag])
        case "/api/v1/sockets": return fixtureAnswer(task, "sockets/desk.json")
        case "/api/v1/networks/proposal": return fixtureAnswer(task, "proposal/\(options.proposal).json")
        case "/api/v1/log": return fixtureAnswer(task, "log.json")
        default: break
        }
        let parts = path.split(separator: "/").map(String.init)  // api, v1, certificates, <id>[, pem]
        if parts.count >= 4, parts.count <= 5, parts[0] == "api", parts[1] == "v1", parts[2] == "certificates",
            let dash = parts[3].firstIndex(of: "-"), ["ca", "server", "signer", "device"].contains(String(parts[3][..<dash])),
            parts.count == 4 || parts[4] == "pem"
        {
            let file = "certificates/\(parts[3][..<dash]).json"
            if parts.count == 4 { return fixtureAnswer(task, file) }
            guard let data = fixture(file), let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                let details = object["certificate"] as? [String: Any], let pem = details["pem"] as? String
            else { return json(task, 404, "not-found", "no fixture") }
            return answer(task, 200, "application/x-pem-file", Data((pem + "\n").utf8),
                extra: ["Content-Disposition": "attachment; filename=\"sll-\(parts[3][..<dash]).pem\""])
        }
        record.refused.append(["method": method, "url": path + query])
        json(task, 404, "not-found", "there's nothing here")
    }

    func fixtureAnswer(_ task: any WKURLSchemeTask, _ file: String) {
        guard let data = fixture(file) else { return json(task, 404, "not-found", "no fixture \(file)") }
        answer(task, 200, "application/json", data)
    }

    func webView(_ webView: WKWebView, stop task: any WKURLSchemeTask) {}
}

final class Console: NSObject, WKScriptMessageHandler {
    func userContentController(_ c: WKUserContentController, didReceive message: WKScriptMessage) {
        record.console.append("\(message.body)")
    }
}

final class Loader: NSObject, WKNavigationDelegate {
    var done: ((Error?) -> Void)?
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { done?(nil) }
    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { done?(error) }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { done?(error) }
}

// MARK: The render

let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

let configuration = WKWebViewConfiguration()
let handler = Handler()
configuration.setURLSchemeHandler(handler, forURLScheme: "sll-shot")
let console = Console()
configuration.userContentController.add(console, name: "console")
configuration.userContentController.addUserScript(WKUserScript(source: """
    for (const level of ["log", "warn", "error"]) {
      const f = console[level].bind(console);
      console[level] = (...a) => { window.webkit.messageHandlers.console.postMessage(level + ": " + a.join(" ")); f(...a); };
    }
    window.addEventListener("error", (e) => window.webkit.messageHandlers.console.postMessage("uncaught: " + e.message));
    window.addEventListener("unhandledrejection", (e) => window.webkit.messageHandlers.console.postMessage("unhandled: " + e.reason));
    document.addEventListener("securitypolicyviolation", (e) =>
      window.webkit.messageHandlers.console.postMessage("csp: " + e.violatedDirective + " " + e.blockedURI));
    """, injectionTime: .atDocumentStart, forMainFrameOnly: true))

let frame = NSRect(x: 0, y: 0, width: options.width, height: options.height ?? 900)
let view = WKWebView(frame: frame, configuration: configuration)
view.appearance = NSAppearance(named: options.dark ? .darkAqua : .aqua)
let window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
window.contentView = view
let loader = Loader()
view.navigationDelegate = loader

func finish(_ code: Int32, _ result: Any?) {
    let report: [String: Any] = [
        "out": options.out, "fixture": options.fixture, "console": record.console, "requests": record.requests,
        "refused": record.refused, "driver": result ?? NSNull(),
    ]
    let data = (try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])) ?? Data()
    FileHandle.standardOutput.write(data + Data("\n".utf8))
    exit(code)
}

func snapshot(_ driverResult: Any?) {
    view.evaluateJavaScript("document.documentElement.scrollHeight") { h, _ in
        let height = options.height ?? min(8000, max(400, (h as? Double) ?? 900))
        window.setContentSize(NSSize(width: options.width, height: height))
        view.frame = NSRect(x: 0, y: 0, width: options.width, height: height)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            let c = WKSnapshotConfiguration()
            c.rect = view.bounds
            view.takeSnapshot(with: c) { image, error in
                guard let image, let tiff = image.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
                    let png = rep.representation(using: .png, properties: [:])
                else {
                    FileHandle.standardError.write(Data("shot: the snapshot failed: \(error.map { "\($0)" } ?? "?")\n".utf8))
                    return finish(1, driverResult)
                }
                do {
                    try png.write(to: URL(fileURLWithPath: options.out))
                } catch {
                    FileHandle.standardError.write(Data("shot: \(options.out) can't be written: \(error)\n".utf8))
                    return finish(1, driverResult)
                }
                finish(0, driverResult)
            }
        }
    }
}

loader.done = { error in
    if let error {
        FileHandle.standardError.write(Data("shot: the page didn't load: \(error)\n".utf8))
        return finish(1, nil)
    }
    // Let the page's first fetches land and render.
    DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
        guard let driver = options.driver else { return snapshot(nil) }
        guard let source = try? String(contentsOf: URL(fileURLWithPath: driver), encoding: .utf8) else {
            FileHandle.standardError.write(Data("shot: \(driver) can't be read\n".utf8))
            return finish(1, nil)
        }
        view.callAsyncJavaScript(source, arguments: [:], in: nil, in: .page) { result in
            switch result {
            case .success(let value): DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { snapshot(value) }
            case .failure(let error):
                record.console.append("driver: \(error)")
                snapshot(nil)
            }
        }
    }
}
DispatchQueue.main.asyncAfter(deadline: .now() + 30) {
    FileHandle.standardError.write(Data("shot: timed out\n".utf8))
    finish(1, nil)
}
view.load(URLRequest(url: URL(string: "sll-shot://ui/")!))
app.run()
