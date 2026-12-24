// sll-spike: the device spikes of spikes/README.md. Throwaway keys and certificates, generated into one folder
// (default /tmp/sll-spikes) and removed with `sll-spike clean`. Nothing here is product code.

import Foundation
import NIOCore
import NIOPosix
import SpikeKit

let usage = """
    usage: sll-spike <command> [options]

      interfaces                 list the Wi-Fi and Ethernet interfaces the spikes would use
      make [--name NAME] [--interface en0]... [--plain-issuer] [--dir DIR]
                                 make the throwaway CAs, the device identity and the profiles
      serve [--dir DIR]          serve the profiles page and every test listener, until Ctrl-C
      bind443 [--interface en0]...
                                 try the ways to listen on port 443 without root, print each result, serve nothing
      verify [--dir DIR]         check the certificate templates with `security verify-cert`, on sample subnets
      clean [--dir DIR]          delete the folder (default \(SpikeMaterial.defaultFolder.path))

    """

struct Options {
    var command = ""
    var folder = SpikeMaterial.defaultFolder
    var interfaces: [String] = []
    var name = "My iPad"
    var plainIssuer = false

    init(_ arguments: [String]) throws {
        var rest = arguments[...]
        guard let first = rest.popFirst() else { throw Failure(usage) }
        command = first
        while let a = rest.popFirst() {
            switch a {
            case "--dir": folder = URL(fileURLWithPath: try value(a, &rest))
            case "--interface": interfaces.append(try value(a, &rest))
            case "--name": name = try value(a, &rest)
            case "--plain-issuer": plainIssuer = true
            case "-h", "--help": throw Failure(usage)
            default: throw Failure("unknown option \(a)\n\n" + usage)
            }
        }
    }

    func value(_ option: String, _ rest: inout ArraySlice<String>) throws -> String {
        guard let v = rest.popFirst() else { throw Failure("\(option) needs a value") }
        return v
    }
}

struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

func interfacesOrFail(_ only: [String]) throws -> [MacInterface] {
    let found = MacInterfaces.current(only: only)
    guard !found.isEmpty else {
        throw Failure(only.isEmpty
            ? "no Wi-Fi or Ethernet interface has an IPv4 address: join the network first, or name one with --interface"
            : "none of \(only.joined(separator: ", ")) has an IPv4 address")
    }
    return found
}

func make(_ o: Options) throws {
    let interfaces = try interfacesOrFail(o.interfaces)
    let m = try SpikeMaterial.make(in: o.folder, interfaces: interfaces, deviceName: o.name, plainIssuer: o.plainIssuer)
    print("made \(m.folder.path) for:")
    interfaces.forEach { print("  \($0)") }
    for ca in m.cas {
        print("\(ca.certificate.commonName): names \(ca.rangesText); SHA-256 \(try ca.certificate.groupedSHA256())")
        print("  its leaf names \(m.manifest.interfaces.filter { ca.covers($0.address) }.map(\.address.description).joined(separator: ", "))")
    }
    if m.split.isEmpty {
        print("one subnet only: the main CA also names \(SpikeMaterial.documentationRange), a documentation range, so it")
        print("  has two ranges; the split test and an address in the second range need two subnets (Wi-Fi and Ethernet)")
    }
    print("device-signing issuer \"\(m.deviceSigning.commonName)\"\(o.plainIssuer ? " (plain: no EKU, no name constraints)" : "")")
    print("device identity \"\(m.device.commonName)\"")
    print("next: sll-spike serve\(o.folder == SpikeMaterial.defaultFolder ? "" : " --dir \(o.folder.path)")")
}

func serve(_ o: Options) async throws {
    let m: SpikeMaterial
    do {
        m = try SpikeMaterial.load(from: o.folder)
    } catch {
        throw Failure("no spike material in \(o.folder.path) (\(error)): run `sll-spike make` first")
    }
    let now = MacInterfaces.current(only: m.manifest.interfaces.map(\.bsdName))
    for i in m.manifest.interfaces {
        if let current = now.first(where: { $0.bsdName == i.bsdName }) {
            if current.address != i.address {
                print("warning: \(i.bsdName) is at \(current.address) now, not \(i.address): run `sll-spike make` again")
            }
        } else {
            print("warning: \(i.bsdName) has no address now; its listeners will fail")
        }
    }
    let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
    var opened: [SpikeServer.Opened] = []
    for spec in ListenerSpec.all(for: m.manifest.interfaces, localHostName: m.manifest.localHostName, split: !m.split.isEmpty) {
        do {
            let o = try await SpikeServer.open(spec, material: m, group: group)
            opened.append(o)
            print("listening  \(spec.place.padding(toLength: 28, withPad: " ", startingAt: 0)) IP_BOUND_IF=\(o.pinnedTo)  \(spec.title)")
        } catch {
            print("FAILED     \(spec.place.padding(toLength: 28, withPad: " ", startingAt: 0)) \(spec.title): \(error)")
        }
    }
    print("")
    for ca in m.cas { print("\(ca.certificate.commonName) (\(ca.rangesText)): SHA-256 \(try ca.certificate.groupedSHA256())") }
    let first = m.manifest.interfaces.first { $0.label == "Wi-Fi" } ?? m.manifest.interfaces[0]
    let url = "http://\(first.address):\(SpikePorts.profiles)/"
    print("\nOn the device, open \(url) (or scan this with the Camera):\n")
    print(TerminalQR.render(url) ?? "(no QR code: CoreImage unavailable)")
    print("Each connection and request is logged below. Ctrl-C stops.\n")
    while true { try await Task.sleep(for: .seconds(3600)) }
}

func verify(_ o: Options) throws {
    let folder = o.folder.appendingPathComponent("verify")
    let cases = try VerifyCert.prepare(in: folder, localHostName: MacInterfaces.localHostName())
    let outcomes = VerifyCert.run(cases, in: folder)
    print("security verify-cert, policy ssl, each root passed with -r only for its own check (certificates in \(folder.path))")
    print("sample subnets: A \(VerifyCert.subnetA), B \(VerifyCert.subnetB), C \(VerifyCert.subnetC)\n")
    for (n, r) in outcomes.enumerated() {
        let got = r.passed ? "accepted" : "refused"
        let want = r.case.shouldPass ? "accepted" : "refused"
        let mark = r.asExpected ? "ok  " : "DIFF"
        print("\(mark) \(String(n + 1).padding(toLength: 3, withPad: " ", startingAt: 0)) \(r.case.name): \(got), expected \(want). \(r.case.why)")
        if !r.passed, !r.detail.isEmpty { print("         \(r.detail)") }
    }
    let diffs = outcomes.filter { !$0.asExpected }.count
    print(diffs == 0 ? "\nall \(outcomes.count) as the design expects" : "\n\(diffs) of \(outcomes.count) differ from the design: see spikes/README.md")
    if diffs > 0 { exit(1) }
}

do {
    let o = try Options(Array(CommandLine.arguments.dropFirst()))
    switch o.command {
    case "interfaces":
        let found = MacInterfaces.current(only: o.interfaces)
        if found.isEmpty { print("none") }
        found.forEach { print("\($0)  index \($0.currentIndex ?? 0)") }
    case "make": try make(o)
    case "serve": try await serve(o)
    case "bind443":
        for line in BindProbe.run(try interfacesOrFail(o.interfaces)) {
            print("\(line.step)\n    \(line.result)")
        }
    case "verify": try verify(o)
    case "clean":
        if FileManager.default.fileExists(atPath: o.folder.path) {
            try FileManager.default.removeItem(at: o.folder)
            print("removed \(o.folder.path). On each device, remove the \"\(SpikeMaterial.label)\" profiles too.")
        } else {
            print("nothing at \(o.folder.path)")
        }
    case "help", "-h", "--help": print(usage, terminator: "")
    default: throw Failure("unknown command \(o.command)\n\n" + usage)
    }
} catch let f as Failure {
    FileHandle.standardError.write(Data((f.description + "\n").utf8))
    exit(2)
} catch {
    FileHandle.standardError.write(Data("sll-spike: \(error)\n".utf8))
    exit(1)
}
