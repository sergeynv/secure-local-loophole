// loophole-setup, the executable of Secure Localhost Loophole.app (docs/DESIGN.md 2, 6): the daemon spawns it for one
// enrollment. It asks for Touch ID or the password, makes the enrollment code, and shows the QR window until the setup
// ends. It holds no keys and signs nothing. The logic is in SLLSetup; this is the wiring to LocalAuthentication and
// AppKit. Adapted from smgw's smgw-approve/main.swift (37d8c24), with its one command left.

import AppKit
import Foundation
import SLLSetup

// Nothing from whoever spawned us is trusted. A dead daemon means EPIPE, not a signal; and the zone for times in the
// window comes from the system, not from TZ.
signal(SIGPIPE, SIG_IGN)
unsetenv("TZ")

let usage = """
    usage: loophole-setup enroll

    Run by loophole only, as \(InstallPaths.appExecutable):
      enroll   read an enroll request on stdin; ask for Touch ID; show the QR window; JSON lines both ways

    """

let arguments = CommandLine.arguments
guard arguments.count == 2, arguments[1] == SetupWire.command else {
    FileHandle.standardError.write(Data(usage.utf8))
    exit(2)
}
MainActor.assumeIsolated { Commands.enroll() }
