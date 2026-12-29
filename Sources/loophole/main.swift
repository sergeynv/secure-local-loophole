// loophole: Secure Localhost Loophole's one executable, the main executable of Secure Localhost Loophole.app
// (docs/DESIGN.md 2): the daemon the LaunchAgent runs, the commands for the terminal, and the setup window the daemon
// spawns for an enrollment. The daemon and the commands are in SLLDaemon, the window in SLLSetupWindow.
//
// The window is decided first, on the main thread, before anything async: AppKit runs that thread from there on. The
// rest runs as a task on the main actor while the main thread runs its run loop, which serves the main queue, as
// top-level `await` would.

import Foundation
import SLLDaemon
import SLLSetupWindow

let arguments = Array(CommandLine.arguments.dropFirst())
if CLI.isSetupWindow(arguments) {
    MainActor.assumeIsolated { SetupWindowCommand.main(arguments) }
}
Task { exit(await CLI.main(arguments)) }
CFRunLoopRun()
dispatchMain()
