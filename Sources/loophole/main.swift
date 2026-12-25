// loophole: Secure Localhost Loophole's daemon and command (docs/DESIGN.md 2). Everything is in SLLDaemon.

import Foundation
import SLLDaemon

exit(await CLI.main(Array(CommandLine.arguments.dropFirst())))
