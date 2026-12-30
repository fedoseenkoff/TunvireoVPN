import Foundation
import OpenConnectWindowsPlatform
import OpenConnectWindowsAppLib
import CWindowsPlatform
import CWindowsUI

// Harden DLL search path before loading optional libraries (W10).
_ = WindowsPlatformPaths.hardenDLLSearchPath()

var mutexHandle: oc_win_mutex_handle?
var alreadyExists: Int32 = 0
_ = oc_win_single_instance_acquire(#"Local\TunvireoVPN.SingleInstance.v1"#, &mutexHandle, &alreadyExists)
defer { oc_win_single_instance_release(mutexHandle) }

let startInTray = CommandLine.arguments.contains(WindowsLoginItemService.startInTrayArgument)
if alreadyExists != 0 {
    if !startInTray {
        _ = oc_win_ui_activate_existing_instance()
    }
    exit(0)
}

let exitCode = MainActor.assumeIsolated { () -> Int32 in
    let app = WindowsApp(startInTray: startInTray)
    return app.run()
}
exit(exitCode)
