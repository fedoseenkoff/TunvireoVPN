#if os(Linux)
import Foundation
import OpenConnectLinuxAppLib

MainActor.assumeIsolated {
    let app = LinuxGTKApp()
    exit(app.run())
}
#else
import Foundation
fputs("TunvireoVPNLinux is only supported on Linux.\n", stderr)
exit(1)
#endif
