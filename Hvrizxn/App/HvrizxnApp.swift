import SwiftUI
import Foundation

@main
struct HvrizxnLauncher {
    static func main() {
        if ProcessInfo.processInfo.arguments.contains("--tc-watcher") {
            DispatchQueue.global(qos: .userInitiated).async {
                TCTweakCoreRunWatcherIfRequested()
            }
            // No UIApplication in the detached watcher: keep a bare run loop
            // alive so the process is not managed as a backgrounded scene.
            while true {
                RunLoop.current.run(until: Date(timeIntervalSinceNow: 60))
            }
        } else {
            HvrizxnApp.main()
        }
    }
}

struct HvrizxnApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .preferredColorScheme(.dark)
                .onOpenURL { url in
                    model.handleIncomingURL(url)
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ZStack {
            if model.phase == .exploit {
                ExploitView()
                    .transition(.opacity)
            } else {
                PackageManagerView()
                    .transition(.move(edge: .trailing).combined(with: .opacity))
            }
        }
        .animation(.easeInOut(duration: 0.35), value: model.phase == .exploit)
    }
}
