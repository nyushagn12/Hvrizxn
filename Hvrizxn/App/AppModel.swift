import Foundation
import SwiftUI

struct RepoSource: Identifiable, Hashable {
    let id = UUID()
    let name: String
    let url: String
    let subtitle: String
}

enum AppPhase {
    case exploit
    case packages
}

@MainActor
final class AppModel: ObservableObject {
    @Published var phase: AppPhase = .exploit
    @Published var isExploiting = false
    @Published var showCongratulations = false
    @Published var logLines: [String] = []
    @Published var packages: [TCDebPackage] = []
    @Published var installed: [TCDebPackage] = []
    @Published var repos: [RepoSource] = AppModel.defaultRepos
    @Published var selectedPackage: TCDebPackage?
    @Published var pendingDebURL: URL?
    @Published var statusText = "Ready"
    @Published var lastError: String?
    @Published var isLoadingRepos = false
    @Published var isInstalling = false
    @Published var simulationText: String?
    @Published var toolStatus: String = "Pick a .dylib to convert into a real ad-hoc signed Mach-O."

    static let defaultRepos: [RepoSource] = [
        RepoSource(name: "Hvrizxn", url: "https://raw.githubusercontent.com/nyushagn12/Hvrizxn-Repo/repo/",
                   subtitle: "Official Hvrizxn tweaks: Anims, NoIconFlyIn, HideLabels, HideNewDots, StatusPill"),
        RepoSource(name: "Havoc", url: "https://havoc.app/",
                   subtitle: "Rootless tweaks and themes"),
        RepoSource(name: "Chariz", url: "https://repo.chariz.com/",
                   subtitle: "Popular rootless repository"),
        RepoSource(name: "BigBoss", url: "https://apt.thebigboss.org/repofiles/cydia/",
                   subtitle: "Classic Cydia repository"),
        RepoSource(name: "Bingner", url: "https://apt.bingner.com/",
                   subtitle: "Procursus / rootless packages"),
    ]

    init() {
        _ = try? TCVirtualFS.shared().prepareDirectories()
        refreshInstalled()
        if let args = ProcessInfo.processInfo.environment["TWEAKCORE_SHARED_DEB"],
           !args.isEmpty {
            pendingDebURL = URL(fileURLWithPath: args)
        }
    }

    var isExploited: Bool {
        TCKernel.shared().isReady
    }

    func appendLog(_ line: String) {
        let clean = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        logLines.append(clean)
        if logLines.count > 500 {
            logLines.removeFirst(logLines.count - 500)
        }
    }

    func runExploit() {
        guard !isExploiting else { return }
        isExploiting = true
        lastError = nil
        statusText = "Running Terminus exploit…"
        appendLog("Starting TweakCore watcher…")
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            var watcherError: NSError?
            let started = watcher.tcEnsureRunning()
            if !started {
                DispatchQueue.main.async {
                    self.isExploiting = false
                    self.lastError = watcherError?.localizedDescription
                        ?? "Watcher failed to start"
                    self.statusText = "Exploit failed"
                    self.appendLog("Watcher error: \(self.lastError ?? "unknown")")
                }
                return
            }
            DispatchQueue.main.async {
                self.appendLog("Watcher ready; starting Terminus KRW…")
            }
            var exploitError: NSError?
            let response = watcher.tcSend("EXPLOIT")
            DispatchQueue.main.async {
                if let response = response, response.hasPrefix("OK") {
                    self.isExploiting = false
                    self.statusText = "Kernel access ready"
                    self.appendLog("[TweakCore] \(response)")
                    self.appendLog("TweakCore hooks and path shim installed into SpringBoard.")
                    self.showCongratulations = true
                    self.refreshAll()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 3.0) {
                        withAnimation(.easeInOut(duration: 0.35)) {
                            self.phase = .packages
                            self.showCongratulations = false
                        }
                        self.refreshRepositories()
                        if let pending = self.pendingDebURL {
                            self.pendingDebURL = nil
                            self.openDeb(pending)
                        }
                    }
                } else {
                    self.isExploiting = false
                    let message = response ?? exploitError?.localizedDescription
                        ?? "Exploit failed"
                    self.lastError = message.replacingOccurrences(of: "ERR ", with: "")
                    self.statusText = "Exploit failed"
                    self.appendLog(message)
                }
            }
        }
    }

    func refreshInstalled() {
        installed = TCDeb.shared().installedPackages()
    }

    func refreshAll() {
        refreshInstalled()
    }

    func refreshRepositories() {
        guard !isLoadingRepos else { return }
        isLoadingRepos = true
        let repoSnapshot = repos
        DispatchQueue.global(qos: .userInitiated).async {
            var fetched: [TCDebPackage] = []
            let semaphore = DispatchSemaphore(value: 0)
            let group = DispatchGroup()
            let lock = NSLock()
            for repo in repoSnapshot {
                group.enter()
                AppModel.fetchPackages(for: repo) { list in
                    lock.lock()
                    fetched.append(contentsOf: list)
                    lock.unlock()
                    group.leave()
                }
            }
            group.notify(queue: .global()) {
                semaphore.signal()
            }
            _ = semaphore.wait(timeout: .now() + 30)
            lock.lock()
            let all = fetched
            lock.unlock()
            let sorted = all.sorted {
                ($0.name.lowercased(), $0.packageID) <
                ($1.name.lowercased(), $1.packageID)
            }
            DispatchQueue.main.async {
                if !sorted.isEmpty { self.packages = sorted }
                self.isLoadingRepos = false
            }
        }
    }

    nonisolated static func fetchPackages(for repo: RepoSource,
                                          completion: @escaping ([TCDebPackage]) -> Void) {
        var baseURLString = repo.url
        if !baseURLString.hasSuffix("/") { baseURLString += "/" }
        guard let base = URL(string: baseURLString) else {
            completion([]); return
        }
        let candidates = ["Packages.gz", "Packages.xz", "Packages.bz2", "Packages"]
        func attempt(_ index: Int) {
            guard index < candidates.count else {
                completion([]); return
            }
            var request = URLRequest(url: base.appendingPathComponent(candidates[index]))
            request.timeoutInterval = 15
            request.setValue("TweakCore/2.0", forHTTPHeaderField: "User-Agent")
            request.cachePolicy = .reloadIgnoringLocalCacheData
            URLSession.shared.dataTask(with: request) { data, response, _ in
                guard let data = data, !data.isEmpty,
                      let http = response as? HTTPURLResponse,
                      (200..<300).contains(http.statusCode) else {
                    attempt(index + 1)
                    return
                }
                var plain: Data? = data
                if candidates[index] != "Packages" {
                    var decompressError: NSError?
                    plain = TCDecompressArchivePayload(data, &decompressError)
                }
                guard let plain = plain, !plain.isEmpty else {
                    attempt(index + 1)
                    return
                }
                let parsed = TCParsePackagesIndex(plain, repo.url, repo.name)
                if parsed.isEmpty { attempt(index + 1); return }
                completion(parsed)
            }.resume()
        }
        attempt(0)
    }

    func copyToInbox(_ source: URL) -> URL? {
        let fm = FileManager.default
        let inbox = TCVirtualFS.shared().inboxPath
        try? fm.createDirectory(atPath: inbox, withIntermediateDirectories: true)
        let dest = URL(fileURLWithPath: inbox)
            .appendingPathComponent(source.lastPathComponent)
        try? fm.removeItem(at: dest)
        let scoped = source.startAccessingSecurityScopedResource()
        defer { if scoped { source.stopAccessingSecurityScopedResource() } }
        do {
            try fm.copyItem(at: source, to: dest)
            return dest
        } catch {
            lastError = "Could not read \(source.lastPathComponent): \(error.localizedDescription)"
            return nil
        }
    }

    func openDeb(_ url: URL) {
        guard let local = copyToInbox(url) else { return }
        guard let pkg = TCDeb.shared().tcInspect(local.path) else {
            let message = TCDeb.shared().lastSimpleError.isEmpty
                ? "Could not read .deb" : TCDeb.shared().lastSimpleError
            let diagnosis = TCDeb.shared().diagnoseArchive(atPath: local.path) ?? ""
            lastError = message + (diagnosis.isEmpty ? "" : "\n" + diagnosis)
            appendLog("Inspect failed: \(message)")
            return
        }
        pkg.localPath = local.path
        selectedPackage = pkg
        phase = .packages
    }

    func simulate(_ pkg: TCDebPackage) {
        guard let path = pkg.localPath,
              let sim = TCDeb.shared().tcSimulate(path) else {
            simulationText = "Simulation failed: \(TCDeb.shared().lastSimpleError)"
            return
        }
        var lines: [String] = []
        lines.append("Payload: \(sim.payloadCompression) · \(sim.files.count) file(s) · \(sim.totalExpandedBytes) bytes")
        lines.append("Injectables: \(sim.dylibs.count) · all signed: \(sim.allDylibsSigned ? "yes" : "no")")
        for d in sim.dylibs { lines.append("  dylib: \(d)") }
        for p in sim.preferenceBundles { lines.append("  preference bundle: \(p)") }
        for r in sim.remoteCallScripts { lines.append("  RemoteCall script: \(r)") }
        for w in sim.warnings { lines.append("  warning: \(w)") }
        for e in sim.signErrors { lines.append("  sign error: \(e)") }
        simulationText = lines.joined(separator: "\n")
    }

    func convertDylib(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let inbox = TCVirtualFS.shared().inboxPath
        try? FileManager.default.createDirectory(atPath: inbox, withIntermediateDirectories: true)
        let destURL = URL(fileURLWithPath: inbox).appendingPathComponent(url.lastPathComponent)
        try? FileManager.default.removeItem(at: destURL)
        do {
            try FileManager.default.copyItem(at: url, to: destURL)
        } catch {
            toolStatus = "Copy failed: \(error.localizedDescription)"
            return
        }
        var convertError: NSError?
        if !TCTrustConvertDylib(destURL.path, &convertError) {
            toolStatus = "Conversion failed: \(convertError?.localizedDescription ?? "unknown")"
            return
        }
        var verifyError: NSError?
        let verified = TCTrustVerifyDylib(destURL.path, &verifyError)
        let info = TCTrustInspectDylib(destURL.path) ?? [:]
        toolStatus = verified
            ? "Converted & verified ad-hoc SHA-256 signature. size=\(info["size"] ?? 0) sig=\(info["signatureSize"] ?? 0). Output: \(destURL.path)"
            : "Converted but verification failed: \(verifyError?.localizedDescription ?? "unknown")"
        appendLog(toolStatus)
    }

    func handleIncomingURL(_ url: URL) {
        if url.scheme == "file" || url.pathExtension.lowercased() == "deb" {
            if isExploited {
                openDeb(url)
            } else {
                pendingDebURL = url
                statusText = "Install the shared .deb after running Exploit"
            }
        }
    }

    func install(_ pkg: TCDebPackage) {
        guard !isInstalling else { return }
        isInstalling = true
        lastError = nil
        simulationText = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var localPath = pkg.localPath
            var downloadErrorText: String?
            if localPath == nil {
                var base = pkg.repoURL
                if !base.isEmpty && !base.hasSuffix("/") { base += "/" }
                let remote: URL?
                if pkg.filename.hasPrefix("http://") || pkg.filename.hasPrefix("https://") {
                    remote = URL(string: pkg.filename)
                } else if let baseURL = URL(string: base) {
                    remote = URL(string: pkg.filename, relativeTo: baseURL)?.absoluteURL
                } else {
                    remote = nil
                }
                guard let remoteURL = remote else {
                    DispatchQueue.main.async {
                        self.isInstalling = false
                        self.lastError = "Package has no valid download URL"
                    }
                    return
                }
                let semaphore = DispatchSemaphore(value: 0)
                var downloaded: URL?
                var request = URLRequest(url: remoteURL)
                request.timeoutInterval = 45
                request.setValue("TweakCore/2.0", forHTTPHeaderField: "User-Agent")
                URLSession.shared.downloadTask(with: request) { url, response, error in
                    defer { semaphore.signal() }
                    if let http = response as? HTTPURLResponse,
                       !(200..<300).contains(http.statusCode) {
                        downloadErrorText = "HTTP \(http.statusCode) for \(remoteURL.absoluteString)"
                        return
                    }
                    if let error = error {
                        downloadErrorText = error.localizedDescription
                        return
                    }
                    guard let url = url else {
                        downloadErrorText = "Download produced no file"
                        return
                    }
                    let debs = URL(fileURLWithPath: TCVirtualFS.shared().rootPath)
                        .appendingPathComponent("Debs")
                    try? FileManager.default.createDirectory(at: debs,
                        withIntermediateDirectories: true)
                    let dest = debs.appendingPathComponent(
                        (pkg.packageID + "_" + pkg.version + ".deb")
                            .replacingOccurrences(of: "/", with: "_"))
                    try? FileManager.default.removeItem(at: dest)
                    if (try? FileManager.default.copyItem(at: url, to: dest)) != nil {
                        let head = (try? Data(contentsOf: dest, options: .mappedIfSafe))?.prefix(8) ?? Data()
                        if head != Data("!<arch>\n".utf8) {
                            downloadErrorText = "Downloaded file is not a .deb (HTTP response likely HTML or error page)."
                            return
                        }
                        downloaded = dest
                    } else {
                        downloadErrorText = "Could not store downloaded .deb"
                    }
                }.resume()
                _ = semaphore.wait(timeout: .now() + 60)
                localPath = downloaded?.path
            }
            if localPath == nil {
                var message = downloadErrorText ?? "Download failed"
                if let path = pkg.localPath {
                    message += "\n" + (TCDeb.shared().diagnoseArchive(atPath: path) ?? "")
                }
                DispatchQueue.main.async {
                    self.isInstalling = false
                    self.lastError = message
                }
                return
            }
            let installPath = localPath!
            // Validate and simulate before touching the live fakeroot.
            if let sim = TCDeb.shared().tcSimulate(installPath) {
                if sim.dylibs.isEmpty && sim.remoteCallScripts.isEmpty && sim.preferenceBundles.isEmpty {
                    // Still allow data packages; only warn.
                }
            }
            let watcher = TCWatcher.shared()
            var response: String? = nil
            if watcher.tcEnsureRunning() {
                response = watcher.tcSend("INSTALL \(installPath)")
            }
            var ok = response?.hasPrefix("OK") == true
            if !ok {
                ok = TCDeb.shared().tcInstall(installPath)
            }
            if !ok {
                var message = response ?? "Install failed"
                message = message.replacingOccurrences(of: "ERR ", with: "")
                let desc = TCDeb.shared().lastSimpleError
                if !desc.isEmpty { message = desc }
                let diagnosis = TCDeb.shared().diagnoseArchive(atPath: installPath) ?? ""
                DispatchQueue.main.async {
                    self.isInstalling = false
                    self.lastError = message + (diagnosis.isEmpty ? "" : "\n" + diagnosis)
                }
                return
            }
            DispatchQueue.main.async {
                self.isInstalling = false
                self.refreshInstalled()
                self.appendLog("Installed \(pkg.name) \(pkg.version)")
                self.selectedPackage = nil
            }
        }
    }

    func uninstall(_ pkg: TCDebPackage) {
        if TCDeb.shared().tcUninstall(pkg.packageID) {
            refreshInstalled()
            appendLog("Uninstalled \(pkg.name)")
        } else {
            lastError = TCDeb.shared().lastSimpleError
        }
    }

    func respring() {
        DispatchQueue.global(qos: .userInitiated).async {
            var error: NSError?
            let watcher = TCWatcher.shared()
            var response: String? = nil
            if watcher.tcEnsureRunning() {
                response = watcher.tcSend("RESPRING")
            }
            if response?.hasPrefix("OK") != true {
                _ = TCInjector.shared().tcRespring()
            }
            DispatchQueue.main.async {
                self.appendLog("SpringBoard restart requested (KRW watcher stays alive)")
            }
        }
    }
}
