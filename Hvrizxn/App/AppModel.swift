import Foundation
import SwiftUI

struct RepoSource: Identifiable, Hashable, Codable {
    var id: String { url }
    let name: String
    let url: String
    let subtitle: String
}

struct QueueEntry: Identifiable {
    enum Action {
        case install
        case uninstall
        var title: String { self == .install ? "Install" : "Uninstall" }
        var symbol: String { self == .install ? "arrow.down.circle.fill" : "trash.fill" }
    }
    let id = UUID()
    let package: TCDebPackage
    let action: Action
    var status: String = "Queued"
    var failed: Bool = false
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
    @Published var queue: [QueueEntry] = []
    @Published var isProcessingQueue = false
    @Published var queueStatus = ""
    @Published var repoPackageCounts: [String: Int] = [:]
    @Published var safeMode: Bool = false
    @Published var diagnosticText: String = ""
    @Published var watcherLogs: String = ""
    @Published var backendIndex: Int = 0

    static let defaultRepos: [RepoSource] = [
        RepoSource(name: "Hvrizxn",
                   url: "https://raw.githubusercontent.com/nyushagn12/Hvrizxn-Repo/repo/",
                   subtitle: "Official Hvrizxn tweaks"),
        RepoSource(name: "Havoc", url: "https://havoc.app/",
                   subtitle: "Rootless tweaks and themes"),
        RepoSource(name: "Chariz", url: "https://repo.chariz.com/",
                   subtitle: "Popular rootless repository"),
        RepoSource(name: "Dynastic", url: "https://repo.dynastic.co/",
                   subtitle: "Community tweaks repository"),
        RepoSource(name: "Packix", url: "https://repo.packix.com/",
                   subtitle: "Tweaks and themes repository"),
    ]

    private static let repoDefaultsKey = "com.hvrizxn.sources.v2"

    init() {
        _ = try? TCVirtualFS.shared().prepareDirectories()
        TCFastExecReload()
        backendIndex = Int(TCFastExecBackendIndex())
        loadSources()
        refreshInstalled()
        refreshSafeMode()
        if let args = ProcessInfo.processInfo.environment["TWEAKCORE_SHARED_DEB"],
           !args.isEmpty {
            pendingDebURL = URL(fileURLWithPath: args)
        }
    }

    var isExploited: Bool {
        TCKernel.shared().isReady
    }

    var installedPackageIDs: Set<String> {
        Set(installed.map(\.packageID))
    }

    func runSelfTest() {
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            if !watcher.tcEnsureRunning() {
                DispatchQueue.main.async { self.diagnosticText = "Watcher is not reachable" }
                return
            }
            let response = watcher.tcSend("SELFTEST") ?? "No response"
            let logs = watcher.tcSend("LOGS") ?? ""
            let lines = logs.components(separatedBy: "\n")
            let tail = lines.count > 40 ? Array(lines.suffix(40)).joined(separator: "\n") : logs
            DispatchQueue.main.async {
                self.diagnosticText = response
                self.watcherLogs = tail
                self.appendLog("Self-test: \(response.replacingOccurrences(of: "\n", with: " "))")
            }
        }
    }

    func setBackendIndex(_ index: Int) {
        let clamped = max(0, min(2, index))
        backendIndex = clamped
        TCFastExecSetBackendIndex(clamped)
        let command = clamped == 0 ? "BACKEND ADVANCED"
            : clamped == 1 ? "BACKEND FAST" : "BACKEND CLASSIC"
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            if watcher.tcEnsureRunning() {
                _ = watcher.tcSend(command)
            }
        }
        let name = clamped == 0 ? "AdvancedExec (real root attempt)"
            : clamped == 1 ? "FastExec (mobile + fake root)" : "Terminus classic"
        appendLog("Backend: \(name)")
    }

    func refreshBackendDiagnostics() {
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            guard watcher.tcEnsureRunning() else { return }
            let root = watcher.tcSend("ROOTSTATUS") ?? ""
            let stats = watcher.tcSend("FASTSTATS") ?? ""
            let combined = [root, stats].filter { !$0.isEmpty }.joined(separator: "\n")
            DispatchQueue.main.async {
                self.diagnosticText = combined
                self.appendLog("Diagnostics refreshed")
            }
        }
    }

    func refreshWatcherLogs() {
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            let logs = watcher.tcEnsureRunning() ? (watcher.tcSend("LOGS") ?? "") : ""
            let lines = logs.components(separatedBy: "\n")
            let tail = lines.count > 60 ? Array(lines.suffix(60)).joined(separator: "\n") : logs
            DispatchQueue.main.async { self.watcherLogs = tail }
        }
    }

    func refreshSafeMode() {
        let state = NSDictionary(contentsOfFile: TCVirtualFS.shared().safeModePath) as? [String: Any]
        safeMode = (state?["*"] as? Bool) ?? false
    }

    func setSafeMode(_ enabled: Bool) {
        let path = TCVirtualFS.shared().safeModePath
        if enabled {
            let state: [String: Any] = ["*": true, "reason": "user enabled"]
            (state as NSDictionary).write(toFile: path, atomically: true)
        } else {
            let state: [String: Any] = [:]
            (state as NSDictionary).write(toFile: path, atomically: true)
        }
        safeMode = enabled
        appendLog(enabled ? "Safe Mode enabled" : "Safe Mode disabled")
    }

    func isInstalled(_ pkg: TCDebPackage) -> Bool {
        installed.contains { $0.packageID == pkg.packageID }
    }

    func installedPackage(for pkg: TCDebPackage) -> TCDebPackage? {
        installed.first { $0.packageID == pkg.packageID }
    }

    /// Compares Debian-style versions (epoch:upstream-revision) without
    /// external tools. Good enough for queue/upgrade decisions in Sileo.
    nonisolated static func versionIsNewer(_ candidate: String, than current: String) -> Bool {
        func normalize(_ raw: String) -> (epoch: Int, upstream: String, revision: String) {
            var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            var epoch = 0
            if let colon = text.firstIndex(of: ":") {
                epoch = Int(text[..<colon]) ?? 0
                text = String(text[text.index(after: colon)...])
            }
            let revision: String
            if let dash = text.lastIndex(of: "-") {
                revision = String(text[text.index(after: dash)...])
                text = String(text[..<dash])
            } else {
                revision = "0"
            }
            return (epoch, text, revision)
        }
        func order(_ a: String, _ b: String) -> Int {
            let lhs = a.lowercased().map { character -> String in
                if character.isNumber { return String(character) }
                if ("a"..."z").contains(character) { return String(character) }
                if character == "~" { return "~" }
                return ""
            }.joined()
            let rhs = b.lowercased().map { character -> String in
                if character.isNumber { return String(character) }
                if ("a"..."z").contains(character) { return String(character) }
                if character == "~" { return "~" }
                return ""
            }.joined()
            let lParts = lhs.split(whereSeparator: { !$0.isNumber }).map { Int($0) ?? 0 }
            let rParts = rhs.split(whereSeparator: { !$0.isNumber }).map { Int($0) ?? 0 }
            let count = max(lParts.count, rParts.count)
            for i in 0..<count {
                let lv = i < lParts.count ? lParts[i] : 0
                let rv = i < rParts.count ? rParts[i] : 0
                if lv != rv { return lv > rv ? 1 : -1 }
            }
            if lhs == rhs { return 0 }
            return lhs > rhs ? 1 : -1
        }
        let a = normalize(candidate)
        let b = normalize(current)
        if a.epoch != b.epoch { return a.epoch > b.epoch }
        let upstream = order(a.upstream, b.upstream)
        if upstream != 0 { return upstream > 0 }
        return order(a.revision, b.revision) > 0
    }

    func isUpgradeAvailable(_ pkg: TCDebPackage) -> Bool {
        guard let local = installedPackage(for: pkg) else { return false }
        return Self.versionIsNewer(pkg.version, than: local.version)
    }

    func appendLog(_ line: String) {
        let clean = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else { return }
        logLines.append(clean)
        if logLines.count > 600 {
            logLines.removeFirst(logLines.count - 600)
        }
    }

    // MARK: - Sources

    private func loadSources() {
        if let data = UserDefaults.standard.data(forKey: Self.repoDefaultsKey),
           let saved = try? JSONDecoder().decode([RepoSource].self, from: data),
           !saved.isEmpty {
            repos = saved
        } else {
            repos = Self.defaultRepos
        }
    }

    private func saveSources() {
        if let data = try? JSONEncoder().encode(repos) {
            UserDefaults.standard.set(data, forKey: Self.repoDefaultsKey)
        }
    }

    @discardableResult
    func addSource(name: String, url: String, subtitle: String = "") -> Bool {
        var normalized = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty, let parsed = URL(string: normalized),
              let scheme = parsed.scheme?.lowercased(),
              scheme == "http" || scheme == "https", parsed.host != nil else {
            lastError = "Enter a valid http(s) source URL"
            return false
        }
        if !normalized.hasSuffix("/") { normalized += "/" }
        if repos.contains(where: { $0.url.lowercased() == normalized.lowercased() }) {
            lastError = "That source is already added"
            return false
        }
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = cleanName.isEmpty ? (parsed.host ?? "Custom Source") : cleanName
        let finalSubtitle = subtitle.isEmpty ? (parsed.host ?? "Custom repository") : subtitle
        repos.append(RepoSource(name: finalName, url: normalized, subtitle: finalSubtitle))
        saveSources()
        lastError = nil
        refreshRepositories()
        return true
    }

    func removeSource(_ repo: RepoSource) {
        repos.removeAll { $0.url == repo.url }
        saveSources()
        packages.removeAll { $0.repoURL == repo.url }
        repoPackageCounts.removeValue(forKey: repo.url)
    }

    // MARK: - Exploit

    func runExploit() {
        guard !isExploiting else { return }
        isExploiting = true
        lastError = nil
        statusText = "Running Terminus exploit…"
        appendLog("Backend: \(TCFastExecBackendName())")
        appendLog("Starting TweakCore watcher…")
        DispatchQueue.global(qos: .userInitiated).async {
            let watcher = TCWatcher.shared()
            let started = watcher.tcEnsureRunning()
            if !started {
                DispatchQueue.main.async {
                    self.isExploiting = false
                    self.lastError = "Watcher failed to start"
                    self.statusText = "Exploit failed"
                    self.appendLog("Watcher error: failed to start")
                }
                return
            }
            DispatchQueue.main.async {
                self.appendLog("Watcher ready; starting Terminus KRW…")
            }
            let response = watcher.tcSend("EXPLOIT")
            DispatchQueue.main.async {
                if let response = response, response.hasPrefix("OK") {
                    self.isExploiting = false
                    self.statusText = "Kernel access ready"
                    self.appendLog("[TweakCore] \(response)")
                    self.appendLog("TweakCore hooks and path shim installed into SpringBoard.")
                    self.showCongratulations = true
                    self.refreshInstalled()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 2.4) {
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
                    let message = response ?? "Exploit failed"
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
            let group = DispatchGroup()
            let lock = NSLock()
            var fetched: [TCDebPackage] = []
            var counts: [String: Int] = [:]
            for repo in repoSnapshot {
                group.enter()
                AppModel.fetchPackages(for: repo) { list in
                    lock.lock()
                    fetched.append(contentsOf: list)
                    counts[repo.url] = list.count
                    lock.unlock()
                    group.leave()
                }
            }
            _ = group.wait(timeout: .now() + 35)
            lock.lock()
            let all = fetched
            let finalCounts = counts
            lock.unlock()
            var unique: [String: TCDebPackage] = [:]
            for pkg in all {
                let key = pkg.packageID.lowercased() + "@" + pkg.repoURL.lowercased()
                if unique[key] == nil { unique[key] = pkg }
            }
            let sorted = unique.values.sorted {
                ($0.name.lowercased(), $0.packageID) <
                ($1.name.lowercased(), $1.packageID)
            }
            DispatchQueue.main.async {
                self.packages = sorted
                self.repoPackageCounts = finalCounts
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
        let candidates = ["Packages.gz", "Packages.xz", "Packages.zst",
                          "Packages.bz2", "Packages.lz4", "Packages"]
        func attempt(_ index: Int) {
            guard index < candidates.count else {
                completion([]); return
            }
            var request = URLRequest(url: base.appendingPathComponent(candidates[index]))
            request.timeoutInterval = 15
            request.setValue("TweakCore/2.0 (Hvrizxn)", forHTTPHeaderField: "User-Agent")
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

    // MARK: - Local .deb handling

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
        lines.append("Injectables: \(sim.dylibs.count) · signed: \(sim.allDylibsSigned ? "yes" : "no")")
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

    // MARK: - Queue

    func missingDependencies(for pkg: TCDebPackage) -> [String] {
        TCDeb.shared().missingDependencies(for: pkg)
    }

    private func dependencyPackages(for pkg: TCDebPackage,
                                    seen: inout Set<String>) -> [TCDebPackage] {
        var result: [TCDebPackage] = []
        let missing = missingDependencies(for: pkg)
        for dep in missing {
            let key = dep.lowercased()
            if seen.contains(key) { continue }
            seen.insert(key)
            let provider = packages.first { candidate in
                if candidate.packageID.lowercased() == key { return true }
                let provided = candidate.provides.lowercased()
                    .split(whereSeparator: { $0 == "," || $0 == " " })
                    .map { String($0).trimmingCharacters(in: .whitespaces) }
                return provided.contains(key)
            }
            if let provider = provider, provider.packageID != pkg.packageID {
                result.append(contentsOf: dependencyPackages(for: provider, seen: &seen))
                if !isInstalled(provider) { result.append(provider) }
            } else if !isInstalled(pkg) {
                appendLog("Dependency note: \(dep) is not installed and no provider was found in current sources")
            }
        }
        return result
    }

    func enqueueInstall(_ pkg: TCDebPackage) {
        if isInstalled(pkg) && !isUpgradeAvailable(pkg) {
            enqueueUninstall(pkg)
            return
        }
        var seen = Set<String>()
        let dependencies = dependencyPackages(for: pkg, seen: &seen)
        for dep in dependencies where !isInstalled(dep) {
            queue.removeAll { $0.package.packageID == dep.packageID }
            queue.append(QueueEntry(package: dep, action: .install))
        }
        queue.removeAll { $0.package.packageID == pkg.packageID }
        queue.append(QueueEntry(package: pkg, action: .install))
        queueStatus = "Queued \(pkg.name)"
    }

    func enqueueUninstall(_ pkg: TCDebPackage) {
        queue.removeAll { $0.package.packageID == pkg.packageID }
        queue.append(QueueEntry(package: pkg, action: .uninstall))
        queueStatus = "Queued uninstall of \(pkg.name)"
    }

    func removeQueueEntry(_ id: UUID) {
        queue.removeAll { $0.id == id }
    }

    func clearQueue() {
        guard !isProcessingQueue else { return }
        queue.removeAll()
        queueStatus = ""
    }

    private func updateQueueEntry(_ id: UUID, status: String, failed: Bool = false) {
        guard let index = queue.firstIndex(where: { $0.id == id }) else { return }
        queue[index].status = status
        queue[index].failed = failed
    }

    func confirmQueue() {
        guard !isProcessingQueue, !queue.isEmpty else { return }
        isProcessingQueue = true
        lastError = nil
        processQueueFront()
    }

    private func processQueueFront() {
        guard let entry = queue.first else {
            isProcessingQueue = false
            isInstalling = false
            queueStatus = "Queue complete"
            refreshInstalled()
            return
        }
        isInstalling = true
        updateQueueEntry(entry.id, status: entry.action == .install ? "Downloading & translating…" : "Removing files…")
        queueStatus = "\(entry.action.title) \(entry.package.name)…"
        if entry.action == .uninstall {
            DispatchQueue.global(qos: .userInitiated).async {
                let ok = TCDeb.shared().tcUninstall(entry.package.packageID)
                let errorText = TCDeb.shared().lastSimpleError
                DispatchQueue.main.async {
                    self.finishQueueEntry(entry, ok: ok, message: errorText)
                }
            }
            return
        }
        installPackageNow(entry.package) { result in
            switch result {
            case .success:
                self.finishQueueEntry(entry, ok: true, message: "")
            case .failure(let error):
                self.finishQueueEntry(entry, ok: false, message: error.localizedDescription)
            }
        }
    }

    private func finishQueueEntry(_ entry: QueueEntry, ok: Bool, message: String) {
        if ok {
            queue.removeAll { $0.id == entry.id }
            appendLog("\(entry.action == .install ? "Installed" : "Uninstalled") \(entry.package.name)")
            refreshInstalled()
            if queue.isEmpty {
                isProcessingQueue = false
                isInstalling = false
                queueStatus = "Done"
                return
            }
            processQueueFront()
        } else {
            updateQueueEntry(entry.id, status: message.isEmpty ? "Failed" : message, failed: true)
            isProcessingQueue = false
            isInstalling = false
            lastError = message.isEmpty ? "Operation failed" : message
            queueStatus = "Failed"
        }
    }

    // MARK: - Install pipeline

    func install(_ pkg: TCDebPackage) {
        guard !isInstalling else { return }
        isInstalling = true
        lastError = nil
        simulationText = nil
        installPackageNow(pkg) { result in
            self.isInstalling = false
            switch result {
            case .success:
                self.refreshInstalled()
                self.appendLog("Installed \(pkg.name) \(pkg.version)")
                self.selectedPackage = nil
            case .failure(let error):
                self.lastError = error.localizedDescription
            }
        }
    }

    private func installPackageNow(_ pkg: TCDebPackage,
                                   completion: @escaping (Result<Void, Error>) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            var localPath = pkg.localPath
            var failureText: String?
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
                        completion(.failure(NSError(domain: "Hvrizxn", code: 1,
                            userInfo: [NSLocalizedDescriptionKey: "Package has no valid download URL"])))
                    }
                    return
                }
                let semaphore = DispatchSemaphore(value: 0)
                var downloaded: URL?
                var request = URLRequest(url: remoteURL)
                request.timeoutInterval = 45
                request.setValue("TweakCore/2.0 (Hvrizxn)", forHTTPHeaderField: "User-Agent")
                URLSession.shared.downloadTask(with: request) { url, response, error in
                    defer { semaphore.signal() }
                    if let http = response as? HTTPURLResponse,
                       !(200..<300).contains(http.statusCode) {
                        if http.statusCode == 418 {
                            failureText = "HTTP 418: this repository requires a modern package manager login/purchase (Havoc paid package). Free packages and other sources are available."
                        } else {
                            failureText = "HTTP \(http.statusCode) for \(remoteURL.absoluteString)"
                        }
                        return
                    }
                    if let error = error {
                        failureText = error.localizedDescription
                        return
                    }
                    guard let url = url else {
                        failureText = "Download produced no file"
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
                        let allowed = Data("!<arch>\n".utf8)
                            == head || head.first == 0x1f || head.first == 0xfd ||
                            (head.count >= 4 && head[head.startIndex] == 0x28)
                        if !allowed {
                            failureText = "Downloaded file is not a .deb (HTTP response likely HTML or error page)."
                            return
                        }
                        downloaded = dest
                    } else {
                        failureText = "Could not store downloaded .deb"
                    }
                }.resume()
                _ = semaphore.wait(timeout: .now() + 60)
                localPath = downloaded?.path
            }
            guard let installPath = localPath else {
                var message = failureText ?? "Download failed"
                if let path = pkg.localPath {
                    message += "\n" + (TCDeb.shared().diagnoseArchive(atPath: path) ?? "")
                }
                DispatchQueue.main.async {
                    completion(.failure(NSError(domain: "Hvrizxn", code: 2,
                        userInfo: [NSLocalizedDescriptionKey: message])))
                }
                return
            }
            // Classic Terminus keeps the extra dry-run; FastExec goes straight
            // to the transactional installer (which validates and rolls back).
            if !TCFastExecIsEnabled() && TCDeb.shared().tcSimulate(installPath) == nil {
                let simError = TCDeb.shared().lastSimpleError
                DispatchQueue.main.async {
                    completion(.failure(NSError(domain: "Hvrizxn", code: 3,
                        userInfo: [NSLocalizedDescriptionKey:
                            simError.isEmpty ? "Translation simulation failed" : simError])))
                }
                return
            }
            let watcher = TCWatcher.shared()
            var response: String?
            if watcher.tcEnsureRunning() { response = watcher.tcSend("INSTALL \(installPath)") }
            var ok = response?.hasPrefix("OK") == true
            if !ok { ok = TCDeb.shared().tcInstall(installPath) }
            DispatchQueue.main.async {
                if ok {
                    if let response = response {
                        for line in response.components(separatedBy: "\n") {
                            if line.contains("_inject=0") || line.contains("_error=") ||
                               line.contains("kernel_error=") {
                                self.appendLog("TweakCore: \(line)")
                                self.lastError = line
                            }
                        }
                    }
                    completion(.success(()))
                } else {
                    var message = response ?? "Install failed"
                    message = message.replacingOccurrences(of: "ERR ", with: "")
                    let desc = TCDeb.shared().lastSimpleError
                    if !desc.isEmpty { message = desc }
                    let diagnosis = TCDeb.shared().diagnoseArchive(atPath: installPath) ?? ""
                    completion(.failure(NSError(domain: "Hvrizxn", code: 4,
                        userInfo: [NSLocalizedDescriptionKey:
                            message + (diagnosis.isEmpty ? "" : "\n" + diagnosis)])))
                }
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
            let watcher = TCWatcher.shared()
            var response: String?
            if watcher.tcEnsureRunning() { response = watcher.tcSend("RESPRING") }
            if response?.hasPrefix("OK") != true {
                _ = TCInjector.shared().tcRespring()
            }
            DispatchQueue.main.async {
                self.appendLog("SpringBoard restart requested (KRW watcher stays alive)")
            }
        }
    }
}
