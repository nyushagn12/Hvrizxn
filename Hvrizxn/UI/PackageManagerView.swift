import SwiftUI
import UniformTypeIdentifiers

extension TCDebPackage: Identifiable {
    public var id: String { packageID + "@" + version + "@" + repoURL }
}

enum SileoTab: String, CaseIterable {
    case sources
    case packages
    case queue
    case settings

    var title: String {
        switch self {
        case .sources: return "Sources"
        case .packages: return "Packages"
        case .queue: return "Queue"
        case .settings: return "Settings"
        }
    }
    var icon: String {
        switch self {
        case .sources: return "square.grid.2x2.fill"
        case .packages: return "shippingbox.fill"
        case .queue: return "arrow.down.circle.fill"
        case .settings: return "gearshape.fill"
        }
    }
}

struct PackageManagerView: View {
    @EnvironmentObject var model: AppModel
    @State private var tab: SileoTab = .sources

    var body: some View {
        ZStack(alignment: .bottom) {
            SileoBackground()
            Group {
                switch tab {
                case .sources:
                    SileoSourcesTab()
                case .packages:
                    SileoPackagesTab()
                case .queue:
                    SileoQueueTab()
                case .settings:
                    SileoSettingsTab()
                }
            }
            .environmentObject(model)
            .safeAreaInset(edge: .bottom) { Color.clear.frame(height: 74) }
            SileoBottomBar(tab: $tab, queueCount: model.queue.count)
        }
        .preferredColorScheme(.dark)
        .sheet(item: $model.selectedPackage) { pkg in
            DebDetailView(package: pkg)
                .environmentObject(model)
        }
        .onAppear {
            model.refreshInstalled()
            if model.packages.isEmpty && !model.isLoadingRepos {
                model.refreshRepositories()
            }
        }
    }
}

// MARK: - Bottom bar

struct SileoBottomBar: View {
    @Binding var tab: SileoTab
    let queueCount: Int

    var body: some View {
        HStack(spacing: 0) {
            ForEach(SileoTab.allCases, id: \.self) { item in
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) { tab = item }
                } label: {
                    VStack(spacing: 3) {
                        ZStack(alignment: .topTrailing) {
                            Image(systemName: item.icon)
                                .font(.system(size: 19, weight: .semibold))
                                .frame(width: 30, height: 23)
                            if item == .queue && queueCount > 0 {
                                Text("\(queueCount)")
                                    .font(.system(size: 9, weight: .bold))
                                    .foregroundStyle(.white)
                                    .padding(.horizontal, 4)
                                    .padding(.vertical, 1.5)
                                    .background(SileoTheme.red)
                                    .clipShape(Capsule())
                                    .offset(x: 8, y: -4)
                            }
                        }
                        Text(item.title)
                            .font(.system(size: 10, weight: .semibold))
                    }
                    .foregroundStyle(tab == item ? SileoTheme.accent : SileoTheme.tertiaryText)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 7)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
        .background(SileoTheme.card.opacity(0.82), in: RoundedRectangle(cornerRadius: 26, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 26, style: .continuous)
            .stroke(SileoTheme.stroke, lineWidth: 1))
        .padding(.horizontal, 18)
        .padding(.bottom, 6)
    }
}

// MARK: - Sources

struct SileoSourcesTab: View {
    @EnvironmentObject var model: AppModel
    @State private var showAddSource = false

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 12) {
                    HStack(spacing: 12) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 13, style: .continuous)
                                .fill(LinearGradient(colors: [SileoTheme.accent, SileoTheme.accentBlue],
                                                     startPoint: .topLeading, endPoint: .bottomTrailing))
                                .frame(width: 46, height: 46)
                            Image(systemName: "bolt.shield.fill")
                                .font(.system(size: 21, weight: .bold))
                                .foregroundStyle(.white)
                        }
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Hvrizxn")
                                .font(.system(size: 17, weight: .bold))
                                .foregroundStyle(.white)
                            Text(model.isExploited ? "Kernel access active · Terminus KRW" : "Kernel access not running")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(model.isExploited ? SileoTheme.green : SileoTheme.secondaryText)
                        }
                        Spacer()
                        Circle()
                            .fill(model.isExploited ? SileoTheme.green : Color.gray)
                            .frame(width: 8, height: 8)
                    }
                    .sileoCard(padding: 14, radius: 18)

                    SileoSectionTitle(title: "Repositories",
                                      trailing: "\(model.repos.count) sources")
                        .padding(.top, 4)

                    if model.repos.isEmpty {
                        SileoEmptyState(icon: "globe",
                                        title: "No Sources",
                                        message: "Add a repository URL to browse packages.")
                            .sileoCard()
                    } else {
                        ForEach(model.repos) { repo in
                            NavigationLink {
                                SourceDetailView(repo: repo)
                            } label: {
                                SourceCard(repo: repo,
                                           count: model.repoPackageCounts[repo.url])
                            }
                            .buttonStyle(.plain)
                            .contextMenu {
                                if repo.url != AppModel.defaultRepos.first?.url {
                                    Button(role: .destructive) {
                                        model.removeSource(repo)
                                    } label: {
                                        Label("Remove Source", systemImage: "trash")
                                    }
                                }
                            }
                        }
                    }

                    if let error = model.lastError, !error.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(SileoTheme.red)
                            Text(error)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(SileoTheme.red.opacity(0.9))
                                .textSelection(.enabled)
                        }
                        .sileoCard(padding: 13)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 14)
            }
            .background(Color.clear)
            .navigationTitle("Sources")
            .toolbarBackground(Color.clear, for: .navigationBar)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        model.refreshRepositories()
                    } label: {
                        if model.isLoadingRepos {
                            ProgressView().tint(SileoTheme.accent).scaleEffect(0.8)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .foregroundStyle(SileoTheme.accent)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showAddSource = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .foregroundStyle(SileoTheme.accent)
                }
            }
            .sheet(isPresented: $showAddSource) {
                AddSourceView()
                    .environmentObject(model)
            }
        }
    }
}

struct SourceCard: View {
    let repo: RepoSource
    let count: Int?

    var body: some View {
        HStack(spacing: 13) {
            ZStack {
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .fill(LinearGradient(colors: repo.name.lowercased().contains("hvrizxn")
                        ? [SileoTheme.accent, SileoTheme.accentBlue]
                        : [Color(red: 0.30, green: 0.32, blue: 0.62),
                           Color(red: 0.16, green: 0.22, blue: 0.45)],
                        startPoint: .topLeading, endPoint: .bottomTrailing))
                    .frame(width: 50, height: 50)
                Image(systemName: repo.name.lowercased().contains("hvrizxn") ? "sparkles" : "globe")
                    .font(.system(size: 21, weight: .semibold))
                    .foregroundStyle(.white)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text(repo.name)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.white)
                Text(repo.subtitle)
                    .font(.system(size: 12))
                    .foregroundStyle(SileoTheme.secondaryText)
                    .lineLimit(1)
                Text(repo.url)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(SileoTheme.accent.opacity(0.82))
                    .lineLimit(1)
            }
            Spacer(minLength: 4)
            VStack(alignment: .trailing, spacing: 6) {
                if let count = count {
                    Text("\(count)")
                        .font(.system(size: 14, weight: .bold, design: .rounded))
                        .foregroundStyle(.white)
                    Text(count == 1 ? "pkg" : "pkgs")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(SileoTheme.tertiaryText)
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(SileoTheme.tertiaryText)
            }
        }
        .sileoCard(padding: 14, radius: 18)
    }
}

struct SourceDetailView: View {
    @EnvironmentObject var model: AppModel
    let repo: RepoSource

    var filtered: [TCDebPackage] {
        model.packages.filter { $0.repoURL == repo.url }
    }

    var body: some View {
        ScrollView {
            LazyVStack(spacing: 11) {
                HStack(spacing: 12) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 14, style: .continuous)
                            .fill(LinearGradient(colors: [SileoTheme.accent, SileoTheme.accentBlue],
                                                 startPoint: .topLeading, endPoint: .bottomTrailing))
                            .frame(width: 52, height: 52)
                        Image(systemName: "globe")
                            .font(.system(size: 22, weight: .semibold))
                            .foregroundStyle(.white)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(repo.name).font(.system(size: 18, weight: .bold)).foregroundStyle(.white)
                        Text(repo.subtitle).font(.system(size: 12)).foregroundStyle(SileoTheme.secondaryText)
                        Text(repo.url).font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(SileoTheme.accent.opacity(0.82)).lineLimit(1)
                    }
                    Spacer()
                }
                .sileoCard(padding: 14, radius: 18)
                .padding(.bottom, 4)

                if filtered.isEmpty {
                    if model.isLoadingRepos {
                        HStack(spacing: 10) {
                            ProgressView().tint(SileoTheme.accent)
                            Text("Loading packages…")
                                .font(.system(size: 13))
                                .foregroundStyle(SileoTheme.secondaryText)
                        }
                        .sileoCard()
                    } else {
                        SileoEmptyState(icon: "shippingbox",
                                        title: "No Packages",
                                        message: "This source returned no packages.")
                            .sileoCard()
                    }
                } else {
                    SileoSectionTitle(title: "Packages", trailing: "\(filtered.count) available")
                    ForEach(filtered) { pkg in
                        NavigationLink {
                            PackageDetailView(package: pkg)
                        } label: {
                            PackageRow(pkg: pkg, installed: model.isInstalled(pkg))
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 14)
        }
        .navigationTitle(repo.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    model.refreshRepositories()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .foregroundStyle(SileoTheme.accent)
            }
        }
    }
}

struct AddSourceView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var url = ""
    @State private var subtitle = ""
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            ZStack {
                SileoBackground()
                ScrollView {
                    VStack(spacing: 14) {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Source Name").font(.caption.weight(.semibold)).foregroundStyle(SileoTheme.secondaryText)
                            TextField("e.g. Havoc", text: $name)
                                .textInputAutocapitalization(.words)
                                .autocorrectionDisabled()
                                .padding(13)
                                .background(SileoTheme.cardRaised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .foregroundStyle(.white)
                            Text("Repository URL").font(.caption.weight(.semibold)).foregroundStyle(SileoTheme.secondaryText)
                            TextField("https://example.com/", text: $url)
                                .keyboardType(.URL)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                                .padding(13)
                                .background(SileoTheme.cardRaised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .foregroundStyle(.white)
                            Text("Subtitle").font(.caption.weight(.semibold)).foregroundStyle(SileoTheme.secondaryText)
                            TextField("Optional description", text: $subtitle)
                                .padding(13)
                                .background(SileoTheme.cardRaised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                .foregroundStyle(.white)
                        }
                        .sileoCard(padding: 14, radius: 18)

                        if let errorText = errorText {
                            Text(errorText)
                                .font(.caption.monospaced())
                                .foregroundStyle(SileoTheme.red)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        Button {
                            if model.addSource(name: name, url: url, subtitle: subtitle) {
                                dismiss()
                            } else {
                                errorText = model.lastError
                            }
                        } label: {
                            Text("Add Source")
                                .font(.system(size: 16, weight: .bold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                                .background(LinearGradient(colors: [SileoTheme.accent, SileoTheme.accentBlue],
                                                           startPoint: .leading, endPoint: .trailing))
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(16)
                }
            }
            .navigationTitle("Add Source")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") { dismiss() }
                        .foregroundStyle(SileoTheme.accent)
                }
            }
        }
        .preferredColorScheme(.dark)
    }
}

// MARK: - Packages

struct SileoPackagesTab: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""
    @State private var installedOnly = false
    @State private var upgradesOnly = false
    @State private var selectedSection = "All"

    private var sections: [String] {
        let names = Set(model.packages.map { pkg in
            let s = pkg.section.trimmingCharacters(in: .whitespacesAndNewlines)
            return s.isEmpty ? "Tweaks" : s
        })
        return ["All"] + names.sorted()
    }

    var filtered: [TCDebPackage] {
        model.packages.filter { pkg in
            if installedOnly && !model.isInstalled(pkg) { return false }
            if upgradesOnly && !model.isUpgradeAvailable(pkg) { return false }
            if selectedSection != "All" {
                let section = pkg.section.trimmingCharacters(in: .whitespacesAndNewlines)
                if (section.isEmpty ? "Tweaks" : section) != selectedSection { return false }
            }
            if query.trimmingCharacters(in: .whitespaces).isEmpty { return true }
            return pkg.name.localizedCaseInsensitiveContains(query) ||
                pkg.packageID.localizedCaseInsensitiveContains(query) ||
                pkg.packageDescription.localizedCaseInsensitiveContains(query) ||
                pkg.repoName.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 11) {
                    HStack(spacing: 9) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(SileoTheme.tertiaryText)
                        TextField("Search packages", text: $query)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .foregroundStyle(.white)
                        if !query.isEmpty {
                            Button {
                                query = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(SileoTheme.tertiaryText)
                            }
                        }
                    }
                    .padding(.horizontal, 13)
                    .padding(.vertical, 11)
                    .background(SileoTheme.card, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 14).stroke(SileoTheme.stroke, lineWidth: 1))

                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            filterChip("All", active: !installedOnly && !upgradesOnly) {
                                installedOnly = false; upgradesOnly = false
                                selectedSection = "All"
                            }
                            filterChip("Installed", active: installedOnly) {
                                installedOnly = true; upgradesOnly = false
                            }
                            filterChip("Upgrades", active: upgradesOnly) {
                                upgradesOnly = true; installedOnly = false
                            }
                            ForEach(sections.filter { $0 != "All" }, id: \.self) { section in
                                filterChip(section, active: selectedSection == section) {
                                    selectedSection = (selectedSection == section) ? "All" : section
                                }
                            }
                            if model.isLoadingRepos {
                                ProgressView().tint(SileoTheme.accent).scaleEffect(0.8)
                            }
                        }
                    }

                    if filtered.isEmpty {
                        if model.isLoadingRepos && model.packages.isEmpty {
                            VStack(spacing: 12) {
                                ProgressView().tint(SileoTheme.accent)
                                Text("Loading repositories…")
                                    .font(.system(size: 13))
                                    .foregroundStyle(SileoTheme.secondaryText)
                            }
                            .sileoCard(padding: 26)
                        } else {
                            SileoEmptyState(icon: "shippingbox",
                                            title: installedOnly ? "Nothing Installed" : "No Packages",
                                            message: installedOnly
                                                ? "Packages you install appear here."
                                                : "Refresh sources or share a .deb file into Hvrizxn.")
                                .sileoCard()
                        }
                    } else {
                        SileoSectionTitle(title: upgradesOnly ? "Upgrades" : (installedOnly ? "Installed" : "Packages"),
                                          trailing: "\(filtered.count) result(s)")
                            .padding(.top, 4)
                        ForEach(filtered) { pkg in
                            NavigationLink {
                                PackageDetailView(package: pkg)
                            } label: {
                                PackageRow(pkg: pkg, installed: model.isInstalled(pkg))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 14)
            }
            .navigationTitle("Packages")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        model.refreshRepositories()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .foregroundStyle(SileoTheme.accent)
                }
            }
        }
    }

    private func filterChip(_ title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12, weight: .semibold))
                .padding(.horizontal, 13)
                .padding(.vertical, 7)
                .background(active ? SileoTheme.accent.opacity(0.26) : SileoTheme.card)
                .foregroundStyle(active ? SileoTheme.accent : SileoTheme.secondaryText)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(active ? SileoTheme.accent.opacity(0.45) : SileoTheme.stroke, lineWidth: 1))
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Queue

struct SileoQueueTab: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 11) {
                    if model.queue.isEmpty {
                        SileoEmptyState(icon: "arrow.down.circle",
                                        title: "Queue is Empty",
                                        message: "Packages you choose to install, upgrade or remove are staged here before confirmation.")
                            .sileoCard()
                    } else {
                        HStack {
                            SileoSectionTitle(title: "Queued Operations", trailing: "\(model.queue.count) item(s)")
                            Spacer()
                            if !model.isProcessingQueue {
                                Button("Clear") { model.clearQueue() }
                                    .font(.system(size: 12, weight: .semibold))
                                    .foregroundStyle(SileoTheme.red)
                            }
                        }
                        ForEach(model.queue) { entry in
                            QueueRow(entry: entry) { model.removeQueueEntry(entry.id) }
                        }
                        if !model.queueStatus.isEmpty {
                            HStack(spacing: 9) {
                                if model.isProcessingQueue {
                                    ProgressView().tint(SileoTheme.accent).scaleEffect(0.85)
                                }
                                Text(model.queueStatus)
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(SileoTheme.secondaryText)
                                Spacer()
                            }
                            .sileoCard(padding: 12)
                        }
                        if model.isProcessingQueue {
                            ProgressView().tint(SileoTheme.accent).padding(.vertical, 4)
                        } else {
                            Button {
                                model.confirmQueue()
                            } label: {
                                HStack(spacing: 8) {
                                    Image(systemName: "checkmark.circle.fill")
                                    Text("Confirm")
                                        .font(.system(size: 16, weight: .bold))
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                                .background(LinearGradient(colors: [SileoTheme.accent, SileoTheme.accentBlue],
                                                           startPoint: .leading, endPoint: .trailing))
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
                            }
                            .buttonStyle(.plain)
                            .padding(.top, 4)
                        }
                    }
                    if let error = model.lastError, !error.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(SileoTheme.red)
                            Text(error)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(SileoTheme.red.opacity(0.9))
                                .textSelection(.enabled)
                        }
                        .sileoCard(padding: 12)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 14)
            }
            .navigationTitle("Queue")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Respring") { model.respring() }
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(SileoTheme.accent)
                }
            }
        }
    }
}

struct QueueRow: View {
    let entry: QueueEntry
    let onRemove: () -> Void
    var body: some View {
        HStack(spacing: 13) {
            PackageIcon(pkg: entry.package, size: 46, corner: 12, font: 19)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(entry.package.name)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.white)
                    SileoPill(text: entry.action.title.uppercased(),
                              color: entry.action == .install ? SileoTheme.green : SileoTheme.red)
                }
                Text(entry.status)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(entry.failed ? SileoTheme.red : SileoTheme.secondaryText)
                    .lineLimit(2)
            }
            Spacer(minLength: 4)
            Button(action: onRemove) {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 19))
                    .foregroundStyle(SileoTheme.tertiaryText)
            }
            .buttonStyle(.plain)
        }
        .sileoCard(padding: 12, radius: 16)
    }
}

// MARK: - Settings / Tools

struct SileoSettingsTab: View {
    @EnvironmentObject var model: AppModel
    @State private var showImporter = false

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 12) {
                    SileoSectionTitle(title: "TweakCore")
                    VStack(spacing: 0) {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 8) {
                                Image(systemName: "bolt.fill")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(SileoTheme.accent)
                                Text("Execution Backend")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(.white)
                                if model.backendIndex != 2 {
                                    SileoPill(text: "EXPERIMENTAL", color: SileoTheme.accent)
                                }
                            }
                            Picker("Backend", selection: Binding(
                                get: { model.backendIndex },
                                set: { model.setBackendIndex($0) })) {
                                Text("AdvancedExec").tag(0)
                                Text("FastExec").tag(1)
                                Text("Terminus").tag(2)
                            }
                            .pickerStyle(.segmented)
                            .tint(SileoTheme.accent)
                            Text(model.backendIndex == 0
                                 ? "Attempts real uid=0 root credentials, real /var/jb link, sandbox escape and library-validation clearing."
                                 : model.backendIndex == 1
                                 ? "Unrestricted mobile process plus fake-root path shim and fast caches. Does not attempt real root."
                                 : "Classic Terminus timing and conservative install path.")
                                .font(.system(size: 10.5))
                                .foregroundStyle(SileoTheme.tertiaryText)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 10)
                        Divider().background(SileoTheme.stroke)
                        SettingsRow(icon: "cpu", title: "Kernel",
                                    value: model.isExploited ? "Terminus KRW ready" : "Not running",
                                    tint: model.isExploited ? SileoTheme.green : SileoTheme.red)
                        Divider().background(SileoTheme.stroke)
                        SettingsRow(icon: "shippingbox", title: "Profile",
                                    value: TCKernel.shared().profileIdentifier ?? "none")
                        Divider().background(SileoTheme.stroke)
                        SettingsRow(icon: "folder", title: "TweakCore Root",
                                    value: TCVirtualFS.shared().rootPath)
                        Divider().background(SileoTheme.stroke)
                        SettingsRow(icon: "pin", title: "Kernel Slide",
                                    value: String(format: "0x%llx", TCKernel.shared().kernelSlide))
                        Divider().background(SileoTheme.stroke)
                        SettingsRow(icon: "square.stack.3d.up", title: "Installed",
                                    value: "\(model.installed.count) package(s)")
                        Divider().background(SileoTheme.stroke)
                        HStack(spacing: 11) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(SileoTheme.red.opacity(model.safeMode ? 0.22 : 0.14))
                                    .frame(width: 29, height: 29)
                                Image(systemName: "exclamationmark.shield.fill")
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(SileoTheme.red)
                            }
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Safe Mode")
                                    .font(.system(size: 14, weight: .medium))
                                    .foregroundStyle(.white)
                                Text("Blocks all tweak injection until disabled")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(SileoTheme.tertiaryText)
                            }
                            Spacer()
                            Toggle("", isOn: Binding(
                                get: { model.safeMode },
                                set: { model.setSafeMode($0) }))
                                .labelsHidden()
                                .tint(SileoTheme.red)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 10)
                    }
                    .sileoCard(padding: 4, radius: 18)

                    HStack(spacing: 10) {
                        Button {
                            model.respring()
                        } label: {
                            Label("Respring", systemImage: "arrow.clockwise")
                                .font(.system(size: 13, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                                .background(SileoTheme.cardRaised)
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        Button {
                            model.refreshRepositories()
                        } label: {
                            Label("Refresh Sources", systemImage: "globe")
                                .font(.system(size: 13, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                                .background(SileoTheme.cardRaised)
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                        }
                        .buttonStyle(.plain)
                    }

                    SileoSectionTitle(title: "Self-Test")
                        .padding(.top, 4)
                    VStack(alignment: .leading, spacing: 10) {
                        Button {
                            model.runSelfTest()
                        } label: {
                            Label("Run Runner Self-Test", systemImage: "stethoscope")
                                .font(.system(size: 14, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                                .background(SileoTheme.accent.opacity(0.20))
                                .foregroundStyle(SileoTheme.accent)
                                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        if !model.diagnosticText.isEmpty {
                            Text(model.diagnosticText)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(SileoTheme.secondaryText)
                                .textSelection(.enabled)
                        }
                        Button {
                            model.refreshBackendDiagnostics()
                        } label: {
                            Label("Backend Diagnostics", systemImage: "waveform.path.ecg")
                                .font(.system(size: 13, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                                .background(SileoTheme.cardRaised)
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        Button {
                            model.refreshWatcherLogs()
                        } label: {
                            Label("Load Watcher Logs", systemImage: "doc.text.magnifyingglass")
                                .font(.system(size: 13, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                                .background(SileoTheme.cardRaised)
                                .foregroundStyle(.white)
                                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        if !model.watcherLogs.isEmpty {
                            ScrollView {
                                Text(model.watcherLogs)
                                    .font(.system(size: 10, design: .monospaced))
                                    .foregroundStyle(SileoTheme.secondaryText)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .textSelection(.enabled)
                            }
                            .frame(maxHeight: 180)
                            .padding(10)
                            .background(SileoTheme.cardRaised)
                            .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                        }
                    }
                    .sileoCard(padding: 14)

                    SileoSectionTitle(title: "Trust Converter")
                        .padding(.top, 4)
                    VStack(alignment: .leading, spacing: 11) {
                        Text("Converts a .dylib into a real ad-hoc signed arm64/arm64e Mach-O and verifies the SHA-256 CodeDirectory. Does not patch SPTM.")
                            .font(.system(size: 12))
                            .foregroundStyle(SileoTheme.secondaryText)
                        Button {
                            showImporter = true
                        } label: {
                            Label("Choose .dylib", systemImage: "signature")
                                .font(.system(size: 14, weight: .semibold))
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 12)
                                .background(SileoTheme.accent.opacity(0.20))
                                .foregroundStyle(SileoTheme.accent)
                                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                        }
                        .buttonStyle(.plain)
                        Text(model.toolStatus)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(SileoTheme.secondaryText)
                            .textSelection(.enabled)
                    }
                    .sileoCard(padding: 14)

                    SileoSectionTitle(title: "Translation Simulator")
                        .padding(.top, 4)
                    VStack(alignment: .leading, spacing: 9) {
                        Text("Dry-runs ar/tar/compression extraction, path translation, Mach-O dependency rewriting and code signing without changing live storage.")
                            .font(.system(size: 12))
                            .foregroundStyle(SileoTheme.secondaryText)
                        if let sim = model.simulationText {
                            Text(sim)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(SileoTheme.secondaryText)
                                .textSelection(.enabled)
                        } else {
                            Text("Open a .deb package and tap Simulate Translation.")
                                .font(.system(size: 11))
                                .foregroundStyle(SileoTheme.tertiaryText)
                        }
                    }
                    .sileoCard(padding: 14)

                    SileoSectionTitle(title: "Logs")
                        .padding(.top, 4)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 4) {
                            if model.logLines.isEmpty {
                                Text("No log entries yet.")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(SileoTheme.tertiaryText)
                            } else {
                                ForEach(Array(model.logLines.suffix(18).enumerated()), id: \.offset) { _, line in
                                    Text(line)
                                        .font(.system(size: 10, design: .monospaced))
                                        .foregroundStyle(SileoTheme.secondaryText)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                        }
                        .padding(12)
                    }
                    .frame(maxHeight: 190)
                    .background(SileoTheme.card)
                    .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 18).stroke(SileoTheme.stroke, lineWidth: 1))
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 14)
            }
            .navigationTitle("Settings")
            .fileImporter(isPresented: $showImporter,
                          allowedContentTypes: [.data],
                          allowsMultipleSelection: false) { result in
                if case .success(let urls) = result, let url = urls.first {
                    model.convertDylib(url)
                }
            }
        }
    }
}

struct SettingsRow: View {
    let icon: String
    let title: String
    let value: String
    var tint: Color = SileoTheme.accent

    var body: some View {
        HStack(spacing: 11) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(tint.opacity(0.18))
                    .frame(width: 29, height: 29)
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(tint)
            }
            Text(title)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(.white)
            Spacer(minLength: 8)
            Text(value)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(SileoTheme.secondaryText)
                .lineLimit(1)
                .truncationMode(.middle)
                .multilineTextAlignment(.trailing)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 10)
    }
}
