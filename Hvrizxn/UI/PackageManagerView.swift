import SwiftUI
import UniformTypeIdentifiers

extension TCDebPackage: Identifiable {
    public var id: String { packageID + "@" + version }
}

struct PackageManagerView: View {
    @EnvironmentObject var model: AppModel
    @State private var selectedTab = 0
    @State private var query = ""
    @State private var didLoad = false
    @State private var showImporter = false

    var filteredPackages: [TCDebPackage] {
        guard !query.isEmpty else { return model.packages }
        return model.packages.filter {
            $0.name.localizedCaseInsensitiveContains(query) ||
            $0.packageID.localizedCaseInsensitiveContains(query) ||
            $0.packageDescription.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        TabView(selection: $selectedTab) {
            NavigationStack {
                List {
                    if model.packages.isEmpty && model.isLoadingRepos {
                        HStack(spacing: 12) {
                            ProgressView()
                            Text("Loading repositories…").foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 8)
                    } else if filteredPackages.isEmpty {
                        ContentUnavailableView(
                            "No Packages",
                            systemImage: "shippingbox",
                            description: Text("Refresh sources or share a .deb file into Hvrizxn.")
                        )
                    } else {
                        ForEach(filteredPackages) { pkg in
                            Button {
                                model.selectedPackage = pkg
                            } label: {
                                PackageRow(pkg: pkg)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .listStyle(.insetGrouped)
                .navigationTitle("Packages")
                .searchable(text: $query, prompt: "Search tweaks")
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button {
                            model.refreshRepositories()
                        } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Respring") { model.respring() }
                            .font(.footnote.weight(.semibold))
                    }
                }
            }
            .tabItem { Label("Packages", systemImage: "square.grid.2x2.fill") }
            .tag(0)

            NavigationStack {
                List {
                    Section("Preinstalled Sources") {
                        ForEach(model.repos) { repo in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(repo.name).font(.headline)
                                Text(repo.subtitle).font(.caption).foregroundStyle(.secondary)
                                Text(repo.url).font(.caption2.monospaced()).foregroundStyle(.blue.opacity(0.85))
                            }
                            .padding(.vertical, 3)
                        }
                    }
                    Section("TweakCore") {
                        LabeledContent("Root", value: TCVirtualFS.shared().rootPath)
                        LabeledContent("Rootless prefix", value: "/var/jb → rootfs/var/jb")
                        LabeledContent("Bulk session", value: TCKernel.shared().isReady ? "live" : "not running")
                    }
                }
                .navigationTitle("Sources")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Refresh") { model.refreshRepositories() }
                    }
                }
            }
            .tabItem { Label("Sources", systemImage: "globe") }
            .tag(1)

            NavigationStack {
                List {
                    if model.installed.isEmpty {
                        ContentUnavailableView("Nothing Installed",
                            systemImage: "tray",
                            description: Text("Packages you install appear here."))
                    } else {
                        ForEach(model.installed) { pkg in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(pkg.name).font(.headline)
                                    Spacer()
                                    Text(pkg.version).font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                                Text(pkg.packageID).font(.caption.monospaced()).foregroundStyle(.secondary)
                                if !pkg.tweakPaths.isEmpty {
                                    Text("\(pkg.tweakPaths.count) injected dylib(s)")
                                        .font(.caption2).foregroundStyle(.blue.opacity(0.85))
                                }
                            }
                            .contextMenu {
                                Button(role: .destructive) {
                                    model.uninstall(pkg)
                                } label: {
                                    Label("Uninstall", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
                .navigationTitle("Installed")
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Respring") { model.respring() }
                            .font(.footnote.weight(.semibold))
                    }
                }
            }
            .tabItem { Label("Installed", systemImage: "checkmark.circle.fill") }
            .tag(2)

            NavigationStack {
                List {
                    Section("Trust Converter") {
                        Text("Converts a .dylib into a real ad-hoc signed arm64/arm64e Mach-O: rebuilds the LC_CODE_SIGNATURE superblob and SHA-256 CodeDirectory. This does not patch SPTM; it only makes the library structurally signed.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button {
                            showImporter = true
                        } label: {
                            Label("Choose .dylib to convert", systemImage: "signature")
                        }
                        Text(model.toolStatus)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Section("Translate & Simulate") {
                        Text("Share a .deb into Hvrizxn or install from Packages. The translator supports ar/deb with tar, gzip, xz, zstd, bzip2, lz4, lzma payloads, transactional staging, rollback, path translation, Mach-O signing, preference bundles and RemoteCall JS import.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .navigationTitle("Tools")
                .fileImporter(isPresented: $showImporter,
                              allowedContentTypes: [.data],
                              allowsMultipleSelection: false) { result in
                    if case .success(let urls) = result, let url = urls.first {
                        model.convertDylib(url)
                    }
                }
            }
            .tabItem { Label("Tools", systemImage: "wrench.and.screwdriver.fill") }
            .tag(3)
        }
        .tint(Color(red: 0.53, green: 0.36, blue: 1.0))
        .sheet(item: $model.selectedPackage) { pkg in
            DebDetailView(package: pkg)
                .environmentObject(model)
        }
        .onAppear {
            model.refreshInstalled()
            if !model.packages.isEmpty || didLoad { return }
            didLoad = true
            model.refreshRepositories()
        }
    }
}

struct PackageRow: View {
    let pkg: TCDebPackage
    var body: some View {
        HStack(spacing: 12) {
            PackageIcon(pkg: pkg, size: 44, corner: 12, font: 18)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(pkg.name).font(.subheadline.weight(.semibold)).foregroundStyle(.primary)
                    Spacer()
                    Text(pkg.version).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                Text(pkg.packageDescription.isEmpty ? pkg.packageID : pkg.packageDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                Text(pkg.repoName.isEmpty ? "Local .deb" : pkg.repoName)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.blue.opacity(0.85))
            }
        }
        .padding(.vertical, 4)
    }
}


struct PackageIcon: View {
    let pkg: TCDebPackage
    var size: CGFloat = 44
    var corner: CGFloat = 12
    var font: CGFloat = 18

    var symbolName: String {
        if !pkg.iconSymbol.isEmpty { return pkg.iconSymbol }
        let hay = (pkg.name + " " + pkg.packageID + " " + pkg.section).lowercased()
        if hay.contains("anim") { return "hare.fill" }
        if hay.contains("fly") { return "airplane" }
        if hay.contains("label") { return "tag.slash.fill" }
        if hay.contains("dot") || hay.contains("badge") { return "circle.dashed" }
        if hay.contains("pill") || hay.contains("status") { return "capsule.fill" }
        return "puzzlepiece.extension.fill"
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: corner, style: .continuous)
                .fill(LinearGradient(colors: [
                    Color(red: 0.48, green: 0.30, blue: 1.0).opacity(0.92),
                    Color(red: 0.20, green: 0.68, blue: 1.0).opacity(0.92)
                ], startPoint: .topLeading, endPoint: .bottomTrailing))
            if !pkg.iconURL.isEmpty, let url = URL(string: pkg.iconURL) {
                AsyncImage(url: url) { phase in
                    switch phase {
                    case .success(let image):
                        image.resizable().scaledToFill()
                    case .failure(_):
                        Image(systemName: symbolName).font(.system(size: font, weight: .semibold)).foregroundStyle(.white)
                    case .empty:
                        ProgressView().tint(.white).scaleEffect(0.7)
                    @unknown default:
                        EmptyView()
                    }
                }
            } else {
                Image(systemName: symbolName)
                    .font(.system(size: font, weight: .semibold))
                    .foregroundStyle(.white)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: corner, style: .continuous))
    }
}
