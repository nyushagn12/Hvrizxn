import SwiftUI

struct DebDetailView: View {
    @EnvironmentObject var model: AppModel
    let package: TCDebPackage

    var body: some View {
        NavigationStack {
            PackageDetailView(package: package, showDone: true)
                .environmentObject(model)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Done") { model.selectedPackage = nil }
                            .foregroundStyle(SileoTheme.accent)
                    }
                }
        }
        .preferredColorScheme(.dark)
    }
}

struct PackageDetailView: View {
    @EnvironmentObject var model: AppModel
    let package: TCDebPackage
    var showDone: Bool = false
    @State private var showSimulation = false

    private var installed: Bool { model.isInstalled(package) }
    private var upgradeAvailable: Bool { model.isUpgradeAvailable(package) }
    private var installedVersion: String? { model.installedPackage(for: package)?.version }
    private var queuedEntry: QueueEntry? {
        model.queue.first { $0.package.packageID == package.packageID }
    }

    var body: some View {
        ZStack {
            SileoBackground()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    headerCard
                    descriptionCard
                    infoCard
                    actionsCard
                    if let error = model.lastError, !error.isEmpty {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(SileoTheme.red)
                            Text(error)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(SileoTheme.red.opacity(0.92))
                                .textSelection(.enabled)
                        }
                        .sileoCard(padding: 13)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 26)
            }
        }
        .navigationTitle(package.name)
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showSimulation) {
            NavigationStack {
                ZStack {
                    SileoBackground()
                    ScrollView {
                        Text(model.simulationText ?? "No simulation result")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(SileoTheme.secondaryText)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                            .textSelection(.enabled)
                    }
                }
                .navigationTitle("Translation Plan")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button("Done") { showSimulation = false }
                            .foregroundStyle(SileoTheme.accent)
                    }
                }
            }
            .preferredColorScheme(.dark)
        }
    }

    private var headerCard: some View {
        HStack(alignment: .top, spacing: 15) {
            PackageIcon(pkg: package, size: 80, corner: 20, font: 32)
            VStack(alignment: .leading, spacing: 6) {
                Text(package.name)
                    .font(.system(size: 21, weight: .bold))
                    .foregroundStyle(.white)
                Text(package.packageID)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(SileoTheme.secondaryText)
                HStack(spacing: 6) {
                    SileoPill(text: package.version.isEmpty ? "1.0" : package.version,
                              color: SileoTheme.accent)
                    if package.nativeTweakCore {
                        SileoPill(text: "NATIVE", color: SileoTheme.green)
                    } else {
                        SileoPill(text: "ROOTLESS → TweakCore", color: SileoTheme.accentBlue)
                    }
                }
                if installed {
                    HStack(spacing: 4) {
                        Image(systemName: upgradeAvailable ? "arrow.up.circle.fill" : "checkmark.circle.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(upgradeAvailable ? SileoTheme.accent : SileoTheme.green)
                        Text(upgradeAvailable
                             ? "Installed \(installedVersion ?? "?") · update available"
                             : "Installed")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(upgradeAvailable ? SileoTheme.accent : SileoTheme.green)
                    }
                }
            }
            Spacer(minLength: 0)
        }
        .sileoCard(padding: 15, radius: 20)
    }

    private var descriptionCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            SileoSectionTitle(title: "Description")
            Text(package.packageDescription.isEmpty ? "No description provided." : package.packageDescription)
                .font(.system(size: 13.5))
                .foregroundStyle(SileoTheme.secondaryText)
                .fixedSize(horizontal: false, vertical: true)
            let missing = model.missingDependencies(for: package)
            if !missing.isEmpty {
                HStack(alignment: .top, spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(SileoTheme.red)
                    Text("Unresolved dependencies: " + missing.joined(separator: ", "))
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(SileoTheme.red.opacity(0.9))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.top, 2)
            }
        }
        .sileoCard(padding: 14, radius: 18)
    }

    private var infoCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            SileoSectionTitle(title: "Information")
            VStack(spacing: 0) {
                MetadataRow(label: "Version", value: package.version.isEmpty ? "—" : package.version)
                Divider().background(SileoTheme.stroke)
                MetadataRow(label: "Architecture", value: package.architecture.isEmpty ? "all" : package.architecture)
                Divider().background(SileoTheme.stroke)
                MetadataRow(label: "Section", value: package.section.isEmpty ? "Tweaks" : package.section)
                if !package.repoName.isEmpty {
                    Divider().background(SileoTheme.stroke)
                    MetadataRow(label: "Source", value: package.repoName)
                }
                if !package.maintainer.isEmpty {
                    Divider().background(SileoTheme.stroke)
                    MetadataRow(label: "Maintainer", value: package.maintainer)
                }
                if !package.depends.isEmpty {
                    Divider().background(SileoTheme.stroke)
                    MetadataRow(label: "Depends", value: package.depends)
                }
                if !package.homepage.isEmpty {
                    Divider().background(SileoTheme.stroke)
                    MetadataRow(label: "Homepage", value: package.homepage)
                }
                Divider().background(SileoTheme.stroke)
                MetadataRow(label: "Storage", value: "/var/jb → rootfs/var/jb")
            }
            .padding(.horizontal, 2)
        }
        .sileoCard(padding: 14, radius: 18)
    }

    private var actionsCard: some View {
        VStack(spacing: 10) {
            if model.isInstalling || model.isProcessingQueue {
                HStack(spacing: 9) {
                    ProgressView().tint(SileoTheme.accent)
                    Text(model.isProcessingQueue ? "Processing queue…" : "Translating & installing…")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(SileoTheme.secondaryText)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
                .sileoCard(padding: 10, radius: 14)
            }

            if installed && upgradeAvailable {
                if let entry = queuedEntry, entry.action == .install {
                    actionButton(title: entry.failed ? "Retry Upgrade in Queue" : "Upgrade Queued",
                                 icon: entry.failed ? "arrow.clockwise" : "clock.fill",
                                 colors: [SileoTheme.accent.opacity(0.7), SileoTheme.accentBlue.opacity(0.7)],
                                 disabled: !entry.failed) {
                        model.enqueueInstall(package)
                    }
                } else {
                    actionButton(title: "Upgrade to \(package.version)",
                                 icon: "arrow.up.circle.fill",
                                 colors: [SileoTheme.accent, SileoTheme.accentBlue],
                                 disabled: false) {
                        model.enqueueInstall(package)
                    }
                    actionButton(title: "Uninstall", icon: "trash.fill",
                                 colors: [SileoTheme.red, Color(red: 0.78, green: 0.16, blue: 0.28)],
                                 disabled: false) {
                        model.enqueueUninstall(package)
                    }
                }
            } else if installed {
                if let entry = queuedEntry, entry.action == .uninstall {
                    actionButton(title: "Queued for Uninstall", icon: "clock.fill",
                                 colors: [Color.gray.opacity(0.65), Color.gray.opacity(0.45)],
                                 disabled: true) {}
                } else {
                    actionButton(title: "Uninstall", icon: "trash.fill",
                                 colors: [SileoTheme.red, Color(red: 0.78, green: 0.16, blue: 0.28)],
                                 disabled: false) {
                        model.enqueueUninstall(package)
                    }
                }
            } else if let entry = queuedEntry, entry.action == .install {
                actionButton(title: entry.failed ? "Retry in Queue" : "Queued",
                             icon: entry.failed ? "arrow.clockwise" : "clock.fill",
                             colors: [SileoTheme.accent.opacity(0.7), SileoTheme.accentBlue.opacity(0.7)],
                             disabled: !entry.failed) {
                    model.enqueueInstall(package)
                }
            } else {
                actionButton(title: "Install", icon: "arrow.down.circle.fill",
                             colors: [SileoTheme.accent, SileoTheme.accentBlue],
                             disabled: false) {
                    model.enqueueInstall(package)
                }
            }

            if let local = package.localPath, !local.isEmpty {
                Button {
                    model.simulate(package)
                    showSimulation = true
                } label: {
                    Label("Simulate Translation", systemImage: "checklist")
                        .font(.system(size: 13, weight: .semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(SileoTheme.card)
                        .foregroundStyle(SileoTheme.accent)
                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 13).stroke(SileoTheme.stroke, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
            if installed {
                Button {
                    model.respring()
                } label: {
                    Label("Respring SpringBoard", systemImage: "arrow.clockwise")
                        .font(.system(size: 13, weight: .semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(SileoTheme.card)
                        .foregroundStyle(.white)
                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: 13).stroke(SileoTheme.stroke, lineWidth: 1))
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func actionButton(title: String, icon: String, colors: [Color],
                              disabled: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: icon)
                Text(title)
                    .font(.system(size: 16, weight: .bold))
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 14)
            .background(LinearGradient(colors: colors, startPoint: .leading, endPoint: .trailing))
            .foregroundStyle(.white)
            .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
            .shadow(color: (colors.first ?? .clear).opacity(disabled ? 0 : 0.28), radius: 12, y: 5)
        }
        .buttonStyle(.plain)
        .disabled(disabled || model.isProcessingQueue)
        .opacity(disabled ? 0.78 : 1)
    }
}

struct MetadataRow: View {
    let label: String
    let value: String
    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Text(label)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(SileoTheme.tertiaryText)
            Spacer(minLength: 8)
            Text(value)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(SileoTheme.secondaryText)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .padding(.vertical, 8)
    }
}
