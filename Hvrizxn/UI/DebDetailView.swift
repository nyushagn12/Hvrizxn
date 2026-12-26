import SwiftUI

struct DebDetailView: View {
    @EnvironmentObject var model: AppModel
    let package: TCDebPackage
    @State private var showSimulation = false

    private var isInstalled: Bool {
        model.installed.contains {
            $0.packageID == package.packageID && $0.version == package.version
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    HStack(spacing: 14) {
                        PackageIcon(pkg: package, size: 74, corner: 18, font: 30)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(package.name)
                                .font(.title2.weight(.bold))
                            Text("\(package.packageID) · \(package.version)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            HStack(spacing: 6) {
                                if package.nativeTweakCore {
                                    Text("Native TweakCore")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 8).padding(.vertical, 3)
                                        .background(Color.blue.opacity(0.22))
                                        .clipShape(Capsule())
                                } else {
                                    Text("Rootless deb · translated")
                                        .font(.caption2.weight(.bold))
                                        .padding(.horizontal, 8).padding(.vertical, 3)
                                        .background(Color.purple.opacity(0.22))
                                        .clipShape(Capsule())
                                }
                            }
                        }
                    }

                    if !package.packageDescription.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Description").font(.headline)
                            Text(package.packageDescription)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.white.opacity(0.05))
                        .clipShape(RoundedRectangle(cornerRadius: 16))
                    }

                    VStack(spacing: 10) {
                        MetadataRow(label: "Architecture", value: package.architecture.isEmpty ? "all" : package.architecture)
                        MetadataRow(label: "Section", value: package.section.isEmpty ? "Tweaks" : package.section)
                        if !package.repoName.isEmpty {
                            MetadataRow(label: "Source", value: package.repoName)
                        }
                        if !package.maintainer.isEmpty {
                            MetadataRow(label: "Maintainer", value: package.maintainer)
                        }
                        if !package.depends.isEmpty {
                            MetadataRow(label: "Depends", value: package.depends)
                        }
                        if !package.homepage.isEmpty {
                            MetadataRow(label: "Homepage", value: package.homepage)
                        }
                        MetadataRow(label: "Storage", value: "/var/mobile/TweakCore/rootfs/var/jb")
                    }
                    .padding(14)
                    .background(Color.white.opacity(0.05))
                    .clipShape(RoundedRectangle(cornerRadius: 16))

                    if let local = package.localPath, !local.isEmpty {
                        Button {
                            model.simulate(package)
                            showSimulation = true
                        } label: {
                            Label("Simulate Translation (dry run)", systemImage: "checklist")
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 10)
                        }
                        .buttonStyle(.bordered)
                    }

                    if model.isInstalling {
                        HStack(spacing: 10) {
                            ProgressView()
                            Text("Translating, signing and installing through TweakCore…")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                    } else if isInstalled {
                        VStack(spacing: 10) {
                            Label("Installed", systemImage: "checkmark.circle.fill")
                                .font(.headline)
                                .foregroundStyle(.green)
                            Button {
                                model.respring()
                            } label: {
                                Label("Respring SpringBoard", systemImage: "arrow.clockwise")
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 12)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    } else {
                        Button {
                            model.install(package)
                        } label: {
                            Label("Install Package", systemImage: "arrow.down.circle.fill")
                                .font(.headline)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color(red: 0.48, green: 0.30, blue: 1.0))
                        .disabled(model.isInstalling)
                    }

                    if let error = model.lastError, !error.isEmpty {
                        Text(error)
                            .font(.caption.monospaced())
                            .foregroundStyle(.red)
                            .textSelection(.enabled)
                    }
                }
                .padding(18)
            }
            .navigationTitle("Package Details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { model.selectedPackage = nil }
                }
            }
            .sheet(isPresented: $showSimulation) {
                NavigationStack {
                    ScrollView {
                        Text(model.simulationText ?? "No simulation result")
                            .font(.caption.monospaced())
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(16)
                            .textSelection(.enabled)
                    }
                    .navigationTitle("Translation Plan")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Done") { showSimulation = false }
                        }
                    }
                }
            }
        }
    }
}

struct MetadataRow: View {
    let label: String
    let value: String
    var body: some View {
        HStack(alignment: .top) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Spacer()
            Text(value).font(.caption.monospaced()).multilineTextAlignment(.trailing)
        }
    }
}
