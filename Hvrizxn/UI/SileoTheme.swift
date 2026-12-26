import SwiftUI

enum SileoTheme {
    static let background = Color(red: 0.055, green: 0.043, blue: 0.095)
    static let backgroundTop = Color(red: 0.085, green: 0.065, blue: 0.145)
    static let card = Color(red: 0.125, green: 0.102, blue: 0.195)
    static let cardRaised = Color(red: 0.155, green: 0.125, blue: 0.235)
    static let stroke = Color.white.opacity(0.075)
    static let accent = Color(red: 0.57, green: 0.37, blue: 1.0)
    static let accentBlue = Color(red: 0.30, green: 0.62, blue: 1.0)
    static let green = Color(red: 0.28, green: 0.82, blue: 0.52)
    static let red = Color(red: 1.0, green: 0.32, blue: 0.38)
    static let secondaryText = Color.white.opacity(0.60)
    static let tertiaryText = Color.white.opacity(0.38)
}

extension View {
    func sileoCard(padding: CGFloat = 14, radius: CGFloat = 18) -> some View {
        self
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(SileoTheme.card)
            .clipShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .stroke(SileoTheme.stroke, lineWidth: 1)
            )
    }
}

struct SileoBackground: View {
    var body: some View {
        ZStack {
            SileoTheme.background.ignoresSafeArea()
            RadialGradient(colors: [
                SileoTheme.accent.opacity(0.16),
                SileoTheme.accentBlue.opacity(0.05),
                Color.clear
            ], center: .topLeading, startRadius: 10, endRadius: 460)
            .ignoresSafeArea()
        }
    }
}

struct SileoSectionTitle: View {
    let title: String
    var trailing: String? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title.uppercased())
                .font(.system(size: 11, weight: .bold))
                .tracking(1.1)
                .foregroundStyle(SileoTheme.tertiaryText)
            Spacer()
            if let trailing = trailing {
                Text(trailing)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(SileoTheme.tertiaryText)
            }
        }
        .padding(.horizontal, 4)
    }
}

struct SileoPill: View {
    let text: String
    var color: Color = SileoTheme.accent
    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .bold))
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color.opacity(0.20))
            .foregroundStyle(color)
            .clipShape(Capsule())
            .overlay(Capsule().stroke(color.opacity(0.30), lineWidth: 1))
    }
}

struct PackageIcon: View {
    let pkg: TCDebPackage
    var size: CGFloat = 46
    var corner: CGFloat = 13
    var font: CGFloat = 19

    private var palette: [Color] {
        let seed = abs(pkg.packageID.hashValue)
        let palettes: [[Color]] = [
            [Color(red: 0.57, green: 0.37, blue: 1.0), Color(red: 0.30, green: 0.62, blue: 1.0)],
            [Color(red: 0.93, green: 0.35, blue: 0.62), Color(red: 0.57, green: 0.37, blue: 1.0)],
            [Color(red: 0.15, green: 0.72, blue: 0.68), Color(red: 0.24, green: 0.50, blue: 0.95)],
            [Color(red: 0.98, green: 0.55, blue: 0.24), Color(red: 0.93, green: 0.27, blue: 0.38)],
            [Color(red: 0.45, green: 0.78, blue: 0.30), Color(red: 0.14, green: 0.60, blue: 0.55)],
        ]
        return palettes[seed % palettes.count]
    }

    var symbolName: String {
        if !pkg.iconSymbol.isEmpty { return pkg.iconSymbol }
        let hay = (pkg.name + " " + pkg.packageID + " " + pkg.section).lowercased()
        if hay.contains("anim") { return "hare.fill" }
        if hay.contains("fly") { return "airplane" }
        if hay.contains("label") { return "tag.slash.fill" }
        if hay.contains("dot") || hay.contains("badge") { return "circle.dashed" }
        if hay.contains("pill") || hay.contains("status") { return "capsule.fill" }
        if hay.contains("theme") || hay.contains("icon") { return "paintbrush.fill" }
        return "shippingbox.fill"
    }

    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: corner, style: .continuous)
                .fill(LinearGradient(colors: palette,
                                     startPoint: .topLeading,
                                     endPoint: .bottomTrailing))
            if !pkg.iconURL.isEmpty, let url = URL(string: pkg.iconURL) {
                AsyncImage(url: url) { phase in
                    switch phase {
                    case .success(let image):
                        image.resizable().scaledToFill()
                    case .failure:
                        fallbackGlyph
                    case .empty:
                        ProgressView().tint(.white).scaleEffect(0.72)
                    @unknown default:
                        fallbackGlyph
                    }
                }
            } else {
                fallbackGlyph
            }
            RoundedRectangle(cornerRadius: corner, style: .continuous)
                .fill(LinearGradient(colors: [Color.white.opacity(0.18), Color.clear],
                                     startPoint: .top, endPoint: .center))
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: corner, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: corner, style: .continuous)
                .stroke(Color.white.opacity(0.12), lineWidth: 0.8)
        )
    }

    private var fallbackGlyph: some View {
        Image(systemName: symbolName)
            .font(.system(size: font, weight: .semibold))
            .foregroundStyle(.white)
            .shadow(color: .black.opacity(0.25), radius: 3, y: 1)
    }
}

struct PackageRow: View {
    let pkg: TCDebPackage
    var installed: Bool = false
    var body: some View {
        HStack(alignment: .top, spacing: 13) {
            PackageIcon(pkg: pkg, size: 48, corner: 13, font: 20)
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(pkg.name)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    Text(pkg.version.isEmpty ? "—" : pkg.version)
                        .font(.system(size: 10, weight: .medium, design: .monospaced))
                        .foregroundStyle(SileoTheme.tertiaryText)
                }
                Text(pkg.packageDescription.isEmpty ? pkg.packageID : pkg.packageDescription)
                    .font(.system(size: 12.5))
                    .foregroundStyle(SileoTheme.secondaryText)
                    .lineLimit(2)
                    .multilineTextAlignment(.leading)
                HStack(spacing: 6) {
                    Text(pkg.repoName.isEmpty ? "Local .deb" : pkg.repoName)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(SileoTheme.accent.opacity(0.92))
                    if installed {
                        SileoPill(text: "INSTALLED", color: SileoTheme.green)
                    }
                }
            }
            if !installed {
                Image(systemName: "chevron.right")
                    .font(.system(size: 11, weight: .bold))
                    .foregroundStyle(SileoTheme.tertiaryText)
                    .padding(.top, 8)
            }
        }
        .contentShape(Rectangle())
        .sileoCard(padding: 13, radius: 17)
    }
}

struct SileoEmptyState: View {
    let icon: String
    let title: String
    let message: String
    var body: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle().fill(SileoTheme.accent.opacity(0.14)).frame(width: 86, height: 86)
                Image(systemName: icon)
                    .font(.system(size: 34, weight: .semibold))
                    .foregroundStyle(SileoTheme.accent)
            }
            Text(title).font(.system(size: 19, weight: .bold)).foregroundStyle(.white)
            Text(message)
                .font(.system(size: 13))
                .foregroundStyle(SileoTheme.secondaryText)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 54)
    }
}
