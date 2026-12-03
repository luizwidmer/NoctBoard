import StoreKit
import SwiftUI

private enum AppSupportLinks {
    static func reviewURL(appID: UInt64) -> URL? {
        guard appID > 0 else { return nil }
        return URL(string: "https://apps.apple.com/app/id\(appID)?action=write-review")
    }

    static func informationURL(forKey key: String) -> URL? {
        guard let value = Bundle.main.object(forInfoDictionaryKey: key) as? String,
              let url = URL(string: value), url.scheme == "https",
              let host = url.host, !host.isEmpty else { return nil }
        return url
    }

    static func reviewURL() async -> URL? {
        if let text = Bundle.main.object(forInfoDictionaryKey: "AppSupportAppleID") as? String,
           let id = UInt64(text), let url = reviewURL(appID: id) { return url }
        // Xcode can create the listing on the first upload. The production
        // receipt supplies that listing's ID without a hard-coded placeholder.
        guard let result = try? await AppTransaction.shared,
              case .verified(let app) = result,
              app.bundleID == Bundle.main.bundleIdentifier,
              let id = app.appID else { return nil }
        return reviewURL(appID: id)
    }
}

/// User-initiated feedback and support links for Settings.
public struct AppSupportCard: View {
    @Environment(\.openURL) private var openURL
    @State private var reviewMessage: String?
    @State private var openingReview = false

    public init() {}

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Support & feedback", systemImage: "heart")
                .font(.headline)
            reviewButton
            if let reviewMessage {
                Text(reviewMessage).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack(spacing: 18) {
                if let url = AppSupportLinks.informationURL(forKey: "AppSupportURL") {
                    Link("Contact Support", destination: url)
                        .accessibilityIdentifier("app.support.contact")
                }
                if let url = AppSupportLinks.informationURL(forKey: "AppSupportPrivacyPolicyURL") {
                    Link("Privacy Policy", destination: url)
                        .accessibilityIdentifier("app.support.privacy")
                }
            }
            .font(.caption)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(18)
        .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    private var reviewButton: some View {
        Button {
            guard !openingReview else { return }
            openingReview = true
            reviewMessage = nil
            Task {
                defer { openingReview = false }
                if let url = await AppSupportLinks.reviewURL() {
                    openURL(url) { accepted in
                        if !accepted { reviewMessage = "The App Store could not be opened. Please try again." }
                    }
                } else {
                    reviewMessage = "App Store reviews become available after the app is published. In TestFlight, you can use Send Beta Feedback."
                }
            }
        } label: {
            Label("Write an App Store Review", systemImage: "star.bubble")
        }
        .disabled(openingReview)
        .accessibilityIdentifier("app.support.review")
    }
}
