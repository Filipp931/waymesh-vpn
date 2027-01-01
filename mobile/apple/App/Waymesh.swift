import SwiftUI
import UniformTypeIdentifiers
import NetworkExtension

@main
struct Waymesh: App {
    var body: some Scene {
        #if os(macOS)
        Window("Waymesh", id: "main") {
            Dashboard().frame(minWidth: 430, minHeight: 560)
        }
        .defaultSize(width: 490, height: 740)
        #else
        WindowGroup { Dashboard() }
        #endif
    }
}

private struct Dashboard: View {
    @StateObject private var vpn = VPNClient()
    @Environment(\.scenePhase) private var phase
    @AppStorage("language") private var language = "auto"
    @AppStorage("appearance") private var appearance = "auto"
    @State private var choosing = false
    @State private var confirming = false
    @State private var forgetting = false

    private func tr(_ en: String, _ ru: String) -> String {
        let systemRU = Locale.preferredLanguages.first?.hasPrefix("ru") == true
        return language == "ru" || (language == "auto" && systemRU) ? ru : en
    }

    private var state: String {
        switch vpn.status {
        case .connected: return tr("Connected", "Подключено")
        case .connecting: return tr("Connecting…", "Подключение…")
        case .reasserting: return tr("Reconnecting…", "Переподключение…")
        case .disconnecting: return tr("Disconnecting…", "Отключение…")
        default: return tr("Disconnected", "Отключено")
        }
    }

    private var problem: String {
        switch vpn.problem {
        case .invalidProfile:
            return tr("Choose a valid .waymesh file from your administrator.",
                      "Выберите корректный файл .waymesh от администратора.")
        case .keychain:
            return tr("Unlock your device and check Keychain access.",
                      "Разблокируйте устройство и проверьте доступ к связке ключей.")
        case .relay, .bridge:
            return tr("The tunnel closed. Check the relay, network and profile.",
                      "Туннель закрыт. Проверьте сервер, сеть и профиль.")
        default:
            return tr("Check VPN permissions in system settings and retry.",
                      "Проверьте разрешения VPN в настройках системы и повторите попытку.")
        }
    }

    private var stop: Bool { vpn.active || vpn.automatic }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack {
                    Label("Waymesh", systemImage: "network")
                        .font(.title2.bold())
                    Spacer()
                    if vpn.busy { ProgressView().controlSize(.small) }
                }
                connection
                profile
                preferences
            }
            .padding(22)
            .frame(maxWidth: 540)
            .frame(maxWidth: .infinity)
        }
        .preferredColorScheme(appearance == "dark" ? .dark : appearance == "light" ? .light : nil)
        .task { await vpn.reload() }
        .onChange(of: phase) { _, value in
            if value == .active { Task { await vpn.reload() } }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
            vpn.statusChanged()
        }
        .fileImporter(isPresented: $choosing,
                      allowedContentTypes: [UTType(filenameExtension: "waymesh") ?? .data]) { result in
            switch result {
            case .success(let url): Task { await vpn.importProfile(url) }
            case .failure(let error):
                if (error as NSError).code != NSUserCancelledError { vpn.problem = .invalidProfile }
            }
        }
        .alert(tr("Allow Waymesh VPN?", "Разрешить VPN Waymesh?"), isPresented: $confirming) {
            Button(tr("Connect", "Подключить")) { Task { await vpn.connect() } }
            Button(tr("Cancel", "Отмена"), role: .cancel) {}
        } message: {
            Text(tr("Waymesh requests VPN routes for IPv4 and DNS. All traffic to the relay’s IP address bypasses the VPN on every port. Captured IPv6 is dropped. Local network access may stop working.",
                    "Waymesh запросит маршруты VPN для IPv4 и DNS. Весь трафик на IP-адрес сервера по любому порту пойдёт в обход VPN. Туннель отбрасывает пакеты IPv6. Локальная сеть может стать недоступна."))
        }
        .alert(tr("Remove profile and VPN settings?", "Удалить профиль и настройки VPN?"),
               isPresented: $forgetting) {
            Button(tr("Remove", "Удалить"), role: .destructive) { Task { await vpn.forget() } }
            Button(tr("Cancel", "Отмена"), role: .cancel) {}
        }
        .alert(tr("Waymesh needs attention", "Проверьте Waymesh"),
               isPresented: Binding(get: { vpn.problem != nil }, set: { if !$0 { vpn.problem = nil } })) {
            Button("OK") { vpn.problem = nil }
        } message: { Text(problem) }
    }

    private var connection: some View {
        VStack(spacing: 16) {
            Image(systemName: vpn.status == .connected ? "checkmark.shield.fill" : "shield")
                .font(.system(size: 48, weight: .light))
                .foregroundStyle(vpn.status == .connected ? Color.mint : Color.white)
                .accessibilityHidden(true)
            Text(state).font(.title2.bold())
            Text(vpn.endpoint?.address ?? tr("Import a profile to begin", "Для начала импортируйте профиль"))
                .font(.callout.monospacedDigit()).opacity(0.85)
                .privacySensitive()
            if let endpoint = vpn.endpoint {
                Text(tr("Channel", "Канал") + " · " + endpoint.method.label)
                    .font(.callout).opacity(0.85)
            }
            Button {
                if stop { Task { await vpn.disconnect() } }
                else if vpn.endpoint == nil { choosing = true }
                else { confirming = true }
            } label: {
                Label(stop ? tr("Disconnect", "Отключить") :
                        vpn.endpoint == nil ? tr("Import profile", "Импорт профиля") : tr("Connect", "Подключить"),
                      systemImage: !stop && vpn.endpoint == nil ? "folder" : "power")
                    .font(.headline)
                    .padding(.vertical, 12)
                    .frame(maxWidth: .infinity)
                    .background(Color.mint, in: RoundedRectangle(cornerRadius: 13))
                    .foregroundStyle(.black)
            }
            .buttonStyle(.plain)
            .disabled(vpn.busy || vpn.status == .disconnecting)
        }
        .padding(24)
        .foregroundStyle(.white)
        .background(LinearGradient(colors: [Color(red: 0.06, green: 0.15, blue: 0.28),
                                             Color(red: 0.05, green: 0.30, blue: 0.36)],
                                   startPoint: .topLeading, endPoint: .bottomTrailing),
                    in: RoundedRectangle(cornerRadius: 24))
    }

    private var profile: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 12) {
                Toggle(tr("Connect on demand", "По требованию"), isOn: $vpn.requestAutomatic)
                    .toggleStyle(.switch)
                    .disabled(!vpn.canEdit || vpn.endpoint == nil)
                Text(tr("After you connect, the system can start VPN automatically. Disconnect turns this off.",
                        "После подключения система сможет запускать VPN автоматически. Отключение отменит этот режим."))
                    .font(.footnote).foregroundStyle(.secondary)
                Divider()
                if vpn.endpoint != nil {
                    HStack {
                        Button(tr("Replace profile", "Заменить профиль")) { choosing = true }
                        Spacer()
                        Button(tr("Remove", "Удалить"), role: .destructive) { forgetting = true }
                    }
                    .disabled(!vpn.canEdit)
                }
                Text(tr("Keep the original .waymesh file private. The imported copy stays in Keychain.",
                        "Храните файл .waymesh в секрете. Импортированная копия остаётся в связке ключей."))
                    .font(.footnote).foregroundStyle(.secondary)
            }
            .padding(6)
        }
    }

    private var preferences: some View {
        GroupBox {
            VStack(spacing: 12) {
                Picker(tr("Language", "Язык"), selection: $language) {
                    Text(tr("Auto", "Авто")).tag("auto")
                    Text("EN").tag("en")
                    Text("RU").tag("ru")
                }
                Picker(tr("Appearance", "Тема"), selection: $appearance) {
                    Text(tr("Auto", "Авто")).tag("auto")
                    Text(tr("Light", "Светлая")).tag("light")
                    Text(tr("Dark", "Тёмная")).tag("dark")
                }
            }
            .pickerStyle(.segmented)
            .padding(6)
        }
    }
}
