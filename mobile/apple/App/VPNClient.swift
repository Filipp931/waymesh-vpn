import Foundation
import NetworkExtension
import Combine

@MainActor
final class VPNClient: ObservableObject {
    struct Endpoint {
        let address: String
        let method: Profile.Method

        init(_ profile: Profile) {
            address = "\(profile.server):\(profile.port)"
            method = profile.method
        }
    }

    @Published private(set) var status = NEVPNStatus.disconnected
    @Published private(set) var endpoint: Endpoint?
    @Published private(set) var busy = false
    @Published private(set) var automatic = false
    @Published var requestAutomatic = false
    @Published var problem: ClientError?

    private var manager: NETunnelProviderManager?
    private var providerID: String { (Bundle.main.bundleIdentifier ?? "") + ".tunnel" }

    var active: Bool {
        status != .disconnected && status != .invalid
    }

    var canEdit: Bool { !busy && !active && !automatic }

    func statusChanged() {
        let next = manager?.connection.status ?? .disconnected
        if !busy && (status == .connecting || status == .reasserting || status == .connected)
            && next == .disconnected {
            problem = .relay
        }
        status = next
    }

    func reload() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            endpoint = try ProfileStore.load().map(Endpoint.init)
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = managers.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID
            }
            automatic = manager?.isOnDemandEnabled ?? false
            if automatic { requestAutomatic = true }
            statusChanged()
        } catch {
            problem = error as? ClientError ?? .configuration
        }
    }

    func importProfile(_ url: URL) async {
        guard canEdit else { return }
        busy = true
        defer { busy = false }
        do {
            let profile = try await Task.detached { try Profile.read(url) }.value
            guard !active && !automatic else { throw ClientError.configuration }
            try ProfileStore.save(profile)
            endpoint = Endpoint(profile)
        } catch {
            problem = error as? ClientError ?? .invalidProfile
        }
    }

    func connect() async {
        guard canEdit, endpoint != nil else { return }
        busy = true
        defer { busy = false }
        do {
            let vpn = manager ?? NETunnelProviderManager()
            vpn.localizedDescription = "Waymesh"
            vpn.protocolConfiguration = TunnelPolicy.configuration(provider: providerID)
            vpn.isEnabled = true
            vpn.onDemandRules = requestAutomatic ? [NEOnDemandRuleConnect()] : []
            vpn.isOnDemandEnabled = requestAutomatic
            try await vpn.saveToPreferences()
            manager = vpn
            automatic = requestAutomatic
            try await vpn.loadFromPreferences()
            statusChanged()
            if !active {
                try vpn.connection.startVPNTunnel()
                statusChanged()
            }
        } catch {
            problem = .configuration
        }
    }

    func disconnect() async {
        guard let vpn = manager, !busy else { return }
        busy = true
        defer { busy = false }
        do {
            if automatic {
                vpn.isOnDemandEnabled = false
                vpn.onDemandRules = []
                try await vpn.saveToPreferences()
                automatic = false
                requestAutomatic = false
                try await vpn.loadFromPreferences()
            }
            vpn.connection.stopVPNTunnel()
            statusChanged()
        } catch {
            problem = .configuration
        }
    }

    func forget() async {
        guard canEdit else { return }
        busy = true
        defer { busy = false }
        do {
            try await manager?.removeFromPreferences()
            manager = nil
            try ProfileStore.remove()
            endpoint = nil
            requestAutomatic = false
            statusChanged()
        } catch {
            problem = error as? ClientError ?? .configuration
        }
    }
}
