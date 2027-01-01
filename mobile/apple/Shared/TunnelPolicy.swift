import Foundation
import NetworkExtension

enum TunnelPolicy {
    static let mtu = 1280

    static func configuration(provider: String) -> NETunnelProviderProtocol {
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = provider
        configuration.serverAddress = "Waymesh"
        configuration.enforceRoutes = true
        configuration.excludeLocalNetworks = false
        configuration.disconnectOnSleep = false
        return configuration
    }

    static func settings(server: String) -> NEPacketTunnelNetworkSettings {
        let network = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: server)
        let v4 = NEIPv4Settings(addresses: ["198.18.0.2"], subnetMasks: ["255.255.255.255"])
        v4.includedRoutes = [.default()]
        v4.excludedRoutes = [NEIPv4Route(destinationAddress: server, subnetMask: "255.255.255.255")]
        network.ipv4Settings = v4

        // Route IPv6 to the provider too. The v1 bridge drops these packets.
        let v6 = NEIPv6Settings(addresses: ["fd21:37a4:7dc8::2"], networkPrefixLengths: [128])
        v6.includedRoutes = [.default()]
        network.ipv6Settings = v6

        // Never select the excluded relay address as the DNS server.
        let dns = NEDNSSettings(servers: [server == "1.1.1.1" ? "1.0.0.1" : "1.1.1.1"])
        dns.matchDomains = [""]
        network.dnsSettings = dns
        network.mtu = NSNumber(value: mtu)
        return network
    }

    static func accepts(_ packet: Data, family: Int32) -> Bool {
        guard family == AF_INET, (20...mtu).contains(packet.count),
              let first = packet.first, first >> 4 == 4 else { return false }
        let headerSize = Int(first & 15) * 4
        let totalSize = Int(packet[packet.startIndex + 2]) * 256 + Int(packet[packet.startIndex + 3])
        return headerSize >= 20 && headerSize <= packet.count && totalSize == packet.count
    }
}
