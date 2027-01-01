import Darwin
import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    // All lifecycle and packet callbacks run on this queue. The system can
    // deliver callbacks for a stopped session after a new start.
    private let queue = DispatchQueue(label: "waymesh.packet-flow")
    private var session: UUID?
    private var startup: ((Error?) -> Void)?
    private var monitor: DispatchSourceTimer?
    private var reader: DispatchSourceRead?
    private var ownsCore = false
    private var descriptor: Int32 = -1

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            guard self.session == nil else {
                completionHandler(ClientError.configuration)
                return
            }
            let id = UUID()
            self.session = id
            self.startup = completionHandler
            self.watch(id)
            do {
                guard let profile = try ProfileStore.load() else { throw ClientError.invalidProfile }
                let settings = TunnelPolicy.settings(server: profile.server)
                self.setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        guard self.session == id else { return }
                        guard error == nil else { return self.fail(.configuration) }
                        do {
                            try self.attach(profile)
                        } catch {
                            self.fail(.bridge)
                        }
                    }
                }
            } catch {
                self.fail(.invalidProfile)
            }
        }
    }

    private func attach(_ profile: Profile) throws {
        let json = try profile.encoded()
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { throw ClientError.bridge }
        descriptor = pair[0]
        // Rust duplicates its endpoint during waymesh_start.
        defer { close(pair[1]) }
        guard fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else { throw ClientError.bridge }
        let result = json.withUnsafeBytes { bytes in
            waymesh_start(pair[1], bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count)
        }
        guard result == 0 else { throw ClientError.bridge }
        ownsCore = true
    }

    private func watch(_ id: UUID) {
        let deadline = DispatchTime.now() + .seconds(20)
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now(), repeating: .milliseconds(200))
        timer.setEventHandler { [weak self] in
            guard let self, self.session == id else { return }
            if self.startup != nil && DispatchTime.now() >= deadline { return self.fail(.relay) }
            guard self.ownsCore else { return }
            switch waymesh_status() {
            case 1 where self.startup != nil: return
            case 2:
                guard let ready = self.startup else { return }
                self.startup = nil
                self.forwardPackets(id)
                ready(nil)
                self.monitor?.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1))
            default: self.fail(.relay)
            }
        }
        monitor = timer
        timer.activate()
    }

    private func forwardPackets(_ id: UUID) {
        let fd = descriptor
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in
            guard let self, self.session == id else { return }
            self.receive()
        }
        source.setCancelHandler { close(fd) }
        reader = source
        source.activate()
        readFlow(id)
    }

    private func readFlow(_ id: UUID) {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async {
                guard self.session == id else { return }
                for (packet, family) in zip(packets, protocols) {
                    guard TunnelPolicy.accepts(packet, family: family.int32Value) else { continue }
                    let n = packet.withUnsafeBytes {
                        send(self.descriptor, $0.baseAddress, $0.count, 0)
                    }
                    // Drop on backpressure. Never block the lifecycle queue.
                    if n < 0 && errno != EAGAIN && errno != ENOBUFS && errno != EINTR {
                        return self.fail(.bridge)
                    }
                }
                self.readFlow(id)
            }
        }
    }

    private func receive() {
        var buffer = [UInt8](repeating: 0, count: TunnelPolicy.mtu + 1)
        var packets = [Data]()
        for _ in 0..<64 {
            let count = buffer.withUnsafeMutableBytes { recv(descriptor, $0.baseAddress, $0.count, 0) }
            if count < 0 && (errno == EAGAIN || errno == EINTR) { break }
            guard count > 0 else { return fail(.bridge) }
            let packet = Data(buffer.prefix(count))
            if TunnelPolicy.accepts(packet, family: AF_INET) { packets.append(packet) }
        }
        if !packets.isEmpty {
            let families = Array(repeating: NSNumber(value: AF_INET), count: packets.count)
            if !packetFlow.writePackets(packets, withProtocols: families) { fail(.bridge) }
        }
    }

    private func fail(_ error: ClientError) {
        let pending = startup
        teardown()
        if let pending { pending(error) } else { cancelTunnelWithError(error) }
    }

    private func teardown() {
        session = nil
        startup = nil
        monitor?.cancel()
        monitor = nil
        if let reader { reader.cancel() } else if descriptor >= 0 { close(descriptor) }
        reader = nil
        descriptor = -1
        if ownsCore { waymesh_stop() }
        ownsCore = false
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        queue.async {
            let pending = self.startup
            self.teardown()
            pending?(ClientError.cancelled)
            completionHandler()
        }
    }
}
