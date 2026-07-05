import Foundation
import Darwin

// StealerShield EndpointSecurity sensor entry point.
//
//   root daemon (launchd)  --[NDJSON over UNIX socket]-->  StealerShield .NET agent
//
// The daemon is the socket server; the agent connects and reads newline-delimited JSON.
// Requires root, the EndpointSecurity client entitlement, and Full Disk Access (see README).

let socketPath = ProcessInfo.processInfo.environment["STEALERSHIELD_ESF_SOCKET"] ?? "/var/run/stealershield-esf.sock"

let server = SocketServer(path: socketPath)
do {
    try server.start()
} catch {
    FileHandle.standardError.write("StealerShieldESF: failed to open socket \(socketPath): \(error)\n".data(using: .utf8)!)
    exit(1)
}

let esClient = ESClient { line in
    server.broadcast(line)
}

do {
    try esClient.start()
} catch {
    FileHandle.standardError.write("StealerShieldESF: \(error)\n".data(using: .utf8)!)
    server.stop()
    exit(2)
}

// Clean shutdown on SIGTERM/SIGINT (launchd sends SIGTERM).
// Signal sources are rooted here for the process lifetime.
var signalSources: [DispatchSourceSignal] = []
let signalQueue = DispatchQueue(label: "com.stealershield.esf.signal")
for sig in [SIGTERM, SIGINT] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: signalQueue)
    src.setEventHandler {
        esClient.stop()
        server.stop()
        exit(0)
    }
    src.resume()
    signalSources.append(src)
}

FileHandle.standardError.write("StealerShieldESF: streaming EndpointSecurity events on \(socketPath)\n".data(using: .utf8)!)
dispatchMain()

/// Minimal broadcasting UNIX-domain socket server. One or more agents may connect; each
/// receives the same NDJSON stream. Writes are serialized; dead clients are pruned.
final class SocketServer {
    private let path: String
    private var listenFD: Int32 = -1
    private var clientFDs: [Int32] = []
    private let lock = NSLock()
    private let acceptQueue = DispatchQueue(label: "com.stealershield.esf.accept")

    init(path: String) { self.path = path }

    func start() throws {
        unlink(path)
        listenFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listenFD >= 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        _ = path.withCString { cstr in
            withUnsafeMutablePointer(to: &addr.sun_path) {
                $0.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: addr.sun_path)) {
                    strncpy($0, cstr, MemoryLayout.size(ofValue: addr.sun_path) - 1)
                }
            }
        }
        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listenFD, $0, len) }
        }
        guard bound == 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }
        // Root-only socket file.
        chmod(path, 0o600)
        guard listen(listenFD, 4) == 0 else { throw POSIXError(.init(rawValue: errno) ?? .EIO) }

        acceptQueue.async { [weak self] in self?.acceptLoop() }
    }

    private func acceptLoop() {
        while listenFD >= 0 {
            let fd = accept(listenFD, nil, nil)
            if fd < 0 { if errno == EINTR { continue } else { break } }
            var nosigpipe: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosigpipe, socklen_t(MemoryLayout<Int32>.size))
            lock.lock(); clientFDs.append(fd); lock.unlock()
        }
    }

    func broadcast(_ line: String) {
        let bytes = Array(line.utf8)
        lock.lock(); defer { lock.unlock() }
        var alive: [Int32] = []
        for fd in clientFDs {
            let n = bytes.withUnsafeBytes { write(fd, $0.baseAddress, bytes.count) }
            if n >= 0 { alive.append(fd) } else { close(fd) }
        }
        clientFDs = alive
    }

    func stop() {
        lock.lock()
        for fd in clientFDs { close(fd) }
        clientFDs.removeAll()
        lock.unlock()
        if listenFD >= 0 { close(listenFD); listenFD = -1 }
        unlink(path)
    }
}
