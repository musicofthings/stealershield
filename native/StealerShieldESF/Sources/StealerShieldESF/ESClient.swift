import Foundation
import EndpointSecurity
import Darwin

// Thin wrapper around an EndpointSecurity NOTIFY client. It subscribes to the events that
// matter for infostealer chains and hands each one to `emit` as a JSON line. The handler
// runs on ES's dispatch and must stay fast — we only format and enqueue, never block.
final class ESClient {
    private var client: OpaquePointer?
    private let emit: (String) -> Void
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.withoutEscapingSlashes]
        return e
    }()

    // Events we care about:
    //  EXEC          - every process launch (the backbone of behavioral detection)
    //  OPEN          - reads of credential stores / keychain / wallet files, WITH accessor attribution
    //  GET_TASK*     - one process acquiring another's task port (memory access / keychain dumping)
    private let subscriptions: [es_event_type_t] = [
        ES_EVENT_TYPE_NOTIFY_EXEC,
        ES_EVENT_TYPE_NOTIFY_OPEN,
        ES_EVENT_TYPE_NOTIFY_GET_TASK,
        ES_EVENT_TYPE_NOTIFY_GET_TASK_READ
    ]

    init(emit: @escaping (String) -> Void) {
        self.emit = emit
    }

    func start() throws {
        let result = es_new_client(&client) { [weak self] _, message in
            self?.handle(message)
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let client = client else {
            throw ESError.newClient(result)
        }
        // Never let StealerShield see its own noise, and drop the highest-volume Apple system paths
        // for OPEN so the sensitive-path filter does the real work.
        es_mute_path(client, Bundle.main.executablePath ?? "/usr/local/bin/stealershield-esf", ES_MUTE_PATH_TYPE_LITERAL)

        var subs = subscriptions
        let rc = es_subscribe(client, &subs, UInt32(subs.count))
        guard rc == ES_RETURN_SUCCESS else { throw ESError.subscribe(rc) }
    }

    func stop() {
        if let client = client {
            es_unsubscribe_all(client)
            es_delete_client(client)
            self.client = nil
        }
    }

    private func handle(_ message: UnsafePointer<es_message_t>) {
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:   emitExec(message)
        case ES_EVENT_TYPE_NOTIFY_OPEN:   emitOpen(message)
        case ES_EVENT_TYPE_NOTIFY_GET_TASK, ES_EVENT_TYPE_NOTIFY_GET_TASK_READ: emitGetTask(message)
        default: break
        }
    }

    // MARK: - Event formatters

    private func emitExec(_ message: UnsafePointer<es_message_t>) {
        var exec = message.pointee.event.exec
        let target = exec.target.pointee
        let proc = target
        let path = proc.executable.pointee.path.string
        if path.isEmpty { return }

        var args: [String] = []
        let argc = withUnsafePointer(to: &exec) { es_exec_arg_count($0) }
        if argc > 0 {
            for i in 0..<min(argc, 64) {
                let tok = withUnsafePointer(to: &exec) { es_exec_arg($0, i) }
                args.append(tok.string)
            }
        }

        let event = ESExecEvent(
            timestampUtc: isoNow(),
            pid: pid(from: proc.audit_token),
            ppid: proc.ppid,
            path: path,
            args: args,
            signingId: nonEmpty(proc.signing_id.string),
            teamId: nonEmpty(proc.team_id.string),
            isPlatformBinary: proc.is_platform_binary,
            codeSignatureValid: (proc.codesigning_flags & UInt32(CS_VALID)) != 0,
            originalName: message.pointee.process.pointee.executable.pointee.path.string,
            user: username(euid: euid(from: proc.audit_token))
        )
        write(event)
    }

    private func emitOpen(_ message: UnsafePointer<es_message_t>) {
        let path = message.pointee.event.open.file.pointee.path.string
        guard isSensitive(path) else { return } // keep only credential/keychain/wallet opens
        let accessor = message.pointee.process.pointee
        let event = ESOpenEvent(
            timestampUtc: isoNow(),
            pid: pid(from: accessor.audit_token),
            path: path,
            accessorPath: accessor.executable.pointee.path.string,
            signingId: nonEmpty(accessor.signing_id.string),
            isPlatformBinary: accessor.is_platform_binary
        )
        write(event)
    }

    private func emitGetTask(_ message: UnsafePointer<es_message_t>) {
        let accessor = message.pointee.process.pointee
        let target: es_process_t
        if message.pointee.event_type == ES_EVENT_TYPE_NOTIFY_GET_TASK {
            target = message.pointee.event.get_task.target.pointee
        } else {
            target = message.pointee.event.get_task_read.target.pointee
        }
        // Ignore Apple platform binaries acquiring task ports (debugserver, etc. are noisy and expected).
        if accessor.is_platform_binary { return }
        let event = ESTaskEvent(
            timestampUtc: isoNow(),
            pid: pid(from: accessor.audit_token),
            accessorPath: accessor.executable.pointee.path.string,
            targetPid: pid(from: target.audit_token),
            targetPath: target.executable.pointee.path.string
        )
        write(event)
    }

    private func write<T: Encodable>(_ event: T) {
        guard let data = try? encoder.encode(event), let line = String(data: data, encoding: .utf8) else { return }
        emit(line + "\n")
    }

    // MARK: - audit_token helpers (avoids a libbsm dependency)
    // audit_token_t.val layout: [auid, euid, egid, ruid, rgid, pid, asid, pidversion]

    private func pid(from token: audit_token_t) -> pid_t {
        var t = token
        return withUnsafeBytes(of: &t) { pid_t(bitPattern: $0.bindMemory(to: UInt32.self)[5]) }
    }
    private func euid(from token: audit_token_t) -> uid_t {
        var t = token
        return withUnsafeBytes(of: &t) { $0.bindMemory(to: UInt32.self)[1] }
    }
    private func username(euid: uid_t) -> String? {
        guard let pw = getpwuid(euid), let name = pw.pointee.pw_name else { return nil }
        return String(cString: name)
    }
    private func nonEmpty(_ s: String) -> String? { s.isEmpty ? nil : s }
}

enum ESError: Error, CustomStringConvertible {
    case newClient(es_new_client_result_t)
    case subscribe(es_return_t)
    var description: String {
        switch self {
        case .newClient(let r): return "es_new_client failed: \(r) (need root + the com.apple.developer.endpoint-security.client entitlement + Full Disk Access)"
        case .subscribe(let r): return "es_subscribe failed: \(r)"
        }
    }
}
