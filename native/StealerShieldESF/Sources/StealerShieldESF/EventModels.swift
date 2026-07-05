import Foundation
import EndpointSecurity

// Wire format streamed to the .NET agent (one compact JSON object per line, NDJSON).
// Kept intentionally small: metadata only, never file contents (privacy model).

struct ESExecEvent: Encodable {
    let type = "exec"
    let timestampUtc: String
    let pid: Int32
    let ppid: Int32
    let path: String
    let args: [String]
    let signingId: String?
    let teamId: String?
    let isPlatformBinary: Bool
    let codeSignatureValid: Bool
    let originalName: String?   // responsible/parent executable path when available
    let user: String?
}

struct ESOpenEvent: Encodable {
    let type = "open"
    let timestampUtc: String
    let pid: Int32
    let path: String            // the sensitive file being opened
    let accessorPath: String    // the process doing the opening (this is the attribution ESF gives us)
    let signingId: String?
    let isPlatformBinary: Bool
}

struct ESTaskEvent: Encodable {
    let type = "get_task"
    let timestampUtc: String
    let pid: Int32              // process acquiring the task port
    let accessorPath: String
    let targetPid: Int32        // process whose memory/task is being accessed
    let targetPath: String
}

// es_string_token_t -> String
extension es_string_token_t {
    var string: String {
        guard length > 0, let data = data else { return "" }
        return String(bytes: UnsafeRawBufferPointer(start: data, count: length), encoding: .utf8) ?? ""
    }
}

func isoNow() -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return f.string(from: Date())
}

// Credential/keychain/wallet artifacts worth flagging on open. Kept as suffix/substring
// checks so the ES handler stays fast. Extend from rules/macos-stealer-rules.json context.
let sensitivePathMarkers: [String] = [
    "/Login Data",
    "/Cookies",
    "/Web Data",
    "logins.json",
    "key4.db",
    "/Library/Keychains/login.keychain-db",
    "/Library/Application Support/Google/Chrome/",
    "/Library/Application Support/BraveSoftware/",
    "/Library/Application Support/Microsoft Edge/",
    "/Library/Application Support/Firefox/",
    // common crypto-wallet browser-extension + desktop wallet stores
    "/Library/Application Support/Exodus/",
    "/Library/Application Support/Electrum/",
    "nkbihfbeogaeaoehlefnkodbefgpgknn" // MetaMask extension id
]

func isSensitive(_ path: String) -> Bool {
    for marker in sensitivePathMarkers where path.contains(marker) { return true }
    return false
}
