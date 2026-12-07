import Foundation

#if arch(arm64)
let APP_ARCH = "arm64"
#else
let APP_ARCH = "x64"
#endif

let APP_VERSION = "3.1.0"
let APP_BASE = "https://meminxos.ru/s/b99b69f8c4467ce9/app"
let UPDATE_MANIFEST = "https://meminxos.ru/s/b99b69f8c4467ce9/app-mac/latest-\(APP_ARCH).json"
let HTTP_PORT = 20809
let SOCKS_PORT = 20808
let API_PORT = 20811
let YGG_SOCKS_PORT = 20810
let TUN_ADDRESS = "172.19.10.1/30"

let CHAIN_PROTOCOLS: Set<String> = ["vless", "vmess", "trojan", "ss", "socks"]
let BLOCKED_RE = try! NSRegularExpression(
    pattern: "Frankfurt|Франкфурт|Germany|Германия|(?:^|[^A-Za-z])DE(?:[^A-Za-z]|$)",
    options: [.caseInsensitive]
)

enum AppPaths {
    static var base: URL {
        if let env = ProcessInfo.processInfo.environment["HYPR_BASE"] {
            return URL(fileURLWithPath: env)
        }
        if let res = Bundle.main.resourceURL,
           FileManager.default.fileExists(atPath: res.appendingPathComponent("renderer").path) {
            return res
        }
        let exe = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        if FileManager.default.fileExists(atPath: exe.appendingPathComponent("renderer").path) {
            return exe
        }
        return URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    }

    static var renderer: URL { base.appendingPathComponent("renderer") }
    static var icon: URL { base.appendingPathComponent("icon.png") }

    static var bin: URL {
        let direct = base.appendingPathComponent("bin")
        if FileManager.default.fileExists(atPath: direct.path) { return direct }
        return base.appendingPathComponent("bin-mac").appendingPathComponent(APP_ARCH)
    }

    static var xray: URL { bin.appendingPathComponent("xray") }
    static var helper: URL { bin.appendingPathComponent("libxray-helper") }
    static var ygg: URL { bin.appendingPathComponent("yggstack") }
    static var yggConfig: URL { bin.appendingPathComponent("yggstack.json") }

    static var data: URL {
        if let home = ProcessInfo.processInfo.environment["HYPR_HOME"], !home.isEmpty {
            return URL(fileURLWithPath: home)
                .appendingPathComponent("Library/Application Support/HyprCircuit", isDirectory: true)
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory,
                                               in: .userDomainMask).first!
        return support.appendingPathComponent("HyprCircuit", isDirectory: true)
    }

    static var stateFile: URL { data.appendingPathComponent("state.json") }
    static var xrayConfig: URL { data.appendingPathComponent("xray.json") }
    static var xrayLog: URL { data.appendingPathComponent("xray.log") }
    static var yggLog: URL { data.appendingPathComponent("yggstack.log") }

    static func ensureData() {
        try? FileManager.default.createDirectory(at: data, withIntermediateDirectories: true)
    }
}

func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

func defaultState() -> [String: Any] {
    return [
        "url": NSNull(),
        "keyHash": NSNull(),
        "keyScheme": NSNull(),
        "nodes": [],
        "selected": 0,
        "route": [],
        "mode": "proxy",
        "bypassDomains": [],
        "bypassIps": [],
        "proxyBackup": NSNull(),
        "wasConnected": false,
        "attempts": ["failures": 0, "lockedUntil": 0],
    ]
}

func loadState() -> [String: Any] {
    AppPaths.ensureData()
    var state = defaultState()
    if let data = try? Data(contentsOf: AppPaths.stateFile),
       let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        for (key, value) in object { state[key] = value }
    }
    if (state["mode"] as? String) != "tun" { state["mode"] = "proxy" }
    if state["nodes"] == nil { state["nodes"] = [] }
    if state["route"] == nil { state["route"] = [] }
    if state["bypassDomains"] == nil { state["bypassDomains"] = [] }
    if state["bypassIps"] == nil { state["bypassIps"] = [] }
    if state["attempts"] == nil { state["attempts"] = ["failures": 0, "lockedUntil": 0] }
    return state
}

func saveState(_ state: [String: Any]) {
    AppPaths.ensureData()
    guard let data = try? JSONSerialization.data(withJSONObject: state, options: []) else { return }
    try? data.write(to: AppPaths.stateFile, options: .atomic)
}

func dict(_ value: Any?) -> [String: Any] {
    return value as? [String: Any] ?? [:]
}

func dictArray(_ value: Any?) -> [[String: Any]] {
    return (value as? [Any])?.compactMap { $0 as? [String: Any] } ?? []
}

func stringArray(_ value: Any?) -> [String] {
    return (value as? [Any])?.compactMap { $0 as? String } ?? []
}

func nodeString(_ node: [String: Any], _ key: String) -> String {
    return node[key] as? String ?? ""
}

func nodeBool(_ node: [String: Any], _ key: String) -> Bool {
    return node[key] as? Bool ?? false
}

func nodeInt(_ node: [String: Any], _ key: String) -> Int {
    if let value = node[key] as? Int { return value }
    if let value = node[key] as? NSNumber { return value.intValue }
    return 0
}

func isBlocked(_ node: [String: Any]?) -> Bool {
    guard let node = node else { return true }
    let name = nodeString(node, "name")
    let range = NSRange(location: 0, length: name.utf16.count)
    if BLOCKED_RE.firstMatch(in: name, options: [], range: range) != nil { return true }
    return nodeString(node, "host") == "188.40.132.242"
}

func linkBase(_ link: String) -> String {
    return String(link.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
}

func isChainable(_ node: [String: Any]?) -> Bool {
    guard let node = node else { return false }
    return !nodeBool(node, "ygg") &&
        CHAIN_PROTOCOLS.contains(nodeString(node, "protocol")) &&
        !isBlocked(node)
}

func parseQuery(_ query: String) -> [String: String] {
    var result: [String: String] = [:]
    for part in query.trimmingCharacters(in: CharacterSet(charactersIn: "?")).split(separator: "&") {
        let pieces = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
        let key = String(pieces.first ?? "").removingPercentEncoding ?? String(pieces.first ?? "")
        let value = pieces.count > 1 ? String(pieces[1]) : ""
        result[key] = (value.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? value)
    }
    return result
}

func decodeSubscription(_ body: String) -> String {
    let compact = body.replacingOccurrences(of: "\\s+", with: "", options: .regularExpression)
    if !compact.isEmpty && !compact.contains("://") {
        var base = compact.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while base.count % 4 != 0 { base += "=" }
        if let data = Data(base64Encoded: base),
           let decoded = String(data: data, encoding: .utf8),
           decoded.contains("://") {
            return decoded
        }
    }
    return body
}

func parseNodes(_ body: String) -> [[String: Any]] {
    let text = decodeSubscription(body)
    var nodes: [[String: Any]] = []
    for line in text.components(separatedBy: .newlines) {
        let raw = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard raw.contains("://"),
              let url = URL(string: raw) else { continue }
        let scheme = url.scheme?.lowercased() ?? ""
        if !["vless", "vmess", "trojan", "ss", "hysteria2", "hy2"].contains(scheme) { continue }
        let isQuic = scheme == "hysteria2" || scheme == "hy2"
        let query = parseQuery(url.query ?? "")
        var host = url.host ?? ""
        host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let port = url.port ?? 443
        var name = url.fragment?.removingPercentEncoding ?? "\(host):\(port)"
        if name.isEmpty { name = "\(host):\(port)" }
        let transport = (query["type"] ?? (isQuic ? "quic" : "tcp")).lowercased()
        let security = (query["security"] ??
            (isQuic || query["tls"] == "tls" ? "tls" : "none")).lowercased()
        let yggHost = host.replacingOccurrences(of: "^0+", with: "", options: .regularExpression)
        let ygg = yggHost.range(of: "^20[0-3]:", options: [.regularExpression, .caseInsensitive]) != nil
        nodes.append([
            "name": name,
            "link": raw,
            "protocol": scheme == "hy2" ? "hysteria2" : scheme,
            "host": host,
            "port": port,
            "transport": transport,
            "security": security,
            "ygg": ygg,
            "group": "bot",
            "legacy": false,
            "note": "",
            "outbounds": NSNull(),
            "error": NSNull(),
            "ping": NSNull(),
            "pingStatus": NSNull(),
        ])
    }
    return nodes.filter { !isBlocked($0) }
}

func convertLink(_ link: String) throws -> [[String: Any]] {
    let request: [String: Any] = [
        "apiVersion": 3,
        "method": "convertShareLinksToXrayJson",
        "payload": ["text": link],
    ]
    let data = try JSONSerialization.data(withJSONObject: request)
    let json = String(data: data, encoding: .utf8) ?? "{}"
    let process = Process()
    process.executableURL = AppPaths.helper
    process.arguments = [json]
    let pipe = Pipe()
    process.standardOutput = pipe
    process.standardError = pipe
    try process.run()
    process.waitUntilExit()
    let out = pipe.fileHandleForReading.readDataToEndOfFile()
    guard let parsed = try? JSONSerialization.jsonObject(with: out) as? [String: Any] else {
        throw NSError(domain: "HyprCircuit", code: 2,
                      userInfo: [NSLocalizedDescriptionKey: "libXray вернул некорректный ответ"])
    }
    if (parsed["success"] as? Bool) != true {
        throw NSError(domain: "HyprCircuit", code: 3,
                      userInfo: [NSLocalizedDescriptionKey: parsed["error"] as? String ?? "конвертация не удалась"])
    }
    return dictArray(dict(parsed["data"])["outbounds"])
}

func prepareOutbounds(_ node: [String: Any]) throws -> [[String: Any]] {
    var outbounds: [[String: Any]]
    if let existing = node["outbounds"] as? [Any] {
        outbounds = existing.compactMap { $0 as? [String: Any] }
    } else {
        outbounds = try convertLink(nodeString(node, "link"))
    }
    if !nodeBool(node, "ygg") { return outbounds }
    for index in outbounds.indices {
        var settings = dict(outbounds[index]["settings"])
        if let address = settings["address"] as? String {
            settings["address"] = address.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        }
        outbounds[index]["settings"] = settings
        var stream = dict(outbounds[index]["streamSettings"])
        var sockopt = dict(stream["sockopt"])
        sockopt["dialerProxy"] = "ygg-socks"
        stream["sockopt"] = sockopt
        outbounds[index]["streamSettings"] = stream
    }
    outbounds.append([
        "protocol": "socks",
        "settings": ["servers": [["address": "127.0.0.1", "port": YGG_SOCKS_PORT]]],
        "tag": "ygg-socks",
    ])
    return outbounds
}

func routeNodes(_ state: [String: Any]) -> [[String: Any]] {
    let nodes = dictArray(state["nodes"])
    let links = stringArray(state["route"])
    let byLink = Dictionary(uniqueKeysWithValues: nodes.map { (nodeString($0, "link"), $0) })
    let routed = links.compactMap { byLink[$0] }
    if !routed.isEmpty { return routed }
    let selected = state["selected"] as? Int ?? 0
    if selected >= 0 && selected < nodes.count { return [nodes[selected]] }
    return []
}

func validateRoute(_ nodes: [[String: Any]]) throws -> [[String: Any]] {
    if nodes.isEmpty {
        throw NSError(domain: "HyprCircuit", code: 4,
                      userInfo: [NSLocalizedDescriptionKey: "Маршрут пуст"])
    }
    if nodes.contains(where: { isBlocked($0) }) {
        throw NSError(domain: "HyprCircuit", code: 5,
                      userInfo: [NSLocalizedDescriptionKey: "Этот узел удалён из приложения"])
    }
    if nodes.count == 1 {
        if nodeString(nodes[0], "protocol") == "ygg" {
            throw NSError(domain: "HyprCircuit", code: 6,
                          userInfo: [NSLocalizedDescriptionKey: "Ygg-пир — это транспорт, а не точка выхода"])
        }
        return nodes
    }
    for (index, node) in nodes.enumerated() {
        if nodeBool(node, "ygg") {
            if index != 0 {
                throw NSError(domain: "HyprCircuit", code: 7,
                              userInfo: [NSLocalizedDescriptionKey: "Yggdrasil может быть только первым — транспортным узлом перед выходом"])
            }
            continue
        }
        if !isChainable(node) {
            throw NSError(domain: "HyprCircuit", code: 8,
                          userInfo: [NSLocalizedDescriptionKey: "Узел «\(nodeString(node, "name"))» нельзя использовать в цепочке: нужен VLESS/VMess/Trojan/SS/SOCKS"])
        }
    }
    return nodes
}

func buildOutboundsRoute(_ nodes: [[String: Any]]) throws -> ([[String: Any]], String?) {
    if nodes.count == 1 {
        var outbounds = try prepareOutbounds(nodes[0])
        if var main = outbounds.first {
            let tag = main["tag"] as? String
            if tag == nil || tag == "" || tag == "ygg-socks" { main["tag"] = "exit" }
            outbounds[0] = main
        }
        return (outbounds, outbounds.first?["tag"] as? String)
    }
    var hops: [[String: Any]] = []
    var extras: [[String: Any]] = []
    for (index, node) in nodes.enumerated() {
        var prepared = try prepareOutbounds(node)
        var main = prepared[0]
        main["tag"] = "hop-\(index)"
        var stream = dict(main["streamSettings"])
        if index > 0 {
            var sockopt = dict(stream["sockopt"])
            sockopt["dialerProxy"] = "hop-\(index - 1)"
            stream["sockopt"] = sockopt
        } else if nodeBool(node, "ygg") {
            var sockopt = dict(stream["sockopt"])
            sockopt["dialerProxy"] = "ygg-socks"
            stream["sockopt"] = sockopt
            for extra in prepared.dropFirst() {
                let tag = extra["tag"] as? String ?? ""
                if !tag.isEmpty && !extras.contains(where: { ($0["tag"] as? String) == tag }) {
                    extras.append(extra)
                }
            }
        } else {
            var sockopt = dict(stream["sockopt"])
            sockopt.removeValue(forKey: "dialerProxy")
            stream["sockopt"] = sockopt
        }
        main["streamSettings"] = stream
        hops.append(main)
        prepared[0] = main
    }
    let ordered = Array(hops.reversed()) + extras
    return (ordered, hops.last?["tag"] as? String)
}

func buildTunInbound() -> [String: Any] {
    return [
        "tag": "tun-in",
        "protocol": "tun",
        "settings": [
            "name": "HyprCircuit",
            "desc": "utun",
            "mtu": 1400,
            "gateway": [TUN_ADDRESS],
            "dns": ["1.1.1.1", "8.8.8.8"],
            "autoSystemRoutingTable": ["0.0.0.0/0", "::/0"],
        ],
        "sniffing": ["enabled": true, "destOverride": ["http", "tls", "quic", "fakedns"]],
    ]
}

func buildConfig(_ state: [String: Any], _ nodes: [[String: Any]]) throws -> [String: Any] {
    var (outbounds, _) = try buildOutboundsRoute(nodes)
    var inbounds: [[String: Any]] = [
        ["tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": HTTP_PORT],
        ["tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": SOCKS_PORT,
         "settings": ["udp": true]],
        ["tag": "api", "protocol": "dokodemo-door", "listen": "127.0.0.1", "port": API_PORT,
         "settings": ["address": "127.0.0.1"]],
    ]
    var rules: [[String: Any]] = [
        ["type": "field", "inboundTag": ["api"], "outboundTag": "api"],
    ]
    let tunMode = (state["mode"] as? String) == "tun"
    if tunMode {
        inbounds.append(buildTunInbound())
        rules.append(["type": "field", "inboundTag": ["tun-in"], "port": 53, "outboundTag": "dns-out"])
    }
    var bypassDomains: [String] = []
    for raw in stringArray(state["bypassDomains"]) {
        let item = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if item.isEmpty { continue }
        if item.range(of: "^(domain|full|regexp|keyword):", options: [.regularExpression, .caseInsensitive]) != nil {
            bypassDomains.append(item)
        } else {
            var value = item.replacingOccurrences(of: "^https?://", with: "", options: [.regularExpression, .caseInsensitive])
            value = value.replacingOccurrences(of: "/.*$", with: "", options: .regularExpression)
            value = value.replacingOccurrences(of: "^\\*\\.", with: "", options: .regularExpression)
            bypassDomains.append("domain:" + value)
        }
    }
    if !bypassDomains.isEmpty {
        rules.append(["type": "field", "domain": Array(Set(bypassDomains)).sorted(), "outboundTag": "bypass-direct"])
    }
    var bypassIps = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"]
    for item in stringArray(state["bypassIps"]) {
        let value = item.trimmingCharacters(in: .whitespacesAndNewlines)
        if !value.isEmpty { bypassIps.append(value) }
    }
    var seen = Set<String>()
    bypassIps = bypassIps.filter { seen.insert($0).inserted }
    rules.append(["type": "field", "ip": bypassIps, "outboundTag": "bypass-direct"])
    outbounds.append(["tag": "bypass-direct", "protocol": "freedom", "settings": [:]])
    if tunMode { outbounds.append(["tag": "dns-out", "protocol": "dns"]) }
    var config: [String: Any] = [
        "log": ["loglevel": "warning"],
        "stats": [:],
        "api": ["tag": "api", "services": ["StatsService"]],
        "policy": ["system": [
            "statsInboundUplink": true,
            "statsInboundDownlink": true,
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true,
        ]],
        "inbounds": inbounds,
        "routing": ["rules": rules],
        "outbounds": outbounds,
    ]
    if tunMode {
        config["fakedns"] = ["ipPool": "198.18.0.0/15", "poolSize": 65535]
        config["dns"] = ["servers": ["fakedns"]]
    }
    return config
}
