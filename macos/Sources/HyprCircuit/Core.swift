import AppKit
import Darwin
import Foundation

protocol CoreHost: AnyObject {
    func sendLog(_ source: String, _ line: String)
    func sendUpdate(_ status: [String: Any])
    func updateTray()
    func elevateApp()
    func quitApp()
}

final class Core {
    private let lock = NSRecursiveLock()
    private var state: [String: Any]
    private var xray: Process?
    private var ygg: Process?
    private var logHandles: [FileHandle] = []
    private var trafficTimer: DispatchSourceTimer?
    private var traffic: [String: Double] = [
        "down": 0, "up": 0, "downRate": 0, "upRate": 0,
        "prevDown": 0, "prevUp": 0, "at": 0,
    ]
    private var xrayVersion = ""
    private var lastAutoSync: Int64 = 0
    weak var host: CoreHost?

    init(host: CoreHost?) {
        self.host = host
        self.state = loadState()
        self.xrayVersion = readVersion()
        if (state["wasConnected"] as? Bool) == true || state["proxyBackup"] is [String: Any] {
            restoreProxy()
            killByName("xray")
            killByName("yggstack")
            state["wasConnected"] = false
            save()
        }
    }

    func save() {
        lock.lock()
        defer { lock.unlock() }
        saveState(state)
    }

    // MARK: - Public state

    func publicState() -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        let nodes = dictArray(state["nodes"]).map { node -> [String: Any] in
            return [
                "name": nodeString(node, "name"),
                "protocol": nodeString(node, "protocol"),
                "host": nodeString(node, "host"),
                "port": nodeInt(node, "port"),
                "transport": nodeString(node, "transport"),
                "security": nodeString(node, "security"),
                "ygg": nodeBool(node, "ygg"),
                "group": nodeString(node, "group").isEmpty ? "bot" : nodeString(node, "group"),
                "legacy": nodeBool(node, "legacy"),
                "note": node["note"] ?? NSNull(),
                "link": nodeString(node, "link"),
                "ping": node["ping"] ?? NSNull(),
                "pingStatus": node["pingStatus"] ?? NSNull(),
                "error": node["error"] ?? NSNull(),
            ]
        }
        return [
            "registered": !(state["url"] is NSNull) && state["url"] != nil,
            "url": state["url"] ?? NSNull(),
            "keyHash": state["keyHash"] ?? NSNull(),
            "keyScheme": state["keyScheme"] ?? NSNull(),
            "selected": state["selected"] ?? 0,
            "connected": xray?.isRunning == true,
            "yggRunning": ygg?.isRunning == true,
            "version": xrayVersion,
            "appVersion": APP_VERSION,
            "mode": state["mode"] ?? "proxy",
            "platform": "darwin",
            "admin": geteuid() == 0,
            "route": state["route"] ?? [],
            "bypassDomains": state["bypassDomains"] ?? [],
            "bypassIps": state["bypassIps"] ?? [],
            "traffic": [
                "down": Int(traffic["down"]?.rounded() ?? 0),
                "up": Int(traffic["up"]?.rounded() ?? 0),
                "downRate": Int(traffic["downRate"]?.rounded() ?? 0),
                "upRate": Int(traffic["upRate"]?.rounded() ?? 0),
            ],
            "nodes": nodes,
        ]
    }

    // MARK: - API

    func invoke(_ method: String, _ args: [Any]) throws -> Any {
        switch method {
        case "state":
            return publicState()
        case "register":
            return try register(args.first as? String ?? "")
        case "sync":
            return try sync()
        case "select":
            return try select(args.first as? Int ?? 0)
        case "setRoute":
            return try setRoute(args.first as? [String] ?? [])
        case "setMode":
            return try setMode(args.first as? String ?? "proxy")
        case "setBypass":
            let domains = args.count > 0 ? (args[0] as? [String] ?? []) : []
            let ips = args.count > 1 ? (args[1] as? [String] ?? []) : []
            return try setBypass(domains, ips)
        case "connect":
            return try connect()
        case "disconnect":
            return disconnect()
        case "logout":
            return logout()
        case "ping":
            return pingNodes()
        case "getLogs":
            return readLogs()
        case "update":
            return update()
        case "readClipboard":
            return onMain { NSPasteboard.general.string(forType: .string) ?? "" }
        case "writeClipboard":
            onMain {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(args.first as? String ?? "", forType: .string)
            }
            return true
        case "openExternal":
            if let value = args.first as? String, let url = URL(string: value) {
                onMain { NSWorkspace.shared.open(url) }
            }
            return true
        case "openLog":
            let target = FileManager.default.fileExists(atPath: AppPaths.xrayLog.path)
                ? AppPaths.xrayLog : AppPaths.data
            onMain { NSWorkspace.shared.open(target) }
            return true
        case "openLogFile":
            onMain { NSWorkspace.shared.open(AppPaths.xrayLog) }
            return true
        case "elevate":
            host?.elevateApp()
            return true
        default:
            throw NSError(domain: "HyprCircuit", code: 20,
                          userInfo: [NSLocalizedDescriptionKey: "Неизвестный метод: \(method)"])
        }
    }

    // MARK: - Registration / subscription

    private func fetchText(_ url: String, allow404: Bool = false) throws -> String? {
        guard let parsed = URL(string: url) else { throw error("Некорректный URL") }
        var request = URLRequest(url: parsed)
        request.timeoutInterval = 20
        request.setValue("HyprCircuit-Mac/\(APP_VERSION)", forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        var result: Result<String?, Error>!
        let semaphore = DispatchSemaphore(value: 0)
        URLSession.shared.dataTask(with: request) { data, response, error in
            if let error = error {
                result = .failure(error)
            } else if let http = response as? HTTPURLResponse {
                if http.statusCode == 404 && allow404 {
                    result = .success(nil)
                } else if http.statusCode != 200 {
                    result = .failure(self.error("HTTP \(http.statusCode)"))
                } else {
                    result = .success(String(data: data ?? Data(), encoding: .utf8) ?? "")
                }
            } else {
                result = .success(String(data: data ?? Data(), encoding: .utf8) ?? "")
            }
            semaphore.signal()
        }.resume()
        _ = semaphore.wait(timeout: .now() + 25)
        guard let result = result else { throw error("Таймаут сети") }
        switch result {
        case .success(let value): return value
        case .failure(let error): throw error
        }
    }

    private func sha256(_ value: String) -> String {
        // SHA-256 is available through CryptoKit on macOS 10.15+.
        return Crypto.sha256(value)
    }

    func register(_ rawKey: String) throws -> [String: Any] {
        var value = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.lowercased().hasPrefix("hyprcircuit://key=") {
            value = String(value.dropFirst("hyprcircuit://key=".count))
            value = value.removingPercentEncoding ?? value
        }
        value = value.replacingOccurrences(of: "[\\s\\u200B-\\u200D\\uFEFF]", with: "", options: .regularExpression)
        if value.count < 40 {
            throw error("Ключ слишком короткий — нужен ключ из бота (~86 символов)")
        }
        let candidates = [
            ("v2", sha256("HyprCircuit:v2:\(value)")),
            ("v1", sha256(value)),
        ]
        var found: (String, String, String)?
        for (scheme, digest) in candidates {
            let url = "\(APP_BASE)/\(digest).txt"
            if let body = try fetchText(url, allow404: true), !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                found = (scheme, digest, url)
                break
            }
        }
        guard let found = found else {
            var attempts = dict(state["attempts"])
            attempts["failures"] = (attempts["failures"] as? Int ?? 0) + 1
            state["attempts"] = attempts
            save()
            Thread.sleep(forTimeInterval: 0.7)
            throw error("Ключ не принят. Проверь ключ или создай новый в боте.")
        }
        lock.lock()
        state["attempts"] = ["failures": 0, "lockedUntil": 0]
        state["keyScheme"] = found.0
        state["keyHash"] = found.1
        state["url"] = found.2
        lock.unlock()
        _ = try sync()
        save()
        return publicState()
    }

    func sync() throws -> [String: Any] {
        guard let url = state["url"] as? String, !url.isEmpty else {
            throw error("Сначала активируй ключ")
        }
        guard let body = try fetchText(url) else { throw error("Пустая подписка") }
        var nodes = parseNodes(body)
        if nodes.isEmpty { throw error("В подписке нет конфигов") }
        for index in nodes.indices {
            do {
                nodes[index]["outbounds"] = try convertLink(nodeString(nodes[index], "link"))
            } catch {
                nodes[index]["error"] = error.localizedDescription
            }
        }
        lock.lock()
        let oldNodes = dictArray(state["nodes"])
        let oldSelected = state["selected"] as? Int ?? 0
        let previous = (oldSelected >= 0 && oldSelected < oldNodes.count) ? oldNodes[oldSelected] : nil
        state["nodes"] = nodes
        var selected = 0
        if let previous = previous {
            if let index = nodes.firstIndex(where: { nodeString($0, "link") == nodeString(previous, "link") }) {
                selected = index
            }
        }
        state["selected"] = selected
        let links = Set(nodes.map { nodeString($0, "link") })
        state["route"] = stringArray(state["route"]).filter { links.contains($0) }
        lock.unlock()
        save()
        DispatchQueue.global().async { _ = self.pingNodes() }
        return publicState()
    }

    func select(_ index: Int) throws -> [String: Any] {
        lock.lock()
        let count = dictArray(state["nodes"]).count
        if index >= 0 && index < count {
            state["selected"] = index
            state["route"] = []
        }
        lock.unlock()
        save()
        return publicState()
    }

    func setRoute(_ links: [String]) throws -> [String: Any] {
        if xray?.isRunning == true { throw error("Сначала отключись от сети") }
        var seen = Set<String>()
        let unique = links.filter { !$0.isEmpty && seen.insert($0).inserted }
        let nodes = dictArray(state["nodes"])
        let byLink = Dictionary(uniqueKeysWithValues: nodes.map { (nodeString($0, "link"), $0) })
        let selected = unique.compactMap { byLink[$0] }
        if !selected.isEmpty { _ = try validateRoute(selected) }
        state["route"] = selected.map { nodeString($0, "link") }
        save()
        return publicState()
    }

    func setMode(_ mode: String) throws -> [String: Any] {
        if xray?.isRunning == true { throw error("Сначала отключись от сети") }
        state["mode"] = mode == "tun" ? "tun" : "proxy"
        save()
        return publicState()
    }

    func setBypass(_ domains: [String], _ ips: [String]) throws -> [String: Any] {
        if xray?.isRunning == true { throw error("Сначала отключись от сети") }
        state["bypassDomains"] = Array(Set(domains.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })).sorted()
        state["bypassIps"] = Array(Set(ips.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })).sorted()
        save()
        return publicState()
    }

    // MARK: - Ping

    func pingNodes() -> [String: Any] {
        var nodes = dictArray(state["nodes"])
        let queue = DispatchQueue(label: "hypr.ping", attributes: .concurrent)
        let group = DispatchGroup()
        let lock = NSLock()
        var index = -1
        for _ in 0..<6 {
            group.enter()
            queue.async {
                while true {
                    lock.lock()
                    index += 1
                    let current = index
                    lock.unlock()
                    if current >= nodes.count { break }
                    var node = nodes[current]
                    if nodeString(node, "protocol") == "ygg" || nodeBool(node, "ygg") {
                        node["ping"] = NSNull()
                        node["pingStatus"] = "ygg"
                    } else {
                        let host = nodeString(node, "host")
                        let port = nodeString(node, "protocol") == "hysteria2" ? 443 : nodeInt(node, "port")
                        let result = self.tcpProbe(host, port, timeout: 2.5)
                        node["ping"] = result ?? NSNull()
                        node["pingStatus"] = result == nil ? "error" : "ok"
                    }
                    lock.lock()
                    nodes[current] = node
                    lock.unlock()
                }
                group.leave()
            }
        }
        group.wait()
        state["nodes"] = nodes
        save()
        return publicState()
    }

    // MARK: - Connect

    func connect() throws -> [String: Any] {
        if xray?.isRunning == true { _ = disconnect() }
        let nodes = try validateRoute(routeNodes(state))
        if nodes.count == 1 && nodeString(nodes[0], "protocol") == "ygg" {
            throw error("Это Ygg-пир, а не конфиг. Выбери «memin-ygg-tcp» или «memin-ygg».")
        }
        if (state["mode"] as? String) == "tun" && geteuid() != 0 {
            throw error("TUN_MODE_NEEDS_ADMIN")
        }
        if nodes.contains(where: { nodeBool($0, "ygg") }) { try ensureYgg() }
        restoreProxy()
        let config = try buildConfig(state, nodes)
        AppPaths.ensureData()
        let data = try JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted])
        try data.write(to: AppPaths.xrayConfig)
        xray = try start(AppPaths.xray, ["run", "-c", AppPaths.xrayConfig.path], log: AppPaths.xrayLog)
        state["wasConnected"] = true
        save()
        do {
            try waitPort(HTTP_PORT, timeout: 8)
            if xray?.isRunning != true { throw error("Xray завершился сразу после запуска") }
        } catch {
            stopXray()
            throw self.error("\(error.localizedDescription)\n\(logTail())")
        }
        startTraffic()
        if (state["mode"] as? String) != "tun" &&
            ProcessInfo.processInfo.environment["HYPR_NO_SYSTEM_PROXY"] == nil {
            enableProxy()
        }
        host?.updateTray()
        return publicState()
    }

    func disconnect() -> [String: Any] {
        restoreProxy()
        stopTraffic()
        stopXray()
        stopYgg()
        state["wasConnected"] = false
        save()
        host?.updateTray()
        return publicState()
    }

    func logout() -> [String: Any] {
        _ = disconnect()
        state = defaultState()
        save()
        return publicState()
    }

    private func start(_ executable: URL, _ arguments: [String], log: URL) throws -> Process {
        AppPaths.ensureData()
        if !FileManager.default.fileExists(atPath: log.path) {
            FileManager.default.createFile(atPath: log.path, contents: nil)
        }
        let handle = try FileHandle(forWritingTo: log)
        try handle.truncate(atOffset: 0)
        logHandles.append(handle)
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        process.currentDirectoryURL = AppPaths.bin
        process.standardOutput = handle
        process.standardError = handle
        process.standardInput = FileHandle.nullDevice
        try process.run()
        return process
    }

    private func stopXray() {
        if let process = xray, process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
        xray = nil
    }

    private func ensureYgg() throws {
        if ygg?.isRunning == true { return }
        ygg = try start(AppPaths.ygg,
                        ["-useconffile", AppPaths.yggConfig.path,
                         "-socks", "127.0.0.1:\(YGG_SOCKS_PORT)"],
                        log: AppPaths.yggLog)
        try waitPort(YGG_SOCKS_PORT, timeout: 12)
        Thread.sleep(forTimeInterval: 10)
    }

    private func stopYgg() {
        if let process = ygg, process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
        ygg = nil
    }

    // MARK: - Traffic

    private func startTraffic() {
        stopTraffic()
        traffic = ["down": 0, "up": 0, "downRate": 0, "upRate": 0,
                   "prevDown": 0, "prevUp": 0, "at": Double(nowMs())]
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global())
        timer.schedule(deadline: .now() + 1, repeating: 1)
        timer.setEventHandler { [weak self] in
            guard let self = self, self.xray?.isRunning == true else { return }
            guard let sample = self.readTraffic() else { return }
            let now = Double(nowMs())
            let dt = max(0.25, (now - (self.traffic["at"] ?? now)) / 1000.0)
            if sample.0 < (self.traffic["prevDown"] ?? 0) || sample.1 < (self.traffic["prevUp"] ?? 0) {
                self.traffic["prevDown"] = 0
                self.traffic["prevUp"] = 0
            }
            self.traffic["downRate"] = max(0, sample.0 - (self.traffic["prevDown"] ?? 0)) / dt
            self.traffic["upRate"] = max(0, sample.1 - (self.traffic["prevUp"] ?? 0)) / dt
            self.traffic["down"] = sample.0
            self.traffic["up"] = sample.1
            self.traffic["prevDown"] = sample.0
            self.traffic["prevUp"] = sample.1
            self.traffic["at"] = now
        }
        timer.resume()
        trafficTimer = timer
    }

    private func stopTraffic() {
        trafficTimer?.cancel()
        trafficTimer = nil
    }

    private func readTraffic() -> (Double, Double)? {
        let process = Process()
        process.executableURL = AppPaths.xray
        process.arguments = ["api", "statsquery", "--server=127.0.0.1:\(API_PORT)"]
        process.currentDirectoryURL = AppPaths.bin
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            return nil
        }
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let stats = object["stat"] as? [[String: Any]] else { return nil }
        var down: Double = 0
        var up: Double = 0
        for item in stats {
            let name = item["name"] as? String ?? ""
            guard name.hasPrefix("inbound>>>http-in>>>") ||
                    name.hasPrefix("inbound>>>socks-in>>>") ||
                    name.hasPrefix("inbound>>>tun-in>>>") else { continue }
            let value = (item["value"] as? NSNumber)?.doubleValue ?? 0
            if name.hasSuffix(">>>downlink") { down += value }
            if name.hasSuffix(">>>uplink") { up += value }
        }
        return (down, up)
    }

    // MARK: - Logs

    func readLogs() -> [[String: Any]] {
        var result: [[String: Any]] = []
        for (source, url) in [("xray", AppPaths.xrayLog), ("ygg", AppPaths.yggLog)] {
            guard let text = try? String(contentsOf: url, encoding: .utf8) else { continue }
            let lines = text.components(separatedBy: .newlines).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
            for line in lines.suffix(250) {
                result.append(["source": source, "line": line])
            }
        }
        return Array(result.suffix(400))
    }

    private func logTail() -> String {
        guard let text = try? String(contentsOf: AppPaths.xrayLog, encoding: .utf8) else { return "" }
        return text.components(separatedBy: .newlines).suffix(8).joined(separator: "\n")
    }

    // MARK: - System proxy

    private func run(_ executable: String, _ args: [String]) -> (Int32, String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = args
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch { return (-1, "") }
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return (process.terminationStatus, String(data: data, encoding: .utf8) ?? "")
    }

    private func services() -> [String] {
        let (_, output) = run("/usr/sbin/networksetup", ["-listallnetworkservices"])
        return output.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*") }
    }

    private func proxyInfo(_ service: String, _ kind: String) -> [String: Any] {
        let (_, output) = run("/usr/sbin/networksetup", ["-get\(kind)proxy", service])
        var info: [String: Any] = ["enabled": false, "server": "", "port": ""]
        for line in output.components(separatedBy: .newlines) {
            let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let value = parts[1].trimmingCharacters(in: .whitespaces)
            if key == "Enabled" { info["enabled"] = value.lowercased() == "yes" }
            if key == "Server" { info["server"] = value }
            if key == "Port" { info["port"] = value }
        }
        return info
    }

    private func quote(_ value: String) -> String {
        return "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func runAdmin(_ commands: [String]) {
        let script = commands.joined(separator: "\n")
        let (status, _) = run("/bin/sh", ["-c", script])
        if status == 0 { return }
        let escaped = script.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        _ = run("/usr/bin/osascript", ["-e", "do shell script \"\(escaped)\" with administrator privileges"])
    }

    private func enableProxy() {
        let services = self.services()
        if services.isEmpty { return }
        if state["proxyBackup"] == nil || state["proxyBackup"] is NSNull {
            var backup: [[String: Any]] = []
            for service in services {
                backup.append([
                    "name": service,
                    "web": proxyInfo(service, "web"),
                    "secure": proxyInfo(service, "secureweb"),
                    "socks": proxyInfo(service, "socksfirewall"),
                ])
            }
            state["proxyBackup"] = ["services": backup]
            save()
        }
        var commands: [String] = []
        for service in services {
            commands.append("networksetup -setwebproxy \(quote(service)) 127.0.0.1 \(HTTP_PORT)")
            commands.append("networksetup -setsecurewebproxy \(quote(service)) 127.0.0.1 \(HTTP_PORT)")
            commands.append("networksetup -setsocksfirewallproxy \(quote(service)) 127.0.0.1 \(SOCKS_PORT)")
        }
        runAdmin(commands)
    }

    private func restoreProxy() {
        guard let backup = state["proxyBackup"] as? [String: Any],
              let services = backup["services"] as? [[String: Any]] else { return }
        var commands: [String] = []
        for item in services {
            let name = item["name"] as? String ?? ""
            for (kind, key, stateFlag) in [
                ("web", "web", "web"),
                ("secureweb", "secure", "secureweb"),
                ("socksfirewall", "socks", "socksfirewall"),
            ] {
                let info = dict(item[key])
                if (info["enabled"] as? Bool) == true {
                    commands.append("networksetup -set\(kind)proxy \(quote(name)) \(info["server"] as? String ?? "") \(info["port"] as? String ?? "0")")
                } else {
                    commands.append("networksetup -set\(stateFlag)proxystate \(quote(name)) off")
                }
            }
        }
        if !commands.isEmpty { runAdmin(commands) }
        state["proxyBackup"] = NSNull()
        save()
    }

    // MARK: - Update / auto sync

    func update() -> [String: Any] {
        do {
            guard let body = try fetchText(UPDATE_MANIFEST),
                  let data = body.data(using: .utf8),
                  let manifest = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw error("Некорректный манифест обновления")
            }
            let remote = manifest["version"] as? String ?? "0"
            guard isNewer(remote, APP_VERSION) else {
                return ["status": "latest", "version": APP_VERSION]
            }
            guard let urlString = manifest["url"] as? String,
                  let url = URL(string: urlString) else {
                throw error("В манифесте нет ссылки")
            }
            let semaphore = DispatchSemaphore(value: 0)
            var downloaded: URL?
            URLSession.shared.downloadTask(with: url) { location, _, _ in
                if let location = location {
                    let target = FileManager.default.temporaryDirectory
                        .appendingPathComponent("HyprCircuit-\(remote).dmg")
                    try? FileManager.default.removeItem(at: target)
                    try? FileManager.default.copyItem(at: location, to: target)
                    downloaded = target
                }
                semaphore.signal()
            }.resume()
            _ = semaphore.wait(timeout: .now() + 120)
            if let file = downloaded {
                onMain { NSWorkspace.shared.open(file) }
                return ["status": "updating", "version": remote]
            }
            throw error("Не удалось скачать обновление")
        } catch {
            return ["status": "error", "message": error.localizedDescription]
        }
    }

    func autoSync() {
        guard state["url"] is String else { return }
        let now = nowMs()
        if now - lastAutoSync < 5 * 60 * 1000 { return }
        lastAutoSync = now
        DispatchQueue.global().async { _ = try? self.sync() }
    }

    // MARK: - Utility

    private func readVersion() -> String {
        let process = Process()
        process.executableURL = AppPaths.xray
        process.arguments = ["version"]
        process.currentDirectoryURL = AppPaths.bin
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        do { try process.run() } catch { return "" }
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let text = String(data: data, encoding: .utf8) ?? ""
        if let range = text.range(of: "Xray\\s+([\\d.]+)", options: .regularExpression) {
            let match = String(text[range])
            return match.split(separator: " ").last.map(String.init) ?? ""
        }
        return text.components(separatedBy: .newlines).first ?? ""
    }

    private func killByName(_ name: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        process.arguments = ["-f", name]
        try? process.run()
        process.waitUntilExit()
    }

    private func waitPort(_ port: Int, timeout: Double) throws {
        let started = Date()
        while Date().timeIntervalSince(started) < timeout {
            if tcpProbe("127.0.0.1", port, timeout: 0.25) != nil { return }
            Thread.sleep(forTimeInterval: 0.2)
        }
        throw error("Xray не открыл локальный порт")
    }

    private func tcpProbe(_ host: String, _ port: Int, timeout: Double) -> Int? {
        guard port > 0 else { return nil }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(UInt16(port).bigEndian)
        let converted = host.withCString { inet_pton(AF_INET, $0, &address.sin_addr) }
        if converted != 1 { return nil }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        if fd < 0 { return nil }
        defer { close(fd) }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let started = nowMs()
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if result == 0 { return Int(nowMs() - started) }
        if errno != EINPROGRESS { return nil }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let ready = poll(&pfd, 1, Int32(timeout * 1000))
        if ready <= 0 { return nil }
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length)
        return error == 0 ? Int(nowMs() - started) : nil
    }

    private func error(_ message: String) -> NSError {
        return NSError(domain: "HyprCircuit", code: 1,
                       userInfo: [NSLocalizedDescriptionKey: message])
    }

    @discardableResult
    private func onMain<T>(_ block: () -> T) -> T {
        if Thread.isMainThread { return block() }
        return DispatchQueue.main.sync(execute: block)
    }
}

enum Crypto {
    static func sha256(_ value: String) -> String {
        // CryptoKit is not linked by default; use CommonCrypto through a small helper.
        return SHA256.hash(value)
    }
}

func isNewer(_ remote: String, _ local: String) -> Bool {
    func parts(_ value: String) -> [Int] {
        let clean = value.replacingOccurrences(of: "^v", with: "", options: [.regularExpression, .caseInsensitive])
        return clean.split(separator: ".").map { Int($0) ?? 0 }
    }
    let a = parts(remote)
    let b = parts(local)
    for index in 0..<max(a.count, b.count) {
        let left = index < a.count ? a[index] : 0
        let right = index < b.count ? b[index] : 0
        if left != right { return left > right }
    }
    return false
}
