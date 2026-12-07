import AppKit
import Foundation
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, WKScriptMessageHandler,
    NSWindowDelegate, CoreHost {
    private var window: NSWindow!
    private var webView: WKWebView!
    private var core: Core!
    private var statusItem: NSStatusItem?
    private var refreshTimer: Timer?
    private var quitting = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let icon = NSImage(contentsOf: AppPaths.icon) {
            NSApplication.shared.applicationIconImage = icon
        }
        core = Core(host: self)
        buildMenu()
        createWindow()
        createStatusItem()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            self?.updateTray()
        }
        if (core.publicState()["registered"] as? Bool) == true {
            DispatchQueue.global().async {
                _ = try? self.core.sync()
            }
        }
        if CommandLine.arguments.contains("--tun-connect") && geteuid() == 0 {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                DispatchQueue.global().async {
                    _ = try? self.core.connect()
                }
            }
        }
        if CommandLine.arguments.contains("--smoke") {
            DispatchQueue.main.asyncAfter(deadline: .now() + 6) {
                self.webView.evaluateJavaScript(
                    "typeof window.api + ':' + document.body.innerText.slice(0,160)"
                ) { result, error in
                    print("SMOKE:", result ?? error?.localizedDescription ?? "nil")
                    NSApplication.shared.terminate(nil)
                }
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        quitting = true
        _ = core.disconnect()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        core.autoSync()
    }

    private func buildMenu() {
        let main = NSMenu()

        let appItem = NSMenuItem()
        main.addItem(appItem)
        let appMenu = NSMenu()
        appItem.submenu = appMenu
        appMenu.addItem(withTitle: "О HyprCircuit",
                        action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)),
                        keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Скрыть HyprCircuit",
                        action: #selector(NSApplication.hide(_:)),
                        keyEquivalent: "h")
        appMenu.addItem(withTitle: "Выйти",
                        action: #selector(quitApp),
                        keyEquivalent: "q").target = self

        let editItem = NSMenuItem()
        main.addItem(editItem)
        let editMenu = NSMenu(title: "Правка")
        editItem.submenu = editMenu
        editMenu.addItem(withTitle: "Отменить", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "Повторить", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "Копировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "Выбрать всё", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let viewItem = NSMenuItem()
        main.addItem(viewItem)
        let viewMenu = NSMenu(title: "Вид")
        viewItem.submenu = viewMenu
        viewMenu.addItem(withTitle: "Показать окно", action: #selector(showWindow), keyEquivalent: "0").target = self

        NSApplication.shared.mainMenu = main
    }

    private func createWindow() {
        let configuration = WKWebViewConfiguration()
        configuration.userContentController.add(self, name: "api")
        webView = WKWebView(frame: .zero, configuration: configuration)
        webView.autoresizingMask = [.width, .height]

        window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 620, height: 860),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "HyprCircuit"
        window.minSize = NSSize(width: 520, height: 640)
        window.center()
        window.contentView = webView
        window.delegate = self
        window.makeKeyAndOrderFront(nil)

        let index = AppPaths.renderer.appendingPathComponent("index.html")
        webView.loadFileURL(index, allowingReadAccessTo: AppPaths.renderer)
    }

    private func createStatusItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            if let image = NSImage(contentsOf: AppPaths.renderer.appendingPathComponent("tray-32.png")) {
                image.size = NSSize(width: 18, height: 18)
                button.image = image
            } else {
                button.title = "H"
            }
        }
        statusItem = item
        updateTray()
    }

    // MARK: - CoreHost

    func sendLog(_ source: String, _ line: String) {
        sendEvent(["type": "log-line", "data": ["source": source, "line": line]])
    }

    func sendUpdate(_ status: [String: Any]) {
        sendEvent(["type": "update-status", "data": status])
    }

    func updateTray() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { self.updateTray() }
            return
        }
        guard let item = statusItem else { return }
        let state = core.publicState()
        let connected = state["connected"] as? Bool == true
        let mode = (state["mode"] as? String) == "tun" ? "TUN" : "Прокси"
        let nodes = dictArray(state["nodes"])
        let links = stringArray(state["route"])
        let selected = state["selected"] as? Int ?? 0
        let route: [String]
        if !links.isEmpty {
            route = links.compactMap { link in
                nodes.first(where: { nodeString($0, "link") == link }).map { nodeString($0, "name") }
            }
        } else if selected >= 0 && selected < nodes.count {
            route = [nodeString(nodes[selected], "name")]
        } else {
            route = []
        }
        let menu = NSMenu()
        menu.addItem(withTitle: connected ? "VPN: подключён · \(mode)" : "VPN: отключён · \(mode)",
                     action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(withTitle: route.isEmpty ? "Маршрут не выбран" : route.joined(separator: " → "),
                     action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(.separator())
        let toggle = NSMenuItem(
            title: connected ? "Отключить" : "Подключить",
            action: #selector(toggleConnect),
            keyEquivalent: ""
        )
        toggle.target = self
        menu.addItem(toggle)
        let open = NSMenuItem(title: "Открыть HyprCircuit", action: #selector(showWindow), keyEquivalent: "")
        open.target = self
        menu.addItem(open)
        let ip = NSMenuItem(title: "Проверить IP", action: #selector(checkIP), keyEquivalent: "")
        ip.target = self
        menu.addItem(ip)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Выход", action: #selector(quitApp), keyEquivalent: "")
        quit.target = self
        menu.addItem(quit)
        item.menu = menu
        item.button?.toolTip = connected ? "HyprCircuit — VPN подключён" : "HyprCircuit — VPN отключён"
    }

    func elevateApp() {
        if !Thread.isMainThread {
            DispatchQueue.main.async { self.elevateApp() }
            return
        }
        let executable = Bundle.main.executablePath ?? CommandLine.arguments[0]
        let escaped = executable.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let home = NSHomeDirectory()
        let script = "do shell script \"HYPR_HOME=\(home) \(escaped) --tun-connect\" with administrator privileges"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", script]
        try? process.run()
        quitting = true
        NSApplication.shared.terminate(nil)
    }

    @objc func quitApp() {
        quitting = true
        NSApplication.shared.terminate(nil)
    }

    // MARK: - Actions

    @objc private func toggleConnect() {
        DispatchQueue.global().async {
            do {
                if self.core.publicState()["connected"] as? Bool == true {
                    _ = self.core.disconnect()
                } else {
                    _ = try self.core.connect()
                }
            } catch {
                DispatchQueue.main.async {
                    let alert = NSAlert()
                    alert.messageText = "HyprCircuit"
                    alert.informativeText = error.localizedDescription
                    alert.runModal()
                }
            }
            DispatchQueue.main.async { self.updateTray() }
        }
    }

    @objc private func showWindow() {
        window.makeKeyAndOrderFront(nil)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    @objc private func checkIP() {
        if let url = URL(string: "https://ifconfig.me/ip") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: - WKScriptMessageHandler

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage) {
        guard message.name == "api",
              let body = message.body as? [String: Any],
              let method = body["method"] as? String else { return }
        let id = body["id"] as? Int ?? 0
        let args = body["args"] as? [Any] ?? []
        DispatchQueue.global().async {
            do {
                let value = try self.core.invoke(method, args)
                self.sendResolve(id: id, ok: true, value: value, error: nil)
            } catch {
                self.sendResolve(id: id, ok: false, value: nil, error: error.localizedDescription)
            }
        }
    }

    private func sendResolve(id: Int, ok: Bool, value: Any?, error: String?) {
        var payload: [String: Any] = ["type": "resolve", "id": id, "ok": ok]
        payload["value"] = value ?? NSNull()
        if let error = error { payload["error"] = error }
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        DispatchQueue.main.async {
            self.webView.evaluateJavaScript("window.__hyprResolve(\(json));")
        }
    }

    private func sendEvent(_ payload: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let json = String(data: data, encoding: .utf8) else { return }
        DispatchQueue.main.async {
            self.webView.evaluateJavaScript("window.__hyprEvent(\(json));")
        }
    }

    // MARK: - NSWindowDelegate

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if quitting { return true }
        sender.orderOut(nil)
        return false
    }
}
