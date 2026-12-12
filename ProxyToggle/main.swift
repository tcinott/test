// ProxyToggle — включает/выключает системный прокси macOS по хоткею.
// Живёт в строке меню (рядом с Wi-Fi и батареей), без иконки в Dock.

import Cocoa
import Carbon.HIToolbox
import ServiceManagement

// MARK: - Shell

@discardableResult
func sh(_ path: String, _ args: [String]) -> (status: Int32, out: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do { try p.run() } catch { return (-1, "\(error)") }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

let networksetup = "/usr/sbin/networksetup"

// MARK: - Proxy kinds

enum ProxyKind: String, CaseIterable {
    case web, secureweb, socksfirewall

    var title: String {
        switch self {
        case .web: return "HTTP"
        case .secureweb: return "HTTPS"
        case .socksfirewall: return "SOCKS"
        }
    }
    var getArg: String { "-get\(rawValue)proxy" }
    var setStateArg: String { "-set\(rawValue)proxystate" }
}

struct ProxyInfo {
    var enabled: Bool
    var server: String
    var port: String
}

// MARK: - Network service helpers

/// Имя активного сетевого сервиса (например, "Wi-Fi"), определённое по интерфейсу маршрута по умолчанию.
func primaryService() -> String? {
    let route = sh("/sbin/route", ["-n", "get", "default"]).out
    guard let ifLine = route.split(separator: "\n").first(where: { $0.contains("interface:") }),
          let iface = ifLine.split(separator: ":").last?.trimmingCharacters(in: .whitespaces)
    else { return nil }

    let order = sh(networksetup, ["-listnetworkserviceorder"]).out
    var lastName: String?
    for raw in order.split(separator: "\n") {
        let line = String(raw)
        if line.hasPrefix("(Hardware Port:") {
            if line.contains("Device: \(iface))") { return lastName }
        } else if line.hasPrefix("("), let r = line.range(of: ") ") {
            lastName = String(line[r.upperBound...])
        }
    }
    return nil
}

func allServices() -> [String] {
    sh(networksetup, ["-listallnetworkservices"]).out
        .split(separator: "\n")
        .map(String.init)
        .filter { !$0.hasPrefix("An asterisk") && !$0.hasPrefix("*") && !$0.isEmpty }
}

func readProxy(_ kind: ProxyKind, service: String) -> ProxyInfo {
    let out = sh(networksetup, [kind.getArg, service]).out
    var info = ProxyInfo(enabled: false, server: "", port: "")
    for line in out.split(separator: "\n") {
        let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count == 2 else { continue }
        switch parts[0] {
        case "Enabled": info.enabled = (parts[1] == "Yes")
        case "Server": info.server = parts[1]
        case "Port": info.port = parts[1]
        default: break
        }
    }
    return info
}

func shellQuote(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

/// Включает/выключает прокси. Сначала пробует без пароля; если macOS требует права администратора —
/// выполняет те же команды одним запросом пароля через osascript.
func setProxies(_ kinds: [ProxyKind], service: String, on: Bool) -> Bool {
    let state = on ? "on" : "off"
    var failed: [ProxyKind] = []
    for k in kinds {
        let r = sh(networksetup, [k.setStateArg, service, state])
        if r.status != 0 || r.out.localizedCaseInsensitiveContains("error")
            || r.out.localizedCaseInsensitiveContains("admin") {
            failed.append(k)
        }
    }
    if failed.isEmpty { return true }

    let cmd = failed
        .map { "\(networksetup) \($0.setStateArg) \(shellQuote(service)) \(state)" }
        .joined(separator: " && ")
    let escaped = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    let r = sh("/usr/bin/osascript", ["-e", "do shell script \"\(escaped)\" with administrator privileges"])
    return r.status == 0
}

// MARK: - Hotkeys

struct HotKey {
    let title: String
    let keyCode: UInt32
    let modifiers: UInt32
}

let hotKeyPresets: [HotKey] = [
    HotKey(title: "⌃⌥⌘P", keyCode: UInt32(kVK_ANSI_P), modifiers: UInt32(controlKey | optionKey | cmdKey)),
    HotKey(title: "⌃⌥P",  keyCode: UInt32(kVK_ANSI_P), modifiers: UInt32(controlKey | optionKey)),
    HotKey(title: "⌥⇧P",  keyCode: UInt32(kVK_ANSI_P), modifiers: UInt32(optionKey | shiftKey)),
    HotKey(title: "⌃⌥⌘X", keyCode: UInt32(kVK_ANSI_X), modifiers: UInt32(controlKey | optionKey | cmdKey)),
    HotKey(title: "F19",  keyCode: UInt32(kVK_F19),    modifiers: 0),
]

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu()
    private var hotKeyRef: EventHotKeyRef?
    private var timer: Timer?
    private let defaults = UserDefaults.standard

    private var service: String = "Wi-Fi"
    private var isOn = false
    private var lastInfo: [ProxyKind: ProxyInfo] = [:]

    // Настройки
    private var selectedKinds: [ProxyKind] {
        get {
            let raw = defaults.stringArray(forKey: "kinds") ?? ["web", "secureweb"]
            return ProxyKind.allCases.filter { raw.contains($0.rawValue) }
        }
        set { defaults.set(newValue.map(\.rawValue), forKey: "kinds") }
    }
    private var hotKeyIndex: Int {
        get { min(max(defaults.integer(forKey: "hotkey"), 0), hotKeyPresets.count - 1) }
        set { defaults.set(newValue, forKey: "hotkey") }
    }
    /// Пусто = определять активный сервис автоматически.
    private var fixedService: String? {
        get { defaults.string(forKey: "service") }
        set { defaults.set(newValue, forKey: "service") }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.delegate = self
        statusItem.menu = menu
        installHotKeyHandler()
        registerHotKey()
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.refresh() }
    }

    // MARK: State

    private func refresh() {
        service = fixedService ?? primaryService() ?? "Wi-Fi"
        var info: [ProxyKind: ProxyInfo] = [:]
        for k in ProxyKind.allCases { info[k] = readProxy(k, service: service) }
        lastInfo = info
        isOn = selectedKinds.contains { info[$0]?.enabled == true }
        updateIcon()
    }

    private func updateIcon() {
        guard let button = statusItem.button else { return }
        let name = isOn ? "network" : "network.slash"
        let img = NSImage(systemSymbolName: name, accessibilityDescription: isOn ? "Прокси включён" : "Прокси выключен")
        img?.isTemplate = true
        button.image = img
        button.appearsDisabled = !isOn
        button.toolTip = "Прокси: \(isOn ? "вкл" : "выкл") (\(service))"
    }

    @objc func toggle() {
        refresh()
        let kinds = selectedKinds
        guard !kinds.isEmpty else { return alert("Не выбран ни один тип прокси", "Выберите HTTP, HTTPS или SOCKS в меню.") }

        let target = !isOn
        if target {
            let missing = kinds.filter { (lastInfo[$0]?.server ?? "").isEmpty }
            if missing.count == kinds.count {
                return alert("Адрес прокси не задан",
                             "Укажите сервер и порт в Системных настройках → Сеть → \(service) → Подробнее → Прокси.")
            }
        }
        if !setProxies(kinds, service: service, on: target) {
            NSSound.beep()
        }
        refresh()
    }

    private func alert(_ title: String, _ text: String) {
        NSApp.activate(ignoringOtherApps: true)
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        a.runModal()
    }

    // MARK: Hotkey

    private func installHotKeyHandler() {
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, _, userData in
            guard let userData else { return noErr }
            let app = Unmanaged<AppDelegate>.fromOpaque(userData).takeUnretainedValue()
            DispatchQueue.main.async { app.toggle() }
            return noErr
        }, 1, &spec, Unmanaged.passUnretained(self).toOpaque(), nil)
    }

    private func registerHotKey() {
        if let ref = hotKeyRef { UnregisterEventHotKey(ref); hotKeyRef = nil }
        let hk = hotKeyPresets[hotKeyIndex]
        let id = EventHotKeyID(signature: OSType(0x50585954), id: 1) // 'PXYT'
        let status = RegisterEventHotKey(hk.keyCode, hk.modifiers, id, GetApplicationEventTarget(), 0, &hotKeyRef)
        if status != noErr {
            alert("Не удалось назначить \(hk.title)", "Сочетание уже занято другим приложением. Выберите другое в меню.")
        }
    }

    // MARK: Menu

    func menuWillOpen(_ menu: NSMenu) {
        refresh()
        rebuildMenu()
    }

    private func rebuildMenu() {
        menu.removeAllItems()

        let header = NSMenuItem(title: "Прокси: \(isOn ? "ВКЛ" : "ВЫКЛ") — \(service)", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)

        for k in ProxyKind.allCases {
            let i = lastInfo[k] ?? ProxyInfo(enabled: false, server: "", port: "")
            let addr = i.server.isEmpty ? "не задан" : "\(i.server):\(i.port)"
            let item = NSMenuItem(title: "   \(k.title): \(addr)\(i.enabled ? "  ●" : "")", action: nil, keyEquivalent: "")
            item.isEnabled = false
            menu.addItem(item)
        }

        menu.addItem(.separator())
        let t = NSMenuItem(title: isOn ? "Выключить прокси" : "Включить прокси", action: #selector(toggle), keyEquivalent: "")
        t.target = self
        menu.addItem(t)
        menu.addItem(.separator())

        // Типы прокси
        let kindsMenu = NSMenu()
        for k in ProxyKind.allCases {
            let i = NSMenuItem(title: k.title, action: #selector(toggleKind(_:)), keyEquivalent: "")
            i.target = self
            i.representedObject = k.rawValue
            i.state = selectedKinds.contains(k) ? .on : .off
            kindsMenu.addItem(i)
        }
        let kindsItem = NSMenuItem(title: "Переключать типы", action: nil, keyEquivalent: "")
        kindsItem.submenu = kindsMenu
        menu.addItem(kindsItem)

        // Хоткей
        let hkMenu = NSMenu()
        for (idx, hk) in hotKeyPresets.enumerated() {
            let i = NSMenuItem(title: hk.title, action: #selector(chooseHotKey(_:)), keyEquivalent: "")
            i.target = self
            i.tag = idx
            i.state = idx == hotKeyIndex ? .on : .off
            hkMenu.addItem(i)
        }
        let hkItem = NSMenuItem(title: "Горячая клавиша: \(hotKeyPresets[hotKeyIndex].title)", action: nil, keyEquivalent: "")
        hkItem.submenu = hkMenu
        menu.addItem(hkItem)

        // Сетевой сервис
        let svcMenu = NSMenu()
        let auto = NSMenuItem(title: "Автоматически", action: #selector(chooseService(_:)), keyEquivalent: "")
        auto.target = self
        auto.state = fixedService == nil ? .on : .off
        svcMenu.addItem(auto)
        svcMenu.addItem(.separator())
        for s in allServices() {
            let i = NSMenuItem(title: s, action: #selector(chooseService(_:)), keyEquivalent: "")
            i.target = self
            i.representedObject = s
            i.state = fixedService == s ? .on : .off
            svcMenu.addItem(i)
        }
        let svcItem = NSMenuItem(title: "Сетевой сервис", action: nil, keyEquivalent: "")
        svcItem.submenu = svcMenu
        menu.addItem(svcItem)

        if #available(macOS 13.0, *) {
            let login = NSMenuItem(title: "Запускать при входе", action: #selector(toggleLogin), keyEquivalent: "")
            login.target = self
            login.state = SMAppService.mainApp.status == .enabled ? .on : .off
            menu.addItem(login)
        }

        let net = NSMenuItem(title: "Настройки сети…", action: #selector(openNetworkSettings), keyEquivalent: "")
        net.target = self
        menu.addItem(net)

        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Выйти", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
    }

    @objc private func toggleKind(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String, let k = ProxyKind(rawValue: raw) else { return }
        var kinds = selectedKinds
        if let idx = kinds.firstIndex(of: k) { kinds.remove(at: idx) } else { kinds.append(k) }
        selectedKinds = kinds
        refresh()
    }

    @objc private func chooseHotKey(_ sender: NSMenuItem) {
        hotKeyIndex = sender.tag
        registerHotKey()
    }

    @objc private func chooseService(_ sender: NSMenuItem) {
        fixedService = sender.representedObject as? String
        refresh()
    }

    @objc private func toggleLogin() {
        guard #available(macOS 13.0, *) else { return }
        do {
            if SMAppService.mainApp.status == .enabled {
                try SMAppService.mainApp.unregister()
            } else {
                try SMAppService.mainApp.register()
            }
        } catch {
            alert("Не удалось изменить автозапуск", error.localizedDescription)
        }
    }

    @objc private func openNetworkSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.Network-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }
}

// Управление автозапуском из терминала:
//   /Applications/ProxyToggle.app/Contents/MacOS/ProxyToggle --enable-login-item | --disable-login-item
if #available(macOS 13.0, *) {
    let args = CommandLine.arguments
    if args.contains("--enable-login-item") || args.contains("--disable-login-item") {
        do {
            if args.contains("--enable-login-item") { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            print("Автозапуск: \(SMAppService.mainApp.status == .enabled ? "включён" : "выключен")")
            exit(0)
        } catch {
            print("Ошибка: \(error.localizedDescription)")
            exit(1)
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
