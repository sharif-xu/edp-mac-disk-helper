import AppKit
import DiskArbitration
import Foundation
import NetFS
import Security
import IOKit

struct AppFailure: Error { let message: String }

func mountFinder(port: Int, password: String, writable: Bool) throws -> String {
    let url = URL(string: "http://127.0.0.1:\(port)/ntfs")! as CFURL
    let options = NSMutableDictionary(dictionary: ["AllowLoopback": true, "UIOption": "NoUI", "ForceNewSession": true])
    let flags = NSMutableDictionary(dictionary: ["MountFlags": writable ? 0 : Int(MNT_RDONLY), "SoftMount": true])
    var mounts: Unmanaged<CFArray>?
    let status = NetFSMountURLSync(url, nil, "edp" as CFString, password as CFString, options, flags, &mounts)
    guard status == 0, let paths = mounts?.takeRetainedValue() as? [String], let path = paths.first else {
        throw AppFailure(message: "访达连接失败（\(status)）。")
    }
    return path
}

func unmountFinder(_ path: String) -> Bool {
    let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
    p.arguments = ["unmount", path]; p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
    do { try p.run(); p.waitUntilExit(); return p.terminationStatus == 0 } catch { return false }
}

func registryIdentity(forTarget target: String) -> UInt64? {
    let bsdName = (target as NSString).lastPathComponent
    guard let matching = IOBSDNameMatching(kIOMainPortDefault, 0, bsdName) else { return nil }
    let entry = IOServiceGetMatchingService(kIOMainPortDefault, matching)
    guard entry != 0 else { return nil }
    defer { IOObjectRelease(entry) }
    var identity: UInt64 = 0
    guard IORegistryEntryGetRegistryEntryID(entry, &identity) == KERN_SUCCESS else { return nil }
    return identity
}

func isPartitionAncestor(_ partitionBSD: String, childOfWholeDiskIdentity wholeIdentity: UInt64) -> Bool {
    let partName = (partitionBSD as NSString).lastPathComponent
    guard let matching = IOBSDNameMatching(kIOMainPortDefault, 0, partName) else { return false }
    let entry = IOServiceGetMatchingService(kIOMainPortDefault, matching)
    guard entry != 0 else { return false }
    
    var current = entry
    var found = false
    while true {
        var parent: io_registry_entry_t = 0
        let kr = IORegistryEntryGetParentEntry(current, kIOServicePlane, &parent)
        IOObjectRelease(current)
        if kr != KERN_SUCCESS || parent == 0 {
            break
        }
        var pId: UInt64 = 0
        if IORegistryEntryGetRegistryEntryID(parent, &pId) == KERN_SUCCESS && pId == wholeIdentity {
            IOObjectRelease(parent)
            found = true
            break
        }
        current = parent
    }
    return found
}

enum StartupUnmountStatus {
    case unmounted
    case notMounted
    case deviceGone
    case busyInUse
    case failed
}

func unmountStartupPartitionStrict(forDiskWholeBSD: String?, expectedIdentity: UInt64?) -> (attempted: Bool, success: Bool, status: StartupUnmountStatus, message: String) {
    guard let wholeBSD = forDiskWholeBSD, !wholeBSD.isEmpty else {
        return (false, true, .deviceGone, "设备已断开。")
    }
    let diskName = (wholeBSD as NSString).lastPathComponent
    guard diskName.range(of: "^disk[0-9]+$", options: .regularExpression) != nil else {
        return (false, false, .failed, "非法的磁盘标识符：\(wholeBSD)。")
    }
    guard let expectedId = expectedIdentity else {
        return (false, true, .deviceGone, "设备已断开。")
    }
    guard let currentIdentity = registryIdentity(forTarget: wholeBSD), currentIdentity == expectedId else {
        return (true, true, .deviceGone, "U 盘已拔出，启动区已不存在。")
    }

    let p = Process(), out = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
    p.arguments = ["list", "-plist", diskName]
    p.standardOutput = out; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
    do {
        try p.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        guard p.terminationStatus == 0,
              let info = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let disks = info["AllDisksAndPartitions"] as? [[String: Any]] else {
            if registryIdentity(forTarget: wholeBSD) != expectedId {
                return (true, true, .deviceGone, "U 盘已拔出，启动区已不存在。")
            }
            return (true, false, .failed, "未能获取磁盘分区表。")
        }
        var targets = [(id: String, mount: String)]()
        for d in disks {
            let dId = d["DeviceIdentifier"] as? String ?? ""
            if dId == diskName {
                if let parts = d["Partitions"] as? [[String: Any]] {
                    for part in parts {
                        let volName = part["VolumeName"] as? String ?? ""
                        let devId = part["DeviceIdentifier"] as? String ?? ""
                        let mount = part["MountPoint"] as? String ?? ""
                        if volName == "启动区" {
                            if !devId.isEmpty && !mount.isEmpty {
                                guard isPartitionAncestor(devId, childOfWholeDiskIdentity: expectedId) else {
                                    return (true, false, .failed, "检测到启动区分区（\(devId)）不属于目标设备拓扑，终止操作。")
                                }
                                targets.append((devId, mount))
                            }
                        }
                    }
                }
            }
        }
        if targets.isEmpty {
            return (false, true, .notMounted, "启动区分区未处于挂载状态。")
        }
        var allOk = true
        var failDescs = [String]()
        for t in targets {
            let unmountProcess = Process()
            unmountProcess.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
            unmountProcess.arguments = ["unmount", t.id]
            unmountProcess.standardOutput = FileHandle.nullDevice
            unmountProcess.standardError = FileHandle.nullDevice
            try unmountProcess.run()
            unmountProcess.waitUntilExit()
            if unmountProcess.terminationStatus != 0 {
                allOk = false
                failDescs.append("启动区（\(t.id)）卸载失败：该分区文件正被其他程序打开占用。")
            }
        }
        if allOk {
            let desc = targets.count > 1 ? "\(targets.count) 个启动区分区已安全卸载。" : "启动区分区已安全卸载。"
            return (true, true, .unmounted, desc)
        } else {
            return (true, false, .busyInUse, failDescs.joined(separator: " "))
        }
    } catch {
        return (true, false, .failed, "执行分区卸载异常：\(error.localizedDescription)")
    }
}

final class Backend {
    static func identity(_ disk: String) throws -> String {
        let resources = Bundle.main.resourceURL!, process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = resources.appendingPathComponent("edp-engine-server")
        process.arguments = [resources.appendingPathComponent("EdpEngine.dylib").path]
        process.standardInput = input; process.standardOutput = output; process.standardError = FileHandle.nullDevice
        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline:.now()+8,execute:timeout)
        defer { timeout.cancel() }
        var data = try JSONSerialization.data(withJSONObject:["op":"identity","disk":disk]);data.append(10)
        try input.fileHandleForWriting.write(contentsOf:data);input.fileHandleForWriting.closeFile()
        let result = output.fileHandleForReading.readDataToEndOfFile();process.waitUntilExit()
        guard let value = try JSONSerialization.jsonObject(with:result) as? [String:Any],
              let identity = value["device_id"] as? String else { throw AppFailure(message:"未能识别 U 盘，密码仍可手动输入。") }
        return identity
    }

    let process = Process(), input = Pipe(), output = Pipe()
    private let stateLock = NSLock()
    private let writeLock = NSLock()
    private let replySemaphore = DispatchSemaphore(value: 0)
    private var replyQueue = [Result<[String: Any], Error>]()
    private var eofReached = false
    private var activeProgressHandler: (([String: Any]) -> Void)?
    private var _onAsyncProgress: (([String: Any]) -> Void)?

    var onAsyncProgress: (([String: Any]) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _onAsyncProgress
        }
        set {
            stateLock.lock()
            _onAsyncProgress = newValue
            stateLock.unlock()
        }
    }

    init() throws {
        let resources = Bundle.main.resourceURL!
        process.executableURL = resources.appendingPathComponent("PythonRuntime/bin/python3.12")
        process.arguments = [resources.appendingPathComponent("backend.py").path]
        var env = ProcessInfo.processInfo.environment
        env["PYTHONPATH"] = resources.appendingPathComponent("vendor").path
        env["PYTHONDONTWRITEBYTECODE"] = "1"; env["PYTHONNOUSERSITE"] = "1"
        env.removeValue(forKey: "PYTHONHOME"); process.environment = env
        process.standardInput = input; process.standardOutput = output; process.standardError = FileHandle.nullDevice
        try process.run()
        startReaderThread()
    }

    private func startReaderThread() {
        let handle = output.fileHandleForReading
        let fd = handle.fileDescriptor
        let thread = Thread { [weak self] in
            var readBuffer = Data()
            var readOffset = 0
            var scratch = [UInt8](repeating: 0, count: 65536)
            while true {
                let bytesRead = scratch.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(fd, base, rawBuf.count)
                }
                if bytesRead < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if bytesRead == 0 {
                    break
                }
                scratch.withUnsafeBufferPointer { ptr in
                    if let base = ptr.baseAddress {
                        readBuffer.append(base, count: bytesRead)
                    }
                }
                while readOffset < readBuffer.count,
                      let newlineIndex = readBuffer[readOffset...].firstIndex(of: 10) {
                    var lineEnd = newlineIndex
                    if lineEnd > readOffset && readBuffer[lineEnd - 1] == 13 {
                        lineEnd -= 1
                    }
                    let lineData = Data(readBuffer[readOffset..<lineEnd])
                    readOffset = newlineIndex + 1
                    if lineData.isEmpty { continue }
                    guard let self = self else { return }
                    self.processLine(lineData)
                }
                if readOffset == readBuffer.count {
                    readBuffer.removeAll(keepingCapacity: readBuffer.count <= 1048576)
                    readOffset = 0
                } else if readOffset >= 65536 && readOffset * 2 >= readBuffer.count {
                    readBuffer = Data(readBuffer[readOffset...])
                    readOffset = 0
                }
            }
            _ = handle
            self?.markEOF()
        }
        thread.name = "local.edp.ntfs.backend-pipe-reader"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    private func processLine(_ line: Data) {
        guard let result = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else {
            stateLock.lock()
            replyQueue.append(.failure(AppFailure(message: "文件助手响应异常。")))
            stateLock.unlock()
            replySemaphore.signal()
            return
        }
        if result["progress"] as? Bool == true {
            stateLock.lock()
            let asyncCb = _onAsyncProgress
            let activeCb = activeProgressHandler
            stateLock.unlock()
            if result["source"] as? String == "finder" {
                asyncCb?(result)
            } else if let activeCb {
                activeCb(result)
            } else {
                asyncCb?(result)
            }
            return
        }
        stateLock.lock()
        replyQueue.append(.success(result))
        stateLock.unlock()
        replySemaphore.signal()
    }

    private func markEOF() {
        stateLock.lock()
        eofReached = true
        stateLock.unlock()
        replySemaphore.signal()
    }

    func send(_ value: [String: Any]) throws {
        var data = try JSONSerialization.data(withJSONObject: value); data.append(10)
        writeLock.lock()
        defer { writeLock.unlock() }
        try input.fileHandleForWriting.write(contentsOf: data)
    }

    func reply(progress: (([String: Any]) -> Void)? = nil) throws -> [String: Any] {
        stateLock.lock()
        activeProgressHandler = progress
        stateLock.unlock()
        defer {
            stateLock.lock()
            activeProgressHandler = nil
            stateLock.unlock()
        }

        while true {
            stateLock.lock()
            if !replyQueue.isEmpty {
                let next = replyQueue.removeFirst()
                stateLock.unlock()
                let result = try next.get()
                guard result["ok"] as? Bool == true else {
                    throw AppFailure(message: result["error"] as? String ?? "操作失败。")
                }
                return result
            }
            if eofReached {
                stateLock.unlock()
                throw AppFailure(message: "U 盘连接已中断，请重新登录。")
            }
            stateLock.unlock()

            replySemaphore.wait()
        }
    }

    func close() {
        stateLock.lock()
        _onAsyncProgress = nil
        activeProgressHandler = nil
        stateLock.unlock()
        try? input.fileHandleForWriting.close()
    }
}

final class Browser: NSObject, NSApplicationDelegate, NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate {
    static func dynamicColor(light: NSColor, dark: NSColor) -> NSColor {
        return NSColor(name: nil, dynamicProvider: { appearance in
            let match = appearance.bestMatch(from: [.aqua, .darkAqua])
            return match == .darkAqua ? dark : light
        })
    }
    var window: NSWindow!
    let devices = NSPopUpButton(frame: .zero, pullsDown: false)
    let refresh = NSButton(title: "刷新设备", target: nil, action: nil)
    let area = NSSegmentedControl(labels: ["交换区", "保密区"], trackingMode: .selectOne, target: nil, action: nil)
    let password = NSSecureTextField()
    let passwordPlain = NSTextField()
    let togglePasswordEye = NSButton(frame: .zero)
    var isPasswordVisible = false
    let remember = NSButton(checkboxWithTitle:"记住密码", target:nil, action:nil)
    let passwordSettings = NSButton(title:"密码设置", target:nil, action:nil)
    let fillPassword = NSButton(title:"填入已存密码", target:nil, action:nil)
    let passwordStore = PasswordStore()
    let autoOpen = NSButton(checkboxWithTitle:"插入 U 盘时自动打开",target:nil,action:nil)
    var autoOpenMenuItem: NSMenuItem?
    var pendingInsertedDisk: String?
    var deviceID: String?, credentialGeneration = 0, autofillPending = false
    var filesystem = ""
    let connect = NSButton(title: "连接 U 盘", target: nil, action: nil)

    let connectedBanner = NSBox()
    let connectedStatusDot = NSImageView()
    let connectedStatusLabel = NSTextField(labelWithString: "已连接 · NTFS · 可读写")
    let recoverJournalBtn = NSButton(title: "修复日志并恢复读写", target: nil, action: nil)
    let openFinderBtn = NSButton(title: "在访达中打开", target: nil, action: nil)
    let disconnectBtn = NSButton(title: "退出登录", target: nil, action: nil)

    let refreshDirBtn = NSButton(title: "刷新", target: nil, action: nil)
    let importBtn = NSPopUpButton(frame: .zero, pullsDown: false)
    let exportBtn = NSPopUpButton(frame: .zero, pullsDown: false)
    let mkdirBtn = NSButton(title: "新建文件夹", target: nil, action: nil)
    let renameBtn = NSButton(title: "重命名", target: nil, action: nil)
    let removeBtn = NSButton(title: "删除", target: nil, action: nil)

    let checkWrite = NSButton(title: "检测写入状态", target: nil, action: nil)
    let parentBtn = NSButton(title: "上一级", target: nil, action: nil)
    let replaceBtn = NSButton(title: "替换文件…", target: nil, action: nil)

    let emptyState = NSTextField(labelWithString: "连接后，即可浏览 U 盘文件")
    let location = NSTextField(labelWithString: "/")
    let status = NSTextField(wrappingLabelWithString: "文件操作完成后，请先退出登录")
    let credit = NSTextField(labelWithString: "国网江西电科院开发 · 版本号 v1.3.0")
    let zipFoldersCheck = NSButton(checkboxWithTitle: "文件夹打包为 ZIP 导入", target: nil, action: nil)
    let mountFinderCheck = NSButton(checkboxWithTitle: "连接时挂载到访达", target: nil, action: nil)
    let table = NSTableView()

    let progressCard = NSBox()
    let progressTitleLabel = NSTextField(labelWithString: "")
    let progressDetailLabel = NSTextField(labelWithString: "")
    let progressBar = NSProgressIndicator()
    let cancelProgressBtn = NSButton(title: "取消", target: nil, action: nil)
    var tableInnerStack: NSStackView!
    var progressCardWidthConstraint: NSLayoutConstraint?
    var progressSpinnerAnimating = false
    var progressStartTime: CFAbsoluteTime = 0
    var progressLastUpdateTime: CFAbsoluteTime = 0
    var progressPhaseKey: String = ""
    var progressBaseBytes: Int64 = 0
    var progressLastBytes: Int64 = 0

    var diskPaths = [String](), entries = [[String: Any]](), path = "/"
    var backend: Backend?, busy = false, initial: [String: Any]?, isMockLogged = false
    var finderMount: String?
    var sessionPassword = ""
    var sessionGeneration = 0
    var mountingFinder = false
    var writeAvailable = false, writeReason = "", canRecover = false
    var freeBytes: Int64 = 0, totalBytes: Int64 = 0
    var identityCache = [String: (regId: UInt64, deviceId: String)]()
    var daSession: DASession?
    let formatter: DateFormatter = { let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd HH:mm"; return f }()

    var currentConnectedDisk: String?
    var currentConnectedIdentity: UInt64?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        let menu = NSMenu(), appMenu = NSMenu(), item = NSMenuItem()
        let settingsItem = appMenu.addItem(withTitle:"密码设置…",action:#selector(showPasswordSettings),keyEquivalent:",")
        settingsItem.target = self;appMenu.addItem(.separator())
        let autoItem = appMenu.addItem(withTitle:"插入 U 盘时自动打开",action:#selector(toggleAutoOpen),keyEquivalent:"")
        autoItem.target = self;autoOpenMenuItem = autoItem;appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出文件助手", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        item.submenu = appMenu; menu.addItem(item)
        let edit = NSMenu(title:"编辑"), editItem = NSMenuItem(title:"编辑",action:nil,keyEquivalent:"")
        for (title, action, key) in [("剪切",#selector(NSText.cut(_:)),"x"),("复制",#selector(NSText.copy(_:)),"c"),("粘贴",#selector(NSText.paste(_:)),"v"),("全选",#selector(NSResponder.selectAll(_:)),"a")] {
            edit.addItem(withTitle:title,action:action,keyEquivalent:key)
        }
        editItem.submenu = edit;menu.addItem(editItem);NSApp.mainMenu = menu

        window = NSWindow(contentRect: NSRect(x:0,y:0,width:1080,height:760),
                          styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        window.title = "EDP 多格式读写助手"
        window.isReleasedWhenClosed = false
        window.minSize = NSSize(width:980,height:700)
        window.titlebarAppearsTransparent = true
        window.backgroundColor = .windowBackgroundColor
        window.delegate = self

        let view = window.contentView!

        func text(_ value: String, size: CGFloat = 13, weight: NSFont.Weight = .regular, secondary: Bool = false) -> NSTextField {
            let field = NSTextField(labelWithString:value);field.font = .systemFont(ofSize:size,weight:weight)
            if secondary { field.textColor = .secondaryLabelColor };return field
        }
        func space() -> NSView { let v = NSView();v.setContentHuggingPriority(.init(1),for:.horizontal);return v }
        func row(_ views: [NSView], spacing: CGFloat = 10) -> NSStackView {
            let stack = NSStackView(views:views);stack.orientation = .horizontal;stack.alignment = .centerY;stack.spacing = spacing;return stack
        }
        func column(_ views: [NSView], spacing: CGFloat = 12) -> NSStackView {
            let stack = NSStackView(views:views);stack.orientation = .vertical;stack.alignment = .leading;stack.spacing = spacing
            for child in views { child.widthAnchor.constraint(equalTo:stack.widthAnchor).isActive = true };return stack
        }
        func card(_ content: NSView, radius: CGFloat = 12, bg: NSColor = .controlBackgroundColor) -> NSBox {
            let box = NSBox();box.boxType = .custom;box.titlePosition = .noTitle;box.cornerRadius = radius
            box.borderWidth = 1.0;box.borderColor = .separatorColor;box.fillColor = bg
            box.contentViewMargins = NSSize(width:16,height:14)
            let host = box.contentView!;host.addSubview(content);content.translatesAutoresizingMaskIntoConstraints = false
            NSLayoutConstraint.activate([content.leadingAnchor.constraint(equalTo:host.leadingAnchor),content.trailingAnchor.constraint(equalTo:host.trailingAnchor),content.topAnchor.constraint(equalTo:host.topAnchor),content.bottomAnchor.constraint(equalTo:host.bottomAnchor)])
            return box
        }
        func setup(_ b: NSButton, _ action: Selector, symbol: String? = nil) {
            b.bezelStyle = .rounded;b.target = self;b.action = action;b.controlSize = .regular
            if let symbol { b.image = NSImage(systemSymbolName:symbol,accessibilityDescription:nil);b.imagePosition = .imageLeading }
        }

        let appIcon = NSImageView()
        if let iconImg = NSImage(systemSymbolName: "externaldrive.badge.checkmark", accessibilityDescription: nil) {
            appIcon.image = iconImg
        }
        appIcon.contentTintColor = .controlAccentColor
        appIcon.symbolConfiguration = .init(pointSize: 36, weight: .semibold)
        appIcon.widthAnchor.constraint(equalToConstant: 44).isActive = true
        appIcon.heightAnchor.constraint(equalToConstant: 44).isActive = true

        let titleLabel = text("EDP 多格式读写助手", size: 22, weight: .bold)
        let subTitle = text("安全连接 · 访达读写", size: 13, secondary: true)
        let titleCol = column([titleLabel, subTitle], spacing: 3)

        autoOpen.target = self; autoOpen.action = #selector(toggleAutoOpen); autoOpen.font = .systemFont(ofSize: 13)
        autoOpen.setContentCompressionResistancePriority(.required, for: .horizontal); syncAutoOpen()

        let headerRow = row([appIcon, titleCol, space(), autoOpen], spacing: 14)

        devices.target = self; devices.action = #selector(credentialSelectionChanged)
        devices.widthAnchor.constraint(greaterThanOrEqualToConstant: 220).isActive = true
        area.target = self; area.action = #selector(credentialSelectionChanged); area.selectedSegment = 0

        setup(refresh, #selector(refreshDevices), symbol: "arrow.clockwise")

        password.placeholderString = "请输入分区密码"
        password.font = .systemFont(ofSize: 13)
        password.target = self; password.action = #selector(toggle)
        password.heightAnchor.constraint(equalToConstant: 28).isActive = true
        password.setContentHuggingPriority(.init(1), for: .horizontal)

        passwordPlain.placeholderString = "请输入分区密码"
        passwordPlain.font = .systemFont(ofSize: 13)
        passwordPlain.target = self; passwordPlain.action = #selector(toggle)
        passwordPlain.heightAnchor.constraint(equalToConstant: 28).isActive = true
        passwordPlain.setContentHuggingPriority(.init(1), for: .horizontal)
        passwordPlain.isHidden = true

        togglePasswordEye.bezelStyle = .inline
        togglePasswordEye.isBordered = false
        togglePasswordEye.image = NSImage(systemSymbolName: "eye", accessibilityDescription: "显示明文密码")
        togglePasswordEye.target = self; togglePasswordEye.action = #selector(togglePasswordVisibility)
        togglePasswordEye.widthAnchor.constraint(equalToConstant: 22).isActive = true

        let pwdContainer = row([password, passwordPlain, togglePasswordEye], spacing: 4)
        pwdContainer.widthAnchor.constraint(greaterThanOrEqualToConstant: 200).isActive = true

        connect.bezelStyle = .rounded
        connect.title = "连接 U 盘"
        connect.bezelColor = .controlAccentColor
        connect.contentTintColor = .white
        connect.target = self; connect.action = #selector(toggle)
        connect.keyEquivalent = "\r"
        connect.widthAnchor.constraint(equalToConstant: 110).isActive = true

        remember.font = .systemFont(ofSize: 12)
        passwordSettings.font = .systemFont(ofSize: 12)
        passwordSettings.isBordered = false
        setup(passwordSettings, #selector(showPasswordSettings))

        fillPassword.font = .systemFont(ofSize: 12)
        fillPassword.isBordered = false
        setup(fillPassword, #selector(fillStoredPassword))

        let authControlsRow = row([
            text("存储设备", size: 14, weight: .medium),
            devices,
            refresh,
            space(),
            area,
            space(),
            pwdContainer,
            connect
        ], spacing: 10)

        mountFinderCheck.font = .systemFont(ofSize: 12)
        mountFinderCheck.target = self
        mountFinderCheck.action = #selector(toggleMountFinderPref)
        let mountPref = UserDefaults.standard.object(forKey: "EDPMountFinderOnConnect") as? Bool ?? false
        mountFinderCheck.state = mountPref ? .on : .off

        let authSubRow = row([
            mountFinderCheck,
            space(),
            remember,
            text("｜", size: 11, secondary: true),
            fillPassword,
            text("｜", size: 11, secondary: true),
            passwordSettings
        ], spacing: 6)

        let topAuthCard = card(column([authControlsRow, authSubRow], spacing: 8), radius: 10)

        connectedBanner.boxType = .custom
        connectedBanner.cornerRadius = 8
        connectedBanner.fillColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.91, green: 0.97, blue: 0.92, alpha: 1.0),
            dark: NSColor(calibratedRed: 0.10, green: 0.25, blue: 0.14, alpha: 1.0)
        )
        connectedBanner.borderWidth = 1.0
        connectedBanner.borderColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.72, green: 0.88, blue: 0.75, alpha: 1.0),
            dark: NSColor(calibratedRed: 0.18, green: 0.42, blue: 0.24, alpha: 1.0)
        )
        connectedBanner.contentViewMargins = NSSize(width: 14, height: 10)

        connectedStatusDot.image = NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: nil)
        connectedStatusDot.contentTintColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.16, green: 0.65, blue: 0.27, alpha: 1.0),
            dark: .systemGreen
        )
        connectedStatusDot.symbolConfiguration = .init(pointSize: 18, weight: .semibold)
        connectedStatusLabel.font = .systemFont(ofSize: 14, weight: .medium)
        connectedStatusLabel.textColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.12, green: 0.50, blue: 0.20, alpha: 1.0),
            dark: NSColor(calibratedRed: 0.70, green: 0.95, blue: 0.75, alpha: 1.0)
        )

        recoverJournalBtn.bezelStyle = .rounded
        recoverJournalBtn.title = "修复日志并恢复读写"
        setup(recoverJournalBtn, #selector(showRecoverJournalDialog), symbol: "wrench.and.screwdriver.fill")
        recoverJournalBtn.bezelColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.85, green: 0.50, blue: 0.10, alpha: 1.0),
            dark: .systemOrange
        )
        recoverJournalBtn.contentTintColor = .white

        openFinderBtn.bezelStyle = .rounded
        openFinderBtn.title = "在访达中打开"
        setup(openFinderBtn, #selector(openInFinder), symbol: "macwindow.on.rectangle")
        openFinderBtn.bezelColor = .controlAccentColor
        openFinderBtn.contentTintColor = .white

        disconnectBtn.bezelStyle = .rounded
        disconnectBtn.title = "退出登录"
        setup(disconnectBtn, #selector(toggle), symbol: "eject")

        let bannerContent = row([
            connectedStatusDot,
            connectedStatusLabel,
            space(),
            recoverJournalBtn,
            openFinderBtn,
            disconnectBtn
        ], spacing: 10)

        let bannerHost = connectedBanner.contentView!
        bannerHost.addSubview(bannerContent)
        bannerContent.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            bannerContent.leadingAnchor.constraint(equalTo: bannerHost.leadingAnchor),
            bannerContent.trailingAnchor.constraint(equalTo: bannerHost.trailingAnchor),
            bannerContent.topAnchor.constraint(equalTo: bannerHost.topAnchor),
            bannerContent.bottomAnchor.constraint(equalTo: bannerHost.bottomAnchor)
        ])
        connectedBanner.isHidden = true

        setup(refreshDirBtn, #selector(refreshDirectory), symbol: "arrow.clockwise")
        refreshDirBtn.title = "刷新"

        importBtn.removeAllItems()
        importBtn.addItem(withTitle: "导入 ⌵")
        importBtn.menu?.addItem(withTitle: "导入文件…", action: #selector(importItem), keyEquivalent: "")
        importBtn.menu?.addItem(withTitle: "导入文件夹…", action: #selector(importFolderItem), keyEquivalent: "")
        for item in importBtn.itemArray { item.target = self }
        importBtn.bezelStyle = .rounded

        exportBtn.removeAllItems()
        exportBtn.addItem(withTitle: "导出 ⌵")
        exportBtn.menu?.addItem(withTitle: "导出到 Mac…", action: #selector(copyItem), keyEquivalent: "")
        exportBtn.menu?.addItem(withTitle: "打开文件副本", action: #selector(openItem), keyEquivalent: "")
        for item in exportBtn.itemArray { item.target = self }
        exportBtn.bezelStyle = .rounded

        setup(mkdirBtn, #selector(createFolder), symbol: "folder.badge.plus")
        mkdirBtn.title = "新建文件夹"

        setup(renameBtn, #selector(renameItem), symbol: "pencil")
        renameBtn.title = "重命名"

        setup(removeBtn, #selector(deleteItem), symbol: "trash")
        removeBtn.title = "删除"
        removeBtn.contentTintColor = .systemRed

        setup(parentBtn, #selector(goParent), symbol: "arrow.up")
        setup(replaceBtn, #selector(replaceItem), symbol: "arrow.triangle.2.circlepath")
        setup(checkWrite, #selector(detectWrite), symbol: "checkmark.shield")

        let actionsRow = row([
            refreshDirBtn,
            parentBtn,
            importBtn,
            exportBtn,
            mkdirBtn,
            renameBtn,
            replaceBtn,
            removeBtn,
            space(),
            checkWrite
        ], spacing: 8)

        location.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        location.textColor = .secondaryLabelColor

        zipFoldersCheck.font = .systemFont(ofSize: 12)
        zipFoldersCheck.target = self
        zipFoldersCheck.action = #selector(toggleZipFoldersPref)
        let zipPref = UserDefaults.standard.object(forKey: "EDPZipFoldersOnImport") as? Bool ?? true
        zipFoldersCheck.state = zipPref ? .on : .off

        let tableHeaderRow = row([location, space(), zipFoldersCheck], spacing: 10)

        progressCard.boxType = .custom
        progressCard.titlePosition = .noTitle
        progressCard.cornerRadius = 8
        progressCard.borderWidth = 1.0
        progressCard.contentViewMargins = NSSize(width: 14, height: 9)
        progressCard.translatesAutoresizingMaskIntoConstraints = false
        progressCard.heightAnchor.constraint(equalToConstant: 56).isActive = true
        progressCard.setContentHuggingPriority(.required, for: .vertical)
        progressCard.setContentCompressionResistancePriority(.required, for: .vertical)
        applyProgressCardAppearance()

        progressTitleLabel.font = .systemFont(ofSize: 12.5, weight: .medium)
        progressTitleLabel.textColor = .labelColor
        progressTitleLabel.lineBreakMode = .byTruncatingMiddle
        progressTitleLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        progressTitleLabel.setContentHuggingPriority(.init(240), for: .horizontal)

        progressDetailLabel.font = .monospacedDigitSystemFont(ofSize: 12, weight: .regular)
        progressDetailLabel.textColor = .secondaryLabelColor
        progressDetailLabel.alignment = .right
        progressDetailLabel.lineBreakMode = .byClipping
        progressDetailLabel.setContentCompressionResistancePriority(.required, for: .horizontal)
        progressDetailLabel.setContentHuggingPriority(.required, for: .horizontal)

        progressBar.style = .bar
        progressBar.controlSize = .regular
        progressBar.minValue = 0
        progressBar.maxValue = 100
        progressBar.doubleValue = 0
        progressBar.isIndeterminate = false
        progressBar.usesThreadedAnimation = true

        cancelProgressBtn.bezelStyle = .rounded
        cancelProgressBtn.controlSize = .small
        cancelProgressBtn.target = self
        cancelProgressBtn.action = #selector(cancelActiveOperation)
        cancelProgressBtn.isHidden = true

        let progressTopRow = row([progressTitleLabel, space(), progressDetailLabel, cancelProgressBtn], spacing: 10)
        let progressStack = column([progressTopRow, progressBar], spacing: 6)
        let progressHost = progressCard.contentView!
        progressHost.addSubview(progressStack)
        progressStack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            progressStack.leadingAnchor.constraint(equalTo: progressHost.leadingAnchor),
            progressStack.trailingAnchor.constraint(equalTo: progressHost.trailingAnchor),
            progressStack.topAnchor.constraint(equalTo: progressHost.topAnchor),
            progressStack.bottomAnchor.constraint(equalTo: progressHost.bottomAnchor)
        ])

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.borderType = .noBorder
        scroll.drawsBackground = false
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 210).isActive = true

        for (id, title, width) in [("name","名称",440.0),("type","类型",110.0),("size","大小",120.0),("modified","修改时间",180.0)] {
            let col = NSTableColumn(identifier:NSUserInterfaceItemIdentifier(id))
            col.title = title
            col.width = width
            col.minWidth = id == "name" ? 200 : 70
            table.addTableColumn(col)
        }
        table.backgroundColor = .controlBackgroundColor
        table.rowHeight = 34
        table.style = .inset
        table.columnAutoresizingStyle = .lastColumnOnlyAutoresizingStyle
        table.usesAlternatingRowBackgroundColors = false
        table.dataSource = self
        table.delegate = self
        table.target = self
        table.doubleAction = #selector(openItem)
        table.allowsMultipleSelection = true
        table.registerForDraggedTypes([.fileURL])
        scroll.documentView = table

        let tableContextMenu = NSMenu()
        tableContextMenu.addItem(withTitle: "打开副本", action: #selector(openItem), keyEquivalent: "")
        tableContextMenu.addItem(withTitle: "导出到 Mac…", action: #selector(copyItem), keyEquivalent: "")
        tableContextMenu.addItem(.separator())
        tableContextMenu.addItem(withTitle: "新建文件夹", action: #selector(createFolder), keyEquivalent: "")
        tableContextMenu.addItem(withTitle: "重命名", action: #selector(renameItem), keyEquivalent: "")
        tableContextMenu.addItem(withTitle: "替换文件…", action: #selector(replaceItem), keyEquivalent: "")
        tableContextMenu.addItem(.separator())
        let delContext = tableContextMenu.addItem(withTitle: "删除", action: #selector(deleteItem), keyEquivalent: "")
        delContext.target = self
        for item in tableContextMenu.items { item.target = self }
        table.menu = tableContextMenu

        let fileContainer = NSView()
        fileContainer.addSubview(scroll)
        scroll.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: fileContainer.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: fileContainer.trailingAnchor),
            scroll.topAnchor.constraint(equalTo: fileContainer.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: fileContainer.bottomAnchor)
        ])

        emptyState.font = .systemFont(ofSize: 14)
        emptyState.textColor = .tertiaryLabelColor
        emptyState.translatesAutoresizingMaskIntoConstraints = false
        fileContainer.addSubview(emptyState)
        NSLayoutConstraint.activate([
            emptyState.centerXAnchor.constraint(equalTo: fileContainer.centerXAnchor),
            emptyState.centerYAnchor.constraint(equalTo: fileContainer.centerYAnchor)
        ])

        tableInnerStack = column([actionsRow, progressCard, tableHeaderRow, fileContainer], spacing: 10)
        progressCardWidthConstraint = tableInnerStack.constraints.first {
            ($0.firstItem === progressCard && $0.secondItem === tableInnerStack) ||
            ($0.firstItem === tableInnerStack && $0.secondItem === progressCard)
        }
        hideProgress()

        let tableCard = card(tableInnerStack, radius: 10)
        tableCard.setContentHuggingPriority(.init(1), for: .vertical)

        status.font = .systemFont(ofSize: 12)
        status.textColor = .secondaryLabelColor
        credit.font = .systemFont(ofSize: 12)
        credit.textColor = .tertiaryLabelColor

        let statusIcon = NSImageView(image: NSImage(systemSymbolName: "info.circle", accessibilityDescription: nil)!)
        statusIcon.contentTintColor = .secondaryLabelColor
        statusIcon.widthAnchor.constraint(equalToConstant: 15).isActive = true
        statusIcon.heightAnchor.constraint(equalToConstant: 15).isActive = true

        let footerRow = row([statusIcon, status, space(), credit], spacing: 6)

        let mainStack = column([
            headerRow,
            topAuthCard,
            connectedBanner,
            tableCard,
            footerRow
        ], spacing: 12)

        view.addSubview(mainStack)
        mainStack.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            mainStack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 20),
            mainStack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -20),
            mainStack.topAnchor.constraint(equalTo: view.topAnchor, constant: 18),
            mainStack.bottomAnchor.constraint(equalTo: view.bottomAnchor, constant: -14)
        ])

        refreshDevices(); controls()
        window.center(); window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        window.makeFirstResponder(password)

        if CommandLine.arguments.contains("--mock-demo") || CommandLine.arguments.contains("--mock-recoverable") {
            let isRecoverableMock = CommandLine.arguments.contains("--mock-recoverable")
            self.isMockLogged = true
            self.filesystem = "NTFS"
            self.writeAvailable = !isRecoverableMock
            self.canRecover = isRecoverableMock
            if isRecoverableMock {
                self.writeReason = "NTFS 2.0 事务日志未刷新（Windows 快速启动或异常断电）。当前只读保护，可使用内置日志恢复。"
                self.status.stringValue = self.writeReason
            }
            self.diskPaths = ["/dev/disk4s1"]
            self.devices.removeAllItems()
            self.devices.addItem(withTitle: "EDP 加密 U 盘 (disk4s1)")
            self.currentConnectedDisk = "disk4s1"
            self.entries = [
                ["name": "工作总结与报告", "directory": true, "size": 0, "modified": 1731200000],
                ["name": "2026年第四季度工作规划.docx", "directory": false, "size": 1048576, "modified": 1731210000],
                ["name": "实验测试数据分析.xlsx", "directory": false, "size": 2097152, "modified": 1731215000],
                ["name": "系统演示文稿.pptx", "directory": false, "size": 5242880, "modified": 1731220000],
                ["name": "技术规格说明书.pdf", "directory": false, "size": 3145728, "modified": 1731225000],
                ["name": "发布安装包归档.zip", "directory": false, "size": 15728640, "modified": 1731230000]
            ]
            self.connectedBanner.isHidden = false
            self.table.reloadData()
            self.controls()
            if CommandLine.arguments.contains("--mock-progress") {
                self.setProgressCardVisible(true)
                self.setBarDeterminate(22.3)
                self.progressTitleLabel.stringValue = "[1/3] 阶段 4/4 · 正在回读校验 U 盘数据：发布安装包归档.zip"
                self.progressDetailLabel.stringValue = "128.4 MB / 575.0 MB · 42.6 MB/s · 22%"
                self.status.stringValue = "[1/3] 阶段 4/4 · 正在回读校验 U 盘数据：发布安装包归档.zip（128.4 MB / 575.0 MB · 42.6 MB/s · 22%）"
            }
        }

        func captureScreenWindow(to targetPath: String) {
            guard let contentView = self.window.contentView else { return }
            if let rep = contentView.bitmapImageRepForCachingDisplay(in: contentView.bounds) {
                contentView.cacheDisplay(in: contentView.bounds, to: rep)
                if let png = rep.representation(using: .png, properties: [:]) {
                    try? png.write(to: URL(fileURLWithPath: targetPath))
                    print("Content view captured to \(targetPath)")
                }
            }
        }

        if let idx = CommandLine.arguments.firstIndex(of: "--switch-test"), idx + 1 < CommandLine.arguments.count {
            let outDir = CommandLine.arguments[idx + 1]
            try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                NSApp.appearance = NSAppearance(named: .aqua)
                self.window.contentView?.needsDisplay = true
                self.controls()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                    captureScreenWindow(to: (outDir as NSString).appendingPathComponent("mode_light.png"))
                    NSApp.appearance = NSAppearance(named: .darkAqua)
                    self.window.contentView?.needsDisplay = true
                    self.controls()
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                        captureScreenWindow(to: (outDir as NSString).appendingPathComponent("mode_dark.png"))
                        NSApp.appearance = NSAppearance(named: .aqua)
                        self.window.contentView?.needsDisplay = true
                        self.controls()
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                            captureScreenWindow(to: (outDir as NSString).appendingPathComponent("mode_switched_back_light.png"))
                            print("Dynamic appearance switch test passed!")
                            exit(0)
                        }
                    }
                }
            }
        } else if let idx = CommandLine.arguments.firstIndex(of: "--screenshot"), idx + 1 < CommandLine.arguments.count {
            let outPath = CommandLine.arguments[idx + 1]
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                captureScreenWindow(to: outPath)
                if CommandLine.arguments.contains("--auto-exit") {
                    exit(0)
                }
            }
        }
    }

    @objc func togglePasswordVisibility() {
        isPasswordVisible.toggle()
        if isPasswordVisible {
            passwordPlain.stringValue = password.stringValue
            passwordPlain.isHidden = false
            password.isHidden = true
            togglePasswordEye.image = NSImage(systemSymbolName: "eye.slash", accessibilityDescription: "隐藏密码")
            window.makeFirstResponder(passwordPlain)
        } else {
            password.stringValue = passwordPlain.stringValue
            password.isHidden = false
            passwordPlain.isHidden = true
            togglePasswordEye.image = NSImage(systemSymbolName: "eye", accessibilityDescription: "显示明文密码")
            window.makeFirstResponder(password)
        }
    }

    func syncPasswordText() {
        if isPasswordVisible {
            password.stringValue = passwordPlain.stringValue
        } else {
            passwordPlain.stringValue = password.stringValue
        }
    }

    @objc func toggleZipFoldersPref() {
        UserDefaults.standard.set(zipFoldersCheck.state == .on, forKey: "EDPZipFoldersOnImport")
    }

    @objc func toggleMountFinderPref() {
        UserDefaults.standard.set(mountFinderCheck.state == .on, forKey: "EDPMountFinderOnConnect")
    }

    @objc func openInFinder() {
        if let mount = finderMount {
            NSWorkspace.shared.open(URL(fileURLWithPath: mount))
            return
        }
        guard let currentBackend = backend, !busy, !mountingFinder else { return }
        let gen = sessionGeneration
        let pwd = sessionPassword
        let writable = writeAvailable
        busy = true
        mountingFinder = true
        controls()
        status.stringValue = "正在启动访达挂载服务…"
        showIndeterminateProgress(title: "正在挂载到访达…", detail: "请稍候…")
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try currentBackend.send(["op": "start_webdav"])
                let reply = try currentBackend.reply { _ in }
                guard let port = reply["port"] as? Int else {
                    throw AppFailure(message: "访达服务未能启动。")
                }
                let mount = try mountFinder(port: port, password: pwd, writable: writable)
                DispatchQueue.main.async {
                    guard self.sessionGeneration == gen, self.backend === currentBackend else {
                        DispatchQueue.global(qos: .utility).async { _ = unmountFinder(mount) }
                        return
                    }
                    self.busy = false
                    self.mountingFinder = false
                    self.hideProgress()
                    self.finderMount = mount
                    self.status.stringValue = "已挂载到访达。"
                    self.controls()
                    NSWorkspace.shared.open(URL(fileURLWithPath: mount))
                }
            } catch {
                DispatchQueue.main.async {
                    guard self.sessionGeneration == gen, self.backend === currentBackend else { return }
                    self.busy = false
                    self.mountingFinder = false
                    self.hideProgress()
                    self.status.stringValue = (error as? AppFailure)?.message ?? "访达挂载失败，请稍后重试。"
                    self.controls()
                }
            }
        }
    }

    func diskutil(_ args: [String]) throws -> [String: Any] {
        let p = Process(), out = Pipe(); p.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil"); p.arguments = args
        p.standardOutput = out; p.standardError = FileHandle.nullDevice; p.standardInput = FileHandle.nullDevice
        try p.run()
        let timeout = DispatchWorkItem { if p.isRunning { p.terminate() } }
        DispatchQueue.global().asyncAfter(deadline:.now()+5,execute:timeout)
        let data = out.fileHandleForReading.readDataToEndOfFile();p.waitUntilExit();timeout.cancel()
        guard p.terminationStatus == 0 else { throw AppFailure(message:"设备响应超时，请重新插入 U 盘后刷新。") }
        return (try PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] ?? [:]
    }

    func syncAutoOpen() {
        let enabled = AutoOpenSettings().isConfigured()
        autoOpen.state = enabled ? .on : .off;autoOpenMenuItem?.state = autoOpen.state
    }

    @objc func toggleAutoOpen() {
        guard !busy else { return }
        let enable = !AutoOpenSettings().isConfigured()
        busy = true;controls()
        status.stringValue = enable ? "正在启用插入 U 盘时自动打开…" : "正在关闭自动打开…"
        DispatchQueue.global(qos:.userInitiated).async {
            var message: String
            do {
                try AutoOpenSettings().setEnabled(enable)
                message = enable ? "已开启：插入 EDP 加密 U 盘时自动打开助手。" : "已关闭自动打开，后台监听已停止。"
            } catch { message = error.localizedDescription }
            let result = message
            DispatchQueue.main.async { self.busy = false;self.syncAutoOpen();self.controls();self.status.stringValue = result }
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls {
            guard let disk = insertedDisk(url) else { continue }
            if window == nil { pendingInsertedDisk = disk }
            else { openInsertedDisk(disk) }
        }
    }

    func openInsertedDisk(_ disk: String) {
        window.makeKeyAndOrderFront(nil);NSApp.activate(ignoringOtherApps:true)
        guard backend == nil else { return }
        if busy { pendingInsertedDisk = disk;return }
        refreshDevicesThen(disk)
    }

    @objc func credentialSelectionChanged() {
        loadCredentials(interactive:false)
    }

    @objc func fillStoredPassword() {
        loadCredentials(interactive:true)
    }

    func loadCredentials(interactive: Bool) {
        guard backend == nil, !busy else { return }
        credentialGeneration += 1
        let generation = credentialGeneration, index = devices.indexOfSelectedItem
        deviceID = nil; password.stringValue = ""; passwordPlain.stringValue = ""; remember.state = .off
        guard diskPaths.indices.contains(index) else { autofillPending = false; controls(); return }
        let disk = diskPaths[index], kind = area.selectedSegment == 0 ? 2 : 4
        let currentRegId = registryIdentity(forTarget: disk)
        let cachedIdentity: String? = (currentRegId != nil && identityCache[disk]?.regId == currentRegId) ? identityCache[disk]?.deviceId : nil
        autofillPending = true;controls()
        DispatchQueue.global(qos:.userInitiated).async {
            let identity = cachedIdentity ?? (try? Backend.identity(disk))
            var value: String?, remembered = false, message = ""
            do {
                if let identity {
                    value = try self.passwordStore.load(PasswordStore.account(device:identity,kind:kind),interactive:interactive)
                    remembered = value != nil
                }
                if value == nil { value = try self.passwordStore.load("default",interactive:interactive) }
                if value != nil { message = remembered ? "已填入记住的密码，点击连接即可。" : "已填入默认密码，点击连接即可。" }
                else if identity == nil { message = "未能识别加密盘信息，请确认插好 U 盘后刷新。" }
            } catch { message = "钥匙串未能自动读取。可点击“填入已存密码”或手动输入。" }
            let stored = value, wasRemembered = remembered, hint = message
            DispatchQueue.main.async {
                guard self.credentialGeneration == generation, self.backend == nil else { return }
                if let identity, let currentRegId {
                    self.identityCache[disk] = (currentRegId, identity)
                }
                self.deviceID = identity;self.autofillPending = false
                if self.password.stringValue.isEmpty, let stored {
                    self.password.stringValue = stored
                    self.passwordPlain.stringValue = stored
                    self.remember.state = wasRemembered ? .on : .off
                }
                if !hint.isEmpty { self.status.stringValue = hint }
                self.controls()
            }
        }
    }

    @objc func showPasswordSettings() {
        guard !busy else { return }
        let alert = NSAlert();alert.messageText = "密码设置"
        alert.informativeText = "默认密码用于自动填入；此分区记住的密码优先。密码保存在本机登录钥匙串中。\n勾选“记住密码”并成功连接后会保存；取消勾选并连接会清除此分区的已记密码。"
        let field = NSSecureTextField(frame:NSRect(x:0,y:0,width:380,height:28))
        field.placeholderString = "输入新的默认密码（不会修改 U 盘密码）"
        alert.accessoryView = field;alert.window.initialFirstResponder = field
        for title in ["保存默认密码","清除默认密码","忘记此分区密码","取消"] { alert.addButton(withTitle:title) }
        let answer = alert.runModal()
        guard answer != NSApplication.ModalResponse(rawValue:1003) else { return }
        let value = field.stringValue;field.stringValue = ""
        if answer == .alertFirstButtonReturn && value.isEmpty { status.stringValue = "请输入要保存的默认密码。";return }
        let identity = deviceID, kind = area.selectedSegment == 0 ? 2 : 4
        if answer == .alertThirdButtonReturn && identity == nil { status.stringValue = "请先选择可识别的 EDP U 盘。";return }
        credentialGeneration += 1;autofillPending = false;busy = true;controls()
        DispatchQueue.global(qos:.userInitiated).async {
            var message = ""
            do {
                if answer == .alertFirstButtonReturn { try self.passwordStore.save(value,account:"default");message = "默认密码已保存到本机钥匙串。" }
                else if answer == .alertSecondButtonReturn { try self.passwordStore.remove("default");message = "默认密码已清除。" }
                else if let identity { try self.passwordStore.remove(PasswordStore.account(device:identity,kind:kind));message = "此分区记住的密码已清除。" }
            } catch { message = error.localizedDescription }
            let result = message
            DispatchQueue.main.async {
                self.busy = false;self.status.stringValue = result;self.controls()
                if self.backend == nil { self.credentialSelectionChanged() }
            }
        }
    }

    @objc func refreshDevices() { refreshDevicesThen(nil) }
    func refreshDevicesThen(_ preferredDisk: String?) {
        guard backend == nil, !busy else { return }
        busy = true;controls();status.stringValue = "正在查找 U 盘…"
        DispatchQueue.global(qos:.userInitiated).async {
            var found = [(String,String)](), failure = ""
            do {
                let disks = try self.diskutil(["list","-plist","external","physical"])["AllDisksAndPartitions"] as? [[String:Any]] ?? []
                for disk in disks {
                    guard let id = disk["DeviceIdentifier"] as? String else { continue }
                    guard let da = DASessionCreate(kCFAllocatorDefault),
                          let device = DADiskCreateFromBSDName(kCFAllocatorDefault,da,"/dev/"+id),
                          let info = DADiskCopyDescription(device) as? [String:Any],isExternalUSBWhole(info) else { continue }
                    found.append(("/dev/"+id,"\(info["DADeviceModel"] as? String ?? "USB")（\(id)）"))
                }
            } catch { failure = (error as? AppFailure)?.message ?? "设备查询失败，请检查连接后刷新。" }
            let values = found, message = failure
            DispatchQueue.main.async {
                self.busy = false;self.diskPaths = values.map { $0.0 };self.devices.removeAllItems()
                for value in values { self.devices.addItem(withTitle:value.1) }
                if values.isEmpty { self.devices.addItem(withTitle:"未发现 USB 存储设备") }
                self.status.stringValue = !message.isEmpty ? message : values.isEmpty ? "请插入 EDP 加密 U 盘后点击刷新设备。" : "文件操作完成后，请先退出登录"
                let selected = self.pendingInsertedDisk ?? preferredDisk;self.pendingInsertedDisk = nil
                if let selected, let index = self.diskPaths.firstIndex(of:selected) { self.devices.selectItem(at:index) }
                self.controls()
                if let initial = self.initial {
                    self.credentialGeneration += 1;self.autofillPending = false
                    if let disk = initial["disk"] as? String, let index = self.diskPaths.firstIndex(of:disk) { self.devices.selectItem(at:index) }
                    self.area.selectedSegment = (initial["kind"] as? Int) == 4 ? 1 : 0
                    self.password.stringValue = initial["password"] as? String ?? ""
                    self.passwordPlain.stringValue = self.password.stringValue
                    self.initial = nil;self.toggle()
                } else { self.credentialSelectionChanged() }
            }
        }
    }

    func applyProgressCardAppearance() {
        progressCard.fillColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.95, green: 0.97, blue: 1.00, alpha: 1.0),
            dark: NSColor(calibratedRed: 0.13, green: 0.18, blue: 0.26, alpha: 1.0)
        )
        progressCard.borderColor = Browser.dynamicColor(
            light: NSColor(calibratedRed: 0.78, green: 0.86, blue: 0.98, alpha: 1.0),
            dark: NSColor(calibratedRed: 0.22, green: 0.34, blue: 0.52, alpha: 1.0)
        )
        progressCard.needsDisplay = true
    }

    func setProgressCardVisible(_ visible: Bool) {
        if progressCard.isHidden == !visible { return }
        progressCard.isHidden = !visible
        if visible, let parent = progressCard.superview ?? tableInnerStack {
            if progressCard.superview === parent, progressCardWidthConstraint?.isActive != true {
                let c = progressCard.widthAnchor.constraint(equalTo: parent.widthAnchor)
                c.isActive = true
                progressCardWidthConstraint = c
            }
        }
    }

    func setBarIndeterminate() {
        if !progressBar.isIndeterminate {
            progressBar.isIndeterminate = true
        }
        if !progressSpinnerAnimating {
            progressBar.startAnimation(nil)
            progressSpinnerAnimating = true
        }
    }

    func setBarDeterminate(_ percentage: Double) {
        if progressSpinnerAnimating {
            progressBar.stopAnimation(nil)
            progressSpinnerAnimating = false
        }
        if progressBar.isIndeterminate {
            progressBar.isIndeterminate = false
        }
        progressBar.doubleValue = min(100.0, max(0.0, percentage))
    }

    func showIndeterminateProgress(title: String, detail: String = "请稍候…") {
        setProgressCardVisible(true)
        setBarIndeterminate()
        progressTitleLabel.stringValue = title
        progressDetailLabel.stringValue = detail
    }

    func hideProgress() {
        if progressSpinnerAnimating {
            progressBar.stopAnimation(nil)
            progressSpinnerAnimating = false
        }
        progressBar.isIndeterminate = false
        progressBar.doubleValue = 0
        progressTitleLabel.stringValue = ""
        progressDetailLabel.stringValue = ""
        progressPhaseKey = ""
        progressBaseBytes = 0
        progressLastBytes = 0
        progressStartTime = 0
        progressLastUpdateTime = 0
        cancelProgressBtn.isHidden = true
        cancelProgressBtn.isEnabled = true
        setProgressCardVisible(false)
    }

    @objc func cancelActiveOperation() {
        guard let backend else { return }
        cancelProgressBtn.isEnabled = false
        cancelProgressBtn.title = "正在取消…"
        status.stringValue = "正在安全取消当前操作…"
        try? backend.send(["op": "cancel"])
    }

    func startDisconnectMonitor(forWholeDiskBSD diskPath: String) {
        stopDisconnectMonitor()
        let targetName = (diskPath as NSString).lastPathComponent
        guard !targetName.isEmpty, let session = DASessionCreate(kCFAllocatorDefault) else { return }
        DASessionSetDispatchQueue(session, DispatchQueue.main)
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        let callback: DADiskDisappearedCallback = { disk, context in
            guard let context, let bsd = DADiskGetBSDName(disk) else { return }
            let name = String(cString: bsd)
            let browser = Unmanaged<Browser>.fromOpaque(context).takeUnretainedValue()
            if let connected = browser.currentConnectedDisk,
               (connected as NSString).lastPathComponent == name {
                browser.handleUnexpectedDisconnect(reason: "检测到 U 盘（\(name)）已被物理拔出，已自动安全清理当前会话。")
            }
        }
        let match: [String: Any] = [kDADiskDescriptionMediaBSDNameKey as String: targetName]
        DARegisterDiskDisappearedCallback(session, match as CFDictionary, callback, ctx)
        self.daSession = session
    }

    func stopDisconnectMonitor() {
        if let session = daSession {
            DASessionSetDispatchQueue(session, nil)
            daSession = nil
        }
    }

    func handleUnexpectedDisconnect(reason: String) {
        stopDisconnectMonitor()
        sessionGeneration += 1
        mountingFinder = false
        sessionPassword = ""
        let staleMount = finderMount
        let staleBackend = backend
        finderMount = nil
        backend = nil
        currentConnectedDisk = nil
        currentConnectedIdentity = nil
        busy = false
        hideProgress()
        filesystem = ""
        entries = []
        table.reloadData()
        path = "/"
        location.stringValue = "/"
        writeAvailable = false
        writeReason = ""
        freeBytes = 0
        totalBytes = 0
        controls()
        status.stringValue = reason
        DispatchQueue.global(qos: .utility).async {
            if let staleMount { _ = unmountFinder(staleMount) }
            staleBackend?.close()
        }
        refreshDevices()
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "U 盘连接已断开"
        alert.informativeText = reason
        alert.addButton(withTitle: "确定")
        alert.runModal()
    }

    private func int64Val(_ dict: [String: Any], _ key: String) -> Int64? {
        guard let raw = dict[key], !(raw is Bool) else { return nil }
        if let n = raw as? NSNumber { return n.int64Value }
        if let i = raw as? Int64 { return i }
        if let i = raw as? Int { return Int64(i) }
        return nil
    }

    private func intVal(_ dict: [String: Any], _ key: String) -> Int? {
        guard let v = int64Val(dict, key) else { return nil }
        return Int(v)
    }

    func formatBytes(_ bytes: Int64) -> String {
        let b = max(0, bytes)
        if b < 1024 { return "\(b) B" }
        if b < 1024 * 1024 { return String(format: "%.1f KB", Double(b) / 1024.0) }
        if b < 1024 * 1024 * 1024 { return String(format: "%.1f MB", Double(b) / (1024.0 * 1024.0)) }
        return String(format: "%.2f GB", Double(b) / (1024.0 * 1024.0 * 1024.0))
    }

    func handleProgressEvent(_ progress: [String: Any], isAsyncFinder: Bool) {
        let rawPhase = progress["phase"] as? String ?? ""
        let source = progress["source"] as? String ?? (isAsyncFinder ? "finder" : "app")
        let isFinder = (source == "finder")
        let subphase = progress["subphase"] as? String
        let customMessage = (progress["message"] as? String).flatMap { $0.isEmpty ? nil : $0 }

        let rawName = (progress["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? (progress["path"] as? String).map { ($0 as NSString).lastPathComponent }.flatMap { $0.isEmpty || $0 == "/" ? nil : $0 }
            ?? ""
        let nameSuffix = rawName.isEmpty ? "" : "：\(rawName)"

        if rawPhase == "finder_done" {
            let ok = (progress["ok"] as? Bool) ?? true
            let displayName = rawName.isEmpty ? "文件" : rawName
            let errSuffix = (!ok ? (progress["error"] as? String).flatMap { $0.isEmpty ? nil : "（\($0)）" } : nil) ?? ""
            let summary = ok ? "访达写入并读回校验完成：\(displayName)" : "访达写入未完成：\(displayName)\(errSuffix)"
            if !busy {
                hideProgress()
                status.stringValue = summary
                if backend != nil {
                    browse(path, preserveStatus: summary)
                }
            } else {
                status.stringValue = summary
            }
            return
        }

        let indexVal = intVal(progress, "index")
        let totalItemsVal = intVal(progress, "total_items")
        let batchPrefix: String
        if let idx = indexVal {
            batchPrefix = "[\(idx)/\(max(1, totalItemsVal ?? 1))] "
        } else {
            batchPrefix = ""
        }
        let finderPrefix = isFinder ? "访达写入 · " : ""

        let curBytes = int64Val(progress, "bytes")
        let totalBytes = int64Val(progress, "total_bytes")
        let doneSteps = int64Val(progress, "done")
        let totalSteps = int64Val(progress, "total")

        let effectivePhase = rawPhase.isEmpty && curBytes != nil ? "export" : rawPhase
        let now = CFAbsoluteTimeGetCurrent()
        let phaseKey = "\(source)|\(effectivePhase)|\(subphase ?? "")|\(indexVal ?? 0)|\(rawName)"

        var speedString = ""
        if let b = curBytes {
            if phaseKey != progressPhaseKey || b < progressLastBytes {
                let prevUpdate = progressLastUpdateTime
                progressPhaseKey = phaseKey
                if b == 0 {
                    progressStartTime = now
                    progressBaseBytes = 0
                } else if prevUpdate > 0 && (now - prevUpdate) < 1.0 {
                    progressStartTime = prevUpdate
                    progressBaseBytes = 0
                } else {
                    progressStartTime = now
                    progressBaseBytes = b
                }
            }
            progressLastBytes = b
            let elapsed = now - progressStartTime
            let deltaBytes = b - progressBaseBytes
            if b > 0 && deltaBytes > 0 && elapsed >= 0.15 {
                let mbps = Double(deltaBytes) / (1024.0 * 1024.0) / elapsed
                if mbps >= 0.05 {
                    speedString = String(format: "%.1f MB/s", mbps)
                }
            }
        } else if phaseKey != progressPhaseKey {
            progressPhaseKey = phaseKey
            progressStartTime = now
            progressBaseBytes = 0
            progressLastBytes = 0
        }
        progressLastUpdateTime = now

        let isV3 = (progress["protocol"] as? String == "v3")
        let title: String
        switch effectivePhase {
        case "connect":
            title = customMessage ?? "正在校验分区密码与设备身份…"
        case "recover_tx":
            if subphase == "rollback_write" {
                title = "检测到上次未完成的写入，正在恢复原扇区…"
            } else if subphase == "rollback_verify" {
                title = "正在校验已恢复扇区完整性…"
            } else {
                title = "检测到上次未完成的写入，正在安全核对扇区…"
            }
        case "check_write":
            title = "正在检查分区文件系统与读写状态…"
        case "batch":
            title = "\(batchPrefix)准备处理\(nameSuffix)…"
        case "pack_zip":
            title = "\(batchPrefix)阶段 1/3 · 正在打包文件夹为 ZIP\(nameSuffix)"
        case "stage":
            title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 1/3 · 准备写入数据\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 1/4 · 写入本地暂存\(nameSuffix)"
        case "verify_stage":
            title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 1/3 · 准备写入数据\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 2/4 · 校验暂存文件完整性\(nameSuffix)"
        case "seal":
            title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 1/3 · 准备写入数据\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 3/4 · 加密扇区与生成恢复备份\(nameSuffix)"
        case "write":
            if subphase == "flushing" {
                title = "\(finderPrefix)\(batchPrefix)阶段 2/3 · 正在同步 U 盘闪存缓存…\(nameSuffix)"
            } else if subphase == "precheck" || customMessage != nil {
                let stepDesc = (subphase == "precheck") ? "核对写入前扇区状态" : (customMessage ?? "核对写入前扇区状态")
                title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 2/3 · \(stepDesc)\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 4/4 · \(stepDesc)\(nameSuffix)"
            } else {
                title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 2/3 · 加密并写入 U 盘\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 4/4 · 正在写入 U 盘扇区\(nameSuffix)"
            }
        case "verify_disk":
            title = isV3 ? "\(finderPrefix)\(batchPrefix)阶段 3/3 · 回读校验 U 盘数据\(nameSuffix)" : "\(finderPrefix)\(batchPrefix)阶段 4/4 · 正在回读校验 U 盘数据\(nameSuffix)"
        case "export":
            title = "\(batchPrefix)正在导出到 Mac\(nameSuffix)"
        case "recover":
            title = "正在处理 NTFS 事务日志…"
        default:
            title = customMessage ?? "\(finderPrefix)\(batchPrefix)正在处理\(nameSuffix)…"
        }

        setProgressCardVisible(true)
        progressTitleLabel.stringValue = title
        let cancellable = !isFinder && ["export", "batch", "pack_zip", "stage", "verify_stage", "seal"].contains(effectivePhase)
        let nonCancellableActive = !isFinder && ["write", "verify_disk", "recover_tx", "recover"].contains(effectivePhase)
        if cancellable {
            cancelProgressBtn.isHidden = false
            cancelProgressBtn.isEnabled = true
            cancelProgressBtn.title = "取消"
        } else if nonCancellableActive {
            cancelProgressBtn.isHidden = false
            cancelProgressBtn.isEnabled = false
            cancelProgressBtn.title = "写入中…"
        } else {
            cancelProgressBtn.isHidden = true
        }

        var detail = ""
        if subphase == "precheck", (curBytes ?? 0) == 0, (doneSteps ?? 0) == 0 {
            setBarIndeterminate()
            if let tb = totalBytes, tb > 0 {
                detail = "待写入 \(formatBytes(tb)) · 请稍候…"
            } else {
                detail = "请稍候…"
            }
        } else if let tb = totalBytes, tb > 0 {
            let cb = max(0, min(tb, curBytes ?? 0))
            let pct = Double(cb) * 100.0 / Double(tb)
            setBarDeterminate(pct)
            var parts = ["\(formatBytes(cb)) / \(formatBytes(tb))"]
            if !speedString.isEmpty { parts.append(speedString) }
            parts.append(String(format: "%.0f%%", pct))
            detail = parts.joined(separator: " · ")
        } else if let ts = totalSteps, ts > 0 {
            let ds = max(0, min(ts, doneSteps ?? 0))
            let pct = Double(ds) * 100.0 / Double(ts)
            setBarDeterminate(pct)
            var parts = [String]()
            if let cb = curBytes, cb > 0 {
                parts.append(formatBytes(cb))
            } else {
                parts.append("\(ds)/\(ts)")
            }
            if !speedString.isEmpty { parts.append(speedString) }
            parts.append(String(format: "%.0f%%", pct))
            detail = parts.joined(separator: " · ")
        } else if let cb = curBytes, cb > 0 {
            setBarIndeterminate()
            var parts = [formatBytes(cb)]
            if !speedString.isEmpty { parts.append(speedString) }
            detail = parts.joined(separator: " · ")
        } else if effectivePhase == "batch", let idx = indexVal, let totalItems = totalItemsVal, totalItems > 1 {
            let pct = Double(max(0, idx - 1)) * 100.0 / Double(totalItems)
            setBarDeterminate(pct)
            detail = "第 \(idx) / \(totalItems) 项"
        } else {
            setBarIndeterminate()
            detail = "请稍候…"
        }

        progressDetailLabel.stringValue = detail
        if detail.isEmpty || detail == "请稍候…" {
            status.stringValue = title
        } else {
            status.stringValue = "\(title)（\(detail)）"
        }
    }

    func controls() {
        applyProgressCardAppearance()
        let logged = backend != nil || isMockLogged
        connectedBanner.isHidden = !logged

        devices.isEnabled = !logged && !busy; refresh.isEnabled = devices.isEnabled
        area.isEnabled = devices.isEnabled; password.isEnabled = devices.isEnabled; passwordPlain.isEnabled = devices.isEnabled
        connect.isEnabled = !busy && (logged || !diskPaths.isEmpty)
        connect.title = logged ? "已连接" : "连接 U 盘"
        connect.isHidden = logged

        remember.isEnabled = !logged && !busy
        fillPassword.isEnabled = !logged && !busy && !diskPaths.isEmpty
        passwordSettings.isEnabled = !busy
        mountFinderCheck.isEnabled = !busy
        zipFoldersCheck.isEnabled = !busy
        openFinderBtn.isEnabled = logged && !busy && !mountingFinder
        autoOpen.isEnabled = !busy; autoOpenMenuItem?.isEnabled = !busy

        parentBtn.isEnabled = logged && !busy && path != "/"; refreshDirBtn.isEnabled = logged && !busy
        let count = selectedEntries.count
        table.isEnabled = !busy
        location.stringValue = logged ? "\(path)  (\(entries.count) 个项目" + (count > 0 ? " · 已选 \(count) 项" : "") + ")" : "/"
        emptyState.isHidden = !entries.isEmpty
        emptyState.stringValue = logged ? "此文件夹为空，点击“导入”添加文件" : "连接后，即可浏览 U 盘文件"

        exportBtn.isEnabled = logged && !busy && count > 0
        let writable = logged && !busy && writeAvailable
        recoverJournalBtn.isHidden = !logged || writeAvailable || !canRecover
        recoverJournalBtn.isEnabled = !busy
        importBtn.isEnabled = writable
        mkdirBtn.isEnabled = writable
        renameBtn.isEnabled = writable && count == 1
        removeBtn.isEnabled = writable && count > 0
        replaceBtn.isEnabled = renameBtn.isEnabled && entries.indices.contains(table.selectedRow) && entries[table.selectedRow]["directory"] as? Bool != true
        checkWrite.isEnabled = logged && !busy

        if logged {
            let spaceSuffix = totalBytes > 0 ? " · 可用 \(formatBytes(freeBytes)) / \(formatBytes(totalBytes))" : ""
            if writeAvailable {
                connectedBanner.fillColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.91, green: 0.97, blue: 0.92, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.10, green: 0.25, blue: 0.14, alpha: 1.0)
                )
                connectedBanner.borderColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.72, green: 0.88, blue: 0.75, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.18, green: 0.42, blue: 0.24, alpha: 1.0)
                )
                connectedStatusDot.image = NSImage(systemSymbolName: "checkmark.circle.fill", accessibilityDescription: nil)
                connectedStatusDot.contentTintColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.16, green: 0.65, blue: 0.27, alpha: 1.0),
                    dark: .systemGreen
                )
                connectedStatusLabel.textColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.12, green: 0.50, blue: 0.20, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.70, green: 0.95, blue: 0.75, alpha: 1.0)
                )
                connectedStatusLabel.stringValue = "已连接 · \(filesystem) · 可读写\(spaceSuffix)"
            } else {
                connectedBanner.fillColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.99, green: 0.95, blue: 0.88, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.28, green: 0.20, blue: 0.08, alpha: 1.0)
                )
                connectedBanner.borderColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.95, green: 0.82, blue: 0.60, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.50, green: 0.36, blue: 0.15, alpha: 1.0)
                )
                connectedStatusDot.image = NSImage(systemSymbolName: "exclamationmark.triangle.fill", accessibilityDescription: nil)
                connectedStatusDot.contentTintColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.85, green: 0.50, blue: 0.10, alpha: 1.0),
                    dark: .systemOrange
                )
                connectedStatusLabel.textColor = Browser.dynamicColor(
                    light: NSColor(calibratedRed: 0.70, green: 0.38, blue: 0.05, alpha: 1.0),
                    dark: NSColor(calibratedRed: 0.98, green: 0.85, blue: 0.50, alpha: 1.0)
                )
                connectedStatusLabel.stringValue = "已连接 · \(filesystem) · 当前只读\(spaceSuffix)"
            }
        }
    }

    @objc func toggle() {
        guard !busy else { return }
        if let backend {
            let mount = finderMount
            let diskToUnmount = currentConnectedDisk
            let expectedIdentity = currentConnectedIdentity
            busy = true; controls()
            status.stringValue = "正在退出登录，安全卸载访达卷及启动区分区…"
            showIndeterminateProgress(title: "正在退出登录，安全卸载访达卷及启动区分区…", detail: "请稍候…")
            DispatchQueue.global(qos: .userInitiated).async {
                let unmounted = mount.map { unmountFinder($0) } ?? true
                guard unmounted else {
                    DispatchQueue.main.async {
                        self.busy = false
                        self.hideProgress()
                        self.status.stringValue = "访达仍在占用此磁盘，请关闭相关打开的文件或窗口后重试退出。"
                        self.controls()
                    }
                    return
                }
                var startupMsg = ""
                var startupSuccess = true
                if diskToUnmount != nil || expectedIdentity != nil {
                    let result = unmountStartupPartitionStrict(forDiskWholeBSD: diskToUnmount, expectedIdentity: expectedIdentity)
                    if !result.success {
                        startupSuccess = false
                        startupMsg = result.message
                    } else {
                        startupMsg = result.message
                    }
                }
                DispatchQueue.main.async {
                    self.busy = false
                    self.hideProgress()
                    if !startupSuccess {
                        self.finderMount = nil
                        self.status.stringValue = "访达卷已卸载，但启动区卸载失败：\(startupMsg) 设备身份已保留，请关闭占用文件后再次点击“退出登录”重试。"
                        self.controls()
                        return
                    }
                    self.stopDisconnectMonitor()
                    self.sessionGeneration += 1
                    self.mountingFinder = false
                    self.finderMount = nil
                    self.sessionPassword = ""
                    self.currentConnectedDisk = nil
                    self.currentConnectedIdentity = nil
                    backend.close()
                    self.backend = nil
                    self.filesystem = ""
                    self.entries = []
                    self.table.reloadData()
                    self.path = "/"
                    self.location.stringValue = "/"
                    self.writeAvailable = false
                    self.writeReason = ""
                    self.freeBytes = 0
                    self.totalBytes = 0
                    self.status.stringValue = "已安全退出登录。[\(startupMsg)]"
                    self.controls()
                    self.credentialSelectionChanged()
                }
            }
            return
        }

        syncPasswordText()
        let i = devices.indexOfSelectedItem
        guard diskPaths.indices.contains(i), !password.stringValue.isEmpty else { status.stringValue = "请选择 U 盘并输入密码。"; return }
        credentialGeneration += 1
        let shouldRemember = remember.state == .on
        var random = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else { status.stringValue = "无法创建安全会话。"; return }
        let sessionPassword = Data(random).base64EncodedString()
        let wantMountFinder = mountFinderCheck.state == .on
        let diskPath = diskPaths[i]
        let config: [String: Any] = [
            "disk": diskPath,
            "password": password.stringValue,
            "kind": area.selectedSegment == 0 ? 2 : 4,
            "session_password": sessionPassword,
            "mount_finder": wantMountFinder
        ]
        password.stringValue = ""; passwordPlain.stringValue = ""; busy = true; controls()
        status.stringValue = "正在校验密码并检查分区读写状态…"
        showIndeterminateProgress(title: "正在校验分区密码与设备身份…", detail: "请稍候…")
        DispatchQueue.global(qos: .userInitiated).async {
            var connection: Backend?
            do {
                let b = try Backend()
                connection = b
                b.onAsyncProgress = { [weak self] progress in
                    DispatchQueue.main.async {
                        self?.handleProgressEvent(progress, isAsyncFinder: true)
                    }
                }
                try b.send(config)
                let result = try b.reply { [weak self] progress in
                    DispatchQueue.main.async {
                        self?.handleProgressEvent(progress, isAsyncFinder: false)
                    }
                }
                var mount: String? = nil
                var mountWarning = ""
                if let port = result["port"] as? Int {
                    DispatchQueue.main.async {
                        self.showIndeterminateProgress(title: "正在挂载访达卷并打开目录…", detail: "请稍候…")
                    }
                    do {
                        mount = try mountFinder(port: port, password: sessionPassword, writable: result["write_available"] as? Bool == true)
                    } catch {
                        mountWarning = " 访达挂载失败，可稍后点击“在访达中打开”重试。"
                    }
                } else if wantMountFinder {
                    mountWarning = " 访达服务未就绪，可稍后点击“在访达中打开”重试。"
                }
                var credentialWarning = ""
                if let identity = result["device_id"] as? String {
                    let account = PasswordStore.account(device:identity,kind:config["kind"] as! Int)
                    do {
                        if shouldRemember { try self.passwordStore.save(config["password"] as! String,account:account) }
                        else { try self.passwordStore.remove(account) }
                    } catch { credentialWarning = " 密码保存设置未完成，可在密码设置中重试。" }
                }
                let savedWarning = credentialWarning + mountWarning
                let deviceHardwareId = registryIdentity(forTarget: diskPath)
                let finalMount = mount
                DispatchQueue.main.async {
                    self.sessionGeneration += 1
                    self.mountingFinder = false
                    self.backend = b
                    self.finderMount = finalMount
                    self.sessionPassword = sessionPassword
                    self.currentConnectedDisk = diskPath
                    self.currentConnectedIdentity = deviceHardwareId
                    self.startDisconnectMonitor(forWholeDiskBSD: diskPath)
                    self.busy = false
                    self.hideProgress()
                    self.display(result)
                    self.status.stringValue = (self.writeAvailable ? "已连接，可读写文件。文件操作完成后，请先退出登录。" : self.writeReason) + savedWarning
                    self.controls()
                    if let finalMount {
                        NSWorkspace.shared.open(URL(fileURLWithPath: finalMount))
                    }
                }
            } catch {
                connection?.close()
                DispatchQueue.main.async {
                    self.busy = false
                    self.hideProgress()
                    self.status.stringValue = (error as? AppFailure)?.message ?? "连接失败，请检查密码及 U 盘连接。"
                    self.controls()
                    self.window.makeFirstResponder(self.isPasswordVisible ? self.passwordPlain : self.password)
                }
            }
        }
    }

    func display(_ result: [String: Any]) {
        if let format = result["filesystem"] as? String { filesystem = format }
        if let identity = result["device_id"] as? String { deviceID = identity }
        updateWriteState(result)
        entries = result["entries"] as? [[String: Any]] ?? []; path = result["path"] as? String ?? path
        table.deselectAll(nil); table.reloadData(); controls()
    }

    func updateWriteState(_ result: [String: Any]) {
        if let value = result["write_available"] as? Bool { writeAvailable = value }
        if let value = result["write_reason"] as? String { writeReason = value }
        if let value = result["can_recover"] as? Bool { canRecover = value }
        if let fb = int64Val(result, "free_bytes") { freeBytes = fb }
        if let tb = int64Val(result, "total_bytes") { totalBytes = tb }
    }

    func request(_ value: [String: Any], initialTitle: String? = nil, completion: @escaping ([String: Any]) -> Void) {
        guard let backend, !busy else { return }
        busy = true; controls()
        if let initialTitle {
            showIndeterminateProgress(title: initialTitle, detail: "请稍候…")
        }
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                try backend.send(value)
                let result = try backend.reply { [weak self] progress in
                    DispatchQueue.main.async {
                        self?.handleProgressEvent(progress, isAsyncFinder: false)
                    }
                }
                DispatchQueue.main.async {
                    self.busy = false
                    self.hideProgress()
                    completion(result)
                    self.controls()
                }
            } catch {
                let msg = (error as? AppFailure)?.message ?? "操作失败，请重新连接。"
                DispatchQueue.main.async {
                    self.busy = false
                    self.hideProgress()
                    if msg.contains("已断开") || msg.contains("已中断") || msg.contains("重新登录") {
                        self.handleUnexpectedDisconnect(reason: msg)
                    } else {
                        self.status.stringValue = msg
                        self.controls()
                    }
                }
            }
        }
    }

    func browse(_ destination: String, preserveStatus: String? = nil) {
        if preserveStatus == nil {
            status.stringValue = "正在读取目录…"
        }
        request(["op": "list", "path": destination]) { result in
            self.display(result)
            if let preserved = preserveStatus {
                self.status.stringValue = preserved
            } else {
                self.status.stringValue = "\(self.entries.count) 个项目 · \(self.writeAvailable ? "读写已就绪" : "当前只读，受写保护")"
            }
        }
    }

    @objc func goParent() { browse((path as NSString).deletingLastPathComponent.isEmpty ? "/" : (path as NSString).deletingLastPathComponent) }
    @objc func refreshDirectory() { browse(path) }

    var selectedEntries: [[String:Any]] { table.selectedRowIndexes.compactMap { entries.indices.contains($0) ? entries[$0] : nil } }

    @objc func openItem() {
        guard selectedEntries.count == 1, entries.indices.contains(table.selectedRow), !busy else { return }
        let entry = entries[table.selectedRow], source = entry["path"] as! String
        if entry["directory"] as? Bool == true { browse(source); return }
        let itemName = entry["name"] as? String ?? (source as NSString).lastPathComponent
        status.stringValue = "正在准备文件副本…"
        request(["op": "preview", "path": source], initialTitle: "正在导出副本到 Mac：\(itemName)") { result in
            if let destination = result["destination"] as? String {
                NSWorkspace.shared.open(URL(fileURLWithPath: destination))
                self.status.stringValue = "已打开 Mac 上的文件副本；编辑副本不会直接更改 U 盘。"
            }
        }
    }

    func performBatch(_ items: [[String:Any]], verb: String, coalesce: Bool = false, extra: [String: Any] = [:]) {
        guard !items.isEmpty, !busy else { return }
        let msg = "正在\(verb) \(items.count) 个项目，请保持 U 盘连接…"
        status.stringValue = msg
        var req: [String: Any] = ["op": "batch", "items": items, "directory": path, "coalesce": coalesce]
        for (k, v) in extra { req[k] = v }
        request(req, initialTitle: msg) { result in
            if result["entries"] != nil { self.display(result) } else { self.updateWriteState(result) }
            let completed = result["completed"] as? Int ?? 0
            if let error = result["batch_error"] as? String {
                self.status.stringValue = "已\(verb) \(completed)/\(items.count) 项；遇到中断。\(result["failed_name"] as? String ?? "")：\(error)"
            } else { self.status.stringValue = "已\(verb) \(completed) 个项目。" + (verb == "导出" ? "" : "写入及读回校验通过。") }
            if let destinations = result["destinations"] as? [String], !destinations.isEmpty {
                NSWorkspace.shared.activateFileViewerSelecting(destinations.map { URL(fileURLWithPath:$0) })
            }
        }
    }

    @objc func copyItem() {
        let selected = selectedEntries
        guard !selected.isEmpty, !busy else { return }
        let panel = NSOpenPanel();panel.title = "导出 \(selected.count) 个项目到 Mac";panel.prompt = "导出到这里"
        panel.canChooseDirectories = true;panel.canChooseFiles = false;panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        performBatch(selected.map { ["op":"copy","path":$0["path"] as! String,"destination":folder.appendingPathComponent($0["name"] as! String).path] },verb:"导出")
    }

    @objc func detectWrite() {
        status.stringValue = "正在重新检查文件系统…"
        request(["op":"check_write"], initialTitle: "正在检查分区文件系统与读写状态…") { result in
            self.updateWriteState(result)
            self.status.stringValue = self.writeAvailable ? "\(self.filesystem) 读写已就绪。" : self.writeReason
        }
    }

    @objc func showRecoverJournalDialog() {
        guard canRecover, !busy else { return }
        let alert = NSAlert()
        alert.messageText = "NTFS 事务日志处理与恢复"
        alert.informativeText = "检测到该 U 盘包含未提交的 Windows 事务日志（$LogFile），当前处于写保护只读状态。\n\n请选择处理方式：\n\n• 真正重放日志（推荐）：无损解析并写入所有未提交的操作，完成后即可正常读写，保留完整数据。\n\n• 有损重置日志（高风险）：直接重置日志头，将丢失未提交的修改，仅在回放失败时使用。"

        alert.addButton(withTitle: "真正重放日志 (推荐)")
        alert.addButton(withTitle: "取消")
        alert.addButton(withTitle: "有损重置日志 (高风险)…")

        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            performJournalRecovery(mode: "replay", confirmLossy: false)
        } else if response == .alertThirdButtonReturn {
            showLossyResetConfirmationDialog()
        }
    }

    func showLossyResetConfirmationDialog() {
        let confirmAlert = NSAlert()
        confirmAlert.alertStyle = .critical
        confirmAlert.messageText = "警告：有损重置日志将丢失未提交数据"
        confirmAlert.informativeText = "有损重置会强制将 $LogFile 标记为干净，但所有未回放的文件及修改记录都将被永久丢弃！\n\n系统会在重置前自动创建扇区备份，但仍可能导致 Windows 侧产生数据不一致。\n\n请确认您是否仍要继续？"

        let check = NSButton(checkboxWithTitle: "我已知晓风险，确认丢弃未提交日志并重置", target: nil, action: nil)
        check.state = .off
        confirmAlert.accessoryView = check

        confirmAlert.addButton(withTitle: "确认有损重置")
        confirmAlert.addButton(withTitle: "取消")

        let res = confirmAlert.runModal()
        if res == .alertFirstButtonReturn {
            if check.state != .on {
                let errorAlert = NSAlert()
                errorAlert.messageText = "操作未确认"
                errorAlert.informativeText = "您必须勾选“我已知晓风险”复选框后才能执行有损重置。"
                errorAlert.runModal()
                return
            }
            performJournalRecovery(mode: "reset", confirmLossy: true)
        }
    }

    func performJournalRecovery(mode: String, confirmLossy: Bool) {
        guard backend != nil, !busy else { return }
        let modeText = mode == "replay" ? "重放" : "重置"
        let msg = "正在验证目标设备身份并\(modeText) NTFS 事务日志…"
        status.stringValue = msg

        let currentID = self.deviceID
        request(["op": "recover_journal", "mode": mode, "confirm_lossy": confirmLossy, "device_id": currentID as Any, "directory": path], initialTitle: "正在处理 NTFS 事务日志…") { result in
            if result["ok"] as? Bool == true {
                self.display(result)
                let actions = result["actions"] as? Int ?? 0
                let writable = result["write_available"] as? Bool ?? false
                if !writable {
                    self.status.stringValue = (result["write_reason"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                        ?? "日志处理已返回，但重新检测仍为只读；请勿写入，保留恢复记录并检查设备。"
                } else if mode == "replay" {
                    self.status.stringValue = "NTFS 日志重放成功（已同步 \(actions) 个事务动作），U 盘已转为可读写！"
                } else {
                    self.status.stringValue = "NTFS 日志已重置，已自动备份修改前扇区，U 盘已转为可读写。"
                }
            } else {
                let err = result["error"] as? String ?? "日志处理失败"
                self.status.stringValue = "日志\(modeText)失败：\(err)"
            }
        }
    }

    func applyWrite(_ operation: String, _ arguments: [String:Any]) {
        guard writeAvailable, !busy else { return }
        var requestData = arguments; requestData["op"] = operation; requestData["directory"] = path
        let msg = "正在暂存并检查修改，请保持 U 盘连接…"
        status.stringValue = msg
        request(requestData, initialTitle: msg) { result in self.display(result); self.status.stringValue = "已保存到 U 盘，读回校验通过。" }
    }

    func collectImportItems(from urls: [URL]) -> (items: [[String: Any]], totalSize: Int64, skipped: Int) {
        var allItems = [[String: Any]]()
        var totalSize: Int64 = 0
        var skippedCount = 0
        for url in urls {
            let vals = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey])
            if vals?.isSymbolicLink == true {
                skippedCount += 1
                continue
            }
            if vals?.isDirectory == true {
                if zipFoldersCheck.state == .on {
                    let zipName = (url.lastPathComponent + ".zip").precomposedStringWithCanonicalMapping
                    let zipTarget = (path as NSString).appendingPathComponent(zipName).precomposedStringWithCanonicalMapping
                    allItems.append(["op": "put_zip", "path": zipTarget, "source": url.path, "replace": false])
                } else {
                    let baseFolder = (path as NSString).appendingPathComponent(url.lastPathComponent).precomposedStringWithCanonicalMapping
                    allItems.append(["op": "mkdir", "path": baseFolder])
                let baseStd = url.standardizedFileURL.pathComponents
                if let enumerator = FileManager.default.enumerator(
                    at: url,
                    includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey]
                ) {
                    for case let fileURL as URL in enumerator {
                        let name = fileURL.lastPathComponent
                        if name == ".DS_Store" || name.hasPrefix("._") || name.hasPrefix(".Spotlight-") || name == ".Trashes" || name == ".fseventsd" {
                            skippedCount += 1
                            continue
                        }
                        let fVals = try? fileURL.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey])
                        if fVals?.isSymbolicLink == true {
                            skippedCount += 1
                            continue
                        }
                        let curComps = fileURL.standardizedFileURL.pathComponents
                        guard curComps.count > baseStd.count else { continue }
                        let relComps = curComps.dropFirst(baseStd.count)
                        var targetPath = baseFolder
                        for comp in relComps {
                            targetPath = (targetPath as NSString).appendingPathComponent(comp)
                        }
                        targetPath = targetPath.precomposedStringWithCanonicalMapping
                        if fVals?.isDirectory == true {
                            allItems.append(["op": "mkdir", "path": targetPath])
                        } else {
                            totalSize += Int64(fVals?.fileSize ?? 0)
                            allItems.append(["op": "put", "path": targetPath, "source": fileURL.path, "replace": false])
                        }
                    }
                }
                }
            } else {
                let name = url.lastPathComponent
                if name == ".DS_Store" || name.hasPrefix("._") {
                    skippedCount += 1
                    continue
                }
                totalSize += Int64(vals?.fileSize ?? 0)
                let targetPath = (path as NSString).appendingPathComponent(name).precomposedStringWithCanonicalMapping
                allItems.append(["op": "put", "path": targetPath, "source": url.path, "replace": false])
            }
        }
        return (allItems, totalSize, skippedCount)
    }

    func tableView(_ tableView: NSTableView, validateDrop info: NSDraggingInfo, proposedRow row: Int, proposedDropOperation dropOperation: NSTableView.DropOperation) -> NSDragOperation {
        guard writeAvailable, !busy,
              let urls = info.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
              !urls.isEmpty else {
            return []
        }
        tableView.setDropRow(-1, dropOperation: .on)
        return .copy
    }

    func tableView(_ tableView: NSTableView, acceptDrop info: NSDraggingInfo, row: Int, dropOperation: NSTableView.DropOperation) -> Bool {
        guard writeAvailable, !busy,
              let urls = info.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
              !urls.isEmpty else {
            return false
        }
        let collected = collectImportItems(from: urls)
        guard !collected.items.isEmpty else { return false }
        if totalBytes > 0 && collected.totalSize + 4 * 1024 * 1024 > freeBytes {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "U 盘可用空间不足"
            alert.informativeText = "待导入内容共 \(formatBytes(collected.totalSize))，当前分区仅剩 \(formatBytes(freeBytes))。"
            alert.addButton(withTitle: "确定")
            alert.runModal()
            return false
        }
        if collected.skipped > 0 {
            status.stringValue = "已自动跳过 \(collected.skipped) 个系统隐藏文件或替身，开始导入…"
        }
        performBatch(collected.items, verb: "导入", coalesce: true)
        return true
    }

    @objc func importItem() {
        guard writeAvailable, !busy else { return }
        let panel = NSOpenPanel(); panel.title = "选择要写入 U 盘的文件"; panel.prompt = "导入到 U 盘"
        panel.canChooseFiles = true; panel.canChooseDirectories = false; panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }
        var totalSize: Int64 = 0
        for u in panel.urls {
            let vals = try? u.resourceValues(forKeys: [.fileSizeKey])
            totalSize += Int64(vals?.fileSize ?? 0)
        }
        if totalBytes > 0 && totalSize + 4 * 1024 * 1024 > freeBytes {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "U 盘可用空间不足"
            alert.informativeText = "待导入文件共 \(formatBytes(totalSize))，当前分区仅剩 \(formatBytes(freeBytes))。"
            alert.addButton(withTitle: "确定")
            alert.runModal()
            return
        }
        performBatch(panel.urls.map { ["op":"put","path":(path as NSString).appendingPathComponent($0.lastPathComponent.precomposedStringWithCanonicalMapping),"source":$0.path,"replace":false] }, verb:"导入", coalesce: true)
    }

    @objc func importFolderItem() {
        guard writeAvailable, !busy else { return }
        let panel = NSOpenPanel(); panel.title = "选择要写入 U 盘的文件夹"; panel.prompt = "导入文件夹"
        panel.canChooseFiles = false; panel.canChooseDirectories = true; panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK, !panel.urls.isEmpty else { return }
        let collected = collectImportItems(from: panel.urls)
        guard !collected.items.isEmpty else { return }
        if totalBytes > 0 && collected.totalSize + 4 * 1024 * 1024 > freeBytes {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "U 盘可用空间不足"
            alert.informativeText = "待导入文件夹共 \(formatBytes(collected.totalSize))，当前分区仅剩 \(formatBytes(freeBytes))。"
            alert.addButton(withTitle: "确定")
            alert.runModal()
            return
        }
        if collected.skipped > 0 {
            status.stringValue = "已自动跳过 \(collected.skipped) 个系统隐藏文件或替身，开始导入文件夹…"
        }
        performBatch(collected.items, verb: "导入文件夹", coalesce: true)
    }

    @objc func replaceItem() {
        guard writeAvailable, !busy, selectedEntries.count == 1, entries.indices.contains(table.selectedRow) else { return }
        let entry = entries[table.selectedRow]
        let panel = NSOpenPanel(); panel.title = "选择用来替换所选 U 盘文件的 Mac 文件"; panel.prompt = "选择替换文件"
        panel.canChooseFiles = true; panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let source = panel.url else { return }
        let alert = NSAlert(); alert.messageText = "替换“\(entry["name"] as? String ?? "")”的内容？"
        alert.informativeText = "U 盘中的该文件将使用所选 Mac 文件的内容，文件名保持不变。"
        alert.addButton(withTitle: "替换"); alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        applyWrite("put",["path":entry["path"] as! String,"source":source.path,"replace":true])
    }

    func inputName(_ title: String, initial: String) -> String? {
        let alert = NSAlert(); alert.messageText = title
        let field = NSTextField(frame:NSRect(x:0,y:0,width:340,height:25)); field.stringValue = initial
        alert.accessoryView = field; alert.addButton(withTitle:"保存"); alert.addButton(withTitle:"取消")
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn, !field.stringValue.isEmpty else { return nil }
        let value = field.stringValue
        guard !value.contains("/"), !value.contains("\\") else { status.stringValue = "名称中不能包含路径分隔符。"; return nil }
        return value
    }

    @objc func createFolder() {
        guard writeAvailable, !busy, let name = inputName("新建 U 盘文件夹",initial:"新建文件夹") else { return }
        applyWrite("mkdir",["path":(path as NSString).appendingPathComponent(name)])
    }

    @objc func renameItem() {
        guard writeAvailable, !busy, selectedEntries.count == 1, entries.indices.contains(table.selectedRow) else { return }
        let entry = entries[table.selectedRow]
        guard let name = inputName("重命名 U 盘项目",initial:entry["name"] as? String ?? "") else { return }
        applyWrite("rename",["path":entry["path"] as! String,"destination":(path as NSString).appendingPathComponent(name)])
    }

    @objc func deleteItem() {
        let selected = selectedEntries
        guard writeAvailable, !busy, !selected.isEmpty else { return }
        let hasFolder = selected.contains { ($0["directory"] as? Bool) == true }
        let alert = NSAlert(); alert.alertStyle = .warning
        alert.messageText = selected.count == 1 ? "删除“\(selected[0]["name"] as? String ?? "")”？" : "删除选中的 \(selected.count) 个项目？"
        alert.informativeText = hasFolder
            ? "将永久删除所选文件夹及其全部子文件，不会进入 Mac 废纸篓，且无法撤销。"
            : "将从 U 盘永久删除，不会进入 Mac 废纸篓，且无法撤销。"
        alert.addButton(withTitle: "删除"); alert.addButton(withTitle: "取消")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        performBatch(
            selected.map { ["op": "remove", "path": $0["path"] as! String, "recursive": true] },
            verb: "删除",
            coalesce: true,
            extra: ["atomic_delete": true]
        )
    }

    func numberOfRows(in tableView: NSTableView) -> Int { entries.count }
    func tableViewSelectionDidChange(_ notification: Notification) { controls() }
    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard entries.indices.contains(row) else { return nil }
        let e = entries[row], directory = e["directory"] as? Bool == true, value: String
        let name = e["name"] as? String ?? ""
        let ext = (name as NSString).pathExtension.lowercased()

        switch tableColumn?.identifier.rawValue {
        case "name": value = name
        case "type":
            if directory { value = "文件夹" }
            else if ["docx","doc"].contains(ext) { value = "文档 (DOCX)" }
            else if ["xlsx","xls"].contains(ext) { value = "表格 (XLSX)" }
            else if ["pptx","ppt"].contains(ext) { value = "演示文稿 (PPTX)" }
            else if ext == "pdf" { value = "文档 (PDF)" }
            else if ["zip","rar","7z","tar","gz"].contains(ext) { value = "压缩包 (\(ext.uppercased()))" }
            else { value = ext.isEmpty ? "文件" : "\(ext.uppercased()) 文件" }
        case "size": value = directory ? "--" : ByteCountFormatter.string(fromByteCount: (e["size"] as? NSNumber)?.int64Value ?? 0, countStyle: .file)
        case "modified": value = formatter.string(from: Date(timeIntervalSince1970: (e["modified"] as? NSNumber)?.doubleValue ?? 0))
        default: value = ""
        }
        let colId = tableColumn?.identifier ?? NSUserInterfaceItemIdentifier("cell")
        let cell: NSTableCellView
        let field: NSTextField
        if let reused = tableView.makeView(withIdentifier: colId, owner: self) as? NSTableCellView,
           let tf = reused.textField {
            cell = reused
            field = tf
        } else {
            cell = NSTableCellView()
            cell.identifier = colId
            field = NSTextField(labelWithString: "")
            field.font = .systemFont(ofSize: 13)
            field.lineBreakMode = .byTruncatingMiddle
            field.translatesAutoresizingMaskIntoConstraints = false
            cell.addSubview(field)
            cell.textField = field
            var leading = cell.leadingAnchor
            if colId.rawValue == "name" {
                let icon = NSImageView()
                icon.translatesAutoresizingMaskIntoConstraints = false
                cell.addSubview(icon)
                cell.imageView = icon
                NSLayoutConstraint.activate([
                    icon.leadingAnchor.constraint(equalTo: cell.leadingAnchor, constant: 6),
                    icon.widthAnchor.constraint(equalToConstant: 18),
                    icon.heightAnchor.constraint(equalToConstant: 18),
                    icon.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
                ])
                leading = icon.trailingAnchor
            }
            NSLayoutConstraint.activate([
                field.leadingAnchor.constraint(equalTo: leading, constant: 8),
                field.trailingAnchor.constraint(equalTo: cell.trailingAnchor, constant: -5),
                field.centerYAnchor.constraint(equalTo: cell.centerYAnchor)
            ])
        }
        field.stringValue = value
        if colId.rawValue == "name", let icon = cell.imageView {
            var iconName = "doc"
            var iconColor: NSColor = .secondaryLabelColor
            if directory {
                iconName = "folder.fill"
                iconColor = .systemBlue
            } else if ["docx","doc"].contains(ext) {
                iconName = "doc.richtext"
                iconColor = .systemBlue
            } else if ["xlsx","xls"].contains(ext) {
                iconName = "tablecells"
                iconColor = .systemGreen
            } else if ["pptx","ppt"].contains(ext) {
                iconName = "play.rectangle.fill"
                iconColor = .systemOrange
            } else if ext == "pdf" {
                iconName = "doc.text.fill"
                iconColor = .systemRed
            } else if ["zip","rar","7z"].contains(ext) {
                iconName = "archivebox"
                iconColor = .systemPurple
            }
            icon.image = NSImage(systemSymbolName: iconName, accessibilityDescription: nil) ?? NSImage(systemSymbolName: "doc", accessibilityDescription: nil) ?? NSImage()
            icon.contentTintColor = iconColor
        }
        return cell
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if busy { status.stringValue = "请等待当前操作完成后退出。"; window.makeKeyAndOrderFront(nil); return .terminateCancel }
        guard let path = finderMount else {
            if currentConnectedDisk != nil || currentConnectedIdentity != nil {
                let res = unmountStartupPartitionStrict(forDiskWholeBSD: currentConnectedDisk, expectedIdentity: currentConnectedIdentity)
                if !res.success {
                    status.stringValue = "无法退出助手：启动区卸载失败（\(res.message)）。请关闭占用文件后重试退出。"
                    window.makeKeyAndOrderFront(nil)
                    return .terminateCancel
                }
                currentConnectedDisk = nil
                currentConnectedIdentity = nil
            }
            backend?.close(); return .terminateNow
        }
        busy = true; controls()
        status.stringValue = "正在退出登录，安全卸载访达卷及启动区分区…"
        showIndeterminateProgress(title: "正在退出登录，安全卸载访达卷及启动区分区…", detail: "请稍候…")
        let diskToUnmount = currentConnectedDisk
        let expectedIdentity = currentConnectedIdentity
        DispatchQueue.global(qos: .userInitiated).async {
            let unmounted = unmountFinder(path)
            guard unmounted else {
                DispatchQueue.main.async {
                    self.busy = false
                    self.hideProgress()
                    self.status.stringValue = "访达仍在占用此磁盘，请关闭打开的文件或窗口后重试退出。"
                    self.controls()
                    self.window.makeKeyAndOrderFront(nil)
                    sender.reply(toApplicationShouldTerminate: false)
                }
                return
            }
            self.finderMount = nil
            var startupSuccess = true
            var startupMsg = ""
            if diskToUnmount != nil || expectedIdentity != nil {
                let res = unmountStartupPartitionStrict(forDiskWholeBSD: diskToUnmount, expectedIdentity: expectedIdentity)
                if !res.success {
                    startupSuccess = false
                    startupMsg = res.message
                }
            }
            DispatchQueue.main.async {
                self.busy = false
                self.hideProgress()
                if !startupSuccess {
                    self.status.stringValue = "访达卷已卸载，但启动区卸载失败（\(startupMsg)）。设备身份已保留，请关闭占用后重试退出。"
                    self.controls()
                    self.window.makeKeyAndOrderFront(nil)
                    sender.reply(toApplicationShouldTerminate: false)
                    return
                }
                self.stopDisconnectMonitor()
                self.currentConnectedDisk = nil
                self.currentConnectedIdentity = nil
                self.backend?.close()
                sender.reply(toApplicationShouldTerminate: true)
            }
        }
        return .terminateLater
    }
    func windowDidChangeEffectiveAppearance(_ notification: Notification) {
        window.contentView?.needsDisplay = true
        controls()
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool { window.makeKeyAndOrderFront(nil); return true }
}

@main struct BrowserMain {
    static func main() {
        let app = NSApplication.shared, delegate = Browser()
        if let idx = CommandLine.arguments.firstIndex(of: "--appearance"), idx + 1 < CommandLine.arguments.count {
            let mode = CommandLine.arguments[idx + 1].lowercased()
            if mode == "dark" {
                app.appearance = NSAppearance(named: .darkAqua)
            } else if mode == "light" {
                app.appearance = NSAppearance(named: .aqua)
            }
        }
        if CommandLine.arguments.contains("--connect-stdin") {
            delegate.initial = (try? JSONSerialization.jsonObject(with: FileHandle.standardInput.readDataToEndOfFile())) as? [String: Any]
        }
        app.delegate = delegate
        app.run()
    }
}
