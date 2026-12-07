import Foundation
import Darwin

struct AutoOpenError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

struct AutoOpenSettings {
    static let label = "local.edp.ntfs.reader.autolaunch"
    let application: URL
    let directory: URL
    init(application: URL = Bundle.main.bundleURL, home: URL = FileManager.default.homeDirectoryForCurrentUser) {
        self.application = application
        directory = home.appendingPathComponent("Library/LaunchAgents", isDirectory:true)
    }
    var file: URL { directory.appendingPathComponent(Self.label+".plist") }
    var executable: URL { application.appendingPathComponent("Contents/Resources/edp-device-watcher") }
    var service: String { "gui/\(getuid())/\(Self.label)" }
    var propertyList: [String:Any] {
        ["Label":Self.label, "ProgramArguments":[executable.path], "RunAtLoad":true,
         "KeepAlive":["SuccessfulExit":false],"ThrottleInterval":30,
         "LimitLoadToSessionType":"Aqua","ProcessType":"Background","Nice":5]
    }
    func command(_ arguments: [String]) throws -> Int32 {
        let process = Process();process.executableURL = URL(fileURLWithPath:"/bin/launchctl")
        process.arguments = arguments;process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice;process.standardError = FileHandle.nullDevice
        try process.run();process.waitUntilExit();return process.terminationStatus
    }
    func isLoaded() -> Bool { (try? command(["print",service])) == 0 }
    func isConfigured() -> Bool {
        guard let data = try? Data(contentsOf:file),
              let plist = try? PropertyListSerialization.propertyList(from:data,format:nil) as? [String:Any],
              plist["Label"] as? String == Self.label,
              plist["ProgramArguments"] as? [String] == [executable.path] else { return false }
        return true
    }
    func setEnabled(_ enabled: Bool) throws {
        let manager = FileManager.default
        let oldData = try? Data(contentsOf:file)
        if !enabled {
            if manager.fileExists(atPath:file.path) { try manager.removeItem(at:file) }
            if isLoaded() {
                _ = try command(["bootout",service])
                if isLoaded() {
                    if let oldData { try? oldData.write(to:file,options:.atomic) }
                    throw AutoOpenError(message:"未能关闭自动弹窗，请稍后重试。")
                }
            }
            return
        }
        guard application.deletingLastPathComponent().path == "/Applications",
              manager.isExecutableFile(atPath:executable.path) else {
            throw AutoOpenError(message:"请先将新版助手安装到“应用程序”，再开启自动弹窗。")
        }
        try manager.createDirectory(at:directory,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        if isLoaded() { _ = try command(["bootout",service]) }
        do {
            let data = try PropertyListSerialization.data(fromPropertyList:propertyList,format:.xml,options:0)
            try data.write(to:file,options:.atomic)
            try manager.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
            _ = try command(["enable",service])
            guard try command(["bootstrap","gui/\(getuid())",file.path]) == 0, isLoaded() else {
                throw AutoOpenError(message:"系统未能启用自动弹窗。请检查“系统设置 → 通用 → 登录项与扩展”中的后台活动权限后重试。")
            }
        } catch {
            _ = try? command(["bootout",service])
            if let oldData {
                try? oldData.write(to:file,options:.atomic)
                _ = try? command(["bootstrap","gui/\(getuid())",file.path])
            } else { try? manager.removeItem(at:file) }
            throw error
        }
    }
}

struct DiskInsertionTracker {
    private var present = [String:UInt64]()
    private var opened = Set<String>()
    mutating func appeared(_ bsd: String, identity: UInt64) -> Bool {
        if present[bsd] == identity { return false }
        present[bsd] = identity;opened.remove(bsd);return true
    }
    mutating func disappeared(_ bsd: String) { present.removeValue(forKey:bsd);opened.remove(bsd) }
    mutating func recognize(_ bsd: String, identity: UInt64, encrypted: Bool, enabled: Bool) -> Bool {
        guard enabled, encrypted, present[bsd] == identity, !opened.contains(bsd) else { return false }
        opened.insert(bsd);return true
    }
    func isPresent(_ bsd: String, identity: UInt64) -> Bool { present[bsd] == identity }
}

func isExternalUSBWhole(_ description: [String:Any]) -> Bool {
    description["DAMediaWhole"] as? Bool == true &&
    description["DADeviceInternal"] as? Bool == false &&
    description["DADeviceProtocol"] as? String == "USB"
}
func insertedDisk(_ url: URL) -> String? {
    guard url.scheme == "edp-storage", url.host == "inserted",url.query == nil,url.fragment == nil,
          url.user == nil,url.password == nil,url.port == nil else { return nil }
    let name = String(url.path.dropFirst())
    guard name.range(of:"^disk[0-9]+$",options:.regularExpression) != nil else { return nil }
    return "/dev/"+name
}
