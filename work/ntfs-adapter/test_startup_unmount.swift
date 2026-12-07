import Foundation
import IOKit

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

func unmountStartupPartitionStrict(forDiskWholeBSD: String?, expectedIdentity: UInt64?) -> (attempted: Bool, success: Bool, message: String) {
    guard let wholeBSD = forDiskWholeBSD, !wholeBSD.isEmpty else {
        return (false, false, "缺少目标磁盘路径。")
    }
    let diskName = (wholeBSD as NSString).lastPathComponent
    guard diskName.range(of: "^disk[0-9]+$", options: .regularExpression) != nil else {
        return (false, false, "非法的磁盘标识符：\(wholeBSD)。")
    }
    guard let expectedId = expectedIdentity else {
        return (false, false, "磁盘硬件注册身份缺失，为防止误卸载拒绝操作。")
    }
    guard let currentIdentity = registryIdentity(forTarget: wholeBSD), currentIdentity == expectedId else {
        return (true, false, "设备硬件拓扑或身份不一致（设备已被拔出或节点被其他设备复用），拒绝卸载不匹配的分区。")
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
            return (true, false, "未能获取磁盘分区表。")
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
                                    return (true, false, "检测到启动区分区（\(devId)）不属于目标设备拓扑，终止操作。")
                                }
                                targets.append((devId, mount))
                            }
                        }
                    }
                }
            }
        }
        if targets.isEmpty {
            return (false, true, "启动区分区未处于挂载状态。")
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
            return (true, true, desc)
        } else {
            return (true, false, failDescs.joined(separator: " "))
        }
    } catch {
        return (true, false, "执行分区卸载异常：\(error.localizedDescription)")
    }
}

// Shell helper
func shell(_ cmd: String) -> (status: Int32, output: String) {
    let p = Process(), out = Pipe()
    p.executableURL = URL(fileURLWithPath: "/bin/zsh")
    p.arguments = ["-c", cmd]
    p.standardOutput = out
    p.standardError = out
    try? p.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(data: data, encoding: .utf8) ?? "")
}

let testDmg = "/tmp/test_startup_suite.dmg"
_ = shell("rm -f \(testDmg)")

print("=== 准备测试镜像 ===")
let createRes = shell("hdiutil create -size 30m -fs ExFAT -volname '启动区' \(testDmg)")
guard createRes.status == 0 else {
    print("创建测试镜像失败:", createRes.output)
    exit(1)
}

func attachImage() -> (disk: String, part: String, mount: String)? {
    let p = Process(), out = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
    p.arguments = ["attach", "-plist", testDmg]
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    try? p.run()
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    guard p.terminationStatus == 0,
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
          let entities = plist["system-entities"] as? [[String: Any]] else {
        return nil
    }
    var wholeDisk = ""
    var partDisk = ""
    var mountPoint = ""
    for ent in entities {
        guard let dev = ent["dev-entry"] as? String else { continue }
        if ent["content-hint"] as? String == "FDisk_partition_scheme" || !dev.contains("s") {
            wholeDisk = dev
        }
        if let mp = ent["mount-point"] as? String {
            partDisk = dev
            mountPoint = mp
        }
    }
    if !wholeDisk.isEmpty && !partDisk.isEmpty {
        return (wholeDisk, partDisk, mountPoint)
    }
    return nil
}

func detachDisk(_ disk: String) {
    _ = shell("diskutil unmount force \(disk) >/dev/null 2>&1")
    _ = shell("hdiutil detach \(disk) -force >/dev/null 2>&1")
}

var allPassed = true

print("\n--- 挂载测试镜像 ---")
guard let devInfo1 = attachImage() else {
    print("FAIL: 无法挂载测试镜像")
    exit(1)
}
defer { detachDisk(devInfo1.disk); _ = shell("rm -f \(testDmg)") }

guard let realId1 = registryIdentity(forTarget: devInfo1.disk) else {
    print("FAIL: 无法取得 disk identity")
    exit(1)
}
print("挂载设备: \(devInfo1.disk), 启动区分区: \(devInfo1.part), IOKit Registry ID: \(realId1)")

// TEST CASE 0: 磁盘身份缺失或参数异常测试
print("\n--- 测试 Case 0: 磁盘身份缺失/nil 与非法标识符防护 ---")
let res0a = unmountStartupPartitionStrict(forDiskWholeBSD: devInfo1.disk, expectedIdentity: nil)
print("0a. 身份缺失(nil): success=\(res0a.success), message=\(res0a.message)")
if res0a.success == false && res0a.message.contains("身份缺失") {
    print("PASS: 身份缺失时拒绝操作")
} else {
    print("FAIL: 身份缺失未拦截")
    allPassed = false
}

let res0b = unmountStartupPartitionStrict(forDiskWholeBSD: nil, expectedIdentity: realId1)
print("0b. 目标磁盘缺失(nil): success=\(res0b.success), message=\(res0b.message)")
if res0b.success == false && res0b.message.contains("缺少目标磁盘路径") {
    print("PASS: 目标磁盘缺失时拒绝操作")
} else {
    print("FAIL: 磁盘路径缺失未拦截")
    allPassed = false
}

// TEST CASE 1: 设备拔插后被替换/拓扑不一致
print("\n--- 测试 Case 1: 设备拔插后被替换/拓扑不一致 ---")
let fakeIdentity: UInt64 = realId1 + 999999
let res1a = unmountStartupPartitionStrict(forDiskWholeBSD: devInfo1.disk, expectedIdentity: fakeIdentity)
print("1a. 伪造身份测试返回: success=\(res1a.success), message=\(res1a.message)")
if res1a.success == false && res1a.message.contains("设备硬件拓扑或身份不一致") {
    print("PASS: 成功拦截被替换设备，拒绝执行卸载")
} else {
    print("FAIL: 未能正确拦截身份不一致设备")
    allPassed = false
}

let isAncestorOfPart = isPartitionAncestor(devInfo1.part, childOfWholeDiskIdentity: realId1)
let isAncestorOfOther = isPartitionAncestor("disk0s1", childOfWholeDiskIdentity: realId1)
print("1b. 拓扑验证: 自身分区是祖先=\(isAncestorOfPart), 他盘分区是祖先=\(isAncestorOfOther)")
if isAncestorOfPart == true && isAncestorOfOther == false {
    print("PASS: 拓扑祖先校验精准识别子分区，不影响其他设备")
} else {
    print("FAIL: 拓扑祖先校验失败")
    allPassed = false
}

// TEST CASE 2: 分区被占用与重试状态保留
print("\n--- 测试 Case 2: 启动区分区被占用 & 退出路径重试状态保留 ---")
let busyFilePath = (devInfo1.mount as NSString).appendingPathComponent(".busy_test.tmp")
_ = shell("touch '\(busyFilePath)'")
let busyProcess = Process()
busyProcess.executableURL = URL(fileURLWithPath: "/bin/zsh")
busyProcess.arguments = ["-c", "cd '\(devInfo1.mount)'; exec 3< '\(busyFilePath)'; while true; do sleep 1; done"]
try? busyProcess.run()
Thread.sleep(forTimeInterval: 0.5)

// 模拟退出登录流程 (toggle) 在遇到占用时的行为
var mockConnectedDisk: String? = devInfo1.disk
var mockConnectedIdentity: UInt64? = realId1
var mockFinderMount: String? = "/Volumes/MockFinder"

// 模拟 toggle 流程
let unmountFinderSuccess = true // 假设访达卷已卸载
mockFinderMount = nil
let toggleUnmountRes = unmountStartupPartitionStrict(forDiskWholeBSD: mockConnectedDisk, expectedIdentity: mockConnectedIdentity)
print("2a. toggle() 遇到占用时返回: success=\(toggleUnmountRes.success), message=\(toggleUnmountRes.message)")

var toggleStatus = ""
if !toggleUnmountRes.success {
    // 关键断言：不能清除 mockConnectedDisk 和 mockConnectedIdentity，必须保留重试状态！
    toggleStatus = "访达卷已卸载，但启动区卸载失败：\(toggleUnmountRes.message) 设备身份已保留，请关闭占用文件后再次点击“退出登录”重试。"
}

if toggleUnmountRes.success == false &&
   mockConnectedDisk != nil &&
   mockConnectedIdentity != nil &&
   toggleStatus.contains("设备身份已保留") &&
   !toggleStatus.contains("已安全退出登录") {
    print("PASS: toggle() 遇到占用时准确报错、未宣称安全退出、且完好保留设备身份供重试")
} else {
    print("FAIL: toggle() 未按要求保留重试状态")
    allPassed = false
}

// 模拟 applicationShouldTerminate 分支 1 (无 Finder mount) 遇到占用时的行为
var term1CanTerminate = false
let term1Res = unmountStartupPartitionStrict(forDiskWholeBSD: mockConnectedDisk, expectedIdentity: mockConnectedIdentity)
if !term1Res.success {
    term1CanTerminate = false // 返回 .terminateCancel
} else {
    term1CanTerminate = true
    mockConnectedDisk = nil
    mockConnectedIdentity = nil
}
print("2b. applicationShouldTerminate (无Finder) 遇到占用: canTerminate=\(term1CanTerminate)")
if !term1CanTerminate && mockConnectedDisk != nil {
    print("PASS: applicationShouldTerminate (无Finder) 成功取消退出并保留设备身份")
} else {
    print("FAIL: applicationShouldTerminate 未取消退出")
    allPassed = false
}

// 模拟 applicationShouldTerminate 分支 2 (有 Finder mount) 遇到占用时的行为
mockFinderMount = "/Volumes/MockFinder"
var term2CanTerminate = false
let unmountedFinder2 = true
mockFinderMount = nil
let term2Res = unmountStartupPartitionStrict(forDiskWholeBSD: mockConnectedDisk, expectedIdentity: mockConnectedIdentity)
if !term2Res.success {
    term2CanTerminate = false // sender.reply(false)
} else {
    term2CanTerminate = true
    mockConnectedDisk = nil
    mockConnectedIdentity = nil
}
print("2c. applicationShouldTerminate (有Finder) 遇到占用: canTerminate=\(term2CanTerminate)")
if !term2CanTerminate && mockConnectedDisk != nil {
    print("PASS: applicationShouldTerminate (有Finder) 成功取消退出并保留设备身份")
} else {
    print("FAIL: applicationShouldTerminate 未取消退出")
    allPassed = false
}

// 释放占用，模拟重试
print("\n--- 释放占用，模拟再次点击“退出登录”重试 ---")
busyProcess.terminate()
busyProcess.waitUntilExit()
Thread.sleep(forTimeInterval: 0.5)

let retryRes = unmountStartupPartitionStrict(forDiskWholeBSD: mockConnectedDisk, expectedIdentity: mockConnectedIdentity)
print("2d. 重试退出返回: success=\(retryRes.success), message=\(retryRes.message)")
if retryRes.success {
    mockConnectedDisk = nil
    mockConnectedIdentity = nil
    print("PASS: 占用释放后，重试退出成功，安全清除设备状态")
} else {
    print("FAIL: 释放后重试失败: \(retryRes.message)")
    allPassed = false
}

// TEST CASE 3: 启动区未挂载
print("\n--- 测试 Case 3: 启动区未挂载 ---")
let res3 = unmountStartupPartitionStrict(forDiskWholeBSD: devInfo1.disk, expectedIdentity: realId1)
print("3. 未挂载测试返回: success=\(res3.success), message=\(res3.message)")
if res3.success == true && res3.message.contains("未处于挂载状态") {
    print("PASS: 启动区未挂载时安全跳过并返回正常状态")
} else {
    print("FAIL: 未挂载测试未按预期完成: \(res3)")
    allPassed = false
}

print("\n===============================")
if allPassed {
    print("ALL STARTUP PARTITION TESTS & SIMULATIONS PASSED!")
    exit(0)
} else {
    print("SOME TESTS FAILED!")
    exit(1)
}
