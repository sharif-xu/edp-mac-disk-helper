import Foundation
import Darwin
import MachO
import CryptoKit
import IOKit
import DiskArbitration

// The layout is verified against the original initializer and field accessors.
struct Area {
    var kind: UInt32
    var startLBA: UInt64
    var sectorSize: UInt64
    var sizeBytes: UInt64
    var verifier: UInt32
    var tail: [UInt8]
    var mode: UInt32
    var sectors: UInt64 { sizeBytes / sectorSize }
}

struct Failure: Error { let message: String }
private struct ReaderBrokenPipe: Error {}

let maxChunkBytesV4 = 2 * 1024 * 1024
let maxChunkBytesV5 = 8 * 1024 * 1024
let maxChunkBytes = maxChunkBytesV5
let maxReadBytes = 4 * 1024 * 1024
let maxReadBatchSectors = 32768

private var cachedHelperPath: String?
private var cachedHelperVersion: String?
private var cachedHelperIsV5: Bool?

func helperVersionString() -> String {
    if let v = cachedHelperVersion { return v }
    guard let path = try? helperPath() else { return "" }
    let p = Process()
    let out = Pipe()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = ["version"]
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    do {
        try p.run()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        if p.terminationStatus == 0 {
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            cachedHelperVersion = text
            return text
        }
    } catch {}
    cachedHelperVersion = ""
    return ""
}

func helperSupportsStrictFlush() -> Bool {
    let text = helperVersionString()
    guard let range = text.range(of: "edp-disk-helper-v5.") else { return false }
    let suffix = text[range.upperBound...]
    let minorStr = suffix.prefix { $0.isNumber }
    return (Int(minorStr) ?? 0) >= 1
}

func isV5Helper() -> Bool {
    if let v = cachedHelperIsV5 { return v }
    let isV5 = helperVersionString().contains("edp-disk-helper-v5")
    cachedHelperIsV5 = isV5
    return isV5
}

// Helpers retain the caller's real UID. Propagate cancellation so a timed-out
// engine cannot leave a privileged device reader or writer running behind it.
var activeHelperPID: pid_t = 0
var activeReaderPID: pid_t = 0
var activeWriterPID: pid_t = 0

signal(SIGPIPE, SIG_IGN)
signal(SIGTERM) { _ in
    if activeReaderPID > 0 { kill(activeReaderPID, SIGTERM) }
    if activeWriterPID > 0 { kill(activeWriterPID, SIGTERM) }
    if activeHelperPID > 0 { kill(activeHelperPID, SIGTERM) }
    _exit(143)
}

func helperPath() throws -> String {
    for candidate in ["/Library/PrivilegedHelperTools/local.edp.ntfs.helper", "/usr/local/libexec/edpedisk-helper"] {
        if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
    }
    throw Failure(message: "缺少 U 盘访问组件。请重新运行完整安装包，并使用 Mac 管理员账户打开软件。")
}

guard CommandLine.arguments.count > 1 else {
    fputs("Engine path required\n", stderr); exit(1)
}
let path = CommandLine.arguments[1]
guard dlopen(path, RTLD_NOW | RTLD_LOCAL) != nil else {
    fputs("Engine could not be loaded\n", stderr); exit(1)
}
var slide: Int = 0
for i in 0..<_dyld_image_count() {
    if let name = _dyld_get_image_name(i), String(cString: name).hasSuffix("EdpEngine.dylib") {
        slide = _dyld_get_image_vmaddr_slide(i)
    }
}
func function<T>(_ address: UInt, _: T.Type) -> T {
    unsafeBitCast(UInt(bitPattern: slide) &+ address, to: T.self)
}
let verifier = function(0x100012a48, (@convention(thin) (String) -> UInt32).self)
let identifier = function(0x1000263f0, (@convention(thin) (Data, String, String, UInt64) -> String?).self)
let labelAreas = function(0x1000263f4, (@convention(thin) (Data, String) -> [Area]?).self)
let usbPairs = function(0x1000269e4, (@convention(thin) () -> [(String, String)]).self)
let derive = function(0x10002ddc8, (@convention(thin) (String, [UInt8]) -> [UInt8]).self)
let decrypt = function(0x10002d93c, (@convention(thin) ([UInt8], [UInt8]) -> [UInt8]).self)
let encrypt = function(0x10002d934, (@convention(thin) ([UInt8], [UInt8]) -> [UInt8]).self)

var disk = ""
var key = [UInt8]()
var selected: Area?
var diskFingerprint = Data()
var deviceIdentity: UInt64 = 0

final class LineProcess {
    enum Role {
        case reader
        case writer
        case transient
    }

    let process = Process()
    private let stdinPipe = Pipe()
    private let stdoutPipe = Pipe()
    private let stderrPipe = Pipe()
    private let stdinHandle: FileHandle
    private let stdoutHandle: FileHandle
    private let stderrHandle: FileHandle
    private let role: Role
    private let exitSemaphore = DispatchSemaphore(value: 0)
    private var stdinClosed = false
    private var stdoutClosed = false
    private var stderrClosed = false
    private var buffer = Data()
    private var readOffset = 0
    private var readScratch = [UInt8](repeating: 0, count: 65536)
    private var pid: pid_t = 0

    var isAlive: Bool {
        !stdinClosed && !stdoutClosed && process.isRunning
    }

    init(executable: String, arguments: [String], role: Role) throws {
        self.role = role
        self.stdinHandle = stdinPipe.fileHandleForWriting
        self.stdoutHandle = stdoutPipe.fileHandleForReading
        self.stderrHandle = stderrPipe.fileHandleForReading
        self.buffer.reserveCapacity(65536)

        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = stdinPipe
        process.standardOutput = stdoutPipe
        process.standardError = stderrPipe

        let sem = self.exitSemaphore
        let roleCopy = role
        process.terminationHandler = { proc in
            let procPID = proc.processIdentifier
            switch roleCopy {
            case .reader:
                if activeReaderPID == procPID { activeReaderPID = 0 }
            case .writer:
                if activeWriterPID == procPID { activeWriterPID = 0 }
            case .transient:
                if activeHelperPID == procPID { activeHelperPID = 0 }
            }
            sem.signal()
        }

        do {
            try process.run()
        } catch {
            closePipes()
            throw Failure(message: "无法启动 U 盘访问组件。")
        }

        self.pid = process.processIdentifier
        switch role {
        case .reader: activeReaderPID = pid
        case .writer: activeWriterPID = pid
        case .transient: activeHelperPID = pid
        }
        if !process.isRunning {
            clearActivePID()
        }
    }

    deinit {
        terminate()
    }

    private func clearActivePID() {
        guard pid > 0 else { return }
        switch role {
        case .reader:
            if activeReaderPID == pid { activeReaderPID = 0 }
        case .writer:
            if activeWriterPID == pid { activeWriterPID = 0 }
        case .transient:
            if activeHelperPID == pid { activeHelperPID = 0 }
        }
    }

    func closeStdin() {
        if !stdinClosed {
            stdinClosed = true
            try? stdinHandle.close()
        }
    }

    private func closePipes() {
        closeStdin()
        if !stdoutClosed {
            stdoutClosed = true
            try? stdoutHandle.close()
        }
        if !stderrClosed {
            stderrClosed = true
            try? stderrHandle.close()
        }
    }

    func waitForExit(timeoutSeconds: Double) -> Int32? {
        if exitSemaphore.wait(timeout: .now() + timeoutSeconds) == .success {
            exitSemaphore.signal()
            process.waitUntilExit()
            clearActivePID()
            return process.terminationStatus
        }
        return nil
    }

    func closeGracefully(timeoutSeconds: Double = 1.0) {
        closeStdin()
        if waitForExit(timeoutSeconds: timeoutSeconds) != nil {
            closePipes()
            return
        }
        terminate()
    }

    func terminate() {
        closeStdin()
        if process.isRunning {
            process.terminate()
            if exitSemaphore.wait(timeout: .now() + 0.5) == .success {
                exitSemaphore.signal()
                process.waitUntilExit()
            } else {
                if pid > 0 { kill(pid, SIGKILL) }
                if exitSemaphore.wait(timeout: .now() + 0.5) == .success {
                    exitSemaphore.signal()
                    process.waitUntilExit()
                }
            }
        }
        clearActivePID()
        closePipes()
    }

    func writeAll(_ data: Data) throws {
        guard !stdinClosed else { throw ReaderBrokenPipe() }
        let fd = stdinHandle.fileDescriptor
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            let total = rawBuf.count
            while offset < total {
                let written = Darwin.write(fd, base.advanced(by: offset), total - offset)
                if written > 0 {
                    offset += written
                } else if written == -1 && errno == EINTR {
                    continue
                } else if written == -1 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    _ = Darwin.poll(&pfd, 1, 1000)
                    continue
                } else {
                    throw ReaderBrokenPipe()
                }
            }
        }
    }

    private func extractLine(upTo nlIndex: Int) -> Data {
        var end = nlIndex
        if end > readOffset && buffer[end - 1] == 0x0D {
            end -= 1
        }
        let line = Data(buffer[readOffset..<end])
        readOffset = nlIndex + 1
        if readOffset == buffer.count {
            let keepCap = buffer.count <= 4 * 1024 * 1024
            buffer.removeAll(keepingCapacity: keepCap)
            readOffset = 0
        } else if readOffset >= 65536 && readOffset * 2 >= buffer.count {
            buffer = Data(buffer[readOffset...])
            readOffset = 0
        }
        return line
    }

    func readExact(length: Int, timeoutSeconds: Double) throws -> Data {
        if length == 0 { return Data() }
        let fd = stdoutHandle.fileDescriptor
        let deadline = ProcessInfo.processInfo.systemUptime + timeoutSeconds
        while buffer.count - readOffset < length {
            guard !stdoutClosed else { throw ReaderBrokenPipe() }
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            let timeoutMs = Int32(min(Double(Int32.max), max(1.0, ceil(remaining * 1000.0))))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc <= 0 {
                if rc < 0 && errno == EINTR { continue }
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            if (pfd.revents & Int16(POLLIN | POLLHUP)) != 0 {
                let n = readScratch.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(fd, base, rawBuf.count)
                }
                if n > 0 {
                    readScratch.withUnsafeBufferPointer { ptr in
                        if let base = ptr.baseAddress { buffer.append(base, count: n) }
                    }
                    continue
                } else if n == 0 {
                    terminate()
                    throw ReaderBrokenPipe()
                } else {
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                    terminate()
                    throw ReaderBrokenPipe()
                }
            }
            if (pfd.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                terminate()
                throw ReaderBrokenPipe()
            }
        }
        let slice = Data(buffer[readOffset..<(readOffset + length)])
        readOffset += length
        if readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: buffer.count <= 8 * 1024 * 1024)
            readOffset = 0
        } else if readOffset >= 65536 && readOffset * 2 >= buffer.count {
            buffer = Data(buffer[readOffset...])
            readOffset = 0
        }
        return slice
    }

    func readLine(timeoutSeconds: Double) throws -> Data {
        if readOffset < buffer.count, let nlIndex = buffer[readOffset...].firstIndex(of: 0x0A) {
            return extractLine(upTo: nlIndex)
        }
        guard !stdoutClosed else { throw ReaderBrokenPipe() }
        let fd = stdoutHandle.fileDescriptor
        let deadline = ProcessInfo.processInfo.systemUptime + timeoutSeconds

        while true {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            let timeoutMs = Int32(min(Double(Int32.max), max(1.0, ceil(remaining * 1000.0))))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc == 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            if rc < 0 {
                if errno == EINTR { continue }
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            if (pfd.revents & Int16(POLLIN | POLLHUP)) != 0 {
                let n = readScratch.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(fd, base, rawBuf.count)
                }
                if n > 0 {
                    let searchStart = buffer.count
                    readScratch.withUnsafeBufferPointer { ptr in
                        if let base = ptr.baseAddress {
                            buffer.append(base, count: n)
                        }
                    }
                    if let nlOffset = readScratch[0..<n].firstIndex(of: 0x0A) {
                        return extractLine(upTo: searchStart + nlOffset)
                    }
                    if buffer.count - readOffset > 36 * 1024 * 1024 {
                        terminate()
                        throw Failure(message: "U 盘访问返回数据异常。")
                    }
                    continue
                } else if n == 0 {
                    terminate()
                    throw ReaderBrokenPipe()
                } else {
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                    terminate()
                    throw ReaderBrokenPipe()
                }
            }
            if (pfd.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                terminate()
                throw ReaderBrokenPipe()
            }
        }
    }

    func readAll(timeoutSeconds: Double) throws -> Data {
        var result = Data()
        if readOffset < buffer.count {
            result.append(buffer[readOffset...])
            buffer.removeAll(keepingCapacity: false)
            readOffset = 0
        }
        guard !stdoutClosed else { return result }
        let fd = stdoutHandle.fileDescriptor
        let deadline = ProcessInfo.processInfo.systemUptime + timeoutSeconds

        while true {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            if remaining <= 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            let timeoutMs = Int32(min(Double(Int32.max), max(1.0, ceil(remaining * 1000.0))))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = Darwin.poll(&pfd, 1, timeoutMs)
            if rc == 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            if rc < 0 {
                if errno == EINTR { continue }
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
            if (pfd.revents & Int16(POLLIN | POLLHUP)) != 0 {
                let n = readScratch.withUnsafeMutableBytes { rawBuf -> Int in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.read(fd, base, rawBuf.count)
                }
                if n > 0 {
                    readScratch.withUnsafeBufferPointer { ptr in
                        if let base = ptr.baseAddress {
                            result.append(base, count: n)
                        }
                    }
                    continue
                } else if n == 0 {
                    return result
                } else {
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                    terminate()
                    throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
                }
            }
            if (pfd.revents & Int16(POLLERR | POLLNVAL)) != 0 {
                terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
        }
    }
}

var persistentReader: LineProcess?
var persistentReaderTarget = ""
var persistentReaderIsV5 = false

func closeReader() {
    if let reader = persistentReader {
        persistentReader = nil
        persistentReaderTarget = ""
        persistentReaderIsV5 = false
        reader.closeGracefully(timeoutSeconds: 1.0)
    } else {
        persistentReaderTarget = ""
        persistentReaderIsV5 = false
    }
}

func ensureReader(_ target: String) throws -> LineProcess {
    let v5 = isV5Helper()
    if let reader = persistentReader, reader.isAlive, persistentReaderTarget == target, persistentReaderIsV5 == v5 {
        return reader
    }
    closeReader()
    let modeArg = v5 ? "readbin" : "readbatch"
    let reader = try LineProcess(executable: try helperPath(), arguments: [modeArg, target], role: .reader)
    do {
        if v5 {
            let ready = try reader.readExact(length: 16, timeoutSeconds: 20.0)
            guard ready.prefix(4) == Data("EDPR".utf8) else {
                reader.terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
        } else {
            let readyLine = try reader.readLine(timeoutSeconds: 20.0)
            guard let readyObj = (try? JSONSerialization.jsonObject(with: readyLine)) as? [String: Any],
                  (readyObj["ready"] as? Bool) == true else {
                reader.terminate()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
        }
    } catch let err as Failure {
        reader.terminate()
        throw err
    } catch {
        reader.terminate()
        throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
    }
    persistentReader = reader
    persistentReaderTarget = target
    persistentReaderIsV5 = v5
    return reader
}

func emitProgress(_ fields: [String: Any]) {
    var payload = fields
    payload["progress"] = true
    guard let encoded = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]) else { return }
    print(String(decoding: encoded, as: UTF8.self))
    fflush(stdout)
}

func registryIdentity(_ target: String) throws -> UInt64 {
    let bsdName = (target as NSString).lastPathComponent
    guard let matching = IOBSDNameMatching(kIOMainPortDefault, 0, bsdName) else { throw Failure(message: "USB device unavailable") }
    let entry = IOServiceGetMatchingService(kIOMainPortDefault, matching)
    guard entry != 0 else { throw Failure(message: "USB device unavailable") }
    defer { IOObjectRelease(entry) }
    var identity: UInt64 = 0
    guard IORegistryEntryGetRegistryEntryID(entry, &identity) == KERN_SUCCESS else { throw Failure(message: "USB identity unavailable") }
    return identity
}

func validateSession() throws {
    guard selected != nil, !key.isEmpty, deviceIdentity != 0 else { throw Failure(message: "Session closed") }
    guard (try? registryIdentity(disk)) == deviceIdentity else {
        reset(); throw Failure(message: "U 盘已断开或重新插入，请重新登录。")
    }
}

private func oneShotSectorRead(_ target: String, _ lba: UInt64, _ count: Int) throws -> Data {
    if isV5Helper() {
        return try sectorReadBatch(target, [(lba, count)])[0]
    }
    let proc = try LineProcess(executable: try helperPath(), arguments: ["read", target, String(lba), String(count)], role: .transient)
    defer { proc.terminate() }
    proc.closeStdin()
    let text = try proc.readAll(timeoutSeconds: 15.0)
    guard proc.waitForExit(timeoutSeconds: 5.0) == 0 else {
        throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
    }
    guard let bytes = Data(base64Encoded: text, options: .ignoreUnknownCharacters), bytes.count == count * 512 else {
        throw Failure(message: "Short device read")
    }
    return bytes
}

private func performReadBatch(_ target: String, _ regions: [(UInt64, Int)]) throws -> [Data] {
    var subRequests = [(lba: UInt64, count: Int, regionIndex: Int)]()
    subRequests.reserveCapacity(regions.count)
    for (idx, (lba, count)) in regions.enumerated() {
        var curLBA = lba
        var remaining = count
        while remaining > 0 {
            let step = min(remaining, maxReadBatchSectors)
            subRequests.append((curLBA, step, idx))
            curLBA += UInt64(step)
            remaining -= step
        }
    }

    let reader = try ensureReader(target)
    var results = Array(repeating: Data(), count: regions.count)
    if persistentReaderIsV5 {
        for sub in subRequests {
            var req = Data(count: 16)
            req.withUnsafeMutableBytes { raw in
                raw.storeBytes(of: sub.lba.littleEndian, toByteOffset: 0, as: UInt64.self)
                raw.storeBytes(of: UInt32(sub.count).littleEndian, toByteOffset: 8, as: UInt32.self)
                raw.storeBytes(of: UInt32(0).littleEndian, toByteOffset: 12, as: UInt32.self)
            }
            try reader.writeAll(req)
            let rsp = try reader.readExact(length: 8, timeoutSeconds: 30.0)
            let status = rsp.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self).littleEndian }
            let byteLen = Int(rsp.withUnsafeBytes { $0.load(fromByteOffset: 4, as: UInt32.self).littleEndian })
            guard status == 0, byteLen == sub.count * 512 else {
                closeReader()
                throw Failure(message: "U 盘扇区读取失败，请检查连接后重试。")
            }
            let payload = try reader.readExact(length: byteLen, timeoutSeconds: 30.0)
            if results[sub.regionIndex].isEmpty {
                results[sub.regionIndex] = payload
            } else {
                results[sub.regionIndex].append(payload)
            }
        }
        return results
    }

    let errPrefix = Data("ERR ".utf8)
    let errExact = Data("ERR".utf8)

    var batchStart = 0
    while batchStart < subRequests.count {
        let batchEnd = min(batchStart + 64, subRequests.count)
        var commands = Data()
        for k in batchStart..<batchEnd {
            let sub = subRequests[k]
            commands.append(Data("\(sub.lba) \(sub.count)\n".utf8))
        }
        try reader.writeAll(commands)
        for k in batchStart..<batchEnd {
            let sub = subRequests[k]
            let line = try reader.readLine(timeoutSeconds: 30.0)
            if line.starts(with: errPrefix) || line == errExact {
                closeReader()
                throw Failure(message: "U 盘扇区读取失败，请检查连接后重试。")
            }
            guard let decoded = Data(base64Encoded: line, options: .ignoreUnknownCharacters),
                  decoded.count == sub.count * 512 else {
                closeReader()
                throw Failure(message: "批量读取扇区长度不符")
            }
            if results[sub.regionIndex].isEmpty {
                results[sub.regionIndex] = decoded
            } else {
                results[sub.regionIndex].append(decoded)
            }
        }
        batchStart = batchEnd
    }
    return results
}

func sectorReadBatch(_ target: String, _ regions: [(UInt64, Int)]) throws -> [Data] {
    guard !regions.isEmpty else { return [] }
    for (_, count) in regions {
        guard count > 0 else { throw Failure(message: "Short device read") }
    }
    let hadExistingReader = (persistentReader != nil && persistentReaderTarget == target)
    do {
        return try performReadBatch(target, regions)
    } catch is ReaderBrokenPipe {
        closeReader()
        if hadExistingReader {
            do {
                return try performReadBatch(target, regions)
            } catch is ReaderBrokenPipe {
                closeReader()
                throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
            }
        }
        throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
    }
}

func sectorRead(_ target: String, _ lba: UInt64, _ count: Int) throws -> [UInt8] {
    if selected != nil && target == disk {
        let data = try sectorReadBatch(target, [(lba, count)])[0]
        return Array(data)
    }
    return Array(try oneShotSectorRead(target, lba, count))
}

func reset() {
    closeReader()
    key = []; selected = nil; disk = ""; diskFingerprint = Data(); deviceIdentity = 0
}

func filesystem(_ boot: [UInt8], limit: UInt64) -> String? {
    guard boot.count >= 512, boot[510] == 0x55, boot[511] == 0xaa else { return nil }
    func u16(_ p: Int) -> UInt64 { UInt64(boot[p]) | UInt64(boot[p+1])<<8 }
    func u32(_ p: Int) -> UInt64 { u16(p) | u16(p+2)<<16 }
    if Array(boot[3..<11]) == Array("NTFS    ".utf8) { return "NTFS" }
    if Array(boot[3..<11]) == Array("EXFAT   ".utf8), boot[108] == 9,
       boot[109] <= 16, boot[110] > 0, boot[110] <= 2 { return "exFAT" }
    let bytes = u16(11), cluster = UInt64(boot[13]), reserved = u16(14), fats = UInt64(boot[16])
    let total = u16(19) == 0 ? u32(32) : u16(19)
    let fatSize = u16(22) == 0 ? u32(36) : u16(22)
    guard bytes == 512, cluster > 0, cluster <= 128, cluster & (cluster-1) == 0,
          reserved > 0, fats > 0, fats <= 2, fatSize > 0, total <= limit/512 else { return nil }
    let overhead = reserved + fats*fatSize + (u16(17)*32+511)/512
    guard total > overhead else { return nil }
    let count = (total-overhead)/cluster
    guard count >= 32 else { return nil }
    return count < 4085 ? "FAT12" : count < 65525 ? "FAT16" : "FAT32"
}

func identity(_ request: [String: Any]) throws -> [String: Any] {
    guard let target = request["disk"] as? String,
          target.range(of: "^/dev/disk[0-9]+$", options: .regularExpression) != nil else { throw Failure(message: "Invalid device") }
    _ = try externalUSBDescription(target)
    let label = Data(try sectorRead(target, 11, 2))
    guard label.prefix(4) == Data("DRKB".utf8) else { throw Failure(message: "请选择 EDP 加密 U 盘。") }
    return ["device_id": digest(label)]
}

func externalUSBDescription(_ target: String) throws -> [String: Any] {
    guard let session = DASessionCreate(kCFAllocatorDefault),
          let diskObj = DADiskCreateFromBSDName(kCFAllocatorDefault, session, target),
          let info = DADiskCopyDescription(diskObj) as? [String: Any],
          info["DADeviceInternal"] as? Bool == false, info["DAMediaWhole"] as? Bool == true,
          info["DADeviceProtocol"] as? String == "USB", info["DAMediaBlockSize"] as? Int == 512,
          let size = info["DAMediaSize"] as? NSNumber, size.uint64Value > 0 else {
        throw Failure(message: "External USB disk required")
    }
    return info
}

func unlock(_ request: [String: Any]) throws -> [String: Any] {
    reset()
    guard let target = request["disk"] as? String,
          target.range(of: "^/dev/disk[0-9]+$", options: .regularExpression) != nil,
          let password = request["password"] as? String else { throw Failure(message: "Invalid request") }
    let info = try externalUSBDescription(target)
    guard let size = info["DAMediaSize"] as? NSNumber else { throw Failure(message: "External USB disk required") }
    do {
        let headerSectors = try sectorReadBatch(target, [(11, 1), (12, 1)])
        let s11 = headerSectors[0], s12 = headerSectors[1]
        let identity = try registryIdentity(target)
        guard s11.prefix(4) == Data("DRKB".utf8) else { throw Failure(message: "Not an EDP encrypted disk") }
        var areas: [Area]?
        for (vid, pid) in usbPairs() {
            if let id = identifier(s11, vid, pid, size.uint64Value), let result = labelAreas(s12, id) {
                areas = result; break
            }
        }
        let kind = UInt32((request["kind"] as? Int) ?? 2)
        guard let area = areas?.first(where: { $0.kind == kind }), area.startLBA > 0,
              area.sectorSize == 512, area.mode == 2, area.sizeBytes % 512 == 0,
              area.sectors > 0, area.startLBA + area.sectors <= size.uint64Value / 512,
              area.tail.count >= 16 else { throw Failure(message: "Encrypted partition could not be decoded") }
        guard area.verifier == verifier(password) else { throw Failure(message: "Password incorrect for this partition") }
        let blob = Array(area.tail.suffix(16))
        var candidates = [Array(Insecure.MD5.hash(data: Data(password.utf8))), derive(password, blob), blob]
        if area.tail.count >= 20 { candidates.append(derive(password, Array(area.tail.dropFirst(4).prefix(16)))) }
        let encryptedBoot = Array(try sectorReadBatch(target, [(area.startLBA, 1)])[0])
        var chosen: [UInt8]?
        var format = ""
        for candidate in candidates where candidate.count == 16 {
            let boot = decrypt(encryptedBoot, candidate)
            if let detected = filesystem(boot, limit: area.sizeBytes) {
                chosen = candidate; format = detected; break
            }
        }
        guard let chosen else { throw Failure(message: "密码校验通过，但无法识别分区格式；支持 NTFS、FAT 和 exFAT。") }
        diskFingerprint = s11
        key = chosen; selected = area; disk = target
        deviceIdentity = identity
        let binding = s11 + s12 + Data(encryptedBoot)
        let v5 = isV5Helper()
        return [
            "filesystem": format,
            "size": area.sectors * 512,
            "kind": kind,
            "batch_write": true,
            "stream_v2": true,
            "commit_stream": helperSupportsStrictFlush(),
            "read_bin": true,
            "fast_precheck": true,
            "helper_v5": v5,
            "max_write_chunk": v5 ? maxChunkBytesV5 : maxChunkBytesV4,
            "device_id": digest(s11 + s12),
            "fingerprint": SHA256.hash(data: binding).map { String(format: "%02x", $0) }.joined()
        ]
    } catch {
        closeReader()
        throw error
    }
}

func digest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

private func parallelTransform(_ data: Data, key: [UInt8], transform: ([UInt8], [UInt8]) -> [UInt8]) throws -> Data {
    let total = data.count
    if total == 0 { return Data() }
    guard total >= 256 * 1024, total % 512 == 0 else {
        let out = transform(Array(data), key)
        guard out.count == total else { throw Failure(message: "Sector transform returned unexpected length") }
        return Data(out)
    }
    let totalSectors = total / 512
    let workers = min(6, max(2, ProcessInfo.processInfo.activeProcessorCount))
    let actualWorkers = min(workers, totalSectors)
    let sectorsPerWorker = totalSectors / actualWorkers
    let remainderSectors = totalSectors % actualWorkers

    var slices = [(start: Int, end: Int)]()
    slices.reserveCapacity(actualWorkers)
    var curByte = 0
    for idx in 0..<actualWorkers {
        let sec = sectorsPerWorker + (idx < remainderSectors ? 1 : 0)
        let bytes = sec * 512
        slices.append((curByte, curByte + bytes))
        curByte += bytes
    }

    var outputs = [[UInt8]](repeating: [], count: actualWorkers)
    var valid = true
    let lock = NSLock()
    DispatchQueue.concurrentPerform(iterations: actualWorkers) { idx in
        let (s, e) = slices[idx]
        let chunk = Array(data[s..<e])
        let out = transform(chunk, key)
        if out.count != (e - s) {
            lock.lock(); valid = false; lock.unlock()
            return
        }
        outputs[idx] = out
    }
    guard valid else { throw Failure(message: "Sector transform returned unexpected length") }
    var merged = Data()
    merged.reserveCapacity(total)
    for part in outputs {
        merged.append(contentsOf: part)
    }
    return merged
}

func decryptParallel(_ data: Data, key: [UInt8]) throws -> Data {
    try parallelTransform(data, key: key, transform: decrypt)
}

func encryptParallel(_ data: Data, key: [UInt8]) throws -> Data {
    try parallelTransform(data, key: key, transform: encrypt)
}

private func alignedChunkRange(_ item: [String: Any], area: Area) throws -> (UInt64, Int) {
    guard let number = item["offset"] as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID(),
          number.int64Value >= 0,
          let count = item["count"] as? Int,
          count > 0, count <= maxChunkBytes, count % 512 == 0 else {
        throw Failure(message: "Invalid aligned range")
    }
    let offset = number.uint64Value
    guard offset % 512 == 0, offset <= area.sizeBytes,
          UInt64(count) <= area.sizeBytes - offset else {
        throw Failure(message: "Write outside partition")
    }
    return (offset, count)
}

func alignedRange(_ request: [String: Any]) throws -> (Area, UInt64, Int) {
    try validateSession()
    guard let area = selected else { throw Failure(message: "Session closed") }
    let (offset, count) = try alignedChunkRange(request, area: area)
    return (area, offset, count)
}

private func recoveryRootURL() throws -> URL {
    let rawRoot = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/EDPNTFSReader/Recovery", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return rawRoot.standardizedFileURL.resolvingSymlinksInPath()
}

private func validatedRecoveryURL(_ path: String, isDirectory: Bool) throws -> URL {
    guard !path.isEmpty else { throw Failure(message: "Invalid recovery location") }
    let root = try recoveryRootURL()
    let rawURL = URL(fileURLWithPath: path, isDirectory: isDirectory).standardizedFileURL
    let resolved: URL
    if FileManager.default.fileExists(atPath: rawURL.path) {
        resolved = rawURL.resolvingSymlinksInPath()
    } else {
        let parent = rawURL.deletingLastPathComponent().resolvingSymlinksInPath()
        resolved = parent.appendingPathComponent(rawURL.lastPathComponent, isDirectory: isDirectory).standardizedFileURL
    }
    guard resolved.path.hasPrefix(root.path + "/") else {
        throw Failure(message: "Invalid recovery location")
    }
    return resolved
}

private func verifyDiskFingerprint() throws {
    let fpBatch = try sectorReadBatch(disk, [(11, 1)])
    guard fpBatch.first == diskFingerprint else {
        reset()
        throw Failure(message: "USB device disconnected or changed")
    }
}

private func preadExact(_ fd: Int32, offset: UInt64, count: Int, errorMessage: String) throws -> Data {
    guard count >= 0, offset <= UInt64(Int64.max),
          offset <= UInt64(Int64.max) - UInt64(count) else {
        throw Failure(message: errorMessage)
    }
    if count == 0 { return Data() }
    var buf = Data(count: count)
    try buf.withUnsafeMutableBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { throw Failure(message: errorMessage) }
        var done = 0
        while done < count {
            let n = Darwin.pread(fd, base.advanced(by: done), count - done, off_t(offset) + off_t(done))
            if n > 0 {
                done += n
            } else if n == -1 && errno == EINTR {
                continue
            } else {
                throw Failure(message: errorMessage)
            }
        }
    }
    return buf
}

private func pwriteExact(_ fd: Int32, data: Data, offset: UInt64, errorMessage: String) throws {
    let count = data.count
    guard offset <= UInt64(Int64.max),
          offset <= UInt64(Int64.max) - UInt64(count) else {
        throw Failure(message: errorMessage)
    }
    if count == 0 { return }
    try data.withUnsafeBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { throw Failure(message: errorMessage) }
        var done = 0
        while done < count {
            let n = Darwin.pwrite(fd, base.advanced(by: done), count - done, off_t(offset) + off_t(done))
            if n > 0 {
                done += n
            } else if n == -1 && errno == EINTR {
                continue
            } else {
                throw Failure(message: errorMessage)
            }
        }
    }
}

private func executeWriteBatch(
    diskPath: String,
    backupDir: URL,
    totalRegions: Int,
    totalBytes: Int,
    failureMessage: String = "写入结果异常，需要恢复原扇区。",
    regionProvider: (Int) throws -> (lba: UInt64, sectors: Int, data: Data),
    onRegionDone: ((Int) -> Void)? = nil,
    onBeforeFlush: (() -> Void)? = nil
) throws {
    closeReader()
    try FileManager.default.createDirectory(at: backupDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let backupRun = backupDir.appendingPathComponent(UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: backupRun, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])

    // The helper builds its partition matcher from a BSD name such as disk4.
    let deviceName = (diskPath as NSString).lastPathComponent
    if isV5Helper() {
        let writer = try LineProcess(executable: try helperPath(), arguments: ["writebin", deviceName], role: .writer)
        defer { writer.terminate() }
        let ready = try writer.readExact(length: 16, timeoutSeconds: 60.0)
        guard ready.prefix(4) == Data("EDPW".utf8) else {
            throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
        }
        for i in 0..<totalRegions {
            try autoreleasepool {
                let (lba, sectors, chunkData) = try regionProvider(i)
                var hdr = Data(count: 16)
                hdr.withUnsafeMutableBytes { raw in
                    raw.storeBytes(of: lba.littleEndian, toByteOffset: 0, as: UInt64.self)
                    raw.storeBytes(of: UInt32(sectors).littleEndian, toByteOffset: 8, as: UInt32.self)
                    raw.storeBytes(of: UInt32(0).littleEndian, toByteOffset: 12, as: UInt32.self)
                }
                do {
                    try writer.writeAll(hdr)
                    try writer.writeAll(chunkData)
                    let ack = try writer.readExact(length: 16, timeoutSeconds: 60.0)
                    let status = ack.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self).littleEndian }
                    let ackLba = ack.withUnsafeBytes { $0.load(fromByteOffset: 8, as: UInt64.self).littleEndian }
                    guard status == 0, ackLba == lba else {
                        throw Failure(message: failureMessage)
                    }
                } catch let err as Failure {
                    throw err
                } catch {
                    throw Failure(message: failureMessage)
                }
                onRegionDone?(i)
            }
        }
        var commitHdr = Data(count: 16)
        commitHdr.withUnsafeMutableBytes { raw in
            raw.storeBytes(of: UInt64(0).littleEndian, toByteOffset: 0, as: UInt64.self)
            raw.storeBytes(of: UInt32(0).littleEndian, toByteOffset: 8, as: UInt32.self)
            raw.storeBytes(of: UInt32(1).littleEndian, toByteOffset: 12, as: UInt32.self)
        }
        onBeforeFlush?()
        try writer.writeAll(commitHdr)
        let summary = try writer.readExact(length: 16, timeoutSeconds: 60.0)
        let sumStatus = summary.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt32.self).littleEndian }
        let sumRegions = Int(summary.withUnsafeBytes { $0.load(fromByteOffset: 4, as: UInt32.self).littleEndian })
        let sumBytes = summary.withUnsafeBytes { $0.load(fromByteOffset: 8, as: UInt64.self).littleEndian }
        writer.closeStdin()
        guard sumStatus == 0, sumRegions == totalRegions, sumBytes == UInt64(totalBytes),
              writer.waitForExit(timeoutSeconds: 60.0) == 0 else {
            throw Failure(message: failureMessage)
        }
        return
    }

    let writer = try LineProcess(executable: try helperPath(), arguments: ["writebatch", deviceName, backupRun.path], role: .writer)
    defer { writer.terminate() }

    let readyLine: Data
    do {
        readyLine = try writer.readLine(timeoutSeconds: 60.0)
    } catch let err as Failure {
        throw err
    } catch {
        throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
    }
    guard let readyObj = (try? JSONSerialization.jsonObject(with: readyLine)) as? [String: Any],
          (readyObj["ready"] as? Bool) == true else {
        throw Failure(message: "U 盘访问失败或响应超时，请重新插拔后刷新。")
    }

    for i in 0..<totalRegions {
        try autoreleasepool {
            let (lba, sectors, chunkData) = try regionProvider(i)
            var cmd = Data("\(lba) \(sectors) ".utf8)
            cmd.append(chunkData.base64EncodedData())
            cmd.append(0x0A)
            do {
                try writer.writeAll(cmd)
                let ackLine = try writer.readLine(timeoutSeconds: 60.0)
                guard let ackObj = (try? JSONSerialization.jsonObject(with: ackLine)) as? [String: Any],
                      (ackObj["done"] as? NSNumber)?.uint64Value == lba else {
                    throw Failure(message: failureMessage)
                }
            } catch let err as Failure {
                throw err
            } catch {
                throw Failure(message: failureMessage)
            }
            onRegionDone?(i)
        }
    }

    writer.closeStdin()
    let summaryLine: Data
    do {
        summaryLine = try writer.readLine(timeoutSeconds: 60.0)
    } catch let err as Failure {
        throw err
    } catch {
        throw Failure(message: failureMessage)
    }
    guard let summary = (try? JSONSerialization.jsonObject(with: summaryLine)) as? [String: Any],
          (summary["regions"] as? NSNumber)?.intValue == totalRegions,
          (summary["bytes"] as? NSNumber)?.int64Value == Int64(totalBytes),
          writer.waitForExit(timeoutSeconds: 60.0) == 0 else {
        throw Failure(message: failureMessage)
    }
}

func rawBytes(_ request: [String: Any]) throws -> [String: Any] {
    let (area, offset, count) = try alignedRange(request)
    let data = Data(try sectorRead(disk, area.startLBA + offset / 512, count / 512))
    return ["data": data.base64EncodedString(), "sha256": digest(data)]
}

func sealBytes(_ request: [String: Any]) throws -> [String: Any] {
    _ = try alignedRange(request)
    guard let count = request["count"] as? Int,
          let oldText = request["before"] as? String, let newText = request["after"] as? String,
          let old = Data(base64Encoded: oldText), let new = Data(base64Encoded: newText),
          old.count == count, new.count == count else { throw Failure(message: "Invalid staged bytes") }
    let oldCipher = encrypt(Array(old), key), newCipher = encrypt(Array(new), key)
    guard decrypt(oldCipher, key) == Array(old), decrypt(newCipher, key) == Array(new) else {
        throw Failure(message: "Encryption round-trip verification failed")
    }
    return ["before": Data(oldCipher).base64EncodedString(), "after": Data(newCipher).base64EncodedString()]
}

func sealStream(_ request: [String: Any]) throws -> [String: Any] {
    try validateSession()
    guard let area = selected,
          let beforePath = request["before_file"] as? String,
          let afterPath = request["after_file"] as? String,
          let rawChunks = request["chunks"] as? [[String: Any]] else {
        throw Failure(message: "Invalid seal_stream request")
    }
    let defaultStagedPath = request["staged_file"] as? String ?? ""
    let compactMeta = (request["compact_meta"] as? Bool) ?? false
    let beforeURL = try validatedRecoveryURL(beforePath, isDirectory: false)
    let afterURL = try validatedRecoveryURL(afterPath, isDirectory: false)
    guard beforeURL.path != afterURL.path else {
        throw Failure(message: "Invalid recovery location")
    }

    struct SealChunk {
        let lba: UInt64
        let count: Int
        let sectors: Int
        let payloadOffset: UInt64
        let srcPath: String
        let srcOffset: UInt64
        let freeAlloc: Bool
    }
    var chunks = [SealChunk]()
    chunks.reserveCapacity(rawChunks.count)
    var totalBytes = 0
    for item in rawChunks {
        let (offset, count) = try alignedChunkRange(item, area: area)
        let freeAlloc = (item["free_alloc"] as? Bool) ?? false
        let srcPath = (item["src_file"] as? String) ?? defaultStagedPath
        guard !srcPath.isEmpty else { throw Failure(message: "Invalid staged source path") }
        let payloadOff: UInt64
        let srcOff: UInt64
        if compactMeta {
            guard let srcOffNum = item["src_offset"] as? NSNumber,
                  CFGetTypeID(srcOffNum) != CFBooleanGetTypeID(),
                  srcOffNum.int64Value >= 0 else {
                throw Failure(message: "Invalid staged source offset")
            }
            srcOff = srcOffNum.uint64Value
            payloadOff = srcOff
        } else {
            guard let payloadNum = item["payload_offset"] as? NSNumber,
                  CFGetTypeID(payloadNum) != CFBooleanGetTypeID(),
                  payloadNum.int64Value >= 0 else {
                throw Failure(message: "Invalid staged payload offset")
            }
            payloadOff = payloadNum.uint64Value
            srcOff = (item["src_offset"] as? NSNumber)?.uint64Value ?? payloadOff
        }
        chunks.append(SealChunk(
            lba: area.startLBA + offset / 512,
            count: count,
            sectors: count / 512,
            payloadOffset: payloadOff,
            srcPath: srcPath,
            srcOffset: srcOff,
            freeAlloc: freeAlloc
        ))
        totalBytes += count
    }

    try verifyDiskFingerprint()

    var openSrcHandles = [String: FileHandle]()
    defer { for (_, h) in openSrcHandles { try? h.close() } }
    func handleFor(_ p: String) throws -> FileHandle {
        if let existing = openSrcHandles[p] { return existing }
        do {
            let h = try FileHandle(forReadingFrom: URL(fileURLWithPath: p))
            openSrcHandles[p] = h
            return h
        } catch {
            throw Failure(message: "无法打开暂存明文文件。")
        }
    }

    try FileManager.default.createDirectory(at: beforeURL.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try FileManager.default.createDirectory(at: afterURL.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])

    var beforeFD = Darwin.open(beforeURL.path, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW, mode_t(0o600))
    guard beforeFD >= 0 else { throw Failure(message: "无法创建恢复记录文件。") }
    defer { if beforeFD >= 0 { _ = Darwin.close(beforeFD) } }

    var afterFD = Darwin.open(afterURL.path, O_CREAT | O_TRUNC | O_WRONLY | O_NOFOLLOW, mode_t(0o600))
    guard afterFD >= 0 else { throw Failure(message: "无法创建暂存密文文件。") }
    defer { if afterFD >= 0 { _ = Darwin.close(afterFD) } }

    var digests = [[String: Any]]()
    digests.reserveCapacity(chunks.count)
    var doneBytes = 0
    var beforeWriteOffset: UInt64 = 0
    var afterWriteOffset: UInt64 = 0

    for (i, chunk) in chunks.enumerated() {
        try autoreleasepool {
            let srcHandle = try handleFor(chunk.srcPath)
            let afterPlain = try preadExact(
                srcHandle.fileDescriptor,
                offset: chunk.srcOffset,
                count: chunk.count,
                errorMessage: "Invalid staged bytes"
            )
            if chunk.freeAlloc {
                if compactMeta {
                    digests.append([
                        "before_sha256": "",
                        "after_sha256": "",
                        "before_offset": 0,
                        "after_offset": 0,
                        "free_alloc": true
                    ])
                } else {
                    let afterCipher = try encryptParallel(afterPlain, key: key)
                    guard afterCipher.count == chunk.count else {
                        throw Failure(message: "Encryption returned unexpected length")
                    }
                    try pwriteExact(afterFD, data: afterCipher, offset: chunk.payloadOffset, errorMessage: "无法写入暂存密文文件。")
                    digests.append([
                        "before_sha256": "",
                        "after_sha256": digest(afterCipher),
                        "before_offset": 0,
                        "after_offset": chunk.payloadOffset,
                        "free_alloc": true
                    ])
                }
            } else {
                var beforeCipher = Data()
                var readErr: Error?
                let grp = DispatchGroup()
                grp.enter()
                DispatchQueue.global(qos: .userInitiated).async {
                    do {
                        beforeCipher = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
                    } catch {
                        readErr = error
                    }
                    grp.leave()
                }
                let afterCipher = try encryptParallel(afterPlain, key: key)
                guard afterCipher.count == chunk.count else {
                    grp.wait()
                    throw Failure(message: "Encryption returned unexpected length")
                }
                grp.wait()
                if let readErr { throw readErr }
                let bOff = beforeWriteOffset
                try pwriteExact(beforeFD, data: beforeCipher, offset: bOff, errorMessage: "无法写入恢复记录文件。")
                beforeWriteOffset += UInt64(chunk.count)
                let aOff = compactMeta ? afterWriteOffset : chunk.payloadOffset
                try pwriteExact(afterFD, data: afterCipher, offset: aOff, errorMessage: "无法写入暂存密文文件。")
                if compactMeta {
                    afterWriteOffset += UInt64(chunk.count)
                }
                digests.append([
                    "before_sha256": digest(beforeCipher),
                    "after_sha256": digest(afterCipher),
                    "before_offset": bOff,
                    "after_offset": aOff,
                    "free_alloc": false
                ])
            }
            doneBytes += chunk.count
            emitProgress([
                "subphase": "seal",
                "done": i + 1,
                "total": chunks.count,
                "bytes": doneBytes,
                "total_bytes": totalBytes
            ])
        }
    }

    guard Darwin.fsync(beforeFD) == 0, Darwin.fsync(afterFD) == 0 else {
        throw Failure(message: "无法落盘恢复记录文件。")
    }
    let closeBefore = Darwin.close(beforeFD)
    beforeFD = -1
    let closeAfter = Darwin.close(afterFD)
    afterFD = -1
    guard closeBefore == 0, closeAfter == 0 else {
        throw Failure(message: "无法关闭恢复记录文件。")
    }

    return ["digests": digests, "chunks": digests, "bytes": totalBytes]
}

func guardedWrite(_ request: [String: Any]) throws -> [String: Any] {
    let (area, offset, count) = try alignedRange(request)
    guard let text = request["data"] as? String, let data = Data(base64Encoded: text), data.count == count,
          let expected = request["expected_sha256"] as? String,
          let backupPath = request["backup"] as? String else { throw Failure(message: "Invalid write request") }
    let backup = try validatedRecoveryURL(backupPath, isDirectory: true)
    let lba = area.startLBA + offset / 512
    let current = Data(try sectorRead(disk, lba, count / 512))
    guard digest(current) == expected else { throw Failure(message: "U 盘内容已发生变化，未执行写入。") }
    try validateSession()
    closeReader()
    try executeWriteBatch(
        diskPath: disk,
        backupDir: backup,
        totalRegions: 1,
        totalBytes: count,
        failureMessage: "写入结果异常，需要恢复原扇区。",
        regionProvider: { _ in (lba, count / 512, data) }
    )
    try validateSession()
    let actual = Data(try sectorRead(disk, lba, count / 512))
    guard actual == data else { throw Failure(message: "写入后校验失败，需要恢复原扇区。") }
    return ["bytes": count, "sha256": digest(actual)]
}

func guardedWriteBatch(_ request: [String: Any]) throws -> [String: Any] {
    guard let items = request["items"] as? [[String: Any]], !items.isEmpty, items.count <= 16,
          let backupPath = request["backup"] as? String else { throw Failure(message: "Invalid write batch") }
    try validateSession()
    guard let area = selected else { throw Failure(message: "Session closed") }
    let backup = try validatedRecoveryURL(backupPath, isDirectory: true)

    var writes = [(lba: UInt64, count: Int, data: Data, expected: String)]()
    var readRegions = [(UInt64, Int)]()
    var total = 0
    for item in items {
        let (offset, count) = try alignedChunkRange(item, area: area)
        guard let text = item["data"] as? String, let data = Data(base64Encoded: text), data.count == count,
              let expected = item["expected_sha256"] as? String else { throw Failure(message: "Invalid write batch entry") }
        let lba = area.startLBA + offset / 512
        let sectors = count / 512
        readRegions.append((lba, sectors))
        writes.append((lba, count, data, expected))
        total += count
    }

    let beforeDataList = try sectorReadBatch(disk, readRegions)
    for i in 0..<writes.count {
        guard digest(beforeDataList[i]) == writes[i].expected else {
            throw Failure(message: "U 盘内容已发生变化，未执行写入。")
        }
    }
    try validateSession()
    closeReader()
    try executeWriteBatch(
        diskPath: disk,
        backupDir: backup,
        totalRegions: writes.count,
        totalBytes: total,
        failureMessage: "批量写入结果异常，需要恢复原扇区。",
        regionProvider: { idx in
            let w = writes[idx]
            return (w.lba, w.count / 512, w.data)
        }
    )
    try validateSession()
    let afterDataList = try sectorReadBatch(disk, readRegions)
    for i in 0..<writes.count {
        guard afterDataList[i] == writes[i].data else {
            throw Failure(message: "写入后校验失败，需要恢复原扇区。")
        }
    }
    return ["bytes": total, "regions": writes.count]
}

func writeStream(_ request: [String: Any]) throws -> [String: Any] {
    try validateSession()
    guard let area = selected,
          let afterPath = request["after_file"] as? String,
          let backupPath = request["backup"] as? String,
          let rawChunks = request["chunks"] as? [[String: Any]] else {
        throw Failure(message: "Invalid write_stream request")
    }
    let skipPrecheck = (request["skip_precheck"] as? Bool) ?? false
    let precheckMode = (request["precheck_mode"] as? String) ?? (skipPrecheck ? "none" : "full")
    let afterURL = try validatedRecoveryURL(afterPath, isDirectory: false)
    let backupURL = try validatedRecoveryURL(backupPath, isDirectory: true)

    struct WriteStreamChunk {
        let lba: UInt64
        let count: Int
        let sectors: Int
        let payloadOffset: UInt64
        let beforeSHA256: String
        let afterSHA256: String
        let freeAlloc: Bool
    }
    var chunks = [WriteStreamChunk]()
    chunks.reserveCapacity(rawChunks.count)
    var totalBytes = 0
    for item in rawChunks {
        let (offset, count) = try alignedChunkRange(item, area: area)
        guard let payloadNum = item["payload_offset"] as? NSNumber,
              CFGetTypeID(payloadNum) != CFBooleanGetTypeID(),
              payloadNum.int64Value >= 0,
              let afterSHA = item["after_sha256"] as? String, !afterSHA.isEmpty else {
            throw Failure(message: "Invalid write_stream chunk")
        }
        let freeAlloc = (item["free_alloc"] as? Bool) ?? false
        let beforeSHA = item["before_sha256"] as? String ?? ""
        if !freeAlloc && beforeSHA.isEmpty {
            throw Failure(message: "Invalid write_stream chunk")
        }
        chunks.append(WriteStreamChunk(
            lba: area.startLBA + offset / 512,
            count: count,
            sectors: count / 512,
            payloadOffset: payloadNum.uint64Value,
            beforeSHA256: beforeSHA,
            afterSHA256: afterSHA,
            freeAlloc: freeAlloc
        ))
        totalBytes += count
    }

    if chunks.isEmpty {
        try verifyDiskFingerprint()
        return ["bytes": 0, "regions": 0]
    }

    let afterHandle: FileHandle
    do {
        afterHandle = try FileHandle(forReadingFrom: afterURL)
    } catch {
        throw Failure(message: "写入恢复记录不完整，请保留备份。")
    }
    defer { try? afterHandle.close() }

    if precheckMode != "none" {
        try verifyDiskFingerprint()
        if precheckMode == "fast" {
            var selectedIndices = Set<Int>()
            var metaIndices = [Int]()
            for (idx, c) in chunks.enumerated() where !c.freeAlloc {
                metaIndices.append(idx)
            }
            if let firstMeta = metaIndices.first { selectedIndices.insert(firstMeta) }
            if let lastMeta = metaIndices.last { selectedIndices.insert(lastMeta) }
            var smallCount = 0
            for idx in metaIndices where chunks[idx].count <= 65536 {
                selectedIndices.insert(idx)
                smallCount += 1
                if smallCount >= 8 { break }
            }
            let ordered = selectedIndices.sorted()
            let sampleTotalBytes = ordered.reduce(0) { $0 + chunks[$1].count }
            var checkedBytes = 0
            for (step, idx) in ordered.enumerated() {
                let chunk = chunks[idx]
                let current = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
                guard digest(current) == chunk.beforeSHA256 else {
                    throw Failure(message: "U 盘内容已发生变化，未执行写入。")
                }
                checkedBytes += chunk.count
                emitProgress([
                    "subphase": "precheck",
                    "done": step + 1,
                    "total": ordered.count,
                    "bytes": checkedBytes,
                    "total_bytes": sampleTotalBytes
                ])
            }
        } else {
            var precheckedBytes = 0
            for (i, chunk) in chunks.enumerated() where !chunk.freeAlloc {
                try autoreleasepool {
                    let current = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
                    guard digest(current) == chunk.beforeSHA256 else {
                        throw Failure(message: "U 盘内容已发生变化，未执行写入。")
                    }
                    precheckedBytes += chunk.count
                    emitProgress([
                        "subphase": "precheck",
                        "done": i + 1,
                        "total": chunks.count,
                        "bytes": precheckedBytes,
                        "total_bytes": totalBytes
                    ])
                }
            }
        }
    }

    try validateSession()
    closeReader()

    var writtenBytes = 0
    try executeWriteBatch(
        diskPath: disk,
        backupDir: backupURL,
        totalRegions: chunks.count,
        totalBytes: totalBytes,
        failureMessage: "批量写入结果异常，需要恢复原扇区。",
        regionProvider: { i in
            let chunk = chunks[i]
            let chunkData = try preadExact(
                afterHandle.fileDescriptor,
                offset: chunk.payloadOffset,
                count: chunk.count,
                errorMessage: "写入恢复记录不完整，请保留备份。"
            )
            guard digest(chunkData) == chunk.afterSHA256 else {
                throw Failure(message: "暂存密文校验失败，未继续写入。")
            }
            return (chunk.lba, chunk.sectors, chunkData)
        },
        onRegionDone: { i in
            writtenBytes += chunks[i].count
            emitProgress([
                "subphase": "write",
                "done": i + 1,
                "total": chunks.count,
                "bytes": writtenBytes,
                "total_bytes": totalBytes
            ])
        }
    )

    try validateSession()
    try verifyDiskFingerprint()

    var verifiedBytes = 0
    for (i, chunk) in chunks.enumerated() {
        try autoreleasepool {
            let actual = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
            let expectedData = try preadExact(
                afterHandle.fileDescriptor,
                offset: chunk.payloadOffset,
                count: chunk.count,
                errorMessage: "写入恢复记录不完整，请保留备份。"
            )
            guard actual == expectedData else {
                throw Failure(message: "写入后校验失败，需要恢复原扇区。")
            }
            verifiedBytes += chunk.count
            emitProgress([
                "subphase": "verify_disk",
                "done": i + 1,
                "total": chunks.count,
                "bytes": verifiedBytes,
                "total_bytes": totalBytes
            ])
        }
    }

    return ["bytes": totalBytes, "regions": chunks.count]
}

func commitStream(_ request: [String: Any]) throws -> [String: Any] {
    try validateSession()
    guard let area = selected,
          let afterPath = request["after_file"] as? String,
          let backupPath = request["backup"] as? String,
          let rawChunks = request["chunks"] as? [[String: Any]] else {
        throw Failure(message: "Invalid commit_stream request")
    }
    let afterURL = try validatedRecoveryURL(afterPath, isDirectory: false)
    let backupURL = try validatedRecoveryURL(backupPath, isDirectory: true)

    struct CommitChunk {
        let lba: UInt64
        let count: Int
        let sectors: Int
        let srcPath: String
        let srcOffset: UInt64
        let afterOffset: UInt64
        let beforeSHA256: String
        let afterSHA256: String
        let freeAlloc: Bool
    }

    var chunks = [CommitChunk]()
    chunks.reserveCapacity(rawChunks.count)
    var totalBytes = 0
    var hasMeta = false
    for item in rawChunks {
        let (offset, count) = try alignedChunkRange(item, area: area)
        let lba = area.startLBA + offset / 512
        let freeAlloc = (item["free_alloc"] as? Bool) ?? false
        if freeAlloc {
            guard let srcPath = item["src_file"] as? String, !srcPath.isEmpty,
                  let srcOffNum = item["src_offset"] as? NSNumber,
                  CFGetTypeID(srcOffNum) != CFBooleanGetTypeID(),
                  srcOffNum.int64Value >= 0 else {
                throw Failure(message: "Invalid free_alloc commit_stream chunk")
            }
            chunks.append(CommitChunk(
                lba: lba,
                count: count,
                sectors: count / 512,
                srcPath: srcPath,
                srcOffset: srcOffNum.uint64Value,
                afterOffset: 0,
                beforeSHA256: "",
                afterSHA256: "",
                freeAlloc: true
            ))
        } else {
            hasMeta = true
            guard let afterOffNum = item["after_offset"] as? NSNumber,
                  CFGetTypeID(afterOffNum) != CFBooleanGetTypeID(),
                  afterOffNum.int64Value >= 0,
                  let beforeSHA = item["before_sha256"] as? String, !beforeSHA.isEmpty,
                  let afterSHA = item["after_sha256"] as? String, !afterSHA.isEmpty else {
                throw Failure(message: "Invalid metadata commit_stream chunk")
            }
            chunks.append(CommitChunk(
                lba: lba,
                count: count,
                sectors: count / 512,
                srcPath: "",
                srcOffset: 0,
                afterOffset: afterOffNum.uint64Value,
                beforeSHA256: beforeSHA,
                afterSHA256: afterSHA,
                freeAlloc: false
            ))
        }
        totalBytes += count
    }

    let sortedRanges = chunks.map { ($0.lba, $0.lba + UInt64($0.sectors)) }.sorted { $0.0 < $1.0 }
    if sortedRanges.count > 1 {
        for idx in 1..<sortedRanges.count {
            if sortedRanges[idx - 1].1 > sortedRanges[idx].0 {
                throw Failure(message: "Overlapping LBA ranges in commit_stream")
            }
        }
    }

    if chunks.isEmpty {
        try verifyDiskFingerprint()
        return ["bytes": 0, "regions": 0]
    }

    try verifyDiskFingerprint()

    let metaChunks = chunks.filter { !$0.freeAlloc }
    let metaTotalBytes = metaChunks.reduce(0) { $0 + $1.count }
    var precheckBytes = 0
    for (mIdx, chunk) in metaChunks.enumerated() {
        let current = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
        guard digest(current) == chunk.beforeSHA256 else {
            throw Failure(message: "U 盘内容已发生变化，未执行写入。")
        }
        precheckBytes += chunk.count
        emitProgress([
            "subphase": "precheck",
            "protocol": "v3",
            "done": mIdx + 1,
            "total": metaChunks.count,
            "bytes": precheckBytes,
            "total_bytes": metaTotalBytes
        ])
    }

    var openSrcHandles = [String: FileHandle]()
    defer { for (_, h) in openSrcHandles { try? h.close() } }
    func handleFor(_ p: String) throws -> FileHandle {
        if let existing = openSrcHandles[p] { return existing }
        do {
            let h = try FileHandle(forReadingFrom: URL(fileURLWithPath: p))
            openSrcHandles[p] = h
            return h
        } catch {
            throw Failure(message: "无法打开暂存明文文件。")
        }
    }
    for chunk in chunks where chunk.freeAlloc {
        _ = try handleFor(chunk.srcPath)
    }

    var afterHandle: FileHandle?
    if hasMeta {
        do {
            afterHandle = try FileHandle(forReadingFrom: afterURL)
        } catch {
            throw Failure(message: "写入恢复记录不完整，请保留备份。")
        }
    }
    defer { try? afterHandle?.close() }

    func prepareChunk(_ idx: Int) throws -> (Data, String) {
        let chunk = chunks[idx]
        if chunk.freeAlloc {
            let srcHandle = try handleFor(chunk.srcPath)
            let plain = try preadExact(
                srcHandle.fileDescriptor,
                offset: chunk.srcOffset,
                count: chunk.count,
                errorMessage: "Invalid staged bytes"
            )
            let cipher = try encryptParallel(plain, key: key)
            guard cipher.count == chunk.count else {
                throw Failure(message: "Encryption returned unexpected length")
            }
            return (cipher, digest(cipher))
        } else {
            guard let ah = afterHandle else {
                throw Failure(message: "写入恢复记录不完整，请保留备份。")
            }
            let cipher = try preadExact(
                ah.fileDescriptor,
                offset: chunk.afterOffset,
                count: chunk.count,
                errorMessage: "写入恢复记录不完整，请保留备份。"
            )
            let sha = digest(cipher)
            guard sha == chunk.afterSHA256 else {
                throw Failure(message: "暂存密文校验失败，未继续写入。")
            }
            return (cipher, sha)
        }
    }

    try validateSession()
    closeReader()

    var expectedSHA256 = [String](repeating: "", count: chunks.count)
    let prepQueue = DispatchQueue(label: "edp.commit.prep", qos: .userInitiated)
    var inflightGroup: DispatchGroup?
    var inflightIndex: Int = -1
    var inflightResult: Result<(Data, String), Error>?
    let inflightLock = NSLock()

    func scheduleNext(_ idx: Int) {
        guard idx < chunks.count else { return }
        let grp = DispatchGroup()
        grp.enter()
        inflightLock.lock()
        inflightGroup = grp
        inflightIndex = idx
        inflightResult = nil
        inflightLock.unlock()
        prepQueue.async {
            let res: Result<(Data, String), Error>
            do {
                res = .success(try prepareChunk(idx))
            } catch {
                res = .failure(error)
            }
            inflightLock.lock()
            inflightResult = res
            inflightLock.unlock()
            grp.leave()
        }
    }

    func drainInflight() {
        inflightLock.lock()
        let grp = inflightGroup
        inflightLock.unlock()
        grp?.wait()
    }

    scheduleNext(0)
    var writtenBytes = 0
    do {
        try executeWriteBatch(
            diskPath: disk,
            backupDir: backupURL,
            totalRegions: chunks.count,
            totalBytes: totalBytes,
            failureMessage: "批量写入结果异常，需要恢复原扇区。",
            regionProvider: { i in
                inflightLock.lock()
                let grp = inflightGroup
                let idx = inflightIndex
                inflightLock.unlock()
                grp?.wait()
                inflightLock.lock()
                let res = inflightResult
                inflightGroup = nil
                inflightIndex = -1
                inflightResult = nil
                inflightLock.unlock()
                guard idx == i, let res else {
                    throw Failure(message: "流水线准备状态异常。")
                }
                let (cipherData, sha) = try res.get()
                expectedSHA256[i] = sha
                if i + 1 < chunks.count {
                    scheduleNext(i + 1)
                }
                return (chunks[i].lba, chunks[i].sectors, cipherData)
            },
            onRegionDone: { i in
                writtenBytes += chunks[i].count
                emitProgress([
                    "subphase": "write",
                    "protocol": "v3",
                    "done": i + 1,
                    "total": chunks.count,
                    "bytes": writtenBytes,
                    "total_bytes": totalBytes
                ])
            },
            onBeforeFlush: {
                emitProgress([
                    "subphase": "flushing",
                    "protocol": "v3",
                    "done": chunks.count,
                    "total": chunks.count,
                    "bytes": totalBytes,
                    "total_bytes": totalBytes,
                    "message": "正在同步 U 盘闪存缓存…"
                ])
            }
        )
    } catch {
        drainInflight()
        throw error
    }

    try validateSession()
    try verifyDiskFingerprint()

    var verifiedBytes = 0
    for (i, chunk) in chunks.enumerated() {
        try autoreleasepool {
            let actual = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
            guard digest(actual) == expectedSHA256[i] else {
                throw Failure(message: "写入后校验失败，需要恢复原扇区。")
            }
            verifiedBytes += chunk.count
            emitProgress([
                "subphase": "verify_disk",
                "protocol": "v3",
                "done": i + 1,
                "total": chunks.count,
                "bytes": verifiedBytes,
                "total_bytes": totalBytes
            ])
        }
    }

    return ["bytes": totalBytes, "regions": chunks.count]
}

func rollbackStream(_ request: [String: Any]) throws -> [String: Any] {
    try validateSession()
    guard let area = selected,
          let beforePath = request["before_file"] as? String,
          let afterPath = request["after_file"] as? String,
          let backupPath = request["backup"] as? String,
          let rawChunks = request["chunks"] as? [[String: Any]] else {
        throw Failure(message: "Invalid rollback_stream request")
    }
    let beforeURL = try validatedRecoveryURL(beforePath, isDirectory: false)
    let afterURL = try validatedRecoveryURL(afterPath, isDirectory: false)
    let backupURL = try validatedRecoveryURL(backupPath, isDirectory: true)

    struct RollbackChunk {
        let lba: UInt64
        let count: Int
        let sectors: Int
        let payloadOffset: UInt64
        let beforeOffset: UInt64
    }
    var chunks = [RollbackChunk]()
    chunks.reserveCapacity(rawChunks.count)
    var totalScanBytes = 0
    for item in rawChunks {
        if (item["free_alloc"] as? Bool) == true {
            continue
        }
        let (offset, count) = try alignedChunkRange(item, area: area)
        guard let payloadNum = item["payload_offset"] as? NSNumber,
              CFGetTypeID(payloadNum) != CFBooleanGetTypeID(),
              payloadNum.int64Value >= 0 else {
            throw Failure(message: "Invalid rollback_stream chunk")
        }
        let beforeOff = (item["before_offset"] as? NSNumber)?.uint64Value ?? payloadNum.uint64Value
        let afterOff = (item["after_offset"] as? NSNumber)?.uint64Value ?? payloadNum.uint64Value
        chunks.append(RollbackChunk(
            lba: area.startLBA + offset / 512,
            count: count,
            sectors: count / 512,
            payloadOffset: afterOff,
            beforeOffset: beforeOff
        ))
        totalScanBytes += count
    }

    try verifyDiskFingerprint()

    if chunks.isEmpty {
        return ["restored_regions": 0, "restored_bytes": 0]
    }

    let beforeHandle: FileHandle
    let afterHandle: FileHandle
    do {
        beforeHandle = try FileHandle(forReadingFrom: beforeURL)
    } catch {
        throw Failure(message: "写入恢复记录不完整，请保留备份。")
    }
    defer { try? beforeHandle.close() }
    do {
        afterHandle = try FileHandle(forReadingFrom: afterURL)
    } catch {
        throw Failure(message: "写入恢复记录不完整，请保留备份。")
    }
    defer { try? afterHandle.close() }

    struct RestoreRegion {
        var lba: UInt64
        var count: Int
        var beforeData: Data
    }
    var toRestore = [RestoreRegion]()
    var scannedBytes = 0

    for (i, chunk) in chunks.enumerated() {
        try autoreleasepool {
            let beforeData = try preadExact(
                beforeHandle.fileDescriptor,
                offset: chunk.beforeOffset,
                count: chunk.count,
                errorMessage: "写入恢复记录不完整，请保留备份。"
            )
            let afterData = try preadExact(
                afterHandle.fileDescriptor,
                offset: chunk.payloadOffset,
                count: chunk.count,
                errorMessage: "写入恢复记录不完整，请保留备份。"
            )
            let current = try sectorReadBatch(disk, [(chunk.lba, chunk.sectors)])[0]
            scannedBytes += chunk.count
            emitProgress([
                "subphase": "rollback_scan",
                "done": i + 1,
                "total": chunks.count,
                "bytes": scannedBytes,
                "total_bytes": totalScanBytes
            ])

            if current == beforeData {
                return
            }

            let matchesKnown = current.withUnsafeBytes { curBuf -> Bool in
                beforeData.withUnsafeBytes { befBuf -> Bool in
                    afterData.withUnsafeBytes { aftBuf -> Bool in
                        guard let curBase = curBuf.baseAddress,
                              let befBase = befBuf.baseAddress,
                              let aftBase = aftBuf.baseAddress else { return false }
                        for s in 0..<chunk.sectors {
                            let off = s * 512
                            if memcmp(curBase.advanced(by: off), befBase.advanced(by: off), 512) != 0 &&
                               memcmp(curBase.advanced(by: off), aftBase.advanced(by: off), 512) != 0 {
                                return false
                            }
                        }
                        return true
                    }
                }
            }
            guard matchesKnown else {
                throw Failure(message: "检测到恢复记录之外的扇区变化，已停止自动恢复，请保留 U 盘和本机备份。")
            }
            toRestore.append(RestoreRegion(lba: chunk.lba, count: chunk.count, beforeData: beforeData))
        }
    }

    let sorted = toRestore.sorted { $0.lba < $1.lba }
    var hasOverlap = false
    if sorted.count > 1 {
        for k in 1..<sorted.count {
            let prevEnd = sorted[k - 1].lba + UInt64(sorted[k - 1].count / 512)
            if prevEnd > sorted[k].lba {
                hasOverlap = true
                break
            }
        }
    }
    let ordered = hasOverlap ? toRestore : sorted

    var coalesced = [RestoreRegion]()
    for region in ordered {
        if !coalesced.isEmpty {
            let lastIdx = coalesced.count - 1
            if coalesced[lastIdx].lba + UInt64(coalesced[lastIdx].count / 512) == region.lba,
               coalesced[lastIdx].count + region.count <= maxChunkBytes {
                coalesced[lastIdx].count += region.count
                coalesced[lastIdx].beforeData.append(region.beforeData)
                continue
            }
        }
        coalesced.append(region)
    }

    let totalRestoreBytes = coalesced.reduce(0) { $0 + $1.count }

    if !coalesced.isEmpty {
        try validateSession()
        closeReader()

        var restoredBytes = 0
        try executeWriteBatch(
            diskPath: disk,
            backupDir: backupURL,
            totalRegions: coalesced.count,
            totalBytes: totalRestoreBytes,
            failureMessage: "恢复写入结果异常，请保留 U 盘和本机备份。",
            regionProvider: { j in
                let reg = coalesced[j]
                return (reg.lba, reg.count / 512, reg.beforeData)
            },
            onRegionDone: { j in
                restoredBytes += coalesced[j].count
                emitProgress([
                    "subphase": "rollback_write",
                    "done": j + 1,
                    "total": coalesced.count,
                    "bytes": restoredBytes,
                    "total_bytes": totalRestoreBytes
                ])
            }
        )

        try validateSession()
        try verifyDiskFingerprint()

        var verifiedRestoreBytes = 0
        for (j, reg) in coalesced.enumerated() {
            try autoreleasepool {
                let actual = try sectorReadBatch(disk, [(reg.lba, reg.count / 512)])[0]
                guard actual == reg.beforeData else {
                    throw Failure(message: "恢复后扇区校验失败，请保留 U 盘和本机备份。")
                }
                verifiedRestoreBytes += reg.count
                emitProgress([
                    "subphase": "rollback_verify",
                    "done": j + 1,
                    "total": coalesced.count,
                    "bytes": verifiedRestoreBytes,
                    "total_bytes": totalRestoreBytes
                ])
            }
        }
    }

    return ["restored_regions": coalesced.count, "restored_bytes": totalRestoreBytes]
}

private var lastFingerprintCheckTime: TimeInterval = 0
private var lastReadEndOffset: UInt64 = UInt64.max

private func performDecryptedRead(_ request: [String: Any]) throws -> Data {
    try validateSession()
    guard let area = selected, !key.isEmpty,
          let offsetNumber = request["offset"] as? NSNumber,
          CFGetTypeID(offsetNumber) != CFBooleanGetTypeID(),
          let count = request["count"] as? Int,
          offsetNumber.int64Value >= 0, count > 0, count <= maxReadBytes else { throw Failure(message: "Invalid read") }
    let offset = offsetNumber.uint64Value, length = UInt64(count)
    guard offset <= area.sectors * 512, length <= area.sectors * 512 - offset else { throw Failure(message: "Read outside partition") }
    let first = offset / 512, within = Int(offset % 512), sectors = (within + count + 511) / 512

    let now = ProcessInfo.processInfo.systemUptime
    let needFP = (lastFingerprintCheckTime == 0) || (now - lastFingerprintCheckTime >= 0.5) || (offset != lastReadEndOffset)
    let cipherData: Data
    if needFP {
        let batch = try sectorReadBatch(disk, [(11, 1), (area.startLBA + first, sectors)])
        guard batch.count == 2, batch[0] == diskFingerprint, batch[1].count == sectors * 512 else {
            reset(); throw Failure(message: "USB device disconnected or changed")
        }
        lastFingerprintCheckTime = now
        cipherData = batch[1]
    } else {
        let batch = try sectorReadBatch(disk, [(area.startLBA + first, sectors)])
        guard batch.count == 1, batch[0].count == sectors * 512 else {
            reset(); throw Failure(message: "USB device disconnected or changed")
        }
        cipherData = batch[0]
    }
    lastReadEndOffset = offset + length
    let plain = try decryptParallel(cipherData, key: key)
    guard plain.count == sectors * 512 else { throw Failure(message: "Decryption returned a short read") }
    return plain.subdata(in: within..<(within + count))
}

func readBytes(_ request: [String: Any]) throws -> [String: Any] {
    let slice = try performDecryptedRead(request)
    return ["data": slice.base64EncodedString()]
}

func readBin(_ request: [String: Any]) throws -> Data {
    try performDecryptedRead(request)
}

atexit { closeReader() }

while let line = Swift.readLine() {
    autoreleasepool {
        do {
            guard let bytes = line.data(using: .utf8), let request = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
                throw Failure(message: "Invalid JSON")
            }
            let operation = request["op"] as? String ?? ""
            if operation == "read_bin" {
                let raw = try readBin(request)
                let header: [String: Any] = ["ok": true, "binary_length": raw.count]
                let encoded = try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys])
                print(String(decoding: encoded, as: UTF8.self)); fflush(stdout)
                if !raw.isEmpty {
                    raw.withUnsafeBytes { rawBuf in
                        if let base = rawBuf.baseAddress {
                            var sent = 0
                            while sent < raw.count {
                                let w = Darwin.write(STDOUT_FILENO, base.advanced(by: sent), raw.count - sent)
                                if w > 0 { sent += w }
                                else if w == -1 && errno == EINTR { continue }
                                else { break }
                            }
                        }
                    }
                    fflush(stdout)
                }
                return
            }
            var result: [String: Any]
            switch operation {
            case "identity": result = try identity(request)
            case "unlock": result = try unlock(request)
            case "read": result = try readBytes(request)
            case "raw": result = try rawBytes(request)
            case "seal": result = try sealBytes(request)
            case "seal_stream": result = try sealStream(request)
            case "write": result = try guardedWrite(request)
            case "write_batch": result = try guardedWriteBatch(request)
            case "write_stream": result = try writeStream(request)
            case "commit_stream": result = try commitStream(request)
            case "rollback_stream": result = try rollbackStream(request)
            case "check": try validateSession(); result = [:]
            case "lock": reset(); result = [:]
            default: throw Failure(message: "Unsupported operation")
            }
            result["ok"] = true
            let encoded = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
            print(String(decoding: encoded, as: UTF8.self)); fflush(stdout)
        } catch {
            let message = (error as? Failure)?.message ?? "Encrypted disk operation failed"
            let encoded = try! JSONSerialization.data(withJSONObject: ["ok": false, "error": message])
            print(String(decoding: encoded, as: UTF8.self)); fflush(stdout)
        }
    }
}
reset()
