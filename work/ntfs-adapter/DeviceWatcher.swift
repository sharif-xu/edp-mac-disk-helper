import AppKit
import Foundation
import DiskArbitration
import IOKit

final class DeviceWatcher {
    let application: URL, resources: URL, settings: AutoOpenSettings
    let probes = DispatchQueue(label:"local.edp.device-probe",qos:.utility)
    var tracker = DiskInsertionTracker()
    init(application: URL) {
        self.application = application;resources = application.appendingPathComponent("Contents/Resources")
        settings = AutoOpenSettings(application:application)
    }
    func probe(_ bsd: String) -> Bool {
        let process = Process(), input = Pipe(), output = Pipe()
        process.executableURL = resources.appendingPathComponent("edp-engine-server")
        process.arguments = [resources.appendingPathComponent("EdpEngine.dylib").path]
        process.standardInput = input;process.standardOutput = output;process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let deadline = DispatchWorkItem { if process.isRunning { process.terminate() } }
            DispatchQueue.global().asyncAfter(deadline:.now()+6,execute:deadline)
            defer { deadline.cancel() }
            var data = try JSONSerialization.data(withJSONObject:["op":"identity","disk":"/dev/"+bsd]);data.append(10)
            try input.fileHandleForWriting.write(contentsOf:data);input.fileHandleForWriting.closeFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0,
                  let reply = try JSONSerialization.jsonObject(with:output.fileHandleForReading.readDataToEndOfFile()) as? [String:Any],
                  reply["ok"] as? Bool == true,let identity = reply["device_id"] as? String,
                  identity.range(of:"^[0-9a-f]{64}$",options:.regularExpression) != nil else { return false }
            return true
        } catch { if process.isRunning { process.terminate() };return false }
    }
    func appeared(_ disk: DADisk) {
        guard let description = DADiskCopyDescription(disk) as? [String:Any],isExternalUSBWhole(description),
              let rawName = DADiskGetBSDName(disk) else { return }
        let bsd = String(cString:rawName), media = DADiskCopyIOMedia(disk)
        guard media != 0 else { return };defer { IOObjectRelease(media) }
        var identity: UInt64 = 0
        guard IORegistryEntryGetRegistryEntryID(media,&identity) == KERN_SUCCESS,
              tracker.appeared(bsd,identity:identity) else { return }
        scheduleProbe(bsd,identity:identity,attempt:0)
    }
    func scheduleProbe(_ bsd: String, identity: UInt64, attempt: Int) {
        probes.async {
            let recognized = self.probe(bsd)
            DispatchQueue.main.async {
                guard self.tracker.isPresent(bsd,identity:identity),self.sameDevice(bsd,identity:identity),self.settings.isConfigured() else { return }
                if recognized {
                    guard self.tracker.recognize(bsd,identity:identity,encrypted:true,enabled:true) else { return }
                    let config = NSWorkspace.OpenConfiguration();config.activates = true
                    if let url = URL(string:"edp-storage://inserted/"+bsd) {
                        NSWorkspace.shared.open([url],withApplicationAt:self.application,configuration:config) { _,_ in }
                    }
                } else if attempt < 2 {
                    DispatchQueue.main.asyncAfter(deadline:.now()+1) {
                        if self.tracker.isPresent(bsd,identity:identity) { self.scheduleProbe(bsd,identity:identity,attempt:attempt+1) }
                    }
                }
            }
        }
    }
    func sameDevice(_ bsd: String, identity: UInt64) -> Bool {
        guard let match = IOBSDNameMatching(kIOMainPortDefault,0,bsd) else { return false }
        let entry = IOServiceGetMatchingService(kIOMainPortDefault,match)
        guard entry != 0 else { return false };defer { IOObjectRelease(entry) }
        var current: UInt64 = 0
        return IORegistryEntryGetRegistryEntryID(entry,&current) == KERN_SUCCESS && current == identity
    }
    func disappeared(_ disk: DADisk) {
        if let name = DADiskGetBSDName(disk) { tracker.disappeared(String(cString:name)) }
    }
}

@main struct WatcherMain {
    static func main() {
        let executable = URL(fileURLWithPath:CommandLine.arguments[0]).resolvingSymlinksInPath()
        let application = executable.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let watcher = DeviceWatcher(application:application)
        if CommandLine.arguments.count == 3,CommandLine.arguments[1] == "--probe-only" {
            let name = CommandLine.arguments[2]
            guard name.range(of:"^disk[0-9]+$",options:.regularExpression) != nil else { exit(2) }
            print(watcher.probe(name) ? "EDP" : "OTHER");return
        }
        guard watcher.settings.isConfigured(),let session = DASessionCreate(kCFAllocatorDefault) else { return }
        let context = Unmanaged.passUnretained(watcher).toOpaque()
        DARegisterDiskAppearedCallback(session,kDADiskDescriptionMatchMediaWhole.takeUnretainedValue(),{ disk, pointer in
            guard let pointer else { return };Unmanaged<DeviceWatcher>.fromOpaque(pointer).takeUnretainedValue().appeared(disk)
        },context)
        DARegisterDiskDisappearedCallback(session,kDADiskDescriptionMatchMediaWhole.takeUnretainedValue(),{ disk, pointer in
            guard let pointer else { return };Unmanaged<DeviceWatcher>.fromOpaque(pointer).takeUnretainedValue().disappeared(disk)
        },context)
        DASessionScheduleWithRunLoop(session,CFRunLoopGetMain(),CFRunLoopMode.defaultMode.rawValue)
        withExtendedLifetime((watcher,session)) { CFRunLoopRun() }
    }
}
