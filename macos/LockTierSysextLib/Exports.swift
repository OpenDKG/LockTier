// libLockTierSysext.dylib — C entry points for the .NET host (P/Invoke), review #4.
//
// Lets the main `LockTier` executable submit the system extension requests itself, so the
// restricted entitlements (system-extension.install, networkextension), the provisioning
// profile and Bundle.main all belong to the one executable Apple vouches for. The dylib
// carries no entitlements: the *calling process* must be signed with
// locktier-sysext.entitlements and run from LockTier.app/Contents/MacOS.
//
// Every function is synchronous, takes at most `timeoutSeconds` (+ a little), and returns a
// malloc'd UTF-8 JSON string with the same fields as `locktier-sysext` prints; free it with
// locktier_sysext_free. They block the calling thread: call them from a worker thread, never
// from the UI thread (callbacks are serviced on a private queue, so the main run loop is
// not required).
//
// C signatures:
//   char *locktier_sysext_activate(int force, int waitForApproval, int timeoutSeconds);
//         force: always replace the installed extension; bit 2 (value 2) of force = reset the
//         filter configuration (always done for ad hoc signed callers)
//   char *locktier_sysext_deactivate(int timeoutSeconds);
//   char *locktier_sysext_set_filter(int enable, int timeoutSeconds);
//   char *locktier_sysext_status(int timeoutSeconds);
//   int   locktier_sysext_exit_code(const char *json);   // the "exitCode" field, -1 if unparsable
//   void  locktier_sysext_free(char *p);
//   const char *locktier_sysext_version(void);           // library/contract version, static

import Darwin
import Foundation
import os

private let libraryVersion = "1"
private let queue = DispatchQueue(label: "com.locktier.firewall.sysext.lib")

private func run(_ command: SysextCommand, timeoutSeconds: Int32) -> UnsafeMutablePointer<CChar>? {
    let timeout = timeoutSeconds > 0 ? TimeInterval(timeoutSeconds) : defaultTimeout
    let done = DispatchSemaphore(value: 0)
    let jsonLock = OSAllocatedUnfairLock<String?>(initialState: nil)
    runSysextCommand(command, queue: queue, timeout: timeout, progress: { _ in },
                     completion: { result in
                         jsonLock.withLock { slot in
                             if slot == nil {
                                 slot = result.json
                             }
                         }
                         done.signal()
                     })
    // The watchdog inside runSysextCommand guarantees a completion; this is a last resort.
    if done.wait(timeout: .now() + timeout + 5) == .timedOut {
        jsonLock.withLock { slot in
            if slot == nil {
                slot = "{\"ok\":false,\"state\":\"timeout\",\"exitCode\":\(ExitCode.timeout.rawValue),\"message\":\"no result\"}"
            }
        }
    }
    let finalJson = jsonLock.withLock { $0 ?? "{}" }
    return strdup(finalJson)
}

@_cdecl("locktier_sysext_activate")
public func locktier_sysext_activate(_ force: Int32, _ waitForApproval: Int32, _ timeoutSeconds: Int32) -> UnsafeMutablePointer<CChar>? {
    run(.activate(force: force & 1 != 0, wait: waitForApproval != 0, resetFilter: force & 2 != 0), timeoutSeconds: timeoutSeconds)
}

@_cdecl("locktier_sysext_deactivate")
public func locktier_sysext_deactivate(_ timeoutSeconds: Int32) -> UnsafeMutablePointer<CChar>? {
    run(.deactivate, timeoutSeconds: timeoutSeconds)
}

@_cdecl("locktier_sysext_set_filter")
public func locktier_sysext_set_filter(_ enable: Int32, _ timeoutSeconds: Int32) -> UnsafeMutablePointer<CChar>? {
    run(enable != 0 ? .enable : .disable, timeoutSeconds: timeoutSeconds)
}

@_cdecl("locktier_sysext_status")
public func locktier_sysext_status(_ timeoutSeconds: Int32) -> UnsafeMutablePointer<CChar>? {
    run(.status, timeoutSeconds: timeoutSeconds > 0 ? timeoutSeconds : 15)
}

@_cdecl("locktier_sysext_exit_code")
public func locktier_sysext_exit_code(_ json: UnsafePointer<CChar>?) -> Int32 {
    guard let json, let object = try? JSONSerialization.jsonObject(with: Data(bytes: json, count: strlen(json))),
          let dict = object as? [String: Any], let code = dict["exitCode"] as? Int else { return -1 }
    return Int32(exactly: code) ?? -1
}

@_cdecl("locktier_sysext_free")
public func locktier_sysext_free(_ p: UnsafeMutablePointer<CChar>?) {
    free(p)
}

private let versionCString: UnsafePointer<CChar> = {
    let utf8 = Array(libraryVersion.utf8CString)
    let buf = UnsafeMutablePointer<CChar>.allocate(capacity: utf8.count)
    buf.initialize(from: utf8, count: utf8.count)
    return UnsafePointer(buf)
}()

@_cdecl("locktier_sysext_version")
public func locktier_sysext_version() -> UnsafePointer<CChar> {
    versionCString
}
