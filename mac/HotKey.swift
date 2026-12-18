import AppKit
import Carbon.HIToolbox

/// Only one explicit shortcut. There is no keyboard event tap, event monitor,
/// accessibility permission or recording of the user's typing.
@MainActor
final class HotKey {
    private var handle: EventHotKeyRef?
    private var handler: EventHandlerRef?
    private let identifier = EventHotKeyID(signature: 0x4c6e7661, id: 1)
    var pressed: (() -> Void)?
    var registered: Bool { handle != nil }

    @discardableResult
    func register(key: Int = kVK_ANSI_L) -> Bool {
        if registered { return true }
        var kind = EventTypeSpec(eventClass: OSType(kEventClassKeyboard),eventKind:UInt32(kEventHotKeyPressed))
        let installed = InstallEventHandler(GetApplicationEventTarget(), { _, event, context in
            guard let event, let context else { return OSStatus(eventNotHandledErr) }
            var value = EventHotKeyID()
            let status = GetEventParameter(event, EventParamName(kEventParamDirectObject),EventParamType(typeEventHotKeyID),
                                           nil, MemoryLayout<EventHotKeyID>.size, nil, &value)
            guard status == noErr else { return status }
            return MainActor.assumeIsolated {
                let key = Unmanaged<HotKey>.fromOpaque(context).takeUnretainedValue()
                guard key.registered, value.signature == key.identifier.signature, value.id == key.identifier.id else {
                    return OSStatus(eventNotHandledErr)
                }
                key.pressed?()
                return noErr
            }
        }, 1, &kind, Unmanaged.passUnretained(self).toOpaque(), &handler)
        guard installed == noErr else { return false }
        let mods = UInt32(cmdKey | optionKey | controlKey)
        let status = RegisterEventHotKey(UInt32(key),mods,identifier,GetApplicationEventTarget(),
                                         OptionBits(kEventHotKeyExclusive),&handle)
        if status != noErr { stop(); return false }
        return true
    }
    func stop() {
        if let handle { UnregisterEventHotKey(handle); self.handle = nil }
        if let handler { RemoveEventHandler(handler); self.handler = nil }
    }
    #if LANVIA_QA
    // Send to this process's own event target. No synthetic system keystroke.
    func exercise(valid:Bool) -> Bool {
        var event: EventRef?
        guard CreateEvent(nil, OSType(kEventClassKeyboard), UInt32(kEventHotKeyPressed), GetCurrentEventTime(),
                          EventAttributes(kEventAttributeNone), &event) == noErr, let event else { return false }
        defer { ReleaseEvent(event) }
        var id = identifier
        if !valid { id.id += 1 }
        guard SetEventParameter(event, EventParamName(kEventParamDirectObject),EventParamType(typeEventHotKeyID),
                                MemoryLayout<EventHotKeyID>.size, &id) == noErr else { return false }
        return SendEventToEventTarget(event,GetApplicationEventTarget()) == noErr
    }
    #endif
}
