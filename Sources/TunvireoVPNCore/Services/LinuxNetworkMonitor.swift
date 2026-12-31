import Foundation

/// Step 6 / LNX-10: Coalesced Linux network & environment monitor.
/// Distinguishes basic network availability (`isAvailable`) from environment changes that require
/// policy re-verification (Wi-Fi switch, suspend/resume, `systemd-resolved` restart, second VPN change).
public final class LinuxNetworkMonitor: NetworkMonitorProtocol, @unchecked Sendable {
    public enum EnvironmentEvent: String, Equatable, Sendable {
        case networkStateChanged
        case interfaceOrRuleChanged
        case resumedFromSleep
        case resolvedRestarted
    }

    private let lock = NSLock()
    private var availability = true
    private var pendingCheck = false
    private var isChecking = false
    private var lastEventTime: Date?
    private let debounceInterval: TimeInterval
    private let statusHandler: @Sendable (Bool) -> Void
    private let recheckHandler: (@Sendable (EnvironmentEvent) -> Void)?
    private var internalOnStatusChange: (@Sendable (Bool) -> Void)?
    private var internalOnEnvironmentChange: (@Sendable (EnvironmentEvent) -> Void)?
    private var internalAsyncEnvironmentHandler: (@Sendable (EnvironmentEvent) async -> Void)?
    private let queue = DispatchQueue(label: "com.fedoseenkoff.TunvireoVPN.linux.netmon")
    private var started = false
    private var stopCallback: (() -> Void)?
    private let startBackend: ((@escaping @Sendable (Bool) -> Void, @escaping @Sendable (EnvironmentEvent) -> Void) -> (() -> Void)?)?

    public init(
        initialAvailability: Bool = true,
        debounceInterval: TimeInterval = 0.25,
        startBackend: ((@escaping @Sendable (Bool) -> Void, @escaping @Sendable (EnvironmentEvent) -> Void) -> (() -> Void)?)? = nil,
        onStatusChange: @escaping @Sendable (Bool) -> Void = { _ in },
        onEnvironmentChange: (@Sendable (EnvironmentEvent) -> Void)? = nil
    ) {
        self.availability = initialAvailability
        self.debounceInterval = max(0.0, debounceInterval)
        self.startBackend = startBackend
        self.statusHandler = onStatusChange
        self.recheckHandler = onEnvironmentChange
    }

    public var isAvailable: Bool {
        lock.lock()
        defer { lock.unlock() }
        return availability
    }

    public var onEnvironmentChange: (@Sendable (EnvironmentEvent) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return internalOnEnvironmentChange
        }
        set {
            lock.lock()
            internalOnEnvironmentChange = newValue
            lock.unlock()
        }
    }

    /// AUD-LNX-07: Registers an async completion-tracked handler so `isChecking` remains `true`
    /// until the async verification task finishes, coalescing bursts into at most one follow-up run.
    public func setAsyncEnvironmentHandler(_ handler: (@Sendable (EnvironmentEvent) async -> Void)?) {
        lock.lock()
        internalAsyncEnvironmentHandler = handler
        lock.unlock()
    }

    public func start(handler: @escaping @Sendable (Bool) -> Void) {
        lock.lock()
        internalOnStatusChange = handler
        guard !started else {
            lock.unlock()
            return
        }
        started = true
        let backend = startBackend
        lock.unlock()

        if let backend {
            let stopFn = backend(
                { [weak self] available in self?.handleAvailabilityUpdate(available) },
                { [weak self] event in self?.handleEnvironmentEvent(event) }
            )
            lock.lock()
            stopCallback = stopFn
            lock.unlock()
        }
    }

    public func cancel() {
        lock.lock()
        guard started else {
            lock.unlock()
            return
        }
        started = false
        let stopFn = stopCallback
        stopCallback = nil
        pendingCheck = false
        lock.unlock()
        stopFn?()
    }

    /// Processes a network connectivity update from NetworkManager or a test double.
    public func handleAvailabilityUpdate(_ isAvailableNow: Bool) {
        lock.lock()
        let changed = (availability != isAvailableNow)
        availability = isAvailableNow
        let cb1 = statusHandler
        let cb2 = internalOnStatusChange
        lock.unlock()

        if changed {
            cb1(isAvailableNow)
            cb2?(isAvailableNow)
        }
        handleEnvironmentEvent(.networkStateChanged)
    }

    /// Coalesces rapid bursts of route/rule/sleep/resolved events and prevents overlapping checks.
    public func handleEnvironmentEvent(_ event: EnvironmentEvent) {
        lock.lock()
        lastEventTime = Date()
        if isChecking {
            pendingCheck = true
            lock.unlock()
            return
        }
        isChecking = true
        lock.unlock()

        let fire: @Sendable () -> Void = { [weak self] in
            guard let self else { return }
            self.runCoalesced(event: event)
        }
        if debounceInterval > 0 {
            queue.asyncAfter(deadline: .now() + debounceInterval, execute: fire)
        } else {
            fire()
        }
    }

    private func runCoalesced(event: EnvironmentEvent) {
        lock.lock()
        let cb1 = recheckHandler
        let cb2 = internalOnEnvironmentChange
        let asyncHandler = internalAsyncEnvironmentHandler
        lock.unlock()

        cb1?(event)
        cb2?(event)

        if let asyncHandler {
            Task { [weak self] in
                await asyncHandler(event)
                guard let self else { return }
                if self.finishCycleAndShouldRerun() {
                    self.runCoalesced(event: .interfaceOrRuleChanged)
                }
            }
            return
        }

        if finishCycleAndShouldRerun() {
            runCoalesced(event: .interfaceOrRuleChanged)
        }
    }

    private func finishCycleAndShouldRerun() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if pendingCheck {
            pendingCheck = false
            return true
        }
        isChecking = false
        return false
    }
}
