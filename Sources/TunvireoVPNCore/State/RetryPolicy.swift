import Foundation

public struct RetryPolicy: Sendable, Equatable {
    public let maxAttempts: Int
    public let delaysSeconds: [UInt64]

    public init(
        maxAttempts: Int = 5,
        delaysSeconds: [UInt64] = [5, 10, 20, 30, 30]
    ) {
        self.maxAttempts = max(0, maxAttempts)
        self.delaysSeconds = delaysSeconds.isEmpty ? [5] : delaysSeconds
    }

    /// Returns the backoff delay for the 0-based attempt index, or `nil` when retries are exhausted.
    public func nextDelay(forAttempt attempt: Int) -> UInt64? {
        guard attempt >= 0, attempt < maxAttempts else {
            return nil
        }
        let idx = min(attempt, delaysSeconds.count - 1)
        return delaysSeconds[idx]
    }
}
