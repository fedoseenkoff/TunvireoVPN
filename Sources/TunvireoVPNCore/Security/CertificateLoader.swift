import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// NEW-05: Reads client certificate bytes in the unprivileged GUI process from a single opened
/// file descriptor so the root helper never opens user-controlled paths directly.
public enum CertificateLoader {
    public static let maxCertificateBytes = 512 * 1024

    public static func loadUserCertificate(at path: String, maxBytes: Int = maxCertificateBytes) -> Result<Data, VPNError> {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.certificateError("Путь к файлу сертификата пуст"))
        }
        guard !trimmed.hasPrefix("-") else {
            return .failure(.validationFailed("Недопустимый путь к сертификату"))
        }

        #if canImport(Darwin) || canImport(Glibc)
        // Open with O_NONBLOCK so FIFOs cannot hang the UI thread before fstat rejects them.
        let fd = open(trimmed, O_RDONLY | O_NONBLOCK)
        guard fd >= 0 else {
            return .failure(.certificateError("Не удалось открыть файл сертификата: \(String(cString: strerror(errno)))"))
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0 else {
            return .failure(.certificateError("Не удалось проверить свойства файла сертификата"))
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            return .failure(.certificateError("Сертификат должен быть обычным файлом (каталоги, FIFO, сокеты и устройства запрещены)"))
        }
        guard Int64(st.st_size) > 0 else {
            return .failure(.certificateError("Файл сертификата пуст"))
        }
        guard Int64(st.st_size) <= Int64(maxBytes) else {
            return .failure(.certificateError("Файл сертификата превышает допустимый размер (\(maxBytes) байт)"))
        }

        // Clear O_NONBLOCK? Regular files never block on read, loop until EOF with hard upper bound.
        var buffer = [UInt8](repeating: 0, count: 16_384)
        var data = Data()
        data.reserveCapacity(Int(min(Int64(st.st_size), Int64(maxBytes))))

        while true {
            let n = read(fd, &buffer, buffer.count)
            if n < 0 {
                if errno == EINTR { continue }
                return .failure(.certificateError("Ошибка чтения файла сертификата: \(String(cString: strerror(errno)))"))
            }
            if n == 0 {
                break
            }
            if data.count + n > maxBytes {
                return .failure(.certificateError("Файл сертификата превышает допустимый размер (\(maxBytes) байт)"))
            }
            data.append(contentsOf: buffer[0..<n])
        }

        guard !data.isEmpty else {
            return .failure(.certificateError("Файл сертификата пуст"))
        }
        return .success(data)
        #else
        if let loader = platformLoaderStorage.get() {
            return loader(trimmed, maxBytes)
        }
        return .failure(.certificateError("Загрузчик сертификатов не настроен для этой платформы"))
        #endif
    }

    #if !canImport(Darwin) && !canImport(Glibc)
    public typealias PlatformLoader = @Sendable (String, Int) -> Result<Data, VPNError>

    private final class PlatformLoaderStorage: @unchecked Sendable {
        private let lock = NSLock()
        private var loader: PlatformLoader?
        func get() -> PlatformLoader? {
            lock.lock()
            defer { lock.unlock() }
            return loader
        }
        func set(_ newLoader: PlatformLoader?) {
            lock.lock()
            defer { lock.unlock() }
            loader = newLoader
        }
    }

    private static let platformLoaderStorage = PlatformLoaderStorage()

    public static func setPlatformLoader(_ loader: PlatformLoader?) {
        platformLoaderStorage.set(loader)
    }
    #endif
}
