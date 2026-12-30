# Протокол локального IPC Windows (W06)

Транспорт: локальный именованный канал `\\.\pipe\TunvireoVPN.v1` (только локальные клиенты — `PIPE_REJECT_REMOTE_CLIENTS`).

## Кадрирование (Wire Framing)

Каждое сообщение состоит из:
1. `UInt32` little-endian длины полезной нагрузки (`1 ... 1_048_576` байт, то есть **не более 1 МиБ**).
2. Полезная нагрузка — UTF-8 JSON.

Длина проверяется **до** выделения буфера. Кадры с длиной `0` или `> 1_048_576` отклоняются немедленно.

## Формат конверта

### Запрос (`WindowsIPCRequest`)
```json
{
  "wireVersion": 1,
  "requestID": "00000000-0000-0000-0000-000000000001",
  "method": "startSession",
  "sessionID": "00000000-0000-0000-0000-000000000002",
  "payload": "<Base64 JSON для startSession/credentials либо null>"
}
```
Поддерживаемые методы: `healthCheck`, `startSession`, `stopSession`, `queryStatus`, `queryActiveSession`, `claimActiveSession`.

### Ответ (`WindowsIPCResponse`)
```json
{
  "wireVersion": 1,
  "requestID": "00000000-0000-0000-0000-000000000001",
  "ok": true,
  "healthMessage": null,
  "status": { },
  "errorCategory": null,
  "errorMessage": null
}
```

## Версионирование
- `wireVersion` (версия кадра) = `1` (независима от версии протокола helper).
- Контракт helper (`healthCheck`): `VPNHelperConstants.currentProtocolVersion = 3`.
- Строка `healthCheck` на Windows объявляет **только реально проверенные/реализованные** режимы:
  - до прохождения живой проверки W07/W11 на VM служба не должна молча заявлять неподдерживаемые возможности.
  - текущая конфигурация объявляет `proto=3;modes=serverDefault,serverRoutesOnly,customRoutes;caps=strictDNSRoutes` только при включённом флаге доверенной сборки после стендовой проверки; по умолчанию в неодобренной среде возвращается точный статус поддержки.

## Безопасность
- **Сервер канала:** `FILE_FLAG_FIRST_PIPE_INSTANCE` на первом экземпляре, `PIPE_REJECT_REMOTE_CLIENTS`, явная DACL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)` (обычные пользователи не имеют права `FILE_CREATE_PIPE_INSTANCE` и не могут менять конфигурацию службы).
- **Проверка клиента на сервере:** `ImpersonateNamedPipeClient` → чтение SID и `AuthenticationId` (Logon LUID) → немедленный `RevertToSelf()` до любых сетевых вызовов. PID/SID/имя из JSON **никогда не доверяются**.
- **Проверка сервера на клиенте (до передачи секретов):** `GetNamedPipeServerProcessId` сверяется с PID работающей службы `TunvireoVPNService` из SCM, проверяется каталог установки (`Program Files\TunvireoVPN`) и (при релизной подписи) Authenticode через `WinVerifyTrust`.
- **Разграничение пользователей:** одна активная сессия на систему; `claimActiveSession` и `stopSession` требуют совпадения SID владельца и Logon LUID (или административного контекста только для диагностики очистки).
- **Таймауты и сбои:** ограничение времени чтения/записи, корректная обработка частичных чтений, неизвестного `wireVersion`, повторного `startSession` с тем же `sessionID` (идемпотентность), разрыва канала (не равен явному `stopSession`).
