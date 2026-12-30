# Аварийное восстановление сети на Windows (W07)

## Принципы
1. **Журналы намерений (`%ProgramData%\TunvireoVPN\network-journal.json` и `coexistence-journal.json`)** хранятся с защищённой DACL (`SYSTEM` и `Administrators`) через `oc_win_write_file_atomic_ex` (`FileRenameInfoEx` + `FILE_RENAME_FLAG_POSIX_SEMANTICS` до закрытия дескриптора, с диагностикой этапа и кода Win32 без утечки путей и содержимого). Секреты, пароли и ключи в журнал никогда не записываются. Повреждённый журнал не перезаписывается и блокирует новые мутации.
2. Перед каждой мутацией (`routeAdd`, `interfaceDNS`, `nrptRule`, `dnsSuffix`) записывается намерение (включая `previousValues`/`appliedValues` для DNS и DNS-суффикса); смена DNS-суффикса обновляет запись атомарно (`replaceEntry`). После успешного применения запись отмечается как `applied`/`verified`.
3. **Откат выполняется в обратном порядке** с проверкой принадлежности (`sessionID`, `ownerSID`, `adapterGUID`/`LUID`). Перед удалением маршрута проверяется фактическое наличие (`listRoutes`); при ошибке перечисления адаптеров запись сохраняется. Для `interfaceDNS` и `dnsSuffix` исходные значения восстанавливаются только если текущее состояние совпадает с применённым (пользовательские правки сохраняются). Чужие маршруты и глобальные настройки DNS не затрагиваются.
4. Правила NRPT удаляются **только** по точному совпадению комментария `TunvireoVPN:<sessionID>` и пространства имён, с повторным чтением (`readRules`); при ошибке чтения запись остаётся в журнале для повторной проверки.
5. При запуске службы `TunvireoVPNService` (`--console` и SCM) до приёма IPC-клиентов выполняется восстановление обоих журналов; предупреждения пишутся в `stderr` и передаются клиенту в `WindowsIPCResponse.warnings` (`healthCheck`, `queryActiveSession`). Откат в координаторе идёт вне основной блокировки с ограниченным таймаутом ожидания (`rollbackWaitTimeoutSeconds`, 35 с по умолчанию) и сохранением владельца при таймауте.
6. При удалении приложения пользовательские профили в `%LOCALAPPDATA%\TunvireoVPN\profiles.json` сохраняются по умолчанию; общий драйвер Wintun не удаляется.
7. Динамические фильтры WFP (`FWPM_SESSION_FLAG_DYNAMIC` в `win_route_guard.c`) автоматически снимаются Windows при падении службы; поведение после потери туннеля и защита при аварии требуют отдельной стендовой проверки на VM.

## Ручная диагностика (PowerShell)
```powershell
Get-Service TunvireoVPNService
Get-NetAdapter
Get-NetIPAddress
Get-NetRoute
Get-DnsClientServerAddress
Get-DnsClientNrptPolicy -Effective
```
