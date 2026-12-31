# Third-Party Components and Licenses (Windows x64)

| Компонент | Версия | Лицензия | Источник | Примечания |
|---|---|---|---|---|
| OpenConnect (`libopenconnect-5.dll`) | `v9.12` | LGPL-2.1-only; BSD notices | `openconnect-gui-1.6.2-win64.exe` (`https://www.infradead.org/openconnect-gui/download/openconnect-gui-1.6.2-win64.exe`) | Динамическая линковка через `openconnect.lib`. [LGPL](../../licenses/LGPL-2.1-only.txt), [уведомления](../../licenses/OpenConnect-notices.txt). Оригинальный GPL-файл дистрибьютора сохранён отдельно, точное соответствие исходников требует проверки. |
| Wintun (`wintun.dll`) | `0.14.1` | GPL-2.0 (исходный код) / Wintun Prebuilt Binaries License (WireGuard LLC) | Официальный архив `wintun-0.14.1.zip` (`https://www.wintun.net/builds/wintun-0.14.1.zip`, проверен по SHA-256 отдельно от инсталлятора GUI) | Цифровая подпись: `CN=WireGuard LLC`. [Лицензия](../../licenses/Wintun-Prebuilt.txt). Не удаляется при uninstall, если используется другими приложениями. |
| GnuTLS (`libgnutls-30.dll`) | `3.8.5` | LGPL-2.1-or-later | В составе `openconnect-gui-1.6.2-win64.exe` | Динамически загружается `libopenconnect-5.dll`. |
| Nettle / Hogweed / GMP / libtasn1 / p11-kit / libidn2 / libunistring / libxml2 / zlib / lz4 / lzma / iconv / intl / ffi / stoken / libwinpthread / libgcc / libstdc++ | в составе `openconnect-gui-1.6.2` | LGPL / GPL / MIT / BSD / Zlib | В составе `openconnect-gui-1.6.2-win64.exe` | Все SHA-256 зафиксированы в `Vendor/windows/openconnect/SHA256SUMS.txt`. |
