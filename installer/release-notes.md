# Rosetun {{version}}

## What’s new

- **Soft Native TUN reconnect and main-screen action.** A **Reconnect** button is now built right into the server bar on the connection screen. In Native TUN mode it restarts only the proxy workers, applies pending settings (including Kill switch) live and closes only proxied flows — `Direct` connections (games, local apps, direct routes) stay alive without recreating the TUN adapter. [Connection and protection](https://eoftgge.github.io/rosetun/en/docs/protection/)
- **Selective TCP reset on Live Apply and synthetic `TCP RST`.** Updating rules live now re-evaluates active TCP connections and closes only those whose route changed (`Proxy ↔ Direct ↔ Block ↔ Exit`). Orphaned non-SYN packets after a TUN restart receive an RFC 9293 `TCP RST` so games and browsers reconnect immediately.
- **Faster Real-IP DNS with Serve-Stale.** The built-in DoH resolver adds RFC 8767 Serve-Stale with background singleflight prefetch and forwards known domain names (`Host::Domain`) to proxy and exit workers so remote servers pick optimal CDNs.
- **Data-plane performance and Linux Multi-Queue TUN.** Offloaded TCP worker spawning from the hot TUN pump path, added a zero-copy `UdpFastPath` with last-peer caching in `UdpReactor`, raised dataplane thread priority on Windows, and added Linux `IFF_MULTI_QUEUE` parallel TUN queues.
- **Separate VPN / Direct traffic accounting and smoother sampling.** Traffic totals and live rates now separate VPN (`Proxy`/`Exit`) from `Direct` traffic (shown as a compact **Direct** row when active), backed by a drift-free 1-second sliding window.
- **Lockdown stability on Native TUN.** Toggling Lockdown on an active TUN session without Kill switch preserves `proxy_application` and `native_listeners` live via `update_live_policy` without breaking direct traffic or DoH.
- **10 WCAG-verified colour themes and refreshed UI.** Redesigned palettes with 10 themes (8 dark and 2 light: **Rose**, **Rose Garden**, **Rosé Pine**, **Rosé Pine Dawn**, **Catppuccin Mocha**, **Tokyo Night**, **Kanagawa**, **Everforest**, **Pure Black** and **One Light**), a 40-point rose connect button, a rebalanced connection screen with a 2×2 metrics grid and clean header, canonical protocol formatting (`VLESS / REALITY / TCP`), a unified pending-apply bar, automatic System proxy guard when program rules are active, and a configurable list auto-update interval (6 h – 7 d). [Everyday use](https://eoftgge.github.io/rosetun/en/docs/everyday/)
- **Quieter diagnostics by default.** Verbose dataplane packet/flow debug logs are now gated behind **Verbose log** (`verbose_log`).

Includes sing-box {{sing_box_version}} and [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Building from source requires Rust 1.99+. Config format upgraded to 15 (automatic migration from 14 with `config.v14.json` backup); IPC protocol bumped to 29.

## Download and verify

- **Windows 11 x64:** `{{setup}}`, SHA-256 `{{sha256}}` (unsigned; [code signing policy](https://github.com/eoftgge/rosetun/blob/master/CODE_SIGNING_POLICY.md)).
- **Windows 11 ARM64:** `{{setup_arm64}}`, SHA-256 `{{sha256_arm64}}` (unsigned).
- **Debian / Ubuntu amd64:** `{{deb}}`, SHA-256 `{{deb_sha256}}` (`sudo apt install ./{{deb}}`, `sudo usermod -aG rosetun "$USER"`, reboot; [Linux guide](https://eoftgge.github.io/rosetun/en/docs/install/#debian-13)).
- **Debian / Ubuntu arm64:** `{{deb_arm64}}`, SHA-256 `{{deb_arm64_sha256}}`.
- **Linux archive (amd64 / arm64):** `{{linux_archive}}` (SHA-256 `{{linux_archive_sha256}}`), `{{linux_arm64_archive}}` (SHA-256 `{{linux_arm64_archive_sha256}}`; [Arch guide](https://eoftgge.github.io/rosetun/en/docs/install/#arch-linux)).
- **macOS (Apple Silicon) · experimental build:** `{{macos_pkg}}`, SHA-256 `{{macos_pkg_sha256}}` (macOS 14+, `arm64`; no kill switch or Lockdown; [macOS guide](https://eoftgge.github.io/rosetun/en/docs/install/#macos)).
- **macOS (Intel) · experimental build:** `{{macos_x86_64_pkg}}`, SHA-256 `{{macos_x86_64_pkg_sha256}}` (macOS 14+, `x86_64`; no kill switch or Lockdown; [macOS guide](https://eoftgge.github.io/rosetun/en/docs/install/#macos)).

Verify `SHA256SUMS.txt` with `SHA256SUMS.txt.minisig` (`minisign`), compare hashes and check provenance with `gh attestation verify <file> --repo eoftgge/rosetun` ([details](https://eoftgge.github.io/rosetun/en/docs/install/#verify-the-download)).

Two-hop exits and both macOS builds remain experimental ([Linux](https://eoftgge.github.io/rosetun/en/docs/linux/) · [macOS](https://eoftgge.github.io/rosetun/en/docs/macos/) · [Protection guarantees](https://eoftgge.github.io/rosetun/en/docs/guarantees/)). Report bugs in [Issues](https://github.com/eoftgge/rosetun/issues) and vulnerabilities [privately](https://github.com/eoftgge/rosetun/security/advisories/new).

Engine sources: `sing-box-{{sing_box_version}}-source.tar.gz` (GPL-3.0-or-later) and `xray-{{xray_version}}-source.tar.gz` (MPL-2.0). On Windows, Rosetun uses Wintun {{wintun_version}} under the Wintun Prebuilt Binaries License. [Licenses](https://eoftgge.github.io/rosetun/en/docs/licenses/)

---

## По-русски

### Что нового

- **Мягкое переподключение Native TUN и кнопка на главном экране.** В плашке сервера появилась кнопка **Переподключиться**. В режиме Native TUN она перезапускает только прокси-воркеры, применяет отложенные настройки (включая Kill switch) на лету и закрывает только проксируемые потоки — прямые (`Direct`) соединения (игры, локальные приложения) не разрываются, а адаптер TUN не пересоздаётся. [Подключение и защита](https://eoftgge.github.io/rosetun/docs/protection/)
- **Выборочный сброс TCP при Live Apply и синтетический `TCP RST`.** При изменении правил на лету активные TCP-соединения перепроверяются и закрываются только те, у которых сменился маршрут (`Proxy ↔ Direct ↔ Block ↔ Exit`). Осиротевшие non-SYN пакеты после перезапуска TUN получают RFC 9293 `TCP RST`, чтобы игры и браузеры сразу переподключались.
- **Ускорение Real-IP DNS с Serve-Stale.** Встроенный DoH-резолвер получил поддержку RFC 8767 Serve-Stale с фоновым обновлением через singleflight и передаёт известные доменные имена (`Host::Domain`) на прокси и отдельные выходы для оптимального выбора CDN.
- **Оптимизация data plane и Multi-Queue TUN на Linux.** Создание потоков TCP-релея вынесено с горячего пути `Pump`, добавлен zero-copy `UdpFastPath` с кэшем последнего `peer` в `UdpReactor`, повышен приоритет потоков dataplane на Windows, а на Linux добавлена поддержка многоочередного TUN (`IFF_MULTI_QUEUE`).
- **Раздельный учёт трафика VPN / Напрямую и ровный сэмплинг.** Счётчики объёма и скорости теперь разделяют трафик VPN (`Proxy`/`Exit`) и `Direct` (в карточке Трафика показывается компактная строка «Напрямую»), а замер переведён на скользящее 1-секундное окно без дрейфа.
- **Стабильность Lockdown на Native TUN.** Переключение Lockdown на активной TUN-сессии без Kill switch сохраняет `proxy_application` и `native_listeners` на лету через `update_live_policy`, не нарушая прямой трафик и DoH.
- **10 цветовых тем и обновлённый интерфейс.** Палитры переработаны на 10 тем с проверкой контраста WCAG (8 тёмных и 2 светлых: **Rose**, **Rose Garden**, **Rosé Pine**, **Rosé Pine Dawn**, **Catppuccin Mocha**, **Tokyo Night**, **Kanagawa**, **Everforest**, **Pure Black** и **One Light**); обновлены 40-точечная кнопка розы, перекомпонованный главный экран с сеткой метрик 2×2 и чистой шапкой, каноничный вид протоколов (`VLESS / REALITY / TCP`), единая плашка применения настроек, блокировка «Системного прокси» при активных правилах по программам и настраиваемый интервал автообновления списков (6 ч – 7 дн). [На каждый день](https://eoftgge.github.io/rosetun/docs/everyday/)
- **Более чистые журналы диагностики.** Подробные отладочные логи dataplane теперь пишутся только при включённом **Подробном журнале** (`verbose_log`).

В комплекте sing-box {{sing_box_version}} и [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Для сборки из исходников нужен Rust 1.99+. Формат настроек обновлён до 15 (автоматическая миграция с 14 с резервной копией `config.v14.json`), протокол IPC — 29.

### Загрузка и проверка

- **Windows 11 x64:** `{{setup}}`, SHA-256 `{{sha256}}` (без подписи; [политика подписи кода](https://github.com/eoftgge/rosetun/blob/master/CODE_SIGNING_POLICY.md)).
- **Windows 11 ARM64:** `{{setup_arm64}}`, SHA-256 `{{sha256_arm64}}` (без подписи).
- **Debian / Ubuntu amd64:** `{{deb}}`, SHA-256 `{{deb_sha256}}` (`sudo apt install ./{{deb}}`, `sudo usermod -aG rosetun "$USER"`, перезагрузка; [установка на Linux](https://eoftgge.github.io/rosetun/docs/install/#debian-13)).
- **Debian / Ubuntu arm64:** `{{deb_arm64}}`, SHA-256 `{{deb_arm64_sha256}}`.
- **Архив Linux (amd64 / arm64):** `{{linux_archive}}` (SHA-256 `{{linux_archive_sha256}}`), `{{linux_arm64_archive}}` (SHA-256 `{{linux_arm64_archive_sha256}}`; [установка на Arch](https://eoftgge.github.io/rosetun/docs/install/#arch-linux)).
- **macOS (Apple Silicon) · экспериментальная сборка:** `{{macos_pkg}}`, SHA-256 `{{macos_pkg_sha256}}` (macOS 14+, `arm64`; без kill switch и Lockdown; [установка на macOS](https://eoftgge.github.io/rosetun/docs/install/#macos)).
- **macOS (Intel) · экспериментальная сборка:** `{{macos_x86_64_pkg}}`, SHA-256 `{{macos_x86_64_pkg_sha256}}` (macOS 14+, `x86_64`; без kill switch и Lockdown; [установка на macOS](https://eoftgge.github.io/rosetun/docs/install/#macos)).

Проверяйте подпись `SHA256SUMS.txt` через `SHA256SUMS.txt.minisig` (`minisign`), сверяйте хеши и проверяйте происхождение через `gh attestation verify <файл> --repo eoftgge/rosetun` ([инструкция](https://eoftgge.github.io/rosetun/docs/install/#verify-the-download)).

Двухзвенные направления и обе сборки для macOS остаются экспериментальными ([Linux](https://eoftgge.github.io/rosetun/docs/linux/) · [macOS](https://eoftgge.github.io/rosetun/docs/macos/) · [Гарантии защиты](https://eoftgge.github.io/rosetun/docs/guarantees/)). О проблемах пишите в [Issues](https://github.com/eoftgge/rosetun/issues), об уязвимостях сообщайте [приватно](https://github.com/eoftgge/rosetun/security/advisories/new).

Исходники ядер: `sing-box-{{sing_box_version}}-source.tar.gz` (GPL-3.0-or-later) и `xray-{{xray_version}}-source.tar.gz` (MPL-2.0). На Windows Rosetun использует Wintun {{wintun_version}} по Wintun Prebuilt Binaries License. [Лицензии](https://eoftgge.github.io/rosetun/docs/licenses/)
