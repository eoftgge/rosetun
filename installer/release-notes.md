# Rosetun {{version}}

## What’s new

- **Native Rust data plane and TUN (`rosetun-dataplane`), `sing-tun` removed.** Rosetun’s privileged helper now owns TUN (Wintun on Windows x64, `/dev/net/tun` on Linux, `utun` on macOS), system routes, built-in pooled DNS-over-HTTPS (with singleflight query coalescing), sniffing (TLS SNI, HTTP Host, QUIC Initial SNI), rule evaluation, lazy process lookup and connection tracking. `sing-box` and `Xray` run strictly as unprivileged loopback SOCKS5 outbound workers (zero Linux capabilities for session workers; only `CAP_NET_RAW` for isolated URL-test probes). [How it works](https://eoftgge.github.io/rosetun/en/docs/how-it-works/) · [Security model](https://eoftgge.github.io/rosetun/en/docs/security/)
- **Linux TUN, firewall and DNS hardening.** Linux Native TUN works out of the box with `ufw`, `firewalld` and other `INPUT DROP` host firewalls via active-open TCP, preserves specific routes in `main` for inbound replies, and automatically cleans up stale policy rules after crashes. System DNS management is transactional and ownership-aware across `systemd-resolved`, NetworkManager and plain `/etc/resolv.conf` setups, with mid-session reconciliation and crash recovery.
- **Live Apply without recreating TUN and faster relays.** Changing servers, rules or DNS updates the running session live in both TUN and System proxy modes without dropping the TUN adapter or protection. TCP and UDP relays run on multiplexed `epoll`/`kqueue`/`wepoll` reactors with UDP Full-Cone NAT and flow reclassification.
- **Direct Xray routing and local config import.** Every Xray-supported protocol (VLESS, VMess with `alterId = 0`, Trojan, Shadowsocks, XHTTP, Xray balancers and TCP `finalmask`) connects directly through Xray in **Automatically (Xray + sing-box)** mode without spawning `sing-box`. You can now import local configurations directly from a file or clipboard via the new **Config** tab in **Add server** or `rosetun sub import <file | ->` (Xray JSON with balancers/`burstObservatory`, sing-box JSON, WireGuard `.conf`, base64 and server links). [Subscriptions](https://eoftgge.github.io/rosetun/en/docs/subscriptions/)
- **Verified in-app updates and macOS Intel packages.** In-app updates with `minisign` signature and SHA-256 verification now work on Debian/Ubuntu (`.deb`) and macOS (`.pkg`), alongside Windows (`.exe`). On Linux and macOS, the installer checksum is checked again as root. macOS has separate experimental packages for Apple Silicon and Intel. [Install and verify](https://eoftgge.github.io/rosetun/en/docs/install/)
- **Base lists catalog, list auto-updates and Happ routing import.** One-click catalog for `v2fly` and `Runetfreedom` Geosite/GeoIP lists (with download confirmation), unified **List settings** dialog with per-list and global auto-update toggles, and automatic import offers for Happ-style routing headers (`routing` / `happ://routing/...`) into a separate rule set. [Rules](https://eoftgge.github.io/rosetun/en/docs/rules/)
- **Lockdown is no longer marked experimental.** Lockdown on Windows and Linux has graduated from the experimental label across the GUI, CLI and documentation. [Connection and protection](https://eoftgge.github.io/rosetun/en/docs/protection/)
- **GUI polish.** Clearer **Core** selector (`Automatically (Xray + sing-box)`, `sing-box`, `Xray`), accurate program rule checks below list rules, unified floating bottom action notices, smoother tall subscription card reveals, animated rule reordering, vertically centered toggles and consistent card/tab spacing.

Includes sing-box {{sing_box_version}} and [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Building from source requires Rust 1.99+.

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

- **Собственный Rust data plane и нативный TUN (`rosetun-dataplane`), удаление `sing-tun`.** Системная служба Rosetun теперь сама держит TUN (Wintun на Windows x64, `/dev/net/tun` на Linux, `utun` на macOS), системные маршруты, встроенный пулированный DNS-over-HTTPS (с объединением одинаковых параллельных запросов), сниффер (TLS SNI, HTTP Host, QUIC Initial SNI), движок правил, ленивый поиск процессов и таблицу соединений. `sing-box` и `Xray` работают строго как непривилегированные выходные SOCKS5-воркеры на loopback (нулевой набор Linux capabilities для сеансовых воркеров; только `CAP_NET_RAW` для изолированных URL-проверок). [Как это устроено](https://eoftgge.github.io/rosetun/docs/how-it-works/) · [Модель безопасности](https://eoftgge.github.io/rosetun/docs/security/)
- **Усиление Linux TUN, файрвола и системного DNS.** Нативный TUN на Linux работает из коробки с `ufw`, `firewalld` и любыми брандмауэрами с политикой `INPUT DROP` (через active-open TCP), сохраняет специфичные маршруты таблицы `main` для ответов на входящие соединения и очищает зависшие правила маршрутизации после сбоев. Управление системным DNS работает транзакционно с учётом `systemd-resolved`, NetworkManager и обычного `/etc/resolv.conf`, включая восстановление при перезаписи в ходе сеанса и после краша.
- **Живое применение без пересоздания TUN и ускоренные релеи.** Смена сервера, правил и DNS применяется на лету в режимах TUN и системного прокси без разрыва адаптера и потери защиты. TCP- и UDP-релеи работают на мультиплексируемых реакторах `epoll`/`kqueue`/`wepoll` с UDP Full-Cone NAT и доклассификацией потоков.
- **Прямой Xray и импорт локальных конфигов.** Все протоколы, поддерживаемые Xray (VLESS, VMess с `alterId = 0`, Trojan, Shadowsocks, XHTTP, балансировщики Xray и TCP `finalmask`), идут напрямую в Xray в режиме **Автоматически (Xray + sing-box)** без запуска `sing-box`. Добавлен локальный импорт конфигураций из файла или буфера обмена во вкладке **Конфиг** окна **Добавить сервер** и через `rosetun sub import <файл | ->` (Xray JSON с балансировщиками и `burstObservatory`, sing-box JSON, WireGuard `.conf`, base64 и списки ссылок). [Подписки](https://eoftgge.github.io/rosetun/docs/subscriptions/)
- **Обновление из приложения и пакеты для macOS Intel.** Обновления с проверкой подписи `minisign` и SHA-256 теперь работают на Debian/Ubuntu (`.deb`) и macOS (`.pkg`), наряду с Windows (`.exe`). На Linux и macOS SHA-256 установщика повторно проверяется от имени `root`. Для Apple Silicon и Intel доступны отдельные экспериментальные пакеты macOS. [Установка и проверка](https://eoftgge.github.io/rosetun/docs/install/)
- **Каталог базовых списков, автообновление списков и импорт маршрутизации Happ.** Каталог списков `v2fly` и `Runetfreedom` Geosite/GeoIP в один клик (с подтверждением загрузки), единое окно **Настройки списка** с индивидуальным и глобальным автообновлением списков, а также импорт маршрутизации из подписок (`routing` / `happ://routing/...`) в отдельный набор правил. [Правила](https://eoftgge.github.io/rosetun/docs/rules/)
- **С Lockdown снята пометка «экспериментально».** Lockdown на Windows и Linux переведён в основной статус в интерфейсе, CLI и документации. [Подключение и защита](https://eoftgge.github.io/rosetun/docs/protection/)
- **Доводка интерфейса.** Понятный выбор **Ядра** (`Автоматически (Xray + sing-box)`, `sing-box`, `Xray`), точная проверка правил для программ ниже списков, плавающая нижняя плашка отложенного применения, плавное раскрытие длинных карточек подписок, анимация перестановки правил, выравнивание переключателей и единые отступы карточек и вкладок.

В комплекте sing-box {{sing_box_version}} и [Xray-core {{xray_version}}](https://github.com/XTLS/Xray-core/releases/tag/v{{xray_version}}). Для сборки из исходников нужен Rust 1.99+.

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
