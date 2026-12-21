[English](README.md) | Русский

<p align="center"><img src="site/static/assets/banner.svg" alt="Rosetun: VPN-клиент для Windows и Linux" width="100%"></p>

<p align="center">
  <a href="https://eoftgge.github.io/rosetun/"><img src="https://img.shields.io/badge/%D0%A1%D0%B0%D0%B9%D1%82%20%D0%BF%D1%80%D0%BE%D0%B5%D0%BA%D1%82%D0%B0-8C2338?style=for-the-badge" alt="Сайт проекта"></a>
  <a href="https://eoftgge.github.io/rosetun/docs/"><img src="https://img.shields.io/badge/%D0%94%D0%BE%D0%BA%D1%83%D0%BC%D0%B5%D0%BD%D1%82%D0%B0%D1%86%D0%B8%D1%8F-432D36?style=for-the-badge" alt="Документация"></a>
  <a href="https://eoftgge.github.io/rosetun/help/"><img src="https://img.shields.io/badge/%D0%9F%D0%BE%D0%BC%D0%BE%D1%89%D1%8C-432D36?style=for-the-badge" alt="Помощь"></a>
  <a href="https://eoftgge.github.io/rosetun/providers/"><img src="https://img.shields.io/badge/%D0%94%D0%BB%D1%8F%20%D0%BF%D1%80%D0%BE%D0%B2%D0%B0%D0%B9%D0%B4%D0%B5%D1%80%D0%BE%D0%B2-432D36?style=for-the-badge" alt="Для провайдеров"></a>
</p>

<p align="center">
<img alt="CI" src="https://img.shields.io/github/actions/workflow/status/eoftgge/rosetun/ci.yml?style=for-the-badge&logo=rust">
<img alt="GitHub issues by-label" src="https://img.shields.io/github/issues/eoftgge/rosetun/bug?style=for-the-badge&logo=github">
</p>

<p align="center">
  <a href="https://github.com/eoftgge/rosetun/releases/latest"><img src=".github/assets/download.svg" alt="Download" height="56"></a>
</p>

Нативный VPN-клиент для Windows и Linux с экспериментальной поддержкой macOS.

Туннель TUN, маршрутизация, системный DNS, Kill Switch и Lockdown работают в отдельной системной службе, независимо от окна приложения и прокси-ядер. Xray и sing-box запускаются только как изолированные транспортные модули.

Проект ведёт один разработчик с помощью агентов для кода. Сообщить о проблеме можно в [Issues](https://github.com/eoftgge/rosetun/issues).

## Возможности

- Нативный TUN и режим системного прокси. Смена сервера, правил и DNS применяется на лету без пересоздания интерфейса, а мягкое переподключение перезапускает прокси-туннель (и применяет Kill Switch) без разрыва прямых (`Direct`) соединений.
- Kill Switch, встроенный DNS-over-HTTPS (с Serve-Stale) и режим Lockdown, который держит сеть закрытой при сбое службы и после перезагрузки.
- Маршрутизация по приложениям (по имени, файлу, папке или регулярному выражению), доменам (включая регулярные выражения), IP, портам назначения, спискам (`v2fly`, `Runetfreedom`) и группам, с шаблонами, отдельными выходами, приоритетом трафика, проверкой маршрута в поиске и раздельным учётом трафика VPN / Напрямую.
- Импорт подписок, QR-кодов, ссылок `rosetun://`, ручных прокси (напрямую или через другой сервер) и локальных конфигов (Xray JSON с балансировщиками, sing-box JSON, WireGuard `.conf`, списки ссылок) в приложении и через CLI.
- Доступ к локальной сети, автоматическое переподключение после сна и обрывов, трей, уведомления, командная строка, 10 цветовых тем (тёмных и светлых), русский и английский интерфейсы.

В Windows экспериментальный режим **Дополнительно → Виртуальные сети** доступен также через `rosetun lockdown virtual-networks on` от администратора. Сначала запустите гостей и подключитесь в режиме TUN с автоматическими маршрутами и Lockdown. Для обнаруженных адаптеров Hyper-V Default Switch, WSL и Docker NAT запрашивается доступ к DHCP, DNS и пересылке IPv4 в туннель. Команда с `off` отзывает доступ. Блокировка пересылки с этих адаптеров остаётся до отключения Lockdown. Режим зависит от NAT Windows и требует проверки на вашей конфигурации. Зеркальная сеть WSL, внешние коммутаторы и мобильная точка доступа не поддерживаются.

## Установка

Для окна Rosetun 0.10 нужны Direct3D 12 на Windows, Vulkan на Linux или Metal на macOS. На Linux установите загрузчик Vulkan и совместимый драйвер.

- Windows 11 (x64 / ARM64): скачайте установщик `-setup.exe` со страницы выпуска по кнопке выше. [Установка на Windows](https://eoftgge.github.io/rosetun/docs/install/#windows)
- Debian 13 (amd64 / arm64): установите пакет `.deb`, добавьте свою учётную запись в группу `rosetun` и перезагрузите компьютер. Требования для Ubuntu и Linux Mint перечислены в руководстве. [Установка на Debian](https://eoftgge.github.io/rosetun/docs/install/#debian-13)
- Arch Linux: соберите `rosetun-bin` по рецепту в этом репозитории. [Установка на Arch](https://eoftgge.github.io/rosetun/docs/install/#arch-linux)
- macOS, экспериментальные сборки: выберите `.pkg` для Apple Silicon (`arm64`) или Intel (`x86_64`). Нужна macOS 14 или новее. Kill Switch и Lockdown работают через `pf` (якорь `io.github.eoftgge.rosetun`) и boot-time `LaunchDaemon`. [Установка на macOS](https://eoftgge.github.io/rosetun/docs/install/#macos) · [Поддержка macOS](https://eoftgge.github.io/rosetun/docs/macos/)

## Документация

- [Руководство](https://eoftgge.github.io/rosetun/docs/)
- [Помощь и устранение неполадок](https://eoftgge.github.io/rosetun/help/)
- [Для провайдеров](https://eoftgge.github.io/rosetun/providers/)
- [Сборка из исходников](https://eoftgge.github.io/rosetun/docs/build/)
- [Политика безопасности и приватные сообщения](SECURITY.md)
- [Модель безопасности](https://eoftgge.github.io/rosetun/docs/security/)

## Лицензии

Rosetun: GPL-3.0-or-later, © 2026 Sandaar. [LICENSE](LICENSE).
sing-box: GPL-3.0-or-later; Xray-core: MPL-2.0; Wintun: [Prebuilt Binaries License](installer/third-party/wintun-prebuilt-binaries-license.txt); шрифты: OFL-1.1; флаги стран: MIT.
[Полные уведомления, исходники компонентов и установленные лицензии](https://eoftgge.github.io/rosetun/docs/licenses/).
Rosetun не связан с sing-box, SagerNet или Project X.
