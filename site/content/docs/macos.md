+++
title = "Поддержка macOS"
weight = 15
aliases = ["/ru/docs/macos/"]

[extra]
group = "Справка"
overview = "Поддержка macOS"
+++

**macOS · экспериментальные сборки.** Для Apple Silicon (`arm64`) и Intel (`x86_64`) есть отдельные пакеты `.pkg`. Оба требуют macOS 14 Sonoma или новее. CI собирает оба пакета, а автоматические проверки `pf` Kill Switch, Lockdown (включая перезагрузку), Native TUN (`utun`), `ProcessMatch`, SystemProxy и удаления выполняются в виртуальной машине macOS Sonoma. Проверка на реальных Mac и нотаризация Developer ID ещё впереди. Сообщайте о проблемах в [Issues](https://github.com/eoftgge/rosetun/issues).

## Что работает {#what-works}

- **Нативный туннель TUN (`utun`)** в системной службе Rosetun с выходными воркерами Xray и sing-box (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS, WireGuard, REALITY, XHTTP, балансировщики Xray и TCP `finalmask`, фрагментация TLS, двухзвенные направления).
- **Системная служба `launchd`** (`io.github.eoftgge.rosetun.helper` в `/Library/LaunchDaemons/`) управляет туннелем, маршрутами, системным DNS (`SCDynamicStore`), якорем `pf` и воркерами от имени `root`.
- **Kill switch, замок DNS и Lockdown (`pf`):** работают через выделенный якорь `pf` (`io.github.eoftgge.rosetun`), подключённый в `/etc/pf.conf`, и boot-time демон `io.github.eoftgge.rosetun.lockdown`, который поднимает Lockdown при старте macOS до входа в систему. Аварийный сброс без службы: `sudo rosetun reset-firewall`.
- **Графическое приложение и CLI:** `Rosetun.app` в `/Applications/` и команда `rosetun` в `/usr/local/bin/rosetun`, включая обновление `.pkg` из приложения с проверкой подписи `minisign` и SHA-256.
- **Правила маршрутизации:** по доменам, IP, GeoIP/GeoSite, спискам, группам правил и запущенным программам.
- **Переподключение:** автоматический перезапуск туннеля при смене активного физического интерфейса (например, Wi-Fi и Ethernet).
- **Подписки и интерфейс:** русский и английский язык по системной локали, встроенный Noto Color Emoji, системные шрифты, открытие папок в Finder.

## Ограничения защиты {#protection-limits}

- **Модель разрешений `pf`:** на macOS `pf` фильтрует локальные сокеты по POSIX-пользователю, а не по пути исполняемого файла (как WFP) и не по cgroup (как `nftables`). Поэтому выходные воркеры и системная служба разрешаются по учётной записи `root`.
- **Сторонние брандмауэры:** взаимодействие с другими программами, управляющими `/etc/pf.conf` или фильтрами Network Extension (например, Little Snitch, LuLu), не проверялось. См. [Гарантии защиты](../guarantees/).

## Особенности платформы {#platform-notes}

- **Правила по программам:** список запущенных процессов берётся через `libproc`. На macOS приложения нередко запускают сетевой трафик через вспомогательные процессы (например, helper, Renderer или XPC-службы с другим именем исполняемого файла). Чтобы правило сработало, может понадобиться указать имя именно этого процесса; сопоставление пути на macOS чувствительно к регистру.
- **Трей и системные ссылки:** значок в строке меню (menu bar), системные уведомления и обработчик ссылок `rosetun://` в экспериментальной сборке пока не реализованы. Добавляйте подписки по ссылке, из буфера обмена или QR-кодом из файла.
- **Файлы и настройки:** настройки пользователя хранятся в `~/.config/rosetun`, состояние службы и списки в `/Library/Application Support/Rosetun`, сокет службы в `/private/var/run/rosetun/helper.sock`, журнал службы в `/private/var/log/rosetun-helper.log`.
- **Установка и удаление:** подробности в [Установке на macOS](../install/#macos). Для удаления используйте `sudo /usr/local/libexec/rosetun/uninstall.sh`.
