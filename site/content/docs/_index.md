+++
title = "Документация"
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"
aliases = ["/ru/docs/"]

[extra]
toc_labels = { "history" = "История" }
+++

## Новое в 0.8 {#new-in-08}

- Свой data plane и нативный TUN на Rust (`sing-tun` убран). Служба сама держит TUN (Wintun, `/dev/net/tun`, `utun`), маршруты, встроенный DoH-резолвер, сниффер (TLS/HTTP/QUIC), правила и таблицу соединений. Xray и sing-box работают только как непривилегированные выходные воркеры. [Как это устроено](../docs/how-it-works/)
- Смена сервера, правил и DNS проходит на лету, без разрыва TUN. На Linux туннель работает с `ufw` и `firewalld` без ручных правил, а системный DNS транзакционно взаимодействует с `systemd-resolved` и NetworkManager и восстанавливается после сбоя.
- В окне "Добавить сервер" появилась вкладка "Конфиг" (выбор файла или вставка текста), а в CLI добавлена команда `rosetun sub import` для Xray JSON (включая балансировщики и `burstObservatory`), sing-box JSON, WireGuard `.conf` и списков ссылок. В режиме "Автоматически (Xray + sing-box)" все поддерживаемые Xray протоколы идут напрямую в Xray. [Подписки и серверы](../docs/subscriptions/)
- Проверка подписи `minisign` и SHA-256 и установка обновлений из приложения работают на Windows (`.exe`), Linux (`.deb`) и macOS (`.pkg`). [Установка и обновление](../docs/install/)
- На Windows и Linux с Lockdown снята пометка «экспериментально». Для macOS доступны экспериментальные пакеты на Apple Silicon и Intel. Kill switch и Lockdown на macOS недоступны. [Поддержка macOS](../docs/macos/)

## История документации {#history}

- [Заметки к выпуску 0.7.0](https://github.com/eoftgge/rosetun/releases/tag/v0.7.0)
- [Заметки к выпуску 0.6.0](https://github.com/eoftgge/rosetun/releases/tag/v0.6.0)
- [Заметки к выпуску 0.5.1](https://github.com/eoftgge/rosetun/releases/tag/v0.5.1)
- [Документация 0.4 (Windows)](https://github.com/eoftgge/rosetun/blob/v0.4.0/README.ru.md)
