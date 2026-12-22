+++
title = "Сборка из исходников"
weight = 14
aliases = ["/ru/docs/build/"]

[extra]
group = "Справка"
overview = "Сборка из исходников"
+++

Нужен Rust 1.99 или новее, под Windows с MSVC. `cargo build --release` собирает программы, `cargo test --workspace` запускает тесты.

- **Установщик Windows:** `./installer/windows/build.ps1` собирает `target/installer/rosetun-<версия>-setup.exe`. См. [инструкцию к установщику](https://github.com/eoftgge/rosetun/blob/master/installer/README.md).
- **Пакеты выпуска для Linux:** `installer/linux/build-deb.sh --release` собирает пакет Debian и архив Linux из одних бинарников. Сборка выпуска идёт от обычного пользователя в закреплённом контейнере Debian 12. Для проверок на локальном стенде Debian 13 используется отдельная сборка. [Инструкция по упаковке](https://github.com/eoftgge/rosetun/blob/master/installer/README.md#debian-package)
- **Экспериментальные пакеты macOS.** На macOS запустите `installer/macos/build-pkg.sh --release --arch arm64 --allow-unsigned` для Apple Silicon или укажите `--arch x86_64` для Intel. Пакеты появятся в `target/macos/`. С учётными данными Developer ID скрипт может подписать и нотаризировать пакет. [Инструкция по упаковке macOS](https://github.com/eoftgge/rosetun/blob/master/installer/README.md#macos-packages-experimental)
- **Проверка отказов** на виртуальных машинах: [описание стенда VM](https://github.com/eoftgge/rosetun/blob/master/tools/README.md).

## Устройство репозитория {#source-layout}

Три программы и крейты, из которых они собраны, лежат в `crates/`:

| Крейт | Назначение |
| --- | --- |
| `rosetun-gui` | Приложение с окном и треем |
| `rosetun-cli` | Команда `rosetun` |
| `rosetun-helper` | Системная служба: сеанс, защита и запуск ядер |
| `rosetun-dataplane` | TUN, маршруты, правила, DNS и соединения |
| `rosetun-engines` | Конфигурация и запуск Xray и sing-box |
| `rosetun-policy` | Kill Switch, защита DNS и Lockdown: WFP, nftables, pf |
| `rosetun-ipc` | Протокол и соединение между службой и приложениями |
| `rosetun-core` | Общая логика приложений: подписки, списки, правила |
| `rosetun-config` | Формат настроек и его миграции |

Служба собирает вместе `rosetun-dataplane`, `rosetun-engines` и `rosetun-policy`, друг от друга они не зависят. Остальные крейты небольшие: разбор подписок, переводы и обращения к системе.

Перед первым коммитом один раз выполните `git config core.hooksPath tools/hooks`. Хуки не пропускают подписи ИИ и сообщения не по Conventional Commits, файлы патчей, настоящие адреса серверов и имя вашей учётной записи Windows в добавленных строках, а при push неотформатированный код. CI повторяет проверки сообщений и добавленных строк.
