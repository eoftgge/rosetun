+++
title = "Документация"
sort_by = "weight"
template = "docs.html"
page_template = "doc.html"
aliases = ["/ru/docs/"]

[extra]
toc_labels = { "history" = "История" }
+++

## Новое в 0.10 {#new-in-010}

- [Новые условия правил и приоритет трафика](../docs/rules/#priority): регулярные выражения, целые папки программ, порты назначения (`tcp:`, `udp:`, `port:`) и приоритет **Высокий / Обычный / Низкий**.
- Выберите [первый сервер для своего прокси](../docs/subscriptions/). Через него пойдут и подключение, и проверка сервера.
- На Windows можно разрешить [входящие TCP-подключения](../docs/protection/#server-ports) при включённом Lockdown.
- На Windows можно разрешить [поддерживаемым виртуальным сетям](../docs/protection/#virtual-networks) доступ к текущему TUN-подключению в режиме Lockdown. Возможность экспериментальная.
- [Управляйте настройками из терминала](../docs/everyday/#cli) и получайте состояние подключения в JSON. Чтобы сохранить прежнее поведение переподключения в скриптах, используйте `rosetun reconnect --current`.
- При [обновлении с 0.9](../docs/install/#update) меняется формат настроек. Заранее сделайте резервную копию.

## Новое в 0.9 {#new-in-09}

- Кнопка **Переподключиться** на экране подключения. Прямые соединения не рвутся. [Подключение и защита](../docs/protection/)
- Когда правила меняются на лету, закрываются только соединения с новым маршрутом.
- Трафик через VPN и напрямую считается отдельно.
- Десять цветовых тем. [На каждый день](../docs/everyday/)
- Интервал автообновления списков настраивается: от 6 часов до 7 дней.

## История документации {#history}

- [Заметки к выпуску 0.9.0](https://github.com/eoftgge/rosetun/releases/tag/v0.9.0)
- [Заметки к выпуску 0.8.0](https://github.com/eoftgge/rosetun/releases/tag/v0.8.0)
- [Заметки к выпуску 0.7.0](https://github.com/eoftgge/rosetun/releases/tag/v0.7.0)
- [Заметки к выпуску 0.6.0](https://github.com/eoftgge/rosetun/releases/tag/v0.6.0)
- [Заметки к выпуску 0.5.1](https://github.com/eoftgge/rosetun/releases/tag/v0.5.1)
- [Документация 0.4 (Windows)](https://github.com/eoftgge/rosetun/blob/v0.4.0/README.ru.md)
