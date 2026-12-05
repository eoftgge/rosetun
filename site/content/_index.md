+++
title = "Rosetun"
description = 'Rosetun. VPN-клиент. Подписки, правила и защита соединения.'
template = "index.html"
aliases = ["/ru/"]

[extra]
skip = 'К содержанию'
headline = 'Ваш трафик. Ваши правила.'
lead = 'VPN-клиент для Windows и Linux: подписки, правила, kill switch и Lockdown.'
download_windows = 'Скачать для Windows'
download_linux = 'Скачать для Linux'
download_macos = 'macOS · экспериментальные сборки'
all_releases = 'Все выпуски'
verify_download = 'Проверить загрузку'
features_eyebrow = 'ПОД ВАШИ ЗАДАЧИ'
features_title = 'Одно подключение. Больше выбора.'
note = 'Rosetun защищает от случайных утечек, а не от вредоносных программ под вашей учётной записью. Если служба упадёт, на Windows без Lockdown блокировка снимется, на Linux kill switch останется. Сторонние брандмауэры, антивирусы, гибернация и сон на реальном компьютере не проверены. <a href="docs/privacy/">Сетевые обращения и модель защиты</a>'
screens_title = 'Знакомство с интерфейсом'
screens_lead = 'Основные возможности Rosetun в одном интерфейсе.'
lightbox_label = 'Просмотр скриншота'
lightbox_close = 'Закрыть'

[[extra.features]]
title = 'Подключение под защитой'
text = 'Kill switch закрывает сеть, если туннель упал, и держит её закрытой во время обновления. Замок DNS оставляет DNS в туннеле, когда kill switch выключен. Lockdown не снимает блокировку без подключения и после перезагрузки. Что включено, видно в окне и в rosetun status.'

[[extra.features]]
title = 'Ваши правила'
text = 'Отправляйте программы, сайты, IP и группы правил через VPN, напрямую или в блок. Есть шаблоны, GeoIP, GeoSite и свои списки. Ctrl+Z отменяет правку, временные правила живут до отключения. Правила для программ работают на Windows и Linux (<a href="docs/rules/">ограничения Linux</a>).'

[[extra.features]]
title = 'Несколько направлений'
text = 'Для отдельного правила можно выбрать другую страну или сервер. Если сервер пропал, трафик блокируется и напрямую не уходит.'

[[extra.features]]
title = 'Подписки под рукой'
text = 'Подписку можно добавить ссылкой, по QR-коду или кнопкой rosetun:// на сайте провайдера. Свой прокси HTTP, HTTPS или SOCKS5 тоже подойдёт. ID устройства можно не отправлять, для каждой подписки отдельно.'

[[extra.features]]
title = 'Выбор соединения'
text = 'VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC v5, AnyTLS и WireGuard на ядрах sing-box и Xray. Транспорты и ограничения описаны на странице для провайдеров.'

[[extra.features]]
title = 'Приватность'
text = 'Телеметрии нет. Rosetun обращается к провайдеру, серверам, DNS, спискам, GitHub и сервисам проверки сети. Соединения хранятся в памяти и не пишутся на диск.'

[[extra.features]]
title = 'TUN или системный прокси'
text = 'TUN берёт весь трафик компьютера. Системный прокси пригодится, когда TUN мешает: он работает для программ, которые его используют. Можно включить строгий kill switch и доступ из вашей сети.'

[[extra.features]]
title = 'Ваша локальная сеть'
text = 'Принтер, NAS и стриминг игр идут мимо туннеля. На Windows открыта только ваша сеть, а частные сети за роутером включаются отдельно. На Linux открыты все частные диапазоны.'

[[extra.screens]]
image = 'main'
alt = 'Rosetun: подключение и защита'
caption = 'Подключение и защита'

[[extra.screens]]
image = 'traffic'
alt = 'Rosetun: трафик и соединения'
caption = 'Трафик и соединения'

[[extra.screens]]
image = 'rules'
alt = 'Rosetun: правила маршрутизации'
caption = 'Правила'

[[extra.screens]]
image = 'lists'
alt = 'Rosetun: списки'
caption = 'Списки: SRS, Xray geosite и geoip'

[[extra.screens]]
image = 'exits'
alt = 'Rosetun: направления'
caption = 'Направления'

[[extra.screens]]
image = 'settings'
alt = 'Rosetun: настройки'
caption = 'Настройки'
+++

{%- set r = load_data(path="data/release.json", required=false) -%}
<p class="release-detail"><span>{% if r %}Версия {{ r.version }}{% else %}Стабильный выпуск. Файлы и контрольные суммы на GitHub Releases.{% endif %}</span></p>
<p class="eyebrow">ЗАГРУЗКА</p>

<h2>Проверьте установщик</h2>

Установщик пока не подписан сертификатом Windows. Сравните SHA-256 файла со строкой ниже и с SHA256SUMS.txt из выпуска.

```
Get-FileHash .\{{ r?.installer or "rosetun-VERSION-setup.exe" }} -Algorithm SHA256
```

[SHA256SUMS.txt]({{ r?.checksum_url or "https://github.com/eoftgge/rosetun/releases/latest" }})

```
{{ r?.sha256_line or "SHA256SUMS.txt: сумма указана в файле выпуска" }}
```

Для публичных выпусков по тегу workflow создаёт аттестацию происхождения установщика. Проверьте её через GitHub CLI. Это проверка происхождения сборки, а не подпись Windows.

```
gh attestation verify .\{{ r?.installer or "rosetun-VERSION-setup.exe" }} --repo eoftgge/rosetun
```

<p>Пакеты Debian и macOS перечислены в SHA256SUMS.txt и имеют аттестации сборки. См. инструкции для <a href="docs/install/#debian-13">Debian 13</a> и <a href="docs/install/#macos">macOS</a>.</p>

<p><a href="help/">Установка и первый запуск</a></p>
