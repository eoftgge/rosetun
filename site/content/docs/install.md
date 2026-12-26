+++
title = "Установка"
weight = 1
aliases = ["/ru/docs/install/"]

[extra]
group = "Начало"
toc_labels = { "debian-13" = "Debian 13", "macos" = "macOS" }
+++

{%- set r = load_data(path="data/release.json", required=false) -%}
## Требования {#requirements}

**Windows:** Windows 11 (x64 или ARM64). На Windows 10 работает у одного тестировщика, проверки отказов там не гонялись.

**Linux:** amd64 или arm64 с systemd, nftables и cgroup v2. Проверено на Debian 13. С polkit (`pkexec`, `polkitd`) Lockdown можно менять в приложении, без него командами `sudo rosetun policy lockdown on` и `sudo rosetun policy lockdown off`.

**macOS · экспериментальные сборки:** macOS 14 Sonoma или новее на Mac с Apple Silicon (`arm64`) или Intel (`x86_64`). Kill switch и Lockdown работают через `pf` и boot-time `LaunchDaemon`.

**Графика для приложения.** Для открытия окна нужны Direct3D 12 на Windows, Vulkan на Linux или Metal на macOS. На Linux установите загрузчик Vulkan и совместимый драйвер. Загрузчик входит в зависимости пакета `.deb`. Для работы CLI и службы графическая среда не нужна.

## Windows {#windows}

Скачайте `{{ r?.installer or "rosetun-<версия>-setup.exe" }}` на странице [Releases]({{ r?.download_url or "https://github.com/eoftgge/rosetun/releases" }}). Установщик пока не подписан. Если SmartScreen пишет «Windows protected your PC», нажмите **More info**, затем **Run anyway**. [Политика подписи кода](https://github.com/eoftgge/rosetun/blob/master/CODE_SIGNING_POLICY.md) (на английском).

Папку установки можно выбрать, но не в профиле пользователя и не там, где её могут менять обычные пользователи: служба работает с правами SYSTEM. При удалении настройки в `%APPDATA%\Rosetun` остаются. Если нужно, установщик удалит и настройки, подписки и правила.

**Обновление:** запустите новый установщик поверх старой версии. Если kill switch включён, сеть на время обновления закрыта, а приложение само запустится и подключится. Если не получилось, на экране подключения есть **Подключиться** и **Открыть сеть** (то же делает `rosetun policy open`). Lockdown остаётся включённым.

На Windows (`.exe`), Debian/Ubuntu (`.deb`) и macOS (`.pkg`) уведомление о новой версии предлагает **Скачать**. Программа скачивает установщик, проверяет подпись `minisign` и SHA-256, и кнопка меняется на **Установить и перезапустить**. Для установки нужны права администратора (UAC, `pkexec` или `osascript`). Есть ещё **Страница выпуска** и **Пропустить эту версию**. На Arch Linux и в архивных сборках обновляйтесь вручную.

{% if not r?.deb_url %}

В этом выпуске нет пакета Debian. См. GitHub Releases.

{% endif %}

## Debian / Ubuntu / Linux Mint {#debian-13}

**Дистрибутивы (amd64, glibc 2.36 или новее):** Debian 13 проверен системными матрицами. Тот же `.deb` должен работать на Ubuntu 24.04+, Linux Mint 22+ и других производных Debian/Ubuntu с такой же или новее glibc, systemd, nftables и polkit. Вручную Ubuntu ещё не проверяли.

Системы без systemd, а также Flatpak, Snap и AppImage не поддерживаются: Rosetun нужна системная служба с доступом к файрволу и TUN-устройству.

{% if r?.deb_url %}

Скачайте `{{ r?.deb or "rosetun_<версия>_amd64.deb" }}` со страницы [Releases]({{ r?.deb_url or "https://github.com/eoftgge/rosetun/releases" }}), [проверьте его](../install/#verify-the-download), установите и добавьте себя в группу, которой доступна служба:

```
sudo apt install ./{{ r?.deb or "rosetun_<версия>_amd64.deb" }}
sudo usermod -aG rosetun "$USER"
```

{% endif %}

Затем **перезагрузите компьютер**. Выйти из системы мало: пользовательский менеджер systemd может пережить выход и передавать программам старые группы. Если пропустили вторую команду, окно предложит то же кнопкой **Добавить меня**.

**Обновление:** установите новый пакет так же. Если kill switch включён, сеть на время обновления закрыта: открытое окно перезапустится и подключится само. Без окна `rosetun status` покажет `network: held closed`, `rosetun connect` подключит, `rosetun policy open` откроет сеть. Lockdown остаётся включённым.

**Удаление:** `sudo apt remove rosetun` сначала снимает Lockdown. Если не вышло, удаление прерывается и Rosetun остаётся, чтобы можно было открыть сеть.

**Полное удаление:** `sudo apt purge rosetun` убирает ещё списки и состояние из `/var/lib/rosetun`. Настройки и автозапуск в `~/.config/rosetun` и группа `rosetun` остаются.

## Arch Linux {#arch-linux}

Рецепт `rosetun-bin` лежит в репозитории Rosetun. Перед сборкой просмотрите рецепт нужного выпуска.

```
git clone --branch v{{ r?.version or "VERSION" }} https://github.com/eoftgge/rosetun.git
cd rosetun
bash tools/arch/update-pkgbuild.sh v{{ r?.version or "VERSION" }}
cd packaging/arch
makepkg -si
sudo systemctl enable --now rosetun-helper rosetun-lockdown
sudo usermod -aG rosetun "$USER"
sudo reboot
```

Пакет ставит файлы выпуска вместе с подходящими сборками sing-box и Xray.

### Системный DNS в режиме TUN {#arch-dns}

Включите `systemd-resolved`, чтобы Rosetun мог прописать в системе DNS-сервер туннеля.

```sh
sudo systemctl enable --now systemd-resolved.service
```

Если Rosetun уже подключён, переподключитесь. Затем проверьте DNS на интерфейсе туннеля и сделайте системный запрос.

```sh
resolvectl status rosetun0
timeout 5s getent ahosts example.org
```

В строке **DNS Servers** должен появиться сервер туннеля. Если он есть, а запрос не проходит, проверьте, что система использует `systemd-resolved`: `/etc/resolv.conf` должен быть ссылкой на `/run/systemd/resolve/stub-resolv.conf`. [Справка systemd-resolved](https://man.archlinux.org/man/systemd-resolved.service.8.en)

**Обновление:** обновите пакет и выполните `sudo rosetun-helper --restart-for-upgrade`. Обычный `systemctl restart` при включённом kill switch открывает сеть, а эта команда держит её закрытой до подключения или `rosetun policy open`. Службы включаете вы, пакет их не включает.

**Удаление:** `sudo pacman -R rosetun-bin`. Хук снимает Lockdown до удаления файлов и прерывает удаление, если не вышло. Аварийный выход: `sudo rosetun policy reset`. Настройки и группа остаются.

**Проверка.** Интерфейс проверяли вручную на Arch. Автоматические матрицы Linux покрывают Debian 13.

## macOS · экспериментальные сборки {#macos}

Kill switch и Lockdown работают через `pf` (якорь `io.github.eoftgge.rosetun`) и boot-time `LaunchDaemon`. Подробнее: [Поддержка macOS](../macos/).

{% if r?.macos_url or r?.macos_x86_64_url %}

Скачайте пакет для своего процессора, [проверьте его](../install/#verify-the-download) и откройте `.pkg`. Из терминала пакет ставится командами ниже.

{% if r?.macos_url %}

**Apple Silicon (`arm64`).** [Скачать `{{ r.macos }}`]({{ r.macos_url }}).

```
sudo installer -pkg ./{{ r.macos }} -target /
```

{% endif %}

{% if r?.macos_x86_64_url %}

**Intel (`x86_64`).** [Скачать `{{ r.macos_x86_64 }}`]({{ r.macos_x86_64_url }}).

```
sudo installer -pkg ./{{ r.macos_x86_64 }} -target /
```

{% endif %}

{% else %}

В этом стабильном выпуске нет экспериментального пакета macOS. См. [GitHub Releases](https://github.com/eoftgge/rosetun/releases).

{% endif %}

Установщик ставит `/Applications/Rosetun.app`, команду `/usr/local/bin/rosetun`, служебные файлы и ядра в `/usr/local/libexec/rosetun` (владелец `root:wheel`) и запускает службу `launchd` (`/Library/LaunchDaemons/io.github.eoftgge.rosetun.helper.plist`). Настройки лежат в `~/.config/rosetun`.

Если `.pkg` не подписан Apple Developer ID, Gatekeeper может не дать открыть его двойным щелчком. Проверьте контрольную сумму и аттестацию ниже, затем откройте пакет через контекстное меню (**Открыть**) или поставьте командой `sudo installer`.

**Обновление:** запустите новый `.pkg` поверх установленного. Установщик остановит службу, заменит файлы и запустит её снова. Настройки в `~/.config/rosetun` сохраняются.

**Удаление:** выполните в терминале:

```
sudo /usr/local/libexec/rosetun/uninstall.sh
```

Скрипт останавливает службу `launchd` и удаляет `Rosetun.app`, CLI, службу, ядра, сокет, журнал `/private/var/log/rosetun-helper.log` и запись `pkgutil`. Настройки в `~/.config/rosetun` остаются. С `--purge` удаляются ещё состояние службы и списки из `/Library/Application Support/Rosetun`.

## Обновление до 1.0 {#update}

Сначала скопируйте папку настроек: `%APPDATA%\Rosetun` на Windows, `~/.config/rosetun` на Linux и macOS. В копии есть ссылки подписок, так что держите её при себе.

Обновитесь по инструкции для своей системы. Приложение, CLI и службу обновляйте вместе.

**С 0.10.** При первом сохранении Rosetun переведёт настройки из формата 16 в **формат 17**, а прежний файл останется рядом как `config.v16.json`. Избранные серверы тоже переедут в настройки, а их старый файл станет `favorites.v16.json`. Файл службы теперь называется `rosetun-helper` (`rosetun-helper.exe` на Windows). Если в брандмауэре или антивирусе есть исключение для `rosetun-helper-privileged`, обновите его.

**С 0.9.** При первом сохранении Rosetun переведёт настройки из формата 15 в **формат 17**, а прежний файл останется рядом как `config.v15.json`. Если вы переходите сразу с 0.8, ищите `config.v14.json`: номер в имени копии соответствует исходному формату файла.

## Возврат к прежней версии {#rollback}

1. Отключитесь, чтобы восстановить настройки системного прокси.
2. Удалите 1.0, оставив настройки. На Debian используйте `apt remove`: `apt purge` удалит данные.
3. Прежние версии не открывают формат 17: верните прежний `config.json` из резервной копии или скопируйте как `config.json` файл `config.v16.json` для 0.10 или `config.v15.json` для 0.9. Чтобы вернуть избранное в 0.10, переименуйте `favorites.v16.json` в `favorites.json`. Файл формата 17 сохраните отдельно, если нужны новые изменения.
4. Установите прежнюю версию.

## Проверка загрузки {#verify-the-download}

В `SHA256SUMS.txt` каждого выпуска перечислены установщики и пакеты. Для выпусков, собранных по тегу, на GitHub есть ещё аттестация происхождения. Она говорит, какой workflow собрал файл, и не заменяет подпись кода.

Начиная с 0.7 `SHA256SUMS.txt` подписан ключом выпуска. Скачайте `SHA256SUMS.txt` и `SHA256SUMS.txt.minisig` со страницы выпуска и проверьте подпись через [minisign](https://jedisct1.github.io/minisign/):

```
minisign -Vm SHA256SUMS.txt -P RWSDO2nJ1GqGnPiNy6v88Pz2L8A8Ru/1XSux4rHWdO9FIcLudiCYltbQ
```

Тот же публичный ключ лежит в репозитории: [`minisign.pub`](https://github.com/eoftgge/rosetun/blob/master/crates/rosetun-core/keys/minisign.pub). Выпуски до 0.7 не подписаны.

Windows:

```
Get-FileHash .\{{ r?.installer or "rosetun-<версия>-setup.exe" }} -Algorithm SHA256
gh attestation verify .\{{ r?.installer or "rosetun-<версия>-setup.exe" }} --repo eoftgge/rosetun
```

{% if r?.deb_url %}

Debian:

```
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify {{ r?.deb or "rosetun_<версия>_amd64.deb" }} --repo eoftgge/rosetun
```

{% endif %}

{% if r?.macos_url %}

macOS (Apple Silicon):

```
shasum -a 256 {{ r.macos }}
gh attestation verify {{ r.macos }} --repo eoftgge/rosetun
```

{% endif %}

{% if r?.macos_x86_64_url %}

macOS (Intel):

```
shasum -a 256 {{ r.macos_x86_64 }}
gh attestation verify {{ r.macos_x86_64 }} --repo eoftgge/rosetun
```

{% endif %}
