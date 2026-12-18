# mvpn-core

Нативное сетевое ядро на Rust. Приложение может встроить библиотеку в свой Tokio runtime или запустить самостоятельный CLI. Клиентскую и серверную роль задаёт один JSON с `inbounds`, `outbounds`, `dns` и `route`. Для сборки достаточно этого репозитория.

В текущей версии на Linux и Windows 11 с оригинальным SagerNet sing-box 1.15.0-alpha.17 проверены **VLESS + REALITY + Vision** с профилями Chrome 133 и Firefox 148 и **Hysteria2**. Для каждого протокола проверены TCP и UDP, клиентская и серверная роли. Предыдущие проверки на Linux и Windows Server 2022 охватывали sing-box 1.14.6 и 1.15.0-alpha.15. [VLESS](doc/vless.md) · [Hysteria2](doc/hysteria2.md)

Текущая версия использует собственные [кадры VLESS, Vision и XUDP](doc/vless.md#обработка-кадров). Встроенный TCP-стек передаёт блоки данных в Hysteria2 через `Bytes`. JSON-конфигурация и API запуска приложения сохранены. [Сравнение транспортов и Tachyon-core](doc/transport-comparison.md) · [Проверки и ограничения](doc/transport-issues.md)

[Сервер с 1000 профилями, сравнение VLESS и Hysteria2](doc/server-scaling.md) · [Проверка соединений, DNS и горячего применения на Linux и Windows](doc/connection-checks.md) · [Предыдущие исправления TCP, UDP, DNS и маршрутизации](doc/reliability-audit.md)

[Два профиля и проверка производительности](doc/profile-tuning.md) · [Наблюдения по Tachyon-core 0.7.6](doc/tachyon-logic-07.md)

[Предыдущее сравнение с Tachyon-core 0.7.6](doc/tachyon-vs-rust-box.md) · [Предыдущие измерения в PNG](doc/tachyon-vs-rust-box.png) · [Сборка полного CLI с PGO](doc/build-optimisation.md#как-воспроизвести-на-linux)

## Запуск

Нужны Rust 1.97.1, компилятор C/C++ и CMake. Cargo скачивает закреплённые версии зависимостей. Команды из корня репозитория запускают не требующий привилегий локальный HTTP/SOCKS5 proxy на порту 1080.

```bash
cargo build --release --locked --bin mvpn-core
target/release/mvpn-core check -c examples/local-proxy.json
target/release/mvpn-core run -c examples/local-proxy.json
```

Команда `format -c FILE` печатает весь отформатированный JSON в stdout, включая имеющиеся в нём реквизиты доступа. `check` проверяет типы, ссылки, параметры TLS и локальные PEM-файлы. Сокеты и FakeIP-хранилище открывает `run`.

CLI принимает `version`, `--disable-color`, `-D` для рабочего каталога, `-c` для файла и `-C` для каталога JSON. Файлы каталога объединяются в порядке имён, относительные пути идут от рабочего каталога.

Сборка по умолчанию поддерживает локальную gRPC-службу из `services[].type=api`. Она слушает только loopback и требует Bearer-токен `secret` для каждой команды. Поддержаны режимы Rule/Direct, наблюдение за группами, выбор направления, закрытие соединений, DNS A, суммарные счётчики по маршрутам и горячая конфигурация. Для файла, открытого через `-c`, горячее применение читает соседний `.pending` и сверяет SHA-256 запроса. Для профиля с селектором `vpn-select` и прямым участником `direct` CLI поднимается в Direct. При встраивании процессом и API управляет приложение, а полный набор сетевых возможностей без CLI-службы задаётся через `default-features = false, features = ["client", "server"]`.

### Облегчённые сборки

По умолчанию включены `client`, `server` и `cli-api`. Для сборки отдельного варианта укажите пакет `mvpn-core`.

```bash
cargo build --release --locked -p mvpn-core --no-default-features --features client
cargo build --release --locked -p mvpn-core --no-default-features --features server
```

В обоих вариантах доступны локальные SOCKS5, HTTP и mixed, маршрутизация, DNS, Direct и исходящие VLESS и Hysteria2. Группа `client` добавляет `tun`, `process` и `fakeip`. Группа `server` добавляет `vless-inbound` и `hysteria2-inbound`. Флаги можно комбинировать по отдельности, например `--features server,tun,cli-api`. CLI проверяет доступность указанных в конфигурации компонентов при `check` и `run`.

Для Linux есть [отдельная сборка CLI с PGO](doc/build-optimisation.md#как-воспроизвести-на-linux). Она использует два профиля исполнения для клиента и сервера. [Сравнение с Tachyon-core](doc/speed-comparison.md) содержит результаты обеих ролей, CPU на доставленный ГиБ и память.

### Локальная пара Hysteria2

Из корня репозитория подготовьте временный каталог. Следующие команды создают собственный CA и подписанный им сертификат для localhost. Первый терминал запускает сервер.

```bash
core="$PWD/target/release/mvpn-core"
work=$(mktemp -d)
cp examples/{client,server}.json "$work/"
cd "$work"
umask 077
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=Loopback-CA \
  -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost -keyout server.key -out server.csr
printf '%s\n' 'subjectAltName=DNS:localhost' 'extendedKeyUsage=serverAuth' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 1 -extfile server.ext -out server.pem
echo "$work"
"$core" run -c server.json
```

Во втором терминале перейдите в выведенный временный каталог и выполните `/путь/к/mvpn-core run -c client.json`. Клиент слушает `127.0.0.1:1080`, сервер — `127.0.0.1:18443/udp`. Для проверки можно запустить `python3 -m http.server 18080 --bind 127.0.0.1 --directory /путь/к/публичной/тестовой/папке` и выполнить:

```bash
curl --noproxy '' --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:18080/
```

### Встраивание

На Windows библиотека оставляет разрешение таймера на усмотрение приложения. Для режима Windows CLI при больших отдачах Hysteria2 можно использовать [`with_windows_upload_timer`](doc/hysteria2.md#таймер-при-отдаче-в-windows) на время работы приложения. В JSON дополнительных полей нет.

При использовании checkout или Git submodule добавьте зависимость и укажите локальные пакеты TLS и QUIC в **корневом** Cargo.toml потребителя. Пути ниже отсчитываются от workspace приложения.

```toml
[dependencies]
mvpn-core = { path = "../rust-box", default-features = false, features = ["client"] }

[patch.crates-io]
htrio-quinn = { path = "../rust-box/vendor/htrio-quinn" }
shaped-rustls = { path = "../rust-box/vendor/shaped-rustls" }
```

Cargo применяет таблицу patch из корневого workspace. Сборка проверяет наличие возможностей `mvpn-reality-hrr` и `mvpn-vision-batch` в локальном пакете TLS. Для ускорения Hysteria2 в Linux и Windows укажите также локальный `htrio-quinn`. Без этой строки у внешнего потребителя останется стандартный лимит отправки Quinn. Оба пакета уже указаны в workspace CLI. Приложение управляет runtime, логированием и временем жизни экземпляров. [Рабочий пример](examples/embed.rs) · [Происхождение TLS-пакета](vendor/shaped-rustls/UPSTREAM.md) · [Изменение Quinn](vendor/htrio-quinn/UPSTREAM.md)

```rust
use mvpn_core::{Config, Engine};

async fn run_service(json: &str) -> Result<(), Box<dyn std::error::Error>> {
    let engine = Engine::start(Config::parse(json)?).await?;
    // Все слушатели готовы. Здесь приложение может пользоваться API ядра.
    tokio::signal::ctrl_c().await?;
    engine.shutdown().await;
    Ok(())
}
```

## Граница конфигурации

Вход `tun` использует [встроенный TCP/IP-стек на Rust](doc/native-stack.md). В существующем профиле удалите `inbounds[].stack`, включая пустую строку. Никакого нового значения добавлять не нужно. [Сравнение с прежними реализациями и Tachyon на Windows](doc/native-stack-comparison.md).

[Скорость, CPU на ГиБ и память Windows](doc/windows-memory.md) · [Эксперименты с буферами, очередями и ожиданием событий](doc/windows-memory-experiments.md) · [Задержки и пропуски пакетов](doc/windows-memory-issues.md)

В репозитории есть собственная JSON Schema и дополнительные проверки зависимостей графа. Синтаксис — один JSON-файл без комментариев и повторяющихся имён полей. Относительные пути CLI отсчитываются от рабочего каталога. В библиотеке каталог задаёт `Config::parse_at`. Пустые или пропущенные теги подписываются индексом в соответствующем списке. Имена входов, выходов и DNS проверяются отдельно. Без настроенных выходов используется Direct, без `route.final` — первый выход. [Схема](doc/config.schema.json)

Поле `optimisation` верхнего уровня задаёт приоритеты исполнения независимо от флагов Cargo. По умолчанию используется `"client"`, в том числе в сборке `--features server`. Для профиля высокой пропускной способности укажите `"optimisation": "server"` в JSON.

| Настройка | `client` | `server` |
|---|---:|---:|
| TCP_NODELAY на принятом SOCKS5-сокете | В Linux включён для TCP через Hysteria2 и VLESS Vision, иначе по умолчанию ОС | Включён |
| Ёмкость одного кольца собственного Wintun | 1 МиБ | 16 МиБ |
| GSO для TCP в собственном Linux TUN | При поддержке ОС | При поддержке ОС |
| Сегментов в агрегате TCP при записи в Linux TUN с GSO | До 24 | До 48 |
| Лимит очереди отдачи на поток TUN для UDP до 256 байт | 256 | 256 |
| Для UDP 257–2048 байт | 16 | 32 |
| Для UDP свыше 2048 байт | 4 | 4 |
| Активные и открываемые TCP-соединения на TUN | 4096 | 16 384 |
| Очередь TCP от приложения к прокси, верхний предел | 512 КиБ | 2 МиБ |
| Очередь TCP от прокси к приложению, верхний предел | 128 КиБ в Windows, 512 КиБ в других ОС | 2 МиБ |
| Лимит событий ввода-вывода за один опрос Tokio в CLI для Windows | 64 | По умолчанию Tokio |
| Буфер отправки Windows для TCP через VLESS/REALITY | До 4 МиБ при установке соединения менее чем за 2 мс | По умолчанию Windows |
| Общий бюджет очередей TCP на один TUN | 64 МиБ | 256 МиБ |
| Буфер копирования TCP через Vision или Hysteria2 на Windows вне TUN | 32 КиБ | 8 КиБ |
| Буфер отдачи исходящего Vision на пути Linux splice | 32 КиБ | 8 КиБ |
| Буфер ответа от сайта на входящем Vision в Linux | 8 КиБ | 32 КиБ |
| Чтение Vision до переключения на Linux splice | 8 → 16 КиБ при заполнении | 8 → 16 КиБ при заполнении |
| Передача готовых данных Vision в TCP на Linux после исключения splice | 8 → 16 → 64 → 128 КиБ | 8 → 16 → 64 → 128 КиБ |
| [Пул TCP на один выход Hysteria2](doc/hysteria2.md#пул-исходящих-соединений) | 1 | От 1 до 4 при нехватке разрешённых потоков QUIC |
| Hysteria2 с заданной полосой или Brutal | 1 | 1 |
| QUIC-подключения на слушатель Hysteria2, включая авторизацию | 32 | 1024 |
| Учётные записи на слушатель Hysteria2 | 1024 | 1024 |
| Общий предел удерживаемых блоков TCP на вход Hysteria2, `stream_send_budget` | 64 МиБ по умолчанию | 64 МиБ по умолчанию |
| Общий предел удерживаемых блоков TCP при нескольких выходах Hysteria2, Linux и Windows | 32 МиБ | 32 МиБ |
| Входящий Hysteria2, обычные датаграммы на очередь приёма / назначения / ответа | 16 / 16 / 16 | 64 / 64 / 64 |
| Исходящий Hysteria2, приём датаграмм 257–2048 байт | 16 | 16 |
| [UDP-сокеты слушателя Hysteria2 в Linux](doc/hysteria2.md#один-порт-на-несколько-очередей-приёма) по умолчанию | Один | По числу рабочих потоков Tokio, максимум четыре |
| Отдельный поток приёма UDP для входов HY2 в Linux | По запросу | Автоматически при ≥4 рабочих потоках и ≥4 сокетах, можно отключить |
| Слоты входящих подключений / зарегистрированные потоки | 256 / 512 | 2048 / 4096 |
| Записи DNS-кэша при лимите 8 МиБ сериализованных данных | 1024 | 8192 |
| Одновременные пробы URLTest на группу | 8 | 16 |
| Рабочие потоки Tokio в CLI | До двух доступных CPU | По доступным CPU |

[Проверка двух профилей](doc/profile-tuning.md) · [Потери и ограничения](doc/profile-tuning-issues.md)

Пределы удерживаемых блоков применяются по фактической записи. Открытое соединение без данных не отнимает часть полосы у соседей. Общий предел не равен RSS процесса. [Как учитываются блоки и подтверждения](doc/hysteria2.md#очередь-отправки-и-подтверждения)

В Linux для Hysteria2 можно задать [`udp_receive_buffer_size`](doc/hysteria2.md#буферы-udp-в-linux) отдельно на входе и на конкретном выходе. Это запрос размера буфера одного UDP-сокета в байтах. Системные ограничения хоста сохраняются. Поле `stream_send_budget` относится только к входу и ограничивает объём передаваемых в потоках данных, которые ещё удерживает QUIC.

При большом числе медленно читающих приложений на одном клиенте доступен отдельный параметр выхода [`quic_receive_window`](doc/hysteria2.md#медленно-читающие-приложения). Он ограничивает приём потоковых данных на соединение. На быстром пути с большой задержкой слишком маленькое окно ограничит скорость.

В Hysteria2 по умолчанию клиент ждёт подтверждения назначения. [Параметр выхода `fast_open`](doc/hysteria2.md#подтверждение-назначения-и-fast_open) позволяет отправить данные до подтверждения. При позднем отказе локальное приложение может уже получить успешный ответ SOCKS5 или CONNECT. Это расширение rust-box. [Проверки UDP, Vision и Hysteria2 в сравнении с Tachyon-core](doc/reliability-followup.md)

Проверка времени установки TCP-соединения в Windows охватывает разрешение имени, выбор пути и подключение к серверу. Если прошло 2 мс и больше, действует автоматический подбор буфера Winsock. При быстром подключении ядро может поднять предел `SO_SNDBUF` для этого сокета до 4 МиБ. Уже установленный больший предел сохраняется. [Замеры на локальном пути и при RTT 170 мс](doc/windows-memory-experiments.md).

Оба профиля включают `TCP_NODELAY` на исходящем сокете VLESS/REALITY. После аутентификации входящего Vision он включается на принятом соединении для TCP и XUDP, а для TCP также на соединении к целевому сайту через Direct. [Сравнение XUDP и Hysteria2 с Tachyon 0.7.6](doc/response-optimisations.md). [Замеры первого байта и передачи HTTPS](doc/vless-first-byte.md). Для собственного Wintun и собственного Linux TUN смена профиля требует перезапуска. В остальных случаях новые лимиты допуска применяются к новым подключениям, текущие учитываются до закрытия. Размер таблицы TUN определяется при создании устройства. Число UDP-сокетов Hysteria2 выбирается при создании слушателя и сохраняется при горячей смене профиля. CLI выбирает число рабочих потоков при запуске и учитывает явное значение `TOKIO_WORKER_THREADS`. При встраивании исполнитель Tokio принадлежит приложению. [Замеры](doc/optimisation-results.md) · [Наблюдения и риски](doc/optimisation-issues.md)

| Подсистема | Работающий объём |
| --- | --- |
| Локальные входы | SOCKS5 CONNECT и UDP ASSOCIATE, HTTP CONNECT и HTTP/1 forward proxy, mixed, пароль по списку пользователей. SOCKS5 outbound поддерживает TCP. |
| Правила | Упорядоченные route/resolve/reject и логические условия, process_name, домен, regex, суффикс, CIDR и IP-наборы GeoIP .srs. Sniff распознаёт DNS, HTTP, TLS и QUIC Initial. [Поведение и поддержанные варианты SRS](doc/routing.md) |
| Выбор выхода | Selector, прерывание соединений по настройке. URLTest для конечных TCP-совместимых выходов делает HTTP(S) HEAD, учитывает интервал, допуск по задержке, простой и DNS каждой пробы. Rust API даёт результаты по выходам. |
| DNS | UDP, TCP, DoT, DoH, системное разрешение адресов, hijack TCP/UDP DNS, постоянный IPv4 FakeIP и обратная подстановка домена. [Точные условия](doc/dns.md) |
| TUN | Проверены Linux TUN и Windows Wintun, автоматические и ручные маршруты, исключения, системный DNS, строгая маршрутизация и очистка. [Встроенный стек](doc/native-stack.md) обслуживает пакеты TCP в процессе. [Сетевая политика](doc/network-policy.md) · [MTU, фрагментация и ICMP](doc/mtu.md) · [Проверки Windows](doc/windows.md) |
| Горячее применение | `apply_controlled` сверяет ожидаемую ревизию и применяет конфиг, Rule/Direct и выбор групп одной операцией. На принадлежащем ядру TUN можно менять MTU и исключения, на Linux также `auto_redirect`. Адреса и стек TUN, другие listeners, идентичность FakeIP-хранилища и уровень логирования требуют перезапуска. В Unix CLI перечитывает файл по SIGHUP. |

`Engine::start_controlled` принимает начальный режим и выбор групп до открытия TUN. `Engine::control` меняет режим и селекторы на действующей ревизии. `Engine::groups` показывает фактический выбор URLTest для TCP и UDP, а `Engine::route_traffic` считает трафик через Direct и прокси за весь запуск. [Жизненный цикл и статистика](doc/architecture.md)

Проверенные поля, протоколы и сценарии перечислены в матрице. Интеграция с приложением, OpenConnect и Zapret2 выделены в отдельные этапы. [Матрица требований](doc/parity.md) · [Исходный документ](doc/native-vpn-core-codex-prompt.md)

[Испытания VLESS и Hysteria2 на занятом канале и при росте RTT](doc/path-recovery.md) включают контрольные сравнения с предыдущей версией и Tachyon-core 0.7.6. Доступны [краткая сводка в PDF](doc/path-recovery.pdf), [результаты всех серий в Excel](doc/path-recovery-tests.xlsx) и [ограничения и отклонённые эксперименты](doc/path-recovery-issues.md).

## Проверки

```bash
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --release --locked --bin mvpn-core
python3 tests/check_consumer.py
```

Для Windows предусмотрены [отдельные команды проверки Wintun и системной политики](doc/windows.md). Исходники и тесты Linux-помощника приведены в [описании TUN](doc/network-policy.md).

Для межоперабельности нужен оригинальный исполняемый файл sing-box, Python 3.11+ и OpenSSL. Повторите команды для каждой версии. Тесты создают синтетические реквизиты. Сценарии со сменой маршрутов и MTU выполняются в изолированных сетевых пространствах Linux.

```bash
export SING_BOX_BIN=/абсолютный/путь/к/sing-box
export MVPN_CORE_BIN="$PWD/target/release/mvpn-core"
python3 tests/vless_vision_interop.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
python3 tests/vless_udp_idle.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
python3 tests/fakeip_handoff.py --core "$MVPN_CORE_BIN" --sing-box "$SING_BOX_BIN"
python3 tests/hysteria_recovery.py "$MVPN_CORE_BIN" "$SING_BOX_BIN" --loopback
cargo test --locked -p mvpn-hysteria2 --test sing_box -- --ignored --test-threads=1
cargo test --locked -p mvpn-core --test dns_sing_box -- --ignored
sudo unshare --net python3 tests/linux_tun.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
sudo unshare --net python3 tests/linux_tun.py "$MVPN_CORE_BIN" "$SING_BOX_BIN" --protocol hysteria2 --mtu 1500 --backpressure
sudo unshare --net python3 tests/linux_pmtu.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
sudo unshare --net python3 tests/linux_pmtu.py "$MVPN_CORE_BIN" "$SING_BOX_BIN" --impaired
sudo unshare --net python3 tests/hysteria_recovery.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
```

Отдельно доступны [отчёт о проверке](doc/verification.md), [измерения loopback](doc/measurements.md), [архитектура и ограничения](doc/architecture.md) и [учёт лицензий](doc/licenses.md).
