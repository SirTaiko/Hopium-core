# mvpn-core

Нативное сетевое ядро на Rust. Приложение может встроить библиотеку в свой Tokio runtime или запустить самостоятельный CLI. Клиентскую и серверную роль задаёт один JSON с `inbounds`, `outbounds`, `dns` и `route`. Для сборки достаточно этого репозитория.

На Linux и Windows Server 2022 с оригинальным SagerNet sing-box проверены **VLESS + REALITY + Vision** с профилями Chrome 133 и Firefox 148 и **Hysteria2**. Для каждого протокола проверены TCP и UDP, обе роли нового ядра и две версии независимого peer. Версии сравнения — 1.14.6 и 1.15.0-alpha.15. [VLESS](doc/vless.md) · [Hysteria2](doc/hysteria2.md)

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

При использовании checkout или Git submodule добавьте зависимость и укажите локальные пакеты TLS и QUIC в **корневом** Cargo.toml потребителя. Пути ниже отсчитываются от workspace приложения.

```toml
[dependencies]
mvpn-core = { path = "../rust-box", default-features = false, features = ["client"] }

[patch.crates-io]
htrio-quinn = { path = "../rust-box/vendor/htrio-quinn" }
shaped-rustls = { path = "../rust-box/vendor/shaped-rustls" }
```

Cargo применяет таблицу patch из корневого workspace. Обязательная feature `mvpn-reality-hrr` проверяет выбор нужной версии при сборке. Для ускорения Hysteria2 в Linux и Windows укажите также локальный `htrio-quinn`. Без этой строки у внешнего потребителя останется стандартный лимит отправки Quinn. Оба пакета уже указаны в workspace CLI. Приложение управляет runtime, логированием и временем жизни экземпляров. [Рабочий пример](examples/embed.rs) · [Происхождение TLS-пакета](vendor/shaped-rustls/UPSTREAM.md) · [Изменение Quinn](vendor/htrio-quinn/UPSTREAM.md)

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

В репозитории есть собственная JSON Schema и дополнительные проверки зависимостей графа. Синтаксис — один JSON-файл без комментариев и повторяющихся имён полей. Относительные пути CLI отсчитываются от рабочего каталога. В библиотеке каталог задаёт `Config::parse_at`. Пустые или пропущенные теги подписываются индексом в соответствующем списке. Имена входов, выходов и DNS проверяются отдельно. Без настроенных выходов используется Direct, без `route.final` — первый выход. [Схема](doc/config.schema.json)

Поле `optimisation` верхнего уровня задаёт приоритеты исполнения независимо от флагов Cargo. По умолчанию используется `"client"`, в том числе в сборке `--features server`. Для профиля высокой пропускной способности укажите `"optimisation": "server"` в JSON.

| Настройка | `client` | `server` |
|---|---:|---:|
| TCP_NODELAY на принятом SOCKS5-сокете | В Linux включён для TCP через Hysteria2 и VLESS Vision, иначе по умолчанию ОС | Включён |
| Ёмкость кольца собственного Wintun | 8 МиБ | 16 МиБ |
| GSO для TCP в собственном Linux TUN `system` | При поддержке ОС | При поддержке ОС |
| GRO для обычных TCP-пакетов в собственном Linux TUN `system` | Выкл. | До 16 пакетов при поддержке ОС |
| Очередь отдачи UDP на поток TUN, малые пакеты | 16 | 32 |
| Таблица TCP в `system` TUN на семейство адресов | 4096 | 16 384 |
| Буфер отдачи TCP через исходящий Vision или Hysteria2 на Windows | 32 КиБ | 8 КиБ |
| Буфер отдачи исходящего Vision на пути Linux splice | 32 КиБ | 8 КиБ |
| Буфер ответа от сайта на входящем Vision, Linux splice | 8 КиБ | 32 КиБ |
| Чтение Vision до переключения на Linux splice | 8 → 16 КиБ при заполнении | 8 → 16 КиБ при заполнении |
| QUIC-подключения на слушатель Hysteria2 | 32 | 128 |
| Слоты входящих подключений / зарегистрированные потоки | 256 / 512 | 2048 / 4096 |
| Записи DNS-кэша при лимите 8 МиБ сериализованных данных | 1024 | 8192 |
| Одновременные пробы URLTest на группу | 8 | 16 |
| Рабочие потоки Tokio в CLI | До двух доступных CPU | По доступным CPU |

Оба профиля включают `TCP_NODELAY` на исходящем сокете VLESS/REALITY. Для входящего Vision при TCP-команде после аутентификации он включается на принятом соединении и соединении к целевому сайту через Direct. [Замеры первого байта и передачи HTTPS](doc/vless-first-byte.md). Для собственного Wintun и собственного Linux TUN со стеком `system` смена профиля требует перезапуска. В остальных случаях новые лимиты допуска применяются к новым подключениям, текущие учитываются до закрытия. Размер таблицы TUN определяется при создании устройства. CLI выбирает число рабочих потоков при запуске и учитывает явное значение `TOKIO_WORKER_THREADS`. При встраивании исполнитель Tokio принадлежит приложению. [Замеры](doc/optimisation-results.md) · [Наблюдения и риски](doc/optimisation-issues.md)

| Подсистема | Работающий объём |
| --- | --- |
| Локальные входы | SOCKS5 CONNECT и UDP ASSOCIATE, HTTP CONNECT и HTTP/1 forward proxy, mixed, пароль по списку пользователей. SOCKS5 outbound поддерживает TCP. |
| Правила | Упорядоченные route/resolve/reject и логические условия, process_name, домен, regex, суффикс, CIDR и IP-наборы GeoIP .srs. Sniff распознаёт DNS, HTTP, TLS и QUIC Initial. [Поведение и поддержанные варианты SRS](doc/routing.md) |
| Выбор выхода | Selector, прерывание соединений по настройке. URLTest для конечных TCP-совместимых выходов делает HTTP(S) HEAD, учитывает интервал, допуск по задержке, простой и DNS каждой пробы. Rust API даёт результаты по выходам. |
| DNS | UDP, TCP, DoT, DoH, системное разрешение адресов, hijack TCP/UDP DNS, постоянный IPv4 FakeIP и обратная подстановка домена. [Точные условия](doc/dns.md) |
| TUN | Проверены Linux TUN и Windows Wintun, автоматические и ручные маршруты, исключения, системный DNS, строгая маршрутизация и очистка. Поддержаны стеки `smoltcp` и `system`. [Сетевая политика](doc/network-policy.md) · [MTU, фрагментация и ICMP](doc/mtu.md) · [Проверки Windows](doc/windows.md) |
| Горячее применение | `apply_controlled` сверяет ожидаемую ревизию и применяет конфиг, Rule/Direct и выбор групп одной операцией. На принадлежащем ядру TUN можно менять MTU и исключения, на Linux также `auto_redirect`. Адреса и стек TUN, другие listeners, идентичность FakeIP-хранилища и уровень логирования требуют перезапуска. В Unix CLI перечитывает файл по SIGHUP. |

`Engine::start_controlled` принимает начальный режим и выбор групп до открытия TUN. `Engine::control` меняет режим и селекторы на действующей ревизии. `Engine::groups` показывает фактический выбор URLTest для TCP и UDP, а `Engine::route_traffic` считает трафик через Direct и прокси за весь запуск. [Жизненный цикл и статистика](doc/architecture.md)

Проверенные поля, протоколы и сценарии перечислены в матрице. Интеграция с приложением, OpenConnect и Zapret2 выделены в отдельные этапы. [Матрица требований](doc/parity.md) · [Исходный документ](doc/native-vpn-core-codex-prompt.md)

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
sudo unshare --net python3 tests/linux_pmtu.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
sudo unshare --net python3 tests/hysteria_recovery.py "$MVPN_CORE_BIN" "$SING_BOX_BIN"
```

Отдельно доступны [отчёт о проверке](doc/verification.md), [измерения loopback](doc/measurements.md), [архитектура и ограничения](doc/architecture.md) и [учёт лицензий](doc/licenses.md).
