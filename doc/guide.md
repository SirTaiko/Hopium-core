# Как встроить Hopium-core

Hopium-core поставляется как Rust-крейт. Приложение создаёт параметры сети, запускает движок в своём Tokio и управляет его остановкой. Команды, загрузка JSON, объединение файлов, локальный gRPC и сигналы процесса находятся в [Hopium-CLI](https://github.com/SirTaiko/Hopium-CLI). Для старых файлов см. [руководство CLI](../../Hopium-CLI/doc/guide.md).

## Подключение

В примере каталоги приложения и `Hopium-core` лежат рядом. Cargo загружает [`hopium-netstack`](https://github.com/SirTaiko/Hopium-netstack/tree/f783ede618ecac44b5bf41fb6e1536ececc32432) с GitHub по точной ревизии из [Cargo.toml](../Cargo.toml). Отдельно клонировать стек не требуется. В сборку стек входит при включении `tun`, в том числе через `client`. Укажите зависимость приложения, затем добавьте три подмены в **корневой манифест рабочего пространства приложения**. Cargo берёт `[patch.crates-io]` из корня сборки. Так транспорт получит те же версии [Quinn](../vendor/htrio-quinn/UPSTREAM.md) и [TLS](../vendor/shaped-rustls/UPSTREAM.md), что и само ядро.

```toml
[dependencies]
hopium-core = { path = "../Hopium-core" }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }

[patch.crates-io]
htrio-quinn = { path = "../Hopium-core/vendor/htrio-quinn" }
htrio-quinn-proto = { path = "../Hopium-core/vendor/htrio-quinn-proto" }
shaped-rustls = { path = "../Hopium-core/vendor/shaped-rustls" }
```

Проект закрепляет версию Rust в [rust-toolchain.toml](../rust-toolchain.toml). Для нативных зависимостей нужны C/C++ и CMake.

Для Hopium-CLI с тремя локальными подменами в корневом манифесте достаточно выполнить `cargo build --release --locked` из каталога CLI. Проверить обе связи с протоколом можно командой `python3 tests/check_quinn_proto.py`.

Если в соседнем Hopium-CLI зафиксирован `htrio-quinn-proto` 0.11.26 из реестра, собирайте CLI из каталога Hopium-core следующей командой. Она подключает исправления отправки ACK и возврата номеров потоков, сохраняя файл блокировки CLI. Обычная сборка из каталога такого CLI возьмёт протокол из реестра.

```sh
cargo --config .cargo/cli.toml build --manifest-path ../Hopium-CLI/Cargo.toml --release --locked
```

## Первый запуск

```rust
use hopium_core::{Config, Engine, Inbound};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let settings = Config::builder()
        .inbound("local", Inbound::mixed(([127, 0, 0, 1], 0)));
    let engine = Engine::start(settings.build()?).await?;
    println!("{}", engine.listeners()[0].1);
    let signal = tokio::signal::ctrl_c().await;
    engine.shutdown().await;
    signal?;
    Ok(())
}
```

Готовый [пример](../examples/embed.rs) запускается из каталога ядра командой `cargo run --locked --example embed`. Система выделит свободный порт на loopback. Через него работают SOCKS5 и HTTP. По умолчанию движок подключается к адресату напрямую.

## Параметры и проверка

[ConfigBuilder](../src/options.rs) можно собрать цепочкой вызовов или заполнить через открытые поля. Для каждого входа, выхода и сервера DNS задаётся тег. При пустом теге ядро использует индекс в соответствующем списке. Имена в разных списках могут совпадать.

| Задача | Типы в `hopium_core::options` |
| --- | --- |
| [Слушатели и клиенты](../src/options/transport.rs) | `Inbound`, `Outbound`, `Endpoint`, `Credentials`, `Tun`, `VlessClient`, `Hysteria2Client` |
| [Выбор маршрута](../src/options/routing.rs) | `Routing`, `Rule`, `Traffic`, `Condition`, `Action`, `RuleSet` |
| [Разрешение адресов](../src/options/dns.rs) | `Dns`, `DnsServer`, `Resolver`, `Strategy`, `DnsMatch`, `DnsAction` |
| [Хранение FakeIP](dns.md) | `Cache`, `DnsServer::FakeIp`, `FakeIpMigration` |
| Ручной и автоматический выбор выхода | `Selector`, `UrlTest` |

`build()` проверяет типы транспортов, ссылки, циклы, лимиты и правила. Чтение локальных сертификатов и наборов правил синхронное. Если в приложении эти файлы могут загружаться долго, используйте `tokio::task::spawn_blocking`. У `build_at(dir)` относительные пути отсчитываются от заданного каталога. Ошибка `ConfigError` содержит путь к полю и описание без значения пароля или ключа. Сокеты и устройства открывает `Engine::start`.

## Входы и выходы

В примере ниже адрес и пароль поступают от приложения. Для частного центра сертификации можно задать `client.tls.certificate = Some(Pem::File(path))`. При смене пути к постоянному хранилищу FakeIP перенесите [оба файла хранилища](dns.md#перенос-хранилища-при-обновлении-hopium-core).

```rust
use hopium_core::{Config, ConfigError, Inbound, Outbound};
use hopium_core::options::{Endpoint, Hysteria2Client};

fn client_config(server: Endpoint, password: String) -> Result<Config, ConfigError> {
    let client = Hysteria2Client::new(server, password);
    Config::builder()
        .inbound("app", Inbound::socks(([127, 0, 0, 1], 0)))
        .outbound("remote", Outbound::Hysteria2(client))
        .build()
}
```

Для VLESS передавайте UUID как `[u8; 16]`. Функция `hopium_core::vless::parse_uuid` принимает каноническую строку. Вариант с REALITY использует Vision и XUDP. Подробные проверки клиентской и серверной ролей приведены в [тестах VLESS](../tests/vless_framing.rs) и [тестах Hysteria2](../tests/hysteria_fast_open.rs).

## Изменения во время работы

Сохраните исходные параметры в приложении. Передайте `settings.clone().build()?` в `Engine::start`. После изменения настроек подготовьте следующую ревизию и вызовите `engine.apply_revision(next, Some(revision)).await`. Для защиты от одновременных обновлений используйте номер ревизии, от которой начали правку.

- `Apply::Applied(n)` означает, что действует ревизия `n`.
- `Apply::RestartRequired` оставляет прежнюю ревизию активной. Приложение выбирает время перезапуска.
- `Engine::control` меняет режим и селекторы без пересборки. `apply_controlled` позволяет применить их вместе с ревизией.

[Рабочий пример](../examples/reload.rs) меняет правило на открытом порту. Запустите `cargo run --locked --example reload`. Наблюдайте за состоянием через `subscribe()`, за соединениями через `connections()`, за трафиком через `route_traffic()`. В конце дождитесь `shutdown().await`. Подробнее см. [жизненный цикл](architecture.md).

## Сборка

По умолчанию включены `client` и `server`. При `default-features = false` остаются локальные прокси, Direct, Block, исходящие протоколы, маршрутизация и обычный DNS. `client` добавляет `tun`, `process` и `fakeip`. `server` добавляет `vless-inbound` и `hysteria2-inbound`. Каждую возможность можно включить отдельно.

Профиль исполнения независим от возможностей Cargo. По умолчанию действует `Optimisation::Client`. На сервере задайте `Config::builder().optimisation(Optimisation::Server)`. Приложение само выбирает число рабочих потоков Tokio, обработчики сигналов и подписчика `tracing`.

```sh
cargo build --locked --lib
cargo test --locked --workspace
cargo test --locked -p hopium-core --no-default-features
cargo doc --locked --no-deps -p hopium-core
python3 tests/check_consumer.py
```

Тест внешнего потребителя собирает отдельное приложение из кэша Cargo. Для работы с устройством Linux, подготовленным родительским процессом, есть [пример приёма дескриптора](../examples/inherited_tun.rs). Он принимает номер дескриптора, тег, префикс интерфейса и MTU. Требования к маршрутам и правам описаны в [сетевой политике](network-policy.md).
