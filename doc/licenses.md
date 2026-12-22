# Исходники и зависимости

Собственный код распространяется по [MIT](../LICENSE-MIT) или [Apache-2.0](../LICENSE-APACHE). У адаптированных файлов Shoes остаются исходная лицензия MIT и её уведомления. [Список файлов, изменений и ревизия Shoes](../crates/reality-server/NOTICE.md) · [Текст лицензии Shoes](../crates/reality-server/LICENSE-shoes)

| Компонент | Применение | Происхождение и условия |
| --- | --- | --- |
| xray-transport, xray-proxy, xray-routing, xray-utls | Клиентский REALITY, построение ClientHello и типы транспорта. xray-proxy используется транзитивно через xray-transport | Закреплённая внешняя Git-зависимость, MPL-2.0. Для распространения бинарника получателям предоставляют сведения о способе получения соответствующих исходников покрытых файлов и лицензию. Эти crates тянут также части чужого набора HTTP/QUIC transport. [Ревизия и исходники](https://github.com/aimalygin/xray-rust/tree/3d9adae86f922327db5b12ca03f57125a62eab63) · [MPL 2.0](https://www.mozilla.org/en-US/MPL/2.0/) |
| shaped-rustls, cfal/rustls | Обособленные TLS backend для клиентского и серверного REALITY | Серверный Git commit указан в Cargo.lock; для клиентской path-зависимости зафиксированы upstream commit, checksum и изменения в [UPSTREAM.md](../vendor/shaped-rustls/UPSTREAM.md). Пакеты используют альтернативные лицензии rustls, включая MIT, ISC и Apache-2.0. [Форк сервера](https://github.com/cfal/rustls/tree/f1a23c187330386e9e7f14a21dbae368034dc430) |
| rustls, tokio-rustls, webpki-roots | Проверка сертификатов для Hysteria2, DoH, DoT и HTTPS-проб | Для корневых сертификатов webpki-roots указывает CDLA-Permissive-2.0. Cargo.lock различает обычный rustls и форки. |
| BBR | Измерение доставки, окно, pacing и три профиля | Адаптированные модули apernet/hysteria сохраняют MIT, для алгоритмов QUICHE включено BSD-уведомление. [Исходники, commit и изменения](../crates/hysteria2/src/bbr/NOTICE.md) |
| [htrio-quinn 0.11.19](../vendor/htrio-quinn/UPSTREAM.md) | Передача Hysteria2 в Linux и Windows | Локальная копия с изменениями сегментации, приёма UDP и освобождения ресурсов QUIC. Сохранены [MIT](../vendor/htrio-quinn/LICENSE-MIT) и [Apache-2.0](../vendor/htrio-quinn/LICENSE-APACHE). |
| [htrio-quinn-proto 0.11.26](../vendor/htrio-quinn-proto/UPSTREAM.md) | Передача подтверждений QUIC при встречном трафике | Локальная копия с исправлениями отправки ACK и возврата номеров потоков. Сохранены [MIT](../vendor/htrio-quinn-proto/LICENSE-MIT) и [Apache-2.0](../vendor/htrio-quinn-proto/LICENSE-APACHE). |
| htrio (H3 и Quinn) | HTTP/3, QUIC datagrams, управление скоростью | MIT или MIT OR Apache-2.0 в зависимости от пакета. Собственные обработчики Hysteria2 используют API этих crates. [Версии, commit и состав](hysteria2.md) |
| [hopium-netstack](https://github.com/SirTaiko/Hopium-netstack/blob/76b9643da36bd409b88519ce890d0972d6176d1e/UPSTREAM.md), tun-rs | Обработка IP, TCP, UDP и ICMP, Linux TUN, Windows Wintun API | Отдельный крейт hopium-netstack сохраняет лицензии MIT OR Apache-2.0 и сведения о происхождении файлов. Для tun-rs применяется Apache-2.0. Windows требует отдельного системного драйвера/DLL. Репозиторий не включает DLL. [Условия поставщика Wintun](https://www.wintun.net/) |
| libloading | Получение функций из уже загруженной Wintun DLL на Windows | Версия 0.9.1, ISC. Используется только при включённой возможности `tun`. [Перечень зависимостей](dependencies.tsv) |
| Hickory Proto, rusqlite | DNS wire, SQLite-сопоставления FakeIP | MIT OR Apache-2.0 и MIT. Cargo feature bundled включает SQLite. |
| Tokio, hyper, serde, tracing | Runtime, HTTP, ответы системных утилит Linux, диагностика | Конкретные лицензии и версии перечислены в таблице зависимостей. |
| AWS-LC, ring, SQLite, системные библиотеки | Нативный код внутри процесса | Cargo-пакеты могут включать исходники с отдельными условиями. Их LICENSE, NOTICE и сведения о вложенных компонентах сопровождают соответствующие зависимости. |

[Таблица зависимостей](dependencies.tsv) содержит метаданные всех пакетов графа Cargo.lock, включая dev-зависимости и другие target platforms. Её поля — имя, версия, выражение лицензии из пакета, upstream и адрес закреплённого исходника. Контрольные суммы архивов crates.io и Git commits находятся в [Cargo.lock](../Cargo.lock). Для конкретной сборки состав уточняется командами:

```bash
cargo tree --locked -p hopium-core -e normal,build --target x86_64-unknown-linux-gnu
cargo tree --locked -p hopium-core -e normal,build --target x86_64-pc-windows-gnu
cargo metadata --locked --format-version 1
```

sing-box используется как отдельная программа на тестовом стенде. В поставляемую библиотеку не включены процессы Xray/sing-box, Go runtime, код генератора и protobuf-определения клиентского приложения, а также ресурсы Zapret2 и OpenConnect. При подготовке бинарного дистрибутива ещё потребуется собрать комплект уведомлений для фактически поставляемого набора файлов.
