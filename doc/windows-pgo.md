# PGO с Linux для Windows GNU

Проверено на клиенте VM105. Программу обучали на отдельных коротких сериях VLESS через Wintun и SOCKS5 и Hysteria2 через Wintun. Все три файла профиля прочитались. В первом объединённом профиле 85 572 функции и 866 041 блок. После изменения запуска Wintun все три обучающие сессии выполнили заново. В новом профиле 85 670 функций и 867 287 блоков. Обычная и оптимизированная программы прошли отдельное [сравнение](reliability-followup.md). Файлы обучающих серий отмечены в [журнале](reliability-windows.csv) признаком `instrument=training`.

Для [финальной проверки с 0.7.6](tachyon-vs-rust-box.md) заново собран полный CLI и повторены три нагрузки. Итоговый профиль содержит 85 677 функций и 867 274 блока. В архиве используется EXE после удаления таблиц символов. С ним проверяется та же версия Wintun, что и при обучении.

В проверенном окружении rustc 1.97.1, LLVM 22.1.6 и цель `x86_64-pc-windows-gnu`. В дистрибутиве этой цели отсутствовала библиотека `profiler_builtins`. Для инструментирования использовали отдельный каталог. Глобальные настройки rustup, Cargo, PATH и переменные среды Windows не менялись.

## Подготовка библиотеки профилирования

Использованы [исходники profiler_builtins в rustc 1.97.1](https://github.com/rust-lang/rust/tree/8bab26f4f68e0e26f0bb7960be334d5b520ea452/library/profiler_builtins) и `compiler-rt` из [официального релиза LLVM 22.1.6](https://github.com/llvm/llvm-project/releases/tag/llvmorg-22.1.6). Проверенная SHA-256 архива `llvm-project-22.1.6.src.tar.xz` равна `6e0b376a1f6d9873e7dfb09ae6e04b9c7024400f01733fa4c29be69d5c138bc2`. После проверки нужны только подкаталоги `compiler-rt/lib/profile` и `compiler-rt/include`. Для другой версии rustc следует подобрать соответствующие исходники и llvm-profdata.

Подготовьте в отдельном каталоге исходники крейта Rust с его `Cargo.toml`, `build.rs` и `src/lib.rs`. При подготовке внутри другого проекта добавьте в копию манифеста пустую секцию `[workspace]`. Скрипт сборки требует `cc = 1.2.0`. Использовались установленный MinGW-w64 и извлечённые без системной установки пакеты Ubuntu `clang-18` и `libclang-common-18-dev`. В примере Clang доступен по имени. Переменная `RUSTC_BOOTSTRAP` ограничена сборкой штатной служебной библиотеки rustc. Для самого rust-box она не нужна.

```bash
(
set -eu
target=x86_64-pc-windows-gnu
export CARGO_TARGET_DIR="$PWD/target"
export RUST_COMPILER_RT_FOR_PROFILER="$PWD/compiler-rt"
export CC_x86_64_pc_windows_gnu="$(command -v clang-18)"
export CFLAGS_x86_64_pc_windows_gnu="--target=x86_64-w64-windows-gnu --sysroot=/usr/x86_64-w64-mingw32"
cargo generate-lockfile
RUSTC_BOOTSTRAP=profiler_builtins cargo build --locked --release --target "$target"
mkdir -p lib
cp "target/$target/release/libprofiler_builtins.rlib" lib/
)
```

Команды подготовки выполняются отдельно от сборки приложения. Для проверки на короткой программе вариант с GCC собрался, однако llvm-profdata отказался читать `profraw` с сообщением `symbol name is empty`. У метки `.lprfn$A` в объектном файле было четыре байта, а в начале блока имён оказались три лишних нуля. В варианте с Clang метка заняла один байт. В пробном файле с Windows обнаружены шесть функций и четыре срабатывания. При ошибке чтения профиля нужно устранить причину до измерений.

## Обучение и сборка CLI

Для сборки из корня rust-box выберите отдельный каталог артефактов. В `runtime` укажите абсолютный путь к подготовленному каталогу `lib`. В имени пути не должно быть пробелов из-за разделения аргументов `RUSTFLAGS`. В `LLVM_PROFDATA` укажите соответствующий rustc инструмент. Сборка приложения не использует экспериментальные возможности Rust.

```bash
target=x86_64-pc-windows-gnu
: "${runtime:?Укажите путь к каталогу lib}"
: "${LLVM_PROFDATA:?Укажите путь к llvm-profdata из поставки rustc}"
export CARGO_TARGET_DIR="$PWD/target/windows-pgo"
work="$CARGO_TARGET_DIR/profiles"
mkdir -p "$work"
RUSTFLAGS="-L$runtime -Cprofile-generate" \
  cargo build --locked --release --target "$target" -p mvpn-core --bin mvpn-core
```

Полученный `$CARGO_TARGET_DIR/$target/release/mvpn-core.exe` предназначен для обучения. Задайте уникальное имя профиля в окружении каждого запуска Windows. Например, в PowerShell подойдёт `$env:LLVM_PROFILE_FILE = "$PWD\train-%p.profraw"`. В случае Wintun рядом с EXE должна быть совместимая DLL. После выполнения нагрузки штатно остановите процесс через Ctrl+C. Файлы `.profraw` перенесите в `$work` на Linux.

```bash
export LD_LIBRARY_PATH="$(rustc --print sysroot)/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
"$LLVM_PROFDATA" merge -o "$work/merged.profdata" "$work"/*.profraw
"$LLVM_PROFDATA" show "$work/merged.profdata"
profile="$work/$(sha256sum < "$work/merged.profdata" | cut -d' ' -f1).profdata"
cp "$work/merged.profdata" "$profile"
RUSTFLAGS="-Cprofile-use=$profile" \
  cargo build --locked --release --target "$target" -p mvpn-core --bin mvpn-core
```

Итоговый файл лежит по тому же пути. Включение SHA-256 в имя профиля заставляет Cargo учесть замену счётчиков при повторной сборке. Для сравнения нужны новые запуски после обучения.
