#!/bin/sh
set -e

export TMPDIR="$PWD/tmp"
rm -rf "$TMPDIR"
mkdir -p "$TMPDIR"

# Profiling build (Phase 0b): PROFILE=1 produces a symbolized libeidolon.so with
# frame pointers so `perf record --call-graph fp` can rank the QUIC-thread hot path,
# WITHOUT changing optimization (is_debug stays false, DCHECKs stay off). The default
# build is unchanged: stripped (symbol_level=0), no extra flags. Profiling .so is for
# measurement only -- do not ship it.
if [ "$PROFILE" = "1" ]; then
  EID_SYMLEVEL=1
  EID_PROFILE_FLAGS="enable_frame_pointers=true"
  echo "=> PROFILE=1: symbolized libeidolon.so (symbol_level=1 + frame pointers)"
else
  EID_SYMLEVEL=0
  EID_PROFILE_FLAGS=""
fi

out=out/Release
flags="
  is_official_build=false
  chrome_pgo_phase=0
  exclude_unwind_tables=true
  enable_resource_allowlist_generation=false
  symbol_level=${EID_SYMLEVEL}
  ${EID_PROFILE_FLAGS}"

. ./get-sysroot.sh

case "$host_os" in
  linux|mac)
    if which ccache >/dev/null 2>&1; then
      export CCACHE_SLOPPINESS=time_macros
      export CCACHE_BASEDIR="$PWD"
      export CCACHE_CPP2=yes
      CCACHE=ccache
    fi
  ;;
  win)
    if [ -f "$HOME"/.cargo/bin/sccache* ]; then
      export PATH="$PATH:$HOME/.cargo/bin"
      CCACHE=sccache
    fi
  ;;
esac
if [ "$CCACHE" ]; then
  flags="$flags
    cc_wrapper=\"$CCACHE\""
fi

flags="$flags"'
  is_clang=true
  fatal_linker_warnings=false
  treat_warnings_as_errors=false
  is_perfetto_embedder=true
  enable_websockets=false
  use_kerberos=false
  enable_mdns=false
  enable_reporting=false
  include_transport_security_state_preload_list=false
  enable_device_bound_sessions=false
  enable_disk_cache_sql_backend=false
  enable_backup_ref_ptr_support=false
  enable_dangling_raw_ptr_checks=false
  use_clang_modules=false
  is_component_build=false
'

IS_ANDROID=false
case "$EXTRA_FLAGS" in
  *target_os=\"android\"*) IS_ANDROID=true ;;
esac
if [ "$target_os" = "android" ]; then IS_ANDROID=true; fi

echo "target_os = $target_os"
echo "is android = $IS_ANDROID"

if [ "$IS_ANDROID" = "true" ]; then
  echo "=> Configuring for Android (Cronet mode)"
  flags="$flags"'
    is_cronet_build=true
    use_platform_icu_alternatives=true
    is_desktop_android=true
    use_nss_certs=false
    default_min_sdk_version=27
    is_official_build=true
    optimize_for_size=true
    disable_fieldtrial_testing_config=true'

  if echo "$EXTRA_FLAGS" | grep -q 'target_cpu="x64"\|target_cpu="arm64"'; then
    flags="$flags"'
    is_high_end_android=true'
  fi
else
  echo "=> Configuring for Desktop (Native mode)"
  # Release with DCHECKs OFF, non-official. Three desktop-only overrides:
  #  - is_debug=false: the base is_official_build=false makes is_debug default to
  #    true (BUILDCONFIG.gn: is_debug = !is_official_build) -> a DEBUG, component,
  #    unoptimized build. Force release.
  #  - dcheck_always_on=false: dcheck_always_on.gni sets it true for ANY
  #    non-official build (build_with_chromium && !is_official_build), so release
  #    alone still kept DCHECKs ON and quic_ping_manager.h !alarm_.IsSet() aborted
  #    the MoQT dial. Turn them off explicitly, WITHOUT is_official_build=true
  #    (official reconfigures the whole-tree GN graph into a config we don't want).
  #  - enable_mdns=true: the base flags set enable_mdns=false, but in chromium 159
  #    `gn gen` evaluates //chrome/tools/service_discovery_sniffer (now pulled into
  #    gn_all), and //chrome/browser/local_discovery/BUILD.gn hard-asserts
  #    enable_service_discovery (= enable_mdns, chrome/common/features.gni). We only
  #    `ninja eidolon`, so NO chrome code is built, but gen must evaluate the graph
  #    consistently -> re-enable mdns here. Desktop only; the Android/cronet graph
  #    doesn't include that sniffer, so it keeps enable_mdns=false.
  # Net: optimized, DCHECKs off (fixes the #1b crash), is_component_build=false
  # (static self-contained libeidolon.so). testonly QUIC/MoQT server deps still
  # link (GN dep-gate, orthogonal to debug/release).
  flags="$flags"'
    is_cronet_build=false
    is_debug=false
    dcheck_always_on=false
    enable_mdns=true
    use_platform_icu_alternatives=false'
fi

if [ "$WITH_SYSROOT" ]; then
  flags="$flags
    use_sysroot=true
    target_sysroot=\"//$WITH_SYSROOT\""
else
  flags="$flags
    use_sysroot=false"
fi

if [ "$host_os" = "mac" ]; then
  flags="$flags"'
    use_system_xcode=true
    mac_allow_system_xcode_for_official_builds_for_testing=true
    enable_dsyms=false'
fi

if [ "$target_os" = "linux" -a "$target_cpu" = "x64" ]; then
  flags="$flags"'
    use_cfi_icall=false'
fi

mkdir -p build/config
echo "" >> build/config/gclient_args.gni
echo 'checkout_android = true' >> build/config/gclient_args.gni
echo 'checkout_android_native_support = true' >> build/config/gclient_args.gni

echo "Applying Eidolon Patches..."
python3 patch_chromium_v152.py || true

if [ "$host_os" = mac ]; then
  sed -i '' -E '/DarwinFoundation[1-3]\.modulemap/d' build/modules/BUILD.gn || true
fi

mkdir -p tools/metrics
if [ ! -f tools/metrics/BUILD.gn ]; then
  echo 'group("histograms_xml") {}' > tools/metrics/BUILD.gn
else
  echo 'group("histograms_xml") {}' >> tools/metrics/BUILD.gn
fi

# 1. Подготавливаем исходники C++ (возвращаем рабочий вариант)
mkdir -p net/eidolon
cp eidolon_bridge.cc net/eidolon/
cp eidolon_bridge.h net/eidolon/

# === 2. СОЗДАЕМ ФАЙЛ ЭКСПОРТА (VERSION SCRIPT) ===
cat << 'EOF' > net/eidolon/eidolon.map
{
  global:
    eidolon_*;
    JNI_OnLoad;
    Java_*;
  local:
    *;
};
EOF
# =================================================

# === Шим operator<< для moqt-типов с AbslStringify (ConnectionQualityLevel,
#     FullTrackName, TrackNamespace, Location). Платформа quiche в Chromium гонит
#     QUICHE_(D)LOG через std::ostream, которому нужен operator<<, а эти типы
#     определяют только AbslStringify → под Chromium moqt не компилировался.
#     Форс-инклюдим этот хедер в компиляцию moqt (см. cflags -include в
#     source_set("moqt"), добавляется patch_chromium_v152.py). ===
cat << 'EOF' > net/eidolon/moqt_ostream_shims.h
#ifndef EIDOLON_MOQT_OSTREAM_SHIMS_H_
#define EIDOLON_MOQT_OSTREAM_SHIMS_H_
// На Windows компилятор — clang-cl (MSVC-драйвер): POSIX-тип ssize_t там не
// определён, а апстрим moqt (moqt_names.cc и соседи) им пользуется. Форс-инклюд
// этого шима идёт ПЕРЕД телом TU, поэтому объявляем ssize_t здесь, до любых
// других include'ов. SSIZE_T из <BaseTsd.h> — знаковый, размером с указатель
// (__int64 на x64/arm64, long на win32): ровно семантика POSIX ssize_t.
#if defined(_WIN32) && !defined(_SSIZE_T_DEFINED)
#include <BaseTsd.h>
typedef SSIZE_T ssize_t;
#define _SSIZE_T_DEFINED
#endif
#include <ostream>
#include "absl/strings/str_cat.h"
#include "quiche/quic/moqt/moqt_bitrate_adjuster.h"
#include "quiche/quic/moqt/moqt_names.h"
#include "quiche/quic/moqt/moqt_types.h"
namespace moqt {
inline std::ostream& operator<<(std::ostream& os, ConnectionQualityLevel v) {
  return os << absl::StrCat(v);
}
inline std::ostream& operator<<(std::ostream& os, const FullTrackName& v) {
  return os << absl::StrCat(v);
}
inline std::ostream& operator<<(std::ostream& os, const TrackNamespace& v) {
  return os << absl::StrCat(v);
}
inline std::ostream& operator<<(std::ostream& os, const Location& v) {
  return os << absl::StrCat(v);
}
}  // namespace moqt
#endif  // EIDOLON_MOQT_OSTREAM_SHIMS_H_
EOF

# 3. Подготавливаем CGO-мост, который требует bridge.h
cp ../protocol/eidolon/bridge.h net/eidolon/

cat << 'EOF' > net/eidolon/BUILD.gn
shared_library("libeidolon") {
  testonly = true
  sources = [ "eidolon_bridge.cc" ]

  # === ПРАВИЛЬНАЯ НАСТРОЙКА ЛИНКЕРА ДЛЯ МИНИМАЛЬНОГО РАЗМЕРА ===
  if (is_android) {
    # Отключаем стандартный JNI-фильтр Chromium
    configs -= [ "//build/config/android:hide_all_but_jni_onload" ]
    # Включаем наш фильтр: оставляем только функции eidolon_*
    ldflags = [ "-Wl,--version-script=" + rebase_path("eidolon.map", root_build_dir) ]
  }
  # =============================================================

  deps = [
    "//net:net",
    "//base:base",
    "//url:url",
    "//crypto:crypto",
    "//third_party/boringssl:boringssl",
    "//components/version_info",
    "//net/third_party/quiche:quiche_tool_support",
    "//net/third_party/quiche:quic_server_core",
    "//net/third_party/quiche:moqt"
  ]

  if (is_linux || is_chromeos) {
    deps += [ "//net/third_party/quiche:epoll_tool_support" ]
  }
}
EOF

echo 'group("eidolon") {' >> BUILD.gn
echo '  testonly = true' >> BUILD.gn
echo '  deps = [ "//net/eidolon:libeidolon" ]' >> BUILD.gn
echo '}' >> BUILD.gn

rm -rf "./$out"
mkdir -p out

export DEPOT_TOOLS_WIN_TOOLCHAIN=0

if [ "$host_os" = "win" ]; then
  if [ ! -f buildtools/win-format/clang-format.exe ]; then
    mkdir -p buildtools/win-format
    if [ -f third_party/llvm-build/Release+Asserts/bin/clang-format.exe ]; then
      cp third_party/llvm-build/Release+Asserts/bin/clang-format.exe buildtools/win-format/clang-format.exe || true
    else
      curl -sL "https://github.com/angular/clang-format/raw/master/bin/win32/clang-format.exe" -o buildtools/win-format/clang-format.exe
    fi
  fi
fi

echo "Patching Chromium's bundled Python to use system Python..."
rm -rf third_party/cpython3/host/bin/python3* third_party/cpython3/host/bin/python.exe*
mkdir -p third_party/cpython3/host/bin

if [ "$host_os" = "win" ]; then
  SYS_PYTHON=$(which python3 2>/dev/null || which python)
  cp "$SYS_PYTHON" third_party/cpython3/host/bin/python3.exe
else
  ln -sf "$(which python3)" third_party/cpython3/host/bin/python3
fi

if [ "$host_os" = "win" ]; then
  echo "Hotfixing broken Windows SDK..."
  python3 -c "
import os
files = ['build/toolchain/win/setup_toolchain.py', 'build/vs_toolchain.py']
sdk_path = r'C:\Program Files (x86)\Windows Kits\10\include'

valid_sdks = [d for d in os.listdir(sdk_path) if os.path.exists(os.path.join(sdk_path, d, 'um', 'windows.h'))]
best_sdk = sorted(valid_sdks, key=lambda x: int(x.split('.')[2]))[-1] if valid_sdks else '10.0.26100.0'

print(f'Selected valid Windows SDK: {best_sdk}')

for filepath in files:
    if os.path.exists(filepath):
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        content = content.replace('10.0.28000.0', best_sdk)
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(content)
"
  echo "Patching missing NTDDI macro..."
  sed -i '/NTDDI_VERSION/d' build/config/win/BUILD.gn || true

  echo "Removing hardcoded Windows SDK version error in C++ sources..."
  find base/win -type f -name "*.cc" -exec sed -i 's/#error Windows 10.0.28000.0 SDK or higher required./\/\/ bypassed/g' {} + || true
  find base/win -type f -name "*.h" -exec sed -i 's/#error Windows 10.0.28000.0 SDK or higher required./\/\/ bypassed/g' {} + || true
fi

# 2. НАДЕЖНОЕ РЕШЕНИЕ ДЛЯ ANDROID: Генерация валидных библиотек-пустышек -latomic
if [ "$IS_ANDROID" = "true" ]; then
  echo "Fixing Android -latomic by generating dummy libraries..."
  echo "void __dummy_atomic() {}" > dummy.c
  CLANG_BIN="third_party/llvm-build/Release+Asserts/bin/clang"
  AR_BIN="third_party/llvm-build/Release+Asserts/bin/llvm-ar"

  for target in arm-linux-androideabi aarch64-linux-android i686-linux-android x86_64-linux-android; do
    $CLANG_BIN -target ${target}27 -c dummy.c -o dummy_${target}.o || true
    $AR_BIN rcs libatomic_${target}.a dummy_${target}.o || true

    # Инъекция прямо в кэшированный sysroot
    TARGET_DIR="third_party/android_toolchain/ndk/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/$target"
    if [ -d "$TARGET_DIR" ]; then
      mkdir -p "$TARGET_DIR/27"
      cp libatomic_${target}.a "$TARGET_DIR/27/libatomic.a" || true
      cp libatomic_${target}.a "$TARGET_DIR/libatomic.a" || true
    fi
  done
  rm -f dummy.c dummy_*.o libatomic_*.a
fi

echo "Removing obsolete -latomic dependency globally..."
find build/config -type f -name "*.gn" -exec sed -i 's/"atomic"/"c"/g' {} + || true
find build/config -type f -name "*.gni" -exec sed -i 's/"atomic"/"c"/g' {} + || true

# === Фикс линковки под Android: lld ищет compiler-rt builtins по триплету
# с номером API (например aarch64-unknown-linux-android27/libclang_rt.builtins.a)
# внутри resource-каталога встроенного clang, но встроенный clang Chromium
# НЕ поставляет Android-билтины вообще (только *-linux-gnu / *-fuchsia / cros).
# Источник берём из android_toolchain (урезанный NDK, синкается gclient'ом):
# ищем архив по всему дереву find'ом, т.к. точная раскладка CIPD-пакета
# меняется между версиями. Найденный архив раскладываем в resource-каталог
# встроенного clang по ожидаемому пути для каждой арки и уровня API. ===
if [ "$IS_ANDROID" = "true" ]; then
  echo "Staging compiler-rt builtins for Android lld..."
  # Диагностика (печатается ДО GN/ninja, ~секунды): показывает, какие архивы
  # compiler-rt вообще есть в дереве и где. Если список пустой — значит ни
  # встроенный clang, ни android_toolchain билтины не поставляют, и нужен
  # другой путь (дотянуть android-рантаймы в clang-пакет). Если непустой —
  # ниже find подхватит источник и разложит его.
  echo "  [diag] compiler-rt builtins present in tree:"
  find third_party/llvm-build third_party/android_toolchain \
    -type f -name 'libclang_rt.builtins*' 2>/dev/null | head -60 \
    | sed 's/^/    /' || true
  echo "  [diag] end of list"
  for CLANG_LIB in third_party/llvm-build/Release+Asserts/lib/clang/*/lib; do
    [ -d "$CLANG_LIB" ] || continue
    for pair in \
      "i686-unknown-linux-android:i686" \
      "x86_64-unknown-linux-android:x86_64" \
      "aarch64-unknown-linux-android:aarch64" \
      "arm-unknown-linux-android:arm"; do
      triple="${pair%%:*}"; arch="${pair##*:}"
      src=""
      # 1. Уже лежит в resource-каталоге встроенного clang (per-target, без API)?
      if [ -f "$CLANG_LIB/$triple/libclang_rt.builtins.a" ]; then
        src="$CLANG_LIB/$triple/libclang_rt.builtins.a"
      # 2. Legacy-раскладка linux/ с суффиксом арки.
      elif [ -f "$CLANG_LIB/linux/libclang_rt.builtins-$arch-android.a" ]; then
        src="$CLANG_LIB/linux/libclang_rt.builtins-$arch-android.a"
      else
        # 3. Ищем по всему дереву: сначала суффиксная linux/-раскладка
        # (libclang_rt.builtins-<arch>-android.a), затем per-target каталог
        # вида <arch>...-linux-android*/libclang_rt.builtins.a. Берём первый.
        src=$(find third_party/android_toolchain third_party/llvm-build \
                -type f -name "libclang_rt.builtins-$arch-android.a" 2>/dev/null \
                | head -1 || true)
        if [ -z "$src" ]; then
          src=$(find third_party/android_toolchain third_party/llvm-build \
                  -type f -path "*${arch}*-linux-android*/libclang_rt.builtins.a" \
                  2>/dev/null | head -1 || true)
        fi
      fi
      [ -n "$src" ] && [ -f "$src" ] || { echo "  WARN: no builtins for $arch"; continue; }
      echo "  $arch <- $src"
      # Кладём и в каталог без номера API (на случай, если драйвер ищет так),
      # и во все уровни API, которые toolchain может подставить в триплет.
      mkdir -p "$CLANG_LIB/${triple}"
      cp -f "$src" "$CLANG_LIB/${triple}/libclang_rt.builtins.a" || true
      for api in 19 21 23 24 26 27 28 29 30 31 33 34; do
        mkdir -p "$CLANG_LIB/${triple}${api}"
        cp -f "$src" "$CLANG_LIB/${triple}${api}/libclang_rt.builtins.a" || true
      done
    done
  done
fi

echo "Running GN..."
./gn/out/gn gen "$out" --args="$flags $EXTRA_FLAGS"

if [ "$host_os" = linux ]; then
  clang_x64_targets=$(grep -o ' | .*' $out/toolchain.ninja | grep -o ' clang_x64/[^ ]*' | sort -u || true)
  if [ "$clang_x64_targets" ]; then
    CCACHE_DIR=$PWD/.host_tool_cache ninja -C "$out" $clang_x64_targets
  fi
fi

echo "Mocking missing test dependencies for GN/Ninja..."
mkdir -p third_party/test_fonts/test_fonts
touch third_party/test_fonts/test_fonts/Ahem.ttf

echo "Building libeidolon..."
if ! ninja -C "$out" eidolon; then
  exit 1
fi

if [ "$PROFILE" = "1" ]; then
  echo "PROFILE=1: skipping strip — keeping symbols for perf/profiling (measurement-only .so)."
else
  echo "Stripping binaries..."
  STRIP_TOOL="third_party/llvm-build/Release+Asserts/bin/llvm-strip"
  if [ "$host_os" = "win" ]; then
    STRIP_TOOL="${STRIP_TOOL}.exe"
  fi

  if [ -x "$STRIP_TOOL" ]; then
    echo "Using llvm-strip..."
    if [ "$host_os" = "win" ]; then
      "$STRIP_TOOL" --strip-unneeded "$out"/*eidolon*.dll 2>/dev/null || true
    elif [ "$host_os" = "mac" ]; then
      "$STRIP_TOOL" -x "$out"/libeidolon.dylib "$out"/libeidolon.so 2>/dev/null || true
    else
      "$STRIP_TOOL" --strip-unneeded "$out"/libeidolon.so 2>/dev/null || true
    fi
  else
    echo "llvm-strip not found, skipping."
  fi
fi
if [ "$IS_ANDROID" = "true" ]; then
  echo "Building clean Android Java libraries (skipping tests)..."

  # Запускаем только non-test цель, чтобы отсечь netty и прочие тестовые зависимости
  if ninja -C "$out" components/cronet/android:cronet_non_test_package; then
    echo "Extracting and merging release Java classes..."
    mkdir -p "$out/java_extracted"

    # Извлекаем классы из сгенерированных релизных JAR-файлов
    unzip -q -o "$out/cronet/cronet_impl_native_java.jar" -d "$out/java_extracted/" || true
    unzip -q -o "$out/cronet/cronet_impl_common_java.jar" -d "$out/java_extracted/" || true
    unzip -q -o "$out/cronet/cronet_shared_java.jar" -d "$out/java_extracted/" || true
    unzip -q -o "$out/cronet/cronet_api.jar" -d "$out/java_extracted/" || true

    # Удаляем метаданные, чтобы избежать конфликта подписей
    rm -rf "$out/java_extracted/META-INF"

    # === ДОБАВИТЬ ЭТОТ БЛОК ===
    echo "Downgrading Java bytecode to v61 (Java 17) for R8 compatibility..."
    python3 -c "
import os
for root, _, files in os.walk('$out/java_extracted'):
    for file in files:
        if file.endswith('.class'):
            filepath = os.path.join(root, file)
            with open(filepath, 'r+b') as f:
                f.seek(6) # Смещение до Major Version в .class файле
                major_version = int.from_bytes(f.read(2), byteorder='big')
                if major_version > 61:
                    f.seek(6)
                    f.write(b'\x00\x3D') # Принудительно ставим 61 (Java 17)
"
    # ==========================

    # Собираем единый chromium_base.jar
    cd "$out/java_extracted"
    jar cvf ../chromium_base.jar .
    cd ../..
    echo "Generated $out/chromium_base.jar. This file must be added to your Android app's libs/ folder!"
  else
    echo "Failed to build cronet_non_test_package."
    exit 1
  fi
fi
