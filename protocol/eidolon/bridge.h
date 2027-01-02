#ifndef EIDOLON_BRIDGE_H
#define EIDOLON_BRIDGE_H

#include <stdint.h>
#include <stddef.h>

// Макрос для экспорта функций в динамическую библиотеку (.so / .dll)
#if defined(_WIN32)
#define EIDOLON_EXPORT __declspec(dllexport)
#else
#define EIDOLON_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef void* EidolonHandle;

// Колбэк защиты сокета (Android VpnService.protect): получает fd, возвращает 0 при успехе.
// Регистрируется один раз из Go; нативный стек зовёт его на свой сокет до connect,
// иначе сокет ядра уходит обратно в TUN (см. диагностику -102 ERR_CONNECTION_REFUSED).
typedef int (*EidolonProtectFunc)(int fd);
EIDOLON_EXPORT void eidolon_set_protect(EidolonProtectFunc cb);

// Инициализация TCP (TLS 1.3) и UDP (QUIC / HTTP3)
// Функция возвращает управление сразу после инициализации асинхронной помпы данных.
EIDOLON_EXPORT EidolonHandle eidolon_dial_tcp(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd);
EIDOLON_EXPORT EidolonHandle eidolon_dial_quic(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd);
// Фаза 2 перехода на MoQ: дозвон/listen по MoQT (WebTransport-over-H3).
// datagram_fd (Фаза 4) — второй FD к Go под ненадёжный датаграм-lane (0 = выкл).
// network_handle — underlying Android-сеть (Network.getNetworkHandle()); несущий
// QUIC-сокет привязывается к ней в обход VpnService-TUN (0 = kInvalidNetworkHandle).
EIDOLON_EXPORT EidolonHandle eidolon_dial_moqt(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd, uintptr_t datagram_fd, int64_t network_handle);

// Multi-stream (EIDOLON_MULTISTREAM) — per-flow reliable streams внутри ОДНОЙ MoQT-сессии.
// Каждый inner-flow получает свой subgroup на треках "u"/"d" (= отдельный QUIC-стрим,
// без HoL между потоками; см. MULTISTREAM_BUILD_SPEC.md). eidolon_open_stream открывает
// новый subgroup, создаёт socketpair (native держит свой конец, качает его <-> subgroup)
// и ВОЗВРАЩАЕТ Go-конец fd (>=0) или -1 при ошибке. Go оборачивает fd в net.Conn (свой
// per-stream AEAD + заголовок назначения — содержимое прозрачно для нативки). Закрытие
// fd со стороны Go (или eidolon_close_stream) шлёт FIN по subgroup и освобождает канал.
// No-op/-1 для не-MoQT/закрытых сессий. Только MoQT-несущая.
// out_subgroup (может быть NULL): при успехе получает номер subgroup (>=1), которым клиент
// солит reliable-токен (context=CtxMoQTReliable‖BE8(subgroup)); совпадает с серверным sg.
EIDOLON_EXPORT intptr_t eidolon_open_stream(EidolonHandle handle, uint64_t* out_subgroup);
EIDOLON_EXPORT void     eidolon_close_stream(EidolonHandle handle, uintptr_t go_fd);

// Экспорт TLS-ключа (RFC 5705) для нашего внутреннего AEAD
EIDOLON_EXPORT int eidolon_export_key(EidolonHandle handle, uint8_t* out_key, size_t key_len);

// Чтение, запись и закрытие (читаем/пишем напрямую через FD в Go, поэтому read/write тут опциональны)
// Жесткое закрытие сессии и освобождение файловых дескрипторов
EIDOLON_EXPORT int eidolon_read(EidolonHandle handle, uint8_t* buffer, size_t buffer_len);
EIDOLON_EXPORT int eidolon_write(EidolonHandle handle, const uint8_t* buffer, size_t buffer_len);
EIDOLON_EXPORT void eidolon_close(EidolonHandle handle);

// Фаза 3 Этап C — миграция несущего QUIC/MoQT-соединения на другую сеть Android
// (Wi-Fi<->сота) без разрыва туннеля. network_handle — из ConnectivityManager
// (Network.getNetworkHandle()). No-op для не-MoQT сессий.
EIDOLON_EXPORT void eidolon_migrate(EidolonHandle handle, int64_t network_handle);

// Фаза 5 WP-4 — энергетический режим несущей (keep-alive heartbeat + wake-resync).
// state: 0=active (foreground), 1=background, 2=doze. Android зовёт из колбэков
// жизненного цикла приложения и Doze. No-op для не-MoQT/закрытых сессий.
EIDOLON_EXPORT void eidolon_set_power_state(EidolonHandle handle, int state);

// Фаза 4 FC-3 — телеметрия несущего QUIC-соединения для receiver-driven flow
// control (адаптив FEC в пределах свободной ёмкости). Мгновенный снимок
// congestion-контроллера несущей MoQT-сессии. eidolon_get_stats возвращает 0
// при успехе (out заполнен), -1 если сессия не MoQT / не готова / закрыта.
typedef struct {
    uint64_t bandwidth_bps;   // BandwidthEstimate несущей, байт/с
    uint64_t cwnd_bytes;      // congestion window, байт
    uint64_t inflight_bytes;  // bytes in flight
    uint64_t smoothed_rtt_us; // сглаженный RTT, микросекунды
    uint64_t packets_lost;    // накопительно потеряно пакетов
    uint64_t ecn_ce;          // накопительно получено ECN-CE марок несущей
    uint64_t max_datagram;    // DPLPMTUD: макс. payload WT-датаграммы (без фрагментации)
} EidolonStats;

EIDOLON_EXPORT int eidolon_get_stats(EidolonHandle handle, EidolonStats* out);

EIDOLON_EXPORT EidolonHandle eidolon_listen_quic(const char* host, uint16_t port, const uint8_t* secret, size_t secret_len, uintptr_t go_callback_port);
EIDOLON_EXPORT EidolonHandle eidolon_listen_moqt(const char* host, uint16_t port, const uint8_t* secret, size_t secret_len, uintptr_t go_callback_port, uintptr_t datagram_cb_port);

// Фаза 6 — сервис-прикрытие (Вариант 3). Включает публичный (не токен-гейтный)
// MoQ-трек прикрытия в том же inline-ядре: сервер анонсирует подписчикам namespace
// (ns=="" => генерим правдоподобный per-session) + трек track, а при РЕАЛЬНОЙ подписке
// коннектит cover_cb_port к Go (loopback TCP), откуда получает кадры контента
// [len:2 BE][payload] и публикует их datagram-объектами. Контент-источник живёт только
// пока есть подписка (on-demand). Вызывать ДО eidolon_listen_moqt. Не вызван — выкл.
EIDOLON_EXPORT void eidolon_cover_configure(uint16_t cover_cb_port, const char* ns, const char* track);

// Weaver W1 #4 — JA4 enforcement (native-first, both lanes). allow — массив JA4-строк
// (санкционированные стеки); n==0 => выключено (всех пускаем). Копируется внутрь нативки,
// Go-буфер после вызова свободен. Вызывать ДО eidolon_listen_quic/moqt (как cover_configure).
EIDOLON_EXPORT void eidolon_ja4_configure(const char* const* allow, size_t n);
EIDOLON_EXPORT void eidolon_sni_configure(const char* const* allow, size_t n);

// Считает JA4 сырого ClientHello через BoringSSL (авторитетный парсер). hello начинается с
// legacy_version (record+handshake заголовки уже сняты), как требует SSL_parse_client_hello.
// transport — 't' (TLS/TCP) или 'q' (QUIC). Пишет NUL-терминированную строку в out
// (<= out_len), возвращает её длину (без NUL) или <0 при ошибке разбора. Это путь TCP-линии:
// Go-терминатор делегирует вычисление вниз, чтобы обе линии использовали один парсер.
EIDOLON_EXPORT int eidolon_ja4_compute(const uint8_t* hello, size_t hello_len,
                                       char transport, char* out, size_t out_len);

// P5.4 — директория для персистентного session-cache (тикеты TLS1.3-резумпции переживают
// перезапуск процесса). Зовётся из Go ОДИН РАЗ ДО первого дозвона; путь — app-private.
// Пустой/NULL => без персистентности. С диска поднимается ТОЛЬКО 1-RTT (0-RTT запрещён:
// anti-replay-кэш гибнет с процессом).
EIDOLON_EXPORT void eidolon_set_resumption_cache_dir(const char* dir);

EIDOLON_EXPORT void eidolon_init();

#ifdef __cplusplus
}
#endif

#endif // EIDOLON_BRIDGE_H