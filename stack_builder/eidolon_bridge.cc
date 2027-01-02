#include "bridge.h"

#include "build/build_config.h"

#if BUILDFLAG(IS_POSIX)
#include <unistd.h>
#include <fcntl.h>
#include "base/files/file_descriptor_watcher_posix.h"
#include "base/posix/eintr_wrapper.h"
#endif
#if BUILDFLAG(IS_ANDROID)
#include <sched.h>   // sched_setaffinity (C1: pin io-потока на little-ядра)
#include <errno.h>
#include <fstream>   // чтение /sys .../cpu_capacity без зависимости от base/files
#endif
#if BUILDFLAG(IS_WIN)
#include <winsock2.h>
#include <windows.h>
#include <basetsd.h>
#include "base/win/object_watcher.h"
#include "base/memory/raw_ptr.h"
#include "base/no_destructor.h"

typedef SSIZE_T ssize_t;

#endif

// --- ДОБАВЛЕННЫЕ ИНКЛУДЫ ДЛЯ ИНИЦИАЛИЗАЦИИ ---
#include "base/at_exit.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "base/command_line.h"
#include "base/system/sys_info.h"  // [EIDOLON multi-worker] SysInfo::NumberOfProcessors()
#include "base/logging.h"
// EIDOLON_DIAG: полное определение LoggingSettings и констант LoggingDestination
// (LOG_TO_SYSTEM_DEBUG_LOG) в Chromium 155+ вынесено из base/logging.h сюда.
#include "base/logging/logging_settings.h"

#include <vector>
#include <string>
#include <atomic>
#include <cstdlib>  // EIDOLON PERF: std::getenv for the log-level gate

// EIDOLON PERF: per-object/per-packet trace logs are OFF by default to avoid
// hot-path overhead (string formatting + journald I/O on every ~64KB object).
// Re-enable with EIDOLON_LOG_LEVEL=2 (or =trace) or EIDOLON_TRACE=1 (set in
// eidolon_init). One-time setup logs and errors stay unconditional.
namespace { std::atomic<bool> g_eidolon_trace{false}; }

// ===================================================================
// EIDOLON PERF-DIAG build knobs (read ONCE in eidolon_init, before any
// thread/connection starts; defaults reproduce current behavior so the
// baseline is unchanged). Purpose: one build can A/B every throughput
// hypothesis via env, without a rebuild — see EIDOLON_PERF_PREP.md §7.
namespace {
// EIDOLON_CC_TAGS: comma/space separated 4-char quiche connection-option
// tags applied to BOTH client connection_options (what the server's
// download CC is selected from) and the server QuicConfig. Unset =>
// "B2ON,IW50" (current). QuicTag==uint32_t so this is a QuicTagVector.
// Examples: "B2ON,IW50" | "B2ON,B2LO,IW50" | "TBBR,IW50" |
//           "B2ON,BBQ2,BBHI,B2LO,IW50" | "B2ON,BBR5,BSAO,IW50" | "" (Cubic).
    std::vector<uint32_t> g_cc_tags;
// EIDOLON_DIAG_STATS=1: log carrier BBR state (bw/cwnd/inflight/rtt/lost)
// ~every 250 ms on the server download flow + pump cadence counters.
    std::atomic<bool> g_diag_stats{false};
// EIDOLON_NO_FLUSH_PER_OBJECT=1: skip the per-downstream-object GSO Flush
// (tests whether flush-per-256KB throttles send batching). The PumpOnce
// safety Flush is unaffected.
    std::atomic<bool> g_no_flush_per_obj{false};
// Pump-cadence counters (g_quic_thread MoQT PumpOnce). Cumulative; the
// stats logger diffs consecutive samples. iters/sec ~= one-per-object
// would mean the event loop itself serializes the send.
    std::atomic<uint64_t> g_pump_iters{0};
    std::atomic<uint64_t> g_pump_busy_us{0};  // cumulative time inside RunEventLoopOnce

// === Round 3 (download pipeline) — EIDOLON_PERF_PREP.md §9 ===
// The server download feed (cb_port read -> publish) was a serialized one-chunk
// ping-pong between g_io_thread and g_quic_thread: read 256KB, hop to g_quic_thread
// to AddBytes+Flush, hop back to read the next. Only ONE chunk in flight -> publish
// cadence was cross-thread-round-trip bound (~92 obj/s * 256KB ~= 23 MB/s), well under
// the carrier bw-estimate. g_feed_pipeline lets g_io_thread read AHEAD up to N chunks
// (bounded; the existing publisher-window watermark is the second bound). N=1 reproduces
// the old serialized behavior. EIDOLON_FEED_PIPELINE=N.
    std::atomic<int> g_feed_pipeline{4};
// EIDOLON_FD_SNDBUF=bytes: SO_SNDBUF on the client's Go data_fd_ (socketpair). Default
// kernel ~208KB caused EAGAIN stalls when Go drained in bursts; 0 = leave kernel default.
    std::atomic<int> g_fd_sndbuf{4 * 1024 * 1024};
// EIDOLON_COALESCE_FD=0/1: coalesce the client's pending downstream chunks into ONE
// write() to the Go FD (fewer syscalls per GRO-coalesced batch). Default on.
    std::atomic<bool> g_coalesce_fd{true};
// Server feed counters (per build, cumulative; the carrier logger diffs samples).
    std::atomic<uint64_t> g_feed_objs{0};    // downstream objects published
    std::atomic<uint64_t> g_feed_bytes{0};   // downstream bytes published
    std::atomic<uint64_t> g_feed_pauses{0};  // publisher-window watermark pauses
// Client downstream-delivery counters (g_io_thread; single client session typical).
    std::atomic<uint64_t> g_dl_objs{0};      // downstream objects received from carrier
    std::atomic<uint64_t> g_dl_bytes{0};     // bytes written to the Go FD
    std::atomic<uint64_t> g_dl_eagain{0};    // EAGAIN on the Go FD write
    std::atomic<uint64_t> g_dl_writes{0};    // write() syscalls to the Go FD
    std::atomic<uint64_t> g_dl_qdepth_max{0};// max pending_fd_writes_ depth seen
}  // namespace
#define EIDOLON_TRACE_LOG() LOG_IF(INFO, g_eidolon_trace.load(std::memory_order_relaxed))
#include <algorithm>  // JA4: std::sort для sorted cipher/extension-списков
#include <mutex>      // JA4: g_ja4_mu вокруг allow-set

#include "net/socket/tcp_client_socket.h"
#include "net/socket/ssl_client_socket_impl.h"
#include "net/ssl/ssl_config.h"
#include "net/base/address_list.h"
#include "net/base/ip_endpoint.h"
#include "net/base/io_buffer.h"
#include "net/third_party/quiche/src/quiche/common/http/http_header_block.h"
#include "net/spdy/spdy_http_utils.h"
#include "net/http/http_util.h"
#include "net/http/transport_security_state.h"
#include "net/socket/ssl_client_socket.h"
#include "components/version_info/version_info.h"
#include "base/strings/string_number_conversions.h"
#include "third_party/boringssl/src/include/openssl/ssl.h"
#include "third_party/boringssl/src/include/openssl/sha2.h"  // JA4: SHA256() one-shot

#include "base/compiler_specific.h"
#include "base/functional/callback_helpers.h"
#include "base/functional/bind.h"
#include "base/threading/thread.h"
#include "base/task/single_thread_task_runner.h"
#include "base/run_loop.h"
#include "base/synchronization/waitable_event.h"
#include "base/time/time.h"
#include "base/containers/span.h"

#include "net/base/network_handle.h"
#include "net/traffic_annotation/network_traffic_annotation_test_helper.h"
#include "net/quic/quic_context.h"
#include "net/quic/quic_chromium_client_session.h"
#include "net/third_party/quiche/src/quiche/quic/core/crypto/crypto_protocol.h" // quic::kAFF2/kAFIA/kMTUH (A3/M.1)
// P5.4 (0-RTT/resumption): персистентный клиентский session-cache между дозвонами.
// (База quic::SessionCache объявлена в quic_client_session_cache.h + транзитивно в
// quic_crypto_client_config.h; отдельного session_cache.h в дереве нет.)
#include "net/third_party/quiche/src/quiche/quic/core/crypto/quic_client_session_cache.h"
// WP-4/WP-5: публичные ручки несущей (set_keep_alive_ping_timeout/SendPing/
// SetMaxPacketLength) + MTU-таргеты DPLPMTUD.
#include "net/third_party/quiche/src/quiche/quic/core/quic_connection.h"
#include "net/third_party/quiche/src/quiche/quic/core/quic_constants.h"
#include "net/quic/quic_chromium_client_stream.h"
#include "net/quic/quic_session_pool.h"
#include "net/quic/quic_session_attempt.h"
#include "net/quic/quic_endpoint.h"
#include "net/url_request/url_request_context_builder.h"
#include "net/url_request/url_request_context.h"
#include "net/http/http_network_session.h"
#include "net/http/http_transaction_factory.h"
#include "net/base/host_port_pair.h"
#include "net/spdy/multiplexed_session_creation_initiator.h"
#include "net/cert/cert_verifier.h"
#include "net/cert/cert_verify_result.h"
#include "net/base/net_errors.h"
#include "net/proxy_resolution/configured_proxy_resolution_service.h"
#include "base/memory/scoped_refptr.h"
#include "net/cert/x509_certificate.h"
#include "net/proxy_resolution/proxy_config_service_fixed.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"

#include "net/quic/crypto/proof_source_chromium.h"
#include "net/cert/cert_verify_proc.h"
#include <optional>

// --- MoQT / WebTransport (Фаза 1 перехода на MoQ) ---
// Клиент WebTransport-over-H3 из Chromium net (сохраняет наш URLRequestContext с
// EidolonCertVerifier и protect-хуки), отдаёт quic::WebTransportSession* (==
// webtransport::Session*), на который садится quiche MoqtSession.
#include "net/quic/web_transport_client.h"
// Фаза 3 Этап C — Connection Migration: прямой доступ к клиенту WT-over-H3,
// его пакетному reader/writer, сокет-фабрике и path-валидатору QUIC.
#include "net/quic/dedicated_web_transport_http3_client.h"
#include "net/quic/quic_chromium_packet_reader.h"
#include "net/quic/quic_chromium_packet_writer.h"
#include "net/quic/address_utils.h"
#include "net/socket/datagram_client_socket.h"
#include "net/socket/client_socket_factory.h"
#include "net/socket/udp_client_socket.h"
#include "net/socket/socket_descriptor.h"
#include "net/base/address_family.h"
#include <netinet/in.h>
#include <sys/socket.h>
#include "net/http/http_network_session.h"
#include "quiche/quic/core/quic_path_validator.h"
#include "quiche/quic/core/quic_crypto_client_stream.h" // P5.4: IsResumption()/EarlyDataAccepted()
#include "net/quic/quic_chromium_alarm_factory.h"
#include "net/quic/platform/impl/quic_chromium_clock.h"
#include "net/http/http_response_headers.h"
#include "net/base/network_anonymization_key.h"
#include "net/dns/host_resolver.h"
#include "net/dns/mapped_host_resolver.h"
#include "url/gurl.h"
#include "url/origin.h"
#include "quiche/quic/moqt/moqt_session.h"
#include "quiche/quic/moqt/moqt_known_track_publisher.h"
#include "quiche/quic/moqt/moqt_publisher.h"
#include "quiche/quic/moqt/moqt_object.h"
#include "quiche/quic/moqt/moqt_fetch_task.h"
#include "quiche/common/quiche_mem_slice.h"
#include <map>
#include <functional>
// WebTransportHttp3 — конкретный тип webtransport::Session* на H3 (и клиент, и сервер).
// Пропатчен аксессором eidolon_quic_session() -> доступ к QUIC-крипто для ExportKeyingMaterial.
#include "quiche/quic/core/http/web_transport_http3.h"
// Серверная обвязка MoQT (линкуется только на linux; на android код под #if не инстанцируется).
#include "quiche/quic/core/http/web_transport_only_dispatcher.h"
#include "quiche/quic/core/io/quic_server_io_harness.h"
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
#include "quiche/quic/core/batch_writer/quic_gso_batch_writer.h" // A1: GSO send-batch (Linux; .cc втянут патчем в epoll_tool_support)
#endif
#include "quiche/quic/core/io/socket.h"
#include "quiche/quic/core/quic_udp_socket.h"  // [EIDOLON multi-worker] QuicUdpSocketApi (SO_REUSEPORT bind)
#include "quiche/quic/core/io/quic_default_event_loop.h"
#include "quiche/quic/core/quic_default_clock.h"
#include "quiche/quic/core/quic_default_connection_helper.h"
#include "quiche/quic/core/quic_version_manager.h"
#include "quiche/quic/core/deterministic_connection_id_generator.h"
#include "quiche/quic/core/crypto/quic_crypto_server_config.h"
#include "quiche/quic/core/crypto/quic_random.h"
#include "quiche/quic/core/crypto/key_exchange.h"
#include "quiche/quic/moqt/moqt_quic_config.h"
#include "quiche/quic/tools/quic_simple_crypto_server_stream_helper.h"
#include "absl/types/span.h"

// === ЗАЩИТА СЕРВЕРНЫХ ЗАВИСИМОСТЕЙ QUIC ===
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
#include "quiche/quic/tools/quic_simple_server_backend.h"
#include "quiche/quic/tools/quic_memory_cache_backend.h"
#include "quiche/quic/tools/quic_server.h"
#include "quiche/quic/tools/quic_simple_dispatcher.h"
#include "quiche/quic/tools/quic_simple_server_session.h"
#include "quiche/quic/tools/quic_simple_server_stream.h"
#include "base/task/thread_pool.h"
#include "quiche/quic/core/quic_default_connection_helper.h"
#include "quiche/quic/tools/quic_simple_crypto_server_stream_helper.h"
#include "net/cert/cert_verify_proc.h"
#include <optional>
#endif
// ===========================================

static base::AtExitManager* g_exit_manager = nullptr;
static base::Thread* g_io_thread = nullptr;
// Выделенный поток для нативного QUIC-сервера. Нужен, чтобы серверный event loop
// жил на потоке с Chromium SingleThreadTaskRunner (ForwardToGo/ResetQUIC/
// WriteOrBufferBody постят задачи на него), и при этом НЕ блокировался бесконечно
// (HandleEventsForever) — вместо этого прокачиваем event loop самоперепостящейся
// задачей WaitForEvents, так поток успевает исполнять и постленные задачи.
static base::Thread* g_quic_thread = nullptr;

// EIDOLON_DIAG: колбэк protect(fd) из Go (Android VpnService.protect). Без него сокет
// нативного стека уходит обратно в TUN и дозвон падает (-102 ERR_CONNECTION_REFUSED).
static EidolonProtectFunc g_protect_func = nullptr;

// Защищает уже открытый сокет (fd) от захвата VpnService. Безопасно при nullptr-колбэке.
static void EidolonProtectFd(int fd) {
    if (g_protect_func == nullptr || fd < 0) {
        return;
    }
    int rv = g_protect_func(fd);
    if (rv != 0) {
        LOG(ERROR) << "EIDOLON_DIAG: protect(fd) failed rv=" << rv << " fd=" << fd;
    } else {
        LOG(INFO) << "EIDOLON_DIAG: socket protected fd=" << fd;
    }
}

// =========================================================================
// WP-4/WP-5 (Фаза 5): sleep/wake + keep-alive + 0-RTT + MTU/CID на миграции.
// =========================================================================

// P5.1 keep-alive. Таймаут keep-alive-пинга = «молчим столько → шлём PING».
// Пинг НЕ фаерит, пока по соединению идёт трафик (quiche ставит пинг-аларм только
// при пустом in-flight и ShouldKeepConnectionAlive()==true — у нас всегда открыт
// WT/CONNECT-стрим). Поэтому в foreground с данными эти значения ни на что не
// влияют (трафик вытесняет пинг), а работают только в простое/фоне/Doze, держа
// NAT/роутер-маппинг и путь тёплыми в ОБЕ стороны (клиент→PING→сервер→ACK→клиент).
// Все интервалы СТРОГО < idle-timeout несущей (мы ставим idle=120с, см.
// kEidolonCarrierIdleTimeout), с запасом. ВАЖНО: буквальный «active=RTT/2» из плана
// для bulk-туннеля НЕ берём — при RTT 15мс это пинг раз в 7мс на любой микро-паузе,
// радио не уснёт (прямо против цели по батарее). active держим как редкую страховку.
enum EidolonPowerState {
    kEidolonPowerActive = 0,      // экран/приложение активно: трафик сам держит путь
    kEidolonPowerBackground = 1,  // фон: редкий heartbeat
    kEidolonPowerDoze = 2,        // Doze/сон: самый редкий, но < idle
};
static constexpr int kEidolonKeepAliveActiveMs = 15 * 1000;       // foreground-страховка
static constexpr int kEidolonKeepAliveBackgroundMs = 25 * 1000;   // фон
static constexpr int kEidolonKeepAliveDozeMs = 50 * 1000;         // Doze (< 120с idle)

// Несущий idle-timeout: поднимаем с дефолта (~30с) до 120с, чтобы Doze-heartbeat
// (до 50с, плюс возможная пачковка Doze-окон) НЕ ловил timeout. Сервер ставит
// такой же (см. серверный config_), эффективный idle = min(обе стороны).
static constexpr int kEidolonCarrierIdleTimeoutSec = 120;

// M.1: консервативный MTU на свежем пути сразу после миграции (Wi-Fi↔сота) — чтобы
// «толстые» пакеты не черно-дырили на меньшем MTU соты до завершения ре-DPLPMTUD.
static constexpr size_t kEidolonMigrationSafeMtu = 1200;

// P5.4: ОДИН персистентный клиентский session-cache на весь процесс. TLS1.3 тикеты
// резумпции, которые сервер выдаёт по завершении handshake, складываются сюда по
// QuicServerId и переживают ПОЛНЫЙ пере-дозвон (несущая умерла → penalty → re-dial),
// давая resumption (короткий handshake без пере-проверки серта) и, где стек поддержит,
// 0-RTT early-data. Replay-риск 0-RTT закрыт нашим токен-replay-cache (привязка к
// key_share, окно 5с — см. патч key_share binding). shared_ptr: один инстанс общий
// для crypto_config всех WT-клиентов (каждый дозвон строит свой url_context/клиент).
// P5.4+ — директория для ПЕРСИСТЕНТНОГО session-cache (тикеты резумпции, переживающие
// перезапуск процесса, а не только пере-дозвон в пределах одного запуска). Ставится из Go
// (eidolon_set_resumption_cache_dir) ДО первого дозвона в app-private рабочую директорию.
// Пусто → персистентности нет, только in-memory на жизнь процесса (прежнее поведение).
static std::string& EidolonResumptionDirRef() {
    static base::NoDestructor<std::string> dir;
    return *dir;
}

// EidolonPersistentSessionCache — обёртка над quic::QuicClientSessionCache, добавляющая
// ПЕРЕЖИВАНИЕ тикетов TLS1.3-резумпции через перезапуск процесса (:bg рестарт теряет
// in-memory кэш → холодный старт шёл полным handshake). ВАЖНО по безопасности: с диска
// восстанавливаем ТОЛЬКО 1-RTT-резумпцию (короткий handshake без пере-проверки серта), но
// НЕ 0-RTT early-data: anti-replay-кэш 0-RTT (привязка к key_share, окно 5с) живёт в памяти
// и гибнет с процессом, поэтому 0-RTT из персистентного тикета открыл бы окно replay. 0-RTT
// остаётся только для in-process пере-дозвонов (там anti-replay жив — это ветка базы).
// Механика запрета 0-RTT с диска: сохраняем лишь SSL_SESSION, а transport_params/
// application_state НЕ кладём — quiche включает early-data ТОЛЬКО при наличии кэшированных
// transport params (см. QuicResumptionState в quic_crypto_client_config.h), поэтому с диска
// всегда 1-RTT. Тикеты одноразовые (single-use): прочитал → удалил.
// Наследуемся от конкретного QuicClientSessionCache (не от абстрактного SessionCache): база
// уже реализует in-memory хранилище + GetSize/GetMaxSize/UpdateMaxSize/ClearEarlyData/
// OnNewTokenReceived/RemoveExpiredEntries/Clear, а мы переопределяем лишь Insert+Lookup.
class EidolonPersistentSessionCache : public quic::QuicClientSessionCache {
public:
    explicit EidolonPersistentSessionCache(std::string dir) : dir_(std::move(dir)) {}

    void Insert(const quic::QuicServerId& server_id,
                bssl::UniquePtr<SSL_SESSION> session,
                const quic::TransportParameters& params,
                const quic::ApplicationState* application_state) override {
        // Сериализуем ДО передачи в базу (после move session опустеет).
        if (!dir_.empty() && session) {
            PersistSession(server_id, session.get());
        }
        quic::QuicClientSessionCache::Insert(server_id, std::move(session), params,
                                             application_state);
    }

    std::unique_ptr<quic::QuicResumptionState> Lookup(
            const quic::QuicServerId& server_id, quic::QuicWallTime now,
            const SSL_CTX* ctx) override {
        // 1) In-process тикет этого запуска → 0-RTT разрешён (anti-replay-кэш жив).
        if (auto st = quic::QuicClientSessionCache::Lookup(server_id, now, ctx)) {
            return st;
        }
        // 2) Тикет с диска, переживший перезапуск → ТОЛЬКО 1-RTT.
        if (dir_.empty()) return nullptr;
        const std::string path = PathFor(server_id);
        std::string blob;
        if (!ReadFileRaw(path, &blob) || blob.empty()) return nullptr;
        unlink(path.c_str());  // single-use: тикет одноразовый (TLS1.3 anti-replay на сервере)
        bssl::UniquePtr<SSL_SESSION> sess(SSL_SESSION_from_bytes(
                reinterpret_cast<const uint8_t*>(blob.data()), blob.size(), ctx));
        if (!sess) return nullptr;
        // Снимаем early-data с тикета. Сессия от сервера early-data-capable, поэтому с ней
        // BoringSSL входит в 0-RTT → TlsClientHandshaker::OnEnterEarlyData →
        // PrepareZeroRttConfig, который ТРЕБУЕТ cached transport_params. Мы их не храним,
        // поэтому handshake падал ("Unable to parse cached transport parameters", проверено
        // на redroid 2026-11-02). Без early-data идёт чистый 1-RTT resumption, а cached
        // transport_params там не нужны вовсе (их читает лишь 0-RTT-путь). Это ровно наш
        // замысел: с диска ТОЛЬКО 1-RTT (anti-replay 0-RTT живёт в памяти и гибнет с
        // процессом). SSL_SESSION_copy_without_early_data: если early-data уже нет — вернёт
        // тот же объект с ++refcount; владение результатом наше.
        bssl::UniquePtr<SSL_SESSION> sess_1rtt(
                SSL_SESSION_copy_without_early_data(sess.get()));
        if (!sess_1rtt) return nullptr;
        auto state = std::make_unique<quic::QuicResumptionState>();
        state->tls_session = std::move(sess_1rtt);
        // transport_params / application_state ОСТАВЛЯЕМ null: они нужны лишь 0-RTT-пути,
        // который мы только что исключили, сняв early-data с сессии.
        LOG(INFO) << "EIDOLON_DIAG: P5.4 resumption ticket loaded from disk (1-RTT) for "
                  << server_id.host() << ":" << server_id.port();
        return state;
    }

    // ClearEarlyData/OnNewTokenReceived/RemoveExpiredEntries/Clear/GetSize/GetMaxSize/
    // UpdateMaxSize НАСЛЕДУЕМ от QuicClientSessionCache без изменений. Диск на Clear() не
    // чистим: файлы одноразовые (перезатираются на Insert, удаляются на Lookup).

private:
    std::string PathFor(const quic::QuicServerId& server_id) const {
        std::string key = server_id.host() + ":" + std::to_string(server_id.port());
        std::string san;
        san.reserve(key.size());
        for (char c : key) {
            const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                              (c >= '0' && c <= '9') || c == '.' || c == '-';
            san.push_back(safe ? c : '_');
        }
        return dir_ + "/eidolon_rs_" + san + ".bin";
    }

    void PersistSession(const quic::QuicServerId& server_id, const SSL_SESSION* session) {
        uint8_t* out = nullptr;
        size_t out_len = 0;
        if (!SSL_SESSION_to_bytes(session, &out, &out_len) || out_len == 0) {
            if (out) OPENSSL_free(out);
            return;
        }
        // Атомарно: temp + fsync + rename, чтобы прерывание процесса не оставило полу-файл
        // (тот же приём, что в Go-распаковке ассетов). O_CLOEXEC — тикет не утечёт в ffmpeg-cover.
        const std::string path = PathFor(server_id);
        const std::string tmp = path + ".tmp";
        int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (fd >= 0) {
            bool ok = WriteAll(fd, out, out_len);
            if (ok) ok = (fsync(fd) == 0);
            close(fd);
            if (ok && rename(tmp.c_str(), path.c_str()) == 0) {
                // успех
            } else {
                unlink(tmp.c_str());
            }
        }
        OPENSSL_free(out);
    }

    static bool WriteAll(int fd, const uint8_t* p, size_t n) {
        size_t off = 0;
        while (off < n) {
            ssize_t w = write(fd, p + off, n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            off += static_cast<size_t>(w);
        }
        return true;
    }

    static bool ReadFileRaw(const std::string& path, std::string* out) {
        int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return false;
        char buf[4096];
        for (;;) {
            ssize_t r = read(fd, buf, sizeof(buf));
            if (r < 0) {
                if (errno == EINTR) continue;
                close(fd);
                return false;
            }
            if (r == 0) break;
            out->append(buf, static_cast<size_t>(r));
        }
        close(fd);
        return true;
    }

    std::string dir_;
};

static std::shared_ptr<quic::SessionCache>& EidolonSharedSessionCacheRef() {
    static base::NoDestructor<std::shared_ptr<quic::SessionCache>> cache([]() {
        const std::string& dir = EidolonResumptionDirRef();
        if (!dir.empty()) {
            LOG(INFO) << "EIDOLON_DIAG: P5.4 persistent session-cache dir=" << dir;
            return std::shared_ptr<quic::SessionCache>(
                    std::make_shared<EidolonPersistentSessionCache>(dir));
        }
        return std::shared_ptr<quic::SessionCache>(
                std::make_shared<quic::QuicClientSessionCache>());
    }());
    return *cache;
}

// EidolonProtectingSocketFactory — кастомная ClientSocketFactory, защищающая UDP-сокеты
// несущей QUIC/WebTransport от собственного VpnService-TUN тем же механизмом, что и
// TCP-линия: VpnService.protect(fd) через g_protect_func.
//
// Почему не bind-к-NetworkHandle: Chromium умеет привязать QUIC-сокет к underlying-сети
// (CreateWebTransportClient(network_handle)), но на Android это идёт через
// net::android::BindToNetwork -> dlsym("android_setsocknetwork"), который в нашей среде
// (redroid) не резолвится -> ERR_NOT_IMPLEMENTED, и дозвон падает. protect(fd) работает
// везде (им же живёт рабочая TCP-линия).
//
// Создаём UDP-fd сами, защищаем ДО connect и усыновляем в UDPClientSocket (сконструирован
// с kInvalidNetworkHandle, чтобы он сам не пытался bind). TCP/SSL-фабрики делегируем дефолту.
class EidolonProtectingSocketFactory : public net::ClientSocketFactory {
public:
    std::unique_ptr<net::DatagramClientSocket> CreateDatagramClientSocket(
            net::DatagramSocket::BindType bind_type,
            net::handles::NetworkHandle /*target_network*/,  // игнорируем: protect вместо bind
            net::NetLog* net_log, const net::NetLogSource& source) override {
        auto socket = std::make_unique<net::UDPClientSocket>(
                bind_type, net_log, source, net::handles::kInvalidNetworkHandle);
        // TODO(ipv6): серверы eidolon сейчас IPv4; при dual-stack определять семейство по dest.
        net::SocketDescriptor fd = net::CreatePlatformSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd != net::kInvalidSocket) {
            EidolonProtectFd(fd);
            int rv = socket->AdoptOpenedSocket(net::ADDRESS_FAMILY_IPV4, fd);
            if (rv != net::OK) {
                LOG(ERROR) << "EIDOLON_DIAG: UDP AdoptOpenedSocket failed rv=" << rv;
            }
        } else {
            LOG(ERROR) << "EIDOLON_DIAG: CreatePlatformSocket(UDP) failed";
        }
        return socket;
    }
    std::unique_ptr<net::TransportClientSocket> CreateTransportClientSocket(
            const net::AddressList& addresses, net::handles::NetworkHandle target_network,
            std::unique_ptr<net::SocketPerformanceWatcher> watcher,
            net::NetworkQualityEstimator* nqe, net::NetLog* net_log,
            const net::NetLogSource& source) override {
        return net::ClientSocketFactory::GetDefaultFactory()->CreateTransportClientSocket(
                addresses, target_network, std::move(watcher), nqe, net_log, source);
    }
    std::unique_ptr<net::SSLClientSocket> CreateSSLClientSocket(
            net::SSLClientContext* context, std::unique_ptr<net::StreamSocket> stream_socket,
            const net::HostPortPair& host_and_port, const net::SSLConfig& ssl_config) override {
        return net::ClientSocketFactory::GetDefaultFactory()->CreateSSLClientSocket(
                context, std::move(stream_socket), host_and_port, ssl_config);
    }
};

class EidolonCertVerifier : public net::CertVerifier {
public:
    explicit EidolonCertVerifier(std::unique_ptr<net::CertVerifier> default_verifier)
            : default_verifier_(std::move(default_verifier)) {}

    int Verify(const RequestParams& params,
               net::CertVerifyResult* verify_result,
               net::CompletionOnceCallback callback,
               std::unique_ptr<Request>* out_req,
               const net::NetLogWithSource& net_log) override {

        // Создаем обертку для коллбэка на случай, если проверка уйдет в фон (асинхронно)
        auto wrapped_callback = base::BindOnce(
                [](net::CertVerifyResult* result_ptr,
                   scoped_refptr<net::X509Certificate> cert,
                   net::CompletionOnceCallback original_callback,
                   int rv) {
                    // Если дефолтная проверка упала (например, это REALITY), применяем "наш код"
                    if (rv != net::OK) {
                        result_ptr->verified_cert = cert;
                        result_ptr->is_issued_by_known_root = true;
                        result_ptr->cert_status = 0; // Сбрасываем ошибки
                        rv = net::OK;
                    }
                    std::move(original_callback).Run(rv);
                },
                verify_result, params.certificate(), std::move(callback));

        // 1. Вызываем стандартную проверку Chromium ("проверяет сертификат как обычно")
        int rv = default_verifier_->Verify(
                params, verify_result, std::move(wrapped_callback), out_req, net_log);

        // 2. Если результат вернулся моментально и это ошибка — перехватываем
        if (rv != net::OK && rv != net::ERR_IO_PENDING) {
            verify_result->verified_cert = params.certificate();
            verify_result->is_issued_by_known_root = true;
            verify_result->cert_status = 0;
            return net::OK;
        }

        // 3. Если всё ОК (валидный сертификат), возвращаем как есть
        return rv;
    }

    void Verify2QwacBinding(
            const std::string& binding,
            const std::string& hostname,
            const scoped_refptr<net::X509Certificate>& tls_cert,
            base::OnceCallback<void(const scoped_refptr<net::X509Certificate>&)> callback,
            const net::NetLogWithSource& net_log) override {

        default_verifier_->Verify2QwacBinding(
                binding, hostname, tls_cert, std::move(callback), net_log);
    }

    void SetConfig(const Config& config) override { default_verifier_->SetConfig(config); }
    void AddObserver(Observer* observer) override { default_verifier_->AddObserver(observer); }
    void RemoveObserver(Observer* observer) override { default_verifier_->RemoveObserver(observer); }

private:
    std::unique_ptr<net::CertVerifier> default_verifier_;
};

// -------------------------------------------------------------------------
// АСИНХРОННАЯ СЕССИЯ (DATA PUMP)
// -------------------------------------------------------------------------

// Кастомный MoQT-паблишер туннеля (Фаза 2); определён ниже EidolonSession,
// т.к. держит на неё указатель. Члены сессии хранят его через базовый тип.
class EidolonTrackPublisher;

#if BUILDFLAG(IS_WIN)
struct EidolonSession : public base::win::ObjectWatcher::Delegate {
#else
struct EidolonSession {
#endif
    std::unique_ptr<net::StreamSocket> tcp_socket;
    std::unique_ptr<net::CertVerifier> cert_verifier; // Владелец верификатора
    std::unique_ptr<net::SSLClientContext> ssl_context; // Должен жить вместе с TLS сокетом
    std::unique_ptr<net::URLRequestContext> url_context;
    std::unique_ptr<net::QuicChromiumClientSession::Handle> quic_session_handle;
    std::unique_ptr<net::QuicChromiumClientStream::Handle> quic_stream_handle;
    std::unique_ptr<net::QuicSessionAttempt> quic_attempt; // Сохраняем попытку установки QUIC-сессии
    uintptr_t data_fd_ = 0;
    bool is_quic_ = false;
    bool is_closed_ = false;
    // WP-4 (Фаза 5): последний энергетический режим несущей (0=active/1=bg/2=doze),
    // чтобы ловить именно ПЕРЕХОД в active (wake-resync шлём один раз на пробуждение).
    int power_state_ = 0;  // kEidolonPowerActive

    // --- MoQT / WebTransport (Фаза 1) ---
    // Порядок объявления важен: разрушаются в обратном порядке, поэтому
    // moqt_session_ (держит webtransport::Session*, владеемый wt_client_) объявлен
    // ПОСЛЕ wt_client_ → уничтожается ПЕРВЫМ; wt_visitor_ объявлен раньше клиента →
    // переживает его (клиент держит на visitor сырой указатель).
    bool is_moqt_ = false;
    std::vector<uint8_t> moqt_token_;  // токен для гейтинга namespace (Фаза 2)
    std::unique_ptr<net::WebTransportClientVisitor> wt_visitor_;
    std::unique_ptr<net::WebTransportClient> wt_client_;
    std::unique_ptr<moqt::MoqtSession> moqt_session_;

    // --- MoQT data-plane (Фаза 2): двунаправленный туннель на объектах ---
    // Все эти члены сбрасываются в Close() ПОСЛЕ moqt_session_.reset(), поэтому
    // сессия (держащая на них сырые указатели) к моменту их разрушения уже мертва.
    std::unique_ptr<moqt::MoqtKnownTrackPublisher> moqt_known_publisher_;  // отдаётся сессии как publisher()
    std::shared_ptr<moqt::MoqtTrackPublisher> moqt_local_pub_;             // наш продюсер (владение)
    raw_ptr<EidolonTrackPublisher> moqt_local_pub_raw_ = nullptr;          // типизированный доступ (не владеет)
    // Несущая QUIC-сессия клиента (владеет wt_client_, мы — НЕ владеем). Нужна для
    // принудительного флаша после публикации upstream-объекта: без него пакет ждёт
    // следующего ВХОДЯЩЕГО пакета (серверный keep-alive ~10с) — см. PublishUpstreamBytes.
    raw_ptr<quic::QuicConnection> client_moqt_conn_ = nullptr;  // raw_ptr: это поле класса (плагин chromium-rawptr требует)
    std::unique_ptr<moqt::SubscribeVisitor> moqt_sub_visitor_;             // нисходящий потребитель -> FD
    bool moqt_upstream_paused_ = false;                                    // backpressure FD-ридера

    // --- MoQT datagram-lane (Фаза 4): ненадёжный путь (проксируемый UDP) ---
    // Отдельный трек датаграм-объектов (subgroup=nullopt => WT/QUIC-датаграммы) и
    // отдельный FD к Go (datagram_fd_), кадрированный [len:2 BE][payload] (STREAM +
    // length-framing; те же ключи/кодек датаграмм — в Go). Fire-and-forget: потеря
    // при переполнении/без подписчика допустима (семантика UDP). Эти члены сбрасываются
    // в Close() ПОСЛЕ moqt_session_.reset() (сессия держит на них сырые указатели).
    uintptr_t datagram_fd_ = 0;
    std::shared_ptr<moqt::MoqtTrackPublisher> moqt_dgram_pub_;    // наш датаграм-продюсер (владение)
    raw_ptr<class EidolonDatagramPublisher> moqt_dgram_pub_raw_ = nullptr;
    std::unique_ptr<moqt::SubscribeVisitor> moqt_dgram_sub_visitor_;
    std::vector<std::string> pending_dgram_writes_;              // кадры [len:2][payload] в Go-FD
    std::string dgram_read_buf_;                                 // недособранный кадр со стороны Go

    // --- Multi-stream (EIDOLON_MULTISTREAM): per-flow reliable subgroups ---
    // Каждый eidolon_open_stream => новый subgroup (>=1) на треке "u"/"d" + свой socketpair
    // к Go. subgroup 0 = существующий data_fd_ (дефолтный одно-streamовый путь, не трогаем).
    // Всё на g_io_thread, только POSIX (как датаграм-lane; цели деплоя — Android/Linux).
#if BUILDFLAG(IS_POSIX)
    struct FlowChannel {
        uint64_t subgroup = 0;
        uintptr_t native_fd = 0;                                 // наш конец socketpair (качаем <-> subgroup)
        uintptr_t go_fd = 0;                                     // конец, отданный Go (для close-by-fd)
        std::unique_ptr<base::FileDescriptorWatcher::Controller> read_ctl;
        std::unique_ptr<base::FileDescriptorWatcher::Controller> write_ctl;
        std::vector<std::string> pending_writes;                 // нисходящие байты subgroup'а -> native_fd
        bool read_paused = false;
        bool closing = false;                                    // teardown идемпотентен + отложен
    };
    std::map<uint64_t /*subgroup*/, std::unique_ptr<FlowChannel>> flows_;
    // Аллоцируется в eidolon_open_stream (поток-вызыватель FFI, не g_io_thread), поэтому
    // atomic: subgroup обязан вернуться Go синхронно, чтобы клиент сминтил reliable-токен с
    // context=CtxMoQTReliable‖BE8(subgroup) (Fix B — различимые токены на subgroup).
    std::atomic<uint64_t> next_flow_subgroup_{1};                // 0 зарезервирован под data_fd_
#endif

    // Инструменты асинхронного I/O
    scoped_refptr<net::IOBufferWithSize> read_buf_;

    // TCP Go->socket: запись «в полёте». DrainableIOBuffer, чтобы при ЧАСТИЧНОЙ
    // tcp_socket->Write (net::Socket::Write вправе принять меньше байт, чем
    // запрошено) дописать остаток, а не потерять его. Потеря хвоста ПЕРВОГО рекорда
    // рассинхронивала smux/AEAD-кадрирование под туннелем, и сервер переставал
    // отвечать («первый рекорд ушёл — дальше тишина»). QUIC-путь другой (стрим
    // буферизует запись целиком, rv — статус, не число байт), поэтому только TCP/TLS.
    // Член класса — чтобы буфер пережил асинхронную запись.
    scoped_refptr<net::DrainableIOBuffer> socket_write_buf_;

#if BUILDFLAG(IS_POSIX)
    std::unique_ptr<base::FileDescriptorWatcher::Controller> fd_read_controller_;
    std::unique_ptr<base::FileDescriptorWatcher::Controller> fd_write_controller_;
    std::unique_ptr<base::FileDescriptorWatcher::Controller> dgram_read_controller_;
    std::unique_ptr<base::FileDescriptorWatcher::Controller> dgram_write_controller_;
#elif BUILDFLAG(IS_WIN)
    HANDLE socket_event_ = INVALID_HANDLE_VALUE;
    base::win::ObjectWatcher socket_watcher_;
    // Датаграм-lane (Фаза 4) реализован только для POSIX (Android/Linux — цели деплоя);
    // на Windows-хосте датаграммы не поднимаются (datagram_fd_ остаётся 0).
#endif

    bool socket_write_pending_ = false;
    bool socket_read_pending_ = false;
    std::vector<std::string> pending_fd_writes_;
    base::TimeTicks last_dl_log_;  // Round 3 §9: throttle CLIENT[dl] diag to ~250ms
    // Заголовки ответа HTTP/3 (:status). ReadInitialHeaders ДОЛЖЕН их прочитать,
    // иначе QuicChromiumClientStream::OnBodyAvailable не отдаёт тело в ReadBody.
    quiche::HttpHeaderBlock quic_response_headers_;

    EidolonSession(uintptr_t fd, bool quic, uintptr_t datagram_fd = 0)
            : data_fd_(fd), is_quic_(quic), datagram_fd_(datagram_fd) {
        // Переводим FD(ы) от Go в неблокирующий режим (Non-Blocking)
#if BUILDFLAG(IS_POSIX)
        int flags = fcntl(static_cast<int>(data_fd_), F_GETFL, 0);
        fcntl(static_cast<int>(data_fd_), F_SETFL, flags | O_NONBLOCK);
        if (datagram_fd_ != 0) {
            int dflags = fcntl(static_cast<int>(datagram_fd_), F_GETFL, 0);
            fcntl(static_cast<int>(datagram_fd_), F_SETFL, dflags | O_NONBLOCK);
        }
        // Round 3 §9: enlarge the Go data_fd_ send buffer. Default kernel wmem (~208KB)
        // filled fast when Go drained downstream in bursts -> write() EAGAIN -> the client
        // stalls its downstream delivery (and, sharing g_io_thread with the carrier, delays
        // ACK servicing). Best-effort; harmless on a pipe (ENOTSOCK ignored). data_fd_ is a
        // Go socketpair/socket, so SO_SNDBUF applies. 0 => leave kernel default.
        if (int sb = g_fd_sndbuf.load(std::memory_order_relaxed); sb > 0 && data_fd_ != 0) {
            setsockopt(static_cast<int>(data_fd_), SOL_SOCKET, SO_SNDBUF, &sb, sizeof(sb));
        }
#elif BUILDFLAG(IS_WIN)
        u_long mode = 1;
        ioctlsocket(static_cast<SOCKET>(data_fd_), FIONBIO, &mode);
        if (datagram_fd_ != 0) {
            u_long dmode = 1;
            ioctlsocket(static_cast<SOCKET>(datagram_fd_), FIONBIO, &dmode);
        }
#endif

        // EIDOLON PERF: 256 KiB read buffer (was 64 KiB). Larger origin reads => larger MoQT
        // objects => ~4x fewer cross-thread read->publish->read cycles and GSO Flush() syscalls
        // per MB, and far better GSO batching. This is the download-cadence cap; see
        // EidolonMoqtFlow::OnTCPRead (the server download publish loop) and the other read_buf_.
        read_buf_ = base::MakeRefCounted<net::IOBufferWithSize>(262144);
    }

#if BUILDFLAG(IS_WIN)
    ~EidolonSession() override {
        Close();
    }
    // События от Windows Sockets
    void OnObjectSignaled(HANDLE object) override {
        if (is_closed_) return;

        if (object == socket_event_) {
            WSANETWORKEVENTS network_events;
            if (WSAEnumNetworkEvents(static_cast<SOCKET>(data_fd_), socket_event_, &network_events) == 0) {
                if (network_events.lNetworkEvents & (FD_READ | FD_CLOSE)) {
                    OnFdReadable();
                }
                if (!is_closed_ && (network_events.lNetworkEvents & FD_WRITE)) {
                    TryWriteToFd();
                }
            }
            if (!is_closed_) {
                // Возобновляем слежение
                socket_watcher_.StartWatchingOnce(socket_event_, this);
            }
        }
    }
#else
    ~EidolonSession() {
        Close();
    }
#endif

    void StartPump() {
        if (is_closed_) return;

#if BUILDFLAG(IS_POSIX)
        // Начинаем следить за доступностью данных от Go
        fd_read_controller_ = base::FileDescriptorWatcher::WatchReadable(
                static_cast<int>(data_fd_),
                base::BindRepeating(&EidolonSession::OnFdReadable, base::Unretained(this))
        );
#elif BUILDFLAG(IS_WIN)
        socket_event_ = WSACreateEvent();
        WSAEventSelect(static_cast<SOCKET>(data_fd_), socket_event_, FD_READ | FD_WRITE | FD_CLOSE);
        socket_watcher_.StartWatchingOnce(socket_event_, this);
#endif

        // Запускаем первичное чтение из Chromium сокета.
        if (is_moqt_) {
            // MoQT: восходящее уже обслуживается watcher'ом FD (выше) -> объекты;
            // нисходящее приходит асинхронно через EidolonSubscribeVisitor. Здесь
            // нечего инициировать — нет Chromium-сокета для чтения.
        } else if (is_quic_) {
            // HTTP/3: СНАЧАЛА читаем initial headers (:status 200) ответа. Пока
            // приложение их не прочитает, QuicChromiumClientStream::OnBodyAvailable
            // (quic_chromium_client_stream.cc:666) видит headers_delivered_==false
            // и буферизует тело, не уведомляя Handle → ReadBody висит в ERR_IO_PENDING
            // вечно (симптом: нисходящие QUIC-пакеты приходят, но "ReadBody rv=" не
            // логируется, запрос таймаутит). ReadBody запускаем ТОЛЬКО из колбэка,
            // чтобы headers_delivered_ уже был true и забуференное тело отдалось.
            int rv = quic_stream_handle->ReadInitialHeaders(
                    &quic_response_headers_,
                    base::BindOnce(&EidolonSession::OnQuicInitialHeadersRead, base::Unretained(this)));
            if (rv != net::ERR_IO_PENDING) OnQuicInitialHeadersRead(rv);
        } else {
            DoSocketRead();
        }
    }

    void OnQuicInitialHeadersRead(int rv) {
        if (is_closed_) return;
        LOG(INFO) << "EIDOLON_DIAG: client QUIC initial headers rv=" << rv;
        if (rv < 0) {
            Close();
            return;
        }
        // headers_delivered_ теперь true — тело разблокировано; запускаем ReadBody.
        DoSocketRead();
    }

    // --- НАПРАВЛЕНИЕ: Go FD -> Chromium Socket ---

    void OnFdReadable() {
        if (is_closed_ || socket_write_pending_) return;

        std::vector<uint8_t> temp_buf(262144);  // EIDOLON PERF: 256 KiB (was 64 KiB) — bigger upstream reads/objects

#if BUILDFLAG(IS_POSIX)
        ssize_t bytes_read = HANDLE_EINTR(read(static_cast<int>(data_fd_), temp_buf.data(), temp_buf.size()));
        bool is_eagain = (bytes_read < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
#elif BUILDFLAG(IS_WIN)
        ssize_t bytes_read = recv(static_cast<SOCKET>(data_fd_), reinterpret_cast<char*>(temp_buf.data()), temp_buf.size(), 0);
        bool is_eagain = (bytes_read == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
        if (bytes_read == SOCKET_ERROR) bytes_read = -1;
#endif

        // MoQT: байты из Go-FD -> объекты нашего восходящего трека (без Chromium-сокета).
        if (is_moqt_) {
            EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: OnFdReadable(MoQT) bytes_read=" << bytes_read
                                << " eagain=" << is_eagain;
            if (bytes_read > 0) {
                PublishUpstreamBytes(std::string_view(reinterpret_cast<char*>(temp_buf.data()),
                                                      static_cast<size_t>(bytes_read)));
            } else if (bytes_read == 0 || (bytes_read < 0 && !is_eagain)) {
                CloseUpstream();
                Close("UPLINK_FD_EOF");
            }
            // is_eagain (<0) — просто ждём следующего события watcher'а.
            return;
        }

        if (bytes_read > 0) {
            socket_write_pending_ = true;

#if BUILDFLAG(IS_POSIX)
            // PREVENT 100% CPU BUSY LOOP: Приостанавливаем опрос FD
            fd_read_controller_.reset();
#endif

            int rv = 0;
            if (is_quic_) {
                EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: client QUIC pump -> WriteStreamData bytes=" << bytes_read;
                // QUIC-стрим буферизует запись целиком; остаток дописывать не нужно
                // (rv — статус, не число байт). Локальный буфер здесь достаточен.
                auto write_buf = base::MakeRefCounted<net::StringIOBuffer>(
                        std::string(reinterpret_cast<char*>(temp_buf.data()), bytes_read));
                std::string_view data_sv(write_buf->data(), bytes_read);
                rv = quic_stream_handle->WriteStreamData(
                        data_sv, false,
                        base::BindOnce(&EidolonSession::OnSocketWriteComplete, base::Unretained(this)));
            } else {
                EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: client TCP pump -> socket Write bytes=" << bytes_read;
                // TCP/TLS: кладём чанк в DrainableIOBuffer-член; при частичной записи
                // OnSocketWriteComplete дописывает BytesRemaining(), а не теряет хвост.
                auto data_buf = base::MakeRefCounted<net::StringIOBuffer>(
                        std::string(reinterpret_cast<char*>(temp_buf.data()), bytes_read));
                socket_write_buf_ = base::MakeRefCounted<net::DrainableIOBuffer>(
                        std::move(data_buf), static_cast<size_t>(bytes_read));
                rv = tcp_socket->Write(
                        socket_write_buf_.get(), socket_write_buf_->BytesRemaining(),
                        base::BindOnce(&EidolonSession::OnSocketWriteComplete, base::Unretained(this)),
                        TRAFFIC_ANNOTATION_FOR_TESTS);
            }

            if (rv != net::ERR_IO_PENDING) OnSocketWriteComplete(rv);
        } else if (bytes_read == 0 || (bytes_read < 0 && !is_eagain)) {
            Close();
        }
    }

    void OnSocketWriteComplete(int rv) {
        if (is_closed_) return;

        if (is_quic_) EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: client QUIC pump write complete rv=" << rv;

        if (rv < 0) {
            Close(); // Ошибка записи в сеть
            return;
        }

        // TCP/TLS: rv — число реально записанных байт (может быть < запрошенного).
        // Дописываем остаток ПРЕЖДЕ чем снова читать из FD; socket_write_pending_
        // держим true, чтобы OnFdReadable не влез с новым чанком посреди дренажа.
        if (!is_quic_ && socket_write_buf_) {
            socket_write_buf_->DidConsume(rv);
            LOG(INFO) << "EIDOLON_DIAG: client TCP write complete rv=" << rv
                      << " remaining=" << socket_write_buf_->BytesRemaining();
            if (socket_write_buf_->BytesRemaining() > 0) {
                int wr = tcp_socket->Write(
                        socket_write_buf_.get(), socket_write_buf_->BytesRemaining(),
                        base::BindOnce(&EidolonSession::OnSocketWriteComplete, base::Unretained(this)),
                        TRAFFIC_ANNOTATION_FOR_TESTS);
                if (wr != net::ERR_IO_PENDING) OnSocketWriteComplete(wr);
                return;  // ещё не весь чанк ушёл — FD не возобновляем
            }
            socket_write_buf_ = nullptr;  // чанк дописан полностью
        }

        socket_write_pending_ = false;
#if BUILDFLAG(IS_POSIX)
        // Возобновляем прослушивание FD после того как буфер сети освободился
        if (!fd_read_controller_) {
            fd_read_controller_ = base::FileDescriptorWatcher::WatchReadable(
                    static_cast<int>(data_fd_),
                    base::BindRepeating(&EidolonSession::OnFdReadable, base::Unretained(this)));
        }
#elif BUILDFLAG(IS_WIN)
        // PREVENT DEADLOCK: Восстанавливаем edge-trigger на Windows
        OnFdReadable();
#endif
        // Если сеть готова, OnFdReadable вызовется автоматически nhờ FileDescriptorWatcher / ObjectWatcher
    }

    // --- НАПРАВЛЕНИЕ: Chromium Socket -> Go FD ---

    void DoSocketRead() {
        if (is_closed_ || socket_read_pending_) return;
        socket_read_pending_ = true;

        int rv = 0;
        if (is_quic_) {
            rv = quic_stream_handle->ReadBody(
                    read_buf_.get(), read_buf_->size(),
                    base::BindOnce(&EidolonSession::OnSocketReadComplete, base::Unretained(this)));
        } else {
            rv = tcp_socket->Read(
                    read_buf_.get(), read_buf_->size(),
                    base::BindOnce(&EidolonSession::OnSocketReadComplete, base::Unretained(this)));
        }

        if (rv != net::ERR_IO_PENDING) {
            OnSocketReadComplete(rv);
        }
    }

    void OnSocketReadComplete(int rv) {
        if (is_closed_) return;
        socket_read_pending_ = false;

        if (is_quic_) EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: client QUIC pump ReadBody rv=" << rv;

        if (rv > 0) {
            // Данные получены, ставим в очередь на запись в Go
            pending_fd_writes_.push_back(std::string(read_buf_->data(), rv));
            TryWriteToFd();
        } else {
            Close(); // EOF или ошибка сети
        }
    }

    void TryWriteToFd() {
        if (is_closed_) return;

        // Round 3 §9: coalesce the backed-up downstream chunks into ONE write(). A
        // GRO-coalesced carrier batch delivers many MoQT objects per wakeup; writing each
        // separately is one syscall per object. Merge them so the whole batch leaves in a
        // single write (concatenation is contiguous in the Go byte stream). Only when the
        // queue has actually backed up (>1), so the common fast path is untouched.
        if (g_coalesce_fd.load(std::memory_order_relaxed) && pending_fd_writes_.size() > 1) {
            std::string merged;
            size_t total = 0;
            for (const auto& c : pending_fd_writes_) total += c.size();
            merged.reserve(total);
            for (const auto& c : pending_fd_writes_) merged.append(c);
            pending_fd_writes_.clear();
            pending_fd_writes_.push_back(std::move(merged));
        }

        while (!pending_fd_writes_.empty()) {
            auto& chunk = pending_fd_writes_.front();

#if BUILDFLAG(IS_POSIX)
            ssize_t written = HANDLE_EINTR(write(static_cast<int>(data_fd_), chunk.data(), chunk.size()));
            bool is_eagain = (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
#elif BUILDFLAG(IS_WIN)
            ssize_t written = send(static_cast<SOCKET>(data_fd_), chunk.data(), chunk.size(), 0);
            bool is_eagain = (written == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
            if (written == SOCKET_ERROR) written = -1;
#endif
            g_dl_writes.fetch_add(1, std::memory_order_relaxed);

            if (written > 0) {
                g_dl_bytes.fetch_add(static_cast<uint64_t>(written), std::memory_order_relaxed);
                if (static_cast<size_t>(written) == chunk.size()) {
                    pending_fd_writes_.erase(pending_fd_writes_.begin());
                } else {
                    chunk = chunk.substr(written);
                    break; // Ядро ОС перегружено, ждем готовности FD
                }
            } else if (written < 0 && is_eagain) {
                g_dl_eagain.fetch_add(1, std::memory_order_relaxed);
                break; // Ждем доступности буфера FD
            } else {
                Close(); // Фатальная ошибка Local Socket
                return;
            }
        }

#if BUILDFLAG(IS_POSIX)
        if (!pending_fd_writes_.empty()) {
            // Включаем ожидание доступности записи, если не влезло
            if (!fd_write_controller_) {
                fd_write_controller_ = base::FileDescriptorWatcher::WatchWritable(
                        static_cast<int>(data_fd_),
                        base::BindRepeating(&EidolonSession::TryWriteToFd, base::Unretained(this)));
            }
        } else {
            // Всё записано, выключаем watcher записи и продолжаем читать сеть
            fd_write_controller_.reset();
            // PREVENT STACK OVERFLOW: Разрываем синхронную рекурсию через очередь задач.
            // Для MoQT нет Chromium-сокета (нисходящее идёт через visitor) — не постим.
            if (!is_moqt_ && !socket_read_pending_) {
                base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
                    FROM_HERE, base::BindOnce(&EidolonSession::DoSocketRead, base::Unretained(this)));
            }
        }
#elif BUILDFLAG(IS_WIN)
        // Для Windows событие FD_WRITE сработает автоматически (edge-triggered)
        if (!is_moqt_ && pending_fd_writes_.empty() && !socket_read_pending_) {
            base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonSession::DoSocketRead, base::Unretained(this)));
        }
#endif
    }

    // --- MoQT data-plane helpers (Фаза 2), всё на g_io_thread ---

    // Нисходящее: байты из объекта подписки -> очередь записи в Go-FD.
    void EnqueueFdWrite(absl::string_view data) {
        if (is_closed_ || data.empty()) return;
        pending_fd_writes_.push_back(std::string(data));
        g_dl_objs.fetch_add(1, std::memory_order_relaxed);
        // High-water of the delivery queue: if this climbs, Go is draining slower than the
        // carrier delivers (client-delivery bound); if it stays ~0-1, delivery is not the cap.
        if (uint64_t d = pending_fd_writes_.size();
                d > g_dl_qdepth_max.load(std::memory_order_relaxed)) {
            g_dl_qdepth_max.store(d, std::memory_order_relaxed);
        }
        TryWriteToFd();
        MaybeLogDownlinkStats();
    }

    // [g_io_thread] Round 3 §9: client-side download diagnostics, throttled to ~250ms and
    // driven by the delivery path itself (no self-reposting task -> no lifetime/UAF risk; it
    // only runs while objects are arriving, which is exactly when we care). Answers two
    // questions the server CARRIER log cannot: (1) does the CLIENT observe the same inflated
    // srtt (real path/queue, not a server-measurement artifact)? (2) is the deliver-to-Go
    // pipeline backing up (qdepth/EAGAIN rising => client-delivery bound) or draining freely
    // (qdepth ~0 => the cap is upstream of the client). NB: on a download the client's own
    // cwnd/bw/lost reflect its tiny UPSTREAM (ACKs), so they are informational only.
    void MaybeLogDownlinkStats() {
        if (!g_diag_stats.load(std::memory_order_relaxed) || !is_moqt_) return;
        base::TimeTicks now = base::TimeTicks::Now();
        if (!last_dl_log_.is_null() && (now - last_dl_log_) < base::Milliseconds(250)) return;
        last_dl_log_ = now;
        uint64_t srtt = 0, mrtt = 0, cwnd = 0, infl = 0;
        if (wt_client_ && wt_client_->session()) {
            auto* wt = static_cast<quic::WebTransportHttp3*>(wt_client_->session());
            quic::QuicSpdySession* qs = wt->eidolon_quic_session();
            quic::QuicConnection* conn = qs ? qs->connection() : nullptr;
            if (conn) {
                const quic::QuicSentPacketManager& spm = conn->sent_packet_manager();
                cwnd = static_cast<uint64_t>(spm.GetCongestionWindowInBytes());
                infl = static_cast<uint64_t>(spm.GetBytesInFlight());
                if (const quic::RttStats* rtt = spm.GetRttStats()) {
                    srtt = static_cast<uint64_t>(rtt->smoothed_rtt().ToMicroseconds());
                    mrtt = static_cast<uint64_t>(rtt->min_rtt().ToMicroseconds());
                }
            }
        }
        LOG(INFO) << "EIDOLON_DIAG: CLIENT[dl] srtt_us=" << srtt << " minrtt_us=" << mrtt
                  << " up_cwnd=" << cwnd << " up_inflight=" << infl
                  << " dl_objs=" << g_dl_objs.load(std::memory_order_relaxed)
                  << " dl_bytes=" << g_dl_bytes.load(std::memory_order_relaxed)
                  << " dl_writes=" << g_dl_writes.load(std::memory_order_relaxed)
                  << " dl_eagain=" << g_dl_eagain.load(std::memory_order_relaxed)
                  << " qdepth_now=" << pending_fd_writes_.size()
                  << " qdepth_max=" << g_dl_qdepth_max.load(std::memory_order_relaxed);
    }

    // Снять backpressure восходящего потока: заново встать на чтение FD.
    void ResumeMoqtUpstream() {
        if (is_closed_) return;
#if BUILDFLAG(IS_POSIX)
        if (moqt_upstream_paused_) {
            moqt_upstream_paused_ = false;
            if (!fd_read_controller_) {
                fd_read_controller_ = base::FileDescriptorWatcher::WatchReadable(
                        static_cast<int>(data_fd_),
                        base::BindRepeating(&EidolonSession::OnFdReadable, base::Unretained(this)));
            }
        }
        // Multi-stream: aggregate-окно упало ниже low-wm -> снова слушаем паузнутые per-flow FD.
        for (auto& entry : flows_) {
            FlowChannel* fc = entry.second.get();
            if (fc && fc->read_paused && !fc->read_ctl && !fc->closing) {
                fc->read_paused = false;
                const uint64_t subgroup = entry.first;
                fc->read_ctl = base::FileDescriptorWatcher::WatchReadable(
                        static_cast<int>(fc->native_fd),
                        base::BindRepeating(&EidolonSession::OnFlowReadable,
                                            base::Unretained(this), subgroup));
            }
        }
#else
        moqt_upstream_paused_ = false;
#endif
    }

    // Восходящее: добавить байты как объект + применить backpressure по watermark.
    void PublishUpstreamBytes(std::string_view data);                    // subgroup 0, тело после EidolonTrackPublisher
    void PublishUpstreamBytes(uint64_t subgroup, std::string_view data); // multi-stream, тело там же
    void CloseUpstream();                              // тело после EidolonTrackPublisher
#if BUILDFLAG(IS_POSIX)
    // Multi-stream per-flow teardown — трогают publisher -> определены после EidolonTrackPublisher.
    // FD-watcher'ы снимаются синхронно (безопасно из их же колбэка — как fd_read_controller_
    // в Close() по "UPLINK_FD_EOF"); отложение нужно лишь MoQT/QUIC-объектам сессии, не здесь.
    void CloseFlowStream(uint64_t subgroup);   // FIN subgroup + reset watcher'ов + close(fd) + erase
    void CloseFlowByGoFd(uintptr_t go_fd);     // маппинг go_fd -> subgroup -> CloseFlowStream
#endif

    // --- MoQT datagram-lane (Фаза 4), всё на g_io_thread, только POSIX ---
    // Запуск слежения за датаграм-FD от Go (кадры [len:2 BE][payload]).
    void StartDatagramPump() {
#if BUILDFLAG(IS_POSIX)
        if (is_closed_ || datagram_fd_ == 0) return;
        dgram_read_controller_ = base::FileDescriptorWatcher::WatchReadable(
                static_cast<int>(datagram_fd_),
                base::BindRepeating(&EidolonSession::OnDatagramFdReadable, base::Unretained(this)));
#endif
    }
    // Go-FD -> датаграм-объекты трека. Тело out-of-line (нужен полный тип publisher'а).
    void OnDatagramFdReadable();
    // Входящая датаграмма (объект подписки) -> кадр [len:2][payload] в Go-FD.
    void EnqueueDatagramWrite(absl::string_view datagram) {
        if (is_closed_ || datagram_fd_ == 0 || datagram.empty()) return;
        if (datagram.size() > 0xFFFF) return;  // не кадрируется 2 байтами -> дроп (UDP ок)
        std::string frame;
        frame.reserve(2 + datagram.size());
        frame.push_back(static_cast<char>((datagram.size() >> 8) & 0xFF));
        frame.push_back(static_cast<char>(datagram.size() & 0xFF));
        frame.append(datagram.data(), datagram.size());
        pending_dgram_writes_.push_back(std::move(frame));
        TryWriteDatagramFd();
    }
    void TryWriteDatagramFd() {
#if BUILDFLAG(IS_POSIX)
        if (is_closed_ || datagram_fd_ == 0) return;
        while (!pending_dgram_writes_.empty()) {
            auto& chunk = pending_dgram_writes_.front();
            ssize_t written = HANDLE_EINTR(write(static_cast<int>(datagram_fd_), chunk.data(), chunk.size()));
            bool is_eagain = (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
            if (written > 0) {
                if (static_cast<size_t>(written) == chunk.size()) {
                    pending_dgram_writes_.erase(pending_dgram_writes_.begin());
                } else {
                    chunk = chunk.substr(written);
                    break;  // ядро перегружено — ждём готовности FD
                }
            } else if (written < 0 && is_eagain) {
                break;
            } else {
                Close("DGRAM_FD_WRITE_DEAD");  // датаграм-FD мёртв (Go-сторона ушла) -> рвём сессию
                return;
            }
        }
        if (!pending_dgram_writes_.empty()) {
            if (!dgram_write_controller_) {
                dgram_write_controller_ = base::FileDescriptorWatcher::WatchWritable(
                        static_cast<int>(datagram_fd_),
                        base::BindRepeating(&EidolonSession::TryWriteDatagramFd, base::Unretained(this)));
            }
        } else {
            dgram_write_controller_.reset();
        }
#endif
    }

#if BUILDFLAG(IS_POSIX)
    // --- Multi-stream per-flow reliable pump (g_io_thread, POSIX) ---
    // Регистрирует новый per-flow канал (native_fd = наш конец socketpair). Вызывается на
    // g_io_thread (постится из eidolon_open_stream). go_fd хранится только для close-by-fd.
    void RegisterFlowStream(uintptr_t native_fd, uintptr_t go_fd, uint64_t subgroup) {
        if (is_closed_) { close(static_cast<int>(native_fd)); return; }
        int flags = fcntl(static_cast<int>(native_fd), F_GETFL, 0);
        if (flags >= 0) fcntl(static_cast<int>(native_fd), F_SETFL, flags | O_NONBLOCK);
        // subgroup аллоцирован вызывателем (eidolon_open_stream) и уже ушёл Go; здесь только
        // регистрируем канал. Публикуемый на "u" subgroup == возвращённый Go == серверный sg.
        auto fc = std::make_unique<FlowChannel>();
        fc->subgroup = subgroup;
        fc->native_fd = native_fd;
        fc->go_fd = go_fd;
        fc->read_ctl = base::FileDescriptorWatcher::WatchReadable(
                static_cast<int>(native_fd),
                base::BindRepeating(&EidolonSession::OnFlowReadable, base::Unretained(this), subgroup));
        flows_[subgroup] = std::move(fc);
        LOG(INFO) << "EIDOLON_DIAG: multistream RegisterFlowStream subgroup=" << subgroup
                  << " native_fd=" << native_fd << " flows=" << flows_.size();
    }

    // native_fd читаем -> публикуем как объекты subgroup'а (upstream). EOF/ошибка -> FIN+teardown.
    void OnFlowReadable(uint64_t subgroup) {
        if (is_closed_) return;
        auto it = flows_.find(subgroup);
        if (it == flows_.end() || it->second->closing) return;
        FlowChannel* fc = it->second.get();
        std::vector<uint8_t> buf(262144);  // 256 KiB, как основной upstream-путь
        ssize_t n = HANDLE_EINTR(read(static_cast<int>(fc->native_fd), buf.data(), buf.size()));
        bool is_eagain = (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
        if (n > 0) {
            PublishUpstreamBytes(subgroup,
                    std::string_view(reinterpret_cast<char*>(buf.data()), static_cast<size_t>(n)));
        } else if (n == 0 || (n < 0 && !is_eagain)) {
            CloseFlowStream(subgroup);  // Go закрыл свой конец -> FIN subgroup + освобождаем
        }
        // is_eagain: ждём следующего события watcher'а.
    }

    // Нисходящее: объект subgroup'а -> очередь записи в native_fd.
    void EnqueueFlowWrite(uint64_t subgroup, absl::string_view data) {
        if (is_closed_ || data.empty()) return;
        auto it = flows_.find(subgroup);
        if (it == flows_.end() || it->second->closing) return;  // нет/закрывается -> дроп
        it->second->pending_writes.push_back(std::string(data));
        TryWriteFlowFd(subgroup);
    }

    void TryWriteFlowFd(uint64_t subgroup) {
        if (is_closed_) return;
        auto it = flows_.find(subgroup);
        if (it == flows_.end() || it->second->closing) return;
        FlowChannel* fc = it->second.get();
        while (!fc->pending_writes.empty()) {
            auto& chunk = fc->pending_writes.front();
            ssize_t written = HANDLE_EINTR(write(static_cast<int>(fc->native_fd), chunk.data(), chunk.size()));
            bool is_eagain = (written < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
            if (written > 0) {
                if (static_cast<size_t>(written) == chunk.size()) {
                    fc->pending_writes.erase(fc->pending_writes.begin());
                } else {
                    chunk = chunk.substr(written);
                    break;  // ядро перегружено — ждём готовности FD
                }
            } else if (written < 0 && is_eagain) {
                break;
            } else {
                CloseFlowStream(subgroup);  // native_fd мёртв (Go ушёл) -> закрываем этот flow
                return;
            }
        }
        if (!fc->pending_writes.empty()) {
            if (!fc->write_ctl) {
                fc->write_ctl = base::FileDescriptorWatcher::WatchWritable(
                        static_cast<int>(fc->native_fd),
                        base::BindRepeating(&EidolonSession::TryWriteFlowFd,
                                            base::Unretained(this), subgroup));
            }
        } else {
            fc->write_ctl.reset();
        }
    }
#endif  // BUILDFLAG(IS_POSIX)

    void Close(const char* reason = "?") {
        // ДИАГНОСТИКА (reliable-lane teardown): кто и почему рвёт сессию, и в каком
        // порядке относительно "MoQT terminated". Логируем КАЖДУЮ попытку (включая
        // повторные при уже is_closed_), чтобы видеть первопричину.
        LOG(INFO) << "EIDOLON_DIAG: client EidolonSession::Close(reason=" << reason
                  << ") is_closed=" << is_closed_ << " is_moqt=" << is_moqt_
                  << " is_quic=" << is_quic_;
        if (is_closed_) return;
        is_closed_ = true;

        // Отключаем наблюдателей
#if BUILDFLAG(IS_POSIX)
        fd_read_controller_.reset();
        fd_write_controller_.reset();
        dgram_read_controller_.reset();
        dgram_write_controller_.reset();
        if (data_fd_ != 0) {
            close(static_cast<int>(data_fd_));
            data_fd_ = 0;
        }
        if (datagram_fd_ != 0) {
            close(static_cast<int>(datagram_fd_));
            datagram_fd_ = 0;
        }
        // Multi-stream: рвём все per-flow каналы (watcher'ы + native-концы socketpair).
        // Сессия закрывается целиком -> carrier всё равно FIN'ит все subgroup'ы, отдельный
        // CloseStream здесь не нужен. Контроллеры живут на этом же потоке, reset безопасен.
        for (auto& entry : flows_) {
            FlowChannel* fc = entry.second.get();
            if (!fc) continue;
            fc->read_ctl.reset();
            fc->write_ctl.reset();
            if (fc->native_fd != 0) {
                close(static_cast<int>(fc->native_fd));
                fc->native_fd = 0;
            }
        }
        flows_.clear();
#elif BUILDFLAG(IS_WIN)
        socket_watcher_.StopWatching();
        if (socket_event_ != INVALID_HANDLE_VALUE) {
            WSACloseEvent(socket_event_);
            socket_event_ = INVALID_HANDLE_VALUE;
        }
        if (data_fd_ != 0) {
            closesocket(static_cast<SOCKET>(data_fd_));
            data_fd_ = 0;
        }
#endif

        // MoQT/WebTransport/QUIC teardown — ОТЛОЖЕННО (критично против use-after-free).
        // Close() зовётся в т.ч. ИЗ колбэков самой сессии (session_terminated /
        // OnPublishDone / OnMalformedTrack, см. ~1076/1089/1090/1437/1865), а их
        // Chromium вызывает ПОВЕРХ своего QUIC packet-reader'а (петля recvmsg на
        // g_io_thread). Синхронный .reset() здесь удалял бы объект, чей колбэк ещё
        // на стеке → при возврате в ридер — deref освобождённой памяти → SIGSEGV на
        // EidolonIOThread (tombstone: recvmsg … fault addr this+0x1a0, по «Unexpected
        // FIN on a control stream»). Поэтому переносим ВЛАДЕНИЕ объектами в задачу на
        // g_io_thread: они доживают до следующего прохода цикла и рушатся уже вне
        // стека Chromium-колбэка. Наблюдатели/FD уже сняты синхронно выше, данные не
        // идут. raw_ptr-поля (не владеют) гасим сразу; остальное — в задаче, в том же
        // порядке, что и раньше (сессия первой — она держит сырые указатели на
        // data-plane и на webtransport::Session*, владеемый wt_client_).
        moqt_local_pub_raw_ = nullptr;
        client_moqt_conn_ = nullptr;  // conn доживает в wt_client_ до deferred_teardown; гасим раньше использования
        moqt_dgram_pub_raw_ = nullptr;
        auto deferred_teardown = base::BindOnce(
                [](std::unique_ptr<moqt::MoqtSession> moqt_session,
                   std::unique_ptr<moqt::SubscribeVisitor> sub_v,
                   std::unique_ptr<moqt::SubscribeVisitor> dgram_sub_v,
                   std::unique_ptr<moqt::MoqtKnownTrackPublisher> known_pub,
                   std::shared_ptr<moqt::MoqtTrackPublisher> local_pub,
                   std::shared_ptr<moqt::MoqtTrackPublisher> dgram_pub,
                   std::unique_ptr<net::WebTransportClient> wt_client,
                   std::unique_ptr<net::WebTransportClientVisitor> wt_visitor,
                   std::unique_ptr<net::QuicChromiumClientStream::Handle> q_stream,
                   std::unique_ptr<net::QuicChromiumClientSession::Handle> q_session,
                   std::unique_ptr<net::StreamSocket> tcp) {
                    moqt_session.reset();   // сессия первой
                    sub_v.reset();
                    dgram_sub_v.reset();
                    known_pub.reset();
                    local_pub.reset();
                    dgram_pub.reset();
                    wt_client.reset();
                    wt_visitor.reset();
                    q_stream.reset();
                    q_session.reset();
                    if (tcp) { tcp->Disconnect(); tcp.reset(); }
                },
                std::move(moqt_session_), std::move(moqt_sub_visitor_),
                std::move(moqt_dgram_sub_visitor_), std::move(moqt_known_publisher_),
                std::move(moqt_local_pub_), std::move(moqt_dgram_pub_),
                std::move(wt_client_), std::move(wt_visitor_),
                std::move(quic_stream_handle), std::move(quic_session_handle),
                std::move(tcp_socket));
        if (g_io_thread) {
            g_io_thread->task_runner()->PostTask(FROM_HERE, std::move(deferred_teardown));
        } else {
            std::move(deferred_teardown).Run();  // на выключении рантайма — синхронно
        }
    }
};

// -------------------------------------------------------------------------
// Фаза 6 — сервис-прикрытие (Вариант 3): общий генератор правдоподобных MoQT-
// namespace (per-session) + глобальная конфигурация прикрытия.
// -------------------------------------------------------------------------
// Генератор нужен обоим концам: сервер — для cover-namespace, клиент (WP-D) — для
// туннель-ns, чтобы туннель и прикрытие НЕ делились на «фикс-ns vs случайный».
// Имя = {<слово-из-пула>, <случайный id>} (CSPRNG) — выглядит как id станции/шоу.
static moqt::TrackNamespace EidolonPlausibleNamespace() {
    static const char* const kWords[] = {
            "radio", "live", "stream", "fm", "media", "audio", "cast", "studio"};
    constexpr size_t kWordCount = sizeof(kWords) / sizeof(kWords[0]);
    static const char kAlphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    uint8_t rnd[9];
    quic::QuicRandom::GetInstance()->RandBytes(rnd, sizeof(rnd));
    std::string word(kWords[rnd[0] % kWordCount]);
    std::string id;
    id.reserve(8);
    for (int i = 1; i <= 8; ++i) {
        id.push_back(kAlphabet[rnd[i] % (sizeof(kAlphabet) - 1)]);
    }
    return moqt::TrackNamespace({absl::string_view(word), absl::string_view(id)});
}

// Глобальная конфигурация прикрытия. Ставится ОДИН РАЗ из eidolon_cover_configure
// (Go StartCoverIngest) ДО старта listen; читается на g_quic_thread при настройке
// сессий. ns_override пустой => namespace генерим per-session генератором выше.
static bool g_cover_enabled = false;
static uint16_t g_cover_cb_port = 0;
static std::string g_cover_ns_override;
static std::string g_cover_track = "audio";

// -------------------------------------------------------------------------
// Weaver W1 #4 §9 — JA4 hard-decoy на QUIC-линии: "JA4 ПЕРВЫМ, redirect-to-cover
// при несовпадении". Вердикт считается на хендшейке (eidolon_ja4_quic_observe,
// ключ — connection-id) и читается при поднятии туннель-lane
// (EidolonServerStream::ForwardToGo). deny => туннель-lane НЕ поднимаем; клиенту
// остаётся лишь анонсированный cover-трек (Вариант-3) — БЕЗ TLS-alert/закрытия
// соединения, поэтому порт НЕ демаскируется (запрет спеки соблюдён). Токен в
// 80-байтной meta (acceptMetaLoop, Go) остаётся РЕЗЕРВНЫМ вторым слоем.
//
// Определено на ГЛОБАЛЬНОМ scope ДО EidolonServerStream (которая тоже на глобальном
// scope, ~line 2436), чтобы ForwardToGo видела эти функции по unqualified lookup;
// eidolon_ja4_quic_observe (extern "C", ПОСЛЕ анонимного namespace) видит их тоже.
// EidolonJA4Allowed живёт в анонимном namespace ниже — её observe видит, а ForwardToGo
// нет, поэтому вся membership-логика инкапсулирована здесь через SetVerdict/ConnDenied.
// Хранилище одноразовое: запись стирается при чтении, чтобы не копить по закрытым conn.
static std::mutex g_ja4_verdict_mu;
static std::map<std::string, bool> g_ja4_verdict;  // connection-id (raw bytes) -> allowed

static void EidolonJA4SetVerdict(const std::string& conn_id, bool allowed) {
    std::lock_guard<std::mutex> lk(g_ja4_verdict_mu);
    // Ограничение роста: ключ теперь per-connection и ЛИПКИЙ (не стирается при чтении),
    // поэтому запись живёт, пока соединение активно. Нет хука on-close в этом срезе —
    // грубый предел: при переполнении чистим карту целиком. Само-исцеляется: каждый
    // новый хендшейк заново пишет свой вердикт ДО первого чтения стримом. Окно сброса
    // (in-flight denied-коннект может кратко получить туннель) выбрано в пользу
    // доступности и ограничено; точечную чистку on-close владелец добавит позже.
    if (g_ja4_verdict.size() > 16384) g_ja4_verdict.clear();
    g_ja4_verdict[conn_id] = allowed;
}

// true => соединение ДОЛЖНО быть лишено туннеля (JA4/SNI mismatch). Вердикт ЛИПКИЙ: держится
// всю жизнь соединения, чтобы КАЖДЫЙ subgroup/stream (multi-stream) был загейчен, а не только
// первый (раньше erase-on-read пропускал второй и далее flow denied-клиента). Нет записи
// (observe не вызывался или allow-set выключен => allowed=true) => false, туннель разрешён.
static bool EidolonJA4ConnDenied(const std::string& conn_id) {
    std::lock_guard<std::mutex> lk(g_ja4_verdict_mu);
    auto it = g_ja4_verdict.find(conn_id);
    if (it == g_ja4_verdict.end()) return false;
    return !it->second;
}

// -------------------------------------------------------------------------
// MoQT data-plane (Фаза 2): кастомный надёжный паблишер + подписчик туннеля
// -------------------------------------------------------------------------
// Watermark'и backpressure восходящего потока (байты недоставленных объектов в окне).
// EIDOLON PERF: ADAPTIVE backpressure on in-flight (published-but-undelivered) bytes.
// A fixed cap is wrong: on a real-RTT path max throughput ≈ cap / RTT, so the old 1 MiB cap
// throttled a 35 ms path to ~24 MB/s regardless of windows/CC, while a large fixed cap would
// bloat a slow channel. Instead the bound is sized to the MEASURED delivery rate × a target
// buffer-time (EidolonTrackPublisher::HighWatermark): fast channel → large bound (fills the BDP
// pipe), poor channel → small bound (no bufferbloat / latency blowup), keeping the original
// anti-oversaturation intent. Floor = never worse than the old 1 MiB; cap = per-flow memory guard.
// (cwnd-sizing would be ideal but the QuicConnection isn't reachable through the WebTransport/MoQT
// abstraction here; rate×target is a self-contained proxy, tunable via the target.)
static constexpr double   kMoqtWmTargetSec = 0.150;      // target buffer-time (≥ RTT → fills pipe)
static constexpr uint64_t kMoqtWmFloor     = 1u << 20;   // 1 MiB floor (startup / never-worse-than-old)
static constexpr uint64_t kMoqtWmCap       = 16u << 20;  // 16 MiB cap (per-flow memory guard)

// EidolonTrackPublisher: байтопоток туннеля -> MoQT-объекты в group 0 / subgroup 0 с
// возрастающим object_id. Один subgroup = один надёжный WT-стрим, поэтому порядок и
// целостность байтов сохранены (под туннелем в Go идёт smux/AEAD, которым нужен lossless).
// В отличие от MoqtOutgoingQueue НЕ вытесняем недоставленные объекты: освобождаем только
// то, что сессия уже вытянула (object_id < highest_pulled_), и так же снимаем backpressure.
class EidolonTrackPublisher : public moqt::MoqtTrackPublisher {
public:
    // on_resumable вызывается (на потоке сессии), когда доставленное освобождено и окно
    // опустилось ниже low-watermark — хост может возобновить своего продюсера. Может быть пуст.
    EidolonTrackPublisher(moqt::FullTrackName track, const quic::QuicClock* clock,
                          std::function<void()> on_resumable = {})
            : track_(std::move(track)), clock_(clock), on_resumable_(std::move(on_resumable)) {}

    // --- Продюсер (поток сессии) ---
    // Дефолт (одно-streamовый путь): subgroup 0 — поведение идентично прежнему.
    void AddBytes(std::string_view data) { AddBytes(0, data); }
    // Multi-stream: публикуем байты flow'а в ЕГО subgroup. object_id глобальный
    // (уникален в group 0), окно/first_object — по subgroup'у.
    void AddBytes(uint64_t subgroup, std::string_view data) {
        if (data.empty()) return;
        PerSubgroup& sg = sub_[subgroup];
        if (sg.closed) return;
        uint64_t id = next_object_id_++;
        moqt::Location loc(0, id);
        moqt::PublishedObjectMetadata md;
        md.location = loc;
        md.subgroup = subgroup;
        md.status = moqt::MoqtObjectStatus::kNormal;
        md.publisher_priority = moqt::kDefaultPublisherPriority;
        md.first_object_in_subgroup = sg.first;
        md.payload_length = data.size();
        md.arrival_time = clock_->ApproximateNow();
        sg.window.emplace(id, std::make_shared<moqt::CachedObject>(
                md, quiche::QuicheMemSlice::Copy(data), /*fin_after_this=*/false));
        sg.first = false;
        sg.last_id = id;
        sg.has_object = true;
        sg.bytes += data.size();        // F1-fix: per-subgroup окно (решает backpressure per-flow)
        bytes_in_window_ += data.size();
        EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: TrackPublisher[" << track_.ToString() << "] AddBytes sg="
                            << subgroup << " id=" << id << " size=" << data.size() << " listeners=" << listeners_.size()
                            << " window=" << bytes_in_window_;
        for (moqt::MoqtObjectListener* l : listeners_) {
            l->OnNewObjectAvailable(loc, subgroup, moqt::kDefaultPublisherPriority);
        }
    }

    void CloseStream() { CloseStream(0); }
    // Закрываем ОДИН subgroup (FIN на его последнем объекте). Пустой subgroup (байтов
    // не было) не FIN'им — объекта-якоря нет; flow закрывается teardown'ом.
    void CloseStream(uint64_t subgroup) {
        auto it = sub_.find(subgroup);
        if (it == sub_.end() || it->second.closed) return;
        it->second.closed = true;
        if (!it->second.has_object) return;
        for (moqt::MoqtObjectListener* l : listeners_) {
            l->OnNewFinAvailable(moqt::Location(0, it->second.last_id), subgroup);
        }
    }

    uint64_t BytesInWindow() const { return bytes_in_window_; }
    // F1-fix: недоставленные байты ОДНОГО subgroup'а — основа per-flow backpressure.
    uint64_t BytesInSubgroup(uint64_t subgroup) const {
        auto it = sub_.find(subgroup);
        return it == sub_.end() ? 0 : it->second.bytes;
    }

    // EIDOLON PERF: adaptive backpressure bound = measured delivery rate × target buffer-time,
    // clamped to [floor, cap]. The rate is an EWMA updated as objects are delivered (GetCachedObject).
    // Called on g_quic_thread (same as AddBytes / GetCachedObject), so no locking.
    uint64_t HighWatermark() const {
        uint64_t hi = static_cast<uint64_t>(ewma_rate_bps_ * kMoqtWmTargetSec);
        if (hi < kMoqtWmFloor) hi = kMoqtWmFloor;
        if (hi > kMoqtWmCap)   hi = kMoqtWmCap;
        return hi;
    }
    uint64_t LowWatermark() const { return HighWatermark() / 2; }
    // Переустановить resume-колбэк после конструирования (нужно, когда продюсер
    // создаётся позже паблишера — серверный "d"-трек).
    void SetOnResumable(std::function<void()> f) { on_resumable_ = std::move(f); }

    // --- MoqtTrackPublisher ---
    const moqt::FullTrackName& GetTrackName() const override { return track_; }

    std::optional<moqt::PublishedObject> GetCachedObject(
            uint64_t group, std::optional<uint64_t> subgroup, uint64_t min_object,
            uint64_t offset) const override {
        EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: TrackPublisher[" << track_.ToString() << "] GetCachedObject group="
                            << group << " min_object=" << min_object << " offset=" << offset
                            << " subgroups=" << sub_.size();
        if (group != 0) return std::nullopt;
        // Маршрутизация по subgroup: каждый QUIC-стрим тянет СВОЙ subgroup. nullopt => 0
        // (дефолтный одно-streamовый путь — идентичен прежнему single-window поведению).
        const uint64_t sgid = subgroup.value_or(0);
        auto sit = sub_.find(sgid);
        if (sit == sub_.end()) return std::nullopt;
        PerSubgroup& sg = sit->second;
        auto it = sg.window.lower_bound(min_object);
        if (it == sg.window.end()) return std::nullopt;  // ещё не произведён — ждём OnNewObjectAvailable
        if (min_object > sg.highest_pulled) {
            sg.highest_pulled = min_object;             // всё < min_object доставлено -> эвикт (в этом subgroup)
            uint64_t evicted = 0;
            while (!sg.window.empty() && sg.window.begin()->first < sg.highest_pulled) {
                const uint64_t n = sg.window.begin()->second->metadata().payload_length;
                bytes_in_window_ -= n;
                sg.bytes -= n;                           // F1-fix: per-subgroup окно
                evicted += n;
                sg.window.erase(sg.window.begin());
            }
            UpdateDeliveryRate(evicted);                 // EIDOLON PERF: feed the adaptive watermark
            // F1-fix: триггерим resume по ЭТОМУ subgroup'у (а не по агрегату). Один застрявший
            // subgroup больше НЕ держит в паузе остальные flow'ы — resume будит паузнутые, каждый
            // re-паузится по своему окну. Для одно-streamового пути (только sg 0) поведение то же
            // (sg.bytes == bytes_in_window_), т.е. дефолт байт-в-байт не меняется.
            if (on_resumable_ && sg.bytes <= LowWatermark()) on_resumable_();
        }
        return it->second->ToPublishedObject(offset);
    }

    void AddObjectListener(moqt::MoqtObjectListener* listener,
                           const moqt::MessageParameters& /*parameters*/) override {
        listeners_.insert(listener);
        LOG(INFO) << "EIDOLON_DIAG: TrackPublisher[" << track_.ToString()
                  << "] AddObjectListener -> listeners=" << listeners_.size()
                  << " subgroups=" << sub_.size();
        listener->OnSubscribeAccepted();
        // ФИКС гонки publish-before-subscribe: продюсер (Go-FD pump) начинает
        // публиковать объекты сразу после dial, ДО того как пир пришлёт SUBSCRIBE.
        // Без реплея forward-доставка сессии стартует с хвоста окна (следующего
        // OnNewObjectAvailable), безвозвратно теряя всё, что было опубликовано до
        // подписки — в т.ч. 50-байтный преамбул (token‖flowID‖padLen) объекта 0 на
        // треке "u", без которого сервер не открывает cb_port. Подписка у нас всегда
        // AbsoluteStart(0,0)+forward(true), поэтому все кэшированные объекты в окне.
        // Проигрываем их новому подписчику по возрастанию id (window_ — std::map);
        // сессия вытянет их через GetCachedObject в правильном порядке. Симметрично
        // чинит и обратный трек "d" (сервер->клиент).
        //
        // Guard: backlog реплеим РОВНО ОДИН РАЗ за жизнь паблишера. У туннеля один
        // логический подписчик-пир (сессия ↔ клиент 1:1), и преамбул/ранние байты
        // нужны только самой первой подписке — дальше всё идёт живой доставкой через
        // AddBytes→OnNewObjectAvailable. При повторном SUBSCRIBE (UNSUBSCRIBE→SUBSCRIBE)
        // окно уже частично эвикнуто по highest_pulled_, и повторный дамп хвоста
        // задвоил бы уже доставленные объекты — поэтому второй раз не реплеим.
        if (backlog_replayed_) return;
        backlog_replayed_ = true;
        // Снапшот (subgroup,id) до нотификаций: OnNewObjectAvailable синхронно дёргает
        // GetCachedObject, который эвиктит доставленное, поэтому итерировать сами окна
        // во время реплея нельзя (инвалидация). Реплеим по возрастанию ГЛОБАЛЬНОГО id,
        // чтобы преамбулы/ранние байты всех subgroup'ов пришли в исходном порядке.
        std::vector<std::pair<uint64_t /*id*/, uint64_t /*subgroup*/>> replay;
        for (const auto& [sgid, sg] : sub_)
            for (const auto& entry : sg.window) replay.emplace_back(entry.first, sgid);
        std::sort(replay.begin(), replay.end());
        for (const auto& [id, sgid] : replay) {
            listener->OnNewObjectAvailable(moqt::Location(0, id), sgid,
                                           moqt::kDefaultPublisherPriority);
        }
    }
    void RemoveObjectListener(moqt::MoqtObjectListener* listener) override {
        listeners_.erase(listener);
    }
    absl::Status UpdateObjectListener(moqt::MoqtObjectListener* /*listener*/,
                                      const moqt::MessageParameters& /*parameters*/) override {
        return absl::OkStatus();
    }
    std::optional<moqt::Location> largest_location() const override {
        std::optional<uint64_t> hi;
        for (const auto& [sgid, sg] : sub_) {
            if (!sg.window.empty()) {
                const uint64_t last = sg.window.rbegin()->first;
                if (!hi || last > *hi) hi = last;
            }
        }
        if (!hi) return std::nullopt;
        return moqt::Location(0, *hi);
    }
    std::optional<quic::QuicTimeDelta> expiration() const override {
        return quic::QuicTimeDelta::Zero();
    }
    // chromium-156 MoQT API: extensions()/TrackExtensions -> properties()/TrackProperties;
    // у трека нет key-value свойств, отдаём пустой TrackProperties.
    const moqt::TrackProperties& properties() const override { return properties_; }
    // Fetch (RFC объекты по запросу) туннелю не нужен: control-plane у нас —
    // live publish/subscribe. В 156 сигнатуры получили FetchResponseCallback, а
    // MoqtFailedFetch удалён — сообщаем kNotSupported через callback и отдаём nullptr
    // (как MoqtOutgoingQueue для неподдерживаемого Fetch).
    std::unique_ptr<moqt::MoqtFetchTask> StandaloneFetch(
            moqt::Location, moqt::Location, moqt::MoqtGroupOrder,
            moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon tunnel: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> RelativeFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon tunnel: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> AbsoluteFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon tunnel: fetch unsupported"));
        return nullptr;
    }

private:
    // EIDOLON PERF: EWMA of delivery rate (bytes/sec), updated as objects are evicted (delivered).
    // g_quic_thread only; drives HighWatermark()/LowWatermark(). Resamples ~every 50 ms.
    void UpdateDeliveryRate(uint64_t delivered) const {
        if (delivered == 0) return;
        const quic::QuicTime now = clock_->ApproximateNow();
        delivered_acc_ += delivered;
        if (rate_epoch_ == quic::QuicTime::Zero()) { rate_epoch_ = now; return; }
        const int64_t us = (now - rate_epoch_).ToMicroseconds();
        if (us >= 50000) {
            const double inst = static_cast<double>(delivered_acc_) * 1e6 / static_cast<double>(us);
            ewma_rate_bps_ = (ewma_rate_bps_ <= 0.0) ? inst : (0.75 * ewma_rate_bps_ + 0.25 * inst);
            delivered_acc_ = 0;
            rate_epoch_ = now;
        }
    }

    moqt::FullTrackName track_;
    raw_ptr<const quic::QuicClock> clock_;
    std::function<void()> on_resumable_;
    moqt::TrackProperties properties_;
    // Multi-stream (EIDOLON_MULTISTREAM): состояние на КАЖДЫЙ subgroup. Один inner-flow =
    // один subgroup = отдельный QUIC-стрим внутри трека, без HoL между потоками. object_id
    // остаётся уникальным в пределах group 0 по ВСЕМ subgroup'ам (требование MoQT), поэтому
    // счётчик глобальный (next_object_id_), а окна/эвикт/FIN — по subgroup'ам. Дефолтный
    // одно-streamовый путь = subgroup 0 и байт-в-байт совпадает со старым поведением.
    struct PerSubgroup {
        std::map<uint64_t, std::shared_ptr<moqt::CachedObject>> window;
        uint64_t highest_pulled = 0;   // min_object, ниже которого всё доставлено -> эвикт
        uint64_t last_id = 0;          // id последнего объекта (для FIN)
        bool has_object = false;       // был ли хоть один объект (FIN только тогда)
        bool first = true;             // следующий объект = first_object_in_subgroup
        bool closed = false;
        uint64_t bytes = 0;            // F1-fix: недоставленные байты ЭТОГО subgroup'а (per-flow
        // backpressure — независимый от других subgroup'ов).
    };
    mutable std::map<uint64_t /*subgroup*/, PerSubgroup> sub_;
    uint64_t next_object_id_ = 0;                         // уникален в group 0 по ВСЕМ subgroup'ам
    mutable uint64_t bytes_in_window_ = 0;                // агрегат окон (питает watermark)
    mutable double ewma_rate_bps_ = 0.0;                  // EIDOLON PERF: adaptive-watermark rate estimate
    mutable uint64_t delivered_acc_ = 0;                  // bytes delivered since last rate sample
    mutable quic::QuicTime rate_epoch_ = quic::QuicTime::Zero();
    bool backlog_replayed_ = false;  // backlog реплеится один раз (первой подписке)
    absl::flat_hash_set<moqt::MoqtObjectListener*> listeners_;
};

// EidolonSubscribeVisitor: объекты нисходящего трека -> байты в Go-FD.
class EidolonSubscribeVisitor : public moqt::SubscribeVisitor {
public:
    explicit EidolonSubscribeVisitor(EidolonSession* sess) : sess_(sess) {}

    void OnReply(const moqt::FullTrackName& ftn,
                 std::variant<moqt::SubscribeOkData, moqt::MoqtRequestErrorInfo> response) override {
        if (std::holds_alternative<moqt::MoqtRequestErrorInfo>(response)) {
            LOG(ERROR) << "EIDOLON_DIAG: MoQT subscribe REJECTED track=" << ftn.ToString();
            sess_->Close("DOWNLINK_SUBSCRIBE_REJECTED");
        } else {
            LOG(INFO) << "EIDOLON_DIAG: MoQT subscribe OK track=" << ftn.ToString();
        }
    }
    void OnCanAckObjects(moqt::MoqtObjectAckFunction) override {}
    void OnObjectFragment(const moqt::FullTrackName& /*ftn*/,
                          const moqt::PublishedObjectMetadata& metadata,
                          absl::string_view object, uint64_t /*offset*/) override {
        // Multi-stream demux: каждый subgroup = отдельный inner-flow на своём QUIC-стриме.
        // В пределах subgroup'а фрагменты приходят по порядку => конкатенация = байтопоток.
        // subgroup 0 (или отсутствует) = основной одно-streamовый путь -> data_fd_.
        const uint64_t sg = metadata.subgroup.value_or(0);
        EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: client downstream OnObjectFragment size=" << object.size()
                            << " subgroup=" << sg;
#if BUILDFLAG(IS_POSIX)
        if (sg != 0) { sess_->EnqueueFlowWrite(sg, object); return; }
#endif
        sess_->EnqueueFdWrite(object);
    }
    void OnPublishDone(moqt::FullTrackName) override { sess_->Close("DOWNLINK_PUBLISH_DONE"); }
    void OnMalformedTrack(const moqt::FullTrackName&) override { sess_->Close("DOWNLINK_MALFORMED"); }
    void OnStreamFin(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
    void OnStreamReset(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}

private:
    raw_ptr<EidolonSession> sess_;
};

// -------------------------------------------------------------------------
// MoQT datagram-lane (Фаза 4): fire-and-forget паблишер + подписчик датаграмм
// -------------------------------------------------------------------------
// EidolonDatagramPublisher: каждый AddDatagram -> один MoQT datagram-object
// (md.subgroup=nullopt => LivePublisher::SendDatagram => WT/QUIC-датаграмма).
// В отличие от надёжного трека НЕ копим окно: SendDatagram синхронен из
// OnNewObjectAvailable (дёргает GetCachedObject тут же), поэтому держим ровно
// один «текущий» объект и сбрасываем после нотификации. Нет подписчика/
// переполнение -> дроп (семантика UDP). Байты уже зашифрованы Go-кодеком.
class EidolonDatagramPublisher : public moqt::MoqtTrackPublisher {
public:
    EidolonDatagramPublisher(moqt::FullTrackName track, const quic::QuicClock* clock)
            : track_(std::move(track)), clock_(clock) {}

    // --- Продюсер (g_io_thread) ---
    void AddDatagram(std::string_view data) {
        if (closed_ || data.empty() || listeners_.empty()) return;  // нет пути -> дроп
        uint64_t id = next_object_id_++;
        moqt::Location loc(0, id);
        moqt::PublishedObjectMetadata md;
        md.location = loc;
        md.subgroup = std::nullopt;                 // <-- датаграмма
        md.status = moqt::MoqtObjectStatus::kNormal;
        md.publisher_priority = moqt::kDefaultPublisherPriority;
        md.first_object_in_subgroup = std::nullopt;  // для датаграмм недоступно
        md.payload_length = data.size();
        md.arrival_time = clock_->ApproximateNow();
        current_ = std::make_shared<moqt::CachedObject>(
                md, quiche::QuicheMemSlice::Copy(data), /*fin_after_this=*/false);
        current_id_ = id;
        // SendDatagram вызывается синхронно из OnNewObjectAvailable -> GetCachedObject
        // вернёт current_ прямо сейчас. После — объект доставлен (one-shot).
        for (moqt::MoqtObjectListener* l : listeners_) {
            l->OnNewObjectAvailable(loc, /*subgroup=*/std::nullopt,
                                    moqt::kDefaultPublisherPriority);
        }
        current_.reset();
    }
    void CloseStream() { closed_ = true; }

    // --- MoqtTrackPublisher ---
    const moqt::FullTrackName& GetTrackName() const override { return track_; }
    std::optional<moqt::PublishedObject> GetCachedObject(
            uint64_t group, std::optional<uint64_t> /*subgroup*/, uint64_t min_object,
            uint64_t offset) const override {
        if (group != 0 || !current_ || min_object > current_id_) return std::nullopt;
        return current_->ToPublishedObject(offset);
    }
    void AddObjectListener(moqt::MoqtObjectListener* listener,
                           const moqt::MessageParameters& /*parameters*/) override {
        listeners_.insert(listener);
        listener->OnSubscribeAccepted();
        // Backlog НЕ реплеим: датаграммы fire-and-forget, прошлое не досылаем.
    }
    void RemoveObjectListener(moqt::MoqtObjectListener* listener) override {
        listeners_.erase(listener);
    }
    absl::Status UpdateObjectListener(moqt::MoqtObjectListener* /*listener*/,
                                      const moqt::MessageParameters& /*parameters*/) override {
        return absl::OkStatus();
    }
    std::optional<moqt::Location> largest_location() const override {
        return std::nullopt;  // истории не держим
    }
    std::optional<quic::QuicTimeDelta> expiration() const override {
        return quic::QuicTimeDelta::Zero();
    }
    // chromium-156: extensions()/TrackExtensions -> properties()/TrackProperties.
    const moqt::TrackProperties& properties() const override { return properties_; }
    // Fetch датаграм-треку не нужен (fire-and-forget). В 156 +FetchResponseCallback,
    // MoqtFailedFetch удалён -> kNotSupported через callback + nullptr.
    std::unique_ptr<moqt::MoqtFetchTask> StandaloneFetch(
            moqt::Location, moqt::Location, moqt::MoqtGroupOrder,
            moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon dgram: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> RelativeFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon dgram: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> AbsoluteFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt,
                "eidolon dgram: fetch unsupported"));
        return nullptr;
    }

private:
    moqt::FullTrackName track_;
    raw_ptr<const quic::QuicClock> clock_;
    moqt::TrackProperties properties_;
    mutable std::shared_ptr<moqt::CachedObject> current_;  // «текущий» объект под SendDatagram
    mutable uint64_t current_id_ = 0;
    uint64_t next_object_id_ = 0;
    bool closed_ = false;
    absl::flat_hash_set<moqt::MoqtObjectListener*> listeners_;
};

// EidolonDatagramSubscribeVisitor: КАЖДЫЙ объект входящего датаграм-трека = одна
// датаграмма (одна UDP-посылка). НЕ конкатенируем (в отличие от надёжного визитора).
class EidolonDatagramSubscribeVisitor : public moqt::SubscribeVisitor {
public:
    explicit EidolonDatagramSubscribeVisitor(EidolonSession* sess) : sess_(sess) {}
    void OnReply(const moqt::FullTrackName& ftn,
                 std::variant<moqt::SubscribeOkData, moqt::MoqtRequestErrorInfo> response) override {
        if (std::holds_alternative<moqt::MoqtRequestErrorInfo>(response)) {
            LOG(ERROR) << "EIDOLON_DIAG: MoQT dgram subscribe REJECTED track=" << ftn.ToString();
        } else {
            LOG(INFO) << "EIDOLON_DIAG: MoQT dgram subscribe OK track=" << ftn.ToString();
        }
    }
    void OnCanAckObjects(moqt::MoqtObjectAckFunction) override {}
    void OnObjectFragment(const moqt::FullTrackName&, const moqt::PublishedObjectMetadata&,
                          absl::string_view object, uint64_t /*offset*/) override {
        EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: dgram OnObjectFragment size=" << object.size();
        sess_->EnqueueDatagramWrite(object);  // один объект -> один кадр в Go-FD
    }
    void OnPublishDone(moqt::FullTrackName) override {}
    void OnMalformedTrack(const moqt::FullTrackName&) override {}
    void OnStreamFin(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
    void OnStreamReset(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
private:
    raw_ptr<EidolonSession> sess_;
};

// Out-of-line методы EidolonSession, которым нужен полный тип EidolonTrackPublisher.
void EidolonSession::PublishUpstreamBytes(std::string_view data) {
    if (!moqt_local_pub_raw_) return;
    // КЛИЕНТСКИЙ ФЛАШ (throttle-фикс 2026-12-28, парный к серверному GSO-флашу).
    // AddBytes синхронно уведомляет MoqtSession (OnNewObjectAvailable → запись объекта
    // в WT-стрим → SendStreamData), но БЕЗ активного ScopedPacketFlusher кадр лишь
    // оседает в пакет-генераторе: реальная отправка ждёт следующего ВХОДЯЩЕГО пакета
    // (конец ProcessUdpPacket делает flush). В простое единственный входящий — серверный
    // keep-alive (~10с), поэтому upstream уходил раз в ~10с, и сервер ГОЛОДАЛ на carrier-
    // read (подтверждено инструментированием: carrier READ waited=10s/5s). Flusher здесь
    // проталкивает пакет немедленно — событийно, на g_io_thread (тот же поток, что и conn).
    if (client_moqt_conn_) {
        quic::QuicConnection::ScopedPacketFlusher flusher(client_moqt_conn_);
        moqt_local_pub_raw_->AddBytes(data);
    } else {
        moqt_local_pub_raw_->AddBytes(data);
    }
#if BUILDFLAG(IS_POSIX)
    if (moqt_local_pub_raw_->BytesInSubgroup(0) > moqt_local_pub_raw_->HighWatermark()) {
        fd_read_controller_.reset();   // backpressure: пауза чтения FD (по окну subgroup 0)
        moqt_upstream_paused_ = true;
    }
#endif
}

void EidolonSession::CloseUpstream() {
    if (moqt_local_pub_raw_) moqt_local_pub_raw_->CloseStream();
}

// Multi-stream: публикация байтов в объекты заданного subgroup'а (отдельный QUIC-стрим).
// Семантика идентична основному PublishUpstreamBytes, но AddBytes адресует subgroup, а
// backpressure паузит FD именно ЭТОГО flow (window aggregate по всем subgroup'ам).
void EidolonSession::PublishUpstreamBytes(uint64_t subgroup, std::string_view data) {
if (!moqt_local_pub_raw_) return;
if (subgroup == 0) { PublishUpstreamBytes(data); return; }  // subgroup 0 = основной путь
if (client_moqt_conn_) {
quic::QuicConnection::ScopedPacketFlusher flusher(client_moqt_conn_);
moqt_local_pub_raw_->AddBytes(subgroup, data);
} else {
moqt_local_pub_raw_->AddBytes(subgroup, data);
}
#if BUILDFLAG(IS_POSIX)
if (moqt_local_pub_raw_->BytesInSubgroup(subgroup) > moqt_local_pub_raw_->HighWatermark()) {
        auto it = flows_.find(subgroup);
        if (it != flows_.end() && it->second->read_ctl) {
            it->second->read_ctl.reset();       // backpressure: пауза чтения ЭТОГО flow-FD
            it->second->read_paused = true;
            // ResumeMoqtUpstream() (on_resumable_ продюсера) снимет паузу при падении окна.
        }
    }
#endif
}

#if BUILDFLAG(IS_POSIX)
// FIN subgroup'а + синхронный teardown канала. Зовётся с g_io_thread (из OnFlowReadable/
// TryWriteFlowFd/CloseFlowByGoFd) — НЕ со стека QUIC-ридера, поэтому reset() watcher'ов и
// CloseStream() безопасны синхронно (как основной upstream из OnFdReadable). Идемпотентно.
void EidolonSession::CloseFlowStream(uint64_t subgroup) {
    if (is_closed_) return;
    auto it = flows_.find(subgroup);
    if (it == flows_.end() || it->second->closing) return;
    FlowChannel* fc = it->second.get();
    fc->closing = true;
    if (moqt_local_pub_raw_) moqt_local_pub_raw_->CloseStream(subgroup);  // FIN по этому subgroup
    fc->read_ctl.reset();
    fc->write_ctl.reset();
    if (fc->native_fd != 0) { close(static_cast<int>(fc->native_fd)); fc->native_fd = 0; }
    LOG(INFO) << "EIDOLON_DIAG: multistream CloseFlowStream subgroup=" << subgroup
              << " remaining=" << (flows_.size() - 1);
    flows_.erase(it);  // после этого fc невалиден; все вызыватели сразу возвращаются
}

void EidolonSession::CloseFlowByGoFd(uintptr_t go_fd) {
    for (auto& entry : flows_) {
        if (entry.second && entry.second->go_fd == go_fd) {
            CloseFlowStream(entry.first);
            return;
        }
    }
}
#endif  // BUILDFLAG(IS_POSIX)

// Go датаграм-FD -> датаграм-объекты трека. Кадры [len:2 BE][payload]; один
// кадр = одна датаграмма = один AddDatagram. Неполный хвост остаётся в буфере.
void EidolonSession::OnDatagramFdReadable() {
#if BUILDFLAG(IS_POSIX)
    if (is_closed_ || datagram_fd_ == 0) return;
    std::vector<uint8_t> temp(65536);
    ssize_t n = HANDLE_EINTR(read(static_cast<int>(datagram_fd_), temp.data(), temp.size()));
    bool is_eagain = (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
    if (n > 0) {
        dgram_read_buf_.append(reinterpret_cast<char*>(temp.data()), static_cast<size_t>(n));
        size_t off = 0;
        while (dgram_read_buf_.size() - off >= 2) {
            size_t len = (static_cast<uint8_t>(dgram_read_buf_[off]) << 8) |
                         static_cast<uint8_t>(dgram_read_buf_[off + 1]);
            if (dgram_read_buf_.size() - off - 2 < len) break;  // полный payload ещё не пришёл
            if (moqt_dgram_pub_raw_ && len > 0) {
                moqt_dgram_pub_raw_->AddDatagram(
                        std::string_view(dgram_read_buf_.data() + off + 2, len));
            }
            off += 2 + len;
        }
        if (off > 0) dgram_read_buf_.erase(0, off);
    } else if (n == 0 || (n < 0 && !is_eagain)) {
        Close("DGRAM_FD_READ_EOF");
    }
#endif
}

// -------------------------------------------------------------------------
// ХЕЛПЕР ДЛЯ АСИНХРОННОГО ДОЗВОНА QUIC (Без блокировок)
// -------------------------------------------------------------------------
class QUICDialHelper : public net::QuicSessionAttempt::Delegate {
public:
    static void Start(EidolonSession* sess, const std::string& ip, const std::string& sni, uint16_t port, const std::vector<uint8_t>& token, base::WaitableEvent* event) {
        auto* dialer = new QUICDialHelper(sess, ip, sni, port, token, event);
        dialer->Run();
    }
    net::QuicSessionPool* GetQuicSessionPool() override {
        return sess_->url_context->http_transaction_factory()->GetSession()->quic_session_pool();
    }
    const net::QuicSessionAliasKey& GetKey() override { return session_alias_key_; }
    const net::NetLogWithSource& GetNetLog() override { return net_log_; }
    // chromium-159: QuicSessionAttempt::Delegate gained a new pure virtual
    // (quic_session_attempt.h:66) for post-handshake IP-pooling across concurrent
    // attempts to other resolved IPs. We dial a single pinned IP (MAP sni->ip, no
    // pooling), so return empty: pooling stays disabled, which is exactly our intent.
    std::vector<net::IPEndPoint> GetResolvedIpEndpoints() const override { return {}; }

private:
    QUICDialHelper(EidolonSession* sess, const std::string& ip, const std::string& sni, uint16_t port, const std::vector<uint8_t>& token, base::WaitableEvent* event)
            : sess_(sess), ip_(ip), sni_(sni), port_(port), token_(token), event_(event), scheme_host_port_("https", sni, port) {
        // Создаем временный ключ сессии для инициализации QuicSessionAliasKey
        net::QuicSessionKey session_key(
                net::HostPortPair(sni, port), net::PRIVACY_MODE_DISABLED, net::ProxyChain::Direct(),
                net::SessionUsage::kDestination, net::SocketTag(),
                net::NetworkAnonymizationKey(), net::SecureDnsPolicy::kAllow,
                false, false, net::handles::kInvalidNetworkHandle);

        session_alias_key_ = net::QuicSessionAliasKey(scheme_host_port_, session_key);
    }

    void Run() {
        net::URLRequestContextBuilder builder;
        builder.DisableHttpCache();

        builder.set_proxy_config_service(
                std::make_unique<net::ProxyConfigServiceFixed>(
                        net::ProxyConfigWithAnnotation::CreateDirect()
                )
        );

        builder.SetCertVerifier(
                std::make_unique<EidolonCertVerifier>(net::CertVerifier::CreateDefault(nullptr))
        );

        auto quic_context = std::make_unique<net::QuicContext>();
        quic_context->params()->supported_versions = net::DefaultSupportedQuicVersions();

        // A3 (Фаза 5): ACK-frequency — экономия радио/батареи клиента. По умолчанию
        // телефон шлёт ACK каждые 2 пакета; на видеопотоке это сотни ACK/с, которые
        // непрерывно греют передатчик и не дают модему уснуть (C-DRX). BBRv3 на
        // сервере работает от своего pacing-таймера и частые ACK ему не нужны.
        // Включаем ACK-децимацию чисто через connection-опции (своего кода в quiche
        // не требуется, серверной правки — тоже):
        //   kAFF2 (client-SENT)      → сервер по завершении handshake шлёт нам
        //                              AckFrequencyFrame (quic_connection.cc:484);
        //   kAFIA (client-INDEP)     → анонсируем min_ack_delay, т.е. РАЗРЕШАЕМ приём
        //                              управления частотой ACK (quic_session.cc:233).
        // Пинг НЕ растёт: кадр строится с reordering_threshold=1 — немедленный ACK
        // при первой же дыре в номерах (fast-retransmit цел), а max_ack_delay
        // ограничен ~0.25·RTT (kPeerAckDecimationDelay).
        quic_context->params()->connection_options.push_back(quic::kAFF2);
        quic_context->params()->client_connection_options.push_back(quic::kAFIA);

        // A5 (ОТЛОЖЕНО, опционально на будущее): явный порядок cipher-suite внешнего
        // QUIC-TLS — AES-128-GCM первым при наличии HWCAP_AES/PMULL (на ARMv8-crypto
        // AES-GCM в 2.5–3× дешевле ChaCha20 по тактам/энергии на МБ), ChaCha20 как
        // фоллбэк для чипов без AES-акселератора. НЕ включаем сейчас: ⚠️ порядок
        // cipher-suite виден в ClientHello и ДОЛЖЕН совпадать с реальным Chrome, иначе
        // уезжает отпечаток (прикрытие, §4/фаза 7). BoringSSL и так предпочитает
        // AES-GCM при аппаратном AES, так что выигрыш может быть уже получен по
        // умолчанию — включать только после сверки отпечатка с живым Chrome.

        builder.SetSpdyAndQuicEnabled(false, true);
        builder.set_quic_context(std::move(quic_context));
        sess_->url_context = builder.Build();

        net::HttpNetworkSession* http_session = sess_->url_context->http_transaction_factory()->GetSession();
        net::QuicSessionPool* quic_pool = http_session->quic_session_pool();

        net::HostPortPair host_port(sni_, port_);

        net::IPAddress ip_addr;
        if (!ip_addr.AssignFromIPLiteral(ip_)) {
            LOG(ERROR) << "EIDOLON_DIAG: QUIC bad IP literal: '" << ip_ << "' sni=" << sni_;
            Finish(false); return;
        }
        LOG(INFO) << "EIDOLON_DIAG: QUIC dialing " << ip_ << ":" << port_ << " sni=" << sni_;

        net::QuicSessionKey session_key(
                host_port, net::PRIVACY_MODE_DISABLED, net::ProxyChain::Direct(),
                net::SessionUsage::kDestination, net::SocketTag(),
                net::NetworkAnonymizationKey(), net::SecureDnsPolicy::kAllow,
                false, false, net::handles::kInvalidNetworkHandle);

        net::QuicEndpoint quic_endpoint(
                net::DefaultSupportedQuicVersions().front(),
                net::IPEndPoint(ip_addr, port_),
                net::ConnectionEndpointMetadata());

        sess_->quic_attempt = quic_pool->CreateSessionAttempt(
                this, session_key, quic_endpoint, 0,
                base::TimeTicks::Now(), base::TimeTicks::Now(),
                std::nullopt, false, {},
                net::MultiplexedSessionCreationInitiator::kUnknown, std::nullopt);

        // 1. Старт хендшейка (учитываем синхронное завершение)
        int rv = sess_->quic_attempt->Start(base::BindOnce(&QUICDialHelper::OnSessionAttemptComplete, base::Unretained(this)));
        if (rv != net::ERR_IO_PENDING) OnSessionAttemptComplete(rv);
    }

    net::QuicSessionAliasKey session_alias_key_;
    net::NetLogWithSource net_log_;

    void OnSessionAttemptComplete(int rv) {
        if (rv != net::OK || !sess_->quic_attempt->session()) {
            LOG(ERROR) << "EIDOLON_DIAG: QUIC session attempt failed rv=" << rv << " ("
                       << net::ErrorToString(rv) << ") has_session="
                       << (sess_->quic_attempt->session() != nullptr) << " sni=" << sni_
                       << " " << ip_ << ":" << port_;
            Finish(false); return;
        }

        sess_->quic_session_handle = sess_->quic_attempt->session()->CreateHandle(std::move(scheme_host_port_));
        if (!sess_->quic_session_handle || !sess_->quic_session_handle->IsConnected()) {
            LOG(ERROR) << "EIDOLON_DIAG: QUIC session handle not connected sni=" << sni_;
            Finish(false); return;
        }

        // 2. Запрос стрима (учитываем синхронное завершение)
        int stream_rv = sess_->quic_session_handle->RequestStream(
                true,
                base::BindOnce(&QUICDialHelper::OnStreamRequested, base::Unretained(this)),
                TRAFFIC_ANNOTATION_FOR_TESTS);

        if (stream_rv != net::ERR_IO_PENDING) OnStreamRequested(stream_rv);
    }

    void OnStreamRequested(int rv) {
        if (rv != net::OK) {
            LOG(ERROR) << "EIDOLON_DIAG: QUIC stream request failed rv=" << rv << " ("
                       << net::ErrorToString(rv) << ") sni=" << sni_;
            Finish(false); return;
        }
        LOG(INFO) << "EIDOLON_DIAG: QUIC stream established sni=" << sni_;

        sess_->quic_stream_handle = sess_->quic_session_handle->ReleaseStream();

        quiche::HttpHeaderBlock headers;
        headers[":method"] = "CONNECT";
        headers[":authority"] = sni_ + ":" + std::to_string(port_);
        headers[":scheme"] = "https";
        headers["user-agent"] = version_info::GetProductNameAndVersionForUserAgent();
        // Токен теперь едет в теле потока (token||flowID||padLen), а не в заголовке.
        (void)token_;
        headers["padding"] = std::string(32, '0');

        sess_->quic_stream_handle->WriteHeaders(std::move(headers), false, nullptr);

        Finish(true);
    }

    void Finish(bool success) {
        if (success) {
            sess_->StartPump();
        } else {
            sess_->Close();
        }
        event_->Signal();
        delete this;
    }

    raw_ptr<EidolonSession> sess_;
    std::string ip_;
    std::string sni_;
    uint16_t port_;
    std::vector<uint8_t> token_;
    raw_ptr<base::WaitableEvent> event_;
    url::SchemeHostPort scheme_host_port_;
};

// -------------------------------------------------------------------------
// MoQT / WebTransport-over-H3 (Фаза 1): visitor + dial helper
// -------------------------------------------------------------------------
// net::WebTransportClient уведомляет наш visitor; мы форвардим события 1:1 в
// quiche MoqtSession (он — webtransport::SessionVisitor). Набор методов совпадает.
class EidolonWtVisitor : public net::WebTransportClientVisitor {
public:
    EidolonWtVisitor(EidolonSession* sess, std::vector<uint8_t> token, base::WaitableEvent* event)
            : sess_(sess), event_(event) {
        sess_->moqt_token_ = std::move(token);
    }

    // Local Network Access: разрешаем (мы подключаемся к своему серверу).
    void OnLocalNetworkAccessCheck(const net::IPEndPoint& /*server_address*/,
                                   const net::NetLogWithSource& /*net_log*/,
                                   net::CompletionOnceCallback callback) override {
        std::move(callback).Run(net::OK);
    }
    void OnBeforeConnect(const net::IPEndPoint& /*server_address*/) override {}

    void OnConnected(scoped_refptr<net::HttpResponseHeaders> /*response_headers*/) override {
        if (sess_->is_closed_) { SignalOnce(false); return; }
        quic::WebTransportSession* wt = sess_->wt_client_->session();
        if (!wt) {
            LOG(ERROR) << "EIDOLON_DIAG: MoQT OnConnected but session()==null";
            // НЕ зовём Close() здесь: мы внутри колбэка wt_client_, а Close()
            // сбросил бы wt_client_ (delete-during-callback). Ставим только флаг —
            // teardown произойдёт при удалении EidolonSession (деструкторы членов).
            sess_->is_closed_ = true; SignalOnce(false); return;
        }
        // Отдельная alarm-factory под таймеры MoqtSession (goaway и т.п.). Мы на
        // g_io_thread — берём его task runner и Chromium-часы.
        auto alarm_factory = std::make_unique<net::QuicChromiumAlarmFactory>(
                base::SingleThreadTaskRunner::GetCurrentDefault().get(),
                quic::QuicChromiumClock::GetInstance());

        moqt::MoqtSessionCallbacks callbacks;
        EidolonSession* sess = sess_;
        callbacks.session_established_callback = [sess] {
            LOG(INFO) << "EIDOLON_DIAG: MoQT session established (peer SETUP ok)";
            if (sess->is_closed_ || !sess->moqt_session_) return;

            // P5.1 (Фаза 5) — начальный keep-alive несущей (active=15с) сразу по
            // установлению, чтобы фон/Doze не рвал сессию по idle ещё ДО того, как
            // Android-слой пришлёт первый eidolon_set_power_state. Дальше интервал
            // уточняется из Kotlin по жизненному циклу. Фаерит лишь в простое.
            if (sess->wt_client_ && sess->wt_client_->session()) {
                auto* wt0 = static_cast<quic::WebTransportHttp3*>(sess->wt_client_->session());
                quic::QuicSpdySession* qs0 = wt0->eidolon_quic_session();
                if (qs0 && qs0->connection()) {
                    // Сохраняем несущую для флаша upstream (см. PublishUpstreamBytes).
                    sess->client_moqt_conn_ = qs0->connection();
                    qs0->connection()->set_keep_alive_ping_timeout(
                            quic::QuicTime::Delta::FromMilliseconds(kEidolonKeepAliveActiveMs));
                    LOG(INFO) << "EIDOLON_DIAG: P5.1 initial keep-alive armed ("
                              << kEidolonKeepAliveActiveMs << "ms)";

                    // P5.4 — зафиксировать в логе, РЕЗЮМИРОВАЛСЯ ли TLS-handshake (короткий,
                    // из session-cache) и принял ли сервер 0-RTT early-data. Иначе «резумпция
                    // работает» нечем подтвердить рантайм-наблюдением. Клиентская сессия →
                    // crypto-stream это QuicCryptoClientStream; обе функции const.
                    const auto* ccs = static_cast<const quic::QuicCryptoClientStream*>(
                            qs0->GetCryptoStream());
                    if (ccs) {
                        LOG(INFO) << "EIDOLON_DIAG: P5.4 handshake resumption="
                                  << ccs->IsResumption() << " early_data_accepted="
                                  << ccs->EarlyDataAccepted();
                    }
                }
            }

            // --- Фаза 2: двунаправленный туннель на объектах (реактивная модель) ---
            // "u" — публикуем (вверх), "d" — подписываемся (вниз). Нативный слой прозрачен:
            // Go кладёт в FD преамбулу token‖flowID‖pad + данные, мы гоняем их как объекты.
            // WP-D (Фаза 6): namespace БОЛЬШЕ НЕ статичный {"eidolon"} — генерим правдоподобный
            // per-session (тот же генератор, что у cover), чтобы туннель и прикрытие не делились
            // на «фикс-ns vs случайный». Сервер зеркалит присланное имя (берёт tns из анонса).
            // Гейт держится на токене в преамбуле "u" (валидирует Go), не на имени namespace.
            moqt::TrackNamespace ns = EidolonPlausibleNamespace();
            moqt::FullTrackName up_track(ns, "u");
            moqt::FullTrackName down_track(ns, "d");
            absl::string_view tok_sv(reinterpret_cast<const char*>(sess->moqt_token_.data()),
                                     sess->moqt_token_.size());

            // 1. Публикуем восходящий трек: продюсер -> known-publisher -> сессии.
            auto up_pub = std::make_shared<EidolonTrackPublisher>(
                    up_track, quic::QuicChromiumClock::GetInstance(),
                    [sess] { sess->ResumeMoqtUpstream(); });
            sess->moqt_local_pub_raw_ = up_pub.get();
            sess->moqt_local_pub_ = up_pub;
            sess->moqt_known_publisher_ = std::make_unique<moqt::MoqtKnownTrackPublisher>();
            sess->moqt_known_publisher_->Add(up_pub);
            sess->moqt_session_->set_publisher(sess->moqt_known_publisher_.get());

            // Анонсируем namespace с auth-токеном -> сервер валидирует гейт и подпишется на "u".
            moqt::MessageParameters pub_params;
            pub_params.authorization_tokens.push_back(
                    moqt::AuthToken(moqt::AuthTokenType::kOutOfBand, tok_sv));
            sess->moqt_session_->PublishNamespace(
                    ns, pub_params,
                    [](std::variant<moqt::MessageParameters, moqt::MoqtRequestErrorInfo> r) {
                        LOG(INFO) << "EIDOLON_DIAG: MoQT PublishNamespace reply ok="
                                  << std::holds_alternative<moqt::MessageParameters>(r);
                    },
                    [] { LOG(INFO) << "EIDOLON_DIAG: MoQT namespace cancelled by peer"; });

            // 2. Подписка на "d": абсолютный старт (0,0) -> все байты с начала.
            sess->moqt_sub_visitor_ = std::make_unique<EidolonSubscribeVisitor>(sess);
            moqt::MessageParameters sub_params((moqt::Location(0, 0)));  // AbsoluteStart
            sub_params.set_forward(true);
            sub_params.authorization_tokens.push_back(
                    moqt::AuthToken(moqt::AuthTokenType::kOutOfBand, tok_sv));
            sess->moqt_session_->Subscribe(down_track, sess->moqt_sub_visitor_.get(), sub_params);

            // --- Фаза 4: датаграм-трек (ненадёжный путь, проксируемый UDP) ---
            // Публикуем "ud" (вверх-датаграммы) + подписываемся на "dd" (вниз).
            // Тот же namespace "eidolon" и тот же known_publisher. Включается только
            // если Go передал датаграм-FD (datagram_fd_ != 0).
            if (sess->datagram_fd_ != 0) {
                moqt::FullTrackName up_dgram(ns, "ud");
                moqt::FullTrackName down_dgram(ns, "dd");
                auto dgram_pub = std::make_shared<EidolonDatagramPublisher>(
                        up_dgram, quic::QuicChromiumClock::GetInstance());
                sess->moqt_dgram_pub_raw_ = dgram_pub.get();
                sess->moqt_dgram_pub_ = dgram_pub;
                sess->moqt_known_publisher_->Add(dgram_pub);

                sess->moqt_dgram_sub_visitor_ =
                        std::make_unique<EidolonDatagramSubscribeVisitor>(sess);
                moqt::MessageParameters dgram_sub_params((moqt::Location(0, 0)));  // AbsoluteStart
                dgram_sub_params.set_forward(true);
                dgram_sub_params.authorization_tokens.push_back(
                        moqt::AuthToken(moqt::AuthTokenType::kOutOfBand, tok_sv));
                sess->moqt_session_->Subscribe(down_dgram, sess->moqt_dgram_sub_visitor_.get(),
                                               dgram_sub_params);
                sess->StartDatagramPump();
                LOG(INFO) << "EIDOLON_DIAG: datagram-lane up: publish 'ud' + subscribe 'dd'";
            }

            // 3. Запускаем FD-насос (восходящее: FD -> объекты трека "u").
            sess->StartPump();
        };
        callbacks.session_terminated_callback =
                +[](absl::string_view e) { LOG(ERROR) << "EIDOLON_DIAG: MoQT terminated: " << e; };

        // Фикс C (quiche-156 PN-teardown): ПРИНИМАЕМ входящий PUBLISH_NAMESPACE
        // (серверный cover-анонс) вместо дефолтного reject. Дефолт слал REQUEST_ERROR,
        // в ответ сервер зовёт Fin() на свою половину PN-стрима; а клиентский
        // MoqtPublishNamespaceResponseStream::OnStreamBound() в quiche-156 НЕ ставит
        // set_allow_fin(true) (в отличие от всех прочих bidi-стримов) -> его парсер
        // читает этот легальный FIN как "Unexpected FIN on a control stream" ->
        // OnFatalError -> MoqtSession::Error -> ВСЯ сессия убита ~1 RTT после establish
        // (reliable URL-тест не успевает -> EOF). Accept шлёт REQUEST_OK (fin=false) ->
        // сервер НЕ фин-ит (Fin() лишь в RequestError-ветке) -> триггер снят. На сам
        // cover-трек НЕ подписываемся: бродкастер on-demand, стартует только на реальный
        // SUBSCRIBE трека, поэтому accept анонса не гонит cover-трафик туннельному клиенту.
        // Парный корневой фикс — set_allow_fin(true) на PN-response-стрим (patch_chromium).
        callbacks.incoming_publish_namespace_callback =
                [](const moqt::TrackNamespace&, const moqt::MessageParameters* /*params*/,
                   moqt::MoqtResponseCallback cb) {
                    if (cb == nullptr) return;  // PUBLISH_NAMESPACE_DONE: отвечать нечем
                    std::move(cb)(moqt::MessageParameters{});  // accept (REQUEST_OK, fin=false)
                };

        sess_->moqt_session_ = std::make_unique<moqt::MoqtSession>(
                wt, moqt::MoqtSessionParameters(quic::Perspective::IS_CLIENT),
                std::move(alarm_factory), std::move(callbacks));

        // WebTransport готов → запускаем MoQT (клиент шлёт свой SETUP). Данные-план
        // (publish/subscribe + FD-насос) поднимается в session_established_callback,
        // т.е. ПОСЛЕ обмена SETUP — иначе SUBSCRIBE уйдёт раньше рукопожатия MoQT.
        sess_->moqt_session_->OnSessionReady();
        LOG(INFO) << "EIDOLON_DIAG: WebTransport connected, MoQT client session created";
        SignalOnce(true);
    }

    void OnConnectionFailed(const net::WebTransportError& error) override {
        LOG(ERROR) << "EIDOLON_DIAG: WebTransport connect failed: " << error.details;
        sess_->is_closed_ = true; SignalOnce(false);  // не Close() внутри колбэка wt_client_
    }
    void OnDraining() override {}
    void OnClosed(const std::optional<net::WebTransportCloseInfo>& close_info) override {
        LOG(INFO) << "EIDOLON_DIAG: client WebTransport OnClosed code="
                  << (close_info ? close_info->code : 0) << " reason="
                  << (close_info ? close_info->reason : std::string("<none>"));
        if (sess_->moqt_session_) {
            sess_->moqt_session_->OnSessionClosed(
                    close_info ? close_info->code : 0,
                    close_info ? close_info->reason : std::string());
        }
        sess_->is_closed_ = true; SignalOnce(false);
    }
    void OnError(const net::WebTransportError& error) override {
        LOG(ERROR) << "EIDOLON_DIAG: WebTransport error: " << error.details;
        if (sess_->moqt_session_) sess_->moqt_session_->OnSessionClosed(0, error.details);
        sess_->is_closed_ = true; SignalOnce(false);
    }

    // Форвардинг в MoqtSession (webtransport::SessionVisitor).
    void OnIncomingBidirectionalStreamAvailable() override {
        if (sess_->moqt_session_) sess_->moqt_session_->OnIncomingBidirectionalStreamAvailable();
    }
    void OnIncomingUnidirectionalStreamAvailable() override {
        if (sess_->moqt_session_) sess_->moqt_session_->OnIncomingUnidirectionalStreamAvailable();
    }
    void OnDatagramReceived(std::string_view datagram) override {
        if (sess_->moqt_session_) sess_->moqt_session_->OnDatagramReceived(datagram);
    }
    void OnCanCreateNewOutgoingBidirectionalStream() override {
        if (sess_->moqt_session_) sess_->moqt_session_->OnCanCreateNewOutgoingBidirectionalStream();
    }
    void OnCanCreateNewOutgoingUnidirectionalStream() override {
        if (sess_->moqt_session_) sess_->moqt_session_->OnCanCreateNewOutgoingUnidirectionalStream();
    }
    void OnDatagramProcessed(std::optional<quic::DatagramStatus> /*status*/) override {}

private:
    void SignalOnce(bool /*success*/) {
        if (signaled_) return;
        signaled_ = true;
        if (event_) event_->Signal();
    }
    raw_ptr<EidolonSession> sess_;
    raw_ptr<base::WaitableEvent> event_;
    bool signaled_ = false;
};

class MoQTDialHelper {
public:
    static void Start(EidolonSession* sess, const std::string& ip, const std::string& sni,
                      uint16_t port, const std::vector<uint8_t>& token, base::WaitableEvent* event,
                      net::handles::NetworkHandle network_handle) {
        LOG(INFO) << "EIDOLON_DIAG: MoQTDialHelper::Start ENTER ip=" << ip
                  << " sni=" << sni << " port=" << port
                  << " network_handle=" << network_handle
                  << " on_io_thread=" << (base::SingleThreadTaskRunner::GetCurrentDefault() != nullptr);
        net::URLRequestContextBuilder builder;
        builder.DisableHttpCache();
        builder.set_proxy_config_service(
                std::make_unique<net::ProxyConfigServiceFixed>(
                        net::ProxyConfigWithAnnotation::CreateDirect()));
        builder.SetCertVerifier(
                std::make_unique<EidolonCertVerifier>(net::CertVerifier::CreateDefault(nullptr)));
        LOG(INFO) << "EIDOLON_DIAG: Start step1 cert_verifier+proxy set";

        // Пин IP (анти-DNS-poisoning): authority = sni, но резолвим sni -> ip статически.
        auto base_resolver = net::HostResolver::CreateStandaloneResolver(nullptr);
        LOG(INFO) << "EIDOLON_DIAG: Start step2 standalone resolver created";
        auto mapped_resolver = std::make_unique<net::MappedHostResolver>(std::move(base_resolver));
        mapped_resolver->AddRuleFromString("MAP " + sni + " " + ip);
        builder.set_host_resolver(std::move(mapped_resolver));
        LOG(INFO) << "EIDOLON_DIAG: Start step3 mapped resolver set (MAP " << sni << " " << ip << ")";

        auto quic_context = std::make_unique<net::QuicContext>();
        quic_context->params()->supported_versions = net::DefaultSupportedQuicVersions();
        // A3 (Фаза 5) — ACK-frequency НА БОЕВОМ MoQT-карьере. Ранее эти опции стояли
        // только в legacy QUICDialHelper (путь eidolon_dial_quic, не используется), т.е.
        // на реальной несущей ACK-децимация была ВЫКЛЮЧЕНА. InitializeQuicConfig()
        // (net/quic/quic_context.cc) переносит connection_options/client_connection_options
        // из params прямиком в QuicConfig WT-клиента, так что здесь они и нужны.
        //   kAFF2 (client-SENT)  → сервер по завершении handshake шлёт нам AckFrequencyFrame;
        //   kAFIA (client-INDEP) → анонсируем min_ack_delay (разрешаем приём управления ACK).
        // Пинг не растёт: reordering_threshold=1 (немедленный ACK на дыру, fast-retransmit
        // цел), max_ack_delay ≤ ~0.25·RTT.
        quic_context->params()->connection_options.push_back(quic::kAFF2);
        quic_context->params()->client_connection_options.push_back(quic::kAFIA);
        // M.1 (Фаза 5) — включаем DPLPMTUD (kMTUH, target 1400): quiche прощупывает путь
        // и поднимает размер пакета несущей до оптимального без фрагментации. Важно для
        // эффективности датаграм-lane/FEC (больше payload на кадр). На миграции делаем
        // ре-пробинг (см. EidolonCommitMigration).
        quic_context->params()->connection_options.push_back(quic::kMTUH);
        // EIDOLON PERF: carrier connection-option tags (CC algorithm, initial window,
        // BBR knobs). For a DOWNLOAD the server is the sender and picks its CC from the
        // options the CLIENT requests, so these connection_options are what actually drive
        // the downstream CC. Default g_cc_tags = {kB2ON,kIW50} (BBRv2 + ICWND 50); override
        // at runtime via EIDOLON_CC_TAGS for A/B without a rebuild (e.g. add B2LO to ignore
        // the loss-driven cap, TBBR for BBRv1, BBQ2/BBHI for aggressive probe-up).
        for (uint32_t t : g_cc_tags) {
            quic_context->params()->connection_options.push_back(t);
            quic_context->params()->client_connection_options.push_back(t);
        }
        // P5.1/P5.2 (Фаза 5) — idle-timeout несущей 120с (дефолт ~30с мал для Doze-
        // heartbeat до 50с). Сервер ставит столько же; эффективный idle = min(обе стороны).
        // Все keep-alive-интервалы (15/25/50с) держатся строго ниже.
        quic_context->params()->idle_connection_timeout =
                base::Seconds(kEidolonCarrierIdleTimeoutSec);
        builder.SetSpdyAndQuicEnabled(false, true);
        builder.set_quic_context(std::move(quic_context));
        // Защищаем UDP-сокеты несущей от собственного VpnService-TUN через protect(fd)
        // (bind-к-NetworkHandle в redroid = ERR_NOT_IMPLEMENTED). network_handle=0 — не
        // Android / без VPN: фабрику не ставим, идём дефолтным путём.
        if (network_handle != net::handles::kInvalidNetworkHandle) {
            builder.set_client_socket_factory(
                    std::make_unique<EidolonProtectingSocketFactory>());
            LOG(INFO) << "EIDOLON_DIAG: installed protecting socket factory (network_handle="
                      << network_handle << ")";
        }
        LOG(INFO) << "EIDOLON_DIAG: Start step4 quic context set, calling builder.Build()";
        sess->url_context = builder.Build();
        LOG(INFO) << "EIDOLON_DIAG: Start step5 URLRequestContext built ok=" << (sess->url_context != nullptr);

        GURL url("https://" + sni + ":" + std::to_string(port) + "/eidolon");
        url::Origin origin = url::Origin::Create(url);
        LOG(INFO) << "EIDOLON_DIAG: Start step6 url=" << url.spec();

        net::WebTransportParameters params;
        params.enable_web_transport_http3 = true;
        // MoQT согласует WebTransport-subprotocol = строка версии MoQT. Клиент ОБЯЗАН
        // предложить kDefaultMoqtVersion (draft18 в chromium-159; был draft16) в
        // application_protocols, иначе WT
        // согласует пустой subprotocol и клиентская MoqtSession рвёт сессию в
        // OnSessionReady: GetNegotiatedSubprotocol() != parameters_.version ->
        // "MOQT peer chose wrong subprotocol" (quiche moqt_session.cc:125-131).
        // Сервер выбирает ровно этот subprotocol в subprotocol_callback.
        params.application_protocols.push_back(std::string(moqt::kDefaultMoqtVersion));
        // Проверка сертификата WT-клиента ПОДТВЕРЖДЕНА (chromium-155
        // net/quic/dedicated_web_transport_http3_client.cc CreateProofVerifier):
        // при пустом server_certificate_fingerprints клиент строит
        // ProofVerifierChromium(context->cert_verifier(), ...) — т.е. использует
        // НАШ EidolonCertVerifier из url_context. Его override-ветка ставит
        // is_issued_by_known_root=true + cert_status=0, что удовлетворяет
        // known-root-требование ProofVerifierChromium (работает и для self-signed
        // cover). e2e подтвердил happy-path (валидный ACME-серт): "WebTransport
        // connected". Поэтому fingerprints/отдельный proof-патч НЕ нужны.
        // (Рантайм override-ветки для self-signed серта пока не прогонялся —
        // проверить, если сервер когда-нибудь отдаёт не-публичный серт.)

        sess->wt_visitor_ = std::make_unique<EidolonWtVisitor>(sess, token, event);
        LOG(INFO) << "EIDOLON_DIAG: Start step7 visitor created, calling CreateWebTransportClient";
        // Несущий QUIC-сокет защищаем от собственного VpnService-TUN через
        // protect(fd) (EidolonProtectingSocketFactory, установлена выше по
        // network_handle). Сюда передаём kInvalidNetworkHandle: bind-к-сети на
        // Android идёт через android_setsocknetwork, которого в нашей среде нет
        // (-> ERR_NOT_IMPLEMENTED). Без защиты сокет уходит в TUN и дозвон падает
        // с ERR_CONNECTION_REFUSED (TCP-линия защищена SetBeforeConnectCallback).
        sess->wt_client_ = net::CreateWebTransportClient(
                url, origin, sess->wt_visitor_.get(), net::NetworkAnonymizationKey(),
                net::handles::kInvalidNetworkHandle, sess->url_context.get(), params);
        LOG(INFO) << "EIDOLON_DIAG: Start step8 WebTransport client created ok=" << (sess->wt_client_ != nullptr);
        // P5.4 (Фаза 5) — подключаем ОБЩИЙ персистентный session-cache к crypto_config
        // этого клиента ДО Connect() (его читает TlsClientHandshaker на старте
        // handshake). Тикеты резумпции с прошлых дозвонов к тому же серверу дают
        // короткий handshake/0-RTT при re-dial после смерти несущей. Метод добавлен
        // патчем (crypto_config_ приватный); для не-Dedicated клиента — no-op.
        if (sess->wt_client_) {
            static_cast<net::DedicatedWebTransportHttp3Client*>(sess->wt_client_.get())
                    ->EidolonEnableResumption();
        }
        LOG(INFO) << "EIDOLON_DIAG: MoQT dialing " << ip << ":" << port << " sni=" << sni;
        // Connect асинхронный: event просигналит visitor из OnConnected/OnConnectionFailed.
        sess->wt_client_->Connect();
        LOG(INFO) << "EIDOLON_DIAG: Start step9 Connect() returned (async, awaiting visitor callback)";
    }
};

// -------------------------------------------------------------------------
// ХЕЛПЕР ДЛЯ АСИНХРОННОГО ДОЗВОНА TCP (Без блокировок)
// -------------------------------------------------------------------------
class TCPDialHelper {
public:
    static void Start(EidolonSession* sess, const std::string& ip, const std::string& sni, uint16_t port, const std::vector<uint8_t>& token, base::WaitableEvent* event) {
        auto* dialer = new TCPDialHelper(sess, ip, sni, port, token, event);
        dialer->Run();
    }

private:
    TCPDialHelper(EidolonSession* sess, const std::string& ip, const std::string& sni, uint16_t port, const std::vector<uint8_t>& token, base::WaitableEvent* event)
            : sess_(sess), ip_(ip), sni_(sni), port_(port), token_(token), event_(event) {}

    void Run() {
        net::IPAddress ip_addr;
        if (!ip_addr.AssignFromIPLiteral(ip_)) {
            LOG(ERROR) << "EIDOLON_DIAG: TCP bad IP literal: '" << ip_ << "' sni=" << sni_;
            Finish(false); return;
        }

        LOG(INFO) << "EIDOLON_DIAG: TCP dialing " << ip_ << ":" << port_ << " sni=" << sni_;
        auto tcp_socket = std::make_unique<net::TCPClientSocket>(
                net::AddressList(net::IPEndPoint(ip_addr, port_)), nullptr, nullptr, nullptr, net::NetLogSource(), net::handles::kInvalidNetworkHandle);

        // EIDOLON_DIAG: защищаем сокет от VpnService до connect. Колбэк вызывается
        // уже после открытия fd (socket Open), но до connect(), поэтому fd валиден.
        net::TCPClientSocket* tcp_ptr = tcp_socket.get();
        tcp_ptr->SetBeforeConnectCallback(base::BindRepeating([](net::TCPClientSocket* s) -> int {
            EidolonProtectFd(s->SocketDescriptorForTesting());
            return net::OK;
        }, base::Unretained(tcp_ptr)));

        raw_socket_ = std::move(tcp_socket);
        int rv = raw_socket_->Connect(base::BindOnce(&TCPDialHelper::OnTcpConnected, base::Unretained(this)));
        if (rv != net::ERR_IO_PENDING) OnTcpConnected(rv);
    }

    void OnTcpConnected(int rv) {
        if (rv != net::OK) {
            LOG(ERROR) << "EIDOLON_DIAG: TCP connect failed rv=" << rv << " ("
                       << net::ErrorToString(rv) << ") " << ip_ << ":" << port_;
            Finish(false); return;
        }

        // 1. Делегируем сборку всего стека (включая TransportSecurityState) билдеру
        net::URLRequestContextBuilder builder;
        builder.DisableHttpCache();

        // Явно отключаем поиск системных прокси (PAC/WPAD)
        // Явно отключаем прокси через фиксированный конфиг, чтобы не падали DCHECK при ошибках SSL
        builder.set_proxy_config_service(
                std::make_unique<net::ProxyConfigServiceFixed>(
                        net::ProxyConfigWithAnnotation::CreateDirect()
                )
        );

        // Внедряем наш кастомный верификатор
        builder.SetCertVerifier(
                std::make_unique<EidolonCertVerifier>(net::CertVerifier::CreateDefault(nullptr))
        );

        // Сохраняем контекст в сессии, чтобы он жил всё время соединения
        sess_->url_context = builder.Build();

        // 2. Извлекаем HttpNetworkSession через фабрику транзакций
        net::HttpNetworkSession* http_session =
                sess_->url_context->http_transaction_factory()->GetSession();

        // 3. Получаем легитимный, правильно инициализированный SSLClientContext!
        net::SSLClientContext* ssl_context = http_session->ssl_client_context();

        // 4. Готовим конфигурацию SSL с нашим токеном
        net::SSLConfig ssl_config;
        ssl_config.eidolon_active = true;

        // token_ теперь несёт Weaver-blob capKey(32)||D(32)||Data (clientWeaverBlob);
        // слот wire_id||MAC BoringSSL считает над key_share внутри рукопожатия (patch 2b).
        ssl_config.eidolon_secret.assign(token_.begin(), token_.end());

        // 5. Создаем SSLClientSocket штатным фабричным методом Chromium
        sess_->tcp_socket = ssl_context->CreateSSLClientSocket(
                std::move(raw_socket_),
                net::HostPortPair(sni_, port_),
                ssl_config
        );

        rv = sess_->tcp_socket->Connect(base::BindOnce(&TCPDialHelper::OnSslConnected, base::Unretained(this)));
        if (rv != net::ERR_IO_PENDING) OnSslConnected(rv);
    }

    void OnSslConnected(int rv) {
        if (rv != net::OK) {
            LOG(ERROR) << "EIDOLON_DIAG: TCP TLS handshake failed rv=" << rv << " ("
                       << net::ErrorToString(rv) << ") sni=" << sni_ << " " << ip_ << ":" << port_;
        } else {
            LOG(INFO) << "EIDOLON_DIAG: TCP TLS handshake OK sni=" << sni_;
        }
        Finish(rv == net::OK);
    }

    void Finish(bool success) {
        if (success) {
            sess_->StartPump(); // Запускаем помпу на успешном хендшейке
        } else {
            sess_->Close();
        }
        event_->Signal();
        delete this; // Самоуничтожение
    }

    raw_ptr<EidolonSession> sess_;
    std::string ip_;
    std::string sni_;
    uint16_t port_;
    std::vector<uint8_t> token_;
    raw_ptr<base::WaitableEvent> event_;
    std::unique_ptr<net::StreamSocket> raw_socket_;
};

// === СЕРВЕРНАЯ ЧАСТЬ QUIC СТРОГО ПОД ЛИНУКС ===
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)

// [EIDOLON multi-worker] K параллельных QUIC-воркеров (SO_REUSEPORT). Каждый воркер —
// свой поток + event loop + dispatcher + UDP-сокет, все на один host:port. Ядро раскидывает
// соединения по воркерам хешем 4-кортежа; соединение живёт на ОДНОМ воркере всю свою жизнь
// (детали — EIDOLON_MULTIWORKER_DESIGN.md). K=1 == прежнее однопоточное поведение.
// event_loop/gso_writer были ПРОЦЕССНЫМИ глобалами (один сервер) — теперь на воркер, т.к.
// при K>1 каждый воркер держит свой loop/writer; единый глобал клобберился и WakeUp/Flush
// попадали не в тот воркер.
struct EidolonQuicWorker {
    std::unique_ptr<base::Thread> thread;
    scoped_refptr<base::SingleThreadTaskRunner> runner;
    // Кросс-потоковый WakeUp: когда g_io_thread постит задачу ЭТОМУ воркеру, будим его loop,
    // чтобы задача исполнилась без ожидания 50мс-таймаута RunEventLoopOnce.
    raw_ptr<quic::QuicEventLoop> event_loop = nullptr;       // ставится в Run() ЭТОГО воркера
    // GSO batch-writer: принудительный Flush() сразу после downstream-объекта, иначе пакет
    // копится в GSO-буфере до следующего flush (в простое — раз в ~10с по входящему).
    raw_ptr<quic::QuicGsoBatchWriter> gso_writer = nullptr;  // ставится в Run() ЭТОГО воркера
};
// Создаётся в eidolon_init (K штук); unique_ptr => указатели на элементы стабильны (карта
// не растёт после создания), поэтому flow/pump могут хранить EidolonQuicWorker* безопасно.
static std::vector<std::unique_ptr<EidolonQuicWorker>> g_quic_workers;
// На потоке каждого воркера указывает на его контекст (ставится первым делом в Run() воркера).
// На g_io_thread и прочих потоках — nullptr.
static thread_local EidolonQuicWorker* tls_worker = nullptr;

// Кросс-потоковый WakeUp КОНКРЕТНОГО воркера (зовётся с g_io_thread ПОСЛЕ PostTask на него).
static void WakeQuicLoop(EidolonQuicWorker* w) {
    if (w && w->event_loop && w->event_loop->SupportsWakeUp()) {
        w->event_loop->WakeUp();
    }
}

// [EIDOLON multi-worker] Точная копия quic::CreateAndBindServerSocket
// (net/.../quiche/quic/core/io/quic_server_io_harness.cc) ПЛЮС SO_REUSEPORT перед bind,
// чтобы K воркеров биндили ОДИН host:port: ядро раскидывает датаграммы по сокетам хешем
// 4-кортежа, и все пакеты одного соединения всегда попадают на один сокет/воркер.
// SO_REUSEPORT обязателен на КАЖДОМ сокете, включая первый, иначе второй bind = EADDRINUSE.
// На Linux SocketFd == int (socket.h), поэтому raw setsockopt корректен. K=1 — один сокет,
// флаг безвреден. Созданный сокет уже неблокирующий, с нужными rcv/snd-буферами (Create).
static absl::StatusOr<quic::OwnedSocketFd> EidolonCreateAndBindReusePortSocket(
        const quic::QuicSocketAddress& bind_address) {
    quic::OwnedSocketFd fd(quic::QuicUdpSocketApi().Create(
            bind_address.host().AddressFamilyToInt(),
            /*receive_buffer_size=*/static_cast<int>(quic::kDefaultSocketReceiveBuffer),
            /*send_buffer_size=*/static_cast<int>(quic::kDefaultSocketReceiveBuffer)));
    if (!fd.valid()) {
        return absl::InternalError("eidolon: failed to create server socket");
    }
    int one = 1;
    if (::setsockopt(*fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
        return absl::InternalError("eidolon: SO_REUSEPORT setsockopt failed");
    }
    if (absl::Status bind_status = quic::socket_api::Bind(*fd, bind_address);
        !bind_status.ok()) {
        return bind_status;
    }
    return fd;
}

class EidolonServerStream;

class BidirectionalPump : public base::RefCountedThreadSafe<BidirectionalPump> {
public:
    BidirectionalPump(EidolonServerStream* quic_stream, scoped_refptr<base::SingleThreadTaskRunner> quic_runner,
                      EidolonQuicWorker* worker)
            : quic_stream_(quic_stream), quic_runner_(std::move(quic_runner)), worker_(worker),
              read_buf_(base::MakeRefCounted<net::IOBufferWithSize>(262144)) {}

    // Declarations only. Implementations moved below EidolonServerStream.
    void ConnectTCP(uint16_t cb_port, std::string token, std::string session_key, std::string flow_id);
    void WriteToTCP(std::string_view data);
    void DetachQUIC();

private:
    friend class base::RefCountedThreadSafe<BidirectionalPump>;
    ~BidirectionalPump() {
        // tcp_socket_ создан и обслуживается ТОЛЬКО на g_io_thread, поэтому его
        // thread_checker привязан к этому потоку. Последняя ссылка на pump может
        // упасть на g_quic_thread (стрим закрылся/сбросился раньше, чем завершился
        // TCP — напр. клиент отвалился по таймауту): тогда дефолтный деструктор
        // уничтожил бы tcp_socket_ здесь же и вызвал SocketPosix::Close() на чужом
        // потоке → DCHECK(thread_checker_.CalledOnValidThread()) FATAL
        // (socket_posix.cc:432). Поэтому передаём владение сокетом на g_io_thread,
        // где он и будет корректно закрыт. release() не трогает сам сокет (только
        // внутренний указатель unique_ptr), поэтому безопасен на любом потоке.
        if (tcp_socket_ && g_io_thread) {
            g_io_thread->task_runner()->DeleteSoon(FROM_HERE, tcp_socket_.release());
        }
    }

    void OnTCPConnect(std::string token, std::string session_key, std::string flow_id, int rv);
    void PumpTCPToQUIC();
    void OnTCPRead(int rv);
    // Все эти методы и поля живут на g_io_thread, поэтому блокировки им не нужны.
    void TryFlushTCP();
    void OnTCPWriteComplete(int rv);
    void ResetQUIC();

    base::Lock quic_lock_;
    raw_ptr<EidolonServerStream> quic_stream_;
    scoped_refptr<base::SingleThreadTaskRunner> quic_runner_;
    raw_ptr<EidolonQuicWorker> worker_ = nullptr;  // [multi-worker] воркер, которому будим loop
    std::unique_ptr<net::StreamSocket> tcp_socket_;
    scoped_refptr<net::IOBufferWithSize> read_buf_;
    // Буфер исходящих в TCP данных и флаги — только g_io_thread.
    bool tcp_connected_ = false;
    bool tcp_write_pending_ = false;
    std::string tcp_write_buf_;
};

class EidolonServerStream : public quic::QuicSpdyStream {
public:
    EidolonServerStream(quic::QuicStreamId id, quic::QuicSpdySession* session, uint16_t cb_port)
            : quic::QuicSpdyStream(id, session, quic::BIDIRECTIONAL), cb_port_(cb_port) {}

    ~EidolonServerStream() override {
        if (pump_) pump_->DetachQUIC();
    }

    void OnInitialHeadersComplete(bool fin, size_t frame_len, const quic::QuicHeaderList& header_list) override {
        quic::QuicSpdyStream::OnInitialHeadersComplete(fin, frame_len, header_list);
        LOG(INFO) << "EIDOLON_DIAG: QUIC server stream headers complete id=" << id() << " fin=" << fin;
        quiche::HttpHeaderBlock response_headers;
        response_headers[":status"] = "200";
        WriteHeaders(std::move(response_headers), false, nullptr);
        // КЛЮЧЕВОЕ: очищаем header_list_, иначе FinishedReadingHeaders()
        // (== headers_decompressed_ && header_list_.empty()) навсегда ложно, и
        // QuicSpdyStream::OnDataAvailable блокирует доставку тела (OnBodyAvailable
        // не вызывается) — DATA-кадры декодируются, но тело не отдаётся приложению.
        ConsumeHeaderList();
    }

    // EIDOLON_DIAG: виден ли вообще входящий DATA-кадр HTTP/3 на этом стриме.
    bool OnDataFrameStart(quic::QuicByteCount header_length, quic::QuicByteCount payload_length) override {
        LOG(INFO) << "EIDOLON_DIAG: QUIC server OnDataFrameStart hdr=" << header_length
                  << " payload=" << payload_length << " id=" << id();
        return quic::QuicSpdyStream::OnDataFrameStart(header_length, payload_length);
    }

    void OnBodyAvailable() override {
        LOG(INFO) << "EIDOLON_DIAG: QUIC server OnBodyAvailable entry HasBytesToRead=" << HasBytesToRead();
        // ВАЖНО: читаем ДЕКОДИРОВАННОЕ тело HTTP/3 через API QuicSpdyStream
        // (HasBytesToRead/GetReadableRegions/MarkConsumed идут в body_manager_),
        // а НЕ sequencer() напрямую. Для HTTP/3 сырой sequencer уже поглощён
        // декодером кадров, поэтому sequencer()->HasBytesToRead() ложен и
        // прежний цикл никогда не выполнялся → ForwardToGo не вызывался.
        while (HasBytesToRead()) {
            struct iovec iov;
            if (GetReadableRegions(&iov, 1) == 0) break;
            std::string_view data(static_cast<const char*>(iov.iov_base), iov.iov_len);

            if (!flow_id_read_) {
                buffer_.append(data);
                MarkConsumed(iov.iov_len);
                LOG(INFO) << "EIDOLON_DIAG: QUIC server body chunk=" << iov.iov_len << " buffered=" << buffer_.size();

                if (buffer_.size() >= 50) {
                    uint16_t pad_len = (static_cast<uint8_t>(buffer_[48]) << 8) | static_cast<uint8_t>(buffer_[49]);
                    if (buffer_.size() >= 50u + pad_len) {
                        std::string token = buffer_.substr(0, 32);
                        std::string flow_id = buffer_.substr(32, 16);
                        flow_id_read_ = true;

                        uint8_t key[32] = {0};

                        quic::QuicCryptoStream* crypto_stream = const_cast<quic::QuicCryptoStream*>(session()->GetCryptoStream());
                        if (crypto_stream) {
                            std::string exported;
                            if (crypto_stream->ExportKeyingMaterial("eidolon-traffic-key", "", 32, &exported)) {
                                memcpy(key, exported.data(), 32);
                            }
                        }

                        ForwardToGo(token, std::string((char*)key, 32), flow_id);

                        if (buffer_.size() > 50u + pad_len) {
                            if (pump_) pump_->WriteToTCP(buffer_.substr(50 + pad_len));
                            else leftover_data_ = buffer_.substr(50 + pad_len);
                        }
                        buffer_.clear();
                    }
                }
            } else {
                if (pump_) pump_->WriteToTCP(data);
                else leftover_data_.append(data);
                MarkConsumed(iov.iov_len);
            }
        }
        if (sequencer()->IsClosed()) OnFinRead();
    }

private:
    void ForwardToGo(const std::string& token, const std::string& session_key, const std::string& flow_id) {
        // Weaver W1 #4 §9 — JA4 ПЕРВЫМ: если отпечаток хендшейка не в allow-set, НЕ
        // поднимаем туннель-lane. Клиент остаётся с анонсированным cover-треком
        // (redirect-to-cover). Это per-stream отказ ПОСЛЕ успешного хендшейка —
        // никакого TLS-alert/закрытия соединения, порт НЕ демаскируется. Токен
        // (Go acceptMetaLoop) — резервный второй слой. allow-set выкл => всегда false.
        {
            // Weaver W1 #4 §9-fix (F4): ключ вердикта — СТАБИЛЬНЫЙ указатель QuicConnection,
            // идентичный в observe (на хендшейке) и здесь (на туннель-lane). Раньше ключом был
            // session()->connection_id(), но server connection-id МЕНЯЕТСЯ между хендшейком и
            // первым стримом (и на раннем EarlySelectCert он ещё не финальный/пустой), поэтому
            // ключ записи ≠ ключ чтения и гейт JA4/SNI НИКОГДА не срабатывал (decoy был no-op).
            auto* __eid_conn = session()->connection();
            if (EidolonJA4ConnDenied(std::string(reinterpret_cast<const char*>(&__eid_conn), sizeof(__eid_conn)))) {
                LOG(INFO) << "EIDOLON_DIAG: QUIC JA4/SNI deny -> tunnel lane withheld (cover-only)";
                Reset(quic::QUIC_STREAM_CANCELLED);  // benign per-stream RST (не TLS-alert)
                return;
            }
        }
        LOG(INFO) << "EIDOLON_DIAG: QUIC server ForwardToGo cb_port=" << cb_port_
                  << " token_prefix=" << (token.size() >= 2 ? (int)(uint8_t)token[0] : -1);
        pump_ = base::MakeRefCounted<BidirectionalPump>(this, base::SingleThreadTaskRunner::GetCurrentDefault(), tls_worker);
        g_io_thread->task_runner()->PostTask(FROM_HERE,
                                             base::BindOnce(&BidirectionalPump::ConnectTCP, pump_, cb_port_, token, session_key, flow_id));

        if (!leftover_data_.empty()) {
            pump_->WriteToTCP(leftover_data_);
            leftover_data_.clear();
        }
    }

    uint16_t cb_port_;
    bool flow_id_read_ = false;
    std::string buffer_;
    std::string leftover_data_;
    scoped_refptr<BidirectionalPump> pump_;
};

// =====================================================================
// Реализации методов BidirectionalPump
// =====================================================================

void BidirectionalPump::ConnectTCP(uint16_t cb_port, std::string token, std::string session_key, std::string flow_id) {
    net::IPAddress ip;
    (void)ip.AssignFromIPLiteral("127.0.0.1"); // <-- ИСПРАВЛЕН ВАРНИНГ [[nodiscard]]

    LOG(INFO) << "EIDOLON_DIAG: QUIC server ConnectTCP -> 127.0.0.1:" << cb_port;
    tcp_socket_ = std::make_unique<net::TCPClientSocket>(
            net::AddressList(net::IPEndPoint(ip, cb_port)), nullptr, nullptr, nullptr, net::NetLogSource(), net::handles::kInvalidNetworkHandle);

    int rv = tcp_socket_->Connect(base::BindOnce(&BidirectionalPump::OnTCPConnect, base::RetainedRef(this), token, session_key, flow_id));
    if (rv != net::ERR_IO_PENDING) OnTCPConnect(token, session_key, flow_id, rv);
}

void BidirectionalPump::WriteToTCP(std::string_view data) {
    // Направление QUIC -> TCP. Буферизуем на g_io_thread; реальная запись — через
    // TryFlushTCP, которая держит не более одной незавершённой записи за раз.
    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](scoped_refptr<BidirectionalPump> self, std::string d) {
        self->tcp_write_buf_.append(d);
        self->TryFlushTCP();
    }, base::RetainedRef(this), std::string(data)));
}

void BidirectionalPump::DetachQUIC() {
    base::AutoLock lock(quic_lock_);
    quic_stream_ = nullptr;
}

void BidirectionalPump::OnTCPConnect(std::string token, std::string session_key, std::string flow_id, int rv) {
    LOG(INFO) << "EIDOLON_DIAG: QUIC server cb_port connect rv=" << rv << " (" << net::ErrorToString(rv) << ")";
    if (rv != net::OK) {
        // Подключение к ядру не удалось — рвём QUIC-поток, иначе клиент висит.
        tcp_socket_.reset();
        ResetQUIC();
        return;
    }
    tcp_connected_ = true;
    // meta (token||session_key||flow_id) обязана уйти первой, до любых данных.
    tcp_write_buf_.insert(0, token + session_key + flow_id);
    TryFlushTCP();
    PumpTCPToQUIC();
}

void BidirectionalPump::TryFlushTCP() {
    if (!tcp_connected_ || tcp_write_pending_ || tcp_write_buf_.empty() || !tcp_socket_) {
        return;
    }
    tcp_write_pending_ = true;
    auto io_buf = base::MakeRefCounted<net::StringIOBuffer>(tcp_write_buf_);
    int rv = tcp_socket_->Write(io_buf.get(), static_cast<int>(tcp_write_buf_.size()),
                                base::BindOnce(&BidirectionalPump::OnTCPWriteComplete, base::RetainedRef(this)),
                                TRAFFIC_ANNOTATION_FOR_TESTS);
    if (rv != net::ERR_IO_PENDING) OnTCPWriteComplete(rv);
}

void BidirectionalPump::OnTCPWriteComplete(int rv) {
    tcp_write_pending_ = false;
    if (rv <= 0) {
        tcp_socket_.reset();
        ResetQUIC();
        return;
    }
    // Возможна частичная запись: убираем записанное и продолжаем с остатком.
    tcp_write_buf_.erase(0, static_cast<size_t>(rv));
    TryFlushTCP();
}

void BidirectionalPump::ResetQUIC() {
    quic_runner_->PostTask(FROM_HERE, base::BindOnce([](scoped_refptr<BidirectionalPump> self) {
        base::AutoLock lock(self->quic_lock_);
        if (self->quic_stream_) {
            self->quic_stream_->Reset(quic::QUIC_STREAM_CANCELLED);
        }
    }, base::RetainedRef(this)));
    WakeQuicLoop(worker_);
}

void BidirectionalPump::PumpTCPToQUIC() {
    if (!tcp_socket_) return;
    int rv = tcp_socket_->Read(read_buf_.get(), read_buf_->size(),
                               base::BindOnce(&BidirectionalPump::OnTCPRead, base::RetainedRef(this)));
    if (rv != net::ERR_IO_PENDING) OnTCPRead(rv);
}

void BidirectionalPump::OnTCPRead(int rv) {
    // EIDOLON_DIAG: обратный путь Go -> cb_port -> QUIC. rv>0 = байты ответа ядра.
    EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: QUIC server OnTCPRead rv=" << rv
              << (rv > 0 ? std::string() : (" (" + net::ErrorToString(rv) + ")"));
    if (rv <= 0) {
        tcp_socket_.reset();
        ResetQUIC();
        return;
    }

    // Следующее чтение запускаем только ПОСЛЕ отдачи порции в QUIC (back-pressure):
    // иначе при медленном QUIC-пире очередь задач с 64-КБ копиями росла бы без предела.
    quic_runner_->PostTask(FROM_HERE, base::BindOnce([](scoped_refptr<BidirectionalPump> self, std::string d) {
        {
            base::AutoLock lock(self->quic_lock_);
            if (self->quic_stream_ == nullptr) {
                LOG(INFO) << "EIDOLON_DIAG: QUIC server WriteOrBufferBody SKIPPED (stream gone) bytes=" << d.size();
                return; // поток уже отвалился — читать дальше незачем
            }
            EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: QUIC server WriteOrBufferBody -> client bytes=" << d.size();
            self->quic_stream_->WriteOrBufferBody(d, false);
        }
        g_io_thread->task_runner()->PostTask(
            FROM_HERE, base::BindOnce(&BidirectionalPump::PumpTCPToQUIC, self));
    }, base::RetainedRef(this), std::string(read_buf_->data(), rv)));
    WakeQuicLoop(worker_);
}

class EidolonServerSession : public quic::QuicSimpleServerSession {
public:
    EidolonServerSession(const quic::QuicConfig& config, const quic::ParsedQuicVersionVector& supported_versions,
                         quic::QuicConnection* connection, quic::QuicSession::Visitor* visitor,
                         quic::QuicCryptoServerStreamBase::Helper* helper, const quic::QuicCryptoServerConfig* crypto_config,
                         quic::QuicCompressedCertsCache* compressed_certs_cache, quic::QuicSimpleServerBackend* backend,
                         uint16_t cb_port)
            : quic::QuicSimpleServerSession(config, supported_versions, connection, visitor, helper, crypto_config, compressed_certs_cache, backend),
              cb_port_(cb_port) {}

protected:
    quic::QuicSpdyStream* CreateIncomingStream(quic::QuicStreamId id) override {
        if (!ShouldCreateIncomingStream(id)) return nullptr;
        LOG(INFO) << "EIDOLON_DIAG: QUIC server incoming stream id=" << id;
        auto* stream = new EidolonServerStream(id, this, cb_port_);
        ActivateStream(absl::WrapUnique(stream));
        return stream;
    }
private:
    uint16_t cb_port_;
};

class EidolonDispatcher : public quic::QuicSimpleDispatcher {
public:
    EidolonDispatcher(const quic::QuicConfig* config, const quic::QuicCryptoServerConfig* crypto_config,
                      quic::QuicVersionManager* version_manager, std::unique_ptr<quic::QuicConnectionHelperInterface> helper,
                      std::unique_ptr<quic::QuicCryptoServerStreamBase::Helper> session_helper,
                      std::unique_ptr<quic::QuicAlarmFactory> alarm_factory, quic::QuicSimpleServerBackend* backend,
                      uint8_t expected_server_connection_id_length, quic::ConnectionIdGeneratorInterface& generator,
                      uint16_t cb_port)
            : quic::QuicSimpleDispatcher(config, crypto_config, version_manager, std::move(helper), std::move(session_helper),
                                         std::move(alarm_factory), backend, expected_server_connection_id_length, generator),
              cb_port_(cb_port) {}

protected:
    std::unique_ptr<quic::QuicSession> CreateQuicSession(
            quic::QuicConnectionId connection_id, const quic::QuicSocketAddress& self_address,
            const quic::QuicSocketAddress& peer_address, absl::string_view alpn,
            const quic::ParsedQuicVersion& version, const quic::ParsedClientHello& parsed_chlo,
            quic::ConnectionIdGeneratorInterface& connection_id_generator) override {

        LOG(INFO) << "EIDOLON_DIAG: QUIC server session created peer=" << peer_address.ToString()
                  << " alpn=" << std::string(alpn) << " version=" << version;

        quic::QuicConnection* connection = new quic::QuicConnection(
                connection_id, self_address, peer_address, helper(), alarm_factory(), writer(),
                false, quic::Perspective::IS_SERVER, {version}, connection_id_generator);

        auto session = std::make_unique<EidolonServerSession>(
                config(), GetSupportedVersions(), connection, this, session_helper(),
                crypto_config(), compressed_certs_cache(), server_backend(), cb_port_);
        session->Initialize();
        return session;
    }
private:
    uint16_t cb_port_;
};

class EidolonServer : public quic::QuicServer {
public:
    EidolonServer(std::unique_ptr<quic::ProofSource> proof_source, quic::QuicSimpleServerBackend* backend, uint16_t cb_port)
            : quic::QuicServer(std::move(proof_source), nullptr, backend), cb_port_(cb_port) {}

protected:
    quic::QuicDispatcher* CreateQuicDispatcher() override {
        return new EidolonDispatcher(
                &config(), &crypto_config(), version_manager(),
                std::make_unique<quic::QuicDefaultConnectionHelper>(),
                std::make_unique<quic::QuicSimpleCryptoServerStreamHelper>(),
                event_loop()->CreateAlarmFactory(), server_backend(),
                expected_server_connection_id_length(), connection_id_generator(), cb_port_);
    }
private:
    uint16_t cb_port_;
};

class QUICListenHelper {
public:
    static void Start(const std::string& host, uint16_t port, uint16_t cb_port) {
        auto* listener = new QUICListenHelper(host, port, cb_port);
        // Запускаем серверный QUIC на выделенном потоке с SingleThreadTaskRunner,
        // а НЕ на ThreadPool: иначе OnBodyAvailable/ForwardToGo падают на
        // SingleThreadTaskRunner::GetCurrentDefault(), а постленные на QUIC-поток
        // задачи (запись в стрим) некому исполнять.
        // [multi-worker] сырой QUIC-лейн (не основная несущая) — на воркере 0.
        g_quic_workers[0]->runner->PostTask(
                FROM_HERE, base::BindOnce(&QUICListenHelper::Run, base::Unretained(listener)));
    }

private:
    QUICListenHelper(const std::string& host, uint16_t port, uint16_t cb_port)
            : host_(host), port_(port), cb_port_(cb_port) {}

    void Run() {
        tls_worker = g_quic_workers[0].get();  // [multi-worker] сырой QUIC-лейн на воркере 0
        backend_ = std::make_unique<quic::QuicMemoryCacheBackend>();

        auto proof_source = std::make_unique<net::ProofSourceChromium>();
        // ВАЖНО: Инициализация сертификатов, иначе Chromium аппаратно сбросит ClientHello
        if (!proof_source->Initialize(
                base::FilePath(FILE_PATH_LITERAL("cert.pem")),
                base::FilePath(FILE_PATH_LITERAL("key.pem")),
                base::FilePath(FILE_PATH_LITERAL("")))) {
            LOG(ERROR) << "eidolon: QUIC proof source Initialize failed (cert.pem/key.pem not found or invalid)";
            delete this;
            return;
        }

        server_ = std::make_unique<EidolonServer>(std::move(proof_source), backend_.get(), cb_port_);

        quic::QuicIpAddress ip;
        if (!ip.FromString(host_)) {
            LOG(ERROR) << "eidolon: QUIC listen host parse failed: " << host_;
            delete this;
            return;
        }
        quic::QuicSocketAddress address(ip, port_);

        if (!server_->CreateUDPSocketAndListen(address)) {
            LOG(ERROR) << "eidolon: QUIC CreateUDPSocketAndListen failed on " << host_ << ":" << port_;
            delete this;
            return;
        }
        LOG(INFO) << "EIDOLON_DIAG: QUIC server listening (pumped) on " << host_ << ":" << port_;
        tls_worker->event_loop = server_->event_loop();  // [multi-worker] на воркер (не глобал)
        // Вместо блокирующего HandleEventsForever крутим event loop самоперепостящейся
        // задачей: WaitForEvents = RunEventLoopOnce(50мс), между итерациями g_quic_thread
        // исполняет постленные задачи (запись в QUIC-стрим, reset). Объект живёт, пока
        // крутится помпа (не delete this).
        PumpOnce();
    }

    void PumpOnce() {
        if (!server_) return;
        server_->WaitForEvents();
        base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
                FROM_HERE, base::BindOnce(&QUICListenHelper::PumpOnce, base::Unretained(this)));
    }

    std::unique_ptr<quic::QuicMemoryCacheBackend> backend_;
    std::unique_ptr<EidolonServer> server_;
    std::string host_;
    uint16_t port_;
    uint16_t cb_port_;
};

// =====================================================================
// MoQT-СЕРВЕР (Фаза 2): WebTransport-over-H3 + MoQT, мост к cb_port
// =====================================================================
// Зеркалит QUIC-путь (EidolonServerStream + BidirectionalPump), но несущая —
// WebTransport/MoQT. Одна MoqtSession = один flow. Натив прозрачен: преамбулу
// token‖flowID‖padLen‖pad читаем из первых байт восходящего трека "u" (её
// авторитетно валидирует Go по 80-байтовой meta). sessionKey = TLS-экспортер
// несущей QUIC-сессии ("eidolon-traffic-key"), как в QUIC/TCP-путях.

// Мост одной сессии: "u" объекты -> cb_port TCP; cb_port TCP -> "d" объекты.
// down_pub_/session_ трогаем только на g_quic_thread; tcp_* — только на g_io_thread.
class EidolonMoqtFlow : public base::RefCountedThreadSafe<EidolonMoqtFlow> {
public:
    EidolonMoqtFlow(uint16_t cb_port, EidolonTrackPublisher* down_pub, moqt::MoqtSession* session,
                    std::shared_ptr<std::string> dgram_token = nullptr, uint64_t subgroup = 0)
            : cb_port_(cb_port), down_pub_(down_pub), session_(session),
              subgroup_(subgroup), dgram_token_(std::move(dgram_token)),
              read_buf_(base::MakeRefCounted<net::IOBufferWithSize>(262144)) {
        // [multi-worker] захватываем контекст воркера: ctor исполняется на воркере, принявшем
        // сессию; io→quic посты этого flow'а должны идти именно на него.
        worker_ = tls_worker;
    }

    // [g_quic_thread] Coordinator (upstream visitor) подписывается на закрытие этого flow'а
    // (cb_port/target закрылся) — чтобы снять subgroup>0 из карты. Для subgroup 0 не зовётся.
    void SetOnClosed(base::RepeatingCallback<void(uint64_t)> cb) { on_closed_ = std::move(cb); }

    // [g_quic_thread] Колбэк после разбора преамбулы (dgram_token готов) -> ранний коннект
    // датаграм-cb_port. Если преамбула уже разобрана к моменту установки — вызываем сразу.
    void SetOnPreambleParsed(base::RepeatingClosure cb) {
        on_preamble_parsed_ = std::move(cb);
        if (preamble_done_ && on_preamble_parsed_) on_preamble_parsed_.Run();
    }

    // [g_quic_thread] Байты восходящего трека "u".
    void OnUpstreamBytes(std::string_view data) {
        if (!preamble_done_) {
            buffer_.append(data);
            // Преамбула Фазы 4: token(32)‖flowID(16)‖dgramToken(32)‖padLen(2)‖pad.
            if (buffer_.size() >= 82) {
                uint16_t pad_len = (static_cast<uint8_t>(buffer_[80]) << 8) |
                                   static_cast<uint8_t>(buffer_[81]);
                if (buffer_.size() >= 82u + pad_len) {
                    std::string token = buffer_.substr(0, 32);
                    std::string flow_id = buffer_.substr(32, 16);
                    std::string dgram_token = buffer_.substr(48, 32);  // Фаза 4: токен датаграм-дорожки
                    std::string key = ExportKey();                 // sessionKey (TLS-экспортер)
                    std::string rest = buffer_.substr(82 + pad_len);
                    if (dgram_token_) *dgram_token_ = dgram_token;  // отдаём датаграм-flow'у (тот же peer)
                    preamble_done_ = true;
                    buffer_.clear();
                    LOG(INFO) << "EIDOLON_DIAG: MoQT server preamble ok -> cb_port=" << cb_port_;
                    g_io_thread->task_runner()->PostTask(
                            FROM_HERE, base::BindOnce(&EidolonMoqtFlow::ConnectTCP,
                                                      base::RetainedRef(this), token, key, flow_id, rest));
                    if (on_preamble_parsed_) on_preamble_parsed_.Run();  // ранний коннект датаграм-cb_port
                    // EIDOLON PERF-DIAG: begin carrier BBR-state sampling for this download
                    // (g_quic_thread; stops itself when the session detaches).
                    if (g_diag_stats.load(std::memory_order_relaxed)) {
                        base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
                                FROM_HERE,
                                base::BindOnce(&EidolonMoqtFlow::LogCarrierStats, base::RetainedRef(this)),
                                base::Milliseconds(250));
                    }
                }
            }
            return;
        }
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtFlow::WriteToTCP,
                                          base::RetainedRef(this), std::string(data)));
    }
    void OnUpstreamFin() {}

    // [g_quic_thread] "d"-паблишер освободил доставленное (окно ниже low) -> снова читаем cb_port.
    void ResumeDownstream() {
        if (!downstream_paused_) return;
        downstream_paused_ = false;
        feed_wm_paused_.store(false);  // Round 3: let g_io_thread read again
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtFlow::PumpTCPToDownstream, base::RetainedRef(this)));
    }

    // [g_quic_thread] Сессия уходит: больше не трогаем down_pub_/session_.
    void Detach() { down_pub_ = nullptr; session_ = nullptr; }

private:
    friend class base::RefCountedThreadSafe<EidolonMoqtFlow>;
    ~EidolonMoqtFlow() {
        // tcp_socket_ создаётся/живёт на g_io_thread — закрываем его там же.
        if (tcp_socket_ && g_io_thread) {
            g_io_thread->task_runner()->DeleteSoon(FROM_HERE, tcp_socket_.release());
        }
    }

    // [g_quic_thread] Экспорт keying material несущей QUIC-сессии под WebTransport.
    std::string ExportKey() {
        std::string out;
        if (!session_ || !session_->session()) return out;
        auto* wt = static_cast<quic::WebTransportHttp3*>(session_->session());
        quic::QuicSpdySession* qs = wt->eidolon_quic_session();
        const quic::QuicCryptoStream* cs = qs ? qs->GetCryptoStream() : nullptr;
        if (cs) {
            const_cast<quic::QuicCryptoStream*>(cs)->ExportKeyingMaterial(
                    "eidolon-traffic-key", "", 32, &out);
        }
        return out;
    }

    // [g_quic_thread] EIDOLON PERF-DIAG: periodic carrier BBR-state during a download.
    // Reads the carrier QUIC connection (same path as ExportKey) and logs the exact
    // levers that determine send rate: bandwidth estimate, cwnd vs bytes-in-flight
    // (fill ratio < 1 => sender app-limited / can't fill the window => send-path bound;
    // fill ~1 with low bw+lost>0 => BBRv2 loss-cap; fill ~1, lost=0 => BBR under-measured),
    // smoothed/min RTT, loss, ECN-CE, and the g_quic_thread pump cadence. Reposts every
    // 250 ms while the session lives; stops when the flow detaches (session_==null).
    void LogCarrierStats() {
        if (!session_ || !session_->session()) return;  // detached -> stop
        auto* wt = static_cast<quic::WebTransportHttp3*>(session_->session());
        quic::QuicSpdySession* qs = wt->eidolon_quic_session();
        quic::QuicConnection* conn = qs ? qs->connection() : nullptr;
        if (conn) {
            const quic::QuicConnectionStats& cs = conn->GetStats();
            const quic::QuicSentPacketManager& spm = conn->sent_packet_manager();
            const int64_t bw = spm.BandwidthEstimate().ToBytesPerSecond();
            const uint64_t cwnd = static_cast<uint64_t>(spm.GetCongestionWindowInBytes());
            const uint64_t infl = static_cast<uint64_t>(spm.GetBytesInFlight());
            const quic::RttStats* rtt = spm.GetRttStats();
            const int64_t srtt = rtt ? rtt->smoothed_rtt().ToMicroseconds() : 0;
            const int64_t mrtt = rtt ? rtt->min_rtt().ToMicroseconds() : 0;
            LOG(INFO) << "EIDOLON_DIAG: CARRIER[srv] bw=" << (bw > 0 ? bw : 0) << "B/s"
                      << " cwnd=" << cwnd << " inflight=" << infl
                      << " fill=" << (cwnd ? static_cast<double>(infl) / static_cast<double>(cwnd) : 0.0)
                      << " srtt_us=" << srtt << " minrtt_us=" << mrtt
                      << " lost=" << cs.packets_lost << " sent=" << cs.packets_sent
                      << " ecnCE=" << cs.num_ecn_marks_received.ce
                      << " pump_iters=" << g_pump_iters.load(std::memory_order_relaxed)
                      << " pump_busy_us=" << g_pump_busy_us.load(std::memory_order_relaxed)
                      // Round 3: feed cadence. feed_objs/feed_bytes cumulative (diff to get
                      // publish rate); feed_inflight shows the pipeline is actually filling;
                      // feed_pauses rising => the client (not the feed) is the bottleneck.
                      << " feed_objs=" << g_feed_objs.load(std::memory_order_relaxed)
                      << " feed_bytes=" << g_feed_bytes.load(std::memory_order_relaxed)
                      << " feed_inflight=" << feed_inflight_.load()
                      << " feed_pipeline=" << g_feed_pipeline.load(std::memory_order_relaxed)
                      << " feed_pauses=" << g_feed_pauses.load(std::memory_order_relaxed);
        }
        base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtFlow::LogCarrierStats, base::RetainedRef(this)),
                base::Milliseconds(250));
    }

    // [g_io_thread]
    void ConnectTCP(std::string token, std::string key, std::string flow_id, std::string rest) {
        net::IPAddress ip;
        (void)ip.AssignFromIPLiteral("127.0.0.1");
        tcp_socket_ = std::make_unique<net::TCPClientSocket>(
                net::AddressList(net::IPEndPoint(ip, cb_port_)), nullptr, nullptr, nullptr,
                net::NetLogSource(), net::handles::kInvalidNetworkHandle);
        // meta(88)=token‖key‖flowID‖subgroup(8 BE), затем данные. Fix B: subgroup_ едет в meta,
        // чтобы Go валидировал reliable-токен с context=CtxMoQTReliable‖BE8(subgroup) (для
        // subgroup>0). subgroup 0 / одно-streamовый путь: Go игнорит поле (plain-context).
        unsigned char sg_be[8];
        uint64_t sg_tmp = subgroup_;
        for (int i = 7; i >= 0; --i) { sg_be[i] = static_cast<unsigned char>(sg_tmp & 0xff); sg_tmp >>= 8; }
        tcp_write_buf_ = token + key + flow_id +
                         std::string(reinterpret_cast<char*>(sg_be), 8) + rest;
        int rv = tcp_socket_->Connect(
                base::BindOnce(&EidolonMoqtFlow::OnTCPConnect, base::RetainedRef(this)));
        if (rv != net::ERR_IO_PENDING) OnTCPConnect(rv);
    }
    void OnTCPConnect(int rv) {
        LOG(INFO) << "EIDOLON_DIAG: MoQT server cb_port connect rv=" << rv;
        if (rv != net::OK) { OnCbClosed(); return; }
        tcp_connected_ = true;
        TryFlushTCP();
        PumpTCPToDownstream();
    }
    void WriteToTCP(std::string data) {
        tcp_write_buf_.append(data);
        TryFlushTCP();
    }
    void TryFlushTCP() {
        if (!tcp_connected_ || tcp_write_pending_ || tcp_write_buf_.empty() || !tcp_socket_) return;
        tcp_write_pending_ = true;
        auto io_buf = base::MakeRefCounted<net::StringIOBuffer>(tcp_write_buf_);
        int rv = tcp_socket_->Write(io_buf.get(), static_cast<int>(tcp_write_buf_.size()),
                base::BindOnce(&EidolonMoqtFlow::OnTCPWriteComplete, base::RetainedRef(this)),
                TRAFFIC_ANNOTATION_FOR_TESTS);
        if (rv != net::ERR_IO_PENDING) OnTCPWriteComplete(rv);
    }
    void OnTCPWriteComplete(int rv) {
        tcp_write_pending_ = false;
        if (rv <= 0) { OnCbClosed(); return; }
        tcp_write_buf_.erase(0, static_cast<size_t>(rv));
        TryFlushTCP();
    }
    // [g_io_thread] cb_port/target закрылся (EOF/ошибка/коннект не удался). Для subgroup>0
    // это конец ОДНОГО inner-flow: FIN'им нисходящий subgroup на g_quic_thread и просим
    // coordinator снять flow из карты. Для subgroup 0 (дефолтный smux-путь) поведение
    // прежнее: просто освобождаем сокет — весь мультиплекс и "d" закрывает teardown сессии.
    void OnCbClosed() {
        if (cb_closed_) return;
        cb_closed_ = true;
        tcp_socket_.reset();
        if (subgroup_ == 0) return;  // default single-stream path — без per-subgroup FIN
        worker_->runner->PostTask(  // [multi-worker] на воркер ЭТОГО flow'а
                FROM_HERE, base::BindOnce(&EidolonMoqtFlow::FinDownstreamOnQuic, base::RetainedRef(this)));
        WakeQuicLoop(worker_);
    }
    // [g_quic_thread] FIN "d"-subgroup (клиент закроет inner-conn) + убрать flow из карты.
    void FinDownstreamOnQuic() {
        if (down_pub_) down_pub_->CloseStream(subgroup_);
        if (on_closed_) on_closed_.Run(subgroup_);
    }
    // [g_io_thread] Issue a cb_port read if allowed. Gated by three bounds (Round 3 §9):
    //   (1) tcp_read_pending_ — only one Read outstanding at a time;
    //   (2) feed_wm_paused_   — publisher window over high-watermark (slow client);
    //   (3) feed_inflight_ < g_feed_pipeline — bounded read-ahead depth.
    // With depth=1 this reproduces the old serialized one-chunk ping-pong exactly.
    void PumpTCPToDownstream() {
        if (!tcp_socket_ || tcp_read_pending_) return;
        if (feed_wm_paused_.load()) return;
        if (feed_inflight_.load() >= g_feed_pipeline.load(std::memory_order_relaxed)) return;
        tcp_read_pending_ = true;
        int rv = tcp_socket_->Read(read_buf_.get(), read_buf_->size(),
                base::BindOnce(&EidolonMoqtFlow::OnTCPRead, base::RetainedRef(this)));
        if (rv != net::ERR_IO_PENDING) OnTCPRead(rv);
    }
    void OnTCPRead(int rv) {
        tcp_read_pending_ = false;
        if (rv <= 0) { OnCbClosed(); return; }
        feed_inflight_.fetch_add(1);
        // Отдаём порцию в "d"-паблишер на g_quic_thread; больше НЕ ждём round-trip, чтобы
        // читать следующую (Round 3: читаем вперёд до g_feed_pipeline чанков — ниже).
        worker_->runner->PostTask(  // [multi-worker] на воркер ЭТОГО flow'а
                FROM_HERE, base::BindOnce([](scoped_refptr<EidolonMoqtFlow> self, std::string d) {
                    if (self->down_pub_) self->down_pub_->AddBytes(self->subgroup_, d);  // subgroup 0 == AddBytes(d)
                    g_feed_objs.fetch_add(1, std::memory_order_relaxed);
                    g_feed_bytes.fetch_add(d.size(), std::memory_order_relaxed);
                    // ПРОПИХ downstream СРАЗУ (throttle-фикс 2026-12-28): AddBytes синхронно
                    // уведомляет MoqtSession (OnNewObjectAvailable → запись объекта в стрим →
                    // пакет в GSO-буфер). Без явного Flush пакет висит в GSO до следующего
                    // flush, а тот в простое запускается лишь обработкой входящего → отдача
                    // раз в ~10с (по keep-alive клиента). Flush здесь, на g_quic_thread (тот же
                    // поток, что и writer), выталкивает пакет немедленно — событийно, без
                    // ожидания тика PumpOnce. Flush() на пустом батче — дешёвый no-op.
                    // EIDOLON PERF-DIAG: EIDOLON_NO_FLUSH_PER_OBJECT=1 skips this to test
                    // whether flush-per-256KB fragments GSO batching (PumpOnce still flushes).
                    if (!g_no_flush_per_obj.load(std::memory_order_relaxed) && tls_worker && tls_worker->gso_writer)
                        tls_worker->gso_writer->Flush();  // [multi-worker] writer ЭТОГО воркера
                    self->feed_inflight_.fetch_sub(1);
                    // Backpressure: окно "d" переполнено (медленный клиент) — пауза; ResumeDownstream
                    // возобновит после слива ниже low-watermark. Иначе освободили слот конвейера —
                    // будим g_io_thread дочитать (держим конвейер полным).
                    if (self->down_pub_ && self->down_pub_->BytesInSubgroup(self->subgroup_) > self->down_pub_->HighWatermark()) {
                        if (!self->downstream_paused_) {  // idempotent across pipelined chunks
                            self->downstream_paused_ = true;
                            self->feed_wm_paused_.store(true);
                            g_feed_pauses.fetch_add(1, std::memory_order_relaxed);
                        }
                    } else {
                        g_io_thread->task_runner()->PostTask(
                                FROM_HERE, base::BindOnce(&EidolonMoqtFlow::PumpTCPToDownstream, self));
                    }
                }, base::RetainedRef(this), std::string(read_buf_->data(), rv)));
        WakeQuicLoop(worker_);
        // Round 3 read-ahead: try to read the next chunk right now. PumpTCPToDownstream
        // re-checks all three bounds, so this is a no-op once the pipeline is full.
        PumpTCPToDownstream();
    }

    uint16_t cb_port_;
    raw_ptr<EidolonTrackPublisher> down_pub_;  // g_quic_thread
    raw_ptr<moqt::MoqtSession> session_;        // g_quic_thread
    uint64_t subgroup_ = 0;                      // multi-stream: этот flow = этот "u"/"d" subgroup
    bool cb_closed_ = false;                     // g_io_thread: OnCbClosed идемпотентен
    base::RepeatingCallback<void(uint64_t)> on_closed_;  // g_quic_thread: coordinator-removal (subgroup>0)
    std::shared_ptr<std::string> dgram_token_;  // peer->session_token: пишем из преамбулы (g_quic_thread)
    base::RepeatingClosure on_preamble_parsed_; // g_quic_thread: триггер раннего коннекта датаграм-cb_port
    scoped_refptr<net::IOBufferWithSize> read_buf_;
    bool preamble_done_ = false;                // g_quic_thread
    bool downstream_paused_ = false;            // g_quic_thread (backpressure cb_port->"d")
    std::string buffer_;                        // g_quic_thread
    std::unique_ptr<net::StreamSocket> tcp_socket_;  // g_io_thread
    bool tcp_connected_ = false;                // g_io_thread
    bool tcp_write_pending_ = false;            // g_io_thread
    std::string tcp_write_buf_;                 // g_io_thread
    // Round 3 §9 — download feed pipelining.
    std::atomic<int> feed_inflight_{0};         // cb_port chunks read-but-not-yet-published
    std::atomic<bool> feed_wm_paused_{false};   // mirror of downstream_paused_, readable on g_io_thread
    bool tcp_read_pending_ = false;             // g_io_thread: a cb_port Read is outstanding
    raw_ptr<EidolonQuicWorker> worker_ = nullptr;       // [multi-worker] воркер этого flow'а (захвачен в ctor)
};

// Подписчик восходящего трека "u" на сервере + multi-stream demux-координатор.
// Каждый subgroup = отдельный inner-flow (свой cb_port-коннект, свой subgroup на "d").
// subgroup 0 = primary flow (создан заранее, держит датаграм-handshake) = дефолтный путь.
// Всё на g_quic_thread (OnObjectFragment/ResumeAll/RemoveFlow/DetachAll там же).
class EidolonMoqtUpstreamVisitor : public moqt::SubscribeVisitor {
public:
    EidolonMoqtUpstreamVisitor(scoped_refptr<EidolonMoqtFlow> primary_flow, uint16_t cb_port,
                               EidolonTrackPublisher* down_pub, moqt::MoqtSession* session)
            : cb_port_(cb_port), down_pub_(down_pub), session_(session) {
        flows_[0] = std::move(primary_flow);
        flows_[0]->SetOnClosed(base::BindRepeating(&EidolonMoqtUpstreamVisitor::RemoveFlow,
                                                   base::Unretained(this)));
    }
    void OnReply(const moqt::FullTrackName& ftn,
                 std::variant<moqt::SubscribeOkData, moqt::MoqtRequestErrorInfo> r) override {
        LOG(INFO) << "EIDOLON_DIAG: MoQT server subscribe(u) reply ok="
                  << std::holds_alternative<moqt::SubscribeOkData>(r) << " track=" << ftn.ToString();
    }
    void OnCanAckObjects(moqt::MoqtObjectAckFunction) override {}
    void OnObjectFragment(const moqt::FullTrackName&, const moqt::PublishedObjectMetadata& metadata,
                          absl::string_view object, uint64_t) override {
        const uint64_t sg = metadata.subgroup.value_or(0);  // 0 = дефолтный (одно-streamовый) путь
        EIDOLON_TRACE_LOG() << "EIDOLON_DIAG: MoQT server upstream OnObjectFragment size="
                            << object.size() << " subgroup=" << sg;
        if (EidolonMoqtFlow* f = GetOrCreateFlow(sg)) f->OnUpstreamBytes(object);
    }
    void OnPublishDone(moqt::FullTrackName) override {
        for (auto& e : flows_) if (e.second) e.second->OnUpstreamFin();
    }
    void OnMalformedTrack(const moqt::FullTrackName&) override {}
    void OnStreamFin(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
    void OnStreamReset(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}

    // [g_quic_thread] Окно "d" слилось ниже low-wm -> будим ВСЕ flow'ы дочитать cb_port.
    void ResumeAll() { for (auto& e : flows_) if (e.second) e.second->ResumeDownstream(); }

    // [g_quic_thread] Сессия уходит: отвязываем все flow'ы и гасим coordinator-колбэк, чтобы
    // отложенный FinDownstreamOnQuic не дёргал уже уничтожаемый visitor (Unretained).
    void DetachAll() {
        for (auto& e : flows_) {
            if (!e.second) continue;
            e.second->Detach();
            e.second->SetOnClosed(base::RepeatingCallback<void(uint64_t)>());
        }
    }

private:
    EidolonMoqtFlow* GetOrCreateFlow(uint64_t sg) {
        auto it = flows_.find(sg);
        if (it != flows_.end()) return it->second.get();
        // Новый inner-flow: свой cb_port-коннект, свой subgroup на "d". Датаграм-токен только
        // у subgroup 0 (датаграм-lane одна на сессию); у остальных nullptr.
        auto f = base::MakeRefCounted<EidolonMoqtFlow>(cb_port_, down_pub_.get(), session_.get(),
                                                       /*dgram_token=*/nullptr, sg);
        f->SetOnClosed(base::BindRepeating(&EidolonMoqtUpstreamVisitor::RemoveFlow,
                                           base::Unretained(this)));
        EidolonMoqtFlow* raw = f.get();
        flows_[sg] = std::move(f);
        LOG(INFO) << "EIDOLON_DIAG: MoQT server new upstream subgroup=" << sg
                  << " flows=" << flows_.size();
        return raw;
    }
    void RemoveFlow(uint64_t sg) {  // g_quic_thread (из FinDownstreamOnQuic)
        if (sg == 0) return;        // primary flow живёт до конца сессии
        flows_.erase(sg);
    }

    uint16_t cb_port_;
    raw_ptr<EidolonTrackPublisher> down_pub_;  // g_quic_thread
    raw_ptr<moqt::MoqtSession> session_;        // g_quic_thread
    std::map<uint64_t, scoped_refptr<EidolonMoqtFlow>> flows_;  // g_quic_thread
};

// Серверный датаграм-мост (Фаза 4): "ud"-объекты -> датаграм cb_port TCP;
// датаграм cb_port -> "dd"-объекты. В отличие от надёжного моста payload'ы
// непрозрачны (уже зашифрованы Go-кодеком), преамбулу не парсим. На cb_port
// первой уходит meta(80)=token‖key‖flowID(zeros) — Go поднимает серверный
// DatagramCodec по key и валидирует token. Fire-and-forget: потерю допускаем.
class EidolonMoqtDatagramFlow : public base::RefCountedThreadSafe<EidolonMoqtDatagramFlow> {
public:
    EidolonMoqtDatagramFlow(uint16_t cb_port, EidolonDatagramPublisher* down_pub,
                            moqt::MoqtSession* session, std::shared_ptr<std::string> dgram_token)
            : cb_port_(cb_port), down_pub_(down_pub), session_(session),
              dgram_token_(std::move(dgram_token)),
              read_buf_(base::MakeRefCounted<net::IOBufferWithSize>(262144)) {
        // [multi-worker] ctor исполняется на воркере этой сессии — захватываем его для io→quic.
        worker_ = tls_worker;
    }

    // [g_quic_thread] Ранний коннект датаграм-cb_port: вызывается reliable-flow'ом сразу
    // после разбора преамбулы (dgram_token_ готов и СВЕЖ — в окне валидности токена ~15с).
    // Коннект при setup, а не лениво на первой датаграмме (та может прийти через минуты).
    void StartCbPortEager() {
        if (cb_started_) return;
        if (!dgram_token_ || dgram_token_->empty()) return;  // преамбула ещё не разобрана
        cb_started_ = true;
        std::string tok = *dgram_token_;  // g_quic_thread — без гонок с reliable-flow
        std::string key = ExportKey();
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtDatagramFlow::ConnectCbPort,
                                          base::RetainedRef(this), tok, key));
        // Фаза 4 (б): периодический push телеметрии несущей в Go (downstream
        // flow control: spare-clamp/ECN для server->client FEC). Снимаем на
        // g_quic_thread (сессия жива), шлём тем же каналом, что датаграммы.
        base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtDatagramFlow::EmitStats,
                                          base::RetainedRef(this)),
                base::Milliseconds(200));
    }

    // [g_quic_thread] входящий датаграм-объект с "ud" -> кадр в cb_port TCP.
    void OnUpstreamDatagram(std::string_view data) {
        if (!cb_started_) return;  // ранний коннект ещё не прошёл -> дроп (fire-and-forget)
        std::string frame;
        frame.reserve(2 + data.size());
        frame.push_back(static_cast<char>((data.size() >> 8) & 0xFF));
        frame.push_back(static_cast<char>(data.size() & 0xFF));
        frame.append(data.data(), data.size());
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtDatagramFlow::WriteToCb,
                                          base::RetainedRef(this), std::move(frame)));
    }
    // [g_quic_thread] сессия уходит.
    void Detach() { down_pub_ = nullptr; session_ = nullptr; }

private:
    friend class base::RefCountedThreadSafe<EidolonMoqtDatagramFlow>;
    ~EidolonMoqtDatagramFlow() {
        if (tcp_socket_ && g_io_thread) {
            g_io_thread->task_runner()->DeleteSoon(FROM_HERE, tcp_socket_.release());
        }
    }

    // [g_quic_thread] keying material несущей WebTransport/QUIC-сессии.
    std::string ExportKey() {
        std::string out;
        if (!session_ || !session_->session()) return out;
        auto* wt = static_cast<quic::WebTransportHttp3*>(session_->session());
        quic::QuicSpdySession* qs = wt->eidolon_quic_session();
        const quic::QuicCryptoStream* cs = qs ? qs->GetCryptoStream() : nullptr;
        if (cs) {
            const_cast<quic::QuicCryptoStream*>(cs)->ExportKeyingMaterial(
                    "eidolon-traffic-key", "", 32, &out);
        }
        return out;
    }

    // [g_quic_thread] Фаза 4 (б): снимок телеметрии несущей -> кадр в cb_port.
    // Кадр: [0x8000|CarrierStatsWireLen : 2 BE][7×uint64 BE] (bandwidth, cwnd,
    // inflight, rtt_us, lost, ecnCE, maxDatagram). Бит 0x8000 длины отличает его
    // от датаграммы (те всегда < 0x8000). Перепостит себя через 200мс, пока
    // сессия жива; на Detach (session_==null) — тихо останавливается. Доступ к
    // сессии только здесь (g_quic_thread), запись — на g_io_thread (WriteToCb).
    void EmitStats() {
        if (!cb_started_ || !session_ || !session_->session()) return;
        auto* wt = static_cast<quic::WebTransportHttp3*>(session_->session());
        quic::QuicSpdySession* qs = wt->eidolon_quic_session();
        quic::QuicConnection* conn = qs ? qs->connection() : nullptr;
        if (conn) {
            const quic::QuicConnectionStats& cs = conn->GetStats();
            const quic::QuicSentPacketManager& spm = conn->sent_packet_manager();
            uint64_t f[7] = {0, 0, 0, 0, 0, 0, 0};
            int64_t bw = spm.BandwidthEstimate().ToBytesPerSecond();
            if (bw > 0) f[0] = static_cast<uint64_t>(bw);
            f[1] = static_cast<uint64_t>(spm.GetCongestionWindowInBytes());
            f[2] = static_cast<uint64_t>(spm.GetBytesInFlight());
            const quic::RttStats* rtt = spm.GetRttStats();
            if (rtt) {
                int64_t us = rtt->smoothed_rtt().ToMicroseconds();
                if (us > 0) f[3] = static_cast<uint64_t>(us);
            }
            f[4] = static_cast<uint64_t>(cs.packets_lost);
            f[5] = static_cast<uint64_t>(cs.num_ecn_marks_received.ce);
            f[6] = static_cast<uint64_t>(wt->GetMaxDatagramSize());

            const int kLen = 7 * 8;  // == flowctl.CarrierStatsWireLen
            std::string frame;
            frame.reserve(2 + kLen);
            uint16_t hdr = static_cast<uint16_t>(0x8000 | kLen);
            frame.push_back(static_cast<char>((hdr >> 8) & 0xFF));
            frame.push_back(static_cast<char>(hdr & 0xFF));
            for (int i = 0; i < 7; ++i) {
                for (int b = 7; b >= 0; --b) {
                    frame.push_back(static_cast<char>((f[i] >> (b * 8)) & 0xFF));
                }
            }
            g_io_thread->task_runner()->PostTask(
                    FROM_HERE, base::BindOnce(&EidolonMoqtDatagramFlow::WriteToCb,
                                              base::RetainedRef(this), std::move(frame)));
        }
        base::SingleThreadTaskRunner::GetCurrentDefault()->PostDelayedTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtDatagramFlow::EmitStats,
                                          base::RetainedRef(this)),
                base::Milliseconds(200));
    }

    // [g_io_thread]
    void ConnectCbPort(std::string token, std::string key) {
        net::IPAddress ip;
        (void)ip.AssignFromIPLiteral("127.0.0.1");
        tcp_socket_ = std::make_unique<net::TCPClientSocket>(
                net::AddressList(net::IPEndPoint(ip, cb_port_)), nullptr, nullptr, nullptr,
                net::NetLogSource(), net::handles::kInvalidNetworkHandle);
        // meta(88): token(32)‖key(32)‖flowID(16 нулей)‖subgroup(8 нулей). Go валидирует token
        // (channel-bound к key=sessionKey), строит серверный DatagramCodec(key). Токен —
        // отдельный свежий (из преамбулы), не reliable. subgroup-поле всегда 0 на датаграм-lane
        // (одна на сессию): Go валидирует датаграм-токен plain-context'ом CtxMoQTDatagram.
        // Ширина meta=88 единообразна с reliable-lane (общий acceptMetaLoop читает 88).
        cb_write_buf_ = token + key + std::string(16, '\0') + std::string(8, '\0');
        int rv = tcp_socket_->Connect(
                base::BindOnce(&EidolonMoqtDatagramFlow::OnCbConnect, base::RetainedRef(this)));
        if (rv != net::ERR_IO_PENDING) OnCbConnect(rv);
    }
    void OnCbConnect(int rv) {
        LOG(INFO) << "EIDOLON_DIAG: MoQT server dgram cb_port connect rv=" << rv;
        if (rv != net::OK) { tcp_socket_.reset(); return; }
        cb_connected_ = true;
        TryFlushCb();
        PumpCbToDownstream();
    }
    void WriteToCb(std::string frame) {
        cb_write_buf_.append(frame);
        TryFlushCb();
    }
    void TryFlushCb() {
        if (!cb_connected_ || cb_write_pending_ || cb_write_buf_.empty() || !tcp_socket_) return;
        cb_write_pending_ = true;
        auto io_buf = base::MakeRefCounted<net::StringIOBuffer>(cb_write_buf_);
        int rv = tcp_socket_->Write(io_buf.get(), static_cast<int>(cb_write_buf_.size()),
                base::BindOnce(&EidolonMoqtDatagramFlow::OnCbWriteComplete, base::RetainedRef(this)),
                TRAFFIC_ANNOTATION_FOR_TESTS);
        if (rv != net::ERR_IO_PENDING) OnCbWriteComplete(rv);
    }
    void OnCbWriteComplete(int rv) {
        cb_write_pending_ = false;
        if (rv <= 0) { tcp_socket_.reset(); return; }
        cb_write_buf_.erase(0, static_cast<size_t>(rv));
        TryFlushCb();
    }
    void PumpCbToDownstream() {
        if (!tcp_socket_) return;
        int rv = tcp_socket_->Read(read_buf_.get(), read_buf_->size(),
                base::BindOnce(&EidolonMoqtDatagramFlow::OnCbRead, base::RetainedRef(this)));
        if (rv != net::ERR_IO_PENDING) OnCbRead(rv);
    }
    void OnCbRead(int rv) {
        if (rv <= 0) { tcp_socket_.reset(); return; }
        cb_read_buf_.append(read_buf_->data(), static_cast<size_t>(rv));
        // Парсим полные кадры [len:2 BE][payload] -> публикуем каждый как "dd"-объект.
        size_t off = 0;
        while (cb_read_buf_.size() - off >= 2) {
            size_t len = (static_cast<uint8_t>(cb_read_buf_[off]) << 8) |
                         static_cast<uint8_t>(cb_read_buf_[off + 1]);
            if (cb_read_buf_.size() - off - 2 < len) break;
            std::string payload = cb_read_buf_.substr(off + 2, len);
            off += 2 + len;
            if (len == 0) continue;
            worker_->runner->PostTask(  // [multi-worker] на воркер ЭТОГО flow'а
                    FROM_HERE, base::BindOnce([](scoped_refptr<EidolonMoqtDatagramFlow> self,
                                                 std::string d) {
                        if (self->down_pub_) self->down_pub_->AddDatagram(d);
                    }, base::RetainedRef(this), std::move(payload)));
        }
        if (off > 0) cb_read_buf_.erase(0, off);
        WakeQuicLoop(worker_);
        PumpCbToDownstream();  // датаграммы fire-and-forget: читаем дальше без backpressure
    }

    uint16_t cb_port_;
    raw_ptr<EidolonDatagramPublisher> down_pub_;  // g_quic_thread
    raw_ptr<moqt::MoqtSession> session_;           // g_quic_thread
    std::shared_ptr<std::string> dgram_token_;     // peer->session_token (из reliable-преамбулы)
    scoped_refptr<net::IOBufferWithSize> read_buf_;
    bool cb_started_ = false;                      // g_quic_thread
    std::string cb_read_buf_;                      // g_io_thread (недособранный кадр)
    std::unique_ptr<net::StreamSocket> tcp_socket_;  // g_io_thread
    bool cb_connected_ = false;                    // g_io_thread
    bool cb_write_pending_ = false;                // g_io_thread
    std::string cb_write_buf_;                     // g_io_thread
    raw_ptr<EidolonQuicWorker> worker_ = nullptr;          // [multi-worker] воркер этого flow'а (захвачен в ctor)
};

// Подписчик входящего датаграм-трека "ud" на сервере -> датаграм-мост.
class EidolonMoqtDatagramUpstreamVisitor : public moqt::SubscribeVisitor {
public:
    explicit EidolonMoqtDatagramUpstreamVisitor(scoped_refptr<EidolonMoqtDatagramFlow> flow)
            : flow_(std::move(flow)) {}
    void OnReply(const moqt::FullTrackName& ftn,
                 std::variant<moqt::SubscribeOkData, moqt::MoqtRequestErrorInfo> r) override {
        LOG(INFO) << "EIDOLON_DIAG: MoQT server subscribe(ud) reply ok="
                  << std::holds_alternative<moqt::SubscribeOkData>(r) << " track=" << ftn.ToString();
    }
    void OnCanAckObjects(moqt::MoqtObjectAckFunction) override {}
    void OnObjectFragment(const moqt::FullTrackName&, const moqt::PublishedObjectMetadata&,
                          absl::string_view object, uint64_t) override {
        flow_->OnUpstreamDatagram(object);  // один объект = одна датаграмма
    }
    void OnPublishDone(moqt::FullTrackName) override {}
    void OnMalformedTrack(const moqt::FullTrackName&) override {}
    void OnStreamFin(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
    void OnStreamReset(const moqt::FullTrackName&, moqt::DataStreamIndex) override {}
private:
    scoped_refptr<EidolonMoqtDatagramFlow> flow_;
};

// -------------------------------------------------------------------------
// Фаза 6 — сервис-прикрытие (Вариант 3): публичный live cover-паблишер + бродкастер.
// -------------------------------------------------------------------------
// EidolonCoverTrackPublisher — публичный (не токен-гейтный) live-трек прикрытия.
// Модель как у датаграм-паблишера (Фаза 4): каждый чанк контента = один MoQT
// datagram-объект (md.subgroup=nullopt => LivePublisher::SendDatagram), fire-and-
// forget. Для живого медиа это естественно: объекты независимы, поздний вход и
// дропы тривиальны (в отличие от надёжного subgroup-стрима, где эвикшн рвёт
// непрерывность). При появлении первого подписчика цепляемся к бродкастеру
// (= «есть зонд, давай контент»), при уходе последнего — отцепляемся (on-demand).
class EidolonCoverBroadcaster;  // fwd
class EidolonCoverTrackPublisher : public moqt::MoqtTrackPublisher {
public:
    EidolonCoverTrackPublisher(moqt::FullTrackName track, const quic::QuicClock* clock,
                               EidolonCoverBroadcaster* broadcaster)
            : track_(std::move(track)), clock_(clock), broadcaster_(broadcaster) {}

    // [g_quic_thread] бродкастер отдаёт очередной чанк живого контента.
    void PushPayload(std::string_view data) {
        if (closed_ || data.empty() || listeners_.empty()) return;  // нет зонда -> дроп
        uint64_t id = next_object_id_++;
        moqt::Location loc(0, id);
        moqt::PublishedObjectMetadata md;
        md.location = loc;
        md.subgroup = std::nullopt;                  // <-- датаграмма
        md.status = moqt::MoqtObjectStatus::kNormal;
        md.publisher_priority = moqt::kDefaultPublisherPriority;
        md.first_object_in_subgroup = std::nullopt;  // для датаграмм недоступно
        md.payload_length = data.size();
        md.arrival_time = clock_->ApproximateNow();
        current_ = std::make_shared<moqt::CachedObject>(
                md, quiche::QuicheMemSlice::Copy(data), /*fin_after_this=*/false);
        current_id_ = id;
        for (moqt::MoqtObjectListener* l : listeners_) {
            l->OnNewObjectAvailable(loc, /*subgroup=*/std::nullopt,
                                    moqt::kDefaultPublisherPriority);
        }
        current_.reset();  // one-shot: SendDatagram синхронен из OnNewObjectAvailable
    }

    void Detach();  // тело после EidolonCoverBroadcaster (session уходит)

    // --- MoqtTrackPublisher ---
    const moqt::FullTrackName& GetTrackName() const override { return track_; }
    std::optional<moqt::PublishedObject> GetCachedObject(
            uint64_t group, std::optional<uint64_t> /*subgroup*/, uint64_t min_object,
            uint64_t offset) const override {
        if (group != 0 || !current_ || min_object > current_id_) return std::nullopt;
        return current_->ToPublishedObject(offset);
    }
    void AddObjectListener(moqt::MoqtObjectListener* listener,
                           const moqt::MessageParameters& /*parameters*/) override;  // тело ниже
    void RemoveObjectListener(moqt::MoqtObjectListener* listener) override;          // тело ниже
    absl::Status UpdateObjectListener(moqt::MoqtObjectListener* /*listener*/,
                                      const moqt::MessageParameters& /*parameters*/) override {
        return absl::OkStatus();
    }
    std::optional<moqt::Location> largest_location() const override {
        return std::nullopt;  // истории не держим (живой край)
    }
    std::optional<quic::QuicTimeDelta> expiration() const override {
        return quic::QuicTimeDelta::Zero();
    }
    const moqt::TrackProperties& properties() const override { return properties_; }
    std::unique_ptr<moqt::MoqtFetchTask> StandaloneFetch(
            moqt::Location, moqt::Location, moqt::MoqtGroupOrder,
            moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt, "eidolon cover: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> RelativeFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt, "eidolon cover: fetch unsupported"));
        return nullptr;
    }
    std::unique_ptr<moqt::MoqtFetchTask> AbsoluteFetch(
            uint64_t, moqt::MoqtGroupOrder, moqt::FetchResponseCallback callback) override {
        std::move(callback)(moqt::MoqtRequestErrorInfo(
                moqt::RequestErrorCode::kNotSupported, std::nullopt, "eidolon cover: fetch unsupported"));
        return nullptr;
    }

private:
    moqt::FullTrackName track_;
    raw_ptr<const quic::QuicClock> clock_;
    raw_ptr<EidolonCoverBroadcaster> broadcaster_;
    moqt::TrackProperties properties_;
    mutable std::shared_ptr<moqt::CachedObject> current_;
    mutable uint64_t current_id_ = 0;
    uint64_t next_object_id_ = 0;
    bool closed_ = false;
    bool attached_ = false;  // зацеплены ли к бродкастеру (= есть подписчик)
    absl::flat_hash_set<moqt::MoqtObjectListener*> listeners_;
};

// EidolonCoverBroadcaster — процессный синглтон: один источник контента (одно
// соединение к Go cover-cb_port) фанится на ВСЕ cover-паблишеры (по одному на
// сессию-зонд). Рефкаунт по числу зацепленных паблишеров: 0->1 коннектим Go
// (Go стартует источник ffmpeg/synthetic), ->0 закрываем (Go глушит источник).
// Фрейминг от Go: [len:2 BE][payload] поверх loopback-TCP. Вся cover-машинерия и
// pubs_ — на g_quic_thread; сокет и чтение — на g_io_thread.
class EidolonCoverBroadcaster {
public:
    // [multi-worker] один бродкастер НА ВОРКЕР: cover-машинерия остаётся однопоточной в
    // пределах воркера (как было при единственном g_quic_thread) — без locks и кросс-
    // воркерных постов, pubs_ каждого воркера трогает только его поток. Цена: до K
    // соединений к Go cover-источнику (по зонду на воркер). Зовётся только на воркер-
    // потоке (путь подписки AddObjectListener), поэтому tls_worker валиден.
    static EidolonCoverBroadcaster* Get() {
        EidolonQuicWorker* w = tls_worker;
        static base::NoDestructor<std::map<EidolonQuicWorker*, std::unique_ptr<EidolonCoverBroadcaster>>> reg;
        static base::NoDestructor<base::Lock> mu;
        base::AutoLock lock(*mu);  // защищает ТОЛЬКО создание (редко, раз на воркер)
        auto& slot = (*reg)[w];
        if (!slot) {
            slot.reset(new EidolonCoverBroadcaster());
            slot->worker_ = w;
        }
        return slot.get();
    }

    // [g_quic_thread] у паблишера появился первый подписчик.
    void Attach(EidolonCoverTrackPublisher* pub) {
        if (!pubs_.insert(pub).second) return;
        LOG(INFO) << "EIDOLON_DIAG: cover broadcaster attach refcount=" << pubs_.size();
        if (pubs_.size() == 1) StartSource();
    }
    // [g_quic_thread] у паблишера ушёл последний подписчик / сессия закрылась.
    void DetachPub(EidolonCoverTrackPublisher* pub) {
        if (pubs_.erase(pub) == 0) return;
        LOG(INFO) << "EIDOLON_DIAG: cover broadcaster detach refcount=" << pubs_.size();
        if (pubs_.empty()) StopSource();
    }

private:
    friend class base::NoDestructor<EidolonCoverBroadcaster>;
    EidolonCoverBroadcaster()
            : read_buf_(base::MakeRefCounted<net::IOBufferWithSize>(262144)) {}

    // [g_quic_thread] поднять источник: взвести want_connected_ и попросить g_io_thread коннектить.
    void StartSource() {
        want_connected_.store(true);
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonCoverBroadcaster::ConnectOnIo,
                                          base::Unretained(this)));
    }
    // [g_quic_thread] погасить источник.
    void StopSource() {
        want_connected_.store(false);
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonCoverBroadcaster::CloseOnIo,
                                          base::Unretained(this)));
    }

    // [g_io_thread]
    void ConnectOnIo() {
        if (!want_connected_.load() || socket_ || g_cover_cb_port == 0) return;
        net::IPAddress ip;
        (void)ip.AssignFromIPLiteral("127.0.0.1");
        socket_ = std::make_unique<net::TCPClientSocket>(
                net::AddressList(net::IPEndPoint(ip, g_cover_cb_port)), nullptr, nullptr, nullptr,
                net::NetLogSource(), net::handles::kInvalidNetworkHandle);
        // Фаза 6 fix: помечаем cb_port-сокет FD_CLOEXEC. Go-ingest порождает ffmpeg
        // (exec) при подписке; без CLOEXEC дочерний ffmpeg НАСЛЕДУЕТ этот fd и держит
        // сокет открытым после detach -> Go не видит EOF -> источник не глушится (leak).
        // Колбэк зовётся после open fd, до connect (fd валиден). Чистый источник (synthetic)
        // не форкал -> проблемы не было; ffmpeg форкает -> нужен CLOEXEC.
        net::TCPClientSocket* sock_ptr = socket_.get();
        sock_ptr->SetBeforeConnectCallback(base::BindRepeating([](net::TCPClientSocket* s) -> int {
            int fd = s->SocketDescriptorForTesting();
            if (fd >= 0) {
                int flags = ::fcntl(fd, F_GETFD);
                if (flags != -1) ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
            }
            return net::OK;
        }, base::Unretained(sock_ptr)));
        int rv = socket_->Connect(
                base::BindOnce(&EidolonCoverBroadcaster::OnConnect, base::Unretained(this)));
        if (rv != net::ERR_IO_PENDING) OnConnect(rv);
    }
    void OnConnect(int rv) {
        LOG(INFO) << "EIDOLON_DIAG: cover source connect rv=" << rv;
        if (rv != net::OK || !want_connected_.load()) { socket_.reset(); return; }
        inbuf_.clear();
        ReadOnIo();
    }
    void ReadOnIo() {
        if (!socket_) return;
        int rv = socket_->Read(read_buf_.get(), read_buf_->size(),
                base::BindOnce(&EidolonCoverBroadcaster::OnRead, base::Unretained(this)));
        if (rv != net::ERR_IO_PENDING) OnRead(rv);
    }
    void OnRead(int rv) {
        if (rv <= 0 || !want_connected_.load()) { socket_.reset(); return; }
        inbuf_.append(read_buf_->data(), static_cast<size_t>(rv));
        // Выделяем полные кадры [len:2 BE][payload] и шлём их на g_quic_thread.
        size_t pos = 0;
        while (inbuf_.size() - pos >= 2) {
            size_t n = (static_cast<uint8_t>(inbuf_[pos]) << 8) |
                       static_cast<uint8_t>(inbuf_[pos + 1]);
            if (inbuf_.size() - pos - 2 < n) break;  // кадр ещё не целиком
            std::string payload = inbuf_.substr(pos + 2, n);
            pos += 2 + n;
            worker_->runner->PostTask(  // [multi-worker] на СВОЙ воркер (pubs_ этого воркера)
                    FROM_HERE, base::BindOnce(&EidolonCoverBroadcaster::Distribute,
                                              base::Unretained(this), std::move(payload)));
        }
        if (pos > 0) inbuf_.erase(0, pos);
        WakeQuicLoop(worker_);
        ReadOnIo();
    }
    void CloseOnIo() {
        if (want_connected_.load()) return;  // гонка start/stop/start: оставляем жить
        socket_.reset();
        inbuf_.clear();
    }

    // [g_quic_thread] раздать кадр всем зацепленным cover-паблишерам. Снапшот до
    // нотификаций: PushPayload синхронно дёргает SendDatagram, который при обрыве может
    // ре-энтрантно снять подписчика (DetachPub) и изменить pubs_ под итерацией.
    void Distribute(std::string payload) {
        std::vector<EidolonCoverTrackPublisher*> snapshot(pubs_.begin(), pubs_.end());
        for (EidolonCoverTrackPublisher* p : snapshot) p->PushPayload(payload);
    }

    absl::flat_hash_set<EidolonCoverTrackPublisher*> pubs_;  // worker_ thread (per-worker)
    std::unique_ptr<net::TCPClientSocket> socket_;           // g_io_thread
    scoped_refptr<net::IOBufferWithSize> read_buf_;          // g_io_thread
    std::string inbuf_;                                      // g_io_thread
    std::atomic<bool> want_connected_{false};
    raw_ptr<EidolonQuicWorker> worker_ = nullptr;  // [multi-worker] воркер, которому принадлежит этот бродкастер
};

void EidolonCoverTrackPublisher::AddObjectListener(
        moqt::MoqtObjectListener* listener, const moqt::MessageParameters& /*parameters*/) {
    listeners_.insert(listener);
    listener->OnSubscribeAccepted();
    LOG(INFO) << "EIDOLON_DIAG: cover subscribe accepted track=" << track_.ToString()
              << " listeners=" << listeners_.size();
    if (!attached_) {
        attached_ = true;
        if (broadcaster_) broadcaster_->Attach(this);  // 0->1: старт источника
    }
    // Backlog НЕ реплеим: живой край, прошлое не досылаем (как у датаграм-трека).
}

void EidolonCoverTrackPublisher::RemoveObjectListener(moqt::MoqtObjectListener* listener) {
    listeners_.erase(listener);
    if (listeners_.empty() && attached_) {
        attached_ = false;
        if (broadcaster_) broadcaster_->DetachPub(this);  // ->0: стоп источника
    }
}

void EidolonCoverTrackPublisher::Detach() {
    closed_ = true;
    if (attached_) {
        attached_ = false;
        if (broadcaster_) broadcaster_->DetachPub(this);
    }
    listeners_.clear();
}

// Всё состояние одной MoQT-сессии; живёт, пока жива MoqtSession (держим в
// session_deleted_callback). Сессия ссылается на publisher/visitor сырыми указателями.
struct EidolonMoqtPeer {
    uint16_t cb_port = 0;
    std::shared_ptr<EidolonTrackPublisher> down_pub;          // "d" (сервер->клиент)
    std::unique_ptr<moqt::MoqtKnownTrackPublisher> known_publisher;
    std::unique_ptr<moqt::SubscribeVisitor> up_visitor;       // "u" (клиент->сервер)
    scoped_refptr<EidolonMoqtFlow> flow;
    bool subscribed_up = false;

    // --- Фаза 4: датаграм-lane ---
    uint16_t dgram_cb_port = 0;
    std::shared_ptr<EidolonDatagramPublisher> down_dgram_pub;      // "dd" (сервер->клиент)
    std::unique_ptr<moqt::SubscribeVisitor> dgram_up_visitor;      // "ud" (клиент->сервер)
    scoped_refptr<EidolonMoqtDatagramFlow> dgram_flow;
    bool subscribed_up_dgram = false;

    // Фаза 4: отдельный свежий токен датаграм-дорожки, снятый reliable-flow'ом из преамбулы
    // "u" и переданный датаграм-flow'у для meta cb_port (channel-bound к sessionKey, Go
    // валидирует). Пишется reliable-flow'ом, читается датаграм-flow'ом — оба на g_quic_thread.
    std::shared_ptr<std::string> session_token = std::make_shared<std::string>();

    // --- Фаза 6: сервис-прикрытие (Вариант 3) ---
    std::shared_ptr<EidolonCoverTrackPublisher> cover_pub;  // публичный live cover-трек
    moqt::TrackNamespace cover_ns;                          // per-session namespace прикрытия
};

// Конфигурируем только что созданную серверную MoqtSession (вызывается из handler_factory;
// session() трогать здесь НЕЛЬЗЯ — он ещё не готов, только сохраняем).
static void ConfigureEidolonMoqtSession(moqt::MoqtSession* session, uint16_t cb_port,
                                        uint16_t dgram_cb_port) {
    auto peer = std::make_shared<EidolonMoqtPeer>();
    peer->cb_port = cb_port;
    peer->dgram_cb_port = dgram_cb_port;

    peer->known_publisher = std::make_unique<moqt::MoqtKnownTrackPublisher>();

    // Фаза 6: публичный cover-паблишер прикрытия в тот же known_publisher. namespace
    // per-session (генератор) либо фикс-override из конфига; трек из конфига. Зонд,
    // подписавшись на анонсированный cover-ns, получит живой контент (on-demand).
    // Независим от туннельного ns (у прикрытия своё имя).
    if (g_cover_enabled) {
        peer->cover_ns = g_cover_ns_override.empty()
                ? EidolonPlausibleNamespace()
                : moqt::TrackNamespace({absl::string_view(g_cover_ns_override)});
        moqt::FullTrackName cover_track(peer->cover_ns, g_cover_track);
        peer->cover_pub = std::make_shared<EidolonCoverTrackPublisher>(
                cover_track, quic::QuicDefaultClock::Get(), EidolonCoverBroadcaster::Get());
        peer->known_publisher->Add(peer->cover_pub);
    }

    session->set_publisher(peer->known_publisher.get());

    EidolonMoqtPeer* peer_raw = peer.get();
    // WP-D (Фаза 6): туннельный namespace выбирает КЛИЕНТ (per-session, правдоподобный),
    // сервер ЗЕРКАЛИТ присланное имя tns из анонса. Поэтому всю туннельную проводку,
    // зависящую от имени (down_pub "d" + мост cb_port + подписки "u"/"ud"/"dd"), создаём
    // ЗДЕСЬ: раньше ns был захардкожен {"eidolon"} и проводка стояла в config-time, но имя
    // известно только из анонса. Клиент сперва анонсит, ПОТОМ подписывается на "d" — так
    // down_pub регистрируется в known_publisher ДО прихода SUBSCRIBE(d). Гейт — токен в
    // преамбуле "u" (валидирует Go), не имя namespace.
    session->callbacks().incoming_publish_namespace_callback =
            [session, peer_raw](const moqt::TrackNamespace& tns,
                                const moqt::MessageParameters* params,
                                moqt::MoqtResponseCallback cb) {
                if (cb) std::move(cb)(moqt::MessageParameters{});  // accept
                if (params == nullptr) return;                     // DONE
                if (!peer_raw->subscribed_up) {
                    peer_raw->subscribed_up = true;
                    moqt::FullTrackName up_track(tns, "u");
                    moqt::FullTrackName down_track(tns, "d");
                    // "d"-паблишер (сервер->клиент) + reliable-мост cb_port под присланным ns.
                    peer_raw->down_pub = std::make_shared<EidolonTrackPublisher>(
                            down_track, quic::QuicDefaultClock::Get());
                    peer_raw->known_publisher->Add(peer_raw->down_pub);
                    peer_raw->flow = base::MakeRefCounted<EidolonMoqtFlow>(
                            peer_raw->cb_port, peer_raw->down_pub.get(), session,
                            peer_raw->session_token);
                    auto up_vis = std::make_unique<EidolonMoqtUpstreamVisitor>(
                            peer_raw->flow, peer_raw->cb_port, peer_raw->down_pub.get(), session);
                    EidolonMoqtUpstreamVisitor* uv_raw = up_vis.get();
                    peer_raw->up_visitor = std::move(up_vis);
                    // Backpressure cb_port->"d": окно "d" слилось ниже low -> будим ВСЕ subgroup-flow'ы.
                    peer_raw->down_pub->SetOnResumable([uv_raw] { uv_raw->ResumeAll(); });
                    moqt::MessageParameters sub((moqt::Location(0, 0)));  // AbsoluteStart
                    sub.set_forward(true);
                    session->Subscribe(up_track, peer_raw->up_visitor.get(), sub);
                    LOG(INFO) << "EIDOLON_DIAG: MoQT server accepted namespace " << tns.ToString()
                              << ", subscribed(u)";
                }
                // Датаграм-lane (Фаза 4): токен НЕ из namespace authorization_tokens (он не
                // доезжает до Go сырыми 32 байтами). Отдельный свежий dgramToken приходит в
                // reliable-преамбуле "u"; reliable-flow кладёт его в peer->session_token и
                // триггерит ранний коннект датаграм-cb_port (StartCbPortEager) — токен свеж.
                if (peer_raw->dgram_cb_port != 0 && !peer_raw->subscribed_up_dgram) {
                    peer_raw->subscribed_up_dgram = true;
                    moqt::FullTrackName up_dgram(tns, "ud");
                    moqt::FullTrackName down_dgram(tns, "dd");
                    peer_raw->down_dgram_pub = std::make_shared<EidolonDatagramPublisher>(
                            down_dgram, quic::QuicDefaultClock::Get());
                    peer_raw->known_publisher->Add(peer_raw->down_dgram_pub);
                    peer_raw->dgram_flow = base::MakeRefCounted<EidolonMoqtDatagramFlow>(
                            peer_raw->dgram_cb_port, peer_raw->down_dgram_pub.get(), session,
                            peer_raw->session_token);
                    peer_raw->dgram_up_visitor =
                            std::make_unique<EidolonMoqtDatagramUpstreamVisitor>(peer_raw->dgram_flow);
                    moqt::MessageParameters dsub((moqt::Location(0, 0)));
                    dsub.set_forward(true);
                    session->Subscribe(up_dgram, peer_raw->dgram_up_visitor.get(), dsub);
                    if (peer_raw->flow) {
                        peer_raw->flow->SetOnPreambleParsed(base::BindRepeating(
                                &EidolonMoqtDatagramFlow::StartCbPortEager, peer_raw->dgram_flow));
                    }
                    LOG(INFO) << "EIDOLON_DIAG: MoQT server subscribed(ud) datagram-lane ns="
                              << tns.ToString();
                }
            };

    // Фаза 6: по установлению сессии (после SETUP) сервер АНОНСИРУЕТ публичный
    // cover-namespace подписчику — чтобы зонд узнал имя (оно per-session/рандомно) и
    // подписался. Анонс уходит ВСЕМ сессиям (и туннельным): туннельный клиент мягко
    // отклонит его дефолтным incoming_publish_namespace_callback (kNotSupported, сессию
    // не рвёт) — это ещё и усиливает неотличимость (все сессии несут cover-анонс).
    if (g_cover_enabled) {
        EidolonMoqtPeer* peer_raw2 = peer.get();
        session->callbacks().session_established_callback = [session, peer_raw2] {
            if (!peer_raw2->cover_pub) return;
            moqt::MessageParameters pub_params;  // публичный трек: без auth-токена
            session->PublishNamespace(
                    peer_raw2->cover_ns, pub_params,
                    [](std::variant<moqt::MessageParameters, moqt::MoqtRequestErrorInfo> r) {
                        LOG(INFO) << "EIDOLON_DIAG: cover PublishNamespace reply ok="
                                  << std::holds_alternative<moqt::MessageParameters>(r);
                    },
                    [] { LOG(INFO) << "EIDOLON_DIAG: cover namespace cancelled by peer"; });
            LOG(INFO) << "EIDOLON_DIAG: cover announced ns=" << peer_raw2->cover_ns.ToString();
        };
    }

    // ДИАГНОСТИКА (reliable-lane teardown): причина завершения серверной сессии.
    // Если сервер видит "Unexpected FIN" — инициатор клиент; если иной повод и/или
    // РАНЬШЕ клиента — первопричина на сервере. Пара к клиентскому session_terminated.
    session->callbacks().session_terminated_callback =
            +[](absl::string_view e) {
                LOG(ERROR) << "EIDOLON_DIAG: SERVER MoQT terminated: " << e;
            };

    // Держим peer живым до конца сессии; затем отвязываем мосты.
    session->callbacks().session_deleted_callback = [peer]() mutable {
        LOG(INFO) << "EIDOLON_DIAG: SERVER session_deleted (WT session destroyed)";
        // Multi-stream: отвязать ВСЕ subgroup-flow'ы (и погасить их coordinator-колбэк) до
        // уничтожения visitor'а/peer'а, чтобы отложенный FinDownstreamOnQuic был безопасен.
        if (peer->up_visitor)
            static_cast<EidolonMoqtUpstreamVisitor*>(peer->up_visitor.get())->DetachAll();
        if (peer->flow) peer->flow->Detach();
        if (peer->dgram_flow) peer->dgram_flow->Detach();
        if (peer->cover_pub) peer->cover_pub->Detach();  // Фаза 6: стоп источника при уходе зонда
    };
}

// Серверный listen MoQT: инлайн-аналог moqt::MoqtServer (чтобы eidolon_bridge.cc,
// видящий quic/tools, собрал всё сам — без линковки tools/moqt_server.cc в moqt source_set).
class EidolonMoqtListenHelper {
public:
    static void Start(const std::string& host, uint16_t port, uint16_t cb_port,
                      uint16_t dgram_cb_port) {
        // [EIDOLON multi-worker] один listen-helper НА КАЖДЫЙ воркер; каждый биндит свой
        // SO_REUSEPORT-сокет на тот же host:port и крутит свой event loop на своём потоке.
        for (auto& w : g_quic_workers) {
            auto* self = new EidolonMoqtListenHelper(host, port, cb_port, dgram_cb_port);
            self->worker_ = w.get();
            w->runner->PostTask(
                    FROM_HERE, base::BindOnce(&EidolonMoqtListenHelper::Run, base::Unretained(self)));
        }
    }

private:
    EidolonMoqtListenHelper(const std::string& host, uint16_t port, uint16_t cb_port,
                            uint16_t dgram_cb_port)
            : host_(host), port_(port), cb_port_(cb_port), dgram_cb_port_(dgram_cb_port),
              config_(moqt::GenerateQuicConfig()) {}  // QuicConfig не копируется присваиванием

    void Run() {
        tls_worker = worker_;  // [EIDOLON multi-worker] этот поток обслуживает ЭТОТ воркер
        auto proof_source = std::make_unique<net::ProofSourceChromium>();
        if (!proof_source->Initialize(base::FilePath(FILE_PATH_LITERAL("cert.pem")),
                                      base::FilePath(FILE_PATH_LITERAL("key.pem")),
                                      base::FilePath(FILE_PATH_LITERAL("")))) {
            LOG(ERROR) << "eidolon: MoQT proof source Initialize failed (cert.pem/key.pem)";
            delete this; return;
        }

        char secret[32];
        quic::QuicRandom::GetInstance()->RandBytes(secret, sizeof(secret));
        // config_ инициализирован в init-list (GenerateQuicConfig): присваивать нельзя.
        crypto_config_ = std::make_unique<quic::QuicCryptoServerConfig>(
                std::string(secret, sizeof(secret)), quic::QuicRandom::GetInstance(),
                std::move(proof_source), quic::KeyExchangeSource::Default());
        version_manager_ = std::make_unique<quic::QuicVersionManager>(
                quic::CurrentSupportedVersionsWithTls());
        conn_id_gen_ = std::make_unique<quic::DeterministicConnectionIdGenerator>(
                quic::kQuicDefaultConnectionIdLength);
        event_loop_ = quic::GetDefaultEventLoop()->Create(quic::QuicDefaultClock::Get());

        // P5.2 (Фаза 5) — серверный idle-timeout 120с, в пару к клиентскому (эффективный
        // idle = min(обе стороны)). Нужен запас под клиентский Doze-heartbeat (до 50с),
        // иначе сервер закрыл бы сессию в простое. Отдельный серверный keep-alive-пинг НЕ
        // шлём намеренно: клиентский heartbeat (15/25/50с) уже гонит ДВУНАПРАВЛЕННЫЙ
        // трафик (client→PING→server→ACK→client), чего достаточно, чтобы NAT/роутер на
        // пути НЕ «замораживал» UDP-маппинг ни в одну сторону. config_ инициализирован
        // в init-list (GenerateQuicConfig); присваивать нельзя, но мутировать — можно.
        config_.SetIdleNetworkTimeout(
                quic::QuicTime::Delta::FromSeconds(kEidolonCarrierIdleTimeoutSec));
        LOG(INFO) << "EIDOLON_DIAG: P5.2 server idle-timeout set to "
                  << kEidolonCarrierIdleTimeoutSec << "s";
        // EIDOLON PERF: carrier congestion control BBRv1->BBRv2 (kB2ON replaces the
        // kTBBR+kB1AL that GenerateQuicConfig advertised) + wider flow-control windows.
        // NB downloads are gated by the SENDER's CC (this server) and by the CLIENT's
        // advertised recv window (already 6MB stream/15MB session in the net stack);
        // these server-side windows mainly lift the UPLOAD direction. kB1AL was a
        // BBRv1-specific MoQT workaround and does not carry to BBRv2 (watch for regressions).
        // EIDOLON PERF: carrier CC/option tags (default {kB2ON,kIW50}, override via
        // EIDOLON_CC_TAGS). Server-side mainly governs the UPLOAD; the download CC is
        // selected from the client's requested options (set in MoQTDialHelper).
        config_.SetConnectionOptionsToSend(quic::QuicTagVector(g_cc_tags.begin(), g_cc_tags.end()));
        config_.SetClientConnectionOptions(quic::QuicTagVector(g_cc_tags.begin(), g_cc_tags.end()));
        config_.SetInitialStreamFlowControlWindowToSend(8u * 1024u * 1024u);
        config_.SetInitialSessionFlowControlWindowToSend(24u * 1024u * 1024u);
        LOG(INFO) << "EIDOLON_DIAG: PERF carrier CC tags=" << g_cc_tags.size()
                  << " FC stream=8MB session=24MB";

        dispatcher_ = std::make_unique<quic::WebTransportOnlyDispatcher>(
                &config_, crypto_config_.get(), version_manager_.get(),
                std::make_unique<quic::QuicDefaultConnectionHelper>(),
                std::make_unique<quic::QuicSimpleCryptoServerStreamHelper>(),
                event_loop_->CreateAlarmFactory(), quic::kQuicDefaultConnectionIdLength,
                *conn_id_gen_);

        uint16_t cb_port = cb_port_;
        uint16_t dgram_cb_port = dgram_cb_port_;
        quic::QuicEventLoop* loop = event_loop_.get();
        dispatcher_->parameters().handler_factory =
                [cb_port, dgram_cb_port, loop](webtransport::Session* session,
                                const quic::WebTransportIncomingRequestDetails& /*details*/)
                        -> absl::StatusOr<quic::WebTransportConnectResponse> {
                    auto moqt_session = std::make_unique<moqt::MoqtSession>(
                            session, moqt::MoqtSessionParameters(quic::Perspective::IS_SERVER),
                            loop->CreateAlarmFactory());
                    ConfigureEidolonMoqtSession(moqt_session.get(), cb_port, dgram_cb_port);
                    quic::WebTransportConnectResponse response;
                    response.visitor = std::move(moqt_session);
                    return response;
                };
        dispatcher_->parameters().subprotocol_callback =
                +[](absl::Span<const absl::string_view> subs) -> int {
                    for (size_t i = 0; i < subs.size(); ++i) {
                        if (subs[i] == moqt::kDefaultMoqtVersion) return static_cast<int>(i);
                    }
                    return -1;
                };

        quic::QuicIpAddress ip;
        if (!ip.FromString(host_)) {
            LOG(ERROR) << "eidolon: MoQT listen host parse failed: " << host_;
            delete this; return;
        }
        quic::QuicSocketAddress address(ip, port_);
        // [EIDOLON multi-worker] SO_REUSEPORT-бинд: K воркеров на один host:port (см. helper
        // EidolonCreateAndBindReusePortSocket выше). K=1 == один сокет, как прежде.
        auto fd = EidolonCreateAndBindReusePortSocket(address);
        if (!fd.ok()) {
            LOG(ERROR) << "eidolon: MoQT CreateAndBindServerSocket failed: " << fd.status();
            delete this; return;
        }
        fd_ = *std::move(fd);
        // EIDOLON PERF: enlarge the server UDP socket buffers (OS default is often ~212 KiB) so
        // high-bitrate GSO send bursts are not dropped and inbound ACKs are not lost under
        // userspace scheduling jitter. Server is the download SENDER → send buffer matters most.
        // NB the kernel clamps to net.core.{wmem,rmem}_max; raise those on the host to benefit.
        if (auto s = quic::socket_api::SetSendBufferSize(*fd_, 16u * 1024u * 1024u); !s.ok())
            LOG(WARNING) << "EIDOLON_DIAG: PERF SetSendBufferSize failed: " << s;
        if (auto s = quic::socket_api::SetReceiveBufferSize(*fd_, 16u * 1024u * 1024u); !s.ok())
            LOG(WARNING) << "EIDOLON_DIAG: PERF SetReceiveBufferSize failed: " << s;
        auto io = quic::QuicServerIoHarness::Create(event_loop_.get(), dispatcher_.get(), *fd_);
        if (!io.ok()) {
            LOG(ERROR) << "eidolon: MoQT QuicServerIoHarness::Create failed: " << io.status();
            delete this; return;
        }
        io_ = *std::move(io);
        // A1 (Фаза 5): GSO batch-writer на отдачу сервера вместо per-packet
        // QuicDefaultPacketWriter (что ставит io_->InitializeWriter). Ядро нарезает
        // пачку QUIC-пакетов одним sendmmsg/UDP_SEGMENT — экономия CPU/энергии под
        // высоким битрейтом. Пинг НЕ растёт: тайминг держит BBRv3-pacing, GSO лишь
        // группирует уже запланированные пакеты. fd_ (OwnedSocketFd) переживает
        // writer; writer владения fd не берёт (как default).
        // ЛИНК: реализации batch_writer (linux_only_srcs: quic_gso_batch_writer.cc,
        // quic_batch_writer_base/buffer.cc, quic_linux_socket_utils.cc) Chromium не
        // собирает ни в один GN-таргет — втянуты в static_library("epoll_tool_support")
        // патчем patch_chromium_v152.py (п.10a): он Linux-only, libeidolon его уже
        // линкует, и в нём лежит quic_syscall_wrapper (единственная внешняя зависимость
        // группы). Ядро сервера GSO поддерживает (5.15, UDP_SEGMENT OK). Откат =
        // io_->InitializeWriter();
        auto* gso_writer = new quic::QuicGsoBatchWriter(*fd_);
        worker_->gso_writer = gso_writer;  // [multi-worker] НА ВОРКЕР (не глобал); владеет dispatcher_
        dispatcher_->InitializeWithWriter(gso_writer);
        LOG(INFO) << "EIDOLON_DIAG: MoQT server GSO batch-writer initialized (A1)";
        LOG(INFO) << "EIDOLON_DIAG: MoQT server listening on " << host_ << ":" << port_;
        worker_->event_loop = event_loop_.get();  // [multi-worker] НА ВОРКЕР (не глобал)
        PumpOnce();
    }

    void PumpOnce() {
        if (!event_loop_) return;
        // EIDOLON PERF-DIAG: time each loop iteration + count them. If iters/sec during a
        // download ~= objects/sec, the reposted-task event loop itself serializes the send
        // (one send per Chromium task hop); if it is far higher, the loop is not the limit.
        const base::TimeTicks t0 = base::TimeTicks::Now();
        event_loop_->RunEventLoopOnce(quic::QuicTime::Delta::FromMilliseconds(50));
        if (g_diag_stats.load(std::memory_order_relaxed)) {
            g_pump_busy_us.fetch_add(
                    static_cast<uint64_t>((base::TimeTicks::Now() - t0).InMicroseconds()),
                    std::memory_order_relaxed);
            g_pump_iters.fetch_add(1, std::memory_order_relaxed);
        }
        // GSO batch-writer КОПИТ исходящие пакеты и проталкивает их лишь при Flush().
        // Основной (событийный) Flush стоит в downstream-пути сразу после AddBytes на
        // g_quic_thread — он выталкивает данные без задержки. Этот Flush здесь — СТРАХОВКА
        // для пакетов, рождённых ВНУТРИ RunEventLoopOnce мимо того пути: ACK'и, отложенная
        // запись через OnCanWrite, keep-alive. Без него они копились бы в GSO-буфере до
        // следующего входящего. Flush после каждого прогона петли = "flush после write-
        // бандла", что и требует batch-writer. Flush() на пустом батче — дешёвый no-op.
        if (worker_->gso_writer) worker_->gso_writer->Flush();
        base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
                FROM_HERE, base::BindOnce(&EidolonMoqtListenHelper::PumpOnce, base::Unretained(this)));
    }

    std::string host_;
    uint16_t port_;
    uint16_t cb_port_;
    uint16_t dgram_cb_port_;
    quic::QuicConfig config_;
    std::unique_ptr<quic::QuicCryptoServerConfig> crypto_config_;
    std::unique_ptr<quic::QuicVersionManager> version_manager_;
    std::unique_ptr<quic::DeterministicConnectionIdGenerator> conn_id_gen_;
    std::unique_ptr<quic::QuicEventLoop> event_loop_;
    std::unique_ptr<quic::WebTransportOnlyDispatcher> dispatcher_;
    quic::OwnedSocketFd fd_;
    std::unique_ptr<quic::QuicServerIoHarness> io_;
    raw_ptr<EidolonQuicWorker> worker_ = nullptr;  // [multi-worker] воркер, на котором крутится этот listener
};

#endif // BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
// ===============================================================

// =========================================================================
// Фаза 3 Этап C — Connection Migration (Wi-Fi<->сота) для WT-over-H3 клиента.
// Validate-then-migrate: валидируем новый путь (PATH_CHALLENGE/RESPONSE), затем
// переносим QUIC-соединение на свежий сокет новой сети. Сессия MoQT и все стримы
// переживают переход прозрачно (тот же connection ID, ниже уровня приложения).
// Реализуем прямо на клиенте (методы объявлены патчем item 12): он владеет
// connection_/socket/reader и даёт к ним приватный доступ (static-линк).
// =========================================================================
namespace {

// Контекст валидации пути: отдаёт writer пробного (нового) сокета.
    class EidolonMigrationPathContext : public quic::QuicPathValidationContext {
    public:
        EidolonMigrationPathContext(const quic::QuicSocketAddress& self,
                                    const quic::QuicSocketAddress& peer,
                                    quic::QuicPacketWriter* writer)
                : quic::QuicPathValidationContext(self, peer), writer_(writer) {}
        quic::QuicPacketWriter* WriterToUse() override { return writer_; }

    private:
        raw_ptr<quic::QuicPacketWriter> writer_;  // не владеет (владеет клиент до коммита)
    };

// Result-delegate: на успехе валидации коммитим миграцию, иначе отменяем.
    class EidolonMigrationResultDelegate
            : public quic::QuicPathValidator::ResultDelegate {
    public:
        explicit EidolonMigrationResultDelegate(
                net::DedicatedWebTransportHttp3Client* client)
                : client_(client) {}
        void OnPathValidationSuccess(
                std::unique_ptr<quic::QuicPathValidationContext> context,
                quic::QuicTime /*start_time*/) override {
            LOG(INFO) << "EIDOLON_DIAG: migration path validated OK";
            client_->EidolonCommitMigration(std::move(context));
        }
        void OnPathValidationFailure(
                std::unique_ptr<quic::QuicPathValidationContext> /*context*/) override {
            LOG(INFO) << "EIDOLON_DIAG: migration path validation FAILED";
            client_->EidolonAbortMigration();
        }

    private:
        raw_ptr<net::DedicatedWebTransportHttp3Client> client_;
    };

}  // namespace

void net::DedicatedWebTransportHttp3Client::EidolonMigrateToNetwork(
        net::handles::NetworkHandle network) {
    if (!connection_ || !connection_->connected()) {
        LOG(INFO) << "EIDOLON_DIAG: migrate skipped (connection not ready)";
        return;
    }
    if (eidolon_probe_socket_ || eidolon_probe_reader_) {
        LOG(INFO) << "EIDOLON_DIAG: migrate already in progress, ignoring";
        return;
    }
    LOG(INFO) << "EIDOLON_DIAG: EidolonMigrateToNetwork network=" << network;

    // Пробный сокет на новой сети. Привязка к NetworkHandle сама маршрутизирует в
    // неё и обходит VPN-TUN на Android.
    eidolon_probe_socket_ =
            context_->GetNetworkSessionContext()
                    ->client_socket_factory->CreateDatagramClientSocket(
                            net::DatagramSocket::DEFAULT_BIND, network, net_log_.net_log(),
                            net_log_.source());
    if (quic_context_->params()->enable_socket_recv_optimization)
        eidolon_probe_socket_->EnableRecvOptimization();
    eidolon_probe_socket_->UseNonBlockingIO();

    net::IPEndPoint peer_ip = net::ToIPEndPoint(connection_->peer_address());
    int rv = eidolon_probe_socket_->ConnectAsync(
            peer_ip,
            base::BindOnce(
                    &net::DedicatedWebTransportHttp3Client::EidolonOnProbeConnected,
                    base::Unretained(this), connection_->peer_address()));
    if (rv != net::ERR_IO_PENDING)
        EidolonOnProbeConnected(connection_->peer_address(), rv);
}

void net::DedicatedWebTransportHttp3Client::EidolonOnProbeConnected(
        quic::QuicSocketAddress peer, int rv) {
    if (rv != net::OK || !eidolon_probe_socket_) {
        LOG(INFO) << "EIDOLON_DIAG: migrate probe connect failed rv=" << rv;
        EidolonAbortMigration();
        return;
    }
    eidolon_probe_socket_->SetReceiveBufferSize(net::kQuicSocketReceiveBufferSize);
    int dnf = eidolon_probe_socket_->SetDoNotFragment();
    (void)dnf;  // ERR_NOT_IMPLEMENTED допустимо (как в DoConnectConfigure)
    eidolon_probe_socket_->SetSendBufferSize(quic::kMaxOutgoingPacketSize * 20);

    eidolon_probe_writer_ = std::make_unique<net::QuicChromiumPacketWriter>(
            eidolon_probe_socket_.get(), task_runner_);
    eidolon_probe_reader_ = std::make_unique<net::QuicChromiumPacketReader>(
            std::move(eidolon_probe_socket_), quic_context_->clock(), this,
            net::kQuicYieldAfterPacketsRead,
            quic::QuicTime::Delta::FromMilliseconds(
                    net::kQuicYieldAfterDurationMilliseconds),
            net_log_);
    eidolon_probe_reader_->StartReading();

    net::IPEndPoint local;
    eidolon_probe_reader_->socket()->GetLocalAddress(&local);
    quic::QuicSocketAddress self = net::ToQuicSocketAddress(local);

    LOG(INFO) << "EIDOLON_DIAG: migrate validating path self=" << self.ToString()
              << " peer=" << peer.ToString();
    connection_->ValidatePath(
            std::make_unique<EidolonMigrationPathContext>(self, peer,
                                                          eidolon_probe_writer_.get()),
            std::make_unique<EidolonMigrationResultDelegate>(this),
            quic::PathValidationReason::kConnectionMigration);
}

void net::DedicatedWebTransportHttp3Client::EidolonCommitMigration(
        std::unique_ptr<quic::QuicPathValidationContext> context) {
    if (!eidolon_probe_writer_ || !eidolon_probe_reader_) {
        LOG(INFO) << "EIDOLON_DIAG: migrate commit without probe, aborting";
        EidolonAbortMigration();
        return;
    }
    quic::QuicSocketAddress self = context->self_address();
    quic::QuicSocketAddress peer = context->peer_address();
    // M.2 (Фаза 5) — CID rotation на миграции: фиксируем серверный CID ДО переноса,
    // чтобы подтвердить его смену ПОСЛЕ. quiche в MigratePath() сам зовёт
    // UpdateConnectionIdsOnMigration() и берёт запасной CID (сервер выдаёт их по
    // active_connection_id_limit, дефолт 2 → запас есть) — анти-корреляция пути на
    // проводе. Нам тут править нечего, только проверяем и логируем.
    quic::QuicConnectionId cid_before = connection_->connection_id();
    // Write-ошибки нового пути обрабатываем мы (как и для исходного writer).
    eidolon_probe_writer_->set_delegate(this);
    bool ok = connection_->MigratePath(self, peer, eidolon_probe_writer_.release(),
            /*owns_writer=*/true);
    LOG(INFO) << "EIDOLON_DIAG: migrate MigratePath ok=" << ok;
    if (!ok) {
        EidolonAbortMigration();
        return;
    }
    // Старый reader (и его сокет) уничтожается — трафик идёт с нового сокета.
    packet_reader_ = std::move(eidolon_probe_reader_);

    quic::QuicConnectionId cid_after = connection_->connection_id();
    LOG(INFO) << "EIDOLON_DIAG: M.2 CID on migration before=" << cid_before
              << " after=" << cid_after
              << (cid_before == cid_after ? " (NOT rotated — нет запасного CID?)"
                                          : " (rotated OK)");

    // M.1 (Фаза 5) — проактивный сброс MTU на свежем пути. После Wi-Fi→сота старый
    // (возможно подросший DPLPMTUD до ~1400) размер пакета черно-дырит на меньшем MTU
    // соты, пока blackhole-детектор не откатит — это вспышка потерь «толстых» пакетов.
    // Сразу ужимаем до безопасного 1200, затем ре-запускаем DPLPMTUD (growth-пробинг),
    // чтобы на новом пути снова найти оптимум. SetMaxPacketLength — публичный; ре-арм
    // дискавери — через патч-метод (SetMtuDiscoveryTarget приватный в quiche).
    connection_->SetMaxPacketLength(kEidolonMigrationSafeMtu);
    connection_->EidolonRestartMtuDiscovery();
    LOG(INFO) << "EIDOLON_DIAG: M.1 MTU reset to " << kEidolonMigrationSafeMtu
              << " + DPLPMTUD re-probe armed after migration";
}

// P5.4 (Фаза 5) — включить TLS-резумпцию: подключить общий персистентный
// session-cache к crypto_config этого клиента. Вызывается из MoQTDialHelper ДО
// Connect(). crypto_config_ приватный → метод добавлен патчем в заголовок клиента,
// а реализация тут (тот же TU, доступ к file-local кэшу). set_session_cache просто
// меняет shared_ptr; TlsClientHandshaker читает его на старте handshake.
void net::DedicatedWebTransportHttp3Client::EidolonEnableResumption() {
    crypto_config_.set_session_cache(EidolonSharedSessionCacheRef());
    LOG(INFO) << "EIDOLON_DIAG: P5.4 shared session-cache attached (resumption/0-RTT)";
}

// M.1 (Фаза 5) — ре-запуск DPLPMTUD после миграции. SetMtuDiscoveryTarget приватен в
// QuicConnection, поэтому это ЧЛЕН-функция QuicConnection (объявлена патчем в
// quic_connection.h), реализованная здесь: как член она имеет доступ к private.
// Enable(long_term_mtu_, target) заново взводит mtu_discoverer_; дальше MaybeSetMtuAlarm
// на отправках пакетов сам гонит growth-пробинг до нового оптимума на свежем пути.
void quic::QuicConnection::EidolonRestartMtuDiscovery() {
    SetMtuDiscoveryTarget(quic::kMtuDiscoveryTargetPacketSizeHigh);
}

void net::DedicatedWebTransportHttp3Client::EidolonAbortMigration() {
    eidolon_probe_reader_.reset();
    eidolon_probe_writer_.reset();
    eidolon_probe_socket_.reset();
}

// -------------------------------------------------------------------------
// C-API (ДЛЯ GOLANG)
// -------------------------------------------------------------------------

extern "C" {


static base::NoDestructor<net::TransportSecurityState> g_transport_security_state;

#if BUILDFLAG(IS_POSIX)
static base::FileDescriptorWatcher* g_file_descriptor_watcher = nullptr;
#endif

EIDOLON_EXPORT void eidolon_set_protect(EidolonProtectFunc cb) {
    g_protect_func = cb;
}

// =====================================================================================
// Weaver W1 #4 — JA4 enforcement (native-first, обе линии). См. weaver-w1-ja4-spec.md.
//
// EidolonJA4Compute() — ЕДИНСТВЕННАЯ реализация FoxIO JA4 над SSL_CLIENT_HELLO
// (авторитетный парсер BoringSSL). Обе линии кормят её: QUIC — из пропатченного
// TlsServerHandshaker::EarlySelectCertCallback (eidolon_ja4_quic_observe), TCP — через
// eidolon_ja4_compute (SSL_parse_client_hello над сырым hello, присланным Go-терминатором).
// Алгоритм БАЙТ-В-БАЙТ совпадает с Go-оракулом protocol/eidolon/ja4/ja4.go — CI-кросс-чек
// утверждает равенство выходов на одном и том же ClientHello (защита от дрейфа от стандарта).
// =====================================================================================
// Файл с ~3690 обёрнут в extern "C" {...}; восстанавливаем C++ linkage для внутренних
// C++-хелперов (иначе функции с std::string/std::vector получают C-linkage → предупреждения
// -Wreturn-type-c-linkage и риск ODR-коллизии по немангленному имени).
extern "C++" {
namespace {

// GREASE (RFC 8701): оба байта равны и младший ниббл == 0xa.
    inline bool EidolonJA4IsGREASE(uint16_t v) {
        return (v >> 8) == (v & 0xff) && (v & 0x0f) == 0x0a;
    }

    inline uint16_t EidolonJA4BE16(const uint8_t* p) {
        return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
    }

// hex4: uint16 как "%04x" (строчный, 4 цифры) — как fmt.Sprintf("%04x") в Go.
    std::string EidolonJA4Hex4(uint16_t v) {
        static const char kHex[] = "0123456789abcdef";
        char b[4] = { kHex[(v >> 12) & 0xf], kHex[(v >> 8) & 0xf],
                      kHex[(v >> 4) & 0xf], kHex[v & 0xf] };
        return std::string(b, 4);
    }

// hash12: первые 12 hex-символов SHA-256(s), строчные (hex.EncodeToString(h[:])[:12]).
    std::string EidolonJA4Hash12(const std::string& s) {
        uint8_t d[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const uint8_t*>(s.data()), s.size(), d);
        static const char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(12);
        for (int i = 0; i < 6; i++) {  // 6 байт = 12 hex
            out.push_back(kHex[d[i] >> 4]);
            out.push_back(kHex[d[i] & 0xf]);
        }
        return out;
    }

// count2: min(n,99), "%02d" (Go count2).
    std::string EidolonJA4Count2(size_t n) {
    if (n > 99) n = 99;
    char b[2] = { static_cast<char>('0' + n / 10), static_cast<char>('0' + n % 10) };
    return std::string(b, 2);
}

// sortedHex: отсортированный список %04x через ',' (пусто => ""). Числовая сортировка ==
// лексикографической для fixed-width hex, т.е. совпадает с Go sort.Strings по %04x-строкам.
std::string EidolonJA4SortedHex(std::vector<uint16_t> vs) {
    if (vs.empty()) return std::string();
    std::sort(vs.begin(), vs.end());
    std::string out;
    for (size_t i = 0; i < vs.size(); i++) {
        if (i) out.push_back(',');
        out += EidolonJA4Hex4(vs[i]);
    }
    return out;
}

// orderedHex: список %04x В ПОРЯДКЕ следования через ',' (Go orderedHex).
std::string EidolonJA4OrderedHex(const std::vector<uint16_t>& vs) {
    std::string out;
    for (size_t i = 0; i < vs.size(); i++) {
        if (i) out.push_back(',');
        out += EidolonJA4Hex4(vs[i]);
    }
    return out;
}

// version: старшая не-GREASE supported_versions, иначе legacy ch->version (Go version()).
std::string EidolonJA4Version(uint16_t legacy, const std::vector<uint16_t>& sup) {
    uint16_t v = legacy;
    if (!sup.empty()) {
        uint16_t mx = 0;
        for (uint16_t s : sup) if (s > mx) mx = s;
        if (mx != 0) v = mx;
    }
    switch (v) {
        case 0x0304: return "13";
        case 0x0303: return "12";
        case 0x0302: return "11";
        case 0x0301: return "10";
        case 0x0300: return "s3";
        case 0x0002: return "s2";
        default:     return "00";
    }
}

// readU16s: последовательность uint16 из d[0:len], GREASE отброшены (Go readU16s).
std::vector<uint16_t> EidolonJA4ReadU16s(const uint8_t* d, size_t len) {
    std::vector<uint16_t> out;
    for (size_t i = 0; i + 2 <= len; i += 2) {
        uint16_t v = EidolonJA4BE16(d + i);
        if (!EidolonJA4IsGREASE(v)) out.push_back(v);
    }
    return out;
}

// u16ListU16: 2-байтный префикс длины + uint16-список (signature_algorithms). Go u16ListU16.
std::vector<uint16_t> EidolonJA4U16ListU16(const uint8_t* d, size_t len) {
    if (len < 2) return {};
    size_t n = EidolonJA4BE16(d);
    if (n % 2 != 0 || 2 + n > len) return {};
    return EidolonJA4ReadU16s(d + 2, n);
}

// u16ListU8: 1-байтный префикс длины + uint16-список (supported_versions). Go u16ListU8.
std::vector<uint16_t> EidolonJA4U16ListU8(const uint8_t* d, size_t len) {
    if (len < 1) return {};
    size_t n = d[0];
    if (n % 2 != 0 || 1 + n > len) return {};
    return EidolonJA4ReadU16s(d + 1, n);
}

// alpnCode: первый+последний символ первого ALPN ("h2"->"h2","http/1.1"->"h1"), иначе "00".
std::string EidolonJA4ALPNCode(const std::string& first) {
    if (first.empty()) return "00";
    char b[2] = { first.front(), first.back() };
    return std::string(b, 2);
}

// firstALPN: первый протокол в ALPN-расширении ([listLen:2]{[len:1]proto}). Go firstALPN.
std::string EidolonJA4FirstALPN(const uint8_t* d, size_t len) {
    if (len < 3) return std::string();
    size_t l = d[2];
    if (3 + l > len) return std::string();
    return std::string(reinterpret_cast<const char*>(d + 3), l);
}

// EidolonJA4Compute: JA4a_JA4b_JA4c над SSL_CLIENT_HELLO. transport: 't' (TCP) / 'q' (QUIC).
std::string EidolonJA4Compute(const SSL_CLIENT_HELLO* ch, char transport) {
    // Ciphers: cipher_suites — уже СОДЕРЖИМОЕ списка (без 2-байтного префикса длины).
    std::vector<uint16_t> ciphers;
    for (size_t i = 0; i + 2 <= ch->cipher_suites_len; i += 2) {
        uint16_t c = EidolonJA4BE16(ch->cipher_suites + i);
        if (!EidolonJA4IsGREASE(c)) ciphers.push_back(c);
    }

    // Extensions: последовательность [type:2][len:2][data].
    std::vector<uint16_t> exts;
    bool sni = false;
    std::string alpnFirst;
    std::vector<uint16_t> sigAlgs;
    std::vector<uint16_t> supVers;
    {
        const uint8_t* e = ch->extensions;
        size_t end = ch->extensions_len;
        size_t pos = 0;
        while (pos + 4 <= end) {
            uint16_t etype = EidolonJA4BE16(e + pos);
            size_t elen = EidolonJA4BE16(e + pos + 2);
            pos += 4;
            if (pos + elen > end) break;
            const uint8_t* edata = e + pos;
            pos += elen;
            if (EidolonJA4IsGREASE(etype)) continue;
            exts.push_back(etype);
            switch (etype) {
                case 0x0000: sni = true; break;                                  // server_name
                case 0x0010: alpnFirst = EidolonJA4FirstALPN(edata, elen); break; // ALPN
                case 0x000d: sigAlgs = EidolonJA4U16ListU16(edata, elen); break;  // sig_algs
                case 0x002b: supVers = EidolonJA4U16ListU8(edata, elen); break;   // supported_versions
            }
        }
    }

    // JA4_a: transport + version + SNI-флаг + cipher-count + ext-count + ALPN-код.
    std::string a;
    a.push_back(transport);
    a += EidolonJA4Version(ch->version, supVers);
    a += (sni ? "d" : "i");
    a += EidolonJA4Count2(ciphers.size());
    a += EidolonJA4Count2(exts.size());  // счёт ВКЛЮЧАЕТ SNI+ALPN (как Go)
    a += EidolonJA4ALPNCode(alpnFirst);

    // JA4_b: sha256[:12] отсортированных ciphers; пусто => "000000000000".
    std::string b = ciphers.empty() ? std::string("000000000000")
                                    : EidolonJA4Hash12(EidolonJA4SortedHex(ciphers));

    // JA4_c: sha256[:12] от sorted(exts \ {SNI,ALPN}) + "_" + sigalgs в порядке.
    std::vector<uint16_t> cExts;
    cExts.reserve(exts.size());
    for (uint16_t t : exts) {
        if (t == 0x0000 || t == 0x0010) continue;
        cExts.push_back(t);
    }
    std::string c = EidolonJA4Hash12(EidolonJA4SortedHex(cExts) + "_" +
                                     EidolonJA4OrderedHex(sigAlgs));

    return a + "_" + b + "_" + c;
}

// g_ja4_allow — allow-set ТОЛЬКО для QUIC-линии (TCP проверяет членство на Go-стороне,
// натив лишь считает отпечаток). Пусто => выключено. Set-once до listen, читается на
// QUIC-потоке — всё под g_ja4_mu.
std::mutex g_ja4_mu;
std::vector<std::string> g_ja4_allow;

bool EidolonJA4Allowed(const std::string& fp) {
    std::lock_guard<std::mutex> lk(g_ja4_mu);
    if (g_ja4_allow.empty()) return true;  // выключено
    for (const auto& a : g_ja4_allow) if (a == fp) return true;
    return false;
}

// --- F2: SNI-скрин на QUIC-линии (cert-independent) ---
// g_sni_allow — набор ОЖИДАЕМЫХ SNI (server_names из конфига). Пусто => выключено. Проверяется
// по ЗНАЧЕНИЮ SNI из ClientHello, без участия TLS-сертификата — поэтому работает и на
// промежуточных узлах, у которых сертификата домена на диске НЕТ (они лишь экранируют SNI).
// Как и JA4: несовпадение => redirect-to-cover (тот же g_ja4_verdict, БЕЗ TLS-alert).
std::mutex g_sni_mu;
std::vector<std::string> g_sni_allow;

bool EidolonSNIAllowed(const std::string& sni) {
    std::lock_guard<std::mutex> lk(g_sni_mu);
    if (g_sni_allow.empty()) return true;  // выключено
    for (const auto& a : g_sni_allow) if (a == sni) return true;
    return false;
}

// Значение host_name из server_name-расширения (RFC 6066): [list_len:2]{[type:1][name_len:2]name}.
// Берём первую host_name(type==0) запись. "" если расширения/host_name нет. Тот же сырой разбор,
// что в EidolonJA4Compute (без новых BoringSSL-API).
std::string EidolonJA4ExtractSNIValue(const uint8_t* d, size_t len) {
    if (len < 5) return std::string();             // 2(list) + 1(type) + 2(name_len)
    size_t list_len = EidolonJA4BE16(d);
    if (2 + list_len > len) return std::string();
    size_t pos = 2;
    if (pos + 3 > len) return std::string();
    uint8_t name_type = d[pos]; pos += 1;
    size_t name_len = EidolonJA4BE16(d + pos); pos += 2;
    if (name_type != 0) return std::string();      // не host_name
    if (pos + name_len > len) return std::string();
    return std::string(reinterpret_cast<const char*>(d + pos), name_len);
}

// SNI из ClientHello: идём по расширениям [type:2][len:2][data] до server_name (0x0000).
std::string EidolonExtractSNIFromHello(const SSL_CLIENT_HELLO* ch) {
    const uint8_t* e = ch->extensions;
    size_t end = ch->extensions_len, pos = 0;
    while (pos + 4 <= end) {
        uint16_t etype = EidolonJA4BE16(e + pos);
        size_t elen = EidolonJA4BE16(e + pos + 2);
        pos += 4;
        if (pos + elen > end) break;
        const uint8_t* edata = e + pos;
        pos += elen;
        if (etype == 0x0000) return EidolonJA4ExtractSNIValue(edata, elen);
    }
    return std::string();
}

// Процессный серверный SSL_CTX для SSL_parse_client_hello (нужен лишь для TLS-vs-DTLS).
// Создаётся один раз, живёт до конца процесса. Потокобезопасная статическая инициализация.
SSL_CTX* EidolonJA4ServerCtx() {
    static SSL_CTX* ctx = SSL_CTX_new(TLS_method());
    return ctx;
}

}  // namespace
}  // extern "C++"

// eidolon_ja4_configure — set-once ДО eidolon_listen_quic/moqt. Копируем allow-set в глобал.
// n==0 / allow==nullptr => выключено (QUIC пускает всех). C-линкинг через объявление в bridge.h.
EIDOLON_EXPORT void eidolon_ja4_configure(const char* const* allow, size_t n) {
    std::lock_guard<std::mutex> lk(g_ja4_mu);
    g_ja4_allow.clear();
    if (allow != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (allow[i] != nullptr && allow[i][0] != '\0') {
                g_ja4_allow.emplace_back(allow[i]);
            }
        }
    }
    LOG(INFO) << "EIDOLON_DIAG: JA4 configure allow_count=" << g_ja4_allow.size();
}

// eidolon_sni_configure — F2: set-once ДО listen. Ожидаемые SNI (server_names). n==0/nullptr =>
// выключено (SNI не проверяется). Экранирует по значению из ClientHello, без сертификата.
EIDOLON_EXPORT void eidolon_sni_configure(const char* const* allow, size_t n) {
    std::lock_guard<std::mutex> lk(g_sni_mu);
    g_sni_allow.clear();
    if (allow != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (allow[i] != nullptr && allow[i][0] != '\0') {
                g_sni_allow.emplace_back(allow[i]);
            }
        }
    }
    LOG(INFO) << "EIDOLON_DIAG: SNI configure allow_count=" << g_sni_allow.size();
}

// eidolon_ja4_compute — JA4 сырого ClientHello (hello начинается с legacy_version, т.е.
// record+handshake заголовки уже сняты вызывающим). Пишет NUL-терминированную строку в out,
// возвращает её длину (без NUL) или <0 при ошибке разбора / нехватке буфера. Используется
// Go TCP-терминатором (ComputeJA4): считает только отпечаток, членство проверяет Go.
EIDOLON_EXPORT int eidolon_ja4_compute(const uint8_t* hello, size_t hello_len,
                                       char transport, char* out, size_t out_len) {
    if (hello == nullptr || hello_len == 0 || out == nullptr || out_len == 0) return -1;
    SSL_CTX* ctx = EidolonJA4ServerCtx();
    if (ctx == nullptr) return -1;
    SSL* ssl = SSL_new(ctx);
    if (ssl == nullptr) return -1;
    SSL_set_accept_state(ssl);  // серверный разбор
    SSL_CLIENT_HELLO ch;
    int ok = SSL_parse_client_hello(ssl, &ch, hello, hello_len);
    // Поля ch алиасят `hello` (валидны пока hello не изменён), НЕ ssl — считаем до SSL_free.
    std::string fp;
    if (ok) fp = EidolonJA4Compute(&ch, transport);
    SSL_free(ssl);
    if (!ok) return -1;
    if (fp.size() + 1 > out_len) return -1;  // не влезает вместе с NUL
    for (size_t i = 0; i < fp.size(); i++) out[i] = fp[i];
    out[fp.size()] = '\0';
    return static_cast<int>(fp.size());
}

// eidolon_ja4_quic_observe — QUIC-линия (из пропатченного TlsServerHandshaker::
// EarlySelectCertCallback, см. patch_chromium_v152.py). Считает JA4 той же реализацией и
// сверяет с allow-set. §9 (hard-decoy) РЕАЛИЗОВАН: вердикт пишется по connection-id в
// g_ja4_verdict (EidolonJA4SetVerdict); при несовпадении EidolonServerStream::ForwardToGo
// НЕ поднимает туннель-lane — клиент остаётся на анонсированном cover-треке (redirect-to-
// cover). Handshake здесь НЕ прерываем (TLS-alert демаскировал бы порт — запрещено спекой);
// отказ — per-stream, уже ПОСЛЕ успешного хендшейка. Токен в 80-байтной meta (acceptMetaLoop)
// остаётся резервным вторым слоем. conn_id — raw-байты server connection-id из
// session()->connection_id(); nullptr/0 => только лог (гейт выключен, обратная совместимость).
extern "C" void eidolon_ja4_quic_observe(const SSL_CLIENT_HELLO* ch,
                                         const uint8_t* conn_id, size_t conn_id_len) {
    if (ch == nullptr) return;
    std::string fp = EidolonJA4Compute(ch, 'q');
    bool ja4_ok = EidolonJA4Allowed(fp);
    // F2: дополнительный SNI-скрин по ЗНАЧЕНИЮ (cert-independent). Допуск = JA4 И SNI.
    std::string sni = EidolonExtractSNIFromHello(ch);
    bool sni_ok = EidolonSNIAllowed(sni);
    bool allowed = ja4_ok && sni_ok;
    LOG(INFO) << "EIDOLON_DIAG: QUIC JA4=" << fp << " ja4_ok=" << ja4_ok
              << " sni=" << sni << " sni_ok=" << sni_ok << " allowed=" << allowed;
    if (conn_id != nullptr && conn_id_len > 0) {
        EidolonJA4SetVerdict(std::string(reinterpret_cast<const char*>(conn_id), conn_id_len), allowed);
    }
}

// Фаза 6 — конфигурация сервиса-прикрытия. Зовётся один раз из Go (StartCoverIngest)
// ДО eidolon_listen_moqt. Копируем строки в глобалы (set-once pre-listen; машинерия
// прикрытия — только серверная IS_LINUX-часть, но символ экспортируем на всех ABI,
// т.к. cgo bridge.go ссылается на него и в android-сборке). ns=="" => per-session.
EIDOLON_EXPORT void eidolon_cover_configure(uint16_t cover_cb_port, const char* ns,
                                            const char* track) {
    g_cover_cb_port = cover_cb_port;
    g_cover_ns_override = (ns != nullptr) ? std::string(ns) : std::string();
    if (track != nullptr && track[0] != '\0') {
        g_cover_track = std::string(track);
    }
    g_cover_enabled = (cover_cb_port != 0);
    LOG(INFO) << "EIDOLON_DIAG: cover configured enabled=" << g_cover_enabled
              << " cb_port=" << g_cover_cb_port << " track=" << g_cover_track
              << " ns_override=" << (g_cover_ns_override.empty() ? "<per-session>" : g_cover_ns_override);
}

// P5.4 — путь к app-private директории для персистентного session-cache. Зовётся из Go
// ОДИН РАЗ ДО первого дозвона (NewOutbound). Ставит глобал, который читает ленивый
// конструктор EidolonSharedSessionCacheRef при первом EidolonEnableResumption. Пустой/нулевой
// путь => без персистентности (in-memory). Символ экспортируем на всех ABI (cgo ссылается).
EIDOLON_EXPORT void eidolon_set_resumption_cache_dir(const char* dir) {
    if (dir != nullptr && dir[0] != '\0') {
        EidolonResumptionDirRef() = std::string(dir);
        LOG(INFO) << "EIDOLON_DIAG: P5.4 resumption cache dir set=" << EidolonResumptionDirRef();
    }
}

#if BUILDFLAG(IS_ANDROID)
// C1 (Фаза 5): пин сетевого+крипто io-потока на энергоэффективные (little) ядра.
// Сетевой цикл QUIC + AEAD + сборка объектов — высокая пропускная способность, но
// НЕ пиковая частота; на little-ядрах та же работа потребляет в разы меньше ватт.
// Кластер little определяем по МИНИМАЛЬНОМУ cpu_capacity (надёжнее хардкода «ядра
// 0..3» — топологии разные). Нет данных capacity или ядра однородны (нет
// big.LITTLE) → НЕ пиним: мис-пиннинг хуже отсутствия. Запускается НА io-потоке,
// поэтому sched_setaffinity(0,…) целит именно его. Только Android: на сервере
// (Linux) пин на слабые ядра резал бы throughput.
void PinIoThreadToLittleCoresOnIoThread() {
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    if (ncpu <= 1 || ncpu > CPU_SETSIZE) {
        return;
    }
    std::vector<long> cap(static_cast<size_t>(ncpu), -1);
    long minCap = -1;
    for (long c = 0; c < ncpu; ++c) {
        std::ifstream f("/sys/devices/system/cpu/cpu" + std::to_string(c) + "/cpu_capacity");
        long v = 0;
        if (f >> v && v > 0) {
            cap[static_cast<size_t>(c)] = v;
            if (minCap < 0 || v < minCap) {
                minCap = v;
            }
        }
    }
    if (minCap < 0) {
        LOG(INFO) << "EIDOLON_DIAG: C1 affinity skipped (нет cpu_capacity)";
        return;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    int pinned = 0;
    for (long c = 0; c < ncpu; ++c) {
        if (cap[static_cast<size_t>(c)] == minCap) {
            CPU_SET(c, &set);
            ++pinned;
        }
    }
    if (pinned == 0 || pinned == ncpu) {
        LOG(INFO) << "EIDOLON_DIAG: C1 affinity skipped (однородные ядра, нет big.LITTLE)";
        return;
    }
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        LOG(INFO) << "EIDOLON_DIAG: C1 sched_setaffinity failed errno=" << errno;
    } else {
        LOG(INFO) << "EIDOLON_DIAG: C1 io-thread pinned to " << pinned
                  << " little core(s), cpu_capacity=" << minCap;
    }
}
#endif  // IS_ANDROID

EIDOLON_EXPORT void eidolon_init() {
    if (!base::CommandLine::InitializedForCurrentProcess()) {
        base::CommandLine::Init(0, nullptr);
    }
    if (!g_exit_manager) {
        // EIDOLON_DIAG: направляем логи Chromium и в системный журнал (logcat на Android),
        // и в stderr. На Linux у LOG_TO_SYSTEM_DEBUG_LOG нет ветки вывода (base/logging.cc
        // обрабатывает только Win/Apple/Android/Fuchsia), а ShouldLogToStderr пропускает лишь
        // ERROR/FATAL — поэтому INFO/WARNING на сервере терялись. LOG_TO_STDERR это чинит,
        // не ломая logcat на клиенте.
        {
            logging::LoggingSettings log_settings;
            log_settings.logging_dest = logging::LOG_TO_SYSTEM_DEBUG_LOG | logging::LOG_TO_STDERR;
            logging::InitLogging(log_settings);
            logging::SetMinLogLevel(logging::LOGGING_INFO);
            LOG(INFO) << "EIDOLON_DIAG: native logging initialized";
            // EIDOLON PERF: log-level gate. EIDOLON_LOG_LEVEL: 0/quiet=WARNING+ only,
            // 1/info=setup logs (default), 2/trace=also per-object trace. EIDOLON_TRACE=1
            // forces trace. Keeps the hot path quiet in production.
            if (const char* lvl = std::getenv("EIDOLON_LOG_LEVEL")) {
                const std::string s(lvl);
                if (s == "2" || s == "trace") {
                    g_eidolon_trace.store(true);
                } else if (s == "0" || s == "quiet") {
                    logging::SetMinLogLevel(logging::LOGGING_WARNING);
                }
            }
            if (const char* tr = std::getenv("EIDOLON_TRACE"); tr && tr[0] == '1') {
                g_eidolon_trace.store(true);
            }
            // EIDOLON PERF-DIAG: parse the runtime A/B knobs (defaults = current).
            {
                // EIDOLON PERF: default = BBRv2 + aggressive loss-tolerant tuning, the
                // §8 result (2026-12-30): with receive-GRO + the 8MB recv buffer (no socket
                // drops), the aggressive BBQ2+BBHI combo BUFFERBLOATS (21 MB/s @ 133ms srtt)
                // because a loss-ignoring CC + a big non-dropping buffer has no signal to stop
                // it building a deep queue. B2LO alone (ignore inflight_lo so BBRv2 does not
                // throttle on path loss) keeps the loss-tolerance WITHOUT the bloat: ~26-27 MB/s
                // @ ~35ms srtt. Dropped BBQ2/BBHI from the default. Override via EIDOLON_CC_TAGS.
                const char* ct = std::getenv("EIDOLON_CC_TAGS");
                const std::string spec = ct ? std::string(ct)
                                            : std::string("B2ON,B2LO,IW50");
                size_t i = 0;
                while (i <= spec.size()) {
                    size_t j = spec.find_first_of(", ", i);
                    const size_t end = (j == std::string::npos) ? spec.size() : j;
                    const std::string tok = spec.substr(i, end - i);
                    if (tok.size() == 4) {
                        g_cc_tags.push_back(quic::MakeQuicTag(
                                static_cast<uint8_t>(tok[0]), static_cast<uint8_t>(tok[1]),
                                static_cast<uint8_t>(tok[2]), static_cast<uint8_t>(tok[3])));
                    } else if (!tok.empty()) {
                        LOG(WARNING) << "EIDOLON_DIAG: ignoring non-4char CC tag '" << tok << "'";
                    }
                    if (j == std::string::npos) break;
                    i = j + 1;
                }
                LOG(INFO) << "EIDOLON_DIAG: CC tags spec='" << spec << "' count=" << g_cc_tags.size();
            }
            if (const char* ds = std::getenv("EIDOLON_DIAG_STATS"); ds && ds[0] == '1') {
                g_diag_stats.store(true);
                LOG(INFO) << "EIDOLON_DIAG: carrier stats logging ENABLED (250ms)";
            }
            if (const char* nf = std::getenv("EIDOLON_NO_FLUSH_PER_OBJECT"); nf && nf[0] == '1') {
                g_no_flush_per_obj.store(true);
                LOG(INFO) << "EIDOLON_DIAG: per-object GSO Flush DISABLED";
            }
            // Round 3 knobs.
            if (const char* fp = std::getenv("EIDOLON_FEED_PIPELINE"); fp && fp[0]) {
                int n = atoi(fp);
                if (n >= 1 && n <= 64) g_feed_pipeline.store(n);
                LOG(INFO) << "EIDOLON_DIAG: server feed pipeline depth=" << g_feed_pipeline.load();
            }
            if (const char* sb = std::getenv("EIDOLON_FD_SNDBUF"); sb && sb[0]) {
                int n = atoi(sb);
                if (n >= 0 && n <= 64 * 1024 * 1024) g_fd_sndbuf.store(n);
                LOG(INFO) << "EIDOLON_DIAG: client Go-FD SO_SNDBUF=" << g_fd_sndbuf.load();
            }
            if (const char* cf = std::getenv("EIDOLON_COALESCE_FD"); cf && cf[0]) {
                g_coalesce_fd.store(cf[0] == '1');
                LOG(INFO) << "EIDOLON_DIAG: client Go-FD write coalescing="
                          << g_coalesce_fd.load();
            }
        }
        g_exit_manager = new base::AtExitManager();
        base::ThreadPoolInstance::CreateAndStartWithDefaultParams("Eidolon_ThreadPool");
        g_io_thread = new base::Thread("EidolonIOThread");
        base::Thread::Options options;
        options.message_pump_type = base::MessagePumpType::IO;
        g_io_thread->StartWithOptions(std::move(options));

#if BUILDFLAG(IS_ANDROID)
        // C1: пин io-потока на little-ядра исполняем НА нём самом (задача в его
        // очереди), чтобы sched_setaffinity(0,…) применился к нужному потоку.
        g_io_thread->task_runner()->PostTask(
                FROM_HERE, base::BindOnce(&PinIoThreadToLittleCoresOnIoThread));
#endif

#if BUILDFLAG(IS_POSIX)
        g_file_descriptor_watcher = new base::FileDescriptorWatcher(g_io_thread->task_runner());
#endif

        // Отдельный поток под серверный QUIC event loop (см. g_quic_thread выше).
        // Только там, где компилируется серверный QUIC (Linux/ChromeOS); на клиенте
        // (Android) QUICListenHelper не собирается, лишний поток не нужен.
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
        // [EIDOLON multi-worker] K воркерных потоков под серверный QUIC (SO_REUSEPORT,
        // см. EIDOLON_MULTIWORKER_DESIGN.md). K = EIDOLON_QUIC_WORKERS, по умолчанию
        // min(online CPUs, 8), минимум 1. K=1 == прежнее однопоточное поведение.
        int qworkers;
        if (const char* wenv = std::getenv("EIDOLON_QUIC_WORKERS"); wenv && wenv[0]) {
            qworkers = std::atoi(wenv);
        } else {
            qworkers = base::SysInfo::NumberOfProcessors();
        }
        if (qworkers < 1) qworkers = 1;
        if (qworkers > 8) qworkers = 8;
        for (int wi = 0; wi < qworkers; ++wi) {
            auto w = std::make_unique<EidolonQuicWorker>();
            w->thread = std::make_unique<base::Thread>(
                    std::string("EidolonQuicThread") + std::to_string(wi));
            base::Thread::Options quic_options;
            quic_options.message_pump_type = base::MessagePumpType::IO;
            w->thread->StartWithOptions(std::move(quic_options));
            w->runner = w->thread->task_runner();
            g_quic_workers.push_back(std::move(w));
        }
        // Алиас на воркер 0: любой неконвертированный путь, ещё ссылающийся на g_quic_thread,
        // остаётся рабочим (целится в воркер 0) — страховка, а не штатный путь.
        g_quic_thread = g_quic_workers[0]->thread.get();
        LOG(INFO) << "EIDOLON_DIAG: QUIC workers started=" << g_quic_workers.size();
#endif
    }
}

void EnsureChromiumIOThread() {
    eidolon_init();
}

EIDOLON_EXPORT EidolonHandle eidolon_dial_tcp(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd) {
    EnsureChromiumIOThread();
    auto session = std::make_unique<EidolonSession>(data_fd, false);
    std::string target_host(host);
    std::string target_ip = target_host;
    std::string target_sni = target_host;
    size_t sep = target_host.find('|');
    if (sep != std::string::npos) {
        target_ip = target_host.substr(0, sep);
        target_sni = target_host.substr(sep + 1);
    }

    auto safe_span = UNSAFE_BUFFERS(base::span<const uint8_t>(token, token_len));
    std::vector<uint8_t> token_vec(safe_span.begin(), safe_span.end());
    base::WaitableEvent connect_event(base::WaitableEvent::ResetPolicy::MANUAL, base::WaitableEvent::InitialState::NOT_SIGNALED);

    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
            EidolonSession* sess, std::string ip_str, std::string sni_str, uint16_t port_num, std::vector<uint8_t> tok, base::WaitableEvent* event) {
        TCPDialHelper::Start(sess, ip_str, sni_str, port_num, tok, event);
    }, session.get(), target_ip, target_sni, port, token_vec, &connect_event));

    connect_event.Wait();
    if (session->is_closed_) {
        auto* s_ptr = session.release();
        g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](EidolonSession* s) { delete s; }, s_ptr));
        return nullptr;
    }
    return session.release();
}

EIDOLON_EXPORT EidolonHandle eidolon_dial_quic(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd) {
    EnsureChromiumIOThread();
    auto session = std::make_unique<EidolonSession>(data_fd, true);
    std::string target_host(host);
    std::string target_ip = target_host;
    std::string target_sni = target_host;
    size_t sep = target_host.find('|');
    if (sep != std::string::npos) {
        target_ip = target_host.substr(0, sep);
        target_sni = target_host.substr(sep + 1);
    }

    // ФИКС ВАРНИНГА: Используем безопасное копирование span
    auto safe_span = UNSAFE_BUFFERS(base::span<const uint8_t>(token, token_len));
    std::vector<uint8_t> token_vec(safe_span.begin(), safe_span.end());

    base::WaitableEvent connect_event(base::WaitableEvent::ResetPolicy::MANUAL, base::WaitableEvent::InitialState::NOT_SIGNALED);

    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
            EidolonSession* sess, std::string ip_str, std::string sni_str, uint16_t port_num, std::vector<uint8_t> tok, base::WaitableEvent* event) {
        QUICDialHelper::Start(sess, ip_str, sni_str, port_num, tok, event);
    }, session.get(), target_ip, target_sni, port, token_vec, &connect_event));

    connect_event.Wait();
    if (session->is_closed_) {
        auto* s_ptr = session.release();
        g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](EidolonSession* s) { delete s; }, s_ptr));
        return nullptr;
    }
    return session.release();
}

// Фаза 1: дозвон по MoQT (WebTransport-over-H3). Сигнатура как у dial_quic.
// Data-plane (Go-FD <-> MoQT объекты/датаграммы) — Фаза 2; пока устанавливаем
// только WebTransport + MoQT-сессию (control-plane) и валидируем линковку.
EIDOLON_EXPORT EidolonHandle eidolon_dial_moqt(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd, uintptr_t datagram_fd, int64_t network_handle) {
    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt ENTRY host=" << (host ? host : "(null)")
              << " port=" << port << " token_len=" << token_len << " data_fd=" << data_fd
              << " datagram_fd=" << datagram_fd << " network_handle=" << network_handle;
    EnsureChromiumIOThread();
    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt io-thread ready (running="
              << (g_io_thread && g_io_thread->IsRunning()) << ")";
    auto session = std::make_unique<EidolonSession>(data_fd, false, datagram_fd);
    session->is_moqt_ = true;
    std::string target_host(host);
    std::string target_ip = target_host;
    std::string target_sni = target_host;
    size_t sep = target_host.find('|');
    if (sep != std::string::npos) {
        target_ip = target_host.substr(0, sep);
        target_sni = target_host.substr(sep + 1);
    }
    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt parsed ip=" << target_ip
              << " sni=" << target_sni;

    auto safe_span = UNSAFE_BUFFERS(base::span<const uint8_t>(token, token_len));
    std::vector<uint8_t> token_vec(safe_span.begin(), safe_span.end());

    base::WaitableEvent connect_event(base::WaitableEvent::ResetPolicy::MANUAL, base::WaitableEvent::InitialState::NOT_SIGNALED);

    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt posting MoQTDialHelper::Start to io-thread";
    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
                                                                           EidolonSession* sess, std::string ip_str, std::string sni_str, uint16_t port_num, std::vector<uint8_t> tok, base::WaitableEvent* event, net::handles::NetworkHandle net_handle) {
                                                                       MoQTDialHelper::Start(sess, ip_str, sni_str, port_num, tok, event, net_handle);
                                                                   }, session.get(), target_ip, target_sni, port, token_vec, &connect_event,
                                                                   static_cast<net::handles::NetworkHandle>(network_handle)));

    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt waiting on connect_event";
    connect_event.Wait();
    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt connect_event signaled, is_closed="
              << session->is_closed_;
    if (session->is_closed_) {
        LOG(ERROR) << "EIDOLON_DIAG: eidolon_dial_moqt FAILED (session closed) -> returning null";
        auto* s_ptr = session.release();
        g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](EidolonSession* s) { delete s; }, s_ptr));
        return nullptr;
    }
    LOG(INFO) << "EIDOLON_DIAG: eidolon_dial_moqt SUCCESS -> returning handle";
    return session.release();
}

// Multi-stream: открыть новый per-flow reliable subgroup. Создаёт socketpair, отдаёт
// Go его конец, свой конец регистрирует на g_io_thread (RegisterFlowStream). Синхронного
// ожидания не нужно — fd валиден сразу, watcher встаёт асинхронно на том же потоке
// (задачи RegisterFlowStream/teardown/delete сериализованы FIFO -> порядок сохранён).
EIDOLON_EXPORT intptr_t eidolon_open_stream(EidolonHandle handle, uint64_t* out_subgroup) {
#if BUILDFLAG(IS_POSIX)
auto* session = static_cast<EidolonSession*>(handle);
    if (!session || session->is_closed_ || !session->is_moqt_) return -1;
    if (!g_io_thread) return -1;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
        LOG(ERROR) << "EIDOLON_DIAG: eidolon_open_stream socketpair failed errno=" << errno;
        return -1;
    }
    // Fix B: аллоцируем subgroup ЗДЕСЬ (синхронно), чтобы вернуть его Go до записи преамбулы —
    // клиенту нужен subgroup для context=CtxMoQTReliable‖BE8(subgroup) reliable-токена. atomic:
    // вызыватель ≠ g_io_thread. Публикация на "u" использует тот же subgroup (FlowChannel).
    const uint64_t subgroup = session->next_flow_subgroup_.fetch_add(1, std::memory_order_relaxed);
    if (out_subgroup) *out_subgroup = subgroup;
    // native держит sp[0] (качает его <-> subgroup), Go получает sp[1].
    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce(
            &EidolonSession::RegisterFlowStream, base::Unretained(session),
            static_cast<uintptr_t>(sp[0]), static_cast<uintptr_t>(sp[1]), subgroup));
    LOG(INFO) << "EIDOLON_DIAG: eidolon_open_stream native_fd=" << sp[0] << " go_fd=" << sp[1]
              << " subgroup=" << subgroup;
    return static_cast<intptr_t>(sp[1]);
#else
(void)handle; (void)out_subgroup;
return -1;  // multi-stream: только POSIX (как датаграм-lane)
#endif
}

// Multi-stream: закрыть per-flow поток по его Go-fd (FIN subgroup + освободить канал).
// Закрытие Go-конца fd тоже вызовет EOF-teardown нативно; это явный детерминированный путь.
EIDOLON_EXPORT void eidolon_close_stream(EidolonHandle handle, uintptr_t go_fd) {
#if BUILDFLAG(IS_POSIX)
auto* session = static_cast<EidolonSession*>(handle);
    if (!session || !g_io_thread) return;
    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce(
            &EidolonSession::CloseFlowByGoFd, base::Unretained(session), go_fd));
#else
(void)handle; (void)go_fd;
#endif
}

EIDOLON_EXPORT int eidolon_export_key(EidolonHandle handle, uint8_t* out_key, size_t key_len) {
if (!handle || key_len != 32) return -1;
auto* session = static_cast<EidolonSession*>(handle);
int result = -1;
base::WaitableEvent event(base::WaitableEvent::ResetPolicy::MANUAL, base::WaitableEvent::InitialState::NOT_SIGNALED);

g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
        EidolonSession* s, uint8_t* key, size_t len, int* res, base::WaitableEvent* ev) {
    if (s->is_moqt_) {
        // MoQT: экспортируем keying material из несущей QUIC-сессии под WebTransport.
        if (s->wt_client_ && s->wt_client_->session()) {
            auto* wt = static_cast<quic::WebTransportHttp3*>(s->wt_client_->session());
            quic::QuicSpdySession* qs = wt->eidolon_quic_session();
            const quic::QuicCryptoStream* cs = qs ? qs->GetCryptoStream() : nullptr;
            std::string exported;
            if (cs && const_cast<quic::QuicCryptoStream*>(cs)->ExportKeyingMaterial(
                    "eidolon-traffic-key", "", len, &exported) && exported.size() == len) {
                memcpy(key, exported.data(), len);
                *res = 0;
            }
        }
    } else if (s->is_quic_) {
        if (s->quic_session_handle && s->quic_session_handle->ExportKeyingMaterial("eidolon-traffic-key", "", key, len)) {
            *res = 0;
        }
    } else {
        auto* ssl_socket = static_cast<net::SSLClientSocket*>(s->tcp_socket.get());
        if (ssl_socket) {
            // ФИКС ВАРНИНГА: Используем макросы безопасности
            int export_rv = ssl_socket->ExportKeyingMaterial(
                    "eidolon-traffic-key",
                    std::nullopt,
                    UNSAFE_BUFFERS(base::span<uint8_t>(key, len))
            );
            if (export_rv == net::OK) {
                *res = 0;
            }
        }
    }
    ev->Signal();
}, session, out_key, key_len, &result, &event));

event.Wait();
return result;
}

EIDOLON_EXPORT void eidolon_close(EidolonHandle handle) {
if (!handle) return;
auto* session = static_cast<EidolonSession*>(handle);
if (g_io_thread) {
g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](EidolonSession* s) {
    delete s;
}, session));
} else {
delete session;
}
}

// Фаза 3 Этап C — мигрировать несущее QUIC-соединение сессии на другую сеть
// Android (Wi-Fi<->сота) без разрыва туннеля. network_handle — NetworkHandle из
// ConnectivityManager (Network.getNetworkHandle()). Только для MoQT/QUIC-несущей
// (wt_client_); TCP-линии не мигрируют (перехиливаются пулом в Go).
EIDOLON_EXPORT void eidolon_migrate(EidolonHandle handle, int64_t network_handle) {
if (!handle || !g_io_thread) return;
auto* session = static_cast<EidolonSession*>(handle);
g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
        EidolonSession* s, net::handles::NetworkHandle net_handle) {
    if (s->is_closed_ || !s->wt_client_) return;
    auto* wt = static_cast<net::DedicatedWebTransportHttp3Client*>(s->wt_client_.get());
    wt->EidolonMigrateToNetwork(net_handle);
}, session, static_cast<net::handles::NetworkHandle>(network_handle)));
}

// WP-4 (Фаза 5) — смена энергетического режима несущей (P5.1 keep-alive + P5.3 wake).
// state: 0=active (foreground), 1=background, 2=doze. Go зовёт из Android-колбэка на
// жизненный цикл приложения (foreground/background) и Doze (PowerManager). Делает:
//  • выставляет keep-alive-таймаут пинга под режим (фаерит лишь в простое, трафик его
//    вытесняет; все значения < idle=120с) — реже радио-пробуждений в фоне/Doze;
//  • при ПРОБУЖДЕНИИ (переход в active) немедленно шлёт PING — высокоприоритетный
//    health-check пути: вынуждает немедленный ACK-обмен, quiche-recovery (PTO) тут же
//    до-ретрансмитит всё потерянное во сне по НАДЁЖНОЙ линии (это и есть «resync» из
//    P5.3). Явный запрос SN/окна + до-запрос FEC НЕ применим: надёжная линия
//    (CONNECT-стрим) само-восстанавливается ретрансмитом QUIC, а датаграм-lane
//    forward-error-corrected by design (NACK-канала нет — FEC заменяет ретрансмит).
// Fire-and-forget: без WaitableEvent, как eidolon_migrate.
EIDOLON_EXPORT void eidolon_set_power_state(EidolonHandle handle, int state) {
if (!handle || !g_io_thread) return;
auto* session = static_cast<EidolonSession*>(handle);
g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
        EidolonSession* s, int st) {
    if (s->is_closed_ || !s->is_moqt_ || !s->wt_client_ || !s->wt_client_->session())
        return;
    auto* wt = static_cast<quic::WebTransportHttp3*>(s->wt_client_->session());
    quic::QuicSpdySession* qs = wt->eidolon_quic_session();
    quic::QuicConnection* conn = qs ? qs->connection() : nullptr;
    if (!conn || !conn->connected()) return;

    int interval_ms = kEidolonKeepAliveActiveMs;
    const char* name = "active";
    if (st == kEidolonPowerBackground) {
        interval_ms = kEidolonKeepAliveBackgroundMs; name = "background";
    } else if (st == kEidolonPowerDoze) {
        interval_ms = kEidolonKeepAliveDozeMs; name = "doze";
    }
    conn->set_keep_alive_ping_timeout(
            quic::QuicTime::Delta::FromMilliseconds(interval_ms));

    // Пробуждение (любой переход В active): немедленный health-check пути.
    bool waking = (st == kEidolonPowerActive) && (s->power_state_ != kEidolonPowerActive);
    if (waking) {
        conn->SendPing();
        LOG(INFO) << "EIDOLON_DIAG: P5.3 wake resync — high-prio PING sent";
    }
    s->power_state_ = st;
    LOG(INFO) << "EIDOLON_DIAG: P5.1 power state=" << name
              << " keep-alive=" << interval_ms << "ms";
}, session, state));
}

// Фаза 4 FC-3 — снимок congestion-состояния несущей QUIC-сессии под WebTransport
// для receiver-driven flow control (адаптив FEC в пределах свободной ёмкости).
// Модель та же, что у eidolon_export_key: хоп на g_io_thread + WaitableEvent,
// доступ к несущей QUIC через wt->eidolon_quic_session()->connection().
// Только клиентская MoQT-несущая (wt_client_); иначе -1.
//
// NB(CI): имена аксессоров quiche подтвердить при первой сборке chromium —
// sent_packet_manager().BandwidthEstimate()/GetCongestionWindowInBytes()/
// GetBytesInFlight()/GetRttStats()->smoothed_rtt(); GetStats().packets_lost.
// ECN-CE: cs.num_ecn_marks_received.ce (QuicEcnCounts, quiche quic_types.h).
EIDOLON_EXPORT int eidolon_get_stats(EidolonHandle handle, EidolonStats* out) {
if (!handle || !out) return -1;
auto* session = static_cast<EidolonSession*>(handle);
int result = -1;
*out = EidolonStats{};
base::WaitableEvent event(base::WaitableEvent::ResetPolicy::MANUAL, base::WaitableEvent::InitialState::NOT_SIGNALED);

g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
        EidolonSession* s, EidolonStats* o, int* res, base::WaitableEvent* ev) {
    if (s->is_moqt_ && s->wt_client_ && s->wt_client_->session()) {
        auto* wt = static_cast<quic::WebTransportHttp3*>(s->wt_client_->session());
        quic::QuicSpdySession* qs = wt->eidolon_quic_session();
        quic::QuicConnection* conn = qs ? qs->connection() : nullptr;
        if (conn) {
            const quic::QuicConnectionStats& cs = conn->GetStats();
            const quic::QuicSentPacketManager& spm = conn->sent_packet_manager();
            int64_t bw = spm.BandwidthEstimate().ToBytesPerSecond();
            if (bw > 0) o->bandwidth_bps = static_cast<uint64_t>(bw);
            o->cwnd_bytes = static_cast<uint64_t>(spm.GetCongestionWindowInBytes());
            o->inflight_bytes = static_cast<uint64_t>(spm.GetBytesInFlight());
            const quic::RttStats* rtt = spm.GetRttStats();
            if (rtt) {
                int64_t us = rtt->smoothed_rtt().ToMicroseconds();
                if (us > 0) o->smoothed_rtt_us = static_cast<uint64_t>(us);
            }
            o->packets_lost = static_cast<uint64_t>(cs.packets_lost);
            // ECN-CE: кумулятивно получено CE-марок несущей (ранний сигнал
            // затора для AIMD-отступления spare в flowctl, до роста loss).
            o->ecn_ce = static_cast<uint64_t>(cs.num_ecn_marks_received.ce);
            // DPLPMTUD: макс. payload WT-датаграммы (quiche учёл path-MTU
            // несущей QUIC + WT-оверхед) — бюджет кадра для датаграм-lane в Go.
            o->max_datagram = static_cast<uint64_t>(wt->GetMaxDatagramSize());
            *res = 0;
        }
    }
    ev->Signal();
}, session, out, &result, &event));

event.Wait();
return result;
}

EIDOLON_EXPORT EidolonHandle eidolon_listen_quic(const char* host, uint16_t port, const uint8_t* secret, size_t secret_len, uintptr_t cb_port) {
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
    EnsureChromiumIOThread();
    auto session = std::make_unique<EidolonSession>(0, true);
    std::string target_host(host);

    g_io_thread->task_runner()->PostTask(FROM_HERE, base::BindOnce([](
            std::string host_str, uint16_t port_num, uint16_t p) {
        QUICListenHelper::Start(host_str, port_num, p);
    }, target_host, port, static_cast<uint16_t>(cb_port)));

    return session.release();
#else
    return nullptr;
#endif
}

// Серверный listen по MoQT (WebTransport-over-H3). Сигнатура как у eidolon_listen_quic.
// secret сейчас не используется для ключей (sessionKey = TLS-экспортер несущей сессии);
// токен авторитетно валидирует Go по 80-байтовой meta, как в QUIC-пути.
EIDOLON_EXPORT EidolonHandle eidolon_listen_moqt(const char* host, uint16_t port, const uint8_t* secret, size_t secret_len, uintptr_t cb_port, uintptr_t datagram_cb_port) {
#if BUILDFLAG(IS_LINUX) || BUILDFLAG(IS_CHROMEOS)
    (void)secret; (void)secret_len;
    EnsureChromiumIOThread();
    auto session = std::make_unique<EidolonSession>(0, false);
    session->is_moqt_ = true;
    std::string target_host(host);
    EidolonMoqtListenHelper::Start(target_host, port, static_cast<uint16_t>(cb_port),
                                   static_cast<uint16_t>(datagram_cb_port));
    return session.release();
#else
    (void)secret; (void)secret_len; (void)datagram_cb_port;
    return nullptr;
#endif
}

} // extern "C"


#if defined(__ANDROID__)
#include <jni.h>
#include "base/android/jni_android.h"

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {
    base::android::InitVM(vm);
    return JNI_VERSION_1_4;
}
#endif
