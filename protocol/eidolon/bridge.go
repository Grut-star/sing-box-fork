package eidolon

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo android,arm64 LDFLAGS: -L${SRCDIR}/lib/arm64-v8a -leidolon -lstdc++ -lm
#cgo android,arm LDFLAGS: -L${SRCDIR}/lib/armeabi-v7a -leidolon -lstdc++ -lm
#cgo android,amd64 LDFLAGS: -L${SRCDIR}/lib/x86_64 -leidolon -lstdc++ -lm
#cgo android,386 LDFLAGS: -L${SRCDIR}/lib/x86 -leidolon -lstdc++ -lm
#cgo !android LDFLAGS: -L${SRCDIR}/lib -leidolon -lstdc++ -lm
#include "bridge.h"
#include <stdlib.h>
#include <stdint.h>

extern void eidolon_init();

// EIDOLON_DIAG: регистрируем Go-колбэк защиты сокета (определён через //export в protect_export.go).
// Колбэк зовёт Android VpnService.protect на fd нативного сокета до connect.
extern int eidolonProtectFd(int fd);
static void eidolon_register_protect(void) { eidolon_set_protect(eidolonProtectFd); }

// Модифицированные сигнатуры C для передачи data_fd как uintptr_t (безопасно для Windows SOCKET)
// extern EidolonHandle eidolon_dial_tcp(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd);
// extern EidolonHandle eidolon_dial_quic(const char* host, uint16_t port, const uint8_t* token, size_t token_len, uintptr_t data_fd);
// extern int eidolon_export_key(EidolonHandle handle, uint8_t* out_key, size_t key_len);
// extern void eidolon_close(EidolonHandle handle);
*/
import "C"
import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/protocol/eidolon/flowctl"
	"github.com/sagernet/sing-box/protocol/eidolon/weaver"
)

var (
	activeHandlesMu sync.Mutex
	activeHandles   = make(map[uintptr]struct{})
)

func registerActiveHandle(h C.EidolonHandle) {
	if h == nil {
		return
	}
	activeHandlesMu.Lock()
	activeHandles[uintptr(h)] = struct{}{}
	activeHandlesMu.Unlock()
}

func safeCloseHandle(h C.EidolonHandle) bool {
	if h == nil {
		C.eidolon_close(nil)
		return false
	}
	u := uintptr(h)
	activeHandlesMu.Lock()
	_, exists := activeHandles[u]
	if exists {
		delete(activeHandles, u)
	}
	activeHandlesMu.Unlock()

	if exists {
		C.eidolon_close(h)
		return true
	}
	return false
}

// EidolonClose safely closes a raw EidolonHandle with idempotency, double-close protection, and invalid handle checking.
func EidolonClose(handle unsafe.Pointer) bool {
	return safeCloseHandle(C.EidolonHandle(handle))
}

// CloseHandle is an alias for EidolonClose.
func CloseHandle(handle unsafe.Pointer) bool {
	return safeCloseHandle(C.EidolonHandle(handle))
}

// RawDialTCP invokes C.eidolon_dial_tcp directly for boundary stress testing.
func RawDialTCP(host string, port int, token []byte, dataFd uintptr) unsafe.Pointer {
	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))

	safeToken := token
	if len(safeToken) < 32 {
		safeToken = make([]byte, 32)
		copy(safeToken, token)
	}

	var cToken *C.uint8_t
	if len(safeToken) > 0 {
		cToken = (*C.uint8_t)(unsafe.Pointer(&safeToken[0]))
	}

	h := C.eidolon_dial_tcp(cHost, C.uint16_t(port), cToken, C.size_t(len(safeToken)), C.uintptr_t(dataFd))
	if h != nil {
		registerActiveHandle(h)
	}
	return unsafe.Pointer(h)
}

// RawDialQUIC invokes C.eidolon_dial_quic directly for boundary stress testing.
func RawDialQUIC(host string, port int, token []byte, dataFd uintptr) unsafe.Pointer {
	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))

	var cToken *C.uint8_t
	if len(token) > 0 {
		cToken = (*C.uint8_t)(unsafe.Pointer(&token[0]))
	}

	h := C.eidolon_dial_quic(cHost, C.uint16_t(port), cToken, C.size_t(len(token)), C.uintptr_t(dataFd))
	if h != nil {
		registerActiveHandle(h)
	}
	return unsafe.Pointer(h)
}

// EidolonDialTCP is an alias for RawDialTCP.
func EidolonDialTCP(host string, port int, token []byte, dataFd uintptr) unsafe.Pointer {
	return RawDialTCP(host, port, token, dataFd)
}

// EidolonDialQUIC is an alias for RawDialQUIC.
func EidolonDialQUIC(host string, port int, token []byte, dataFd uintptr) unsafe.Pointer {
	return RawDialQUIC(host, port, token, dataFd)
}

// RawDialBoundaryStress directly invokes C.eidolon_dial_tcp or C.eidolon_dial_quic with raw pointers and
// explicit lengths, verifying that the CGO bridge safely bounds-checks parameters (e.g. nil pointers with non-zero lengths)
// to prevent out-of-bounds memory access.
func RawDialBoundaryStress(isQUIC bool, host string, port int, tokenPtr unsafe.Pointer, tokenLen int, dataFd uintptr) unsafe.Pointer {
	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))

	// CGO bounds validation: if tokenPtr is nil, ensure tokenLen is 0 to prevent null buffer over-reads
	if tokenPtr == nil {
		tokenLen = 0
	}

	var h C.EidolonHandle
	if isQUIC {
		h = C.eidolon_dial_quic(cHost, C.uint16_t(port), (*C.uint8_t)(tokenPtr), C.size_t(tokenLen), C.uintptr_t(dataFd))
	} else {
		h = C.eidolon_dial_tcp(cHost, C.uint16_t(port), (*C.uint8_t)(tokenPtr), C.size_t(tokenLen), C.uintptr_t(dataFd))
	}
	if h != nil {
		registerActiveHandle(h)
	}
	return unsafe.Pointer(h)
}

func init() {
	// Гарантирует, что среда Chromium инициализируется один раз при старте
	C.eidolon_init()
	// Регистрируем нативный колбэк защиты сокета (сама функция protect ставится позже
	// через SetProtectFunc, когда известен platform interface бокса).
	C.eidolon_register_protect()
}

// resumptionDirOnce гарантирует единичную установку директории персистентного
// session-cache (P5.4): тикеты TLS1.3-резумпции переживают перезапуск процесса (:bg
// рестарт иначе терял in-memory кэш → холодный старт шёл полным handshake). Путь
// app-private (рабочая директория бокса). С диска поднимается ТОЛЬКО 1-RTT —
// см. EidolonPersistentSessionCache в нативке.
var resumptionDirOnce sync.Once

// setResumptionCacheDir передаёт нативке директорию для персистентной резумпции.
// Зовётся из NewOutbound (есть ctx с app-private путём) ДО первого дозвона. Идемпотентно.
func setResumptionCacheDir(dir string) {
	resumptionDirOnce.Do(func() {
		if dir == "" {
			return
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
		cDir := C.CString(dir)
		defer C.free(unsafe.Pointer(cDir))
		C.eidolon_set_resumption_cache_dir(cDir)
	})
}

// ConfigureJA4 передаёт нативному стеку версионный JA4 allow-set (Weaver W1 #4) ДО listen
// (модель eidolon_cover_configure). Пустой набор => выключено (QUIC-линия пускает всех).
// Строки копируются внутрь нативки, так что освобождаем C-буфер сразу после вызова.
func ConfigureJA4(allow []string) {
	if len(allow) == 0 {
		C.eidolon_ja4_configure(nil, 0)
		return
	}
	cArr := make([]*C.char, len(allow))
	for i, s := range allow {
		cArr[i] = C.CString(s)
	}
	C.eidolon_ja4_configure((**C.char)(unsafe.Pointer(&cArr[0])), C.size_t(len(allow)))
	for _, p := range cArr {
		C.free(unsafe.Pointer(p))
	}
}

// ConfigureSNI передаёт нативному стеку ожидаемые SNI (server_names) для QUIC-линии (F2) ДО
// listen. Пустой набор => выключено (SNI не проверяется). Экранирование по значению SNI из
// ClientHello — без участия сертификата, поэтому работает и на промежуточных узлах без
// сертификата домена. Строки копируются внутрь нативки; C-буфер освобождаем сразу.
func ConfigureSNI(allow []string) {
	if len(allow) == 0 {
		C.eidolon_sni_configure(nil, 0)
		return
	}
	cArr := make([]*C.char, len(allow))
	for i, s := range allow {
		cArr[i] = C.CString(s)
	}
	C.eidolon_sni_configure((**C.char)(unsafe.Pointer(&cArr[0])), C.size_t(len(allow)))
	for _, p := range cArr {
		C.free(unsafe.Pointer(p))
	}
}

// ComputeJA4 считает JA4-отпечаток сырого ClientHello через нативный BoringSSL-парсер
// (авторитетный, тот же, что на QUIC-линии). helloBody начинается с legacy_version
// (record+handshake заголовки сняты). transport — 't' или 'q'. ok=false при ошибке разбора
// или стабовой нативке. Символ резолвится только при линковке .so в CI.
func ComputeJA4(helloBody []byte, transport byte) (string, bool) {
	if len(helloBody) == 0 {
		return "", false
	}
	out := make([]byte, 64) // JA4 = 36 символов + NUL; 64 с запасом
	n := C.eidolon_ja4_compute(
		(*C.uint8_t)(unsafe.Pointer(&helloBody[0])),
		C.size_t(len(helloBody)),
		C.char(transport),
		(*C.char)(unsafe.Pointer(&out[0])),
		C.size_t(len(out)),
	)
	if n <= 0 || int(n) > len(out) {
		return "", false
	}
	return string(out[:int(n)]), true
}

// globalProtect хранит функцию защиты сокета (Android VpnService.protect через platform interface).
// Доступ из нативного колбэка eidolonProtectFd (protect_export.go).
var globalProtect atomic.Pointer[func(fd int) error]

// SetProtectFunc задаёт функцию защиты исходящих сокетов нативного стека.
// Передай nil, чтобы снять (на платформах без VpnService protect не нужен).
func SetProtectFunc(f func(fd int) error) {
	if f == nil {
		globalProtect.Store(nil)
		return
	}
	globalProtect.Store(&f)
}

// NativeStackConn реализует стандартный интерфейс net.Conn,
// но физически I/O операции идут через платформозависимый пайп напрямую в ядро Chromium.
type NativeStackConn struct {
	closeMu  sync.RWMutex
	closed   bool
	handle   C.EidolonHandle
	dataConn net.Conn
	// Фаза 4: ненадёжный датаграм-канал (MoQT datagram-objects). nil для TCP/QUIC
	// и для MoQT-сессий без датаграм-lane. Кадрирование [len:2 BE][payload].
	datagramConn net.Conn
	dgramWriteMu sync.Mutex
	localAddr    net.Addr
	remoteAddr   net.Addr
}

// RawHandle returns the underlying EidolonHandle as an unsafe.Pointer (for testing and diagnostic introspection).
func (c *NativeStackConn) RawHandle() unsafe.Pointer {
	if c == nil {
		return nil
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	return unsafe.Pointer(c.handle)
}

// IsClosed reports whether the carrier has been torn down. Used by the multi-stream
// QUIC lane (no smux) to judge liveness off the native carrier instead of a mux.
func (c *NativeStackConn) IsClosed() bool {
	if c == nil {
		return true
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	return c.closed || c.handle == nil
}

// Migrate переносит несущее QUIC/MoQT-соединение на другую сеть Android
// (Wi-Fi<->сота) без разрыва туннеля. networkHandle — Network.getNetworkHandle()
// из ConnectivityManager. No-op для закрытых и не-MoQT соединений (нативная
// сторона сама игнорирует не-MoQT handle).
func (c *NativeStackConn) Migrate(networkHandle int64) {
	if c == nil {
		return
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	if c.closed || c.handle == nil {
		return
	}
	C.eidolon_migrate(c.handle, C.int64_t(networkHandle))
}

// SetPowerState сообщает несущей энергетический режим приложения (Фаза 5 WP-4):
// 0=active (foreground), 1=background, 2=doze. Нативка подстраивает keep-alive
// heartbeat несущей (реже радио-пробуждений в фоне/Doze) и на переходе в active
// шлёт немедленный wake-resync PING. No-op для закрытых/не-MoQT соединений.
func (c *NativeStackConn) SetPowerState(state int) {
	if c == nil {
		return
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	if c.closed || c.handle == nil {
		return
	}
	C.eidolon_set_power_state(c.handle, C.int(state))
}

// CarrierStats снимает congestion-телеметрию несущей MoQT/QUIC-сессии (FC-3) для
// receiver-driven flow control. ok=false, если сессия не MoQT/не готова/закрыта
// или нативный стек — стаб (вернёт -1): тогда flowctl остаётся loss-driven.
func (c *NativeStackConn) CarrierStats() (flowctl.CarrierStats, bool) {
	if c == nil {
		return flowctl.CarrierStats{}, false
	}
	c.closeMu.RLock()
	h := c.handle
	closed := c.closed
	c.closeMu.RUnlock()
	if closed || h == nil {
		return flowctl.CarrierStats{}, false
	}
	var cs C.EidolonStats
	if C.eidolon_get_stats(h, &cs) != 0 {
		return flowctl.CarrierStats{}, false
	}
	return flowctl.CarrierStats{
		BandwidthBps:  uint64(cs.bandwidth_bps),
		CwndBytes:     uint64(cs.cwnd_bytes),
		InflightBytes: uint64(cs.inflight_bytes),
		SmoothedRTT:   time.Duration(cs.smoothed_rtt_us) * time.Microsecond,
		ECNCE:         uint64(cs.ecn_ce),
		Lost:          uint64(cs.packets_lost),
		MaxDatagram:   uint64(cs.max_datagram),
	}, true
}

// HasDatagramLane сообщает, поднят ли ненадёжный датаграм-канал (MoQT datagram-objects).
func (c *NativeStackConn) HasDatagramLane() bool {
	if c == nil {
		return false
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	return c.datagramConn != nil && !c.closed
}

// WriteDatagram отправляет одну датаграмму (уже зашифрованный кодеком кадр) в
// нативный слой — она уйдёт одним MoQT datagram-object. Кадр [len:2 BE][payload].
// Потокобезопасно (несколько UDP-флоу делят один канал).
func (c *NativeStackConn) WriteDatagram(p []byte) error {
	if c == nil {
		return errors.New("eidolon: nil conn")
	}
	if len(p) == 0 {
		return nil
	}
	if len(p) > 0xFFFF {
		return errors.New("eidolon: datagram too large to frame")
	}
	c.closeMu.RLock()
	dc := c.datagramConn
	closed := c.closed
	c.closeMu.RUnlock()
	if closed || dc == nil {
		return errors.New("eidolon: datagram lane unavailable")
	}
	buf := make([]byte, 2+len(p))
	buf[0] = byte(len(p) >> 8)
	buf[1] = byte(len(p))
	copy(buf[2:], p)
	c.dgramWriteMu.Lock()
	defer c.dgramWriteMu.Unlock()
	_, err := dc.Write(buf) // net.Conn.Write пишет буфер целиком или возвращает ошибку
	return err
}

// ReadDatagram читает одну входящую датаграмму (кадр [len:2 BE][payload]) из
// нативного слоя. Блокирующий; рассчитан на одного читателя (демукс-горутину сессии).
func (c *NativeStackConn) ReadDatagram() ([]byte, error) {
	if c == nil {
		return nil, errors.New("eidolon: nil conn")
	}
	c.closeMu.RLock()
	dc := c.datagramConn
	c.closeMu.RUnlock()
	if dc == nil {
		return nil, errors.New("eidolon: no datagram lane")
	}
	var hdr [2]byte
	if _, err := io.ReadFull(dc, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[0])<<8 | int(hdr[1])
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(dc, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// nativeTransport выбирает несущий транспорт нативного стека.
type nativeTransport int

const (
	transportTCP nativeTransport = iota
	transportQUIC
	transportMoQT
)

// DialNativeTCP устанавливает TLS 1.3 соединение через стек Chromium.
func DialNativeTCP(ctx context.Context, host string, port int, token []byte) (*NativeStackConn, error) {
	return dialNative(ctx, host, port, token, transportTCP, 0)
}

// DialNativeQUIC устанавливает HTTP/3 QUIC соединение через стек Chromium.
func DialNativeQUIC(ctx context.Context, host string, port int, token []byte) (*NativeStackConn, error) {
	return dialNative(ctx, host, port, token, transportQUIC, 0)
}

// DialNativeMoQT устанавливает MoQT (WebTransport-over-H3) соединение через стек
// Chromium. networkHandle — underlying Android-сеть (Network.getNetworkHandle()),
// к которой привязывается несущий QUIC-сокет в обход VpnService-TUN; 0 = не
// привязывать (не-Android/без активного VPN).
func DialNativeMoQT(ctx context.Context, host string, port int, token []byte, networkHandle int64) (*NativeStackConn, error) {
	return dialNative(ctx, host, port, token, transportMoQT, networkHandle)
}

// Главная фабрика соединений
func dialNative(ctx context.Context, host string, port int, token []byte, transport nativeTransport, networkHandle int64) (*NativeStackConn, error) {
	// 1. Создаем платформозависимый канал связи (Socketpair для POSIX, Loopback TCP для Windows)
	dataConn, cFdPtr, err := createNativePipe(transport != transportTCP)
	if err != nil {
		return nil, fmt.Errorf("eidolon bridge: failed to create native pipe: %w", err)
	}

	// Фаза 4: для MoQT поднимаем ВТОРОЙ канал — ненадёжный датаграм-lane (UDP).
	// Кадрирование [len:2 BE][payload] поверх STREAM-пайпа; на натив идёт как
	// второй FD. Для TCP/QUIC датаграм-канала нет (datagram_fd=0).
	var datagramConn net.Conn
	var cFd2Ptr uintptr
	if transport == transportMoQT {
		datagramConn, cFd2Ptr, err = createNativePipe(true)
		if err != nil {
			dataConn.Close()
			return nil, fmt.Errorf("eidolon bridge: failed to create datagram pipe: %w", err)
		}
	}

	// 2. Готовим аргументы для CGO
	cHost := C.CString(host)

	// TCP: здесь теперь передаётся мастер-секрет (переменной длины), а сам токен
	// nonce||tag считает BoringSSL над key_share. QUIC: 32-байтный токен nonce||tag.
	// Дополнять нулями НЕЛЬЗЯ — это изменило бы секрет и сломало HMAC.
	safeToken := token

	var cToken *C.uint8_t
	if len(safeToken) > 0 {
		cToken = (*C.uint8_t)(unsafe.Pointer(&safeToken[0]))
	}

	// Приводим дескриптор к безопасному для Windows и POSIX типу uintptr_t
	cFd := C.uintptr_t(cFdPtr)
	cFd2 := C.uintptr_t(cFd2Ptr) // датаграм-FD (0 для не-MoQT)

	// 3. Выполняем дозвон асинхронно, чтобы уважать context.Context
	type dialResult struct {
		handle C.EidolonHandle
		err    error
	}
	resCh := make(chan dialResult, 1)

	go func() {
		defer C.free(unsafe.Pointer(cHost))
		var handle C.EidolonHandle
		switch transport {
		case transportMoQT:
			handle = C.eidolon_dial_moqt(cHost, C.uint16_t(port), cToken, C.size_t(len(safeToken)), cFd, cFd2, C.int64_t(networkHandle))
		case transportQUIC:
			handle = C.eidolon_dial_quic(cHost, C.uint16_t(port), cToken, C.size_t(len(safeToken)), cFd)
		default:
			handle = C.eidolon_dial_tcp(cHost, C.uint16_t(port), cToken, C.size_t(len(safeToken)), cFd)
		}

		if handle == nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
			case resCh <- dialResult{nil, errors.New("native stack: dial failed inside C++")}:
			}
			return
		}

		registerActiveHandle(handle)

		if ctx.Err() != nil {
			safeCloseHandle(handle)
			return
		}

		select {
		case <-ctx.Done():
			safeCloseHandle(handle)
		case resCh <- dialResult{handle, nil}:
		}
	}()

	// 4. Ожидаем завершения с учетом контекста
	select {
	case <-ctx.Done():
		select {
		case res := <-resCh:
			if res.handle != nil {
				safeCloseHandle(res.handle)
			}
		default:
		}
		dataConn.Close()
		if datagramConn != nil {
			datagramConn.Close()
		}
		return nil, ctx.Err()
	case res := <-resCh:
		if res.err != nil {
			dataConn.Close()
			if datagramConn != nil {
				datagramConn.Close()
			}
			return nil, res.err
		}

		// Сохраняем адреса на этапе создания для корректной работы sing-box ядра
		return &NativeStackConn{
			handle:       res.handle,
			dataConn:     dataConn,
			datagramConn: datagramConn,
			localAddr:    dataConn.LocalAddr(),
			remoteAddr:   dataConn.RemoteAddr(),
		}, nil
	}
}

// AuthFunc validates a lane token against the live exporter and per-lane context
// (weaver.Ctx*). On success it returns the inner-AEAD salt (AEADSalt(D,capKey,exporter))
// and the authenticated identity. The eidolon Inbound supplies it (weaver.Validator).
type AuthFunc func(token, exporter, context []byte) (ok bool, aeadSalt []byte, principal [weaver.PrincipalSize]byte, tier uint8)

// LaneAuth carries a validated lane handshake to the accept/datagram handler: the raw
// session exporter and flowID (unchanged), plus the weaver-derived AEAD salt and the
// authenticated principal/tier.
type LaneAuth struct {
	SessionKey []byte
	FlowID     []byte
	AEADSalt   []byte
	// Token is this subgroup's reliable preamble token (meta[:32]). Multi-stream keys each
	// subgroup's AEAD off StreamSalt(AEADSalt, Token) — distinct per stream, no nonce reuse.
	// Unused by the default smux path.
	Token []byte
	// Subgroup is the MoQT subgroup id from meta[80:88] (Fix B). For a reliable multi-stream
	// subgroup>0 it is folded into the token-validation context so each subgroup carries a
	// distinct single-use weaver slot. 0 on the datagram lane and the default/carrier path.
	Subgroup  uint64
	Principal [weaver.PrincipalSize]byte
	Tier      uint8
}

func ListenNativeQUIC(ctx context.Context, host string, port int, secret []byte, auth AuthFunc, onAccept func(net.Conn, LaneAuth)) error {
	return listenNative(ctx, host, port, secret, auth, onAccept, nil, transportQUIC)
}

// ListenNativeMoQT поднимает серверный MoQT (WebTransport-over-H3) слушатель через стек
// Chromium. Мост к локальному ядру и валидация токена идентичны QUIC-пути (80-байтовая meta).
// onDatagram (Фаза 4, может быть nil) — обработчик ненадёжного датаграм-lane: натив
// коннектит второй cb_port, шлёт meta(80)=token‖key‖flowID(zeros), далее кадры
// [len:2 BE][payload]; conn отдаётся обработчику ПОСЛЕ чтения meta.
func ListenNativeMoQT(ctx context.Context, host string, port int, secret []byte, auth AuthFunc, onAccept func(net.Conn, LaneAuth), onDatagram func(net.Conn, LaneAuth)) error {
	return listenNative(ctx, host, port, secret, auth, onAccept, onDatagram, transportMoQT)
}

// acceptMetaLoop принимает соединения от натива, читает 80-байтовую meta
// (token‖sessionKey‖flowID), валидирует токен через weaver (с per-lane context) и
// отдаёт conn обработчику вместе с LaneAuth (inner-AEAD salt + principal/tier).
// meta(88) = token(32)‖sessionKey(32)‖flowID(16)‖subgroup(8 BE). perSubgroup=true (reliable
// lane): под EIDOLON_MULTISTREAM и для subgroup>0 подмешиваем subgroup в validation-context,
// так что каждый subgroup несёт РАЗЛИЧИМЫЙ одноразовый weaver-слот (Fix B — устраняет коллизию
// детерминированных слотов в одном 5с-бакете). subgroup 0 / одно-streamовый путь / датаграм-lane
// (perSubgroup=false): plain laneCtx — побайтово как было, поле subgroup игнорируется.
func acceptMetaLoop(ln net.Listener, auth AuthFunc, laneCtx []byte, perSubgroup bool, tag string, handle func(conn net.Conn, a LaneAuth)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		meta := make([]byte, 88)
		if _, err := io.ReadFull(conn, meta); err != nil {
			fmt.Printf("EIDOLON_QUIC_DIAG: %s meta read failed: %v\n", tag, err)
			conn.Close()
			continue
		}
		token := meta[:32]
		sessionKey := meta[32:64]
		flowID := meta[64:80]
		subgroup := binary.BigEndian.Uint64(meta[80:88])
		ctx := laneCtx
		if perSubgroup && subgroup != 0 && eidolonMultiStream() {
			ctx = append(append([]byte(nil), laneCtx...), meta[80:88]...)
		}
		// Токен channel-bound к exporter'у (sessionKey) + разделён по lane/subgroup через ctx.
		ok, salt, principal, tier := auth(token, sessionKey, ctx)
		if !ok {
			fmt.Printf("EIDOLON_QUIC_DIAG: %s token validation FAILED -> closing (subgroup=%d)\n", tag, subgroup)
			conn.Close()
			continue
		}
		go handle(conn, LaneAuth{SessionKey: sessionKey, FlowID: flowID, AEADSalt: salt, Token: token, Subgroup: subgroup, Principal: principal, Tier: tier})
	}
}

func listenNative(ctx context.Context, host string, port int, secret []byte, auth AuthFunc, onAccept func(net.Conn, LaneAuth), onDatagram func(net.Conn, LaneAuth), transport nativeTransport) error {
	localListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}

	// reliable-токен QUIC/MoQT-несущей channel-bound к exporter'у (клиент: outbound.go
	// DialQUIC кладёт в преамбулу weaver-слот с context=CtxMoQTReliable). Валидируем с
	// exporter=серверный sessionKey + lane-context → двойной MITM с иным per-leg
	// exporter'ом не пройдёт. TCP-fallback валидируется ОТДЕЛЬНО в inbound.go (SessionID).
	go acceptMetaLoop(localListener, auth, weaver.CtxMoQTReliable, true /*perSubgroup*/, "reliable",
		func(conn net.Conn, a LaneAuth) { onAccept(conn, a) })

	// Фаза 4: для MoQT с датаграм-обработчиком поднимаем ВТОРОЙ локальный listener
	// (датаграм cb_port). Натив шлёт туда meta(80), затем кадрированные датаграммы.
	var datagramListener net.Listener
	var datagramPort int
	if transport == transportMoQT && onDatagram != nil {
		datagramListener, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			localListener.Close()
			return err
		}
		datagramPort = datagramListener.Addr().(*net.TCPAddr).Port
		go acceptMetaLoop(datagramListener, auth, weaver.CtxMoQTDatagram, false /*perSubgroup*/, "datagram",
			func(conn net.Conn, a LaneAuth) { onDatagram(conn, a) })
	}

	localPort := localListener.Addr().(*net.TCPAddr).Port
	cHost := C.CString(host)
	defer C.free(unsafe.Pointer(cHost))
	cSecret := (*C.uint8_t)(unsafe.Pointer(&secret[0]))

	var handle C.EidolonHandle
	if transport == transportMoQT {
		handle = C.eidolon_listen_moqt(cHost, C.uint16_t(port), cSecret, C.size_t(len(secret)), C.uintptr_t(localPort), C.uintptr_t(datagramPort))
	} else {
		handle = C.eidolon_listen_quic(cHost, C.uint16_t(port), cSecret, C.size_t(len(secret)), C.uintptr_t(localPort))
	}
	if handle == nil {
		localListener.Close()
		if datagramListener != nil {
			datagramListener.Close()
		}
		return errors.New("failed to start native listener in C++")
	}
	registerActiveHandle(handle)

	go func() {
		<-ctx.Done()
		safeCloseHandle(handle)
		localListener.Close()
		if datagramListener != nil {
			datagramListener.Close()
		}
	}()

	return nil
}

// ExportKeyingMaterial запрашивает 32 байта ключа для TLS Exporter из C++
func (c *NativeStackConn) ExportKeyingMaterial() ([]byte, error) {
	if c == nil {
		return nil, errors.New("native stack: uninitialized or closed session handle")
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()

	if c.handle == nil || c.closed {
		return nil, errors.New("native stack: uninitialized or closed session handle")
	}
	key := make([]byte, 32)
	cKey := (*C.uint8_t)(unsafe.Pointer(&key[0]))

	res := C.eidolon_export_key(c.handle, cKey, C.size_t(len(key)))
	if res != 0 {
		return nil, errors.New("native stack: failed to export keying material")
	}
	return key, nil
}

// OpenStream открывает новый per-flow reliable стрим внутри ОДНОЙ MoQT-сессии
// (multi-stream, EIDOLON_MULTISTREAM): нативка выделяет новый subgroup на треках
// "u"/"d" (= отдельный QUIC-стрим, без HoL между потоками), создаёт socketpair и
// возвращает Go-конец fd. Возвращаем net.Conn поверх него — вызывающий сам пишет
// per-stream преамбулу (свежий одноразовый токен) + AEAD + заголовок назначения;
// содержимое для нативки прозрачно. Закрытие conn закрывает fd -> нативка FIN'ит
// subgroup. Только POSIX/MoQT-несущая; на прочих нативка вернёт -1.
// Возвращает также номер subgroup (>=1), которым нативка пометит объекты этого потока
// на "u"; клиент солит им reliable-токен (context=CtxMoQTReliable‖BE8(subgroup)), а сервер
// валидирует тем же sg из meta — различимые одноразовые токены на subgroup (Fix B).
func (c *NativeStackConn) OpenStream() (net.Conn, uint64, error) {
	if c == nil {
		return nil, 0, errors.New("eidolon: nil conn")
	}
	c.closeMu.RLock()
	h := c.handle
	closed := c.closed
	c.closeMu.RUnlock()
	if closed || h == nil {
		return nil, 0, errors.New("eidolon: open_stream on closed session")
	}
	var subgroup C.uint64_t
	fd := C.eidolon_open_stream(h, &subgroup)
	if fd < 0 {
		return nil, 0, errors.New("eidolon: open_stream unavailable (non-POSIX/non-MoQT) or failed")
	}
	// net.FileConn дублирует fd и берёт владение дубликатом; os.NewFile-обёртку
	// закрываем сразу (как в createNativePipe). Закрытие возвращённого conn закроет
	// дубликат -> Go-конец socketpair -> нативка видит EOF и FIN'ит subgroup.
	f := os.NewFile(uintptr(fd), "eidolon_stream")
	if f == nil {
		return nil, 0, errors.New("eidolon: open_stream returned invalid fd")
	}
	conn, err := net.FileConn(f)
	f.Close()
	if err != nil {
		return nil, 0, err
	}
	return conn, uint64(subgroup), nil
}

// CloseStream явно закрывает per-flow стрим по его Go-fd (FIN subgroup). Обычно не
// требуется — закрытие net.Conn из OpenStream уже шлёт EOF; оставлено для
// детерминированного teardown из управляющего кода.
func (c *NativeStackConn) CloseStream(goFd uintptr) {
	if c == nil {
		return
	}
	c.closeMu.RLock()
	h := c.handle
	closed := c.closed
	c.closeMu.RUnlock()
	if closed || h == nil {
		return
	}
	C.eidolon_close_stream(h, C.uintptr_t(goFd))
}

// -------------------------------------------------------------------------
// Реализация интерфейса net.Conn (Data Plane)
// -------------------------------------------------------------------------

// Read и Write больше не используют CGO. Они работают через асинхронный epoll/IOCP Go.
func (c *NativeStackConn) Read(b []byte) (n int, err error) {
	return c.dataConn.Read(b)
}

func (c *NativeStackConn) Write(b []byte) (n int, err error) {
	return c.dataConn.Write(b)
}

func (c *NativeStackConn) Close() error {
	if c == nil {
		return nil
	}
	c.closeMu.Lock()
	h := c.handle
	c.handle = nil
	c.closed = true
	dc := c.datagramConn
	c.closeMu.Unlock()

	var err error
	if c.dataConn != nil {
		err = c.dataConn.Close()
	}
	if dc != nil {
		dc.Close() // разблокирует ReadDatagram демукс-горутины
	}
	if h != nil {
		safeCloseHandle(h)
	}
	return err
}

func (c *NativeStackConn) LocalAddr() net.Addr {
	// The underlying dataConn is a socketpair, whose LocalAddr() is an abstract
	// unix address ("@"). sing-box serializes a conn's LocalAddr() into the SOCKS5
	// CONNECT reply's BND field; a unix addr becomes a malformed domain-type bind
	// (ATYP=3 "@":0) that clients like curl reject, stalling the whole handshake.
	// Return a valid IP-type local address so the SOCKS reply is well-formed.
	if t, ok := c.localAddr.(*net.TCPAddr); ok {
		return t
	}
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
}
func (c *NativeStackConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *NativeStackConn) SetDeadline(t time.Time) error      { return c.dataConn.SetDeadline(t) }
func (c *NativeStackConn) SetReadDeadline(t time.Time) error  { return c.dataConn.SetReadDeadline(t) }
func (c *NativeStackConn) SetWriteDeadline(t time.Time) error { return c.dataConn.SetWriteDeadline(t) }
