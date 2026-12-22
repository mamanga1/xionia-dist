// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Package xfer — transferencia de archivos por el túnel directo Noise+ICE
// usando pion/sctp (ventana deslizante, SACK, control de congestión y
// streaming desde disco sin cargar 64 MiB en RAM).
//
// Protocolo sobre SendDirect: XFER4:<id>:<paquete SCTP crudo>
// Dentro del stream SCTP 0:   "XF4H" + uint16(len(name)) + uint64(size) + name + <bytes>
// Confirmación de cierre:     receptor escribe "OK" (o "ER") tras os.Rename atómico.
package xfer

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/pion/sctp"
)

const (
	ChunkSize        = 1160     // deja margen para cabecera XFER4 + Noise sin fragmentación IP
	MaxTransferBytes = 64 << 20 // 64 MiB: tope centralizado en motor
	maxIncomingConns = 32
	handshakeTimeout = 20 * time.Second
	ackCloseTimeout  = 15 * time.Second
	gcEvery          = 30 * time.Second
	recvIdleMax      = 5 * time.Minute
	recentDoneTTL    = 30 * time.Second
	streamBufSize    = 32 * 1024
)

var reXferID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// DirectSender — la primitiva del kernel que hace imposible el relay.
type DirectSender interface {
	SendDirect(peerDID string, payload []byte) error
}

type xferAddr string

func (a xferAddr) Network() string { return "xionia-direct" }
func (a xferAddr) String() string  { return string(a) }

type sctpPktConn struct {
	ds      DirectSender
	peer    string
	id      string
	inCh    chan []byte
	closed  chan struct{}
	once    sync.Once
	readDL  atomic.Int64
	writeDL atomic.Int64
	onTouch func()
}

func newSctpPktConn(ds DirectSender, peer, id string, onTouch func()) *sctpPktConn {
	return &sctpPktConn{
		ds:      ds,
		peer:    peer,
		id:      id,
		inCh:    make(chan []byte, 256),
		closed:  make(chan struct{}),
		onTouch: onTouch,
	}
}

func (c *sctpPktConn) Push(pkt []byte) {
	select {
	case <-c.closed:
		return
	default:
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case c.inCh <- cp:
	default:
	}
}

func (c *sctpPktConn) Read(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case pkt := <-c.inCh:
		if len(pkt) > len(p) {
			return 0, io.ErrShortBuffer
		}
		if c.onTouch != nil {
			c.onTouch()
		}
		return copy(p, pkt), nil
	}
}

func (c *sctpPktConn) Write(p []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	wire := make([]byte, 6+len(c.id)+1+len(p))
	copy(wire, "XFER4:")
	copy(wire[6:], c.id)
	wire[6+len(c.id)] = ':'
	copy(wire[6+len(c.id)+1:], p)
	if err := c.ds.SendDirect(c.peer, wire); err != nil {
		return 0, err
	}
	if c.onTouch != nil {
		c.onTouch()
	}
	return len(p), nil
}

func (c *sctpPktConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *sctpPktConn) LocalAddr() net.Addr  { return xferAddr("local") }
func (c *sctpPktConn) RemoteAddr() net.Addr { return xferAddr(c.peer) }
func (c *sctpPktConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}
func (c *sctpPktConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readDL.Store(0)
	} else {
		c.readDL.Store(t.UnixNano())
	}
	return nil
}
func (c *sctpPktConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDL.Store(0)
	} else {
		c.writeDL.Store(t.UnixNano())
	}
	return nil
}

type inTransfer struct {
	id    string
	name  string
	owner string
	size  int64
	conn  *sctpPktConn
	last  time.Time
}

type outTransfer struct {
	owner string
	conn  *sctpPktConn
}

// Manager — un motor por nodo.
type Manager struct {
	ds      DirectSender
	dir     string
	onEvent func(string)
	onRecv  func(peer, name, path string, size int64)

	inMu       sync.Mutex
	closed     bool
	incoming   map[string]*inTransfer
	recentDone map[string]time.Time

	outMu    sync.Mutex
	outgoing map[string]*outTransfer

	quit chan struct{}
	wg   sync.WaitGroup
}

// New arma el motor. Crea <dataDir>/incoming y limpia *.part huérfanos.
func New(kern kernel.Kernel, dataDir string,
	onEvent func(string),
	onRecv func(peer, name, path string, size int64)) (*Manager, error) {

	ds, ok := kern.(DirectSender)
	if !ok {
		return nil, fmt.Errorf("xfer: kernel sin SendDirect")
	}
	dir := filepath.Join(dataDir, "incoming")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if stale, err := filepath.Glob(filepath.Join(dir, "*.part")); err == nil {
		for _, p := range stale {
			_ = os.Remove(p)
		}
	}
	m := &Manager{
		ds:         ds,
		dir:        dir,
		onEvent:    onEvent,
		onRecv:     onRecv,
		incoming:   map[string]*inTransfer{},
		recentDone: map[string]time.Time{},
		outgoing:   map[string]*outTransfer{},
		quit:       make(chan struct{}),
	}
	m.wg.Add(1)
	go m.gcLoop()
	return m, nil
}

// Close detiene el motor, cierra transferencias activas y borra *.part huérfanos.
func (m *Manager) Close() {
	m.inMu.Lock()
	if m.closed {
		m.inMu.Unlock()
		return
	}
	m.closed = true
	for _, t := range m.incoming {
		t.conn.Close()
	}
	m.inMu.Unlock()

	m.outMu.Lock()
	for _, ot := range m.outgoing {
		ot.conn.Close()
	}
	m.outMu.Unlock()

	close(m.quit)
	m.wg.Wait()

	if stale, err := filepath.Glob(filepath.Join(m.dir, "*.part")); err == nil {
		for _, p := range stale {
			_ = os.Remove(p)
		}
	}
}

func (m *Manager) gcLoop() {
	defer m.wg.Done()
	gc := time.NewTicker(gcEvery)
	defer gc.Stop()
	for {
		select {
		case <-m.quit:
			return
		case <-gc.C:
			m.gcIncoming()
		}
	}
}

func (m *Manager) gcIncoming() {
	now := time.Now()
	m.inMu.Lock()
	for id, t := range m.incoming {
		if now.Sub(t.last) > recvIdleMax {
			t.conn.Close()
			delete(m.incoming, id)
			m.recentDone[id] = now
		}
	}
	for id, exp := range m.recentDone {
		if now.Sub(exp) > recentDoneTTL {
			delete(m.recentDone, id)
		}
	}
	m.inMu.Unlock()
}

func (m *Manager) touchIncoming(id string) {
	m.inMu.Lock()
	if t := m.incoming[id]; t != nil {
		t.last = time.Now()
	}
	m.inMu.Unlock()
}

// HandleIncoming — demux desde OnMessage. true = era XFER, consumido.
func (m *Manager) HandleIncoming(peerDID string, payload []byte) bool {
	if !bytes.HasPrefix(payload, []byte("XFER4:")) {
		return false
	}
	rest := payload[6:]
	idx := bytes.IndexByte(rest, ':')
	if idx <= 0 || idx+1 >= len(rest) {
		return true
	}
	id := string(rest[:idx])
	if !reXferID.MatchString(id) {
		return true
	}
	pkt := rest[idx+1:]

	m.outMu.Lock()
	ot := m.outgoing[id]
	m.outMu.Unlock()
	if ot != nil {
		if ot.owner == peerDID {
			ot.conn.Push(pkt)
		}
		return true
	}

	m.inMu.Lock()
	if m.closed {
		m.inMu.Unlock()
		return true
	}
	if it := m.incoming[id]; it != nil {
		if it.owner == peerDID {
			it.last = time.Now()
			conn := it.conn
			m.inMu.Unlock()
			conn.Push(pkt)
		} else {
			m.inMu.Unlock()
		}
		return true
	}
	if exp, ok := m.recentDone[id]; ok && time.Since(exp) < recentDoneTTL {
		m.inMu.Unlock()
		return true
	}
	if len(pkt) < 13 || pkt[12] != 1 {
		m.inMu.Unlock()
		return true
	}
	if len(m.incoming) >= maxIncomingConns {
		m.inMu.Unlock()
		return true
	}
	conn := newSctpPktConn(m.ds, peerDID, id, func() { m.touchIncoming(id) })
	it := &inTransfer{
		id:    id,
		owner: peerDID,
		conn:  conn,
		last:  time.Now(),
	}
	m.incoming[id] = it
	m.inMu.Unlock()

	conn.Push(pkt)
	m.wg.Add(1)
	go m.acceptIncoming(it)
	return true
}

func (m *Manager) acceptIncoming(it *inTransfer) {
	defer m.wg.Done()
	var partPath string
	var assoc *sctp.Association

	defer func() {
		_ = it.conn.Close() // HackerAI: conn.Close() primero para abortar assoc
		if assoc != nil {
			_ = assoc.Close()
		}
		if partPath != "" {
			_ = os.Remove(partPath)
		}
		m.inMu.Lock()
		if m.incoming[it.id] == it {
			delete(m.incoming, it.id)
		}
		m.recentDone[it.id] = time.Now()
		m.inMu.Unlock()
	}()

	hsTimer := time.AfterFunc(handshakeTimeout, func() {
		_ = it.conn.Close()
	})
	var err error
	assoc, err = sctp.ServerWithOptions(
		sctp.WithNetConn(it.conn),
		sctp.WithMTU(ChunkSize),
		sctp.WithMaxMessageSize(65536),
		sctp.WithMaxReceiveBufferSize(512*1024),
		sctp.WithBlockWrite(true),
	)
	hsTimer.Stop()
	if err != nil {
		return
	}

	stream, err := assoc.AcceptStream()
	if err != nil {
		return
	}
	defer stream.Close()

	_ = stream.SetReadDeadline(time.Now().Add(recvIdleMax))
	br := bufio.NewReaderSize(stream, 65536)
	var hdr [14]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if string(hdr[:4]) != "XF4H" {
		return
	}
	nameLen := int(binary.BigEndian.Uint16(hdr[4:6]))
	fileSize := binary.BigEndian.Uint64(hdr[6:14])
	if nameLen < 1 || nameLen > 256 || fileSize > MaxTransferBytes {
		return
	}
	nameRaw := make([]byte, nameLen)
	if _, err := io.ReadFull(br, nameRaw); err != nil {
		return
	}
	name := safeName(string(nameRaw))
	size := int64(fileSize)

	m.inMu.Lock()
	it.name = name
	it.size = size
	m.inMu.Unlock()

	if m.onEvent != nil {
		m.onEvent(fmt.Sprintf("📥 XFER entrante de %s: %s (%d B)", it.owner, name, size))
	}

	partPath = filepath.Join(m.dir, it.id+".part")
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		partPath = ""
		_, _ = stream.Write([]byte("ER"))
		return
	}

	buf := make([]byte, streamBufSize)
	written, err := io.CopyBuffer(f, io.LimitReader(br, size), buf)
	closeErr := f.Close()
	if err != nil || closeErr != nil || written != size {
		_, _ = stream.Write([]byte("ER"))
		return
	}

	final := uniquePath(filepath.Join(m.dir, name))
	if err := os.Rename(partPath, final); err != nil {
		_, _ = stream.Write([]byte("ER"))
		if m.onEvent != nil {
			m.onEvent(fmt.Sprintf("❌ XFER %s: %v", name, err))
		}
		return
	}
	partPath = ""

	_, _ = stream.Write([]byte("OK"))
	_ = stream.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var drain [1]byte
	_, _ = br.Read(drain[:])

	if m.onRecv != nil {
		m.onRecv(it.owner, name, final, size)
	}
}

// SendFile envía un archivo por streaming sobre SCTP (solo SendDirect).
func (m *Manager) SendFile(peerDID, path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("xfer: la ruta es un directorio")
	}
	if st.Size() > MaxTransferBytes {
		return fmt.Errorf("xfer: archivo excede limite de %d MB", MaxTransferBytes>>20)
	}

	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("leer %s: %w", path, err)
	}
	defer f.Close()

	size := st.Size()
	name := safeName(filepath.Base(path))
	id := randID()

	conn := newSctpPktConn(m.ds, peerDID, id, nil)
	ot := &outTransfer{owner: peerDID, conn: conn}

	m.outMu.Lock()
	m.outgoing[id] = ot
	m.outMu.Unlock()
	defer func() {
		m.outMu.Lock()
		delete(m.outgoing, id)
		m.outMu.Unlock()
	}()

	hsTimer := time.AfterFunc(handshakeTimeout, func() {
		_ = conn.Close()
	})
	assoc, err := sctp.ClientWithOptions(
		sctp.WithNetConn(conn),
		sctp.WithMTU(ChunkSize),
		sctp.WithMaxMessageSize(65536),
		sctp.WithMaxReceiveBufferSize(512*1024),
		sctp.WithBlockWrite(true),
	)
	hsTimer.Stop()
	if err != nil {
		return fmt.Errorf("sin túnel directo con %s: %w", peerDID, err)
	}
	defer conn.Close() // HackerAI: conn.Close() primero para abortar assoc sin colgar 60s
	defer assoc.Close()

	stream, err := assoc.OpenStream(0, sctp.PayloadTypeWebRTCBinary)
	if err != nil {
		return fmt.Errorf("xfer stream: %w", err)
	}
	defer stream.Close()

	nameBytes := []byte(name)
	hdr := make([]byte, 14+len(nameBytes))
	copy(hdr[:4], "XF4H")
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(nameBytes)))
	binary.BigEndian.PutUint64(hdr[6:14], uint64(size))
	copy(hdr[14:], nameBytes)
	_ = stream.SetWriteDeadline(time.Now().Add(ackCloseTimeout))
	if _, err := stream.Write(hdr); err != nil {
		return fmt.Errorf("xfer cabecera: %w", err)
	}

	if m.onEvent != nil {
		m.onEvent(fmt.Sprintf("📤 XFER %s → %s (%d B)", name, peerDID, size))
	}

	start := time.Now()
	buf := make([]byte, streamBufSize)
	var sent int64
	nextPct := int64(10)
	for sent < size {
		select {
		case <-m.quit:
			return fmt.Errorf("xfer detenido")
		default:
		}
		toRead := len(buf)
		if rem := size - sent; rem < int64(toRead) {
			toRead = int(rem)
		}
		n, rerr := f.Read(buf[:toRead])
		if n > 0 {
			_ = stream.SetWriteDeadline(time.Now().Add(ackCloseTimeout))
			if _, werr := stream.Write(buf[:n]); werr != nil {
				return fmt.Errorf("xfer envio: %w", werr)
			}
			sent += int64(n)
			if m.onEvent != nil && size > 0 {
				pct := (sent * 100) / size
				if pct >= nextPct {
					m.onEvent(fmt.Sprintf("📤 XFER %s: %d%%", name, pct))
					nextPct = pct + 10
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("xfer lectura: %w", rerr)
		}
	}
	if sent != size {
		return fmt.Errorf("xfer lectura incompleta (%d/%d)", sent, size)
	}

	_ = stream.SetReadDeadline(time.Now().Add(ackCloseTimeout))
	ackBr := bufio.NewReaderSize(stream, 4096)
	var ack [2]byte
	if _, err := io.ReadFull(ackBr, ack[:]); err != nil {
		return fmt.Errorf("xfer sin confirmación final: %w", err)
	}
	if string(ack[:]) != "OK" {
		return fmt.Errorf("receptor rechazó o falló al guardar %s", name)
	}

	if m.onEvent != nil {
		m.onEvent(fmt.Sprintf("✅ XFER %s completo → %s (%s)",
			name, peerDID, time.Since(start).Round(time.Millisecond)))
	}
	return nil
}

func randID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func safeName(name string) string {
	name = filepath.Base(strings.TrimSpace(name))
	name = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' || r == 0 {
			return '-'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." {
		name = "archivo"
	}
	const maxSafeNameBytes = 180
	if len(name) > maxSafeNameBytes {
		ext := filepath.Ext(name)
		if len(ext) > 32 {
			ext = ""
		}
		stem := strings.TrimSuffix(name, ext)
		limit := maxSafeNameBytes - len(ext)
		for limit > 0 && (stem[limit]&0xC0) == 0x80 {
			limit--
		}
		if limit <= 0 {
			name = "archivo" + ext
		} else {
			name = stem[:limit] + ext
		}
	}
	return name
}

func uniquePath(p string) string {
	if _, err := os.Stat(p); err != nil {
		return p
	}
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%s (%d)%s", base, i, ext)
		if _, err := os.Stat(cand); err != nil {
			return cand
		}
	}
}
