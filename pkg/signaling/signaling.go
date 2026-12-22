// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package signaling

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/mamanga1/xionia-kernel/pkg/identity"
	"github.com/mr-tron/base58"
)

var BuildType = "debug"

type Config struct {
	Addr            string
	InsecureWS      bool
	DialTimeout     time.Duration
	ReadTimeout     time.Duration
	ConnectCooldown time.Duration
}

func (c Config) withDefaults() Config {
	if c.DialTimeout == 0 {
		c.DialTimeout = 10 * time.Second
	}
	if c.ReadTimeout == 0 {
		c.ReadTimeout = 15 * time.Second
	}
	if c.ConnectCooldown == 0 {
		c.ConnectCooldown = 15 * time.Second
	}
	return c
}

type Client struct {
	mu            sync.Mutex
	cfg           Config
	id            identity.Identity
	udpConn       *net.UDPConn
	wsConn        *websocket.Conn
	useWS         bool
	connected     bool
	faroUDPAddr   *net.UDPAddr // FIX B6: la dirección que realmente funcionó
	lastAttempt   time.Time    // ANTIFLUJO 0017: último handshake disparado
	lastLocalPort int          // ANTIFLUJO 0017: puerto local estable (NAT estable)
}

func New(id identity.Identity, cfg Config) *Client {
	return &Client{
		id:  id,
		cfg: cfg.withDefaults(),
	}
}

// Connect establece la ÚNICA ruta de señalización: el faro configurado.
//
// ALBAÑILERÍA v7: la cadena de fallbacks legacy (UDP:54321, UDP:443, WSS:443)
// REMOVIDA. Esos puertos son del faro del motor VIEJO (Web5-Mesh): cuando el
// faro configurado fallaba, el cliente se conectaba en silencio al viejo, que
// registra el nodo pero no entiende ICE_INFO → relay eterno y diagnósticos
// envenenados (evidencia: log "sin ruta ... (UDP:54321, UDP:443, WSS:443
// fallaron)" + nodos registrados en el faro equivocado toda una tarde).
//
// Regla nueva: EL FARO CONFIGURADO ES EL FARO USADO.
//   - Con puerto → ese puerto, sin excepciones.
//   - Sin puerto → default del motor nuevo: 443 (trampa 443 del Faro).
//   - Fallo → error visible con el faro configurado en el mensaje. Jamás
//     se prueba otra puerta a espaldas del operador.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// ANTIFLUJO 0017: routeWatcher (cada 3 s), watchdog (cada 20 s),
	// faroListener y el resume de la piel disparan Connect en cascada.
	// Sin freno, un WiFi que aletea produce un handshake cada 3 s y el
	// teléfono fabrica "direcciones" nuevas a los ojos del faro — la
	// inundación de kati. Máximo UN handshake cada ConnectCooldown.
	// Socket vivo + disparo espurio = cero handshakes: se reusa el que
	// hay. El costo real (muerte de red) lo paga el announce fallido
	// y el watchdog: máx ~15 s de retraso, nunca una tormenta.
	if !c.lastAttempt.IsZero() && time.Since(c.lastAttempt) < c.cfg.ConnectCooldown {
		if c.connected && c.udpConn != nil {
			return nil
		}
		return fmt.Errorf("signaling: antiflujo — handshake antes del cooldown de %s", c.cfg.ConnectCooldown)
	}
	c.lastAttempt = time.Now()
	c.closeConnLocked()

	addr := c.cfg.Addr
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(extractHost(addr), "443")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.connectUDPLocked(ctx, addr); err != nil {
		return fmt.Errorf("signaling: faro %s inaccesible: %w", addr, err)
	}
	return nil
}

func (c *Client) connectUDPLocked(ctx context.Context, addr string) error {
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	// ANTIFLUJO 0017: mismo puerto local en cada reconexión = mismo
	// mapeo NAT = la misma dirección a los ojos del faro. El recambio
	// de socket con puerto efímero nuevo era lo que fabricaba "direcciones
	// nuevas" del mismo nodo y llenaba el gate. Si el puerto quedó tomado
	// por otro proceso, se cae a efímero y no es fatal.
	local := &net.UDPAddr{IP: net.IPv4zero}
	if c.lastLocalPort != 0 {
		local.Port = c.lastLocalPort
	}
	conn, err := net.ListenUDP("udp4", local)
	if err != nil && c.lastLocalPort != 0 {
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	}
	if err != nil {
		return err
	}
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		c.lastLocalPort = ua.Port
	}
	hs, err := createHandshake(c.id)
	if err != nil {
		conn.Close()
		return err
	}
	if _, err := conn.WriteToUDP(hs, udpAddr); err != nil {
		conn.Close()
		return err
	}
	deadline := time.Now().Add(c.cfg.DialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	conn.SetReadDeadline(deadline)
	buf := make([]byte, 1024)
	n, _, err := conn.ReadFromUDP(buf)
	if err != nil {
		conn.Close()
		return fmt.Errorf("timeout handshake UDP %s: %w", addr, err)
	}
	if !strings.Contains(string(buf[:n]), `"ack":"ok"`) {
		conn.Close()
		return fmt.Errorf("handshake UDP rechazado por %s: %s", addr, string(buf[:n]))
	}
	conn.SetReadDeadline(time.Time{})
	c.udpConn = conn
	c.useWS = false
	c.connected = true
	c.faroUDPAddr = udpAddr
	return nil
}

// connectWSSLocked — ruta WSS del motor nuevo (faro escucha 8443).
// Solo se usa si un futuro faro la ofrece explícitamente; el flujo normal
// es UDP al faro configurado. NO hay fallback automático: ver Connect.
func (c *Client) connectWSSLocked(_ context.Context, host string) error {
	if !strings.Contains(host, ":") {
		host += ":8443"
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	ts := time.Now().Unix()
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	msg := fmt.Sprintf("%s|%d|%s", c.id.DID(), ts, nonceB64)
	sig := c.id.Sign([]byte(msg))

	headers := http.Header{}
	headers.Set("X-Xionia-DID", c.id.DID())
	headers.Set("X-Xionia-Pub", base58.Encode(c.id.PubKeyEd()))
	headers.Set("X-Xionia-TS", fmt.Sprintf("%d", ts))
	headers.Set("X-Xionia-Nonce", nonceB64)
	headers.Set("X-Xionia-Sig", base64.StdEncoding.EncodeToString(sig))

	insecure := BuildType != "release" && (c.cfg.InsecureWS || os.Getenv("XION_INSECURE_WS") == "1")
	dialer := websocket.Dialer{
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: insecure},
		HandshakeTimeout: c.cfg.DialTimeout,
	}
	wsConn, _, err := dialer.Dial(fmt.Sprintf("wss://%s/ws", host), headers)
	if err != nil {
		return err
	}
	c.wsConn = wsConn
	c.useWS = true
	c.connected = true
	return nil
}

func (c *Client) Send(msg string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.connected {
		return fmt.Errorf("signaling: no conectado")
	}
	if c.useWS {
		return c.wsConn.WriteMessage(websocket.TextMessage, []byte(msg))
	}
	addr := c.faroUDPAddr
	if addr == nil {
		var err error
		addr, err = net.ResolveUDPAddr("udp4", c.cfg.Addr)
		if err != nil {
			return err
		}
	}
	_, err := c.udpConn.WriteToUDP([]byte(msg), addr)
	return err
}

func (c *Client) Recv(ctx context.Context) (string, error) {
	c.mu.Lock()
	useWS := c.useWS
	wsConn := c.wsConn
	udpConn := c.udpConn
	readTimeout := c.cfg.ReadTimeout
	c.mu.Unlock()

	if useWS {
		if wsConn == nil {
			return "", fmt.Errorf("signaling: wsConn nil")
		}
		wsConn.SetReadDeadline(time.Now().Add(readTimeout))
		_, raw, err := wsConn.ReadMessage()
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}

	if udpConn == nil {
		return "", fmt.Errorf("signaling: udpConn nil")
	}
	buf := make([]byte, 65536)
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}
		udpConn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return "", err
		}
		return string(buf[:n]), nil
	}
}

func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeConnLocked()
	return nil
}

func (c *Client) closeConnLocked() {
	c.connected = false
	if c.udpConn != nil {
		c.udpConn.Close()
		c.udpConn = nil
	}
	if c.wsConn != nil {
		c.wsConn.Close()
		c.wsConn = nil
	}
	c.useWS = false
	c.faroUDPAddr = nil
}

type gateHandshake struct {
	DID   string `json:"did"`
	Pub   string `json:"pub"`
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
	Sig   string `json:"sig"`
}

func createHandshake(id identity.Identity) ([]byte, error) {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	ts := time.Now().Unix()
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	msg := fmt.Sprintf("%s|%d|%s", id.DID(), ts, nonceB64)
	sig := id.Sign([]byte(msg))
	return json.Marshal(gateHandshake{
		DID:   id.DID(),
		Pub:   base58.Encode(id.PubKeyEd()),
		TS:    ts,
		Nonce: nonceB64,
		Sig:   sig_b64(sig),
	})
}

func sig_b64(sig []byte) string {
	return base64.StdEncoding.EncodeToString(sig)
}

func extractHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
