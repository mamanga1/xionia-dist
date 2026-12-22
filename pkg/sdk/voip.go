// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// Parche 0023 · zappa 2.0 — VoIP: la frontera piel ↔ pkg/voip.
//
// La piel NO ve al Manager: ve strings y JSON (contrato FFI):
//
//	VoIPStart(didOAlias, "opus")          "OK" | "ERROR: ..."
//	VoIPAnswer("amrnb")                   "OK" | "ERROR: ..."
//	VoIPReject() / VoIPHangup()           "OK" | "ERROR: ..."
//	VoIPSendFrame("<b64>")                "OK" | "ERROR: ..."
//	VoIPPollEventsJSON()  [{"type","from_did","from","call_id","reason",
//	                        "codec","peer_codec"},...]
//	VoIPPollFramesJSON()  [{"s":seq,"t":ts,"p":"<b64>"},...]
//	VoIPStatsJSON()       {"state","peer","codec","peer_codec","sent",...}
//
// El audio en sí vive en Kotlin (AudioRecord + MediaCodec); este lado
// solo enruta frames opacos por la sesión cifrada.
package sdk

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/voip"
)

var (
	voipMu       sync.Mutex
	voipMgr      *voip.Manager
	voipFrames   []voipFrameOut // cola de entrada de audio, drena la piel
	voipFrameCap = 200          // ~4 s de audio a 20 ms/frame: si la piel
	// no drena (background), lo viejo se cae, no la memoria.
)

// voipFrameOut — UN frame de audio listo para la piel (base64).
type voipFrameOut struct {
	S uint32 `json:"s"` // seq
	T uint32 `json:"t"` // ts ms del remitente
	P string `json:"p"` // payload b64 (opaco: opus/amrnb según el par)
}

// voipEventOut — evento de llamada con alias resuelto (contrato piel).
type voipEventOut struct {
	Type      string `json:"type"`
	FromDID   string `json:"from_did"`
	From      string `json:"from"` // display: alias si existe, si no el DID
	CallID    string `json:"call_id"`
	Reason    string `json:"reason"`
	Codec     string `json:"codec"`      // con el que YO codifico
	PeerCodec string `json:"peer_codec"` // con el que YO decodifico
}

// directSender — la primitiva "jamás relay" del kernel (v9.1 · XFER),
// por aserción local como en xfer: la interface Kernel de toda la
// vida no se toca (regla de la casa). 0024: la SEÑALIZACIÓN VoIP
// (CALL:*) también la usa — el faro no se entera de quién llama a
// quién.
type directSender interface {
	SendDirect(peerDID string, payload []byte) error
}

// voipManager — el singleton, nace con el primer uso y muere nunca
// (sobrevive a reinicios de kernel: el sender siempre mira el kernel
// VIGENTE, así una reconexión de faro no lo deja clavado).
func voipManager() *voip.Manager {
	voipMu.Lock()
	defer voipMu.Unlock()
	if voipMgr == nil {
		voipMgr = voip.New(voip.Config{
			Sender: func(peer string, payload []byte) error {
				kern := currentKernel()
				if kern == nil {
					return fmt.Errorf("kernel no iniciado")
				}
				// 0035 · Z3 CON HISTERESIS: los frames VP1 tienen camino propio
				// (SendVoice) — un blip del directo ya no manda la voz al relay
				// ni ametralla Redials a 50 Hz. La señalización CALL:* sigue
				// por el dual de siempre: es rara y TIENE que llegar.
				if voip.IsFrame(payload) {
					return kern.SendVoice(peer, payload)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_, err := kern.Send(ctx, peer, payload)
				return err
			},
			SendDirect: func(peer string, payload []byte) error {
				kern := currentKernel()
				if kern == nil {
					return fmt.Errorf("kernel no iniciado")
				}
				// 0024 · credo: la señalización CALL:* JAMÁS relay —
				// mismo SendDirect que XFER, aserción local de la casa.
				ds, ok := kern.(directSender)
				if !ok {
					return fmt.Errorf("kernel sin SendDirect")
				}
				return ds.SendDirect(peer, payload)
			},
			OnFrame: func(peer string, seq, ts uint32, payload []byte) {
				voipMu.Lock()
				voipFrames = append(voipFrames, voipFrameOut{
					S: seq, T: ts,
					P: base64.StdEncoding.EncodeToString(payload),
				})
				if len(voipFrames) > voipFrameCap {
					voipFrames = voipFrames[len(voipFrames)-voipFrameCap:]
				}
				voipMu.Unlock()
			},
		})
	}
	return voipMgr
}

// voipResetLocked — muere la llamada vigente + colas limpias. Lo llama
// stopKernelLocked (ya bajo mu del SDK: sin re-tomar locks ajenos).
func voipResetLocked(reason string) {
	voipMu.Lock()
	voipFrames = nil
	voipMu.Unlock()
	voipMgrReset(reason)
}

// voipMgrReset — reset del manager si existe (sin crear uno nuevo).
func voipMgrReset(reason string) {
	voipMu.Lock()
	m := voipMgr
	voipMu.Unlock()
	if m != nil {
		m.Reset(reason)
	}
}

// ── entrada desde el kernel ─────────────────────────────────────

// voipHandleFrame — rutear un VP1 entrante (hilo de recepción del
// kernel: HandleFrame jamás toca la red, es seguro inline).
func voipHandleFrame(peerDID string, payload []byte) {
	voipManager().HandleFrame(peerDID, payload)
}

// voipHandleControl — rutear un CALL:* entrante. Goroutine propia
// (regla anti-deadlock de la casa: HandleControl puede responder por
// la red y la red no se espera en el hilo de recepción).
func voipHandleControl(peerDID, cmd string) {
	// 0042 · visibilidad de campo: el HANGUP perdido dejaba al receptor
	// en "EN LLAMADA" sin rastro alguno. Una línea en xionia.log y el
	// diagnóstico se cierra solo (llegó al kernel vs. nunca salió).
	if strings.HasPrefix(cmd, "CALL:HANGUP:") {
		logf("voip: HANGUP de %s", peerDID)
	}
	voipManager().HandleControl(peerDID, cmd)
	if strings.HasPrefix(cmd, "CALL:OFFER:") {
		st := voipManager().Snapshot()
		if st.State == "ringing" && st.Peer == peerDID {
			pushCallAlert("call_ring", peerDID)
		}
	} else if strings.HasPrefix(cmd, "CALL:HANGUP:") {
		pushCallAlert("call_end", peerDID)
	}
}

// ── API de la piel ──────────────────────────────────────────────

// VoIPStart — llamar a un par (alias o DID) con MI códec de encoding.
func VoIPStart(target, codec string) string {
	kern := currentKernel()
	if kern == nil {
		return "ERROR: kernel no iniciado (ConnectFaro primero)"
	}
	did := target
	mu.Lock()
	a := als
	mu.Unlock()
	if a != nil {
		if d, ok := a.get(target); ok {
			did = d
		}
	}
	if err := voipManager().Start(did, codec); err != nil {
		return "ERROR: " + err.Error()
	}
	logf("sdk: VoIP → %s (%s)", did, codec)
	return "OK"
}

// VoIPAnswer — levantar la entrada sonando.
func VoIPAnswer(codec string) string {
	if err := voipManager().Answer(codec); err != nil {
		return "ERROR: " + err.Error()
	}
	return "OK"
}

// VoIPReject — rechazar la entrada sonando (al llamador le llega busy).
func VoIPReject() string {
	if err := voipManager().Reject(); err != nil {
		return "ERROR: " + err.Error()
	}
	return "OK"
}

// VoIPHangup — cortar la llamada vigente.
func VoIPHangup() string {
	if err := voipManager().Hangup(); err != nil {
		return "ERROR: " + err.Error()
	}
	return "OK"
}

// VoIPSendFrame — un frame de audio mío (b64 del payload del códec).
func VoIPSendFrame(payloadB64 string) string {
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payloadB64))
	if err != nil {
		return "ERROR: frame b64: " + err.Error()
	}
	if err := voipManager().SendFrame(payload); err != nil {
		return "ERROR: " + err.Error()
	}
	return "OK"
}

// VoIPPollEventsJSON — drena eventos de llamada con alias resuelto.
func VoIPPollEventsJSON() string {
	evs := voipManager().PollEvents()
	if len(evs) == 0 {
		return "[]"
	}
	out := make([]voipEventOut, 0, len(evs))
	for _, e := range evs {
		out = append(out, voipEventOut{
			Type: e.Type, FromDID: e.Peer, From: displayName(e.Peer),
			CallID: e.CallID, Reason: e.Reason,
			Codec: e.Codec, PeerCodec: e.PeerCodec,
		})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// VoIPPollFramesJSON — drena el batch de audio entrante.
func VoIPPollFramesJSON() string {
	voipMu.Lock()
	frames := voipFrames
	voipFrames = nil
	voipMu.Unlock()
	if len(frames) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(frames)
	return string(b)
}

// VoIPStatsJSON — el estado vivo para la pantalla de llamada.
func VoIPStatsJSON() string {
	b, _ := json.Marshal(voipManager().Snapshot())
	return string(b)
}

// VoIPClose — apaga el watchdog del manager (al morir el proceso).
// La piel lo llama en dispose; no es fatal olvidarlo (la goroutine
// muere con el proceso).
func VoIPClose() {
	voipMu.Lock()
	m := voipMgr
	voipMu.Unlock()
	if m != nil {
		m.Close()
	}
}

// ── helpers de wire para la piel (tests y debug) ────────────────

// VoIPFrameHex — el hex de un frame VP1 (para la consola de soporte:
// "¿está llegando audio?" sin capturar paquetes).
func VoIPFrameHex(payloadB64 string) string {
	payload, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payloadB64))
	if err != nil {
		return "ERROR: " + err.Error()
	}
	return hex.EncodeToString(payload)
}
