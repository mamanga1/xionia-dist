// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only
package sdk

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Alert es una notificación ligera para el servicio nativo Android (Kotlin)
// cuando la UI Flutter está minimizada o con la pantalla apagada.
// NO consume ni altera inbox ni voipEvents: Flutter drena los datos reales
// intactos al abrirse.
type Alert struct {
	Kind    string `json:"kind"`     // "msg" | "call_ring" | "call_end"
	FromDID string `json:"from_did"` // DID real del par
	From    string `json:"from"`     // alias o DID visible
	Group   string `json:"group"`    // alias del grupo si es mensaje grupal
	Preview string `json:"preview"`  // texto corto o etiqueta de audio
}

var (
	uiForeground atomic.Bool
	alertMu      sync.Mutex
	alerts       []Alert
	alertCh      = make(chan struct{}, 1)
)

// SetUIForeground informa si la Activity Flutter está en primer plano.
// Al pasar a primer plano limpia alertas viejas pendientes.
func SetUIForeground(fg bool) {
	uiForeground.Store(fg)
	if fg {
		alertMu.Lock()
		alerts = nil
		alertMu.Unlock()
	}
}

// NotifyAlertsWake despierta un WaitAlertsJSON bloqueado (cierre limpio de FGS).
func NotifyAlertsWake() {
	select {
	case alertCh <- struct{}{}:
	default:
	}
}

func pushAlert(a Alert) {
	if uiForeground.Load() {
		return
	}
	alertMu.Lock()
	alerts = append(alerts, a)
	if len(alerts) > 64 {
		alerts = alerts[len(alerts)-64:]
	}
	alertMu.Unlock()
	NotifyAlertsWake()
}

func pushMsgAlert(m inboxMsg) {
	preview := m.Text
	switch {
	case strings.Contains(m.Text, "__C2__"):
		preview = "📻 PTT"
	case strings.Contains(m.Text, "__VOZ__"):
		preview = "🎤 nota de voz"
	default:
		preview = strings.TrimSpace(preview)
		r := []rune(preview)
		if len(r) > 120 {
			preview = string(r[:117]) + "..."
		}
	}
	pushAlert(Alert{
		Kind:    "msg",
		FromDID: m.FromDID,
		From:    m.From,
		Group:   m.Group,
		Preview: preview,
	})
}

func pushCallAlert(kind, peerDID string) {
	pushAlert(Alert{
		Kind:    kind,
		FromDID: peerDID,
		From:    displayName(peerDID),
		Preview: "Llamada entrante cifrada E2E",
	})
}

func drainAlertsJSON() string {
	alertMu.Lock()
	defer alertMu.Unlock()
	if len(alerts) == 0 {
		return ""
	}
	b, _ := json.Marshal(alerts)
	alerts = nil
	return string(b)
}

// WaitAlertsJSON bloquea hasta que llegue una alerta o venza timeoutMs.
// Devuelve JSON array ("[]" si venció sin alertas). 0% CPU en reposo.
func WaitAlertsJSON(timeoutMs int) string {
	if s := drainAlertsJSON(); s != "" {
		return s
	}
	if timeoutMs <= 0 {
		return "[]"
	}
	if timeoutMs > 60000 {
		timeoutMs = 60000
	}
	timer := time.NewTimer(time.Duration(timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-alertCh:
		if s := drainAlertsJSON(); s != "" {
			return s
		}
	case <-timer.C:
	}
	return "[]"
}
