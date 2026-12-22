package sdk

import (
	"encoding/json"
	"testing"
)

func TestAlertasNoRobanInbox(t *testing.T) {
	SetUIForeground(false)
	_ = drainAlertsJSON()
	_ = PollMessagesJSON()

	pushInbox(inboxMsg{
		Type:    "chat",
		FromDID: "did:maia:par1",
		From:    "Pepe",
		Text:    "__C2__AAAA",
	})

	raw := WaitAlertsJSON(100)
	var got []Alert
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("JSON invalido: %v (%s)", err, raw)
	}
	if len(got) != 1 || got[0].Preview != "📻 PTT" || got[0].FromDID != "did:maia:par1" {
		t.Fatalf("alerta inesperada: %+v", got)
	}

	// El mensaje real DEBE seguir intacto en inbox para Flutter
	msgs := PollMessagesJSON()
	if msgs == "[]" || len(msgs) < 10 {
		t.Fatalf("WaitAlertsJSON consumio inbox: %s", msgs)
	}
}

func TestAlertasSilenciadasEnForeground(t *testing.T) {
	SetUIForeground(true)
	defer SetUIForeground(false)

	pushInbox(inboxMsg{Type: "chat", FromDID: "did:maia:par2", From: "Ana", Text: "hola"})
	if got := WaitAlertsJSON(10); got != "[]" {
		t.Fatalf("en foreground no debía encolar alertas: %s", got)
	}
	_ = PollMessagesJSON()
}
