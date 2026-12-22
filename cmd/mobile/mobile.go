// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

// cmd/mobile — el adaptador cgo: 36 símbolos Xionia* ↔ pkg/sdk.
// CERO lógica: solo traducción. Las firmas son EXACTAS a libxionia.h
// (el contrato congelado que la piel consume vía dart:ffi).
package main

/*
#cgo LDFLAGS: -lm
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/mamanga1/xionia-kernel/pkg/sdk"
)

// BuildType se inyecta en el build: -ldflags "-X main.BuildType=release"
var BuildType = "debug"

//export XioniaSetDataDir
func XioniaSetDataDir(pathC *C.char) { sdk.SetDataDir(C.GoString(pathC)) }

//export XioniaConnectFaro
func XioniaConnectFaro(addrC *C.char) *C.char { return C.CString(sdk.ConnectFaro(C.GoString(addrC))) }

//export XioniaGetFaroAddr
func XioniaGetFaroAddr() *C.char { return C.CString(sdk.GetFaroAddr()) }

//export XioniaGetMyDID
func XioniaGetMyDID() *C.char { return C.CString(sdk.GetMyDID()) }

//export XioniaGetMyIdentity
func XioniaGetMyIdentity() *C.char { return C.CString(sdk.GetMyIdentity()) }

//export XioniaExportACLPacket
func XioniaExportACLPacket() *C.char { return C.CString(sdk.ExportACLPacket()) }

//export XioniaImportACLPacket
func XioniaImportACLPacket(packetC *C.char) { sdk.ImportACLPacket(C.GoString(packetC)) }

//export XioniaReloadACL
func XioniaReloadACL() { sdk.ReloadACL() }

//export XioniaSendChat
func XioniaSendChat(targetC, msgC *C.char) *C.char {
	return C.CString(sdk.SendChat(C.GoString(targetC), C.GoString(msgC)))
}

//export XioniaSendXTP
func XioniaSendXTP(targetC, msgC *C.char) *C.char {
	return C.CString(sdk.SendChat(C.GoString(targetC), C.GoString(msgC)))
}

//export XioniaPollMessages
func XioniaPollMessages() *C.char { return C.CString(sdk.PollMessages()) }

//export XioniaPollMessagesJSON
func XioniaPollMessagesJSON() *C.char { return C.CString(sdk.PollMessagesJSON()) }

//export XioniaGetContactsJSON
func XioniaGetContactsJSON() *C.char { return C.CString(sdk.GetContactsJSON()) }

//export XioniaSetAlias
func XioniaSetAlias(didC, aliasC *C.char) { sdk.SetAlias(C.GoString(didC), C.GoString(aliasC)) }

//export XioniaRemoveAlias
func XioniaRemoveAlias(didC *C.char) { sdk.RemoveAlias(C.GoString(didC)) }

//export XioniaListAliases
func XioniaListAliases() *C.char { return C.CString(sdk.ListAliases()) }

//export XioniaCreateGroup
func XioniaCreateGroup(aliasC, nameC *C.char) *C.char {
	return C.CString(sdk.CreateGroup(C.GoString(aliasC), C.GoString(nameC)))
}

//export XioniaGroupSend
func XioniaGroupSend(aliasC, messageC *C.char) *C.char {
	return C.CString(sdk.GroupSend(C.GoString(aliasC), C.GoString(messageC)))
}

//export XioniaListGroups
func XioniaListGroups() *C.char { return C.CString(sdk.ListGroups()) }

//export XioniaGroupDelete
func XioniaGroupDelete(aliasC *C.char) *C.char {
	return C.CString(sdk.GroupDelete(C.GoString(aliasC)))
}

//export XioniaGroupAddMember
func XioniaGroupAddMember(aliasC, targetDIDC *C.char) *C.char {
	return C.CString(sdk.GroupAddMember(C.GoString(aliasC), C.GoString(targetDIDC)))
}

// XioniaRemoveContact (parche 0019 · zappa 2.0): la baja individual de
// la piel — un contacto, sin reset total. SDK hace TODO el trabajo.
//
//export XioniaRemoveContact
func XioniaRemoveContact(didC *C.char) *C.char {
	return C.CString(sdk.RemoveContact(C.GoString(didC)))
}

// XioniaGetMyPQJSON (parche 0022 · zappa 2.0): el estado PQ del nodo
// {"pq":true,"fingerprint":"a1b2-..."} para la pantalla de identidad.
//
//export XioniaGetMyPQJSON
func XioniaGetMyPQJSON() *C.char { return C.CString(sdk.GetMyPQJSON()) }

// ── VoIP (parche 0023 · zappa 2.0) ─────────────────────────────
// La voz viaja por la sesión Noise: señalización CALL:* y frames VP1.
// El audio en sí (micrófono/códec) vive en Kotlin; este lado enruta.

//export XioniaVoIPStart
func XioniaVoIPStart(targetC, codecC *C.char) *C.char {
	return C.CString(sdk.VoIPStart(C.GoString(targetC), C.GoString(codecC)))
}

//export XioniaVoIPAnswer
func XioniaVoIPAnswer(codecC *C.char) *C.char {
	return C.CString(sdk.VoIPAnswer(C.GoString(codecC)))
}

//export XioniaVoIPReject
func XioniaVoIPReject() *C.char { return C.CString(sdk.VoIPReject()) }

//export XioniaVoIPHangup
func XioniaVoIPHangup() *C.char { return C.CString(sdk.VoIPHangup()) }

//export XioniaVoIPSendFrame
func XioniaVoIPSendFrame(b64C *C.char) *C.char {
	return C.CString(sdk.VoIPSendFrame(C.GoString(b64C)))
}

//export XioniaVoIPPollEventsJSON
func XioniaVoIPPollEventsJSON() *C.char { return C.CString(sdk.VoIPPollEventsJSON()) }

//export XioniaVoIPPollFramesJSON
func XioniaVoIPPollFramesJSON() *C.char { return C.CString(sdk.VoIPPollFramesJSON()) }

//export XioniaVoIPStatsJSON
func XioniaVoIPStatsJSON() *C.char { return C.CString(sdk.VoIPStatsJSON()) }

//export XioniaVoIPClose
func XioniaVoIPClose() { sdk.VoIPClose() }

//export XioniaReset
func XioniaReset() { sdk.Reset() }

// XioniaWake: el puntapié de despertar. La piel lo llama al volver de
// background; el kernel renegocia faro y túneles en background (en su
// propia goroutine) — sin mini-congelamiento de la interfaz.
//
//export XioniaWake
func XioniaWake() *C.char { return C.CString(sdk.Wake()) }

//export XioniaForceRedial
func XioniaForceRedial(peerDID *C.char) *C.char {
	return C.CString(sdk.ForceRedial(C.GoString(peerDID)))
}

//export XioniaTunnelStatus
func XioniaTunnelStatus(peerDID *C.char) *C.char {
	return C.CString(sdk.TunnelStatus(C.GoString(peerDID)))
}

// XioniaIceDebug (parche 0030 · OJOS): la ficha del directo — fase ICE,
// STUN derivado, candidatos y srflx. El testigo dice RELAY; esto dice
// POR QUÉ. Contrato: JSON de una línea; liberar con XioniaFreeString.
//
//export XioniaIceDebug
func XioniaIceDebug(peerDID *C.char) *C.char {
	return C.CString(sdk.IceDebug(C.GoString(peerDID)))
}

// ── 0054 · CODEC2 DESHABILITADO (stubs ABI para flutter_bridge) ──
//
//export XioniaCodec2EncodeFile
func XioniaCodec2EncodeFile(pcmPathC *C.char) *C.char {
	return C.CString("")
}

//export XioniaCodec2DecodeFile
func XioniaCodec2DecodeFile(c2B64C, outPcmPathC *C.char) *C.char {
	return C.CString("ERROR: codec2 deshabilitado")
}

//export XioniaSetUIForeground
func XioniaSetUIForeground(fg C.int) { sdk.SetUIForeground(fg != 0) }

//export XioniaWaitAlertsJSON
func XioniaWaitAlertsJSON(timeoutMs C.int) *C.char {
	return C.CString(sdk.WaitAlertsJSON(int(timeoutMs)))
}

//export XioniaSendFile
func XioniaSendFile(targetC, pathC *C.char, cleanAndSign C.int) *C.char {
	return C.CString(sdk.SendFile(C.GoString(targetC), C.GoString(pathC), cleanAndSign != 0))
}

//export XioniaFreeString
func XioniaFreeString(ptr *C.char) { C.free(unsafe.Pointer(ptr)) }

func main() {} // requerido por -buildmode=c-shared
