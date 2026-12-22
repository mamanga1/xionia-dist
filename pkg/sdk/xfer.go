// Copyright (C) 2026 Fernando Martin Lopez. All Rights Reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package sdk

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mamanga1/xionia-kernel/pkg/kernel"
	"github.com/mamanga1/xionia-kernel/pkg/xfer"
)

const maxXferFileBytes = 64 << 20 // 64 MiB: evita OOM en Android antes de leer a RAM

type xferDonePayload struct {
	Type string `json:"type"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
}

var (
	xferMu    sync.Mutex
	xferMgr   *xfer.Manager
	xferKerns map[kernel.Kernel]*xfer.Manager
)

func xferEnsureManager() (*xfer.Manager, string) {
	mu.Lock()
	kern := k
	dir := dataDirOrDot()
	mu.Unlock()

	if kern == nil {
		return nil, "ERROR: kernel no iniciado"
	}

	xferMu.Lock()
	defer xferMu.Unlock()

	if xferKerns == nil {
		xferKerns = make(map[kernel.Kernel]*xfer.Manager)
	}
	if existing, ok := xferKerns[kern]; ok {
		xferMgr = existing
		return existing, ""
	}

	for oldK, oldM := range xferKerns {
		if oldK != kern {
			oldM.Close()
			delete(xferKerns, oldK)
		}
	}

	mgr, err := xfer.New(
		kern,
		dir,
		func(ev string) {
			if strings.TrimSpace(ev) == "" {
				return
			}
			pushInbox(inboxMsg{
				Type: "xfer_event",
				Text: ev,
			})
		},
		func(peer, name, path string, size int64) {
			b, _ := json.Marshal(xferDonePayload{
				Type: "xfer_done",
				Name: name,
				Path: path,
				Size: size,
			})
			pushInbox(inboxMsg{
				Type:    "xfer_done",
				FromDID: peer,
				From:    displayName(peer),
				Text:    string(b),
			})
		},
	)
	if err != nil {
		return nil, "ERROR: xfer.New: " + err.Error()
	}

	xferKerns[kern] = mgr
	xferMgr = mgr
	return mgr, ""
}

func xferStopManager() {
	xferMu.Lock()
	defer xferMu.Unlock()
	for kRef, mgr := range xferKerns {
		mgr.Close()
		delete(xferKerns, kRef)
	}
	xferMgr = nil
}

func xferHandleIncoming(peerDID string, payload []byte) bool {
	mgr, errStr := xferEnsureManager()
	if errStr != "" || mgr == nil {
		return false
	}
	return mgr.HandleIncoming(peerDID, payload)
}

func resolvePeerTarget(target string) (string, string) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "ERROR: destino vacio"
	}
	if strings.HasPrefix(t, "did:") {
		return t, ""
	}
	mu.Lock()
	a := als
	mu.Unlock()
	if a != nil {
		if did, ok := a.get(t); ok && did != "" {
			return did, ""
		}
	}
	return t, ""
}

// stripJPEGMetadata quita segmentos APP1..APP15 (EXIF/GPS/camara) y COM (FE)
// conservando SOI (FFD8), SOF, DHT, DQT, DRI y SOS hasta el final.
func stripJPEGMetadata(data []byte) ([]byte, bool) {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return data, false
	}
	var out bytes.Buffer
	out.Write([]byte{0xFF, 0xD8})
	i := 2
	for i < len(data) {
		if data[i] != 0xFF {
			out.Write(data[i:])
			break
		}
		for i < len(data) && data[i] == 0xFF {
			i++
		}
		if i >= len(data) {
			break
		}
		marker := data[i]
		i++
		if marker == 0xD9 || marker == 0xDA {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(data[i:])
			break
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			continue
		}
		if i+1 >= len(data) {
			break
		}
		segLen := int(data[i])<<8 | int(data[i+1])
		if segLen < 2 || i+segLen > len(data) {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.Write(data[i:])
			break
		}
		segData := data[i+2 : i+segLen]
		i += segLen

		isMeta := (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE
		if !isMeta {
			out.WriteByte(0xFF)
			out.WriteByte(marker)
			out.WriteByte(byte(segLen >> 8))
			out.WriteByte(byte(segLen & 0xFF))
			out.Write(segData)
		}
	}
	return out.Bytes(), true
}

// SanitizeAndSignFile limpia metadatos EXIF si es JPEG, escribe el archivo
// limpio en un destino seguro y genera un comprobante .sig.json firmado con
// la identidad Ed25519 activa en el mismo acto.
func SanitizeAndSignFile(srcPath, outPath string) string {
	src := strings.TrimSpace(srcPath)
	if src == "" {
		return "ERROR: ruta de origen vacia"
	}
	st, err := os.Stat(src)
	if err != nil {
		return "ERROR: stat origen: " + err.Error()
	}
	if st.IsDir() {
		return "ERROR: el origen es un directorio"
	}
	if st.Size() > maxXferFileBytes {
		return fmt.Sprintf("ERROR: archivo excede limite de %d MB", maxXferFileBytes>>20)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		return "ERROR: leer origen: " + err.Error()
	}
	clean, stripped := stripJPEGMetadata(raw)

	dst := strings.TrimSpace(outPath)
	if dst == "" {
		dir := filepath.Join(dataDirOrDot(), "clean_out")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "ERROR: crear directorio limpio: " + err.Error()
		}
		base := filepath.Base(src)
		if stripped {
			ext := filepath.Ext(base)
			stem := strings.TrimSuffix(base, ext)
			if ext == "" {
				ext = ".jpg"
			}
			base = stem + "_clean" + ext
		}
		dst = filepath.Join(dir, base)
	} else if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return "ERROR: crear destino: " + err.Error()
	}

	if err := os.WriteFile(dst, clean, 0600); err != nil {
		return "ERROR: escribir archivo limpio: " + err.Error()
	}

	sum := sha256.Sum256(clean)
	hashHex := hex.EncodeToString(sum[:])

	id := currentIdentity()
	myDID := ""

	sigHex := ""
	if id != nil {
		myDID = id.DID()
		sigHex = hex.EncodeToString(id.Sign(sum[:]))
	}

	receipt := map[string]interface{}{
		"file":           filepath.Base(dst),
		"bytes":          len(clean),
		"exif_stripped":  stripped,
		"sha256":         hashHex,
		"did":            myDID,
		"sig_ed25519":    sigHex,
		"signed_at_unix": time.Now().UTC().Unix(),
	}
	sigPath := dst + ".sig.json"
	sigSaved := false
	if sigHex != "" {
		if b, err := json.MarshalIndent(receipt, "", "  "); err == nil {
			if err := os.WriteFile(sigPath, b, 0600); err == nil {
				sigSaved = true
			}
		}
	}

	res, _ := json.Marshal(map[string]interface{}{
		"ok":         true,
		"clean_path": dst,
		"sig_path": func() string {
			if sigSaved {
				return sigPath
			}
			return ""
		}(),
		"exif_stripped": stripped,
		"sha256":        hashHex,
		"signed":        sigSaved,
	})
	return string(res)
}

// SendFile envia un archivo por el tunel directo de XionIA; si cleanAndSign
// es true, primero limpia metadatos EXIF/COM y firma en el mismo acto.
func SendFile(target, filePath string, cleanAndSign bool) string {
	peerDID, errStr := resolvePeerTarget(target)
	if errStr != "" {
		return errStr
	}
	pathToSend := strings.TrimSpace(filePath)
	if pathToSend == "" {
		return "ERROR: ruta de archivo vacia"
	}
	var exifStripped bool
	var signed bool
	var shaHex string
	if cleanAndSign {
		rawInfo := SanitizeAndSignFile(pathToSend, "")
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(rawInfo), &parsed); err != nil {
			return "ERROR: sanear/firmar: " + rawInfo
		}
		if okVal, _ := parsed["ok"].(bool); !okVal {
			return rawInfo
		}
		if cp, ok := parsed["clean_path"].(string); ok && cp != "" {
			pathToSend = cp
		}
		exifStripped, _ = parsed["exif_stripped"].(bool)
		signed, _ = parsed["signed"].(bool)
		shaHex, _ = parsed["sha256"].(string)
	}
	if st, err := os.Stat(pathToSend); err != nil {
		return "ERROR: stat archivo: " + err.Error()
	} else if st.IsDir() {
		return "ERROR: la ruta es un directorio"
	} else if st.Size() > maxXferFileBytes {
		return fmt.Sprintf("ERROR: archivo excede limite de %d MB", maxXferFileBytes>>20)
	}
	mgr, errStr := xferEnsureManager()
	if errStr != "" {
		return errStr
	}
	if err := mgr.SendFile(peerDID, pathToSend); err != nil {
		return "ERROR: xfer: " + err.Error()
	}
	var size int64
	if st, err := os.Stat(pathToSend); err == nil {
		size = st.Size()
	}
	res, _ := json.Marshal(map[string]interface{}{
		"ok":            true,
		"path":          pathToSend,
		"name":          filepath.Base(pathToSend),
		"size":          size,
		"exif_stripped": exifStripped,
		"signed":        signed,
		"sha256":        shaHex,
	})
	return string(res)
}
