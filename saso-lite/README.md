# XionChat 2.0 (zappa)

La piel Android de XionIA — evolución **directa** de SanJorge 1.6 sobre este
mismo árbol (`sanjorge-app`). Sin árboles paralelos ni apps duplicadas.

- **Qué es:** mensajería P2P soberana sobre el kernel XionIA (`libxionia.so`,
  vía cgo/FFI). Sin servidores centrales, sin registro, sin números.
- **Continuidad de árbol único:** mismo `namespace com.xionia.xionchat` y mismo
  `applicationId com.xionia.sanjorge` que la 1.6 — el APK **actualiza** a la
  app instalada en el campo: misma identidad, mismos datos, sin convivencias.
- **Puerto del faro:** 443. El 3478 murió (bloqueado por el ISP) y la piel
  lo reescribe a 443 en cualquier camino: diálogo de la nube, arranque y QR.

## Qué trae la 2.0

### Sprint 2 (v2.1.0) — PQ visible + VoIP

| Parche | Qué hace |
|---|---|
| 0022 (kernel) | **Superficie PQ**: identidad con 4 claves (`PubKem`), línea de import/export de 4 claves, `GetMyPQJSON` con la **Huella PQ de 16 chars**, contactos con `pq` + huella del par (escudo en la lista). |
| 0023 (kernel) | **VoIP por la sesión**: `pkg/voip` — señalización `CALL:*`, frames binarios `VP1`, resecuenciador, stats, busy automático, ring que vence. Relay **binario-safe** (campo `d` en base64 — antes el JSON del relay mataba los bytes no-UTF8). Spec: `docs/VOIP-Z0.md`. |
| 0023 (piel) | **Llamadas**: teléfono en contacto/chat/menú, pantalla de llamada con **Huella PQ del par en grande TODO el tiempo** (Z2), duración, stats (códec ↑/↓, pérdida, jitter), señal débil, historial (`llamadas.json` + pantalla LLAMADAS), entrada con Aceptar/Rechazar. |
| 0023 (Kotlin) | `VoIPAudio.kt`: AudioRecord → MediaCodec **AMR-NB** → frames; decodificador → AudioTrack. Cancelación de eco (`VOICE_COMMUNICATION`), pantalla despierta en llamada, permiso de micrófono AL LLAMAR (no al abrir). Códec negociado POR DIRECCIÓN: Opus entra cuando compilemos libopus en el .so. |

### Sprint 1 (v2.0.0) — base 2.0

| Parche | Qué hace |
|---|---|
| 0019 (kernel) | `RemoveContact`: borrar UN contacto desde el menú (long-press → "Eliminar contacto"), sin reset total. Export cgo `XioniaRemoveContact`. |
| 0020 (piel) | 3478 muerto en la piel: semilla 443, diálogo abre con lo grabado en `faros.json`, **IP y PUERTO por separado**, guardia anti-3478. Versión con una sola fuente. Acerca de con enlaces y créditos. |
| 0021 (kernel) | Docs del kernel honestos: 443/55123/55125/8444, cero 3478. |
| B3 (esta piel) | Diálogo de la nubecita: **IP DEL FARO + PUERTO** editables, puerto vacío → 443, escribir 3478 se reescribe a 443 a la vista, auto-conexión y QR normalizados por `_normalizarFaro()`. |
| B2 | Nombre de la 2.0: Zappa (launcher, header, Acerca de, notificación del servicio, canal de mensajes). El `applicationId` NO cambia: sigue siendo el de la 1.6. |

## Compilar (el Xeon)

```bash
# 1) El .so (kernel v9.2 + 0019/0021/0022/0023 ya aplicados)
cd ~/xionia-kernel
go vet ./... && go test -count=1 ./pkg/... ./cmd/...   # la red de verdad
export ANDROID_NDK_HOME=$HOME/Android/Sdk/ndk/26.3.11579264
./cmd/mobile/build_android.sh
cp android/jniLibs/arm64-v8a/libxionia.so \
   ~/sanjorge-app/android/app/src/main/jniLibs/arm64-v8a/

# 2) El APK
cd ~/sanjorge-app
flutter pub get
flutter analyze            # 0 errores esperados
flutter build apk --release --dart-define=APP_VERSION=2.1.0
```

## Batería (heredada byte a byte de la 1.6, validada en campo)

- `XionApplication`: wakelock de arranque (2 min) antes de que el servicio esté listo.
- `XioniaService`: foreground `connectedDevice`, `PARTIAL_WAKE_LOCK` con timeout
  de 12 min renovado cada 10 min (Doze agresivo: TCL, MIUI, OnePlus), `START_STICKY`.

## Enlaces

- Web: **xionia.uk**
- Kernel: github.com/mamanga1/xionia-kernel
- Binarios: github.com/mamanga1/xionia-xtp
- Licencia: GNU AGPL-3.0-only
- Kernel y diseño: Fernando Martin Lopez · XionIA — Corrientes, Argentina
