<div align="center">

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?style=flat&logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Android%20%7C%20Linux%20%7C%20Termux-blue)
![License](https://img.shields.io/badge/License-AGPL--3.0-blue)
![Status](https://img.shields.io/badge/Status-2e45141%20producci%C3%B3n-green)
![Post-Quantum](https://img.shields.io/badge/Post--Quantum-X25519%20%2B%20ML--KEM--768-blueviolet)
![Protocol](https://img.shields.io/badge/T%C3%BAnel-Noise%20IKpsk2%20%2B%20ML--KEM--768%20%2B%20ICE-red)

</div>

# xionia-kernel

**Kernel de red soberano. Sin servidores centrales. Sin DNS. Sin permiso.**

No es un messenger. No es una VPN. Es infraestructura.

```
██████╗ ███████╗██████╗ ██╗███╗   ██╗██╗  ██╗██╗   ██╗██╗   ██╗██╗   ██╗
██╔══██╗██╔════╝██╔══██╗██║████╗  ██║██║ ██╔╝██║   ██║██║   ██║██║   ██║
██║  ██║█████╗  ██████╔╝██║██╔██╗ ██║█████╔╝ ██║   ██║╚██╗ ██╔╝██║   ██║
██║  ██║██╔══╝  ██╔══██╗██║██║╚██╗██║██╔═██╗ ██║   ██║ ╚████╔╝ ██║   ██║
██████╔╝███████╗██║  ██║██║██║ ╚████║██║  ██╗╚██████╔╝  ╚██╔╝  ╚██████╔╝
╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝ ╚═════╝    ╚═╝    ╚═════╝ 
        Sovereign Network Kernel — Powered by xionia-kernel
```

Frase rectora:

> **ICE conecta. Noise protege. DID identifica. ACL autoriza. Kernel orquesta.**

<div align="center">
  <br/>
  <em>"No hace falta una nube, hace falta una linterna."</em>
  <br/><br/>
</div>

---

## 🚀 Quick Start (Binarios Oficiales)

Descargá los binarios estáticos y verificá siempre la firma `minisign` (`xionia-release.pub`) y `SHA256SUMS.txt` desde [xionia.uk](https://xionia.uk):

```bash
minisign -Vm SHA256SUMS.txt -p xionia-release.pub && sha256sum -c SHA256SUMS.txt --ignore-missing

# Consola soberana (Linux / ARM64)
./derinkuyu-linux-amd64 -faro 190.220.45.26:443

# Tu propio faro (Linux — amnésico, 10 MB RAM)
./faro-server-linux-amd64 -udp 55123 -wss 8444
```

Compilación directa desde el código fuente: `go build -o derinkuyu ./cmd/derinkuyu/` y `go build -o faro-server ./cmd/faro-server/`.

La APK de **Sãso** (cliente Android del kernel, ediciones `Lite` y `Full`) se distribuye desde [xionia.uk](https://xionia.uk) — binario firmado.

---

## 🎯 Qué hace

* **Túneles directos** — pion/ice v4 perfora NAT, CGNAT y WARP/Windscribe. Validado: Android↔Android directo atravesando 4 murallas.
* **Cifrado E2E postcuántico** — Noise IK / IKpsk2 híbrido (**X25519 + ML-KEM-768** + ChaCha20-Poly1305), anti-replay. El iniciador enclava la clave estática del peer; un impostor de DID se descarta solo.
* **Identidad soberana** — DID `did:maia:...` generado localmente (Ed25519). Sin cuenta, sin teléfono, sin email.
* **Voz en tiempo real (VoIP) y notas de voz** — llamadas de voz por la sesión (`CALL:*` + tramas `VP1`) y envío de notas de voz.
* **SSH remoto criptográfico por DID** — acceso remoto autenticado por DID sobre el túnel cifrado con clave efímera en memoria por sesión, con recibo, sin puertos expuestos ni passwords o llaves persistentes.
* **Auto-heal y memoria de nodos** — el kernel se repara solo: detección de ruta (3s), liveness (8s/24s), muerte de sesión por descifrados fallidos, cebra zombi, memoria de nodos e histeresis de reenganche. Roaming WiFi↔datos sin intervención.
* **Faro amnésico** — señalización + STUN propio en el mismo puerto. RAM only, cero logs: secuestrás la máquina, te llevas RAM vacía.
* **La Jaula** — aislamiento verificable con tcpdump: 6 pruebas diseñadas que cualquiera corre. El faro jamás ve QUÉ viaja.

## 🚫 Qué NO hace

* No es Tor, no promete anonimato
* No hay servidor central que atacar
* No guarda conversaciones — sin túnel y sin faro, el mensaje no llega (y esa es la feature)
* No usa STUN de terceros — el STUN es tu faro
* No hay DHT global — la federación de faros es la evolución

---

## 🏗️ Arquitectura

```
Aplicaciones (Sãso APK · Derinkuyu · Servicios XAH)
         |
    pkg/sdk          — LA FRONTERA (claves adentro, UI afuera)
         |
    pkg/kernel       — orquestación: Send/SendDirect, auto-heal, wake, memoria de nodos
    |-- pkg/ice        — túneles ICE, probeNet artesanal Android, liveness
    |-- pkg/session    — Noise IK/IKpsk2, anti-replay, sin rekey unilateral
    |-- pkg/identity   — DID, claves, ACL, node.key v2 (semilla ML-KEM)
    |-- pkg/pq         — capa postcuántica: X25519 + ML-KEM-768, huella de 16 chars
    |-- pkg/voip       — llamadas (AMR-NB) y notas de voz PTT por la sesión
    |-- pkg/transport  — relay vía faro (fallback honesto, binario-safe)
    |-- pkg/signaling  — cliente del faro (UDP/WSS)
    |-- pkg/xfer       — streaming pion/sctp (XFER4, hasta 64 MiB), solo direct (consola y Sãso Full)
    `-- cmd/faro-server — el faro amnésico (UDP 55123 · relay 55125 · fachada 443 · WSS 8444)

```

Regla interna: el discriminador de paquetes no crece. `0x01` handshake, `0x02` datos — grupos, XFER, notas de voz, VoIP y túneles SSH efímeros viajan como payload de aplicación.

---

## 📦 Estado — `2e45141` en producción

Correría real, no laboratorio: 3 Androids + 2 consolas + 1 faro casero, todos contra todos, todos los días.

| Hito | Validación |
| --- | --- |
| Primer via-direct (v8.0) | producción |
| Android directo tras CGNAT Claro (v8.4) | producción |
| GATE 4: Android↔Android tras doble VPN (v8.5) | 4 murallas |
| Roaming WiFi↔datos (v8.6) | ~10s |
| Túnel 20 min con faro caído (v8.6) | el faro es escalera |
| La siesta curada — rekey unilateral eliminado (v8.9) | 22min14s |
| Despertar de background (v8.9.2) | 3-5s |
| Piel soberana + testigo DIRECT/RELAY (v9.0) | 3 Androids |
| XFER: archivos por la Jaula (v9.1) | md5 idéntico |
| PQ: IKpsk2 híbrido X25519+ML-KEM-768 (v9.2) | msg1 1218 B |
| SSH remoto criptográfico por DID | con recibo, sin puertos ni password |
| VoIP Z0-Z3 + notas de voz por la sesión (0023 · zappa 2.0) | loopback + suite |
| Doctrina de Transporte + Memoria de nodos (0029–0033) | histeresis redial + golpe directo |
| XFER4 (`pion/sctp` streaming 64 MiB) + purga EXIF/firma Ed25519 | 11 MB/s + suite `-race` |
| VoIP hardware/ruta fija/soft-clipping (`d868b4f`) + Anti-jitter (`2e45141`) | `ErrReplay` + `RedialHard` + `ForceRedial` |
| Doctrina XAH (`DOCTRINA-MONTAJE-HOSTS-XAH.md`) | servicios Linux sin puertos |

Doctrina sellada: **el teléfono es oportunista** (duerme, retoma) · **la consola es cable** (direct permanente).

---

## 📚 Documentación

* [KERNEL](docs/KERNEL.md) — Kernel FSM, sesiones, túneles, auto-heal
* [TECHNICAL](docs/TECHNICAL.md) — Noise IK/IKpsk2, DID, `XFER4` SCTP, wire format y compilación
* [COMMANDS](docs/COMMANDS.md) — Referencia de la consola Derinkuyu
* [FAROS](docs/FAROS.md) — Tu faro propio: instalación, `setcap` 443, tuning, capacidad
* [MANIFIESTO](docs/MANIFIESTO.md) — Filosofía y principios
* [DOCTRINA-TRANSPORTE](docs/DOCTRINA-TRANSPORTE.md) — Soberanía de transporte y ruteo
* [DOCTRINA-MONTAJE-HOSTS-XAH](docs/DOCTRINA-MONTAJE-HOSTS-XAH.md) — Montaje de servicios Linux sin puertos (`XAH`)
* [REMOTE-SSH-POR-DID](docs/REMOTE-SSH-POR-DID.md) — Túnel SSH por DID — sin puertos ni password, con recibo

---

## ⚖️ License

[GNU AGPL-3.0-only](LICENSE) — Copyright (C) 2026 Fernando Martin Lopez. El núcleo (`xionia-kernel`, `derinkuyu`, `faro-server`) se publica bajo `AGPL-3.0-only`; la app comercial `Sãso Full` permanece fuera de este árbol. Para uso comercial en productos cerrados o despliegue White-Label sin copyleft existe Licencia Comercial bajo acuerdo separado (`fernandomlopez@protonmail.com`). Ver bibliotecas de terceros en [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

---

## 📞 Contacto

* Web: [xionia.uk](https://xionia.uk)
* Email: fernandomlopez@protonmail.com
* Telegram: [@Mamanga55](https://t.me/Mamanga55)
* Fernando Martin Lopez
* WP:+543794983640

---

Hecho con orgullo desde Corrientes, Argentina. 🧉🦾

---

**Fernando Martin Lopez** -- Corrientes, Republica Argentina

> "La seguridad no nace de proteger un centro.
> Nace de eliminar la necesidad de confiar en el."

*Hecho con orgullo, codigo y aguante desde el Sur Global.* 🧉
