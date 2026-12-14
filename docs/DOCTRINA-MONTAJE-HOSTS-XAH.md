# DOCTRINA-MONTAJE-HOSTS-XAH (Xionia Application Host)

## 1. Principio de usufructo de la red Xionia
Xionia opera en dos niveles de usufructo encadenados:
- **Transporte físico → Xionia-Kernel:** la fibra, el Wi-Fi, los datos móviles, el tránsito con CGNAT o los enlaces de red existentes son usufructuados por `xionia-kernel` para levantar una red privada cifrada sin depender de autoridades centrales ni abrir servicios de cara al exterior.
- **Red Xionia → Xionia Application Host (XAH):** los hosts y servicios nativos de Linux usufructúan esa red privada para ofrecerse por identidad (`DID`) y servicio sin exponer puertos ni direcciones de red directamente.
- **Gobierno:** **Derinkuyu** administra la infraestructura resultante: hosts, identidades, servicios, políticas y estado operativo.

## 2. Modelo Xionia Application Host (XAH)
Un **XAH** es el plano de adaptación y publicación que permite que un servicio o aplicación habite sobre `xionia-kernel` sin modificar el núcleo ni reescribir la lógica de negocio de la aplicación.
- **Núcleo (`xionia-kernel`):** gestiona identidad (`DID`), sesiones cifradas, autorización (`ACL`) y transporte de flujos autenticados. No interpreta protocolos de aplicación.
- **Host aplicativo (`XAH`):** declara qué servicios expone, recibe flujos ya autorizados por el núcleo y los conecta con el proceso o socket local correspondiente.

## 3. Montaje de aplicaciones Linux existentes
Las aplicaciones nativas de Linux (`SSH`, `PostgreSQL`, `Git`, `HTTP`, `Docker`, archivos y servicios internos) se montan mediante adaptadores o puentes en espacio de usuario:
- Ejecución bajo demanda por descriptor o canal interno (por ejemplo, `sshd -i`),
- Reenvío desde sockets locales (`127.0.0.1` o Unix sockets) hacia el flujo autenticado de Xionia,
- Conservación del protocolo nativo de la aplicación sin acoplarlo al transporte de red.

## 4. Aislamiento de interfaces externas
- **Regla A — No exposición directa:** todo servicio montado se vincula a `loopback`, sockets Unix o descriptores internos. No se abren puertos externos ni se configuran reenvíos de puertos en routers por defecto.
- **Límites reales de seguridad:** ocultar el puerto o usar un túnel no elimina toda superficie de ataque del sistema operativo. El agente de Xionia, las interfaces administrativas, los sockets locales y los procesos privilegiados deben restringirse en permisos y alcance para evitar accesos locales no autorizados o fugas accidentales hacia interfaces externas.

## 5. Identidad DID y publicación de servicios
- Cada host se identifica mediante su `DID` y publica únicamente los servicios habilitados sobre él.
- El acceso se resuelve por **identidad + servicio** y no por dependencia de IP fija o puerto público.
- La publicación de un servicio implica declararlo en el host y habilitar su resolución dentro del alcance de la red, nunca abrirlo indiscriminadamente.

## 6. ACL y autorización obligatoria
- **Regla B — Autorización antes de entrega:** toda conexión o flujo debe seguir estrictamente la secuencia:
  `DID → autenticación → ACL → servicio → puente local`
- La evaluación de permisos ocurre en el borde/núcleo antes de entregar el flujo al adaptador o proceso destino.
- Ningún adaptador, puente o aplicación local puede omitir ni sustituir la autorización del núcleo.

## 7. Adaptadores y puentes de usuario
- **Regla C — Independencia de protocolos:** `xionia-kernel` transporta flujos autenticados y no necesita conocer la semántica de `SSH`, `PostgreSQL`, `Git`, `Docker` ni de ningún otro protocolo superior.
- Los adaptadores viven fuera del núcleo y traducen entre el flujo del túnel y la interfaz local de cada aplicación.

## 8. Ciclo de vida de hosts
Todo host montado sobre Xionia debe tener un ciclo de vida explícito y administrable desde **Derinkuyu**:
- Alta, registro y publicación de servicios,
- Activación, suspensión, rotación de credenciales y revocación de accesos,
- Baja limpia y cierre de descriptores/sockets sin dejar servicios colgados.

## 9. Migración entre redes físicas
Cuando un host cambia de red física, ubicación, enlace o entorno de ejecución:
- La **identidad del host (`DID`) y su modelo de servicios** deben sobrevivir a la migración sin obligar a rearmar la topología lógica de red.
- **Condición crítica de claves:** las claves privadas deben permanecer protegidas en su almacén/entorno seguro y **nunca copiarse indiscriminadamente** junto con la aplicación, respaldos ligeros o archivos de despliegue. La portabilidad del host no equivale a duplicar o exponer material criptográfico sensible.

## 10. Pruebas de seguridad y aceptación
Antes de dar por válido un montaje o promover un patrón a producción, se debe verificar:
1. **Ausencia de exposición directa:** escaneo/verificación local y de red confirmando que el servicio no escucha en interfaces externas ni requiere abrir puertos en el firewall/router.
2. **Bloqueo sin ACL:** intento de acceso con identidad válida o desconocida sin permiso explícito, confirmando rechazo antes de alcanzar el servicio local.
3. **Funcionamiento extremo a extremo:** flujo autenticado y cifrado operativo a través del adaptador (`XAH`) hacia el servicio de destino.
4. **Migración y resguardo de claves:** cambio de red/entorno conservando identidad operativa y verificando que las claves privadas no queden copiadas en rutas o paquetes inseguros.
