import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:image_picker/image_picker.dart';
import 'package:path_provider/path_provider.dart';
import 'package:permission_handler/permission_handler.dart';
import 'flutter_bridge.dart';

// ─── COLORES DE LA CUEVA ───
// 0032 · paleta suavizada — la cueva sigue siendo cueva pero deja ver:
// mismo matiz verde-ámbar, un punto más de luz para no reventar el ojo
// de noche ni pintar todo de carbón.
const _bg = Color(0xFF12150D);
const _panel = Color(0xFF1A1F14);
const _panel2 = Color(0xFF22271A);
const _line = Color(0xFF343B26);
const _amber = Color(0xFFE8A33D);
const _green = Color(0xFF8FE06A);
const _copper = Color(0xFFB0764A);
const _text = Color(0xFFD8D3C0);
const _dim = Color(0xFF8A8674);

// ─── CONSTANTES ───
const _kServiceChannel = 'com.xionia/service';
const _kAudioChannel = 'com.xionia/audio';
// 0034-A · canales v2: ids nuevos, los v1 se borran al arrancar.
// El rename visible a SASO viene en 0034-E; el canal ya lleva su id.
const _kMsgChannelId = 'saso_msg_high_v2';
const _kMsgChannelName = 'Mensajes Sãso Lite';
// 0034-A · migración: los canales v1 se eliminan en el arranque
// (deleteChannel es no-op si nunca existieron).
const _kLegacyChannelIds = <String>['xionia_messages', 'xionia_calls', 'saso_calls_max_v2'];
// 0038 · MODO QUIETO: canal espejo del de mensajes pero MUDO —
// IMPORTANCE_LOW, sin sonido ni vibración. Android no deja reconfigurar
// un canal ya creado: se postea en el mudo y listo. Las LLAMADAS siguen
// por saso_calls_max_v2 al máximo — el modo quieto no te pierde un urgente.
const _kMsgQuietChannelId = 'saso_msg_silencioso_v1';
const _kMsgQuietChannelName = 'Mensajes Sãso Lite (silencioso)';
// 0020 · zappa 2.0: el 3478 MURIÓ (bloqueado por Claro; el faro vive en
// 443 — el kernel parche 0018 ya lo sabe). Esta semilla solo aparece en
// el diálogo cuando NO hay nada grabado: la verdad es el faros.json del
// nodo (Xionia.getFaroAddr()).
const _kSeedFaro = '190.220.45.26:443';
// Versión: UNA sola fuente. El build pasa
//   flutter build apk --dart-define=APP_VERSION=2.1.0
// y el defaultValue acá debe decir lo mismo que pubspec.yaml (de donde
// sale el versionName del APK). Nunca más un número hardcodeado en UI.
const String _appVersion =
    String.fromEnvironment('APP_VERSION', defaultValue: '2.0');

// B3 · zappa 2.0 — la guardia anti-3478 de la piel. Todo lo que apunta a
// un faro pasa por acá (diálogo de la nube, auto-conexión de arranque,
// QR): sin puerto → 443; el 3478 (muerto, bloqueado por el ISP) → 443.
// La única dirección de faro que existe en zappa sale de esta función.
String _normalizarFaro(String entrada) {
  var s = entrada.trim();
  if (s.contains('://')) s = s.split('://').last;
  s = s.split(' (').first.trim(); // "ip:puerto (estado)" de getFaroAddr
  if (s.contains('/')) s = s.split('/').first;
  if (s.isEmpty) return _kSeedFaro;
  final m = RegExp(r'^(.+):(\d+)$').firstMatch(s);
  if (m == null) return '$s:443';
  if (m.group(2) == '3478') return '${m.group(1)}:443';
  return s;
}

String _lastFaroAddr = '';
Map<String, int> _unreadCounts = {};
// 0038 · MODO QUIETO: persistido en ajustes.json para sobrevivir al
// arranque. Lo prende/apaga el menú de la casa; durante una llamada
// activa los mensajes salen mudos SIEMPRE (un ping no pisa la voz del par).
bool _modoQuieto = false;
Future<void> _cargarAjustes() async {
  try {
    final dir = await getApplicationDocumentsDirectory();
    final f = File('${dir.path}/ajustes.json');
    if (await f.exists()) {
      final m = jsonDecode(await f.readAsString());
      if (m is Map && m['quieto'] == true) _modoQuieto = true;
    }
  } catch (_) {}
}
Future<void> _guardarAjustes() async {
  try {
    final dir = await getApplicationDocumentsDirectory();
    await File('${dir.path}/ajustes.json')
        .writeAsString(jsonEncode({'quieto': _modoQuieto}));
  } catch (_) {}
}

// ─── NOTIFICACIONES ───
// 0033 · notificaciones REALES de Android. Post Notifications se pide en
// runtime al abrir (Android 13+, _init()); los canales CALL y MESSAGE se
// crean acá; el tap y los botones Atender/Rechazar se resuelven en
// _onNotifTap. El anillo de la llamada sigue siendo Ringer.kt (0032) —
// la notificación AVISA y ENLAZA, no duplica el sonido.
final _notifPlugin = FlutterLocalNotificationsPlugin();
final _navKey = GlobalKey<NavigatorState>();

Future<void> _initNotifications() async {
  await _notifPlugin.initialize(const InitializationSettings(
      android: AndroidInitializationSettings('@mipmap/ic_launcher')),
      onDidReceiveNotificationResponse: _onNotifTap);
  final androidImpl = _notifPlugin
      .resolvePlatformSpecificImplementation<AndroidFlutterLocalNotificationsPlugin>();
  // 0034-A · sin fantasmas: los canales v1 se van antes de crear los v2.
  for (final old in _kLegacyChannelIds) {
    await androidImpl?.deleteNotificationChannel(old);
  }
  await androidImpl?.createNotificationChannel(const AndroidNotificationChannel(
    _kMsgChannelId, _kMsgChannelName,
    description: 'Mensajes entrantes cifrados E2E',
    importance: Importance.high, playSound: true, enableVibration: true));
  // 0038 · el canal mudo del modo quieto: baja importancia, cero sonido,
  // cero vibración. Se crea desde el arranque para poder enrutar a él.
  await androidImpl?.createNotificationChannel(const AndroidNotificationChannel(
    _kMsgQuietChannelId, _kMsgQuietChannelName,
    description: 'Mensajes en modo quieto (sin sonido)',
    importance: Importance.low, playSound: false, enableVibration: false));
}

/// 0033 · router de notificaciones: abrir el chat, o atender/rechazar
/// una llamada sin entrar a la app.
void _onNotifTap(NotificationResponse r) {
  final payload = r.payload ?? '';
  if (payload.startsWith('group:')) {
    final rest = payload.substring(6);
    final i = rest.indexOf('|');
    if (i > 0) {
      final alias = rest.substring(0, i);
      final name = rest.substring(i + 1);
      _unreadCounts['group:$alias'] = 0;
      _navKey.currentState?.push(MaterialPageRoute(
          builder: (_) => GroupChatScreen(alias: alias, name: name)));
    }
    return;
  }
  if (payload.startsWith('chat:')) {
    final rest = payload.substring(5);
    final i = rest.indexOf('|');
    if (i > 0) {
      final did = rest.substring(0, i);
      final alias = rest.substring(i + 1);
      _unreadCounts[did] = 0;
      _navKey.currentState?.push(MaterialPageRoute(
          builder: (_) => ChatScreen(did: did, alias: alias)));
    }
    return;
  }
}

void _showNotification(String sender, String did, String text, {String? customPayload}) {
  // 0038 · MODO QUIETO — dos caminos, mismo aviso:
  // - manual (menú de la casa): el usuario pidió silencio;
  // - llamada activa: un ping no pisa la voz del par.
  // En ambos casos el mensaje SALE (bandeja + contador + badge), solo
  // que mudo: canal de baja importancia, sin heads-up, sin vibración.
  // 0042 · enLlamada ahora es enLlamadaViva: una llamada zombi (HANGUP
  // perdido) ya no silencia las notificaciones para siempre — era el
  // bug de campo "notificaciones muertas hasta force-stop".
  final mudo = _modoQuieto;
  _notifPlugin.show(
    DateTime.now().millisecondsSinceEpoch ~/ 1000,
    sender, text,
    mudo
      ? const NotificationDetails(android: AndroidNotificationDetails(
          _kMsgQuietChannelId, _kMsgQuietChannelName,
          category: AndroidNotificationCategory.message,
          importance: Importance.low, priority: Priority.low))
      : const NotificationDetails(android: AndroidNotificationDetails(
          _kMsgChannelId, _kMsgChannelName,
          category: AndroidNotificationCategory.message,
          importance: Importance.high, priority: Priority.high)),
    payload: customPayload ?? (did.isEmpty ? null : 'chat:$did|$sender'));
}


// ─── AVATARES ───
Future<File?> avatarFile(String did) async {
  final dir = await getApplicationDocumentsDirectory();
  final f = File('${dir.path}/avatar_$did.jpg');
  return await f.exists() ? f : null;
}
Widget avatarFor(String did, String display, {double radius = 25}) {
  return FutureBuilder<File?>(
    future: avatarFile(did),
    builder: (_, snap) {
      if (snap.hasData && snap.data != null) {
        return CircleAvatar(radius: radius, backgroundImage: FileImage(snap.data!));
      }
      return CircleAvatar(
        radius: radius, backgroundColor: _panel2,
        child: Text(display.isNotEmpty ? display[0].toUpperCase() : '?',
            style: const TextStyle(color: _green, fontSize: 14)));
    });
}

// ─── WIDGETS DE LA CUEVA ───
Widget _tunnelChip({required bool isDirect, bool isDim = false, String? label}) {
  final text = label ?? (isDirect ? 'DIRECT' : 'BLIND RELAY');
  final lit = !isDim;
  // 0033 · compacto: padding y fuente chica para que los chips no le
  // roben el ancho del AppBar al nombre del contacto.
  return Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
    decoration: BoxDecoration(
      border: Border.all(color: lit
          ? (isDirect ? const Color(0xFF3D5226) : const Color(0xFF5A4520))
          : _line),
      borderRadius: BorderRadius.circular(3),
      color: lit ? (isDirect ? _green.withOpacity(.06) : _amber.withOpacity(.06)) : null),
    child: Text(text, style: TextStyle(
      color: lit ? (isDirect ? _green : _copper) : _dim, fontSize: 9, letterSpacing: .5)));
}

Widget _networkBar(bool connected, int peers) {
  return Container(
    height: 36, padding: const EdgeInsets.symmetric(horizontal: 16),
    decoration: const BoxDecoration(color: _panel,
      border: Border(bottom: BorderSide(color: _line))),
    child: Row(children: [
      Container(width: 7, height: 7, decoration: BoxDecoration(
        shape: BoxShape.circle, color: connected ? _green : const Color(0xFFE05D44),
        boxShadow: connected ? [BoxShadow(color: _green.withOpacity(.5), blurRadius: 4)] : null)),
      const SizedBox(width: 10),
      Text(connected ? 'FARO ● ONLINE' : 'FARO ○ OFFLINE',
          style: const TextStyle(color: _dim, fontSize: 10, letterSpacing: 1)),
      const SizedBox(width: 14),
      Text('$peers PEERS',
          style: const TextStyle(color: _dim, fontSize: 10, letterSpacing: 1)),
      const Spacer(),
      const Text('▲▲ XIONIA',
          style: TextStyle(color: _copper, fontSize: 9, letterSpacing: 1))]));
}

Widget _statusBar({String tunnel = 'DIRECT'}) {
  return Container(
    height: 32, padding: const EdgeInsets.symmetric(horizontal: 16),
    decoration: const BoxDecoration(color: Color(0xFF11140C),
      border: Border(top: BorderSide(color: _line))),
    child: Row(children: [
      const Text('▲ LEDGER: vivo',
          style: TextStyle(color: _green, fontSize: 9, letterSpacing: 1)),
      const Spacer(),
      const Text('🔒 NOISE IK',
          style: TextStyle(color: _dim, fontSize: 9, letterSpacing: 1)),
      const SizedBox(width: 10),
      Text('Túnel: $tunnel',
          style: TextStyle(color: _copper, fontSize: 9, letterSpacing: 1))]));
}

// ─── MESSAGE BUS ───
class MessageBus {
  MessageBus._();
  static final MessageBus instance = MessageBus._();
  final _controller = StreamController<String>.broadcast();
  Stream<String> get stream => _controller.stream;
  Timer? _timer;
  bool isForeground = true;
  bool _suppressNotifs = false;
  String? activeChatDid;
  String? activeChatAlias;
  final List<_BusEntry> _recent = [];
  static const _recentCap = 500;
  void _remember(_BusEntry e) {
    _recent.add(e);
    if (_recent.length > _recentCap) _recent.removeAt(0);
  }
  void addSent(String did, String displayText) {
    _remember(_BusEntry(mine: true, did: did, display: displayText));
  }
  List<String> recentForGroup(String alias) => _recent
      .where((e) => e.display.contains('[GRUPO:$alias]') || (e.mine && e.did == 'group:$alias'))
      .map((e) => e.display).toList();
  void addGroupMsg(String alias, String display) {
    _remember(_BusEntry(mine: true, did: 'group:$alias', display: display));
  }
  List<String> recentFor(String did, String alias) => _recent
      .where((e) => e.did == did)
      .where((e) => !e.display.contains('__VOZ__') && !e.display.contains('__C2__'))
      .map((e) => e.display).toList();
  void start() {
    if (_timer != null) return;
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _tick());
  }
  void stop() { _timer?.cancel(); _timer = null; }
  Future<void> reconnectAndPoll() async {
    if (!Xionia.ready) return;
    await _tick();
  }
  bool _ticking = false;
  Future<void> _tick() async {
    if (!Xionia.ready || _ticking) return;
    _ticking = true;
    try {
      List<dynamic> polled;
      try { polled = Xionia.pollMessagesJSON(); } catch (_) { return; }
      final enPrimerPlano = WidgetsBinding.instance.lifecycleState == AppLifecycleState.resumed && isForeground;
      final silencio = _suppressNotifs || enPrimerPlano;
      _suppressNotifs = false;
      for (final raw in polled) {
        if (raw is! Map) continue;
        final did = (raw['from_did'] ?? '').toString();
        final from = (raw['from'] ?? '').toString();
        final group = (raw['group'] ?? '').toString();
        final crudo = (raw['text'] ?? '').toString();
        final nombre = from.isNotEmpty ? from : did;

        var cuerpo = crudo;
        var aviso = crudo;
        final vi = crudo.indexOf('__VOZ__');
        final c2i = crudo.indexOf('__C2__');
        if (c2i >= 0) {
          final String? f = null;
          if (f != null) {
            cuerpo = f;
            aviso = '📻 PTT';
          }
        } else if (vi >= 0) {
          final f = await _aterrizarVoz(crudo.substring(vi + 7).trim());
          if (f != null) {
            cuerpo = f;
            aviso = '🎤 nota de voz';
          }
        }

        final msgStr = group.isNotEmpty ? '[GRUPO:$group] $nombre: $cuerpo' : '$nombre: $cuerpo';
        final clave = group.isNotEmpty ? 'group:$group' : did;

        _remember(_BusEntry(mine: false, did: clave, display: msgStr));
        _controller.add(msgStr);

        final isActive = group.isEmpty && activeChatDid != null && did == activeChatDid;
        if (!isActive) {
          if (group.isNotEmpty) {
            _unreadCounts[clave] = (_unreadCounts[clave] ?? 0) + 1;
            if (!silencio) _showNotification('$nombre ($group)', '', aviso, customPayload: 'group:$group|$group');
          } else if (did.isNotEmpty) {
            _unreadCounts[did] = (_unreadCounts[did] ?? 0) + 1;
            if (!silencio) _showNotification(nombre, did, aviso);
          }
        }
      }
    } finally { _ticking = false; }
  }


  Future<String?> _aterrizarVoz(String b64) async {
    if (b64.isEmpty) return null;
    try {
      final bytes = base64Decode(b64);
      final dir = await getApplicationDocumentsDirectory();
      final ext = (bytes.length > 4 && bytes[0] == 0x4F && bytes[1] == 0x67 && bytes[2] == 0x67 && bytes[3] == 0x53) ? 'ogg' : 'amr';
      final name = 'voz_in_${DateTime.now().microsecondsSinceEpoch}.$ext';
      await File('${dir.path}/$name').writeAsBytes(bytes);
      final secs = (bytes.length ~/ 1650).clamp(1, 20);
      return '__VOZFILE__$name:$secs';
    } catch (_) { return null; }
  }
}
class _BusEntry {
  final bool mine; final String? did; final String display;
  _BusEntry({required this.mine, required this.did, required this.display});
}

// ─── APP ───
void main() => runApp(const XionChatApp());
class XionChatApp extends StatelessWidget {
  const XionChatApp({super.key});
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      navigatorKey: _navKey, // 0033: las notificaciones abren chat/llamada desde fuera
      title: 'Sãso Lite', debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        colorScheme: ColorScheme.dark(primary: _amber, secondary: _green, surface: _panel),
        scaffoldBackgroundColor: _bg,
        appBarTheme: const AppBarTheme(
          backgroundColor: _panel, elevation: 0,
          titleTextStyle: TextStyle(color: _amber, fontSize: 16,
            fontWeight: FontWeight.bold, letterSpacing: 3, fontFamily: 'monospace')),
      ),
      home: const HomeScreen());
  }
}

// ─── HOME SCREEN ───
class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key});
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}
class _HomeScreenState extends State<HomeScreen> with WidgetsBindingObserver {
  String myDID = '...';
  bool faroConnected = false;
  List<dynamic> contacts = [];
  String? _loadError;
  Map<String, String> _tunnelStatuses = {};
  Timer? _statusTimer;
  static const _svcChannel = MethodChannel(_kServiceChannel);

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _init();
    _statusTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (mounted) _updateTunnel();
    });
  }

  void _updateTunnel() {
    final updated = <String, String>{};
    for (final c in contacts) {
      final did = c['did'].toString();
      try { updated[did] = Xionia.tunnelStatus(did); } catch (_) { updated[did] = 'offline'; }
    }
    if (mounted) setState(() => _tunnelStatuses = updated);
  }
  // 0034-A · guía de batería: el estado lo dice el PowerManager nativo,
  // no el permiso. Un solo diálogo por apertura (sin bucles): eximir
  // ahora o ir a los ajustes de fábrica — en MIUI (Poco F1) el asesino
  // de fondo es MIUI y su Autostart no se abre por intent.
  bool _batteryDialogShown = false;
  Future<void> _scheduleBatteryGuidance() async {
    if (_batteryDialogShown) return;
    await Future.delayed(const Duration(seconds: 3));
    if (_batteryDialogShown) return;
    bool exempt = true;
    try {
      exempt = await _svcChannel.invokeMethod<bool>('batteryStatus') ?? true;
    } catch (_) {}
    if (exempt) return;
    final ctx = _navKey.currentContext;
    if (ctx == null) return;
    _batteryDialogShown = true;
    showDialog<void>(
      context: ctx,
      builder: (_) => AlertDialog(
        backgroundColor: _panel,
        title: const Text('Avisos con la pantalla apagada',
            style: TextStyle(color: _text)),
        content: const Text(
            'Para que los mensajes y audios te avisen con la app '
            'minimizada, sacá la app del optimizador de batería.\n\n'
            'Samsung (A21s y gama One UI): Batería → Límites de uso en '
            'segundo plano → desactivá "Poner apps no usadas en '
            'suspensión".\n\n'
            'Xiaomi / Poco (MIUI): además activá Autostart y poné '
            'Ahorro de batería → Sin restricciones.',
            style: TextStyle(color: _dim)),
        actions: [
          TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: const Text('Después', style: TextStyle(color: _dim))),
          TextButton(
              onPressed: () async {
                Navigator.of(ctx).pop();
                await openAppSettings();
              },
              child: const Text('Ajustes', style: TextStyle(color: _amber))),
          TextButton(
              onPressed: () {
                Navigator.of(ctx).pop();
                _svcChannel.invokeMethod('batteryExempt');
              },
              child: const Text('Eximir', style: TextStyle(color: _green))),
        ],
      ),
    );
  }

  Future<bool> _pedirConsentimientoFaro() async {
    await WidgetsBinding.instance.endOfFrame;
    if (!mounted) return false;
    final res = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dctx) => AlertDialog(
        backgroundColor: _panel,
        title: const Text('Red P2P y Faros semilla', style: TextStyle(color: _amber)),
        content: const SingleChildScrollView(
          child: Text(
            'Sãso Lite funciona sin cuentas ni servidores centrales. '
            'Para descubrir pares y perforar NAT/CGNAT necesita conectarse a un Faro de señalización amnésico (sin logs).\n\n'
            'Faros semilla incluidos:\n'
            '• 190.220.45.26:443 — Semilla Bunker (Corrientes)\n'
            '• 141.148.42.190:443 — Semilla Oracle Cloud\n\n'
            'También podés levantar tu propio Faro en cualquier Linux/VPS leyendo la documentación en:\n'
            'github.com/mamanga1/xionia-dist (docs/FAROS.md) · xionia.uk\n\n'
            '¿Autorizás conectar la app a la red ahora?',
            style: TextStyle(color: _text, height: 1.4),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(dctx).pop(false),
            child: const Text('Solo local (sin red)', style: TextStyle(color: _dim)),
          ),
          TextButton(
            onPressed: () => Navigator.of(dctx).pop(true),
            child: const Text('Aceptar y conectar', style: TextStyle(color: _green)),
          ),
        ],
      ),
    );
    return res ?? false;
  }

  Future<void> _init() async {
    Xionia.init();
    if (!Xionia.ready) { setState(() => _loadError = Xionia.loadError); return; }
    final dir = await getApplicationDocumentsDirectory();
    Xionia.setDataDir(dir.path);
    await _cargarAjustes();
    final consentFile = File('${dir.path}/.faro_consent');
    var consented = await consentFile.exists();
    if (!consented) {
      setState(() {
        myDID = Xionia.getMyDID();
        faroConnected = false;
        _loadContacts();
      });
      consented = await _pedirConsentimientoFaro();
      if (consented) {
        try { await consentFile.writeAsString('accepted\n'); } catch (_) {}
      }
    }
    if (consented) {
      if (Platform.isAndroid) {
        try {
          if (await Permission.notification.isDenied) await Permission.notification.request();
          if (await Permission.microphone.isDenied) await Permission.microphone.request();
          if (await Permission.ignoreBatteryOptimizations.isDenied) {
            await Permission.ignoreBatteryOptimizations.request();
          }
        } catch (_) {}
        _scheduleBatteryGuidance();
      }
      final sf = Xionia.getFaroAddr();
      final sa = sf.split(' (').first.trim();
      if (sa.isNotEmpty && sa != 'off') {
        await Future(() => Xionia.connectFaro(_normalizarFaro(sa)));
      }
      await _initNotifications();
      if (Platform.isAndroid) {
        _svcChannel.setMethodCallHandler((call) async {
          if (call.method == 'openNav') _handleNativeNav(call.arguments);
        });
        try { await _svcChannel.invokeMethod('startService'); } catch (_) {}
      }
      MessageBus.instance.start();
    }
    setState(() {
      myDID = Xionia.getMyDID();
      faroConnected = consented && !Xionia.getFaroAddr().contains('off');
      _loadContacts();
    });
    if (Platform.isAndroid) {
      try {
        final nav = await _svcChannel.invokeMethod('consumePendingNav');
        if (nav != null) _handleNativeNav(nav);
      } catch (_) {}
    }
  }

  void _handleNativeNav(dynamic args) {
    if (args is! Map) return;
    final type = (args['type'] ?? '').toString();
    final id = (args['id'] ?? '').toString();
    final name = (args['name'] ?? '').toString();
    if (type == 'chat' && id.isNotEmpty) {
      _unreadCounts[id] = 0;
      if (MessageBus.instance.activeChatDid == id) return;
      _navKey.currentState?.push(MaterialPageRoute(
          builder: (_) => ChatScreen(did: id, alias: name.isNotEmpty ? name : id)));
    } else if (type == 'group' && id.isNotEmpty) {
      _unreadCounts['group:$id'] = 0;
      _navKey.currentState?.push(MaterialPageRoute(
          builder: (_) => GroupChatScreen(alias: id, name: name.isNotEmpty ? name : id)));
    }
  }
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && Xionia.ready) {
      MessageBus.instance.isForeground = true;
      MessageBus.instance._suppressNotifs = true;
      Xionia.wake();
      MessageBus.instance.reconnectAndPoll();
      Future.delayed(const Duration(seconds: 2), () {
        if (mounted) setState(() => faroConnected = !Xionia.getFaroAddr().contains('off'));
      });
    } else if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.inactive) {
      // 0035: en varios equipos (One UI/MIUI) apagar la pantalla manda
      // inactive y no paused — las notificaciones quedaban suprimidas
      // con la pantalla negra. Si el inactive fue un overlay pasajero
      // (permiso, bandeja), el resumed de vuelta lo reactiva.
      MessageBus.instance.isForeground = false;
    }
  }
  void _loadContacts() {
    final cs = Xionia.getContacts();
    setState(() => contacts = cs);
  }

  /// 0038 · MODO QUIETO: invierte, persiste y avisa qué quedó activado.
  void _toggleModoQuieto() {
    setState(() => _modoQuieto = !_modoQuieto);
    _guardarAjustes();
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
        content: Text(_modoQuieto
            ? 'modo quieto: mensajes sin sonido'
            : 'modo quieto desactivado — los mensajes vuelven a sonar'),
        duration: const Duration(seconds: 2)));
  }


  Future<void> _setAvatar(String did) async {
    try {
      final xfile = await ImagePicker().pickImage(
          source: ImageSource.gallery, maxWidth: 512, imageQuality: 85);
      if (xfile == null) return;
      final dir = await getApplicationDocumentsDirectory();
      await File(xfile.path).copy('${dir.path}/avatar_$did.jpg');
      _loadContacts();
    } catch (_) {}
  }

  void _contactMenu(String did, String alias) {
    showModalBottomSheet(context: context, backgroundColor: _panel,
      builder: (_) => SafeArea(child: Column(mainAxisSize: MainAxisSize.min, children: [
        ListTile(leading: const Icon(Icons.edit, color: _green),
          title: const Text('Poner Alias', style: TextStyle(color: _text)),
          onTap: () { Navigator.pop(context); _setAliasDialog(did, alias); }),
        ListTile(leading: const Icon(Icons.photo_camera_back, color: _green),
          title: const Text('Cambiar Foto', style: TextStyle(color: _text)),
          onTap: () { Navigator.pop(context); _setAvatar(did); }),
        ListTile(leading: const Icon(Icons.person_remove, color: Color(0xFFE05D44)),
          title: const Text('Eliminar contacto',
              style: TextStyle(color: Color(0xFFE05D44))),
          onTap: () { Navigator.pop(context); _confirmDeleteContact(did, alias); }),
        ListTile(leading: const Icon(Icons.close, color: _dim),
          title: const Text('Cancelar', style: TextStyle(color: _text)),
          onTap: () => Navigator.pop(context)),
      ])));
  }

  // 0019 · zappa 2.0 — la baja individual que el campo pidió: borrar UN
  // contacto desde el menú, sin reset total.
  void _confirmDeleteContact(String did, String alias) {
    final display = alias.isNotEmpty ? alias : did;
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      title: const Text('Eliminar contacto', style: TextStyle(color: Color(0xFFE05D44), fontSize: 14)),
      content: Text(
          '¿Eliminar a $display?\n\n'
          'Baja de la red, del alias, de los grupos y borra su historial local.\n'
          'El resto de tus contactos y tu identidad quedan intactos —\n'
          'no hace falta ningún reset.',
          style: const TextStyle(color: _text, fontSize: 12), textAlign: TextAlign.start),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cancelar', style: TextStyle(color: _dim))),
        TextButton(onPressed: () async {
          Navigator.pop(context);
          final r = Xionia.removeContact(did);
          await _purgeContactFiles(did);
          if (!mounted) return;
          _loadContacts();
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(
              content: Text(r.startsWith('OK') ? 'Contacto eliminado' : r),
              duration: const Duration(seconds: 2)));
        }, child: const Text('Eliminar', style: TextStyle(color: Color(0xFFE05D44)))),
      ]));
  }

  // La parte de la baja que vive en la PIEL: historial de chat y avatar
  // son archivos del lado app (el kernel no los conoce).
  Future<void> _purgeContactFiles(String did) async {
    _unreadCounts.remove(did);
    try {
      final dir = await getApplicationDocumentsDirectory();
      final safe = did.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');
      final hist = File('${dir.path}/chat_$safe.json');
      if (await hist.exists()) await hist.delete();
      final avatar = File('${dir.path}/avatar_$did.jpg');
      if (await avatar.exists()) await avatar.delete();
    } catch (_) {}
  }

  void _connect() {
    showDialog(context: context, builder: (_) {
      // 0020/B3 · zappa 2.0: el diálogo de la nubecita abre mostrando LA
      // VERDAD del nodo (lo grabado en faros.json) y con el PUERTO a la
      // vista y editable. Nada de IP fantasma con el 3478 muerto: si el
      // teléfono viene de la 1.6 con un faros.json viejo, o escribís el
      // puerto muerto a mano, la piel lo reescribe al 443 vivo enfrente
      // de tus ojos.
      final guardado = Xionia.getFaroAddr().split(' (').first.trim();
      final base = _normalizarFaro(
          guardado.isNotEmpty && guardado != 'off' ? guardado : _kSeedFaro);
      final m = RegExp(r'^(.+):(\d+)$').firstMatch(base);
      final ipCtrl = TextEditingController(text: m?.group(1) ?? '');
      final puertoCtrl = TextEditingController(text: m?.group(2) ?? '443');
      bool connecting = false;
      bool corregido3478 = false;
      return StatefulBuilder(builder: (context, setD) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
        title: const Text('Conectar al Faro', style: TextStyle(color: _amber, fontSize: 14)),
        content: SizedBox(width: double.maxFinite, child: Column(mainAxisSize: MainAxisSize.min, children: [
          TextField(controller: ipCtrl, enabled: !connecting,
            keyboardType: TextInputType.url,
            style: const TextStyle(color: _text),
            decoration: InputDecoration(labelText: 'IP DEL FARO',
              labelStyle: const TextStyle(color: _dim, fontSize: 11),
              enabledBorder: const UnderlineInputBorder(borderSide: BorderSide(color: _line)),
              focusedBorder: const UnderlineInputBorder(borderSide: BorderSide(color: _amber)))),
          TextField(controller: puertoCtrl, enabled: !connecting,
            keyboardType: TextInputType.number,
            style: const TextStyle(color: _text),
            onChanged: (v) {
              // La guardia anti-3478, a la vista: escribir el puerto
              // muerto lo reescribe al vivo en el mismo instante.
              if (v.trim() == '3478') {
                puertoCtrl.value = const TextEditingValue(
                    text: '443', selection: TextSelection.collapsed(offset: 3));
                setD(() => corregido3478 = true);
              }
            },
            decoration: InputDecoration(labelText: 'PUERTO',
              labelStyle: const TextStyle(color: _dim, fontSize: 11),
              enabledBorder: const UnderlineInputBorder(borderSide: BorderSide(color: _line)),
              focusedBorder: const UnderlineInputBorder(borderSide: BorderSide(color: _amber)))),
          const SizedBox(height: 10),
          if (corregido3478)
            const Text('El 3478 murió (lo bloqueó el ISP): Sãso Lite te pasa al 443.',
                style: TextStyle(color: _copper, fontSize: 10)),
          const SizedBox(height: 6),
          const Text('Puerto vacío → 443 · el 3478 ya no existe',
              style: TextStyle(color: _dim, fontSize: 9)),
        ])),
        actions: [
          TextButton(onPressed: connecting ? null : () => Navigator.pop(context),
            child: const Text('Cancelar', style: TextStyle(color: _dim))),
          TextButton(onPressed: connecting ? null : () async {
            final ip = ipCtrl.text.trim();
            if (ip.isEmpty) return;
            setD(() => connecting = true);
            var puerto = puertoCtrl.text.trim();
            // Doble guardia al conectar: vacío, muerto o raro → 443.
            if (puerto.isEmpty || puerto == '3478' ||
                !RegExp(r'^\d+$').hasMatch(puerto)) puerto = '443';
            final addr = '$ip:$puerto';
            await Future(() => Xionia.connectFaro(addr));
            _lastFaroAddr = addr;
            if (context.mounted) Navigator.pop(context);
            if (mounted) setState(() => faroConnected = !Xionia.getFaroAddr().contains('off'));
          }, child: connecting
            ? const SizedBox(width: 16, height: 16,
                child: CircularProgressIndicator(strokeWidth: 2, color: _green))
            : const Text('Conectar', style: TextStyle(color: _green))),
        ]));
    });
  }

  void _showMyIdentity() {
    final packet = Xionia.exportACL();
    final id = Xionia.getMyIdentity();
    // 0022: la línea de 4 claves solo si hay PQ — y la huella para
    // comparar de oído con el par.
    final pq = Xionia.getMyPQ();
    final pqOk = pq['pq'] == true;
    final huella = pqOk ? pq['fingerprint'].toString() : '';
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 60), backgroundColor: _panel,
      title: const Text('Mi Identidad', style: TextStyle(color: _amber, fontSize: 14)),
      content: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, children: [
        // 0044 · el QR se fue de toda la app: la identidad es la clave
        // pasable a mano — Copiar y pegar, el único flujo que funcionó.
        const SizedBox(height: 4),
        const Text('Pasá tu clave con Copiar — quien la pegue en\nAgregar Contacto te tiene.',
            style: const TextStyle(color: _dim, fontSize: 11), textAlign: TextAlign.center),
        const SizedBox(height: 14),
        // ── 0022 · LA HUELLA PQ ──
        Container(width: double.infinity, padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            border: Border.all(color: pqOk ? const Color(0xFF3D5226) : _line),
            borderRadius: BorderRadius.circular(6),
            color: pqOk ? _green.withOpacity(.05) : null),
          child: Column(children: [
            Text('HUELLA PQ (16 CHARS)', style: TextStyle(
                color: pqOk ? _green : _dim, fontSize: 9, letterSpacing: 2)),
            const SizedBox(height: 6),
            Text(huella.isEmpty ? '— legado: sin ML-KEM —' : huella,
                style: TextStyle(
                    color: pqOk ? _text : _dim, fontSize: huella.isEmpty ? 12 : 20,
                    fontFamily: 'monospace', letterSpacing: 2),
                textAlign: TextAlign.center),
            const SizedBox(height: 6),
            Text(pqOk
                ? 'Tu sesión con pares PQ viaja IKpsk2 híbrido (X25519 + ML-KEM-768)'
                : 'reconectá el faro para migrar node.key a v2',
                style: const TextStyle(color: _dim, fontSize: 9),
                textAlign: TextAlign.center),
          ])),
        const SizedBox(height: 12),
        SelectableText(id, style: const TextStyle(color: _text, fontFamily: 'monospace', fontSize: 10)),
      ])),
      actions: [
        TextButton(onPressed: () {
          Clipboard.setData(ClipboardData(
              text: huella.isEmpty ? packet : 'HUELLA PQ: $huella\n$packet'));
          ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
            content: Text('Copiado al portapapeles'), duration: Duration(seconds: 1)));
        }, child: const Text('Copiar', style: TextStyle(color: _green))),
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cerrar', style: TextStyle(color: _dim))),
      ]));
  }

  void _shareACL() {
    final packet = Xionia.exportACL();
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      title: const Text('Compartir Red', style: TextStyle(color: _amber, fontSize: 14)),
      content: SingleChildScrollView(child: SelectableText(packet,
          style: const TextStyle(color: _text, fontFamily: 'monospace', fontSize: 13))),
      actions: [
        TextButton(onPressed: () {
          Clipboard.setData(ClipboardData(text: packet));
          Navigator.pop(context);
        }, child: const Text('Copiar', style: TextStyle(color: _green))),
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cerrar', style: TextStyle(color: _dim))),
      ]));
  }

  void _addContact() {
    showDialog(context: context, builder: (_) {
      final ctrl = TextEditingController();
      return AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
        title: const Text('Agregar Contacto', style: TextStyle(color: _amber, fontSize: 14)),
        content: SizedBox(width: double.maxFinite, child: TextField(
          controller: ctrl, maxLines: null, minLines: 3,
          keyboardType: TextInputType.multiline,
          style: const TextStyle(color: _text, fontSize: 13),
          decoration: const InputDecoration(hintText: 'acl import did:maia:... pubEd pubX',
            hintStyle: TextStyle(color: _dim, fontSize: 12),
            border: OutlineInputBorder(borderSide: BorderSide(color: _line))))),
        actions: [
          TextButton(onPressed: () => Navigator.pop(context),
            child: const Text('Cancelar', style: TextStyle(color: _dim))),
          TextButton(onPressed: () {
            Xionia.importACL(ctrl.text);
            Xionia.reloadACL();
            _loadContacts();
            Navigator.pop(context);
          }, child: const Text('Agregar', style: TextStyle(color: _green))),
        ]);
    });
  }

  void _setAliasDialog(String did, String currentAlias) {
    final ctrl = TextEditingController(text: currentAlias);
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      title: const Text('Poner Alias', style: TextStyle(color: _amber, fontSize: 14)),
      content: TextField(controller: ctrl, style: const TextStyle(color: _text),
        decoration: const InputDecoration(hintText: 'Nombre del contacto',
          hintStyle: TextStyle(color: _dim),
          enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: _line)),
          focusedBorder: UnderlineInputBorder(borderSide: BorderSide(color: _amber)))),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cancelar', style: TextStyle(color: _dim))),
        TextButton(onPressed: () {
          if (ctrl.text.trim().isNotEmpty) Xionia.setAlias(did, ctrl.text.trim());
          else Xionia.removeAlias(did);
          Xionia.reloadACL();
          _loadContacts();
          Navigator.pop(context);
        }, child: const Text('Guardar', style: TextStyle(color: _green))),
      ]));
  }

  void _showResetMenu() {
    showModalBottomSheet(context: context, backgroundColor: _panel,
      builder: (_) => SafeArea(child: Column(mainAxisSize: MainAxisSize.min, children: [
        ListTile(leading: const Icon(Icons.delete_forever, color: Color(0xFFE05D44)),
          title: const Text('RESET TOTAL (borra todo)', style: TextStyle(color: Color(0xFFE05D44))),
          onTap: () async {
            Navigator.pop(context);
            MessageBus.instance.stop();
            Xionia.reset();
            await Future.delayed(const Duration(milliseconds: 500));
            MessageBus.instance.start();
            if (mounted) setState(() {
              myDID = Xionia.getMyDID(); contacts = []; faroConnected = false; _lastFaroAddr = '';
            });
          }),
        ListTile(leading: const Icon(Icons.close, color: _dim),
          title: const Text('Cancelar', style: TextStyle(color: _text)),
          onTap: () => Navigator.pop(context)),
      ])));
  }

  void _showAbout() {
    showDialog(context: context, builder: (_) => Dialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      child: Container(padding: const EdgeInsets.all(24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const Text('⚔ SÃSO LITE', style: TextStyle(fontSize: 28, letterSpacing: 6,
              color: _amber, fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          const Text('Comunicación privada\nsin intermediarios',
              style: TextStyle(color: _green, fontSize: 11, letterSpacing: 2),
              textAlign: TextAlign.center),
          const SizedBox(height: 24), Container(height: 1, color: _line),
          const SizedBox(height: 16),
          _aRow('Motor', 'XionIA Kernel'), _aRow('Cifrado', 'ChaCha20-Poly1305'),
          _aRow('Intercambio', 'Noise IK · X25519 + ML-KEM-768'),
          _aRow('Postcuántico', 'IKpsk2 híbrido · Huella 16 chars'),
          _aRow('Audio', 'PTT táctico · Opus 12 kbps'),
          _aRow('Identidad', 'Ed25519 · DID'),
          _aRow('Túnel', 'ICE · Direct P2P'), _aRow('Faro', 'Tuyo · Amnésico'),
          _aRow('Versión', _appVersion),
          const SizedBox(height: 16), Container(height: 1, color: _line),
          const SizedBox(height: 12),
          _aRow('Web', 'xionia.uk'),
          _aRow('Kernel', 'github.com/mamanga1/xionia-kernel'),
          _aRow('Binarios', 'github.com/mamanga1/xionia-xtp'),
          _aRow('Licencia', 'GNU AGPL-3.0-only'),
          const SizedBox(height: 4), Container(height: 1, color: _line),
          const SizedBox(height: 16),
          const Text('Sin servidores centrales.\nSin metadatos.\nSin números de teléfono.\nSin registro.',
              style: TextStyle(color: _dim, fontSize: 10), textAlign: TextAlign.center),
          const SizedBox(height: 24),
          const Text('Powered by ', style: TextStyle(color: _copper, fontSize: 9, letterSpacing: 2)),
          const Text('XIONIA', style: TextStyle(color: _amber, fontSize: 11,
              letterSpacing: 2, fontWeight: FontWeight.bold)),
          const SizedBox(height: 16),
          const Text('"La soberanía no se pide. Se compila."',
              style: TextStyle(color: _copper, fontSize: 9, fontStyle: FontStyle.italic)),
          const SizedBox(height: 16),
          const Text('Hecho con orgullo desde Corrientes, Argentina 🧉',
              style: TextStyle(color: _dim, fontSize: 8)),
          const SizedBox(height: 6),
          const Text('Kernel y diseño: Fernando Martin Lopez · XionIA',
              style: TextStyle(color: _dim, fontSize: 8)),
          const SizedBox(height: 16),
          TextButton(onPressed: () => Navigator.pop(context),
            child: const Text('Cerrar', style: TextStyle(color: _green))),
        ]))));
  }
  Widget _aRow(String label, String value) => Padding(
    padding: const EdgeInsets.symmetric(vertical: 4),
    child: Row(mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
      Text(label, style: const TextStyle(color: _dim, fontSize: 10)),
      Text(value, style: const TextStyle(color: _text, fontSize: 10))]));

  void _openChat(String did, String display) {
    _unreadCounts.remove(did);
    Navigator.push(context, MaterialPageRoute(
        builder: (_) => ChatScreen(did: did, alias: display)));
  }

  @override
  void dispose() {
    _statusTimer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    MessageBus.instance.stop();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_loadError != null) {
      return Scaffold(backgroundColor: _bg, body: Center(child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          const Icon(Icons.error_outline, color: Color(0xFFE05D44), size: 48),
          const SizedBox(height: 16),
          const Text('No se pudo iniciar el motor XionIA',
              style: TextStyle(color: _text, fontSize: 14)),
          const SizedBox(height: 8),
          Text(_loadError!, style: const TextStyle(color: _dim, fontSize: 12),
              textAlign: TextAlign.center),
        ]))));
    }
    return Scaffold(
      backgroundColor: _bg,
      body: Column(children: [
        // ─── HEADER ───
        Container(height: 60 + MediaQuery.of(context).padding.top, padding: EdgeInsets.fromLTRB(16, MediaQuery.of(context).padding.top, 16, 0),
          decoration: const BoxDecoration(
            gradient: LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter,
              colors: [Color(0xFF1D2314), Color(0xFF15190D)]),
            border: Border(bottom: BorderSide(color: _line))),
          child: Row(children: [
            const Text('SÃSO LITE', style: TextStyle(color: _amber, fontSize: 16,
                fontWeight: FontWeight.bold, letterSpacing: 3,
                shadows: [Shadow(color: Color(0x50E8A33D), blurRadius: 12)])),
            const SizedBox(width: 6),
            Text(_appVersion, style: const TextStyle(color: _copper, fontSize: 9)),
            const Spacer(),
            // 0044 · grupos un punto más grandes y la nubecita como
            // IconButton de área completa: era un GestureDetector de
            // 20px y el dedo luchaba para reconectar (S-07).
            IconButton(
              icon: const Icon(Icons.group, color: _dim, size: 24),
              onPressed: () => Navigator.push(context, MaterialPageRoute(
                  builder: (_) => const GroupsScreen()))),
            IconButton(
              tooltip: 'Reconectar al faro',
              icon: Icon(faroConnected ? Icons.cloud_done : Icons.cloud_off,
                  color: faroConnected ? _green : const Color(0xFFE05D44), size: 26),
              onPressed: _connect),
            const SizedBox(width: 4),
            PopupMenuButton<String>(color: _panel,
              icon: const Icon(Icons.more_vert, color: _dim, size: 20),
              onSelected: (v) {
                if (v == 'identity') _showMyIdentity();
                if (v == 'share') _shareACL();
                if (v == 'about') _showAbout();
                if (v == 'quieto') _toggleModoQuieto();
                if (v == 'reset') _showResetMenu();
              },
              itemBuilder: (_) => [
                const PopupMenuItem(value: 'identity', child: Row(children: [
                  Icon(Icons.key, color: _green, size: 18), SizedBox(width: 10),
                  Text('Mi Identidad', style: TextStyle(color: _text, fontSize: 13))])),
                const PopupMenuItem(value: 'share', child: Row(children: [
                  Icon(Icons.share, color: _dim, size: 18), SizedBox(width: 10),
                  Text('Compartir Red', style: TextStyle(color: _text, fontSize: 13))])),
                const PopupMenuItem(value: 'about', child: Row(children: [
                  Icon(Icons.info_outline, color: _dim, size: 18), SizedBox(width: 10),
                  Text('Acerca de / Ayuda', style: TextStyle(color: _text, fontSize: 13))])),
                // 0038 · el switch del silencio: mensajes mudos, llamadas
                // intactas. El check refleja el estado persistido.
                CheckedPopupMenuItem(
                  value: 'quieto',
                  checked: _modoQuieto,
                  child: Row(children: [
                    const Icon(Icons.notifications_off, color: _copper, size: 18),
                    const SizedBox(width: 10),
                    Text('Modo quieto',
                        style: const TextStyle(color: _text, fontSize: 13)),
                  ]),
                ),
                const PopupMenuDivider(),
                const PopupMenuItem(value: 'reset', child: Row(children: [
                  Icon(Icons.delete_forever, color: Color(0xFFE05D44), size: 18), SizedBox(width: 10),
                  Text('RESET', style: TextStyle(color: Color(0xFFE05D44), fontSize: 13))])),
              ]),
          ])),
        // ─── RED ───
        _networkBar(faroConnected, contacts.length),
        // ─── CONTACTOS ───
        Expanded(child: contacts.isEmpty
          ? Center(child: Column(mainAxisSize: MainAxisSize.min, children: [
              const Text('Sin contactos', style: TextStyle(color: _dim, fontSize: 14)),
              const SizedBox(height: 8),
              const Text('Agregá uno con el + y pegá su clave',
                  style: TextStyle(color: _dim, fontSize: 12)),
            ]))
          : ListView.builder(itemCount: contacts.length,
              itemBuilder: (_, i) {
                final c = contacts[i];
                final did = c['did'].toString();
                final alias = (c['alias'] ?? '').toString();
                final display = alias.isNotEmpty ? alias : did;
                final unread = _unreadCounts[did] ?? 0;
                final tunnel = _tunnelStatuses[did] ?? 'offline';
                final isDirect = tunnel == 'direct';
                final pqOk = c['pq'] == true; // 0022: par con ML-KEM → híbrido
                return InkWell(onTap: () => _openChat(did, display),
                  onLongPress: () => _contactMenu(did, alias),
                  child: Container(padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
                    decoration: BoxDecoration(
                      border: Border(bottom: BorderSide(color: _line.withOpacity(.5)))),
                    child: Row(children: [
                      avatarFor(did, display, radius: 26),
                      const SizedBox(width: 14),
                      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Row(children: [
                          Text(display, style: TextStyle(color: _text, fontSize: 15,
                              fontWeight: unread > 0 ? FontWeight.bold : FontWeight.normal)),
                          const SizedBox(width: 5),
                          // 0022 · PQ: el escudo solo si el par tiene ML-KEM
                          if (pqOk)
                            const Tooltip(message: 'PQ activa con este par (IKpsk2 híbrido)',
                              child: Icon(Icons.shield, size: 13, color: _green)),
                          const SizedBox(width: 5),
                          const Icon(Icons.check_circle, size: 12, color: _green),
                        ]),
                        const SizedBox(height: 3),
                        Text(did.length > 22 ? '${did.substring(0, 11)}…${did.substring(did.length - 6)}' : did,
                            style: const TextStyle(color: _dim, fontSize: 10),
                            overflow: TextOverflow.ellipsis),
                      ])),
                      _tunnelChip(isDirect: isDirect, isDim: tunnel == 'offline'),
                      if (unread > 0) ...[
                        const SizedBox(width: 10),
                        Container(padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
                          decoration: BoxDecoration(color: _green, borderRadius: BorderRadius.circular(10)),
                          child: Text(unread > 99 ? '99+' : '$unread',
                              style: const TextStyle(color: Colors.black, fontSize: 11,
                                  fontWeight: FontWeight.bold))),
                      ],
                    ])));
              })),
        // ─── STATUS ───
        _statusBar(),
      ]),
      // 0044 · un solo FAB: el hombrecito verde de agregar a mano —
      // el chico de escanear se fue con el QR (S-04).
      floatingActionButton: Padding(padding: const EdgeInsets.only(bottom: 28),
        child: FloatingActionButton(heroTag: 'add', backgroundColor: _green,
          onPressed: _addContact,
          child: const Icon(Icons.person_add, color: _bg, size: 26))),
    );
  }
}

// ─── GROUPS ───
class GroupsScreen extends StatefulWidget {
  const GroupsScreen({super.key});
  @override
  State<GroupsScreen> createState() => _GroupsScreenState();
}
class _GroupsScreenState extends State<GroupsScreen> {
  List<dynamic> _groups = [];
  @override
  void initState() { super.initState(); _reload(); }
  void _reload() { setState(() => _groups = Xionia.listGroups()); }

  /// 0044 · el QR de grupo se fue con la cámara: queda el choclo
  /// 'xion-group:...' copiable — el MISMO formato que el parser del
  /// kernel ya entiende (joinGroupByQR). Quien lo recibe lo pega en
  /// Agregar Contacto y entra al grupo.
  void _compartirGrupo(String alias, String name) {
    final myACL = Xionia.exportACL();
    final choclo = 'xion-group:$alias:$name:$myACL';
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      title: Text('Compartir Grupo: $name', style: const TextStyle(color: _amber, fontSize: 14)),
      content: SizedBox(width: double.maxFinite, child: Column(mainAxisSize: MainAxisSize.min, children: [
        const Text('Pasá esta clave de grupo — quien la pegue en\nAgregar Contacto entra solo.',
            style: TextStyle(color: _dim, fontSize: 11)),
        const SizedBox(height: 12),
        SelectableText(choclo,
            style: const TextStyle(color: _text, fontFamily: 'monospace', fontSize: 11)),
      ])),
      actions: [
        TextButton(onPressed: () {
          Clipboard.setData(ClipboardData(text: choclo));
          Navigator.pop(context);
        }, child: const Text('Copiar', style: TextStyle(color: _green))),
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cerrar', style: TextStyle(color: _dim))),
      ]));
  }

  void _createGroup() {
    final aliasCtrl = TextEditingController();
    final nameCtrl = TextEditingController();
    showDialog(context: context, builder: (_) => AlertDialog(insetPadding: const EdgeInsets.symmetric(horizontal: 24, vertical: 100), backgroundColor: _panel,
      title: const Text('Nuevo Grupo', style: TextStyle(color: _amber, fontSize: 14)),
      content: Column(mainAxisSize: MainAxisSize.min, children: [
        TextField(controller: aliasCtrl, style: const TextStyle(color: _text),
          decoration: const InputDecoration(labelText: 'Alias (sin espacios)',
            labelStyle: TextStyle(color: _dim, fontSize: 11),
            enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: _line)),
            focusedBorder: UnderlineInputBorder(borderSide: BorderSide(color: _amber)))),
        const SizedBox(height: 10),
        TextField(controller: nameCtrl, style: const TextStyle(color: _text),
          decoration: const InputDecoration(labelText: 'Nombre visible',
            labelStyle: TextStyle(color: _dim, fontSize: 11),
            enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: _line)),
            focusedBorder: UnderlineInputBorder(borderSide: BorderSide(color: _amber)))),
      ]),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context),
          child: const Text('Cancelar', style: TextStyle(color: _dim))),
        TextButton(onPressed: () {
          final alias = aliasCtrl.text.trim();
          final name = nameCtrl.text.trim();
          if (alias.isEmpty) return;
          Xionia.createGroup(alias, name.isEmpty ? alias : name);
          Navigator.pop(context);
          _reload();
        }, child: const Text('Crear', style: TextStyle(color: _green))),
      ]));
  }

  void _menuGrupo(String alias, String name, bool isAdmin) {
    showDialog(context: context, builder: (_) => AlertDialog(backgroundColor: _panel,
      title: Text(name.isNotEmpty ? name : alias,
          style: const TextStyle(color: _amber, fontSize: 14)),
      content: Text(isAdmin
          ? '¿Eliminar este grupo? Se borrará de tu teléfono y se notificará a los miembros.'
          : '¿Salir de este grupo? Se borrará de tu lista y se notificará al administrador.',
          style: const TextStyle(color: _dim, fontSize: 12)),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context),
            child: const Text('Cancelar', style: TextStyle(color: _dim))),
        TextButton(onPressed: () {
          Xionia.groupDelete(alias);
          Navigator.pop(context);
          _reload();
        }, child: Text(isAdmin ? 'Eliminar' : 'Salir',
            style: const TextStyle(color: Color(0xFFE05D44)))),
      ]));
  }

  void _addMember(String alias) {
    final contacts = Xionia.getContacts();
    if (contacts.isEmpty) return;
    showModalBottomSheet(context: context, backgroundColor: _panel,
      builder: (_) => SafeArea(child: ListView(children: [
        const Padding(padding: EdgeInsets.all(16),
          child: Text('Elegí a quién sumar', style: TextStyle(color: _text))),
        ...contacts.map<Widget>((c) {
          final did = (c['did'] ?? '').toString();
          final name = (c['alias'] ?? '').toString();
          final display = name.isNotEmpty ? name : did;
          return ListTile(leading: avatarFor(did, display, radius: 22),
            title: Text(display, style: const TextStyle(color: _text)),
            onTap: () {
              Xionia.groupAddMember(alias, did);
              Navigator.pop(context);
              _reload();
            });
        }),
      ])));
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(backgroundColor: _bg,
      appBar: AppBar(backgroundColor: _panel,
        title: const Text('Grupos', style: TextStyle(color: _amber, fontSize: 14))),
      body: _groups.isEmpty
        ? const Center(child: Text('Sin grupos. Creá uno con el +',
            style: TextStyle(color: _dim, fontSize: 13)))
        : ListView.builder(itemCount: _groups.length,
            itemBuilder: (_, i) {
              final g = _groups[i] as Map<String, dynamic>;
              final alias = g['alias'].toString();
              final name = g['name'].toString();
              final members = (g['members'] as List?)?.length ?? 0;
              final isAdmin = (g['admin'] ?? '') == Xionia.getMyDID();
              return ListTile(
                leading: CircleAvatar(backgroundColor: _panel2,
                  child: Text(name.isNotEmpty ? name[0].toUpperCase() : '#',
                      style: const TextStyle(color: _green, fontSize: 14))),
                title: Text(name.isNotEmpty ? name : alias,
                    style: const TextStyle(color: _text, fontSize: 14)),
                subtitle: Text('$members miembro${members != 1 ? 's' : ''}${isAdmin ? ' · admin' : ''}',
                    style: const TextStyle(color: _dim, fontSize: 11)),
                trailing: Row(mainAxisSize: MainAxisSize.min, children: [
                  IconButton(tooltip: 'Compartir grupo (clave copiable)',
                    icon: const Icon(Icons.share, color: _copper, size: 22),
                    onPressed: () => _compartirGrupo(alias, name)),
                  if (isAdmin)
                    IconButton(icon: const Icon(Icons.person_add, color: _green, size: 20),
                      onPressed: () => _addMember(alias)),
                ]),
                  onLongPress: () => _menuGrupo(alias, name, isAdmin),
                onTap: () => Navigator.push(context, MaterialPageRoute(
                    builder: (_) => GroupChatScreen(alias: alias, name: name))));
            }),
      floatingActionButton: FloatingActionButton(backgroundColor: _green,
        onPressed: _createGroup,
        child: const Icon(Icons.add, color: _bg)));
  }
}

// ─── GROUP CHAT ───
class GroupChatScreen extends StatefulWidget {
  final String alias; final String name;
  const GroupChatScreen({super.key, required this.alias, required this.name});
  @override
  State<GroupChatScreen> createState() => _GroupChatScreenState();
}
class _GroupChatScreenState extends State<GroupChatScreen> {
  final _ctrl = TextEditingController();
  final _msgs = <String>[];
  final _scrollCtrl = ScrollController();
  StreamSubscription<String>? _sub;
  @override
  void initState() {
    super.initState();
    _sub = MessageBus.instance.stream.listen((m) {
      if (m.contains('[GRUPO:${widget.alias}]')) {
        setState(() => _msgs.add(m));
        _scrollToEnd();
      }
    });
  }
  void _scrollToEnd() {
    Future.delayed(const Duration(milliseconds: 100), () {
      if (_scrollCtrl.hasClients) {
        _scrollCtrl.animateTo(_scrollCtrl.position.maxScrollExtent,
            duration: const Duration(milliseconds: 200), curve: Curves.easeOut);
      }
    });
  }
  void _send() {
    if (_ctrl.text.isEmpty) return;
    final text = _ctrl.text;
    Xionia.groupSend(widget.alias, text);
    setState(() => _msgs.add('Tú: $text'));
    _ctrl.clear();
    _scrollToEnd();
  }
  @override
  void dispose() { _sub?.cancel(); _scrollCtrl.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) {
    final title = widget.name.isNotEmpty ? widget.name : widget.alias;
    return Scaffold(backgroundColor: _bg,
      appBar: AppBar(backgroundColor: _panel,
        title: Text(title, style: const TextStyle(color: _amber, fontSize: 14))),
      body: Column(children: [
        Expanded(child: ListView.builder(controller: _scrollCtrl,
          itemCount: _msgs.length,
          itemBuilder: (_, i) {
            final isMe = _msgs[i].startsWith('Tú:');
            final text = _msgs[i]
                .replaceFirst(RegExp(r'^\[GRUPO:[^\]]+\]\s*'), '')
                .replaceFirst(RegExp(r'^[^:]+:\s*'), '');
            return Align(alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
              child: Container(
                margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
                padding: const EdgeInsets.all(14),
                constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.75),
                decoration: BoxDecoration(
                  color: isMe ? const Color(0xFF005C4B).withOpacity(.25) : _panel2,
                  border: Border.all(color: isMe ? const Color(0xFF3D5226) : _line),
                  borderRadius: BorderRadius.circular(8)),
                child: Text(text, style: const TextStyle(color: _text, fontSize: 14))));
          })),
        Container(color: _panel, padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
          child: Row(children: [
            Expanded(child: TextField(controller: _ctrl,
              style: const TextStyle(color: _text, fontSize: 14),
              decoration: const InputDecoration(hintText: 'Mensaje al grupo…',
                hintStyle: TextStyle(color: _dim, fontSize: 12),
                border: InputBorder.none,
                contentPadding: EdgeInsets.symmetric(horizontal: 14)),
              onSubmitted: (_) => _send())),
            const SizedBox(width: 6),
            Container(width: 48, height: 48,
              decoration: BoxDecoration(
                border: Border.all(color: const Color(0xFF3D5226)),
                borderRadius: BorderRadius.circular(4)),
              child: IconButton(icon: const Icon(Icons.send, color: _green, size: 20),
                onPressed: _send)),
          ])),
      ]));
  }
}

// ─── CHAT (1:1) ───
class ChatScreen extends StatefulWidget {
  final String did; final String alias;
  const ChatScreen({super.key, required this.did, required this.alias});
  @override
  State<ChatScreen> createState() => _ChatScreenState();
}
class _ChatScreenState extends State<ChatScreen> {
  final _ctrl = TextEditingController();
  final _msgs = <String>[];
  final _scrollCtrl = ScrollController();
  static const _audioChannel = MethodChannel(_kAudioChannel); // 0032
  StreamSubscription<String>? _sub;
  bool _recording = false;
  // 0032 · nota de voz · 0036: walkie-toki y flecha de envío
  bool _vozGrabando = false;
  int _vozSecs = 0;
  Timer? _vozTimer;
  // 0044 · PTT puro (ex-walkie): hold = hablar, soltar = enviar,
  // arrastre a la izquierda = descartar. El modo nota (tap, preview,
  // flecha) se fue: una sola función, nada que descubrir (S-09).
  bool _pttDescartar = false;
  String _tunnel = 'offline';
  Timer? _tunnelTimer;
  // 0039 · REENGANCHE DIRECT: el kernel se autocura (Redial, ICE_INFO),
  // pero si el chat está abierto y el testigo dice RELAY/OFFLINE con la
  // red sana, la piel le da el puntapié (Wake: punch + faro + redial).
  // Cooldown de 5 min: ni ametralladora de announces ni faro ahogado.
  DateTime? _ultimoWakeDirecto;
  static const _wakeDirectoCooldown = Duration(minutes: 5);

  String get _historyFileName {
    final safe = widget.did.replaceAll(RegExp(r'[^A-Za-z0-9]'), '_');
    return 'chat_$safe.json';
  }
  Future<File> _historyFile() async {
    final dir = await getApplicationDocumentsDirectory();
    return File('${dir.path}/$_historyFileName');
  }

  @override
  void initState() {
    super.initState();
    MessageBus.instance.activeChatDid = widget.did;
    MessageBus.instance.activeChatAlias = widget.alias;
    _loadHistory();
    _sub = MessageBus.instance.stream.listen((m) async {
      if (m.contains(widget.alias) || m.contains(widget.did)) {
        // 0032 · nota de voz entrante: el crudo trae __VOZ__<base64> —
        // se aterriza a archivo AMR y se muestra como fila reproductora.
        final vi = m.indexOf('__VOZ__');
        if (vi >= 0) { await _recibirVoz(m, vi); return; }
        setState(() => _msgs.add(m));
        _saveIfRecording();
        _scrollToEnd();
      }
    });
    _tunnelTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (mounted) setState(() {
        try { _tunnel = Xionia.tunnelStatus(widget.did); } catch (_) { _tunnel = 'offline'; }
        // 0033: la ficha ICE ya no se polea en la cabecera — el
        // diagnóstico vive en LogDir/ice.log y en XioniaIceDebug.
      });
      // 0039 · testigo en RELAY/OFFLINE con el chat abierto → un Wake
      // cada 5 min como máximo (el cooldown vive adentro del método).
      // Si la ficha murió (libro de defunciones del 0035), el ICE_INFO
      // del RedialAll la revive por el faro.
      if (mounted && _tunnel != 'direct') _reintentarDirecto();
    });
  }

  /// 0039 · el puntapié al reenganche: Xionia.wake() = PunchAll (golpe
  /// directo a los endpoints grabados, SIN faro) + socket fresco del
  /// faro + RedialAll (ICE_INFO por el faro vivo). Todo en background —
  /// retorna al instante. [manual] salta el cooldown (lo apretaste vos);
  /// el automático del timer es mudo y frenado.
  void _reintentarDirecto({bool manual = false}) {
    if (_tunnel == 'direct') {
      if (manual && mounted) {
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
            content: Text('ya vas por DIRECT — nada que reenganchar'),
            duration: Duration(seconds: 2)));
      }
      return;
    }
    if (!manual && _ultimoWakeDirecto != null &&
        DateTime.now().difference(_ultimoWakeDirecto!) < _wakeDirectoCooldown) {
      return; // freno: recién intentamos hace poco
    }
    _ultimoWakeDirecto = DateTime.now();
    Xionia.wake();
    if (manual && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('reenganche DIRECT en curso… (punch + faro, unos segundos)'),
          duration: Duration(seconds: 2)));
    }
  }

  Future<void> _loadHistory() async {
    var fromFile = <String>[];
    try {
      final f = await _historyFile();
      if (await f.exists()) {
        final data = jsonDecode(await f.readAsString()) as List<dynamic>;
        fromFile = data.map((e) => e.toString()).toList();
        _recording = true;
      }
    } catch (_) {}
    final fromRam = MessageBus.instance.recentFor(widget.did, widget.alias);
    final merged = [...fromFile];
    for (final m in fromRam) { if (!merged.contains(m)) merged.add(m); }
    if (merged.isNotEmpty) { setState(() => _msgs.addAll(merged)); _scrollToEnd(); }
  }

  Future<void> _saveIfRecording() async {
    if (!_recording) return;
    try {
      final f = await _historyFile();
      await f.writeAsString(jsonEncode(_msgs));
    } catch (_) {}
  }

  Future<void> _toggleRecording() async {
    setState(() => _recording = !_recording);
    if (_recording) { await _saveIfRecording(); }
    else {
      try { final f = await _historyFile(); if (await f.exists()) await f.delete(); } catch (_) {}
    }
  }

  void _scrollToEnd() {
    Future.delayed(const Duration(milliseconds: 100), () {
      if (_scrollCtrl.hasClients) {
        _scrollCtrl.animateTo(_scrollCtrl.position.maxScrollExtent,
            duration: const Duration(milliseconds: 200), curve: Curves.easeOut);
      }
    });
  }

  void _send() {
    if (_ctrl.text.isEmpty) return;
    final text = _ctrl.text;
    Xionia.sendChat(widget.did, text);
    final display = 'Tú: $text';
    setState(() => _msgs.add(display));
    MessageBus.instance.addSent(widget.did, display);
    _saveIfRecording();
    _ctrl.clear();
    _scrollToEnd();
  }

  // ══ 0032 · NOTA DE VOZ ══════════════════════════════════════
  // 0036: dos gestos — TAP = nota (parás, escuchás, mandás con la
  // flecha) · HOLD = walkie-toki (pirrrpp, soltás y viaja sola;
  // deslizás a la izquierda y se descarta). Ambos viajan como base64
  // por el chat → DIRECT y RELAY. Tope 20 s: el relay va en UN
  // datagrama UDP de 64 KB y a más de eso explota (XFER, doctrina).
  // Mensajería y PTT corren por directo o Faro.

  /// Nota de voz entrante: base64 → archivo AMR → fila reproductora.
  Future<void> _recibirVoz(String m, int vi) async {
    try {
      final b64 = m.substring(vi + 7).trim();
      if (b64.isEmpty) return;
      final bytes = base64Decode(b64);
      final dir = await getApplicationDocumentsDirectory();
      final name = 'voz_in_${DateTime.now().millisecondsSinceEpoch}.amr';
      await File('${dir.path}/$name').writeAsBytes(bytes);
      // AMR-NB 12.2 kbps ≈ 1650 B/s — la duración sale del tamaño.
      final secs = (bytes.length ~/ 1650).clamp(1, 20);
      final prefijo = m.substring(0, vi).trim();
      final sender = prefijo.endsWith(':')
          ? prefijo.substring(0, prefijo.length - 1)
          : (prefijo.isEmpty ? widget.alias : prefijo);
      if (!mounted) return;
      setState(() => _msgs.add('$sender: __VOZFILE__$name:$secs'));
      _saveIfRecording();
      _scrollToEnd();
    } catch (_) {}
  }

  /// El pirrrpp del walkie (ToneGenerator nativo, cero assets).
  void _beep(String kind) {
    try { _audioChannel.invokeMethod('beep', {'kind': kind}); } catch (_) {}
  }

  /// 0044 · PTT: apretar = hablar. El chirp de apertura suena
  /// ANTES de abrir el mic — que la radio cante, no la voz propia.
  Future<void> _pttHablar() async {
    if (_vozGrabando) return;
    try {
      if (!await Permission.microphone.isGranted) {
        final st = await Permission.microphone.request();
        if (!st.isGranted && mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(
              content: const Text('sin micrófono no hay nota de voz'),
              action: st.isPermanentlyDenied
                  ? SnackBarAction(label: 'Ajustes', onPressed: openAppSettings)
                  : null,
              duration: const Duration(seconds: 3)));
        }
        return;
      }
      _beep('start'); // pirrrpp ANTES de abrir el mic
      await _audioChannel.invokeMethod('pttStart');
      setState(() {
        _vozGrabando = true;
        _vozSecs = 0; _pttDescartar = false;
      });
      _vozTimer = Timer.periodic(const Duration(seconds: 1), (t) {
        if (!mounted) { t.cancel(); return; }
        setState(() => _vozSecs++);
        if (_vozSecs >= 10) { // tope del datagrama (doctrina)
          _pttSoltar();
        }
      });
    } catch (_) {
      setState(() => _vozGrabando = false);
      _vozTimer?.cancel();
      try { await _audioChannel.invokeMethod('pttCancel'); } catch (_) {}
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('no se pudo grabar la nota'),
          duration: Duration(seconds: 2)));
    }
  }

  /// 0044 · Soltar el PTT: roger robótico y viaja sola (o se
  /// descarta si deslizó a la izquierda).
  Future<void> _pttSoltar() async {
    if (!_vozGrabando) return;
    _vozTimer?.cancel();
    final descartada = _pttDescartar;
    setState(() => _vozGrabando = false);
    if (descartada) {
      _beep('cancel');
      try { await _audioChannel.invokeMethod('pttCancel'); } catch (_) {}
      return;
    }
    Map? info;
    try { info = await _audioChannel.invokeMethod('pttStop'); } catch (_) { info = null; }
    _beep('roger'); // bi-bi-biiip con el mic ya cerrado
    if (info != null && info['path'] != null) {
      await _enviarC2(info['path'].toString(), (info['secs'] ?? 1) as int);
    } else if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
          content: Text('nota demasiado corta — no llegó a grabar nada'),
          duration: Duration(seconds: 2)));
    }
  }

  Future<void> _enviarC2(String audioPath, int secs) async {
    try {
      final f = File(audioPath);
      if (!await f.exists()) return;
      final bytes = await f.readAsBytes();
      if (bytes.isEmpty) return;
      final b64 = base64Encode(bytes);
      final r = Xionia.sendChat(widget.did, '__VOZ__$b64');
      if (r.startsWith('ERROR')) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(
            content: Text('PTT: ${r.replaceFirst('ERROR: ', '')}'),
            duration: const Duration(seconds: 2)));
        }
        return;
      }
      final dir = await getApplicationDocumentsDirectory();
      final name = audioPath.split('/').last;
      await f.copy('${dir.path}/$name');
      final display = 'Tú: __VOZFILE__$name:$secs';
      if (!mounted) return;
      setState(() => _msgs.add(display));
      MessageBus.instance.addSent(widget.did, display);
      _saveIfRecording();
      _scrollToEnd();
    } catch (_) {}
  }

  Future<void> _playC2(String name) async {
    try {
      final dir = await getApplicationDocumentsDirectory();
      var path = '${dir.path}/$name';
      if (!File(path).existsSync()) {
        final alt = '${dir.parent.path}/files/$name';
        if (File(alt).existsSync()) path = alt;
      }
      try { await _audioChannel.invokeMethod('pttStopPlay'); } catch (_) {}
      try { await _audioChannel.invokeMethod('voiceStopPlay'); } catch (_) {}
      await _audioChannel.invokeMethod('pttPlay', path);
    } catch (_) {}
  }

  Future<void> _playVoz(String name) async {
    try {
      final dir = await getApplicationDocumentsDirectory();
      try { await _audioChannel.invokeMethod('voiceStopPlay'); } catch (_) {}
      await _audioChannel.invokeMethod('voicePlay', '${dir.path}/$name');
    } catch (_) {}
  }


  @override
  void dispose() {
    _tunnelTimer?.cancel();
    // 0032 · si saliste del chat grabando, la nota se tira a la basura
    _vozTimer?.cancel();
    if (_vozGrabando) {
      _vozGrabando = false;
      _audioChannel.invokeMethod('pttCancel');
    }
    try { _audioChannel.invokeMethod('pttStopPlay'); } catch (_) {}
    try { _audioChannel.invokeMethod('voiceStopPlay'); } catch (_) {}
    if (MessageBus.instance.activeChatDid == widget.did) {
      MessageBus.instance.activeChatDid = null;
      MessageBus.instance.activeChatAlias = null;
    }
    _sub?.cancel();
    _scrollCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final isDirect = _tunnel == 'direct';
    final isRelay = _tunnel == 'relay';
    return Scaffold(backgroundColor: _bg,
      body: Column(children: [
        // ─── HEADER CON TESTIGO ───
        Container(height: 60 + MediaQuery.of(context).padding.top, padding: EdgeInsets.fromLTRB(8, MediaQuery.of(context).padding.top, 8, 0),
          decoration: const BoxDecoration(
            gradient: LinearGradient(begin: Alignment.topCenter, end: Alignment.bottomCenter,
              colors: [Color(0xFF1D2314), Color(0xFF15190D)]),
            border: Border(bottom: BorderSide(color: _line))),
          child: Row(children: [
            IconButton(icon: const Icon(Icons.arrow_back, color: _dim, size: 22),
              onPressed: () => Navigator.pop(context)),
            avatarFor(widget.did, widget.alias, radius: 18),
            const SizedBox(width: 10),
            // 0033 · el nombre ocupa TODO el ancho que sobra ahora que se
            // fueron el did y la línea ICE de la cabecera: una sola línea,
            // sin aplastarse en dos renglones ("pac / he" jamás más).
            // La ficha ICE no se perdió: vive en LogDir/ice.log (0030).
            Expanded(child: Text(widget.alias,
              style: const TextStyle(color: _text, fontSize: 15),
              maxLines: 1, overflow: TextOverflow.ellipsis)),
            // EL TESTIGO — 0039: tocable. En DIRECT no hace falta
            // nada; en RELAY/OFFLINE dispara el reenganche YA (sin
            // esperar al automático de 5 min).
            Tooltip(
              message: isDirect ? 'camino directo vivo' : 'tocá para reintentar DIRECT',
              child: GestureDetector(
                onTap: () => _reintentarDirecto(manual: true),
                child: Row(children: [
                  _tunnelChip(isDirect: true, isDim: !isDirect, label: 'DIRECT'),
                  const SizedBox(width: 4),
                  _tunnelChip(isDirect: false, isDim: !isRelay, label: 'RELAY'),
                ]))),
            const SizedBox(width: 4),
            IconButton(
              icon: Icon(_recording ? Icons.fiber_manual_record : Icons.radio_button_unchecked,
                  color: _recording ? const Color(0xFFE05D44) : _dim, size: 20),
              onPressed: _toggleRecording),
          ])),
        // ─── MENSAJES ───
        // 0044 · el estado del PTT vive ACÁ (overlay sobre la lista),
        // jamás en la fila de entrada: el TextField nunca se reemplaza,
        // el teclado no colapsa y la fila no salta (S-09).
        Expanded(child: Stack(children: [
          ListView.builder(
            controller: _scrollCtrl, itemCount: _msgs.length,
            padding: const EdgeInsets.symmetric(vertical: 8),
            itemBuilder: (_, i) {
              final isMe = _msgs[i].startsWith('Tú:');
              // 0055 · PTT Opus: fila reproductora
              final c2 = RegExp(r'__C2FILE__([^:]+):(\d+)').firstMatch(_msgs[i]);
              if (c2 != null) {
                return Align(alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
                  child: Container(
                    margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
                    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                    constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.75),
                    decoration: BoxDecoration(
                      color: isMe ? const Color(0xFF005C4B).withOpacity(.25) : _panel2,
                      border: Border.all(color: isMe ? const Color(0xFF3D5226) : _line),
                      borderRadius: BorderRadius.circular(8)),
                    child: Row(mainAxisSize: MainAxisSize.min, children: [
                      IconButton(icon: const Icon(Icons.play_arrow, color: _green, size: 30),
                          onPressed: () => _playC2(c2.group(1)!)),
                      Text('📻 PTT · ${c2.group(2)}s',
                          style: const TextStyle(color: _text, fontSize: 13)),
                    ])));
              }
              // 0032 · nota de voz legada (AMR): fila reproductora
              final vz = RegExp(r'__VOZFILE__([^:]+):(\d+)').firstMatch(_msgs[i]);
              if (vz != null) {
                return Align(alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
                  child: Container(
                    margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
                    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                    constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.75),
                    decoration: BoxDecoration(
                      color: isMe ? const Color(0xFF005C4B).withOpacity(.25) : _panel2,
                      border: Border.all(color: isMe ? const Color(0xFF3D5226) : _line),
                      borderRadius: BorderRadius.circular(8)),
                    child: Row(mainAxisSize: MainAxisSize.min, children: [
                      IconButton(icon: const Icon(Icons.play_arrow, color: _green, size: 30),
                          onPressed: () => _playVoz(vz.group(1)!)),
                      Text('🎤 nota de voz · ${vz.group(2)}s',
                          style: const TextStyle(color: _text, fontSize: 13)),
                    ])));
              }
              final text = _msgs[i]
                  .replaceFirst('Tú: ', '')
                  .replaceFirst(RegExp(r'^[^:]+:\s*'), '')
                  .replaceFirst(RegExp(r'^CHAT:\s*'), '');
              return Align(alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
                child: Container(
                  margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 5),
                  padding: const EdgeInsets.all(14),
                  constraints: BoxConstraints(maxWidth: MediaQuery.of(context).size.width * 0.75),
                  decoration: BoxDecoration(
                    color: isMe ? const Color(0xFF005C4B).withOpacity(.25) : _panel2,
                    border: Border.all(color: isMe ? const Color(0xFF3D5226) : _line),
                    borderRadius: BorderRadius.circular(8)),
                  child: Text(text, style: const TextStyle(color: _text, fontSize: 14, height: 1.5))));
            }),
          // 0044 · la franja de estado del PTT — superpuesta, la lista
          // sigue viva por abajo. Antes este estado reemplazaba el
          // TextField y la fila entera saltaba al cerrarse el teclado.
          if (_vozGrabando)
            Positioned(bottom: 0, left: 0, right: 0,
              child: Container(color: const Color(0xFFE05D44).withOpacity(.12),
                padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
                child: Row(children: [
                  const Icon(Icons.settings_voice, color: Color(0xFFE05D44), size: 18),
                  const SizedBox(width: 8),
                  Expanded(child: Text(
                      _pttDescartar
                          ? '← SEGUIR ARRASTRANDO PARA DESCARTAR'
                          : 'HABLANDO ${_vozSecs}/10 — soltá para enviar · ← arrastrá para descartar',
                      style: const TextStyle(color: Color(0xFFE05D44), fontSize: 12))),
                ]))),
        ])),
        // ─── INPUT ───
        // 0044 · PTT puro: la fila es SIEMPRE la misma — TextField
        // (foco y teclado intactos, cero salto), PTT grande, flecha.
        Container(color: _panel, padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
          child: Row(children: [
            Expanded(child: TextField(controller: _ctrl,
                style: const TextStyle(color: _text, fontSize: 14),
                decoration: const InputDecoration(
                    hintText: 'Mensaje cifrado…',
                    hintStyle: TextStyle(color: _dim, fontSize: 12),
                    border: InputBorder.none,
                    contentPadding: EdgeInsets.symmetric(horizontal: 14)),
                onSubmitted: (_) => _send())),
            const SizedBox(width: 6),
            // 0044 · el PTT: hold = hablar, soltar = enviar (roger),
            // ← arrastrá = descartar. El GestureDetector es SIEMPRE
            // el mismo con los tres gestos clavados (lección 0036: si
            // el mapa de gestos mutara a mitad del hold, Flutter lo
            // cancela y la nota muere adentro) — solo cambian colores.
            GestureDetector(
              behavior: HitTestBehavior.opaque,
              onLongPressStart: (_) => _pttHablar(),
              onLongPressMoveUpdate: (d) {
                if (d.localPosition.dx < -70) {
                  if (!_pttDescartar) setState(() => _pttDescartar = true);
                } else if (d.localPosition.dx > -30) {
                  if (_pttDescartar) setState(() => _pttDescartar = false);
                }
              },
              onLongPressEnd: (_) => _pttSoltar(),
              child: Container(
                width: 56, height: 56,
                decoration: BoxDecoration(
                  border: Border.all(
                      color: _vozGrabando
                          ? (_pttDescartar ? _line : const Color(0xFFE05D44))
                          : const Color(0xFF3D5226),
                      width: _vozGrabando ? 2 : 1),
                  borderRadius: BorderRadius.circular(6)),
                child: Column(mainAxisAlignment: MainAxisAlignment.center, children: [
                  Icon(
                      _vozGrabando
                          ? (_pttDescartar ? Icons.delete : Icons.settings_voice)
                          : Icons.mic,
                      color: _vozGrabando
                          ? (_pttDescartar ? _dim : const Color(0xFFE05D44))
                          : _green,
                      size: 22),
                  const SizedBox(height: 2),
                  Text('PTT', style: TextStyle(
                      color: _vozGrabando
                          ? (_pttDescartar ? _dim : const Color(0xFFE05D44))
                          : _green,
                      fontSize: 8, letterSpacing: 1.5, fontWeight: FontWeight.bold)),
                ]))),
            const SizedBox(width: 6),
            Container(width: 48, height: 48,
              decoration: BoxDecoration(
                  border: Border.all(color: const Color(0xFF3D5226)),
                  borderRadius: BorderRadius.circular(4)),
              child: IconButton(icon: const Icon(Icons.send, color: _green, size: 20),
                onPressed: _send)),
          ])),
        // ─── STATUS ───
        _statusBar(tunnel: isDirect ? 'DIRECT' : (isRelay ? 'RELAY' : 'OFFLINE')),
      ]));
  }
}

