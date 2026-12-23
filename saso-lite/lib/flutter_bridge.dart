import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'package:ffi/ffi.dart';

// ─── tipos nativos ────────────────────────────────────────────────────────────
typedef _SetDataDirD      = void Function(Pointer<Utf8>);
typedef _ConnectFaroD     = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _GetMyDIDD        = Pointer<Utf8> Function();
typedef _GetMyIdentityD   = Pointer<Utf8> Function();
typedef _ExportACLD       = Pointer<Utf8> Function();
typedef _ImportACLD       = void Function(Pointer<Utf8>);
typedef _ReloadACLD       = void Function();
typedef _GetContactsD     = Pointer<Utf8> Function();
typedef _SendChatD        = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _PollMsgD         = Pointer<Utf8> Function();
typedef _ResetD           = void Function();
typedef _FreeD            = void Function(Pointer<Utf8>);
typedef _GetFaroD         = Pointer<Utf8> Function();
typedef _SetAliasD        = void Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _RemoveAliasD     = void Function(Pointer<Utf8>);
typedef _CreateGroupD     = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _GroupSendD       = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _ListGroupsD      = Pointer<Utf8> Function();
typedef _GroupAddMemberD  = Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>);
typedef _WakeD            = Pointer<Utf8> Function();
typedef _TunnelStatusD    = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _RemoveContactD   = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _GetMyPQD         = Pointer<Utf8> Function();
typedef _IceDebugD        = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _GroupDeleteD     = Pointer<Utf8> Function(Pointer<Utf8>);

/// Excepción específica para fallos al cargar/enlazar libxionia.so.
class XioniaLoadException implements Exception {
  final String message;
  XioniaLoadException(this.message);
  @override
  String toString() => message;
}

class Xionia {
  static DynamicLibrary? _lib;
  static String? _loadError;

  static _SetDataDirD?     _setDataDir;
  static _ConnectFaroD?    _connectFaro;
  static _GetMyDIDD?       _getMyDID;
  static _GetMyIdentityD?  _getMyIdentity;
  static _ExportACLD?      _exportACL;
  static _ImportACLD?      _importACL;
  static _ReloadACLD?      _reloadACL;
  static _GetContactsD?    _getContacts;
  static _SendChatD?       _sendChat;
  static _PollMsgD?        _pollMsg;
  static _ResetD?          _reset;
  static _FreeD?           _free;
  static _GetFaroD?        _getFaro;
  static _SetAliasD?       _setAlias;
  static _RemoveAliasD?    _removeAlias;
  static _CreateGroupD?    _createGroup;
  static _GroupSendD?      _groupSend;
  static _ListGroupsD?     _listGroups;
  static _GroupAddMemberD? _groupAddMember;
  static _WakeD?           _wake;
  static _TunnelStatusD?   _tunnelStatus;
  static _RemoveContactD?  _removeContact;
  static _GetMyPQD?        _getMyPQ;
  static _IceDebugD?        _iceDebug;
  static _GroupDeleteD?     _groupDelete;
  static _PollMsgD?         _pollMsgJSON;

  static bool get ready => _lib != null;
  static String? get loadError => _loadError;

  static void init() {
    if (_lib != null || _loadError != null) return;
    try {
      final lib = Platform.isAndroid
          ? DynamicLibrary.open('libxionia.so')
          : DynamicLibrary.process();

      _setDataDir = lib
          .lookup<NativeFunction<Void Function(Pointer<Utf8>)>>('XioniaSetDataDir')
          .asFunction();
      _connectFaro = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>)>>('XioniaConnectFaro')
          .asFunction();
      _getMyDID = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaGetMyDID')
          .asFunction();
      _getMyIdentity = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaGetMyIdentity')
          .asFunction();
      _exportACL = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaExportACLPacket')
          .asFunction();
      _importACL = lib
          .lookup<NativeFunction<Void Function(Pointer<Utf8>)>>('XioniaImportACLPacket')
          .asFunction();
      _reloadACL = lib
          .lookup<NativeFunction<Void Function()>>('XioniaReloadACL')
          .asFunction();
      _getContacts = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaGetContactsJSON')
          .asFunction();
      _sendChat = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>>(
              'XioniaSendChat')
          .asFunction();
      _pollMsg = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaPollMessages')
          .asFunction();
      _reset = lib.lookup<NativeFunction<Void Function()>>('XioniaReset').asFunction();
      _free = lib
          .lookup<NativeFunction<Void Function(Pointer<Utf8>)>>('XioniaFreeString')
          .asFunction();
      _getFaro = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaGetFaroAddr')
          .asFunction();
      _setAlias = lib
          .lookup<NativeFunction<Void Function(Pointer<Utf8>, Pointer<Utf8>)>>('XioniaSetAlias')
          .asFunction();
      _removeAlias = lib
          .lookup<NativeFunction<Void Function(Pointer<Utf8>)>>('XioniaRemoveAlias')
          .asFunction();
      _createGroup = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>>(
              'XioniaCreateGroup')
          .asFunction();
      _groupSend = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>>(
              'XioniaGroupSend')
          .asFunction();
      _listGroups = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaListGroups')
          .asFunction();
      _groupAddMember = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>>(
              'XioniaGroupAddMember')
          .asFunction();
      _wake = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaWake')
          .asFunction();
      _tunnelStatus = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>)>>('XioniaTunnelStatus')
          .asFunction();
      _removeContact = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>)>>('XioniaRemoveContact')
          .asFunction();

      // ── 0022 · PQ en la piel ──
      _getMyPQ = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaGetMyPQJSON')
          .asFunction();

      // 0030-fix: símbolo OPCIONAL — un .so viejo degrada el diagnóstico,
      // no tumba la carga de la lib (el chat sigue vivo).
      _iceDebug = _tryIceDebug(lib);

      _pollMsgJSON = lib
          .lookup<NativeFunction<Pointer<Utf8> Function()>>('XioniaPollMessagesJSON')
          .asFunction();
      _groupDelete = lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>)>>('XioniaGroupDelete')
          .asFunction();

      _lib = lib;
    } catch (e) {
      _lib = null;
      _loadError = 'No se pudo cargar libxionia.so: $e\n'
          'Verificá que exista el .so para el ABI de este dispositivo '
          '(arm64-v8a, armeabi-v7a o x86_64) en android/app/src/main/jniLibs/.';
    }
  }

  static void _checkReady() {
    if (_lib == null) {
      throw XioniaLoadException(
          _loadError ?? 'Xionia no inicializado: llamá a Xionia.init() primero.');
    }
  }

  static void setDataDir(String path) {
    _checkReady();
    final p = path.toNativeUtf8();
    _setDataDir!(p);
    calloc.free(p);
  }

  static String connectFaro(String addr) {
    _checkReady();
    final p = addr.toNativeUtf8();
    final r = _connectFaro!(p);
    calloc.free(p);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String getMyDID() {
    _checkReady();
    final r = _getMyDID!();
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String getMyIdentity() {
    _checkReady();
    final r = _getMyIdentity!();
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String exportACL() {
    _checkReady();
    final r = _exportACL!();
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static void importACL(String packet) {
    _checkReady();
    final p = packet.toNativeUtf8();
    _importACL!(p);
    calloc.free(p);
  }

  static void reloadACL() {
    _checkReady();
    _reloadACL!();
  }

  static List<dynamic> getContacts() {
    _checkReady();
    final r = _getContacts!();
    final s = r.toDartString();
    _free!(r);
    return jsonDecode(s);
  }

  static String sendChat(String target, String msg) {
    _checkReady();
    final t = target.toNativeUtf8();
    final m = msg.toNativeUtf8();
    final r = _sendChat!(t, m);
    calloc.free(t);
    calloc.free(m);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static List<dynamic> pollMessages() {
    _checkReady();
    final r = _pollMsg!();
    final s = r.toDartString();
    _free!(r);
    return jsonDecode(s);
  }

  static void reset() {
    _checkReady();
    _reset!();
  }

  static String getFaroAddr() {
    _checkReady();
    final r = _getFaro!();
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static void setAlias(String did, String alias) {
    _checkReady();
    final d = did.toNativeUtf8();
    final a = alias.toNativeUtf8();
    _setAlias!(d, a);
    calloc.free(d);
    calloc.free(a);
  }

  static void removeAlias(String did) {
    _checkReady();
    final d = did.toNativeUtf8();
    _removeAlias!(d);
    calloc.free(d);
  }

  static String createGroup(String alias, String name) {
    _checkReady();
    final a = alias.toNativeUtf8();
    final n = name.toNativeUtf8();
    final r = _createGroup!(a, n);
    calloc.free(a);
    calloc.free(n);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String groupSend(String alias, String message) {
    _checkReady();
    final a = alias.toNativeUtf8();
    final m = message.toNativeUtf8();
    final r = _groupSend!(a, m);
    calloc.free(a);
    calloc.free(m);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static List<dynamic> listGroups() {
    _checkReady();
    final r = _listGroups!();
    final s = r.toDartString();
    _free!(r);
    return jsonDecode(s);
  }

  static String groupAddMember(String alias, String targetDID) {
    _checkReady();
    final a = alias.toNativeUtf8();
    final t = targetDID.toNativeUtf8();
    final r = _groupAddMember!(a, t);
    calloc.free(a);
    calloc.free(t);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String wake() {
    _checkReady();
    final r = _wake!();
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  static String tunnelStatus(String peerDID) {
    _checkReady();
    final p = peerDID.toNativeUtf8();
    final r = _tunnelStatus!(p);
    calloc.free(p);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  /// 0030-fix: símbolo opcional. Un .so viejo degrada el diagnóstico,
  /// NO tumba los 32 lookups (el chat tiene que seguir vivo).
  static _IceDebugD? _tryIceDebug(DynamicLibrary lib) {
    try {
      return lib
          .lookup<NativeFunction<Pointer<Utf8> Function(Pointer<Utf8>)>>('XioniaIceDebug')
          .asFunction();
    } catch (_) {
      return null;
    }
  }

  /// 0030-fix: ficha del directo —
  /// {"phase":"gathering","stun":"stun:190.220.45.26:443","cands":2,
  /// "srflx":true,"remoto":"3s","conn":false}
  /// Nunca tira: si el JSON viene roto o el símbolo no está, devuelve una
  /// fase explícita para que la línea se muestre igual. El chip dice RELAY;
  /// esto dice POR QUÉ. La muestra el chat si no hay DIRECT.
  static Map<String, dynamic> iceDebug(String peerDID) {
    _checkReady();
    if (_iceDebug == null) return const {'phase': 'kernel-viejo'};
    final p = peerDID.toNativeUtf8();
    try {
      final r = _iceDebug!(p);
      try {
        final s = r.toDartString();
        _free!(r);
        final m = jsonDecode(s);
        return m is Map<String, dynamic> ? m : const {'phase': 'bad-json'};
      } catch (_) {
        return const {'phase': 'bad-json'};
      }
    } catch (_) {
      return const {'phase': 'sin-ffi'};
    } finally {
      calloc.free(p);
    }
  }

  /// Baja individual (zappa 2.0 · 0019): elimina UN contacto — ACL,
  /// alias, grupos, pendientes e inbox — sin reset total.
  /// Devuelve "OK" o "ERROR: ...".
  static String removeContact(String did) {
    _checkReady();
    final d = did.toNativeUtf8();
    final r = _removeContact!(d);
    calloc.free(d);
    final s = r.toDartString();
    _free!(r);
    return s;
  }

  // ── 0022 · PQ (zappa 2.0) ──────────────────────────────────

  /// Estado PQ del nodo: {"pq":true,"fingerprint":"a1b2-..."}
  /// o {"pq":false,"reason":"legado"}. La huella (16 chars en 4
  /// grupos) se compara por teléfono con la del otro extremo.
  static List<dynamic> pollMessagesJSON() {
    _checkReady();
    if (_pollMsgJSON == null) return const [];
    final r = _pollMsgJSON!();
    final s = r.toDartString();
    _free!(r);
    final dec = jsonDecode(s);
    return dec is List ? dec : const [];
  }

  static String groupDelete(String alias) {
    _checkReady();
    final a = alias.toNativeUtf8();
    final r = _groupDelete!(a);
    calloc.free(a);
    final s = r.toDartString();
    _free!(r);
    return s;
  }



  static Map<String, dynamic> getMyPQ() {
    _checkReady();
    final r = _getMyPQ!();
    final s = r.toDartString();
    _free!(r);
    return jsonDecode(s);
  }

}
