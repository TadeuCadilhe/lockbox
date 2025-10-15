// lib/services/vault_storage.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;
import 'package:flutter/foundation.dart' show kIsWeb;

/// Helper para ler e descriptografar o vault.lockbox
class VaultStorage {
  static const String vaultFileName = 'vault.lockbox';
  static const String lastUnlockedFile = 'last_unlocked.json';

  static Future<Directory> _appDir() async => await getApplicationDocumentsDirectory();

  static Future<File> _vaultFile() async {
    final dir = await _appDir();
    return File('${dir.path}/$vaultFileName');
  }

  static Future<File> _lastUnlockedFile() async {
    final dir = await _appDir();
    return File('${dir.path}/$lastUnlockedFile');
  }

  static Uint8List _deriveKey(String password, Uint8List salt, {int iterations = 100000}) {
    final passBytes = utf8.encode(password);
    final hLen = 32;
    final blockIndex = 1;
    final saltWithIndex = Uint8List(salt.length + 4)
      ..setRange(0, salt.length, salt)
      ..setRange(salt.length, salt.length + 4, [
        (blockIndex >> 24) & 0xff,
        (blockIndex >> 16) & 0xff,
        (blockIndex >> 8) & 0xff,
        (blockIndex) & 0xff
      ]);
    var u = crypto.Hmac(crypto.sha256, passBytes).convert(saltWithIndex).bytes;
    var result = List<int>.from(u);
    for (var i = 1; i < iterations; i++) {
      u = crypto.Hmac(crypto.sha256, passBytes).convert(u).bytes;
      for (var j = 0; j < result.length; j++) {
        result[j] ^= u[j];
      }
    }
    return Uint8List.fromList(result.sublist(0, hLen));
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff == 0;
  }

  static Map<String, dynamic> _decryptEnvelope(Uint8List key, Map<String, String> envelope) {
    if (!envelope.containsKey('iv') || !envelope.containsKey('ciphertext') || !envelope.containsKey('tag')) {
      throw Exception('Envelope missing fields');
    }
    final ivBytes = base64Decode(envelope['iv']!);
    final ciphertext = base64Decode(envelope['ciphertext']!);
    final tag = base64Decode(envelope['tag']!);
    final hmac = crypto.Hmac(crypto.sha256, key);
    final expected = hmac.convert(Uint8List.fromList([...ivBytes, ...ciphertext])).bytes;
    if (!_constantTimeEquals(expected, tag)) {
      throw Exception('HMAC mismatch');
    }
    final keyObj = encrypt_pkg.Key(key);
    final iv = encrypt_pkg.IV(ivBytes);
    final encrypter = encrypt_pkg.Encrypter(encrypt_pkg.AES(keyObj, mode: encrypt_pkg.AESMode.cbc));
    final decrypted = encrypter.decryptBytes(encrypt_pkg.Encrypted(ciphertext), iv: iv);
    return jsonDecode(utf8.decode(decrypted)) as Map<String, dynamic>;
  }

  static Future<bool> vaultExists() async {
    if (kIsWeb) return false;
    final f = await _vaultFile();
    return await f.exists();
  }

  static Future<List<Map<String, dynamic>>> listWalletEntries() async {
    final f = await _vaultFile();
    if (!await f.exists()) return <Map<String, dynamic>>[];

    try {
      final raw = await f.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;

      if (doc.containsKey('index')) {
        final idx = List<Map<String, dynamic>>.from(doc['index'] as List<dynamic>);
        return idx;
      }
    } catch (_) {}

    return [
      {
        'name': 'Vault (locked)',
        'derived': {'zpub': 'locked', 'first_address': ''},
      }
    ];
  }

  /// Descriptografa todo o vault e grava um cache temporário legível para uso do app enquanto desbloqueado.
  static Future<List<Map<String, dynamic>>> decryptEntireVault(String password) async {
    final f = await _vaultFile();
    if (!await f.exists()) throw Exception('No vault file found');
    final raw = await f.readAsString();
    final doc = jsonDecode(raw) as Map<String, dynamic>;

    if (!doc.containsKey('salt') || !doc.containsKey('envelope')) {
      throw Exception('Vault file format invalid');
    }

    final saltField = doc['salt'];
    if (saltField == null || saltField is! String) throw Exception('Vault salt missing or invalid');
    final salt = base64Decode(saltField);

    final envelopeField = doc['envelope'];
    if (envelopeField == null || envelopeField is! Map) throw Exception('Vault envelope missing or invalid');
    final envelope = Map<String, String>.from(envelopeField as Map);

    final key = _deriveKey(password, Uint8List.fromList(salt));
    final decrypted = _decryptEnvelope(key, envelope);

    if (!decrypted.containsKey('wallets')) {
      throw Exception('Decrypted vault does not contain wallets');
    }

    final walletsRaw = decrypted['wallets'];
    if (walletsRaw == null || walletsRaw is! List) throw Exception('Invalid wallets format in vault');
    final wallets = List<Map<String, dynamic>>.from(walletsRaw as List<dynamic>);

    // Gravamos um cache temporário com wallets descriptografadas. Aplicativos reais devem
    // proteger este arquivo, limpar quando a vault for travada e/ou usar armazenamento seguro.
    try {
      final cacheFile = await _lastUnlockedFile();
      await cacheFile.writeAsString(jsonEncode({'wallets': wallets}), flush: true);
    } catch (_) {
      // Se cache falhar, não interrompemos a operação principal.
    }

    return wallets;
  }

  /// Retorna a mnemonic do primeiro wallet do cache de "last unlocked", ou null se não existir.
  /// Use isto quando o usuário já desbloqueou o vault via decryptEntireVault.
  static Future<String?> getMnemonicUnlocked() async {
    try {
      final cacheFile = await _lastUnlockedFile();
      if (!await cacheFile.exists()) return null;
      final raw = await cacheFile.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;
      if (!doc.containsKey('wallets')) return null;
      final wallets = List<Map<String, dynamic>>.from(doc['wallets'] as List<dynamic>);
      if (wallets.isEmpty) return null;
      final first = wallets.first;
      // tenta campos comuns: 'mnemonic', 'seed', 'xprv'
      if (first.containsKey('mnemonic') && (first['mnemonic'] is String)) return first['mnemonic'] as String;
      if (first.containsKey('seed') && (first['seed'] is String)) return first['seed'] as String;
      if (first.containsKey('xprv') && (first['xprv'] is String)) {
        // Se tiver xprv, retornamos null porque buildAndSign espera mnemonic.
        // Você pode adaptar TxBuilder para aceitar xprv diretamente.
        return null;
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  /// Descriptografa e retorna wallet por nome com a senha fornecida.
  static Future<Map<String, dynamic>> getDecryptedWallet(String walletName, String password) async {
    final wallets = await decryptEntireVault(password);
    if (walletName.isNotEmpty) {
      try {
        final match = wallets.firstWhere((w) => (w['name'] ?? '') == walletName);
        return match;
      } catch (_) {
        throw Exception('Wallet not found inside vault');
      }
    }
    if (wallets.isNotEmpty) return wallets.first;
    throw Exception('No wallet found inside vault');
  }

  /// Limpa o cache de last unlocked (chame ao travar o vault).
  static Future<void> clearLastUnlockedCache() async {
    try {
      final f = await _lastUnlockedFile();
      if (await f.exists()) await f.delete();
    } catch (_) {}
  }
}
