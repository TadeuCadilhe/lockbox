// lib/screens/backup_vault.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;
import 'package:flutter/foundation.dart' show kIsWeb;

class BackupVaultPage extends StatefulWidget {
  const BackupVaultPage({Key? key}) : super(key: key);

  @override
  State<BackupVaultPage> createState() => _BackupVaultPageState();
}

class _BackupVaultPageState extends State<BackupVaultPage> {
  static const String vaultFileName = 'vault.lockbox';

  bool _checking = true;
  bool _vaultExists = false;
  bool _isProcessing = false;
  String? _vaultDocRaw;

  final _pwCtrl = TextEditingController();
  final _formKey = GlobalKey<FormState>();

  @override
  void initState() {
    super.initState();
    _checkVault();
  }

  Future<Directory> _appDir() async => await getApplicationDocumentsDirectory();

  Future<File> _vaultFile() async {
    final dir = await _appDir();
    return File('${dir.path}/$vaultFileName');
  }

  Future<void> _checkVault() async {
    final f = await _vaultFile();
    final exists = await f.exists();
    if (!mounted) return;
    setState(() {
      _vaultExists = exists;
      _checking = false;
    });
    if (exists) {
      _vaultDocRaw = await f.readAsString();
    }
  }

  Uint8List _deriveKey(String password, Uint8List salt, {int iterations = 100000}) {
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

  bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff == 0;
  }

  Map<String, dynamic> _decryptEnvelope(Uint8List key, Map<String, String> envelope) {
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

  Future<void> _showProcessing(String message) {
    setState(() => _isProcessing = true);
    // show dialog but do NOT await it here; caller will close with Navigator.pop(...)
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => WillPopScope(
        onWillPop: () async => false,
        child: Center(
          child: SizedBox(
            width: 220,
            height: 140,
            child: Card(
              color: Colors.black87,
              shape: RoundedRectangleBorder(
                side: const BorderSide(color: Colors.white12),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(mainAxisAlignment: MainAxisAlignment.center, children: [
                  const CircularProgressIndicator(),
                  const SizedBox(height: 12),
                  Text(message, style: const TextStyle(color: Colors.white)),
                ]),
              ),
            ),
          ),
        ),
      ),
    );
    return Future.value();
  }

  Future<Directory?> _downloadsDirectory() async {
    if (kIsWeb) return null;
    try {
      if (Platform.isAndroid) {
        final ext = await getExternalStorageDirectory();
        if (ext == null) return null;
        final root = ext.path.split('/Android/').first;
        final downloads = Directory('$root/Download');
        if (!await downloads.exists()) {
          await downloads.create(recursive: true);
        }
        return downloads;
      } else if (Platform.isIOS) {
        return await getApplicationDocumentsDirectory();
      } else {
        return await getDownloadsDirectory();
      }
    } catch (_) {
      return null;
    }
  }

  Future<void> _onDownloadPressed() async {
    if (!_vaultExists) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No vault found')));
      return;
    }
    if (!_formKey.currentState!.validate()) return;

    final pw = _pwCtrl.text;
    if (pw.isEmpty) return;

    // show modal without awaiting
    _showProcessing('Preparing backup...');

    try {
      // validate password by attempting to decode the vault doc
      final doc = jsonDecode(_vaultDocRaw!) as Map<String, dynamic>;
      final salt = base64Decode(doc['salt'] as String);
      final envelope = Map<String, String>.from(doc['envelope'] as Map);
      final key = _deriveKey(pw, Uint8List.fromList(salt));

      // this throws if password wrong
      _decryptEnvelope(key, envelope);

      // prepare downloads directory
      final downloadsDir = await _downloadsDirectory();
      if (downloadsDir == null) {
        // close modal
        try {
          if (mounted) Navigator.of(context).pop();
        } catch (_) {}
        setState(() => _isProcessing = false);
        await showDialog<void>(
          context: context,
          builder: (_) => AlertDialog(
            title: const Text('Cannot access Downloads'),
            content: const Text('Unable to resolve Downloads folder on this device.'),
            actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
          ),
        );
        return;
      }

      final now = DateTime.now().toIso8601String().replaceAll(':', '-');
      final filename = 'vault-backup-$now.lockbox';
      final outFile = File('${downloadsDir.path}/$filename');
      await outFile.writeAsString(_vaultDocRaw!, flush: true);

      // close modal
      try {
        if (mounted) Navigator.of(context).pop();
      } catch (_) {}
      setState(() => _isProcessing = false);
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Backup saved to ${outFile.path}')));
    } catch (e) {
      // ensure modal closed
      try {
        if (mounted) Navigator.of(context).pop();
      } catch (_) {}
      setState(() => _isProcessing = false);

      final lower = e.toString().toLowerCase();
      final msg = lower.contains('hmac') || lower.contains('mismatch') || lower.contains('integrity') || lower.contains('wrong')
          ? 'Invalid vault password'
          : 'Failed to prepare backup: $e';

      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Error'),
          content: Text(msg),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
    }
  }

  @override
  void dispose() {
    _pwCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_checking) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Backup Vault File'), backgroundColor: Colors.black),
      backgroundColor: Colors.black,
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: _vaultExists
            ? Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text('Enter vault password to prepare the encrypted backup file.', style: TextStyle(color: Colors.white70)),
            const SizedBox(height: 12),
            Form(
              key: _formKey,
              child: TextFormField(
                controller: _pwCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Vault password',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
                validator: (v) => (v == null || v.isEmpty) ? 'Enter vault password' : null,
              ),
            ),
            const SizedBox(height: 18),
            SizedBox(
              height: 48,
              child: ElevatedButton.icon(
                onPressed: _isProcessing ? null : _onDownloadPressed,
                icon: const Icon(Icons.download, color: Colors.white),
                label: const Text('Download backup', style: TextStyle(color: Colors.white)),
                style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white70)),
              ),
            ),
            const SizedBox(height: 12),
            const Text('The backup file is the encrypted vault file. Keep it safe and offline.', style: TextStyle(color: Colors.white70)),
          ],
        )
            : Center(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            const Text('No vault found. Create a vault first.', style: TextStyle(color: Colors.white70)),
            const SizedBox(height: 12),
            ElevatedButton(
              onPressed: () => Navigator.pushReplacementNamed(context, '/create_wallet'),
              style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white24)),
              child: const Text('Create vault', style: TextStyle(color: Colors.white)),
            )
          ]),
        ),
      ),
    );
  }
}
