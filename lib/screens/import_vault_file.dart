// lib/screens/import_vault_file.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:file_picker/file_picker.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;
import 'package:flutter/foundation.dart' show kIsWeb;

class ImportVaultFilePage extends StatefulWidget {
  const ImportVaultFilePage({Key? key}) : super(key: key);

  @override
  State<ImportVaultFilePage> createState() => _ImportVaultFilePageState();
}

class _ImportVaultFilePageState extends State<ImportVaultFilePage> {
  static const String vaultFileName = 'vault.lockbox';

  bool _checking = true;
  bool _vaultExists = false;
  bool _isProcessing = false;
  String? _pickedPath;
  String? _pickedRaw; // raw file content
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
  }

  Future<void> _showProcessing(String message) async {
    setState(() => _isProcessing = true);
    // show dialog without awaiting to keep UI responsive
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (_) => WillPopScope(
        onWillPop: () async => false,
        child: Center(
          child: SizedBox(
            width: 240,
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
  }

  void _closeProcessingSafely() {
    try {
      if (mounted) Navigator.of(context).pop();
    } catch (_) {}
    if (mounted) setState(() => _isProcessing = false);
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

  Future<void> _pickVaultFile() async {
    final result = await FilePicker.platform.pickFiles(type: FileType.any);
    if (result == null || result.files.isEmpty) return;
    final filePath = result.files.single.path;
    if (filePath == null) return;
    try {
      final file = File(filePath);
      final raw = await file.readAsString();
      setState(() {
        _pickedPath = filePath;
        _pickedRaw = raw;
      });
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('File loaded. Enter password to validate and import.')));
    } catch (e) {
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Error'),
          content: Text('Failed to read selected file: $e'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
    }
  }

  Future<void> _onImportPressed() async {
    if (_pickedRaw == null) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No file selected')));
      return;
    }
    if (!_formKey.currentState!.validate()) return;

    final pw = _pwCtrl.text;
    if (pw.isEmpty) return;

    // If vault already exists ask for overwrite confirmation
    if (_vaultExists) {
      final overwrite = await showDialog<bool>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Vault exists'),
          content: const Text('A vault file already exists in this app. Do you want to overwrite it?'),
          actions: [
            TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Cancel')),
            TextButton(onPressed: () => Navigator.of(context).pop(true), child: const Text('Overwrite', style: TextStyle(color: Colors.red))),
          ],
        ),
      );
      if (overwrite != true) return;
    }

    // show processing modal
    await _showProcessing('Verifying vault password...');

    try {
      // parse picked raw doc and validate structure
      final doc = jsonDecode(_pickedRaw!) as Map<String, dynamic>;
      final salt = base64Decode(doc['salt'] as String);
      final envelope = Map<String, String>.from(doc['envelope'] as Map);

      // derive key and attempt decrypt to validate password
      final key = _deriveKey(pw, Uint8List.fromList(salt));
      _decryptEnvelope(key, envelope); // will throw if password wrong

      // password ok -> write file to app vault location (overwrite)
      final dest = await _vaultFile();
      await dest.writeAsString(_pickedRaw!, flush: true);

      // update state and UI
      _closeProcessingSafely();
      setState(() {
        _vaultExists = true;
      });

      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Imported'),
          content: const Text('Vault file imported and saved to app storage.'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
    } catch (e) {
      _closeProcessingSafely();
      final lower = e.toString().toLowerCase();
      final msg = lower.contains('hmac') || lower.contains('mismatch') || lower.contains('integrity') || lower.contains('wrong')
          ? 'Invalid vault password for selected file'
          : 'Failed to import vault file: $e';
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

    final fileName = _pickedPath == null ? 'No file selected' : _pickedPath!.split(Platform.pathSeparator).last;

    return Scaffold(
      appBar: AppBar(title: const Text('Import Vault File'), backgroundColor: Colors.black),
      backgroundColor: Colors.black,
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text('Selected: $fileName', style: const TextStyle(color: Colors.white70)),
          const SizedBox(height: 12),
          ElevatedButton.icon(
            onPressed: _isProcessing ? null : _pickVaultFile,
            icon: const Icon(Icons.folder_open, color: Colors.white),
            label: const Text('Choose file', style: TextStyle(color: Colors.white)),
            style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white24)),
          ),
          const SizedBox(height: 18),
          Form(
            key: _formKey,
            child: Column(children: [
              TextFormField(
                controller: _pwCtrl,
                obscureText: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Vault password (for selected file)',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
                validator: (v) => (v == null || v.isEmpty) ? 'Enter password' : null,
              ),
              const SizedBox(height: 16),
              SizedBox(
                height: 48,
                child: ElevatedButton.icon(
                  onPressed: _isProcessing ? null : _onImportPressed,
                  icon: const Icon(Icons.upload_file, color: Colors.white),
                  label: const Text('Import vault', style: TextStyle(color: Colors.white)),
                  style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white70)),
                ),
              ),
            ]),
          ),
          const SizedBox(height: 12),
          if (_vaultExists)
            const Text('A vault exists in this app. Importing will overwrite it if you confirm.', style: TextStyle(color: Colors.white70)),
          const SizedBox(height: 12),
          const Text('Imported file must be a valid encrypted vault file created by this app.', style: TextStyle(color: Colors.redAccent)),
        ]),
      ),
    );
  }
}
