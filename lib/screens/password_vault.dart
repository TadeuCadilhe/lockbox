// lib/screens/password_vault.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;

class PasswordVaultPage extends StatefulWidget {
  const PasswordVaultPage({Key? key}) : super(key: key);

  @override
  State<PasswordVaultPage> createState() => _PasswordVaultPageState();
}

class _PasswordVaultPageState extends State<PasswordVaultPage> {
  static const String vaultFileName = 'vault.lockbox';

  final _nameCtrl = TextEditingController();
  final _bodyCtrl = TextEditingController();

  bool _checking = true;
  bool _vaultExists = false;
  bool _saving = false;

  // loaded vault contents (decrypted) while session open
  Map<String, dynamic>? _vaultJson;
  String? _vaultPassword; // kept only while session unlocked (cleared on dispose/lock)

  @override
  void initState() {
    super.initState();
    _checkVault();
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _bodyCtrl.dispose();
    _clearSensitive(); // ensure we don't keep password in memory
    super.dispose();
  }

  Future<Directory> _appDir() async => await getApplicationDocumentsDirectory();
  Future<File> _vaultFile() async {
    final dir = await _appDir();
    return File('${dir.path}/$vaultFileName');
  }

  Future<void> _checkVault() async {
    final file = await _vaultFile();
    final exists = await file.exists();
    if (!mounted) return;
    setState(() {
      _vaultExists = exists;
      _checking = false;
    });
    if (!exists) {
      return;
    }
  }

  Future<bool> _loadVaultWithPassword(String password) async {
    try {
      final file = await _vaultFile();
      final raw = await file.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;
      final salt = base64Decode(doc['salt'] as String);
      final envelope = Map<String, String>.from(doc['envelope'] as Map);
      final key = VaultCrypto.deriveKey(password, Uint8List.fromList(salt));
      final vault = VaultCrypto.decryptJson(key, envelope);
      final safeVault = Map<String, dynamic>.from(vault);
      if (!safeVault.containsKey('notes') || safeVault['notes'] == null) {
        safeVault['notes'] = <Map<String, dynamic>>[];
      }
      if (!mounted) return true;
      setState(() {
        _vaultJson = safeVault;
        _vaultPassword = password;
      });
      return true;
    } catch (e) {
      return false;
    }
  }

  Future<void> _promptAndLoadVault() async {
    final pw = await _promptForPassword('Vault password');
    if (pw == null) return;
    setState(() => _saving = true);
    bool ok = false;
    try {
      ok = await _loadVaultWithPassword(pw);
    } finally {
      if (!mounted) return;
      setState(() => _saving = false);
    }
    if (!ok) {
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Invalid password'),
          content: const Text('Unable to open vault with the provided password.'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
    }
  }

  Future<String?> _promptForPassword(String label) async {
    final ctrl = TextEditingController();
    final key = GlobalKey<FormState>();
    String? result;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        title: Text(label),
        content: Form(
          key: key,
          child: TextFormField(
            controller: ctrl,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'Password'),
            validator: (v) => (v == null || v.isEmpty) ? 'Enter password' : null,
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('Cancel')),
          TextButton(
            onPressed: () {
              if (key.currentState?.validate() != true) return;
              result = ctrl.text;
              Navigator.of(context).pop();
            },
            child: const Text('OK'),
          ),
        ],
      ),
    );
    return result;
  }

  void _clearSensitive() {
    _vaultPassword = null;
    _vaultJson = null;
  }

  Future<void> _saveNote() async {
    final name = _nameCtrl.text.trim();
    final body = _bodyCtrl.text;
    if (name.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Provide a name for the entry')));
      return;
    }
    if (body.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Provide the text to store')));
      return;
    }
    if (body.length > 280) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Text exceeds 280 characters')));
      return;
    }

    if (_vaultJson == null || _vaultPassword == null) {
      await _promptAndLoadVault();
      if (_vaultJson == null || _vaultPassword == null) {
        return;
      }
    }

    setState(() => _saving = true);
    try {
      final notes = List<Map<String, dynamic>>.from(_vaultJson!['notes'] as List<dynamic>);
      final now = DateTime.now().toUtc().toIso8601String();
      final entry = {
        'id': _generateId(),
        'title': name,
        'body': body,
        'created_at': now,
        'updated_at': now,
      };
      notes.insert(0, entry);
      _vaultJson!['notes'] = notes;

      final file = await _vaultFile();
      final raw = await file.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;
      final salt = base64Decode(doc['salt'] as String);
      final key = VaultCrypto.deriveKey(_vaultPassword!, Uint8List.fromList(salt));
      final envelope = VaultCrypto.encryptJson(key, _vaultJson!);
      final stored = jsonEncode({'salt': base64Encode(salt), 'envelope': envelope});
      await file.writeAsString(stored, flush: true);

      _nameCtrl.clear();
      _bodyCtrl.clear();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Entry saved securely')));
    } catch (e) {
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(title: const Text('Error'), content: Text('Failed to save: $e'), actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))
        ]),
      );
    } finally {
      if (!mounted) return;
      setState(() => _saving = false);
    }
  }

  String _generateId() {
    final rnd = Random.secure();
    final bytes = List<int>.generate(12, (_) => rnd.nextInt(256));
    return base64UrlEncode(bytes);
  }

  Future<void> _openSavedPasswords() async {
    final pw = await _promptForPassword('Enter vault password to view saved entries');
    if (pw == null) return;
    setState(() => _saving = true);
    bool ok = false;
    try {
      ok = await _loadVaultWithPassword(pw);
    } finally {
      if (!mounted) return;
      setState(() => _saving = false);
    }
    if (!ok) {
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(
          title: const Text('Invalid password'),
          content: const Text('Wrong password. Cannot open saved entries.'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
      return;
    }

    final notes = List<Map<String, dynamic>>.from(_vaultJson!['notes'] as List<dynamic>);
    if (!mounted) return;
    Navigator.of(context).push(MaterialPageRoute(builder: (_) => _SavedListPage(notes: notes, parentPassword: _vaultPassword)));
  }

  @override
  Widget build(BuildContext context) {
    if (_checking || _saving) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    if (!_vaultExists) {
      return Scaffold(
        appBar: AppBar(title: const Text('Secure Notes')),
        body: const Center(child: Text('No vault found on this device. Create or import a vault first.')),
      );
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Secure Notes')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          const Text(
            '\nUse this to store any password or text inside your encrypted vault. Entries are encrypted on disk and can only be read after unlocking the vault with your password.\n',
            style: TextStyle(fontSize: 14),
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _nameCtrl,
            decoration: const InputDecoration(labelText: 'Name', border: OutlineInputBorder()),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _bodyCtrl,
            maxLength: 280,
            maxLines: 5,
            decoration: const InputDecoration(labelText: 'Text (max 280 chars)', border: OutlineInputBorder()),
          ),
          const SizedBox(height: 12),
          ElevatedButton.icon(
            onPressed: _saveNote,
            icon: const Icon(Icons.save),
            label: const Text('Save to vault'),
          ),
          const SizedBox(height: 12),
          ElevatedButton.icon(
            onPressed: _openSavedPasswords,
            icon: const Icon(Icons.lock_open),
            label: const Text('View saved notes'),
          ),
        ]),
      ),
    );
  }
}

/// Crypto helpers shared across the file
class VaultCrypto {
  static Uint8List deriveKey(String password, Uint8List salt, {int iterations = 100000}) {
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

  static Map<String, dynamic> decryptJson(Uint8List key, Map<String, String> envelope) {
    final ivBytes = base64Decode(envelope['iv']!);
    final ciphertext = base64Decode(envelope['ciphertext']!);
    final tag = base64Decode(envelope['tag']!);
    final hmac = crypto.Hmac(crypto.sha256, key);
    final expected = hmac.convert(Uint8List.fromList([...ivBytes, ...ciphertext])).bytes;
    if (!_constantTimeEquals(expected, tag)) {
      throw Exception('Vault integrity check failed (HMAC mismatch). Wrong password or corrupted file.');
    }
    final keyObj = encrypt_pkg.Key(key);
    final iv = encrypt_pkg.IV(ivBytes);
    final encrypter = encrypt_pkg.Encrypter(encrypt_pkg.AES(keyObj, mode: encrypt_pkg.AESMode.cbc));
    final decrypted = encrypter.decryptBytes(encrypt_pkg.Encrypted(ciphertext), iv: iv);
    final decoded = utf8.decode(decrypted);
    return jsonDecode(decoded) as Map<String, dynamic>;
  }

  static Map<String, String> encryptJson(Uint8List key, Map<String, dynamic> jsonObj) {
    final plain = utf8.encode(jsonEncode(jsonObj));
    final keyObj = encrypt_pkg.Key(key);
    final ivBytes = _randomBytes(16);
    final iv = encrypt_pkg.IV(ivBytes);
    final encrypter = encrypt_pkg.Encrypter(encrypt_pkg.AES(keyObj, mode: encrypt_pkg.AESMode.cbc));
    final encrypted = encrypter.encryptBytes(plain, iv: iv);
    final ciphertext = encrypted.bytes;
    final hmac = crypto.Hmac(crypto.sha256, key);
    final tagBytes = hmac.convert(Uint8List.fromList([...ivBytes, ...ciphertext])).bytes;
    return {
      'iv': base64Encode(ivBytes),
      'ciphertext': base64Encode(ciphertext),
      'tag': base64Encode(tagBytes),
    };
  }

  static Uint8List _randomBytes(int length) {
    final rnd = Random.secure();
    final bytes = List<int>.generate(length, (_) => rnd.nextInt(256));
    return Uint8List.fromList(bytes);
  }

  static bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff == 0;
  }
}

/// Saved list page with delete support
class _SavedListPage extends StatefulWidget {
  final List<Map<String, dynamic>> notes;
  final String? parentPassword;
  const _SavedListPage({Key? key, required this.notes, this.parentPassword}) : super(key: key);

  @override
  State<_SavedListPage> createState() => _SavedListPageState();
}

class _SavedListPageState extends State<_SavedListPage> {
  late List<Map<String, dynamic>> _notes;

  @override
  void initState() {
    super.initState();
    _notes = List<Map<String, dynamic>>.from(widget.notes);
  }

  String _short(String s) {
    if (s.length <= 30) return s;
    return '${s.substring(0, 20)}...';
  }

  Future<void> _copyAndNotify(BuildContext context, String text, String label) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$label copied')));
  }

  Future<String?> _promptForPasswordDialog(BuildContext context) async {
    final ctrl = TextEditingController();
    final key = GlobalKey<FormState>();
    String? result;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Vault password'),
        content: Form(
          key: key,
          child: TextFormField(
            controller: ctrl,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'Password'),
            validator: (v) => (v == null || v.isEmpty) ? 'Enter password' : null,
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
          TextButton(
            onPressed: () {
              if (key.currentState?.validate() != true) return;
              result = ctrl.text;
              Navigator.of(ctx).pop();
            },
            child: const Text('OK'),
          ),
        ],
      ),
    );
    return result;
  }

  Future<void> _deleteNoteConfirmed(BuildContext context, int index) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete entry'),
        content: const Text('Are you sure you want to delete this entry? This action cannot be undone.'),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.of(ctx).pop(true), child: const Text('Delete', style: TextStyle(color: Colors.red))),
        ],
      ),
    );
    if (confirm != true) return;

    setState(() {
      _notes.removeAt(index);
    });

    try {
      final file = File('${(await getApplicationDocumentsDirectory()).path}/vault.lockbox');
      final raw = await file.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;
      final salt = base64Decode(doc['salt'] as String);
      final envelope = Map<String, String>.from(doc['envelope'] as Map);

      String? password = widget.parentPassword;
      if (password == null) {
        password = await _promptForPasswordDialog(context);
        if (password == null) return;
      } else {
        // For safety ask password again if parentPassword was null or caller wants re-auth; here we reuse parentPassword if provided.
      }

      final key = VaultCrypto.deriveKey(password, Uint8List.fromList(salt));
      final vault = VaultCrypto.decryptJson(key, envelope);
      vault['notes'] = _notes;
      final newEnvelope = VaultCrypto.encryptJson(key, vault);
      final stored = jsonEncode({'salt': base64Encode(salt), 'envelope': newEnvelope});
      await file.writeAsString(stored, flush: true);
      if (!context.mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Entry deleted')));
    } catch (e) {
      if (!context.mounted) return;
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(title: const Text('Error'), content: Text('Failed to delete: $e'), actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('OK'))
        ]),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Saved entries')),
      body: _notes.isEmpty
          ? const Center(child: Text('No saved entries'))
          : ListView.separated(
        padding: const EdgeInsets.all(12),
        itemCount: _notes.length,
        separatorBuilder: (_, __) => const SizedBox(height: 8),
        itemBuilder: (context, index) {
          final n = _notes[index];
          final title = (n['title'] as String?) ?? '(no title)';
          final body = (n['body'] as String?) ?? '';
          return Card(
            margin: EdgeInsets.zero,
            child: ListTile(
              title: Text(title),
              subtitle: Text(_short(body)),
              trailing: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  IconButton(
                    icon: const Icon(Icons.copy),
                    onPressed: () => _copyAndNotify(context, body, 'Text'),
                  ),
                  IconButton(
                    icon: const Icon(Icons.delete),
                    onPressed: () => _deleteNoteConfirmed(context, index),
                    tooltip: 'Delete entry',
                  ),
                ],
              ),
              onTap: () => showDialog<void>(
                context: context,
                builder: (ctx) => AlertDialog(
                  title: Text(title),
                  content: SingleChildScrollView(child: Text(body)),
                  actions: [
                    TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Close')),
                    TextButton(
                      onPressed: () {
                        _copyAndNotify(ctx, body, 'Text');
                        Navigator.of(ctx).pop();
                      },
                      child: const Text('Copy'),
                    ),
                  ],
                ),
              ),
            ),
          );
        },
      ),
    );
  }
}
