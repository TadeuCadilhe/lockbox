// lib/screens/create_wallet.dart
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';
import 'dart:io';
import 'dart:async';

import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;

import '../services/wallet_tools.dart';

class CreateWalletPage extends StatefulWidget {
  const CreateWalletPage({Key? key}) : super(key: key);

  @override
  State<CreateWalletPage> createState() => _CreateWalletPageState();
}

class _CreateWalletPageState extends State<CreateWalletPage> {
  static const String vaultFileName = 'vault.lockbox';

  bool _checkingVault = true;
  bool _vaultExists = false;
  String? _vaultPassword;
  bool _isProcessing = false;

  @override
  void initState() {
    super.initState();
    _checkVaultExists();
  }

  Future<Directory> _appDir() async => await getApplicationDocumentsDirectory();

  Future<File> _vaultFile() async {
    final dir = await _appDir();
    return File('${dir.path}/$vaultFileName');
  }

  Future<void> _checkVaultExists() async {
    final file = await _vaultFile();
    final exists = await file.exists();
    if (!mounted) return;
    setState(() {
      _vaultExists = exists;
      _checkingVault = false;
    });
  }

  Uint8List _randomBytes(int length) {
    final rnd = Random.secure();
    final bytes = List<int>.generate(length, (_) => rnd.nextInt(256));
    return Uint8List.fromList(bytes);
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

  Map<String, String> _encryptJson(Uint8List key, Map<String, dynamic> jsonObj) {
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

  Map<String, dynamic> _decryptJson(Uint8List key, Map<String, String> envelope) {
    final keyObj = encrypt_pkg.Key(key);
    final ivBytes = base64Decode(envelope['iv']!);
    final ciphertext = base64Decode(envelope['ciphertext']!);
    final tag = base64Decode(envelope['tag']!);
    final hmac = crypto.Hmac(crypto.sha256, key);
    final expected = hmac.convert(Uint8List.fromList([...ivBytes, ...ciphertext])).bytes;
    if (!_constantTimeEquals(expected, tag)) {
      throw Exception('Vault integrity check failed (HMAC mismatch). Wrong password or corrupted file.');
    }
    final iv = encrypt_pkg.IV(ivBytes);
    final encrypter = encrypt_pkg.Encrypter(encrypt_pkg.AES(keyObj, mode: encrypt_pkg.AESMode.cbc));
    final decrypted = encrypter.decryptBytes(encrypt_pkg.Encrypted(ciphertext), iv: iv);
    final decoded = utf8.decode(decrypted);
    return jsonDecode(decoded) as Map<String, dynamic>;
  }

  bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  Future<void> _createEmptyVault(String password) async {
    final file = await _vaultFile();
    final salt = _randomBytes(16);
    final key = _deriveKey(password, Uint8List.fromList(salt));
    final initial = {
      'wallets': <Map<String, dynamic>>[],
      'created_at': DateTime.now().toUtc().toIso8601String(),
      'version': 1,
    };
    final envelope = _encryptJson(key, initial);
    final stored = jsonEncode({
      'salt': base64Encode(salt),
      'envelope': envelope,
    });
    await file.writeAsString(stored, flush: true);
  }

  Future<Map<String, dynamic>> _loadVaultWithPassword(String password) async {
    final file = await _vaultFile();
    final raw = await file.readAsString();
    final doc = jsonDecode(raw) as Map<String, dynamic>;
    final salt = base64Decode(doc['salt'] as String);
    final envelope = Map<String, String>.from(doc['envelope'] as Map);
    final key = _deriveKey(password, Uint8List.fromList(salt));
    final vault = _decryptJson(key, envelope);
    return {'vault': vault, 'key': base64Encode(key), 'salt': base64Encode(salt)};
  }

  Future<void> _saveVaultWithPassword(String password, Map<String, dynamic> vault) async {
    final file = await _vaultFile();
    final raw = await file.readAsString();
    final doc = jsonDecode(raw) as Map<String, dynamic>;
    final salt = base64Decode(doc['salt'] as String);
    final key = _deriveKey(password, Uint8List.fromList(salt));
    final envelope = _encryptJson(key, vault);
    final stored = jsonEncode({
      'salt': base64Encode(salt),
      'envelope': envelope,
    });
    await file.writeAsString(stored, flush: true);
  }

  void _setProcessing(bool v) {
    if (!mounted) return;
    setState(() => _isProcessing = v);
  }

  Future<void> _showProcessingModal([String message = 'Please wait...']) {
    return showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (context) => WillPopScope(
        onWillPop: () async => false,
        child: Center(
          child: SizedBox(
            width: 200,
            height: 140,
            child: Card(
              color: Colors.black87,
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8), side: const BorderSide(color: Colors.white12)),
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  mainAxisAlignment: MainAxisAlignment.center,
                  children: [
                    const CircularProgressIndicator(),
                    const SizedBox(height: 12),
                    Text(message, style: const TextStyle(color: Colors.white)),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_checkingVault) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    return _vaultExists ? _buildCreateWalletForm() : _buildCreateVaultPrompt();
  }

  Widget _buildCreateVaultPrompt() {
    final _pwController = TextEditingController();
    final _pwConfirmController = TextEditingController();
    final _formKey = GlobalKey<FormState>();
    return Scaffold(
      appBar: AppBar(title: const Text('lockbox'), backgroundColor: Colors.black),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          children: [
            const SizedBox(height: 8),
            const Text(
              'No vault found. You must create a vault password to store wallets securely.',
              style: TextStyle(color: Colors.white),
            ),
            const SizedBox(height: 16),
            Form(
              key: _formKey,
              child: Column(children: [
                TextFormField(
                  controller: _pwController,
                  obscureText: true,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(
                    labelText: 'Vault Password',
                    labelStyle: TextStyle(color: Colors.white70),
                    enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                  ),
                  validator: (v) {
                    if (v == null || v.length < 8) return 'Password must be at least 8 characters';
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _pwConfirmController,
                  obscureText: true,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(
                    labelText: 'Confirm Password',
                    labelStyle: TextStyle(color: Colors.white70),
                    enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                  ),
                  validator: (v) {
                    if (v == null || v != _pwController.text) return 'Passwords do not match';
                    return null;
                  },
                ),
                const SizedBox(height: 20),
                _buildCreateButton(() async {
                  if (_formKey.currentState?.validate() != true) return;
                  final pw = _pwController.text;
                  try {
                    _setProcessing(true);
                    // show modal (do not await) so we can run async work then pop it
                    _showProcessingModal('Creating vault...');
                    await _createEmptyVault(pw);
                    _setProcessing(false);
                    // close modal
                    if (mounted) Navigator.of(context).pop();
                    setState(() {
                      _vaultExists = true;
                      _vaultPassword = pw;
                    });
                    await showDialog<void>(
                      context: context,
                      builder: (context) => AlertDialog(
                        title: const Text('Vault created'),
                        content: const Text('Your vault file was created and encrypted.'),
                        actions: [
                          TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK')),
                        ],
                      ),
                    );
                  } catch (e) {
                    _setProcessing(false);
                    if (mounted) Navigator.of(context).pop();
                    await showDialog<void>(
                      context: context,
                      builder: (context) => AlertDialog(
                        title: const Text('Error'),
                        content: Text('Failed to create vault: $e'),
                        actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
                      ),
                    );
                  }
                }),
              ]),
            ),
          ],
        ),
      ),
      backgroundColor: Colors.black,
    );
  }

  Widget _buildCreateWalletForm() {
    final _nameController = TextEditingController();
    final _passphraseController = TextEditingController();
    final _formKey = GlobalKey<FormState>();

    return Scaffold(
      appBar: AppBar(title: const Text('lockbox'), backgroundColor: Colors.black),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(children: [
          const Text('Create Wallet', style: TextStyle(color: Colors.white, fontSize: 18)),
          const SizedBox(height: 12),
          Form(
            key: _formKey,
            child: Column(children: [
              TextFormField(
                controller: _nameController,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Wallet name',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
                validator: (v) => (v == null || v.isEmpty) ? 'Enter a wallet name' : null,
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _passphraseController,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Optional passphrase (BIP39)',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
              ),
              const SizedBox(height: 20),
              _buildCreateButton(() async {
                if (_formKey.currentState?.validate() != true) return;
                if (_vaultPassword == null) {
                  final pw = await _askForVaultPassword();
                  if (pw == null) return;
                  _vaultPassword = pw;
                }
                final name = _nameController.text.trim();
                final passphrase = _passphraseController.text;

                try {
                  _setProcessing(true);
                  _showProcessingModal('Creating wallet...');
                  // run generation & save in microtask to keep UI responsive
                  final created = await Future.microtask(() => generateBip84(passphrase: passphrase, words: 12));
                  final vaultDoc = await _loadVaultWithPassword(_vaultPassword!);
                  final vault = vaultDoc['vault'] as Map<String, dynamic>;
                  final walletEntry = {
                    'name': name,
                    'seed': created.mnemonic,
                    'derived': {
                      'xprv': created.xprv,
                      'xpub': created.xpub,
                      'first_address': created.firstAddress
                    },
                    'created_at': DateTime.now().toUtc().toIso8601String(),
                    'bip': 'bip84',
                    'passphrase_protected': (passphrase.isNotEmpty),
                  };
                  final wallets = List<Map<String, dynamic>>.from(vault['wallets'] as List<dynamic>);
                  wallets.add(walletEntry);
                  vault['wallets'] = wallets;
                  await _saveVaultWithPassword(_vaultPassword!, vault);

                  _setProcessing(false);
                  if (mounted) Navigator.of(context).pop(); // close modal

                  // Navigate to mnemonic reveal screen
                  await Navigator.push<void>(
                    context,
                    MaterialPageRoute(
                      builder: (context) => ShowMnemonicScreen(
                        mnemonic: created.mnemonic,
                        passphraseUsed: passphrase.isNotEmpty,
                        walletName: name,
                      ),
                    ),
                  );

                  // After user confirms/back from reveal, show success dialog
                  await showDialog<void>(
                    context: context,
                    builder: (context) => AlertDialog(
                      title: const Text('Wallet saved'),
                      content: Text('Wallet "$name" was saved to vault.'),
                      actions: [
                        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK')),
                      ],
                    ),
                  );
                } catch (e) {
                  _setProcessing(false);
                  if (mounted) Navigator.of(context).pop(); // ensure modal closed
                  await showDialog<void>(
                    context: context,
                    builder: (context) => AlertDialog(
                      title: const Text('Error'),
                      content: Text('Error saving wallet to vault: $e'),
                      actions: [
                        TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK')),
                      ],
                    ),
                  );
                }
              }),
            ]),
          ),
        ]),
      ),
      backgroundColor: Colors.black,
    );
  }

  Widget _buildCreateButton(VoidCallback onPressed) {
    const terminalFont = 'monospace';
    return SizedBox(
      width: double.infinity,
      height: 48,
      child: ElevatedButton(
        onPressed: _isProcessing ? null : onPressed,
        style: ElevatedButton.styleFrom(
          backgroundColor: Colors.black,
          side: const BorderSide(color: Colors.white70, width: 1.2),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
          elevation: 6,
          shadowColor: Colors.white10,
          padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 16),
        ),
        child: Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: const [
            Icon(Icons.vpn_key, color: Colors.white, size: 20),
            SizedBox(width: 10),
            Text('Create',
                style: TextStyle(
                  color: Colors.white,
                  fontFamily: terminalFont,
                  fontSize: 16,
                  letterSpacing: 1.0,
                )),
          ],
        ),
      ),
    );
  }

  Future<String?> _askForVaultPassword() async {
    final ctrl = TextEditingController();
    final key = GlobalKey<FormState>();
    String? result;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Enter vault password'),
        content: Form(
          key: key,
          child: TextFormField(
            controller: ctrl,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'Vault password'),
            validator: (v) {
              if (v == null || v.isEmpty) return 'Enter password';
              return null;
            },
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
}

/// Screen that reveals the mnemonic and provides copy/confirm actions.
class ShowMnemonicScreen extends StatelessWidget {
  final String mnemonic;
  final bool passphraseUsed;
  final String walletName;
  const ShowMnemonicScreen({
    Key? key,
    required this.mnemonic,
    required this.passphraseUsed,
    required this.walletName,
  }) : super(key: key);

  Future<void> _copyToClipboard(BuildContext context) async {
    await Clipboard.setData(ClipboardData(text: mnemonic));
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Mnemonic copied to clipboard')));
  }

  Future<void> _saveToFile(BuildContext context) async {
    try {
      final dir = await getApplicationDocumentsDirectory();
      final file = File('${dir.path}/$walletName-mnemonic.txt');
      await file.writeAsString(mnemonic, flush: true);
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Saved to ${file.path}')));
    } catch (e) {
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Failed to save: $e')));
    }
  }

  @override
  Widget build(BuildContext context) {
    const terminalFont = 'monospace';
    final words = mnemonic.split(RegExp(r'\s+'));
    return Scaffold(
      appBar: AppBar(
        title: const Text('Backup Seed'),
        backgroundColor: Colors.black,
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          const Text(
            'Write down these words in order and keep them in a safe place.',
            style: TextStyle(color: Colors.white70),
          ),
          const SizedBox(height: 12),
          Card(
            color: Colors.black,
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8), side: const BorderSide(color: Colors.white24)),
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Wrap(
                spacing: 8,
                runSpacing: 8,
                children: List.generate(words.length, (i) {
                  return Container(
                    padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 10),
                    decoration: BoxDecoration(color: Colors.white10, borderRadius: BorderRadius.circular(6)),
                    child: Text('${i + 1}. ${words[i]}', style: const TextStyle(color: Colors.white, fontFamily: terminalFont)),
                  );
                }),
              ),
            ),
          ),
          const SizedBox(height: 12),
          if (passphraseUsed)
            const Text(
              'This wallet is protected with an additional passphrase. Keep that passphrase safe as well.',
              style: TextStyle(color: Colors.white70),
            ),
          const SizedBox(height: 12),
          const Text(
            'Warning: anyone with these words (and passphrase if used) can control your funds. Do not share digitally unless you understand the risks.',
            style: TextStyle(color: Colors.redAccent),
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: () => _copyToClipboard(context),
                  icon: const Icon(Icons.copy, color: Colors.white),
                  label: const Text('Copy', style: TextStyle(color: Colors.white)),
                  style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white70)),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: ElevatedButton.icon(
                  onPressed: () async {
                    await _saveToFile(context);
                  },
                  icon: const Icon(Icons.save, color: Colors.white),
                  label: const Text('Save to file', style: TextStyle(color: Colors.white)),
                  style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white70)),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          ElevatedButton(
            onPressed: () {
              // Confirmed that user wrote/copied the seed. Return to menu.
              Navigator.of(context).pop();
            },
            child: const Text('I have backed up the seed', style: TextStyle(color: Colors.white)),
            style: ElevatedButton.styleFrom(backgroundColor: Colors.green, padding: const EdgeInsets.symmetric(vertical: 12)),
          ),
        ]),
      ),
      backgroundColor: Colors.black,
    );
  }
}
