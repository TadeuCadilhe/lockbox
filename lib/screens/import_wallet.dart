// lib/screens/import_wallet.dart
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;
import 'package:bip32/bip32.dart' as bip32;
import 'package:bitcoin_flutter/bitcoin_flutter.dart' as bitcoin;
import 'package:bs58check/bs58check.dart' as bs58check;

import '../services/wallet_tools.dart';

class ImportWalletPage extends StatefulWidget {
  const ImportWalletPage({Key? key}) : super(key: key);

  @override
  State<ImportWalletPage> createState() => _ImportWalletPageState();
}

class _ImportWalletPageState extends State<ImportWalletPage> {
  static const String vaultFileName = 'vault.lockbox';

  final _mnemonicCtrl = TextEditingController();
  final _passphraseCtrl = TextEditingController();
  final _nameCtrl = TextEditingController();
  final _formKey = GlobalKey<FormState>();

  bool _checkingVault = true;
  bool _vaultExists = false;
  String? _vaultPassword;
  bool _isProcessing = false;
  List<Map<String, dynamic>> _wallets = [];

  @override
  void initState() {
    super.initState();
    _checkVaultExists();
  }

  @override
  void dispose() {
    _mnemonicCtrl.dispose();
    _passphraseCtrl.dispose();
    _nameCtrl.dispose();
    super.dispose();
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

  bool _constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff == 0;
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

  Future<Map<String, dynamic>> _readVaultDoc() async {
    final file = await _vaultFile();
    final raw = await file.readAsString();
    return jsonDecode(raw) as Map<String, dynamic>;
  }

  Future<bool> _loadVaultWithPassword(String password) async {
    try {
      final doc = await _readVaultDoc();
      final salt = base64Decode(doc['salt'] as String);
      final envelope = Map<String, String>.from(doc['envelope'] as Map);
      final key = _deriveKey(password, Uint8List.fromList(salt));
      final vault = _decryptJson(key, envelope);
      final wallets = List<Map<String, dynamic>>.from(vault['wallets'] as List<dynamic>);
      if (!mounted) return true;
      setState(() {
        _wallets = wallets;
        _vaultPassword = password;
      });
      return true;
    } catch (_) {
      return false;
    }
  }

  Future<String?> _promptForPassword() async {
    final ctrl = TextEditingController();
    final formKey = GlobalKey<FormState>();
    String? result;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Open Vault'),
        content: Form(
          key: formKey,
          child: TextFormField(
            controller: ctrl,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'Vault password'),
            validator: (v) => (v == null || v.isEmpty) ? 'Enter password' : null,
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('Cancel')),
          TextButton(
            onPressed: () {
              if (formKey.currentState?.validate() != true) return;
              result = ctrl.text;
              Navigator.of(ctx).pop();
            },
            child: const Text('Open'),
          ),
        ],
      ),
    );
    return result;
  }

  Future<void> _saveVault() async {
    if (_vaultPassword == null) throw Exception('No vault password');
    final file = await _vaultFile();
    final doc = await _readVaultDoc();
    final salt = base64Decode(doc['salt'] as String);
    final key = _deriveKey(_vaultPassword!, Uint8List.fromList(salt));
    final initial = {
      'wallets': _wallets,
      'created_at': DateTime.now().toUtc().toIso8601String(),
      'version': 1,
    };
    final envelope = _encryptJson(key, initial);
    final stored = jsonEncode({'salt': base64Encode(salt), 'envelope': envelope});
    await file.writeAsString(stored, flush: true);
  }

  Future<void> _showProcessingModal(String message) {
    return showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => WillPopScope(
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

  String _normalizeMnemonic(String inText) {
    return inText.trim().toLowerCase().replaceAll(RegExp(r'\s+'), ' ');
  }

  bool _validateMnemonicWords(String mnemonic) {
    final words = mnemonic.split(' ');
    return words.length >= 12 && words.length <= 24;
  }

  Future<void> _onImportPressed() async {
    if (_isProcessing) return;
    if (!_formKey.currentState!.validate()) return;

    final rawMnemonic = _normalizeMnemonic(_mnemonicCtrl.text);
    if (!_validateMnemonicWords(rawMnemonic)) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Mnemonic must be 12 to 24 words')));
      return;
    }

    final passphrase = _passphraseCtrl.text;
    String name = _nameCtrl.text.trim();
    if (name.isEmpty) {
      name = 'Imported ${DateTime.now().toIso8601String()}';
    }

    if (!_vaultExists) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No vault found. Create a vault first.')));
      return;
    }
    if (_vaultPassword == null) {
      final pw = await _promptForPassword();
      if (pw == null) return;
      final ok = await _loadVaultWithPassword(pw);
      if (!ok) {
        await showDialog<void>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: const Text('Invalid password'),
            content: const Text('Unable to open vault with the provided password.'),
            actions: [TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('OK'))],
          ),
        );
        return;
      }
    }

    try {
      setState(() => _isProcessing = true);
      _showProcessingModal('Importing wallet...');

      final seed = _mnemonicToSeedForImport(rawMnemonic, passphrase);
      final derivation = _deriveFromSeed(seed);

      final walletEntry = {
        'name': name,
        'seed': rawMnemonic,
        'derived': {
          'xprv': derivation['xprv'],
          'xpub': derivation['xpub'],
          'first_address': derivation['first_address'],
        },
        'created_at': DateTime.now().toUtc().toIso8601String(),
        'bip': 'bip84',
        'passphrase_protected': passphrase.isNotEmpty,
      };

      _wallets.add(walletEntry);
      await _saveVault();

      if (!mounted) return;
      Navigator.of(context).pop(); // close modal
      setState(() {
        _isProcessing = false;
        _mnemonicCtrl.clear();
        _passphraseCtrl.clear();
        _nameCtrl.clear();
      });
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Wallet imported')));
    } catch (e) {
      if (mounted) Navigator.of(context).pop();
      setState(() => _isProcessing = false);
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Error'),
          content: Text('Failed to import wallet: $e'),
          actions: [TextButton(onPressed: () => Navigator.of(ctx).pop(), child: const Text('OK'))],
        ),
      );
    }
  }

  // Implement PBKDF2-HMAC-SHA512 to derive seed from mnemonic+passphrase (BIP39)
  Uint8List _mnemonicToSeedForImport(String mnemonic, String passphrase) {
    final password = utf8.encode(mnemonic);
    final saltStr = 'mnemonic' + passphrase;
    final salt = utf8.encode(saltStr);
    final iterations = 2048;
    final dkLen = 64;
    final hmac = (List<int> key, List<int> data) => crypto.Hmac(crypto.sha512, key).convert(data).bytes;

    List<int> _int32BE(int i) => [
      (i >> 24) & 0xff,
      (i >> 16) & 0xff,
      (i >> 8) & 0xff,
      i & 0xff,
    ];

    final blockCount = (dkLen + 64 - 1) ~/ 64;
    final derived = <int>[];

    for (var blockIndex = 1; blockIndex <= blockCount; blockIndex++) {
      final saltInt = <int>[]..addAll(salt)..addAll(_int32BE(blockIndex));
      var u = hmac(password, saltInt);
      final t = List<int>.from(u);
      for (var i = 1; i < iterations; i++) {
        u = hmac(password, u);
        for (var j = 0; j < t.length; j++) t[j] ^= u[j];
      }
      derived.addAll(t);
    }

    return Uint8List.fromList(derived.sublist(0, dkLen));
  }

  // Derive BIP84 account xprv/xpub and first address from seed.
  Map<String, String> _deriveFromSeed(Uint8List seed) {
    final root = bip32.BIP32.fromSeed(seed);
    final purpose = root.deriveHardened(84);
    final coin = purpose.deriveHardened(0);
    final account = coin.deriveHardened(0);
    final external = account.derive(0).derive(0);
    final pubKey = external.publicKey!;
    final network = bitcoin.bitcoin;
    final p2wpkh = bitcoin.P2WPKH(data: bitcoin.PaymentData(pubkey: pubKey), network: network);
    final address = p2wpkh.data!.address!;
    final xprv = external.toBase58();
    final accountXpub = account.neutered().toBase58();
    final zpub = _convertXpubToZpubLocal(accountXpub);
    return {'xprv': xprv, 'xpub': zpub, 'first_address': address};
  }

  // Minimal base58check conversion helper to swap xpub -> zpub
  String _convertXpubToZpubLocal(String xpub) {
    try {
      final decoded = bs58check.decode(xpub);
      if (decoded.length < 4) return xpub;
      final zpubVersion = <int>[0x04, 0xb2, 0x47, 0x46];
      final newBytes = Uint8List.fromList([...zpubVersion, ...decoded.sublist(4)]);
      return bs58check.encode(newBytes);
    } catch (_) {
      return xpub;
    }
  }

  // -----------------------
  // UI: build method
  // -----------------------
  @override
  Widget build(BuildContext context) {
    if (_checkingVault) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Import Wallet'), backgroundColor: Colors.black),
      backgroundColor: Colors.black,
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: _vaultExists
            ? SingleChildScrollView(
          child: Form(
            key: _formKey,
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              const Text('Paste your mnemonic (12-24 words):', style: TextStyle(color: Colors.white70)),
              const SizedBox(height: 8),
              TextFormField(
                controller: _mnemonicCtrl,
                style: const TextStyle(color: Colors.white),
                maxLines: 3,
                decoration: const InputDecoration(
                  hintText: 'word1 word2 ...',
                  hintStyle: TextStyle(color: Colors.white30),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
                validator: (v) {
                  if (v == null || v.trim().isEmpty) return 'Enter mnemonic words';
                  final norm = _normalizeMnemonic(v);
                  if (!_validateMnemonicWords(norm)) return 'Mnemonic must be 12 to 24 words';
                  return null;
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _passphraseCtrl,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Optional passphrase',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _nameCtrl,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  labelText: 'Wallet name (optional)',
                  labelStyle: TextStyle(color: Colors.white70),
                  enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                ),
              ),
              const SizedBox(height: 20),
              SizedBox(
                width: double.infinity,
                height: 48,
                child: ElevatedButton(
                  onPressed: _isProcessing ? null : _onImportPressed,
                  style: ElevatedButton.styleFrom(
                    backgroundColor: Colors.black,
                    side: const BorderSide(color: Colors.white70, width: 1.2),
                  ),
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: const [
                      Icon(Icons.input, color: Colors.white, size: 20),
                      SizedBox(width: 10),
                      Text('Import', style: TextStyle(color: Colors.white)),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 12),
              const Text(
                'Warning: importing a mnemonic will store it encrypted inside the vault. Anyone with the vault password can access it.',
                style: TextStyle(color: Colors.redAccent),
              ),
              const SizedBox(height: 12),
              ElevatedButton(
                onPressed: () async {
                  // quick vault password prompt to preload vault if user wants
                  final pw = await _promptForPassword();
                  if (pw == null) return;
                  await _loadVaultWithPassword(pw);
                  if (mounted) setState(() {});
                },
                style: ElevatedButton.styleFrom(backgroundColor: Colors.black, side: const BorderSide(color: Colors.white24)),
                child: const Text('Open vault now', style: TextStyle(color: Colors.white)),
              ),
            ]),
          ),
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
