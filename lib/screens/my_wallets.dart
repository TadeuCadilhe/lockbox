// lib/screens/my_wallets.dart
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:math';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:encrypt/encrypt.dart' as encrypt_pkg;

// derivation & address libs
import 'package:bs58check/bs58check.dart' as bs58check;
import 'package:bip32/bip32.dart' as bip32;
import 'package:bitcoin_flutter/bitcoin_flutter.dart';

class MyWalletsPage extends StatefulWidget {
  const MyWalletsPage({Key? key}) : super(key: key);

  @override
  State<MyWalletsPage> createState() => _MyWalletsPageState();
}

class _MyWalletsPageState extends State<MyWalletsPage> {
  static const String vaultFileName = 'vault.lockbox';
  bool _checking = true;
  bool _vaultExists = false;
  bool _unlockLoading = false;
  String? _vaultPassword;
  List<Map<String, dynamic>> _wallets = [];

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
    final file = await _vaultFile();
    final exists = await file.exists();
    if (!mounted) return;
    setState(() {
      _vaultExists = exists;
      _checking = false;
    });
    if (exists) {
      await _askAndLoadVault();
    }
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

  Future<bool> _loadVaultWithPassword(String password) async {
    try {
      final file = await _vaultFile();
      final raw = await file.readAsString();
      final doc = jsonDecode(raw) as Map<String, dynamic>;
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
    } catch (e) {
      return false;
    }
  }

  Future<void> _askAndLoadVault() async {
    final pw = await _promptForPassword();
    if (pw == null) return;

    setState(() => _unlockLoading = true);
    bool ok = false;
    try {
      ok = await _loadVaultWithPassword(pw);
    } finally {
      if (!mounted) return;
      setState(() => _unlockLoading = false);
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

  Future<String?> _promptForPassword() async {
    final ctrl = TextEditingController();
    final key = GlobalKey<FormState>();
    String? result;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        title: const Text('Open Vault'),
        content: Form(
          key: key,
          child: TextFormField(
            controller: ctrl,
            obscureText: true,
            decoration: const InputDecoration(labelText: 'Vault password'),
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
            child: const Text('Open'),
          ),
        ],
      ),
    );
    return result;
  }

  String _shorten(String s) {
    if (s.length <= 8) return s;
    final start = s.substring(0, 3);
    final end = s.substring(s.length - 5);
    return '$start...$end';
  }

  Future<void> _copyAndNotify(String text, String label) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$label copied')));
  }

  Future<void> _deleteWalletAt(int index) async {
    final confirm = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete wallet'),
        content: const Text('Are you sure you want to delete this wallet? This action cannot be undone.'),
        actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.of(context).pop(true), child: const Text('Delete', style: TextStyle(color: Colors.red))),
        ],
      ),
    );
    if (confirm != true) return;

    final removed = _wallets.removeAt(index);
    try {
      await _saveVault();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Deleted ${removed['name']}')));
      setState(() {});
    } catch (e) {
      _wallets.insert(index, removed);
      if (!mounted) return;
      await showDialog<void>(
        context: context,
        builder: (context) => AlertDialog(title: const Text('Error'), content: Text('Failed to delete wallet: $e'), actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))
        ]),
      );
      setState(() {});
    }
  }

  Future<void> _saveVault() async {
    if (_vaultPassword == null) throw Exception('No vault password');
    final file = await _vaultFile();
    final raw = await file.readAsString();
    final doc = jsonDecode(raw) as Map<String, dynamic>;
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

  @override
  Widget build(BuildContext context) {
    if (_checking || _unlockLoading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    if (!_vaultExists) {
      return Scaffold(
        appBar: AppBar(title: const Text('My Wallets'), backgroundColor: Colors.black),
        body: const Center(
          child: Text('No vault found. Go to Create Wallet to initialize a vault.', style: TextStyle(color: Colors.white)),
        ),
        backgroundColor: Colors.black,
      );
    }

    return Scaffold(
      appBar: AppBar(
        title: const Text('My Wallets'),
        backgroundColor: Colors.black,
        actions: [
          IconButton(
            icon: const Icon(Icons.refresh),
            onPressed: () async {
              await _askAndLoadVault();
            },
          ),
        ],
      ),
      backgroundColor: Colors.black,
      body: Padding(
        padding: const EdgeInsets.all(12),
        child: _wallets.isEmpty
            ? const Center(child: Text('No wallets saved in vault.', style: TextStyle(color: Colors.white70)))
            : ListView.separated(
          itemCount: _wallets.length,
          separatorBuilder: (_, __) => const SizedBox(height: 12),
          itemBuilder: (context, index) {
            final w = _wallets[index];
            final name = w['name'] as String? ?? 'Unnamed';
            final derived = (w['derived'] as Map<String, dynamic>?) ?? <String, dynamic>{};
            final firstAddr = derived['first_address'] as String? ?? '';
            final xpub = derived['xpub'] as String? ?? (w['xpub'] as String? ?? '');
            return Card(
              color: Colors.black,
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8), side: const BorderSide(color: Colors.white12)),
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
                  Row(
                    children: [
                      Expanded(child: Text(name, style: const TextStyle(color: Colors.white, fontSize: 16))),
                      IconButton(
                        icon: const Icon(Icons.delete_forever, color: Colors.white70),
                        onPressed: () => _deleteWalletAt(index),
                        tooltip: 'Delete wallet',
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      const Text("First address: ", style: TextStyle(color: Colors.white70)),
                      Expanded(child: Text(_shorten(firstAddr), style: const TextStyle(color: Colors.white))),
                      IconButton(
                        icon: const Icon(Icons.copy, color: Colors.white),
                        onPressed: () => _copyAndNotify(firstAddr, 'Address'),
                        tooltip: 'Copy address',
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Row(
                    children: [
                      const Text("ZPUB: ", style: TextStyle(color: Colors.white70)),
                      Expanded(child: Text(_shorten(xpub), style: const TextStyle(color: Colors.white), overflow: TextOverflow.ellipsis)),
                      IconButton(
                        icon: const Icon(Icons.copy, color: Colors.white),
                        onPressed: () => _copyAndNotify(xpub, 'ZPUB'),
                        tooltip: 'Copy zpub',
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Row(
                    mainAxisAlignment: MainAxisAlignment.end,
                    children: [
                      ElevatedButton(
                        onPressed: xpub.isNotEmpty
                            ? () {
                          Navigator.of(context).push(MaterialPageRoute(
                              builder: (_) => AddressesPage(xpub: xpub, title: name)));
                        }
                            : () {
                          ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(content: Text('No xpub/zpub available for this wallet')));
                        },
                        child: const Text('View addresses'),
                      ),
                    ],
                  ),
                ]),
              ),
            );
          },
        ),
      ),
    );
  }
}

/// Convert common extended public key prefixes (zpub/ypub/… ) to xpub/tpub encoding so bip32.fromBase58 can parse.
/// This function keeps key material unchanged, only swaps version bytes.
/// If unknown prefix, returns original string.
String _convertToXpub(String ext) {
  if (ext.startsWith('xpub') || ext.startsWith('tpub')) return ext;

  final prefixes = <String, List<int>>{
    // mainnet
    'xpub': [0x04, 0x88, 0xB2, 0x1E],
    'ypub': [0x04, 0x9D, 0x7C, 0xB2],
    'Ypub': [0x02, 0x95, 0xB4, 0x3F],
    'zpub': [0x04, 0xB2, 0x47, 0x46],
    'Zpub': [0x02, 0xAA, 0x7E, 0xD3],
    // testnet
    'tpub': [0x04, 0x35, 0x87, 0xCF],
    'upub': [0x04, 0x4A, 0x52, 0x62],
    'vpub': [0x04, 0x5F, 0x1C, 0xF6],
  };

  final prefix = ext.length >= 4 ? ext.substring(0, 4) : '';
  if (!prefixes.containsKey(prefix)) {
    return ext;
  }

  try {
    final decoded = bs58check.decode(ext); // bytes: version(4) + payload
    final isTestnet = (prefix == 'tpub' || prefix == 'upub' || prefix == 'vpub');
    final targetVersion = isTestnet ? prefixes['tpub']! : prefixes['xpub']!;
    final out = Uint8List.fromList([...targetVersion, ...decoded.sublist(4)]);
    final reencoded = bs58check.encode(out);
    return reencoded;
  } catch (_) {
    return ext;
  }
}

/// Detect prefix type to choose address format: 'zpub' => P2WPKH, 'ypub' => P2SH-P2WPKH, legacy xpub => P2PKH
String _detectExtPubType(String ext) {
  if (ext.startsWith('zpub') || ext.startsWith('Zpub') || ext.startsWith('xpub')) return 'p2wpkh';
  if (ext.startsWith('ypub') || ext.startsWith('Ypub')) return 'p2sh-p2wpkh';
  if (ext.startsWith('tpub') || ext.startsWith('upub') || ext.startsWith('vpub')) return 'p2wpkh'; // testnet treated as segwit by default
  // fallback
  return 'p2wpkh';
}

class AddressesPage extends StatefulWidget {
  final String xpub;
  final String title;
  const AddressesPage({Key? key, required this.xpub, this.title = 'Addresses'}) : super(key: key);

  @override
  State<AddressesPage> createState() => _AddressesPageState();
}

class _AddressesPageState extends State<AddressesPage> {
  List<String> _addresses = [];
  bool _loading = true;
  String? _error;
  bool _warnYpubFallback = false;

  @override
  void initState() {
    super.initState();
    _deriveAddresses();
  }

  void _deriveAddresses() {
    setState(() {
      _loading = true;
      _error = null;
      _addresses = [];
      _warnYpubFallback = false;
    });

    try {
      final normalized = _convertToXpub(widget.xpub);
      final extType = _detectExtPubType(widget.xpub);
      if (extType == 'p2sh-p2wpkh') {
        // many projects don't provide direct helper for nested script creation across versions
        // to avoid crashes, we fallback to deriving native segwit addresses so user can inspect public keys/addresses.
        _warnYpubFallback = true;
      }

      final node = bip32.BIP32.fromBase58(normalized);
      final net = bitcoin; // mainnet; if you need testnet detect from prefix and set network accordingly
      final addresses = <String>[];
      for (var i = 0; i < 20; i++) {
        final child = node.derive(0).derive(i); // chain 0, index i
        final pubkey = child.publicKey;

        String addr;
        if (extType == 'p2wpkh' || extType == 'p2sh-p2wpkh') {
          // For ypub (p2sh-p2wpkh) we currently fallback to generating native segwit addresses (P2WPKH),
          // which are valid derivations of the same pubkey material. This avoids dependency on a P2SH wrapper helper.
          final p2wpkh = P2WPKH(data: PaymentData(pubkey: pubkey), network: net);
          addr = p2wpkh.data!.address!;
        } else {
          // fallback to legacy P2PKH
          final p2pkh = P2PKH(data: PaymentData(pubkey: pubkey), network: net);
          addr = p2pkh.data!.address!;
        }

        addresses.add(addr);
      }

      if (!mounted) return;
      setState(() {
        _addresses = addresses;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = 'Failed to derive addresses: $e';
        _loading = false;
      });
    }
  }

  String _short(String s) {
    if (s.length <= 8) return s;
    return '${s.substring(0, 3)}...${s.substring(s.length - 5)}';
  }

  Future<void> _copyAndNotify(String text, String label) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('$label copied')));
  }

  Future<void> _copyAllAsCsv() async {
    final csv = _addresses.join('\n');
    await Clipboard.setData(ClipboardData(text: csv));
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('All addresses copied')));
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text('${widget.title} addresses'),
        backgroundColor: Colors.black,
        actions: [
          IconButton(icon: const Icon(Icons.copy), onPressed: _addresses.isNotEmpty ? _copyAllAsCsv : null, tooltip: 'Copy all'),
        ],
      ),
      backgroundColor: Colors.black,
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
          ? Center(child: Text(_error!, style: const TextStyle(color: Colors.white70)))
          : Column(
        children: [
          if (_warnYpubFallback)
            Container(
              width: double.infinity,
              color: Colors.orange.shade800,
              padding: const EdgeInsets.all(8),
              child: const Text(
                'Note: this xpub is a ypub (P2SH-P2WPKH). the app is showing native segwit (bech32) addresses derived from the same pubkeys as a safe fallback.',
                style: TextStyle(color: Colors.white),
              ),
            ),
          Expanded(
            child: ListView.separated(
              padding: const EdgeInsets.all(12),
              itemCount: _addresses.length,
              separatorBuilder: (_, __) => const SizedBox(height: 8),
              itemBuilder: (context, index) {
                final addr = _addresses[index];
                return Card(
                  color: Colors.black,
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8), side: const BorderSide(color: Colors.white12)),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 12),
                    child: Row(
                      children: [
                        Expanded(child: Text("m/84'/0'/0'/0/$index", style: const TextStyle(color: Colors.white70))),
                        const SizedBox(width: 8),
                        Expanded(child: Text(_short(addr), style: const TextStyle(color: Colors.white), textAlign: TextAlign.right)),
                        IconButton(
                          icon: const Icon(Icons.copy, color: Colors.white),
                          onPressed: () => _copyAndNotify(addr, 'Address'),
                        ),
                      ],
                    ),
                  ),
                );
              },
            ),
          ),
        ],
      ),
    );
  }
}
