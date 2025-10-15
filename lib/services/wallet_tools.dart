// lib/services/wallet_tools.dart
import 'dart:convert';
import 'dart:typed_data';
import 'package:bip39/bip39.dart' as bip39;
import 'package:bip32/bip32.dart' as bip32;
import 'package:bitcoin_flutter/bitcoin_flutter.dart' as bitcoin;
import 'package:crypto/crypto.dart' as crypto;
import 'package:bs58check/bs58check.dart' as bs58check;

/// Resultado da geração/derivação
class WalletGenerationResult {
  final String mnemonic;
  final String xprv;
  final String xpub; // aqui armazenaremos o ZPUB (nome do campo mantido para compatibilidade)
  final String firstAddress;

  WalletGenerationResult({
    required this.mnemonic,
    required this.xprv,
    required this.xpub,
    required this.firstAddress,
  });

  Map<String, dynamic> toJson() => {
    'seed': mnemonic,
    'derived': {
      'xprv': xprv,
      'xpub': xpub,
      'first_address': firstAddress,
    },
  };
}

/// PBKDF2-HMAC-SHA512 (BIP39): returns 64-byte seed
Uint8List _mnemonicToSeed(String mnemonic, String passphrase) {
  final password = utf8.encode(mnemonic);
  final saltStr = 'mnemonic' + (passphrase);
  final salt = utf8.encode(saltStr);
  final iterations = 2048;
  final dkLen = 64;

  // HMAC-SHA512
  final hmac = (List<int> key, List<int> data) =>
  crypto.Hmac(crypto.sha512, key).convert(data).bytes;

  // Helper: INT(i) big-endian 4 bytes
  List<int> _int32BE(int i) => [
    (i >> 24) & 0xff,
    (i >> 16) & 0xff,
    (i >> 8) & 0xff,
    i & 0xff,
  ];

  // PBKDF2 with block iteration
  final blockCount = (dkLen + 64 - 1) ~/ 64;
  final derived = <int>[];

  for (var blockIndex = 1; blockIndex <= blockCount; blockIndex++) {
    final saltInt = <int>[]..addAll(salt)..addAll(_int32BE(blockIndex));
    var u = hmac(password, saltInt);
    final t = List<int>.from(u);

    for (var i = 1; i < iterations; i++) {
      u = hmac(password, u);
      for (var j = 0; j < t.length; j++) {
        t[j] ^= u[j];
      }
    }
    derived.addAll(t);
  }

  return Uint8List.fromList(derived.sublist(0, dkLen));
}

/// Converte um extended key base58 (ex: xpub...) trocando os 4 bytes de versão
/// para o prefixo zpub (BIP84 mainnet). Se a entrada não for um xpub válido
/// retorna a entrada original.
String _convertXpubToZpub(String xpub) {
  try {
    final decoded = bs58check.decode(xpub); // bytes: version(4) + payload
    if (decoded.length < 4) return xpub;
    // zpub version bytes for mainnet: 0x04b24746
    final zpubVersion = <int>[0x04, 0xb2, 0x47, 0x46];
    final newBytes = Uint8List.fromList([...zpubVersion, ...decoded.sublist(4)]);
    return bs58check.encode(newBytes);
  } catch (_) {
    // se algo der errado, retorna a string original para não quebrar o fluxo
    return xpub;
  }
}

/// Gera mnemonic BIP39 (12 words) e deriva BIP84 (m/84'/0'/0') first address (bech32)
WalletGenerationResult generateBip84({String passphrase = '', int words = 12}) {
  final strength = (words == 24) ? 256 : 128; // 12 words = 128 bits
  final mnemonic = bip39.generateMnemonic(strength: strength);

  // Deriva seed com PBKDF2-HMAC-SHA512 seguindo BIP39 (suporta passphrase)
  final seed = _mnemonicToSeed(mnemonic, passphrase);

  // Use bip32 para derivar chaves
  final root = bip32.BIP32.fromSeed(seed);

  // BIP84 path: m/84'/0'/0'
  final purpose = root.deriveHardened(84);
  final coin = purpose.deriveHardened(0); // 0 = Bitcoin mainnet
  final account = coin.deriveHardened(0); // account 0

  // external chain 0, address index 0
  final external = account.derive(0).derive(0);

  // Pubkey da derivação
  final pubKey = external.publicKey!;
  final network = bitcoin.bitcoin;

  // Criar pagamento P2WPKH para gerar endereço bech32
  final p2wpkh = bitcoin.P2WPKH(data: bitcoin.PaymentData(pubkey: pubKey), network: network);
  final address = p2wpkh.data!.address!;

  final xprv = external.toBase58(); // xprv do nó m/84'/0'/0'/0/0
  final accountXpub = account.neutered().toBase58(); // xpub do nível de conta m/84'/0'/0'

  // Converter xpub para zpub (BIP84) antes de retornar
  final accountZpub = _convertXpubToZpub(accountXpub);

  return WalletGenerationResult(
    mnemonic: mnemonic,
    xprv: xprv,
    xpub: accountZpub,
    firstAddress: address,
  );
}
