// lib/main.dart
import 'package:flutter/material.dart';
import 'dart:async';
import 'screens/create_wallet.dart';
import 'screens/my_wallets.dart';
import 'screens/import_wallet.dart';
import 'screens/backup_vault.dart';
import 'screens/delete_vault.dart';
import 'screens/import_vault_file.dart';
import 'screens/password_vault.dart';
import 'screens/about.dart';

void main() {
  runApp(const LockboxApp());
}

class LockboxApp extends StatelessWidget {
  const LockboxApp({Key? key}) : super(key: key);

  static const String terminalFont = 'monospace';

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        scaffoldBackgroundColor: Colors.black,
        textTheme: const TextTheme(
          displayLarge: TextStyle(color: Colors.white, fontFamily: terminalFont),
          displayMedium: TextStyle(color: Colors.white, fontFamily: terminalFont),
          bodyLarge: TextStyle(color: Colors.white, fontFamily: terminalFont),
          bodyMedium: TextStyle(color: Colors.white, fontFamily: terminalFont),
        ),
        appBarTheme: const AppBarTheme(
          backgroundColor: Colors.black,
          titleTextStyle: TextStyle(color: Colors.white, fontFamily: terminalFont, fontSize: 18),
          iconTheme: IconThemeData(color: Colors.white),
        ),
      ),
      initialRoute: '/',
      routes: {
        '/': (context) => const SplashScreen(),
        '/menu': (context) => const MainMenu(),
        '/create_wallet': (context) => const CreateWalletPage(),
        '/import_wallet': (context) => const ImportWalletPage(),
        '/my_wallets': (context) => const MyWalletsPage(),
        '/backup_vault': (context) => const BackupVaultPage(),
        '/import_vault': (context) => const ImportVaultFilePage(),
        '/password_vault': (context) => const PasswordVaultPage(),
        '/about': (context) => const AboutPage(),
        '/delete_vault': (context) => const DeleteVaultPage(),
      },
    );
  }
}

class BlinkingText extends StatefulWidget {
  final String text;
  final TextStyle? style;
  final Duration blinkDuration;
  final bool showCursor;

  const BlinkingText({
    Key? key,
    required this.text,
    this.style,
    this.blinkDuration = const Duration(milliseconds: 500),
    this.showCursor = true,
  }) : super(key: key);

  @override
  State<BlinkingText> createState() => _BlinkingTextState();
}

class _BlinkingTextState extends State<BlinkingText> {
  late Timer _timer;
  bool _showCursor = true;

  @override
  void initState() {
    super.initState();
    _showCursor = true;
    _timer = Timer.periodic(widget.blinkDuration, (_) {
      setState(() => _showCursor = !_showCursor);
    });
  }

  @override
  void dispose() {
    _timer.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final display = widget.showCursor ? '${widget.text}${_showCursor ? '_' : ' '}' : widget.text;
    return Text(display, style: widget.style);
  }
}

class SplashScreen extends StatefulWidget {
  const SplashScreen({Key? key}) : super(key: key);

  @override
  State<SplashScreen> createState() => _SplashScreenState();
}

class _SplashScreenState extends State<SplashScreen> {
  @override
  void initState() {
    super.initState();
    Future.delayed(const Duration(seconds: 4), () {
      Navigator.pushReplacementNamed(context, '/menu');
    });
  }

  @override
  Widget build(BuildContext context) {
    const terminalFont = LockboxApp.terminalFont;
    return Scaffold(
      body: Container(
        color: Colors.black,
        alignment: Alignment.center,
        child: BlinkingText(
          text: 'lockbox',
          style: const TextStyle(
            color: Colors.white,
            fontFamily: terminalFont,
            fontSize: 36,
            letterSpacing: 1.2,
          ),
          blinkDuration: const Duration(milliseconds: 500),
          showCursor: true,
        ),
      ),
    );
  }
}

class MainMenu extends StatelessWidget {
  const MainMenu({Key? key}) : super(key: key);

  final List<_MenuItem> items = const [
    _MenuItem(label: "Create Wallet", route: "/create_wallet", icon: Icons.add_card),
    _MenuItem(label: "Import Wallet", route: "/import_wallet", icon: Icons.input),
    _MenuItem(label: "My Wallets", route: "/my_wallets", icon: Icons.account_balance_wallet),
    _MenuItem(label: "Backup Vault File", route: "/backup_vault", icon: Icons.backup),
    _MenuItem(label: "Import Vault File", route: "/import_vault", icon: Icons.file_upload),
    _MenuItem(label: "Secure Notes", route: "/password_vault", icon: Icons.vpn_key),
    _MenuItem(label: "About", route: "/about", icon: Icons.info_outline),
    _MenuItem(label: "Delete Vault", route: "/delete_vault", icon: Icons.delete_forever),
  ];

  @override
  Widget build(BuildContext context) {
    const terminalFont = LockboxApp.terminalFont;
    return Scaffold(
      appBar: AppBar(
        elevation: 0,
        toolbarHeight: 70,
        title: BlinkingText(
          text: 'lockbox',
          style: const TextStyle(
            fontFamily: terminalFont,
            color: Colors.white,
            fontSize: 30,
            letterSpacing: 1.0,
          ),
          blinkDuration: const Duration(milliseconds: 500),
          showCursor: true,
        ),
      ),
      body: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const SizedBox(height: 5),
            Expanded(
              child: Padding(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: GridView.builder(
                  itemCount: items.length,
                  gridDelegate: const SliverGridDelegateWithFixedCrossAxisCount(
                    crossAxisCount: 2,
                    mainAxisSpacing: 12,
                    crossAxisSpacing: 14,
                    childAspectRatio: 1.1,
                  ),
                  itemBuilder: (context, index) {
                    final item = items[index];
                    return _MenuButton(item: item);
                  },
                ),
              ),
            ),
            const SizedBox(height: 10),
          ],
        ),
      ),
    );
  }
}

class _MenuItem {
  final String label;
  final String route;
  final IconData icon;
  const _MenuItem({required this.label, required this.route, required this.icon});
}

class _MenuButton extends StatelessWidget {
  final _MenuItem item;
  const _MenuButton({Key? key, required this.item}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    const terminalFont = LockboxApp.terminalFont;
    return GestureDetector(
      onTap: () => Navigator.pushNamed(context, item.route),
      child: Container(
        decoration: BoxDecoration(
          color: Colors.black,
          border: Border.all(color: Colors.white24),
          borderRadius: BorderRadius.circular(8),
          boxShadow: const [
            BoxShadow(color: Colors.white10, offset: Offset(0, 1), blurRadius: 0.5),
          ],
        ),
        padding: const EdgeInsets.all(12),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(item.icon, color: Colors.white, size: 36),
            const SizedBox(height: 10),
            Text(
              item.label,
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontFamily: terminalFont,
                color: Colors.white,
                fontSize: 14,
                height: 1.1,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class PlaceholderScreen extends StatelessWidget {
  final String title;
  const PlaceholderScreen({Key? key, required this.title}) : super(key: key);

  @override
  Widget build(BuildContext context) {
    const terminalFont = LockboxApp.terminalFont;
    return Scaffold(
      appBar: AppBar(
        title: BlinkingText(
          text: 'lockbox',
          style: const TextStyle(
            fontFamily: terminalFont,
            color: Colors.white,
            fontSize: 18,
          ),
          blinkDuration: const Duration(milliseconds: 500),
          showCursor: true,
        ),
        backgroundColor: Colors.black,
      ),
      body: Center(
        child: Text(
          "$title screens coming soon...",
          style: const TextStyle(
            fontSize: 16,
            color: Colors.white,
            fontFamily: terminalFont,
          ),
        ),
      ),
    );
  }
}
