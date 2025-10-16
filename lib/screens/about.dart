import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class AboutPage extends StatelessWidget {
  const AboutPage({Key? key}) : super(key: key);

  Future<void> _copyAddress(BuildContext context) async {
    const address = 'bc1qv03q2u4vj9ckn4zzcmlpx7z3vy3khflulahe5m';
    await Clipboard.setData(const ClipboardData(text: address));
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('BTC address copied')),
    );
  }

  @override
  Widget build(BuildContext context) {
    const btcAddress = 'bc1qv03q2u4vj9ckn4zzcmlpx7z3vy3khflulahe5m';

    return Scaffold(
      appBar: AppBar(title: const Text('About')),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(16),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const Text(
            '🇧🇷 Lockbox',
            style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold),
          ),
          const SizedBox(height: 12),
          const Text(
            'Lockbox is a simple, secure, and affordable way to store your Bitcoin keys and sensitive information. The app is open-source and designed to work fully offline, giving you full control over your data.',
            style: TextStyle(fontSize: 16),
          ),
          const SizedBox(height: 12),
          const Text(
            'Your encrypted vault file can be safely stored or shared through any medium — email, cloud, USB drive, QR code — and opened on any device with Lockbox, as long as you have the correct password.',
            style: TextStyle(fontSize: 16),
          ),
          const SizedBox(height: 12),
          const Text(
            'If you like the project, feel free to reach out or contribute:',
            style: TextStyle(fontSize: 16),
          ),
          const SizedBox(height: 8),
          const Text('🔗 GitHub:', style: TextStyle(fontWeight: FontWeight.bold)),
          GestureDetector(
            onTap: () => _launchUrl(context, 'https://github.com/TadeuCadilhe/lockbox'),
            child: const Text(
              'https://github.com/TadeuCadilhe/lockbox',
              style: TextStyle(color: Colors.blue),
            ),
          ),
          const SizedBox(height: 8),
          const Text('🔗 LinkedIn:', style: TextStyle(fontWeight: FontWeight.bold)),
          GestureDetector(
            onTap: () => _launchUrl(context, 'https://www.linkedin.com/in/tadeu-cadilhe/'),
            child: const Text(
              'https://www.linkedin.com/in/tadeu-cadilhe/',
              style: TextStyle(color: Colors.blue),
            ),
          ),
          const SizedBox(height: 16),
          const Text(
            'Want to support the project with a Bitcoin donation? Here’s my BTC address:',
            style: TextStyle(fontSize: 16),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: SelectableText(
                  btcAddress,
                  style: const TextStyle(fontSize: 14, fontFamily: 'monospace'),
                ),
              ),
              IconButton(
                icon: const Icon(Icons.copy),
                onPressed: () => _copyAddress(context),
                tooltip: 'Copy BTC address',
              ),
            ],
          ),
        ]),
      ),
    );
  }

  void _launchUrl(BuildContext context, String url) async {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text('Open this link in your browser:\n$url')),
    );
  }
}
