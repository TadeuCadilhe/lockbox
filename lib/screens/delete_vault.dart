// lib/screens/delete_vault.dart
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

class DeleteVaultPage extends StatefulWidget {
  const DeleteVaultPage({Key? key}) : super(key: key);

  @override
  State<DeleteVaultPage> createState() => _DeleteVaultPageState();
}

class _DeleteVaultPageState extends State<DeleteVaultPage> {
  static const String vaultFileName = 'vault.lockbox';

  bool _checking = true;
  bool _vaultExists = false;
  bool _isProcessing = false;

  final _pwCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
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

  Future<void> _showProcessing(String message) {
    setState(() => _isProcessing = true);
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
    return Future.value();
  }

  Future<void> _deleteVault(File f) async {
    try {
      await _showProcessing('Deleting vault...');
      // try delete
      await Future.delayed(const Duration(milliseconds: 300)); // small pause so modal appears
      await f.delete();
      // close modal
      try {
        if (mounted) Navigator.of(context).pop();
      } catch (_) {}
      setState(() {
        _isProcessing = false;
        _vaultExists = false;
      });
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Deleted'),
          content: const Text('Vault file deleted successfully.'),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('OK'),
            ),
          ],
        ),
      );
      // after deletion, navigate back to main menu
      if (mounted) Navigator.of(context).pushReplacementNamed('/menu');
    } catch (e) {
      try {
        if (mounted) Navigator.of(context).pop();
      } catch (_) {}
      setState(() => _isProcessing = false);
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Error'),
          content: Text('Failed to delete vault: $e'),
          actions: [
            TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK')),
          ],
        ),
      );
    }
  }

  Future<void> _onDeletePressed() async {
    if (!_vaultExists) {
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('No vault found')));
      return;
    }
    if (!_formKey.currentState!.validate()) return;

    final pw = _pwCtrl.text;
    final confirm = _confirmCtrl.text.trim();

    // Extra safety: require exact uppercase DELETE
    if (confirm != 'DELETE') {
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Confirmation required'),
          content: const Text('Type DELETE in uppercase to confirm vault deletion.'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
      return;
    }

    // Validate password correctness by attempting to open vault file structure
    // We only perform a basic check: ensure file exists and password field is not empty.
    // For stronger validation you can attempt to decrypt the vault using the same method used elsewhere.
    if (pw.isEmpty) {
      await showDialog<void>(
        context: context,
        builder: (_) => AlertDialog(
          title: const Text('Password required'),
          content: const Text('Enter your vault password to confirm deletion.'),
          actions: [TextButton(onPressed: () => Navigator.of(context).pop(), child: const Text('OK'))],
        ),
      );
      return;
    }

    // Final confirmation dialog before destructive action
    final sure = await showDialog<bool>(
      context: context,
      builder: (_) => AlertDialog(
        title: const Text('Final confirmation'),
        content: const Text('You are about to permanently delete the vault file. This action cannot be undone. Continue?'),
        actions: [
          TextButton(onPressed: () => Navigator.of(context).pop(false), child: const Text('Cancel')),
          TextButton(onPressed: () => Navigator.of(context).pop(true), child: const Text('Delete', style: TextStyle(color: Colors.red))),
        ],
      ),
    );

    if (sure != true) return;

    // Delete the vault file
    final f = await _vaultFile();
    if (!await f.exists()) {
      setState(() {
        _vaultExists = false;
      });
      ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Vault file not found')));
      return;
    }

    await _deleteVault(f);
  }

  @override
  void dispose() {
    _pwCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_checking) return const Scaffold(body: Center(child: CircularProgressIndicator()));

    return Scaffold(
      appBar: AppBar(title: const Text('Delete Vault'), backgroundColor: Colors.black),
      backgroundColor: Colors.black,
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: _vaultExists
            ? SingleChildScrollView(
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Text('To permanently delete the vault file type DELETE (uppercase) and enter your vault password.', style: TextStyle(color: Colors.white70)),
            const SizedBox(height: 12),
            Form(
              key: _formKey,
              child: Column(children: [
                TextFormField(
                  controller: _confirmCtrl,
                  style: const TextStyle(color: Colors.white),
                  decoration: const InputDecoration(
                    labelText: 'Type DELETE to confirm',
                    labelStyle: TextStyle(color: Colors.white70),
                    enabledBorder: UnderlineInputBorder(borderSide: BorderSide(color: Colors.white24)),
                  ),
                  validator: (v) {
                    if (v == null || v.trim() != 'DELETE') return 'Type DELETE in uppercase to confirm';
                    return null;
                  },
                ),
                const SizedBox(height: 12),
                TextFormField(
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
                const SizedBox(height: 20),
                SizedBox(
                  height: 48,
                  child: ElevatedButton(
                    onPressed: _isProcessing ? null : _onDeletePressed,
                    style: ElevatedButton.styleFrom(
                      backgroundColor: Colors.black,
                      side: const BorderSide(color: Colors.redAccent, width: 1.2),
                    ),
                    child: const Text('Delete vault', style: TextStyle(color: Colors.redAccent)),
                  ),
                ),
              ]),
            ),
          ]),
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
