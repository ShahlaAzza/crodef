import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:qr_flutter/qr_flutter.dart';

import '../models/models.dart';
import '../state/crodef_controller.dart';
import '../widgets/os_icon.dart';
import '../widgets/sas_verification_dialog.dart';

/// Screen 3: QR Code pairing (Host QR + 120s countdown / Join URI + fingerprint check)
/// and LAN & 6-digit SAS pairing (mDNS peers, manual IP:Port, XXX-XXX verification).
class PairingScreen extends StatefulWidget {
  const PairingScreen({super.key, required this.controller});

  final CrodefController controller;

  @override
  State<PairingScreen> createState() => _PairingScreenState();
}

class _PairingScreenState extends State<PairingScreen> {
  final _qrUriController = TextEditingController();
  final _ipController = TextEditingController();
  final _portController = TextEditingController(text: '22441');
  bool _showRawUri = false;
  String? _shownSasSessionId;

  @override
  void initState() {
    super.initState();
    _qrUriController.addListener(() => setState(() {}));
  }

  @override
  void dispose() {
    _qrUriController.dispose();
    _ipController.dispose();
    _portController.dispose();
    super.dispose();
  }

  Future<void> _presentSasDialog(PendingSasPrompt prompt) async {
    if (_shownSasSessionId == prompt.sessionId) return;
    _shownSasSessionId = prompt.sessionId;
    final decision = await SasVerificationDialog.show(context, prompt);
    if (decision != null && mounted) {
      await widget.controller.approveSas(prompt.sessionId, decision);
    }
    _shownSasSessionId = null;
  }

  @override
  Widget build(BuildContext context) {
    final pendingSas = widget.controller.currentPendingSas;
    if (pendingSas != null && _shownSasSessionId != pendingSas.sessionId) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _presentSasDialog(pendingSas);
      });
    }

    return DefaultTabController(
      length: 2,
      child: Column(
        children: [
          const TabBar(
            tabs: [
              Tab(icon: Icon(Icons.qr_code_2), text: 'QR Code'),
              Tab(icon: Icon(Icons.wifi_tethering), text: 'LAN & 6-Digit SAS'),
            ],
          ),
          Expanded(
            child: TabBarView(
              children: [
                _buildQrTab(context),
                _buildSasTab(context),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildQrTab(BuildContext context) {
    final ctrl = widget.controller;
    final qr = ctrl.activeQr;
    final remaining = ctrl.qrSecondsRemaining;
    final preview = PairingUriPreview.tryParse(_qrUriController.text);
    final theme = Theme.of(context);

    return ListView(
      key: const Key('qr_pairing_list'),
      padding: const EdgeInsets.all(16),
      children: [
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      'Host QR Mode',
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const Spacer(),
                    FilledButton.tonalIcon(
                      key: const Key('start_qr_button'),
                      onPressed: ctrl.busy ? null : () => ctrl.startQrPairing(),
                      icon: const Icon(Icons.qr_code),
                      label: Text(qr == null ? 'Generate QR' : 'Refresh QR'),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Your fingerprint: ${ctrl.state?.fingerprint ?? '—'}',
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                  ),
                ),
                if (qr != null) ...[
                  const SizedBox(height: 16),
                  Center(
                    child: Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Colors.white,
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: QrImageView(
                        data: qr.qrUri,
                        size: 200,
                        backgroundColor: Colors.white,
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  Center(
                    child: Chip(
                      key: const Key('qr_countdown_chip'),
                      avatar: const Icon(Icons.timer_outlined, size: 18),
                      label: Text(
                        remaining > 0
                            ? 'Expires in ${remaining}s (port ${qr.port})'
                            : 'QR pairing expired — refresh to reopen',
                      ),
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    children: [
                      OutlinedButton.icon(
                        key: const Key('copy_qr_uri_button'),
                        onPressed: () async {
                          await Clipboard.setData(ClipboardData(text: qr.qrUri));
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text('Pairing URI copied to clipboard'),
                              ),
                            );
                          }
                        },
                        icon: const Icon(Icons.copy, size: 18),
                        label: const Text('Copy URI'),
                      ),
                      TextButton.icon(
                        key: const Key('toggle_qr_uri_button'),
                        onPressed: () =>
                            setState(() => _showRawUri = !_showRawUri),
                        icon: Icon(
                          _showRawUri ? Icons.visibility_off : Icons.visibility,
                          size: 18,
                        ),
                        label: Text(_showRawUri ? 'Hide URI' : 'Show URI'),
                      ),
                    ],
                  ),
                  if (_showRawUri) ...[
                    const SizedBox(height: 8),
                    SelectableText(
                      qr.qrUri,
                      style: theme.textTheme.bodySmall?.copyWith(
                        fontFamily: 'monospace',
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Join QR Mode',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 8),
                TextField(
                  key: const Key('join_qr_uri_field'),
                  controller: _qrUriController,
                  decoration: const InputDecoration(
                    labelText: 'crodef://pair?... URI',
                    hintText:
                        'crodef://pair?v=1&ip=192.168.1.20&port=22441&fp=...&tok=...&name=...',
                    border: OutlineInputBorder(),
                  ),
                  minLines: 1,
                  maxLines: 3,
                ),
                if (preview != null) ...[
                  const SizedBox(height: 12),
                  Container(
                    key: const Key('qr_preview_card'),
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: theme.colorScheme.secondaryContainer,
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Verify Peer Fingerprint Before Pairing',
                          style: theme.textTheme.labelMedium?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text('Device: ${preview.deviceName} (${preview.ip}:${preview.port})'),
                        Text(
                          'Fingerprint: ${preview.fingerprint}',
                          style: const TextStyle(fontFamily: 'monospace'),
                        ),
                      ],
                    ),
                  ),
                ],
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    key: const Key('join_qr_button'),
                    onPressed: ctrl.busy || _qrUriController.text.trim().isEmpty
                        ? null
                        : () => ctrl.joinQrPairing(_qrUriController.text),
                    icon: const Icon(Icons.link),
                    label: const Text('Pair with QR URI'),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildSasTab(BuildContext context) {
    final ctrl = widget.controller;
    final peers = ctrl.state?.discoveredPeers ?? const <DiscoveredPeer>[];
    final pending = ctrl.pendingSasPrompts;
    final activeSas = ctrl.activeSas;
    final theme = Theme.of(context);

    return ListView(
      key: const Key('sas_pairing_list'),
      padding: const EdgeInsets.all(16),
      children: [
        if (pending.isNotEmpty)
          Card(
            color: theme.colorScheme.primaryContainer,
            child: ListTile(
              leading: const Icon(Icons.verified_user),
              title: Text('Pending SAS: ${pending.first.formattedCode}'),
              subtitle: Text('Peer: ${pending.first.peerName}'),
              trailing: FilledButton(
                key: const Key('open_sas_dialog_button'),
                onPressed: () => _presentSasDialog(pending.first),
                child: const Text('Verify'),
              ),
            ),
          ),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      'Receive SAS Request',
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const Spacer(),
                    OutlinedButton.icon(
                      key: const Key('sas_listen_button'),
                      onPressed: ctrl.busy ? null : ctrl.startSasListen,
                      icon: const Icon(Icons.hearing),
                      label: const Text('Listen'),
                    ),
                  ],
                ),
                if (activeSas != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    'Active SAS session (${activeSas.mode}): ${activeSas.status}'
                    '${activeSas.port != null ? ' on port ${activeSas.port}' : ''}',
                    style: theme.textTheme.bodySmall,
                  ),
                ],
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  'Manual IP:Port Connect',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      flex: 3,
                      child: TextField(
                        key: const Key('manual_ip_field'),
                        controller: _ipController,
                        decoration: const InputDecoration(
                          labelText: 'Peer IP',
                          hintText: '192.168.1.42',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      flex: 2,
                      child: TextField(
                        key: const Key('manual_port_field'),
                        controller: _portController,
                        keyboardType: TextInputType.number,
                        decoration: const InputDecoration(
                          labelText: 'Pair Port',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                SizedBox(
                  width: double.infinity,
                  child: FilledButton.icon(
                    key: const Key('manual_sas_connect_button'),
                    onPressed: ctrl.busy
                        ? null
                        : () async {
                            final ip = _ipController.text.trim();
                            final port =
                                int.tryParse(_portController.text.trim()) ??
                                    22441;
                            if (ip.isEmpty) return;
                            await ctrl.connectSasAddress(ip, port);
                          },
                    icon: const Icon(Icons.security),
                    label: const Text('Start 6-Digit SAS Pairing'),
                  ),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Text(
          'Discovered LAN Peers (${peers.length})',
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 8),
        if (peers.isEmpty)
          Card(
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Text(
                'Searching for _crodef._tcp.local. devices on the LAN...',
                style: theme.textTheme.bodyMedium,
              ),
            ),
          )
        else
          for (final peer in peers)
            Card(
              margin: const EdgeInsets.only(bottom: 8),
              child: ListTile(
                leading: Icon(iconForOs(peer.os)),
                title: Text(peer.name),
                subtitle: Text(
                  '${peer.primaryAddr ?? 'No IP'} • '
                  'Pair port ${peer.pairPort ?? 22441}',
                ),
                trailing: FilledButton.tonal(
                  key: Key('sas_peer_${peer.deviceId}'),
                  onPressed: ctrl.busy
                      ? null
                      : () => ctrl.connectSasPeer(peer),
                  child: const Text('Pair (SAS)'),
                ),
              ),
            ),
      ],
    );
  }
}
