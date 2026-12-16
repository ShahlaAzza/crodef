import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../state/crodef_controller.dart';
import '../widgets/os_icon.dart';

/// Screen 2: Local shared folders, SAF/native folder picker, alias editor,
/// default access (`None` / `ReadOnly` / `ReadWrite`), and per-device ACL overrides.
class SharedFoldersScreen extends StatelessWidget {
  const SharedFoldersScreen({super.key, required this.controller});

  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    final state = controller.state;
    final shares = state?.shares ?? const <SharedFolder>[];
    final devices = state?.activeTrustedDevices ?? const <TrustedDevice>[];
    final isAndroid = controller.platform.isAndroid;

    return Scaffold(
      body: ListView(
        key: const Key('shared_folders_list'),
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 96),
        children: [
          Card(
            child: Padding(
              padding: const EdgeInsets.all(14),
              child: Row(
                children: [
                  Icon(
                    isAndroid ? Icons.security : Icons.folder_copy,
                    color: Theme.of(context).colorScheme.primary,
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      isAndroid
                          ? (controller.hasAllFilesAccess
                              ? 'Storage mode: SAF default (All Files Access enabled for POSIX paths).'
                              : 'Storage mode: Android SAF (default scoped storage).')
                          : 'Shared folders are served over Ed25519 SSH2/SFTP on LAN. Default access for unlisted devices is None.',
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Text(
                'Shared Folders (${shares.length})',
                style: Theme.of(context).textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
              ),
              const Spacer(),
              if (isAndroid && controller.hasAllFilesAccess)
                Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: OutlinedButton.icon(
                    key: const Key('add_posix_share_button'),
                    onPressed: controller.busy
                        ? null
                        : () => _showAddPosixDialog(context),
                    icon: const Icon(Icons.drive_file_rename_outline, size: 18),
                    label: const Text('Add Path'),
                  ),
                ),
              FilledButton.icon(
                key: const Key('add_folder_button'),
                onPressed: controller.busy
                    ? null
                    : () => controller.pickAndAddShare(),
                icon: const Icon(Icons.create_new_folder),
                label: const Text('Add Folder'),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (shares.isEmpty)
            Card(
              child: Padding(
                padding: const EdgeInsets.all(24),
                child: Column(
                  children: [
                    Icon(
                      Icons.folder_off_outlined,
                      size: 44,
                      color: Theme.of(context).colorScheme.outline,
                    ),
                    const SizedBox(height: 10),
                    const Text('No local folders shared yet'),
                    const SizedBox(height: 4),
                    Text(
                      'Tap Add Folder to pick a directory to expose to trusted peers.',
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
            )
          else
            for (final share in shares)
              _ShareCard(
                share: share,
                devices: devices,
                controller: controller,
              ),
        ],
      ),
    );
  }

  Future<void> _showAddPosixDialog(BuildContext context) async {
    final request = await showDialog<NewShareRequest>(
      context: context,
      builder: (_) => const _AddPosixShareDialog(),
    );
    if (request != null) {
      await controller.addShare(request);
    }
  }
}

class _ShareCard extends StatelessWidget {
  const _ShareCard({
    required this.share,
    required this.devices,
    required this.controller,
  });

  final SharedFolder share;
  final List<TrustedDevice> devices;
  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final isSaf = share.backend.kind == ShareBackendKind.androidSaf;

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(
                  Icons.folder,
                  color: share.enabled
                      ? theme.colorScheme.primary
                      : theme.colorScheme.outline,
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Flexible(
                            child: Text(
                              share.name,
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          const SizedBox(width: 8),
                          Chip(
                            label: Text(isSaf ? 'SAF' : 'POSIX'),
                            visualDensity: VisualDensity.compact,
                            padding: EdgeInsets.zero,
                          ),
                        ],
                      ),
                      Text(
                        share.backend.location,
                        style: theme.textTheme.bodySmall,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ],
                  ),
                ),
                IconButton(
                  key: Key('rename_share_${share.id}'),
                  tooltip: 'Edit alias',
                  icon: const Icon(Icons.edit_outlined),
                  onPressed: controller.busy
                      ? null
                      : () => _showRenameDialog(context),
                ),
                Switch(
                  value: share.enabled,
                  onChanged: controller.busy
                      ? null
                      : (v) => controller.toggleShareEnabled(share, v),
                ),
                IconButton(
                  key: Key('remove_share_${share.id}'),
                  tooltip: 'Remove share',
                  icon: const Icon(Icons.delete_outline),
                  onPressed: controller.busy
                      ? null
                      : () => controller.removeShare(share.id),
                ),
              ],
            ),
            const SizedBox(height: 12),
            Text(
              'Default Access',
              style: theme.textTheme.labelMedium,
            ),
            const SizedBox(height: 6),
            SegmentedButton<AccessLevel>(
              key: Key('default_access_${share.id}'),
              segments: [
                for (final lvl in AccessLevel.values)
                  ButtonSegment<AccessLevel>(
                    value: lvl,
                    label: Text(lvl.label),
                  ),
              ],
              selected: {share.defaultAccess},
              onSelectionChanged: controller.busy
                  ? null
                  : (sel) => controller.setShareAccess(
                        share.id,
                        null,
                        sel.first,
                      ),
            ),
            if (devices.isNotEmpty) ...[
              const SizedBox(height: 10),
              ExpansionTile(
                key: Key('overrides_tile_${share.id}'),
                tilePadding: EdgeInsets.zero,
                title: Text(
                  'Per-Device Overrides (${share.perDeviceAccess.length})',
                  style: theme.textTheme.labelLarge,
                ),
                children: [
                  for (final dev in devices)
                    _DeviceOverrideRow(
                      share: share,
                      device: dev,
                      controller: controller,
                    ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  Future<void> _showRenameDialog(BuildContext context) async {
    final saved = await showDialog<String>(
      context: context,
      builder: (_) => _RenameShareDialog(
        shareId: share.id,
        initialName: share.name,
      ),
    );
    if (saved != null && saved.isNotEmpty && saved != share.name) {
      await controller.renameShare(share, saved);
    }
  }
}

class _AddPosixShareDialog extends StatefulWidget {
  const _AddPosixShareDialog();

  @override
  State<_AddPosixShareDialog> createState() => _AddPosixShareDialogState();
}

class _AddPosixShareDialogState extends State<_AddPosixShareDialog> {
  final _pathCtrl = TextEditingController();
  final _aliasCtrl = TextEditingController();
  AccessLevel _access = AccessLevel.readOnly;

  @override
  void dispose() {
    _pathCtrl.dispose();
    _aliasCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Add POSIX Folder Path'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          TextField(
            controller: _pathCtrl,
            decoration: const InputDecoration(
              labelText: 'Directory Path',
              hintText: '/storage/emulated/0/Download',
            ),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _aliasCtrl,
            decoration: const InputDecoration(
              labelText: 'Share Alias',
              hintText: 'Downloads',
            ),
          ),
          const SizedBox(height: 12),
          DropdownButtonFormField<AccessLevel>(
            initialValue: _access,
            decoration: const InputDecoration(labelText: 'Default Access'),
            items: [
              for (final lvl in AccessLevel.values)
                DropdownMenuItem(value: lvl, child: Text(lvl.label)),
            ],
            onChanged: (v) {
              if (v != null) setState(() => _access = v);
            },
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () {
            final path = _pathCtrl.text.trim();
            if (path.isEmpty) {
              Navigator.of(context).pop();
              return;
            }
            final alias = _aliasCtrl.text.trim().isEmpty
                ? path.split('/').where((s) => s.isNotEmpty).lastOrNull ??
                    'Share'
                : _aliasCtrl.text.trim();
            Navigator.of(context).pop(
              NewShareRequest(name: alias, path: path, defaultAccess: _access),
            );
          },
          child: const Text('Add'),
        ),
      ],
    );
  }
}

class _RenameShareDialog extends StatefulWidget {
  const _RenameShareDialog({
    required this.shareId,
    required this.initialName,
  });

  final String shareId;
  final String initialName;

  @override
  State<_RenameShareDialog> createState() => _RenameShareDialogState();
}

class _RenameShareDialogState extends State<_RenameShareDialog> {
  late final TextEditingController _textCtrl =
      TextEditingController(text: widget.initialName);

  @override
  void dispose() {
    _textCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Rename Share Alias'),
      content: TextField(
        key: Key('rename_input_${widget.shareId}'),
        controller: _textCtrl,
        autofocus: true,
        decoration: const InputDecoration(labelText: 'Alias'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(_textCtrl.text.trim()),
          child: const Text('Save'),
        ),
      ],
    );
  }
}

class _DeviceOverrideRow extends StatelessWidget {
  const _DeviceOverrideRow({
    required this.share,
    required this.device,
    required this.controller,
  });

  final SharedFolder share;
  final TrustedDevice device;
  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    // Null represents "inherit defaultAccess".
    final AccessLevel? override = share.perDeviceAccess[device.id];
    return ListTile(
      dense: true,
      contentPadding: EdgeInsets.zero,
      leading: Icon(iconForOs(device.os), size: 20),
      title: Text(device.name),
      subtitle: Text('Effective: ${share.effectiveAccessFor(device.id).label}'),
      trailing: DropdownButton<AccessLevel?>(
        key: Key('override_${share.id}_${device.id}'),
        value: override,
        items: [
          DropdownMenuItem<AccessLevel?>(
            value: null,
            child: Text('Default (${share.defaultAccess.label})'),
          ),
          for (final lvl in AccessLevel.values)
            DropdownMenuItem<AccessLevel?>(
              value: lvl,
              child: Text(lvl.label),
            ),
        ],
        onChanged: controller.busy
            ? null
            : (next) async {
                if (next == null) {
                  final updated = Map<String, AccessLevel>.from(
                    share.perDeviceAccess,
                  )..remove(device.id);
                  await controller.backend.updateShare(
                    share.copyWith(perDeviceAccess: updated),
                  );
                  await controller.refreshState(silent: true);
                } else {
                  await controller.setShareAccess(share.id, device.id, next);
                }
              },
      ),
    );
  }
}
