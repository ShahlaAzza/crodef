import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../state/crodef_controller.dart';
import '../widgets/os_icon.dart';
import 'remote_browser_screen.dart';

/// Screen 1: Trusted devices, online/offline status, desktop mounts, and
/// primary "Open in Files / Explorer / System Files" action.
class DevicesScreen extends StatelessWidget {
  const DevicesScreen({
    super.key,
    required this.controller,
    required this.onOpenPairing,
  });

  final CrodefController controller;
  final VoidCallback onOpenPairing;

  @override
  Widget build(BuildContext context) {
    final state = controller.state;
    final devices = state?.activeTrustedDevices ?? const <TrustedDevice>[];
    final theme = Theme.of(context);

    return Scaffold(
      body: RefreshIndicator(
        onRefresh: () => controller.refreshState(),
        child: ListView(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 96),
          children: [
            _HostBanner(controller: controller),
            const SizedBox(height: 12),
            Row(
              children: [
                Text(
                  'Trusted Devices (${devices.length})',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const Spacer(),
                if (controller.platform.supportsDesktopMounts)
                  TextButton.icon(
                    onPressed: controller.openMountRoot,
                    icon: const Icon(Icons.folder_open, size: 18),
                    label: Text(controller.platform.mountRoot),
                  ),
              ],
            ),
            const SizedBox(height: 8),
            if (devices.isEmpty)
              _EmptyDevicesCard(onOpenPairing: onOpenPairing)
            else
              for (final dev in devices)
                _DeviceCard(
                  device: dev,
                  state: state!,
                  controller: controller,
                ),
          ],
        ),
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: onOpenPairing,
        icon: const Icon(Icons.add),
        label: const Text('Pair'),
      ),
    );
  }
}

class _HostBanner extends StatelessWidget {
  const _HostBanner({required this.controller});

  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    final state = controller.state;
    final hostRunning = state?.hostRunning ?? false;
    final serviceManaged = controller.isHostServiceManaged;
    final effectiveActive = hostRunning || serviceManaged;
    final scheme = Theme.of(context).colorScheme;
    return Card(
      color: scheme.surfaceContainerLow,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        child: Row(
          children: [
            Icon(
              effectiveActive ? Icons.cell_tower : Icons.portable_wifi_off,
              color: effectiveActive ? scheme.primary : scheme.outline,
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    state?.deviceName ?? 'Crodef Node',
                    style: Theme.of(context).textTheme.titleSmall?.copyWith(
                          fontWeight: FontWeight.w600,
                        ),
                  ),
                  Text(
                    hostRunning
                        ? 'Host active on port ${state?.sftpPort ?? 22440} • ${state?.shares.length ?? 0} shares'
                        : serviceManaged
                            ? 'Background service active on port ${state?.sftpPort ?? 22440} • ${state?.shares.length ?? 0} shares'
                            : 'Host paused (client access still works)',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ],
              ),
            ),
            Switch(
              key: const Key('devices_host_switch'),
              value: effectiveActive,
              onChanged: controller.busy
                  ? null
                  : (v) => controller.toggleHostSharing(v),
            ),
          ],
        ),
      ),
    );
  }
}

class _EmptyDevicesCard extends StatelessWidget {
  const _EmptyDevicesCard({required this.onOpenPairing});

  final VoidCallback onOpenPairing;

  @override
  Widget build(BuildContext context) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            Icon(
              Icons.devices_other,
              size: 48,
              color: Theme.of(context).colorScheme.primary,
            ),
            const SizedBox(height: 12),
            Text(
              'No paired devices yet',
              style: Theme.of(context).textTheme.titleMedium,
            ),
            const SizedBox(height: 6),
            Text(
              'Pair a Linux, Windows, or Android device over your LAN using a QR code or 6-digit SAS.',
              textAlign: TextAlign.center,
              style: Theme.of(context).textTheme.bodyMedium,
            ),
            const SizedBox(height: 16),
            FilledButton.icon(
              onPressed: onOpenPairing,
              icon: const Icon(Icons.qr_code_2),
              label: const Text('Pair a Device'),
            ),
          ],
        ),
      ),
    );
  }
}

class _DeviceCard extends StatelessWidget {
  const _DeviceCard({
    required this.device,
    required this.state,
    required this.controller,
  });

  final TrustedDevice device;
  final CrodefState state;
  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    final online = state.isDeviceOnline(device.id);
    final endpoint = state.endpointFor(device) ?? 'No LAN address';
    final mount = state.mountFor(device.id);
    final isMounted = mount?.mounted ?? false;
    final autoMount = controller.isAutoMountEnabled(device.id);
    final supportsMounts = controller.platform.supportsMounts;
    final supportsDesktopMounts = controller.platform.supportsDesktopMounts;
    final theme = Theme.of(context);

    return Card(
      margin: const EdgeInsets.only(bottom: 12),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                CircleAvatar(
                  backgroundColor: theme.colorScheme.secondaryContainer,
                  child: Icon(
                    iconForOs(device.os),
                    color: theme.colorScheme.onSecondaryContainer,
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Flexible(
                            child: Text(
                              device.name,
                              style: theme.textTheme.titleMedium?.copyWith(
                                fontWeight: FontWeight.w600,
                              ),
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          const SizedBox(width: 8),
                          StatusBadge(
                            label: online ? 'Online' : 'Offline',
                            active: online,
                          ),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${device.os.label} • $endpoint',
                        style: theme.textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'Fingerprint: ${device.fingerprint}',
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            if (supportsMounts) ...[
              const SizedBox(height: 10),
              if (supportsDesktopMounts) ...[
                Text(
                  isMounted
                      ? 'Mounted: ${mount!.location}'
                      : 'Mount target: ${controller.platform.mountLocationFor(device.name)}',
                  style: theme.textTheme.bodySmall,
                  overflow: TextOverflow.ellipsis,
                ),
                const SizedBox(height: 6),
              ] else if (!isMounted) ...[
                Text(
                  'Mount target: System Files & Local WebDAV (127.0.0.1)',
                  style: theme.textTheme.bodySmall,
                  overflow: TextOverflow.ellipsis,
                ),
                const SizedBox(height: 6),
              ],
              Wrap(
                spacing: 8,
                runSpacing: 6,
                children: [
                  FilterChip(
                    key: Key('mount_toggle_${device.id}'),
                    selected: isMounted,
                    label: Text(isMounted ? 'Mounted' : 'Mount'),
                    avatar: Icon(
                      isMounted ? Icons.eject : Icons.drive_folder_upload,
                      size: 16,
                    ),
                    onSelected: controller.busy
                        ? null
                        : (wantMount) {
                            if (wantMount) {
                              unawaited(controller.mountDevice(device.id));
                            } else {
                              unawaited(controller.unmountDevice(device.id));
                            }
                          },
                  ),
                  FilterChip(
                    key: Key('auto_mount_toggle_${device.id}'),
                    selected: autoMount,
                    label: const Text('Auto-mount'),
                    avatar: Icon(
                      autoMount ? Icons.bolt : Icons.bolt_outlined,
                      size: 16,
                    ),
                    onSelected: controller.busy
                        ? null
                        : (enabled) {
                            unawaited(
                              controller.setAutoMountEnabled(
                                device.id,
                                enabled,
                              ),
                            );
                          },
                  ),
                ],
              ),
              if (controller.platform.isAndroid && isMounted) ...[
                const SizedBox(height: 10),
                _AndroidMountedStoragePanel(
                  device: device,
                  mount: mount!,
                  controller: controller,
                ),
              ],
              if (controller.platform.isAndroid) ...[
                const SizedBox(height: 10),
                _AndroidLocalMirrorPanel(
                  device: device,
                  mirror: state.mirrorFor(device.id),
                  controller: controller,
                ),
              ],
            ],
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: FilledButton.icon(
                    key: Key('open_files_${device.id}'),
                    onPressed: controller.busy
                        ? null
                        : () => controller.openDeviceFiles(device),
                    icon: const Icon(Icons.folder_shared),
                    label: Text(controller.platform.openFilesLabel),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton.icon(
                  key: Key('browse_files_${device.id}'),
                  onPressed: () {
                    unawaited(
                      Navigator.of(context).push<void>(
                        MaterialPageRoute<void>(
                          builder: (_) => RemoteBrowserScreen(
                            controller: controller,
                            device: device,
                          ),
                        ),
                      ),
                    );
                  },
                  icon: const Icon(Icons.folder_open),
                  label: const Text('Browse'),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _AndroidMountedStoragePanel extends StatefulWidget {
  const _AndroidMountedStoragePanel({
    required this.device,
    required this.mount,
    required this.controller,
  });

  final TrustedDevice device;
  final MountInfo mount;
  final CrodefController controller;

  @override
  State<_AndroidMountedStoragePanel> createState() =>
      _AndroidMountedStoragePanelState();
}

class _AndroidMountedStoragePanelState
    extends State<_AndroidMountedStoragePanel> {
  bool _obscurePassword = true;

  Future<void> _copyText(
    BuildContext context,
    String text,
    String message,
  ) async {
    await Clipboard.setData(ClipboardData(text: text));
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(message)),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final device = widget.device;
    final mount = widget.mount;
    final ctrl = widget.controller;

    final webdavUrl = (mount.webdavUrl != null && mount.webdavUrl!.isNotEmpty)
        ? mount.webdavUrl!
        : mount.location;
    final hub = ctrl.state?.webdavHub;
    final hubUrl = (hub != null && hub.url.isNotEmpty)
        ? hub.url
        : _deriveHubUrl(webdavUrl);
    final username = mount.webdavUsername ?? hub?.username;
    final password = mount.webdavPassword ?? hub?.password;
    final hasCreds = username != null &&
        username.isNotEmpty &&
        password != null &&
        password.isNotEmpty;
    final authUrl = hasCreds
        ? buildWebDavAuthenticatedUrl(webdavUrl, username, password)
        : null;

    return Container(
      key: Key('android_mounted_panel_${device.id}'),
      padding: const EdgeInsets.all(10),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.storage_outlined,
                size: 16,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Mounted in System Files & Local WebDAV',
                  style: theme.textTheme.labelMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              IconButton(
                key: Key('pin_shortcut_${device.id}'),
                icon: const Icon(Icons.push_pin_outlined, size: 18),
                tooltip: 'Pin Home Shortcut',
                visualDensity: VisualDensity.compact,
                onPressed: ctrl.busy
                    ? null
                    : () => unawaited(ctrl.pinDeviceShortcut(device)),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Row(
            children: [
              Text('Device WebDAV URL: ', style: theme.textTheme.bodySmall),
              Expanded(
                child: Text(
                  webdavUrl,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              IconButton(
                key: Key('copy_webdav_url_${device.id}'),
                icon: const Icon(Icons.copy, size: 18),
                tooltip: 'Copy Device URL',
                visualDensity: VisualDensity.compact,
                onPressed: () =>
                    unawaited(_copyText(context, webdavUrl, 'WebDAV URL copied')),
              ),
            ],
          ),
          Row(
            children: [
              Text('WebDAV Hub URL: ', style: theme.textTheme.bodySmall),
              Expanded(
                child: Text(
                  hubUrl,
                  style: theme.textTheme.bodySmall?.copyWith(
                    fontFamily: 'monospace',
                  ),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              IconButton(
                key: Key('copy_webdav_hub_url_${device.id}'),
                icon: const Icon(Icons.copy, size: 18),
                tooltip: 'Copy Hub URL',
                visualDensity: VisualDensity.compact,
                onPressed: () => unawaited(
                  _copyText(context, hubUrl, 'WebDAV Hub URL copied'),
                ),
              ),
            ],
          ),
          Text(
            'Add once in Material Files, Solid Explorer, MiXplorer, or VLC',
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
          if (hasCreds) ...[
            const SizedBox(height: 4),
            Row(
              children: [
                Text('Username: ', style: theme.textTheme.bodySmall),
                Expanded(
                  child: Text(
                    username,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
              ],
            ),
            Row(
              children: [
                Text('Password: ', style: theme.textTheme.bodySmall),
                Expanded(
                  child: Text(
                    _obscurePassword ? '••••••••••••' : password,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                    ),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                IconButton(
                  key: Key('toggle_webdav_pass_${device.id}'),
                  icon: Icon(
                    _obscurePassword ? Icons.visibility : Icons.visibility_off,
                    size: 18,
                  ),
                  tooltip: _obscurePassword ? 'Show Password' : 'Hide Password',
                  visualDensity: VisualDensity.compact,
                  onPressed: () => setState(
                    () => _obscurePassword = !_obscurePassword,
                  ),
                ),
                IconButton(
                  key: Key('copy_webdav_pass_${device.id}'),
                  icon: const Icon(Icons.copy, size: 18),
                  tooltip: 'Copy Password',
                  visualDensity: VisualDensity.compact,
                  onPressed: () => unawaited(
                    _copyText(context, password, 'WebDAV password copied'),
                  ),
                ),
              ],
            ),
            if (authUrl != null && authUrl.isNotEmpty) ...[
              const SizedBox(height: 6),
              OutlinedButton.icon(
                key: Key('copy_webdav_auth_url_${device.id}'),
                onPressed: () => unawaited(
                  _copyText(
                    context,
                    authUrl,
                    'Authenticated WebDAV URL copied',
                  ),
                ),
                icon: const Icon(Icons.link, size: 16),
                label: const Text('Copy Auth URL'),
              ),
            ],
          ],
        ],
      ),
    );
  }

  static String _deriveHubUrl(String deviceUrl) {
    final uri = Uri.tryParse(deviceUrl);
    if (uri != null && uri.hasScheme && uri.host.isNotEmpty) {
      final portPart = uri.hasPort ? ':${uri.port}' : '';
      return '${uri.scheme}://${uri.host}$portPart/';
    }
    return 'http://127.0.0.1:22448/';
  }
}

class _AndroidLocalMirrorPanel extends StatelessWidget {
  const _AndroidLocalMirrorPanel({
    required this.device,
    required this.mirror,
    required this.controller,
  });

  final TrustedDevice device;
  final MirrorStatus? mirror;
  final CrodefController controller;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final m = mirror;

    return Container(
      key: Key('android_mirror_panel_${device.id}'),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: theme.colorScheme.surfaceContainerLow,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: theme.colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.folder_copy_outlined,
                size: 16,
                color: theme.colorScheme.primary,
              ),
              const SizedBox(width: 6),
              Expanded(
                child: Text(
                  'Local Folder Mirror (ZArchiver & All Apps)',
                  style: theme.textTheme.labelMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              if (m != null)
                _MirrorBadge(
                  label: m.mode.label,
                  color: theme.colorScheme.secondaryContainer,
                  textColor: theme.colorScheme.onSecondaryContainer,
                ),
            ],
          ),
          const SizedBox(height: 4),
          if (m == null) ...[
            Text(
              'Mirror files to local storage for ZArchiver and OEM file managers.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 6),
            FilledButton.tonalIcon(
              key: Key('enable_mirror_${device.id}'),
              onPressed: controller.busy
                  ? null
                  : () => _openConfigureDialog(context),
              icon: const Icon(Icons.sync, size: 18),
              label: const Text('Enable Local Mirror (ZArchiver)'),
            ),
          ] else ...[
            Text(
              m.localDir,
              style: theme.textTheme.bodySmall?.copyWith(
                fontFamily: 'monospace',
              ),
              overflow: TextOverflow.ellipsis,
            ),
            const SizedBox(height: 4),
            Text(
              _summaryLine(m),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            if (_warningSummary(m) case final warnings?) ...[
              const SizedBox(height: 2),
              Text(
                warnings,
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.tertiary,
                ),
              ),
            ],
            if (m.lastError != null && m.lastError!.isNotEmpty) ...[
              const SizedBox(height: 2),
              Text(
                'Last error: ${m.lastError}',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: theme.colorScheme.error,
                ),
              ),
            ],
            if (!controller.hasAllFilesAccess) ...[
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    'All Files Access is needed for shared storage sync.',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.error,
                    ),
                  ),
                  TextButton(
                    key: Key('mirror_panel_grant_all_files_${device.id}'),
                    onPressed: controller.busy
                        ? null
                        : () => unawaited(controller.requestAllFilesAccess()),
                    child: const Text('Grant All Files Access'),
                  ),
                ],
              ),
            ],
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                FilledButton.tonalIcon(
                  key: Key('sync_mirror_${device.id}'),
                  onPressed: controller.busy
                      ? null
                      : () => unawaited(controller.syncMirrorNow(device.id)),
                  icon: const Icon(Icons.sync, size: 16),
                  label: Text(m.syncing ? 'Syncing...' : 'Sync Now'),
                ),
                OutlinedButton.icon(
                  key: Key('open_mirror_${device.id}'),
                  onPressed: controller.busy
                      ? null
                      : () => unawaited(controller.openLocalMirror(m)),
                  icon: const Icon(Icons.folder_open, size: 16),
                  label: const Text('Open Folder'),
                ),
                OutlinedButton.icon(
                  key: Key('edit_mirror_${device.id}'),
                  onPressed: controller.busy
                      ? null
                      : () => _openConfigureDialog(context, existing: m),
                  icon: const Icon(Icons.tune, size: 16),
                  label: const Text('Settings'),
                ),
                OutlinedButton.icon(
                  key: Key('remove_mirror_${device.id}'),
                  onPressed: controller.busy
                      ? null
                      : () => _openRemoveDialog(context, m),
                  icon: const Icon(Icons.delete_outline, size: 16),
                  label: const Text('Remove'),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  static String _summaryLine(MirrorStatus m) {
    final filesLabel = m.filesSynced == 1 ? 'file' : 'files';
    final maxLabel =
        m.maxFileSizeMb > 0 ? 'Max ${m.maxFileSizeMb} MB' : 'Unlimited size';
    final stateLabel = m.enabled ? 'Auto-sync on' : 'Paused';
    return '${m.filesSynced} $filesLabel • ${formatBytes(m.bytesSynced)} • $maxLabel • $stateLabel';
  }

  static String? _warningSummary(MirrorStatus m) {
    final parts = <String>[];
    if (m.skippedOversized > 0) {
      parts.add('${m.skippedOversized} oversized skipped');
    }
    if (m.skippedReadonly > 0) {
      parts.add('${m.skippedReadonly} read-only skipped');
    }
    if (m.conflicts > 0) {
      final label = m.conflicts == 1 ? 'conflict' : 'conflicts';
      parts.add('${m.conflicts} $label preserved');
    }
    return parts.isEmpty ? null : parts.join(' • ');
  }

  Future<void> _openConfigureDialog(
    BuildContext context, {
    MirrorStatus? existing,
  }) async {
    await showDialog<void>(
      context: context,
      builder: (_) => _MirrorConfigDialog(
        controller: controller,
        device: device,
        existing: existing,
      ),
    );
  }

  Future<void> _openRemoveDialog(
    BuildContext context,
    MirrorStatus mirror,
  ) async {
    final deleteFiles = await showDialog<bool>(
      context: context,
      builder: (_) => _RemoveMirrorDialog(
        device: device,
        mirror: mirror,
      ),
    );
    if (deleteFiles != null) {
      await controller.removeMirror(
        device.id,
        deleteLocalFiles: deleteFiles,
      );
    }
  }
}

class _MirrorBadge extends StatelessWidget {
  const _MirrorBadge({
    required this.label,
    required this.color,
    required this.textColor,
  });

  final String label;
  final Color color;
  final Color textColor;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: color,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: textColor,
              fontWeight: FontWeight.w600,
            ),
      ),
    );
  }
}

class _MirrorConfigDialog extends StatefulWidget {
  const _MirrorConfigDialog({
    required this.controller,
    required this.device,
    this.existing,
  });

  final CrodefController controller;
  final TrustedDevice device;
  final MirrorStatus? existing;

  @override
  State<_MirrorConfigDialog> createState() => _MirrorConfigDialogState();
}

class _MirrorConfigDialogState extends State<_MirrorConfigDialog> {
  late MirrorMode _mode = widget.existing?.mode ?? MirrorMode.pullOnly;
  late int _maxFileSizeMb = widget.existing?.maxFileSizeMb ?? 100;
  late bool _enabled = widget.existing?.enabled ?? true;
  bool _saving = false;

  static const _sizeOptions = <(int, String)>[
    (100, '100 MB'),
    (500, '500 MB'),
    (0, 'Unlimited'),
  ];

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final dev = widget.device;
    final hasAllFiles = widget.controller.hasAllFilesAccess;

    return AlertDialog(
      title: Text(
        widget.existing == null
            ? 'Enable Local Mirror (${dev.name})'
            : 'Local Mirror Settings (${dev.name})',
      ),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            if (!hasAllFiles) ...[
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: theme.colorScheme.tertiaryContainer,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'All Files Access is required so Crodef can write mirrored folders into /storage/emulated/0/Crodef for ZArchiver.',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: theme.colorScheme.onTertiaryContainer,
                      ),
                    ),
                    const SizedBox(height: 6),
                    OutlinedButton.icon(
                      key: Key('mirror_grant_all_files_${dev.id}'),
                      onPressed: _saving
                          ? null
                          : () async {
                              await widget.controller.requestAllFilesAccess();
                              if (mounted) setState(() {});
                            },
                      icon: const Icon(Icons.security, size: 16),
                      label: const Text('Grant All Files Access'),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
            ],
            Text('Sync Mode', style: theme.textTheme.labelLarge),
            const SizedBox(height: 6),
            SegmentedButton<MirrorMode>(
              key: Key('mirror_mode_segment_${dev.id}'),
              segments: const [
                ButtonSegment<MirrorMode>(
                  value: MirrorMode.pullOnly,
                  label: Text('Pull Only'),
                ),
                ButtonSegment<MirrorMode>(
                  value: MirrorMode.twoWay,
                  label: Text('Two-Way Sync'),
                ),
              ],
              selected: {_mode},
              onSelectionChanged: _saving
                  ? null
                  : (sel) => setState(() => _mode = sel.first),
            ),
            const SizedBox(height: 6),
            Text(
              _mode == MirrorMode.pullOnly
                  ? 'Mirrors remote folders locally without pushing local edits back.'
                  : 'Mirrors remote changes and pushes new or edited local files to writable shares.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 12),
            Text('Maximum File Size', style: theme.textTheme.labelLarge),
            const SizedBox(height: 6),
            Wrap(
              spacing: 8,
              runSpacing: 6,
              children: [
                for (final (mb, label) in _sizeOptions)
                  ChoiceChip(
                    key: Key('mirror_size_${mb}_${dev.id}'),
                    label: Text(label),
                    selected: _maxFileSizeMb == mb,
                    onSelected: _saving
                        ? null
                        : (selected) {
                            if (selected) {
                              setState(() => _maxFileSizeMb = mb);
                            }
                          },
                  ),
              ],
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: Key('mirror_enabled_switch_${dev.id}'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Background auto-sync'),
              subtitle: const Text('Sync automatically every 30 seconds'),
              value: _enabled,
              onChanged: _saving
                  ? null
                  : (value) => setState(() => _enabled = value),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: Key('save_mirror_confirm_${dev.id}'),
          onPressed: _saving ? null : _submit,
          child: Text(widget.existing == null ? 'Enable Mirror' : 'Save'),
        ),
      ],
    );
  }

  Future<void> _submit() async {
    setState(() => _saving = true);
    final res = await widget.controller.configureAndroidMirror(
      widget.device,
      mode: _mode,
      maxFileSizeMb: _maxFileSizeMb,
      remoteShares: widget.existing?.remoteShares ?? const [],
      enabled: _enabled,
      autoSyncIntervalSecs: widget.existing?.autoSyncIntervalSecs ?? 30,
    );
    if (!mounted) return;
    setState(() => _saving = false);
    if (res != null) {
      Navigator.of(context).pop();
    }
  }
}

class _RemoveMirrorDialog extends StatefulWidget {
  const _RemoveMirrorDialog({
    required this.device,
    required this.mirror,
  });

  final TrustedDevice device;
  final MirrorStatus mirror;

  @override
  State<_RemoveMirrorDialog> createState() => _RemoveMirrorDialogState();
}

class _RemoveMirrorDialogState extends State<_RemoveMirrorDialog> {
  bool _deleteLocalFiles = false;

  @override
  Widget build(BuildContext context) {
    final dev = widget.device;
    return AlertDialog(
      title: const Text('Remove Local Mirror?'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            'Stop mirroring ${dev.name} (${widget.mirror.localDir})?',
          ),
          const SizedBox(height: 8),
          CheckboxListTile(
            key: Key('remove_mirror_delete_files_${dev.id}'),
            contentPadding: EdgeInsets.zero,
            controlAffinity: ListTileControlAffinity.leading,
            title: const Text('Also delete local mirrored files'),
            value: _deleteLocalFiles,
            onChanged: (v) =>
                setState(() => _deleteLocalFiles = v ?? false),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: Key('confirm_remove_mirror_${dev.id}'),
          onPressed: () => Navigator.of(context).pop(_deleteLocalFiles),
          child: const Text('Remove'),
        ),
      ],
    );
  }
}
