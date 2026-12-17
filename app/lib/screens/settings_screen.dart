import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../services/platform_bridge.dart';
import '../state/crodef_controller.dart';
import '../widgets/os_icon.dart';

/// Screen 4: Device name, host toggle, Android idle auto-stop & optional All Files
/// Access, trusted device revocation, and Linux FUSE3 / Windows WinFsp status cards.
class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key, required this.controller});

  final CrodefController controller;

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  final _nameController = TextEditingController();
  String? _lastSyncedName;

  @override
  void dispose() {
    _nameController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ctrl = widget.controller;
    final state = ctrl.state;
    if (state != null && _lastSyncedName != state.deviceName) {
      _lastSyncedName = state.deviceName;
      _nameController.text = state.deviceName;
    }

    final env = ctrl.desktopEnv;
    final plat = ctrl.platform.platform;
    final showLinuxCard =
        plat == CrodefPlatform.linux || (env?.os == 'linux') || plat == CrodefPlatform.other;
    final showWindowsCard =
        plat == CrodefPlatform.windows || (env?.os == 'windows') || plat == CrodefPlatform.other;

    return ListView(
      key: const Key('settings_list'),
      padding: const EdgeInsets.fromLTRB(16, 12, 16, 32),
      children: [
        _buildIdentitySection(context, ctrl, state),
        const SizedBox(height: 12),
        _buildHostSection(context, ctrl, state),
        const SizedBox(height: 12),
        _buildActiveSessionsCard(context, ctrl, state),
        if (ctrl.platform.isAndroid) ...[
          const SizedBox(height: 12),
          _buildAndroidStorageCard(context, ctrl),
          const SizedBox(height: 12),
          _buildAndroidMountedStorageCard(context, ctrl),
        ],
        const SizedBox(height: 12),
        _buildTrustedRevokeCard(context, ctrl, state),
        if (showLinuxCard) ...[
          const SizedBox(height: 12),
          _buildLinuxFuseCard(context, ctrl, env),
        ],
        if (showWindowsCard) ...[
          const SizedBox(height: 12),
          _buildWindowsWinFspCard(context, ctrl, env),
        ],
      ],
    );
  }

  Widget _buildIdentitySection(
    BuildContext context,
    CrodefController ctrl,
    CrodefState? state,
  ) {
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Device Identity',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    key: const Key('device_name_field'),
                    controller: _nameController,
                    decoration: const InputDecoration(
                      labelText: 'Device Name',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                FilledButton(
                  key: const Key('save_device_name_button'),
                  onPressed: ctrl.busy
                      ? null
                      : () => ctrl.setDeviceName(_nameController.text),
                  child: const Text('Save'),
                ),
              ],
            ),
            const SizedBox(height: 10),
            Text(
              'Fingerprint: ${state?.fingerprint ?? '—'}',
              style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
            ),
            Text(
              'Device ID: ${state?.deviceId ?? '—'}',
              style: theme.textTheme.bodySmall?.copyWith(fontFamily: 'monospace'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildHostSection(
    BuildContext context,
    CrodefController ctrl,
    CrodefState? state,
  ) {
    final hostRunning = state?.hostRunning ?? false;
    final serviceManaged = ctrl.isHostServiceManaged;
    final effectiveActive = hostRunning || serviceManaged;
    final isLinux = ctrl.platform.platform == CrodefPlatform.linux;
    final isWindows = ctrl.platform.platform == CrodefPlatform.windows;
    final bg = ctrl.backgroundServiceStatus;
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Host Sharing & Service',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            SwitchListTile(
              key: const Key('settings_host_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Host Sharing'),
              subtitle: Text(
                hostRunning
                    ? 'Listening on port ${state?.sftpPort ?? 22440}'
                    : serviceManaged
                        ? 'Managed by background service (crodef.service) on port ${state?.sftpPort ?? 22440}'
                        : 'Stopped — local shares are not advertised',
              ),
              value: effectiveActive,
              onChanged: ctrl.busy ? null : ctrl.toggleHostSharing,
            ),
            if (isLinux) ...[
              const Divider(),
              SwitchListTile(
                key: const Key('linux_background_service_switch'),
                contentPadding: EdgeInsets.zero,
                title: const Text('Start in Background on Boot'),
                subtitle: Text(
                  !bg.supported
                      ? 'Install the .deb package to enable the systemd background service'
                      : bg.active
                          ? 'Active (crodef.service) — starts automatically at boot even before login'
                          : bg.enabled
                              ? 'Enabled for boot (crodef.service)'
                              : 'Disabled — runs only while the Crodef app is open',
                ),
                value: bg.enabled || bg.active,
                onChanged: (ctrl.busy || !bg.supported)
                    ? null
                    : ctrl.toggleBackgroundService,
              ),
            ],
            if (isWindows) ...[
              const Divider(),
              SwitchListTile(
                key: const Key('windows_startup_switch'),
                contentPadding: EdgeInsets.zero,
                title: const Text('Start with Windows'),
                subtitle: Text(
                  bg.enabled
                      ? 'Enabled — starts minimized in the tray with host sharing active on sign-in'
                      : 'Disabled — launch Crodef manually',
                ),
                value: bg.enabled,
                onChanged: (ctrl.busy || !bg.supported)
                    ? null
                    : ctrl.toggleBackgroundService,
              ),
            ],
            if (ctrl.platform.isAndroid) ...[
              const Divider(),
              Row(
                children: [
                  const Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text('Android Idle Auto-Stop'),
                        Text(
                          'Stops ForegroundService when no peers are active.',
                          style: TextStyle(fontSize: 12),
                        ),
                      ],
                    ),
                  ),
                  DropdownButton<int>(
                    key: const Key('android_idle_dropdown'),
                    value: ctrl.androidIdleTimeoutMinutes,
                    items: const [
                      DropdownMenuItem(value: 0, child: Text('Never')),
                      DropdownMenuItem(value: 5, child: Text('5 min')),
                      DropdownMenuItem(value: 15, child: Text('15 min')),
                      DropdownMenuItem(value: 30, child: Text('30 min')),
                      DropdownMenuItem(value: 60, child: Text('60 min')),
                    ],
                    onChanged: (v) {
                      if (v != null) ctrl.setAndroidIdleTimeoutMinutes(v);
                    },
                  ),
                ],
              ),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildActiveSessionsCard(
    BuildContext context,
    CrodefController ctrl,
    CrodefState? state,
  ) {
    final sessions = state?.activeSessions ?? const <ActiveSession>[];
    final theme = Theme.of(context);
    return Card(
      key: const Key('active_sessions_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Active Sessions (${sessions.length})',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 6),
            if (sessions.isEmpty)
              const Text('No active incoming peer sessions.')
            else
              for (final session in sessions)
                ListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.swap_horiz),
                  title: Text(session.displayName),
                  subtitle: Text(
                    '${session.remoteAddr.isNotEmpty ? '${session.remoteAddr} • ' : ''}'
                    'Read ${formatBytes(session.bytesRead)} • '
                    'Written ${formatBytes(session.bytesWritten)}',
                  ),
                  trailing: ctrl.backend.supportsDisconnectPeer
                      ? OutlinedButton(
                          key: Key('disconnect_peer_${session.deviceId}'),
                          onPressed: ctrl.busy
                              ? null
                              : () => ctrl.disconnectPeer(session.deviceId),
                          child: const Text('Disconnect'),
                        )
                      : null,
                ),
          ],
        ),
      ),
    );
  }

  Widget _buildAndroidStorageCard(
    BuildContext context,
    CrodefController ctrl,
  ) {
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Android Storage Mode',
              style: Theme.of(context).textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
            ),
            const SizedBox(height: 6),
            const Text(
              'SAF (Storage Access Framework) is the default mode and works '
              'without special permissions. All Files Access is optional for '
              'direct POSIX I/O.',
            ),
            SwitchListTile(
              key: const Key('all_files_access_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('All Files Access (Optional POSIX Mode)'),
              subtitle: Text(
                ctrl.hasAllFilesAccess
                    ? 'Granted — direct POSIX shares available'
                    : 'Not granted — SAF default active',
              ),
              value: ctrl.hasAllFilesAccess,
              onChanged: (_) => ctrl.requestAllFilesAccess(),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildAndroidMountedStorageCard(
    BuildContext context,
    CrodefController ctrl,
  ) {
    final theme = Theme.of(context);
    final hub = ctrl.state?.webdavHub;
    final hubUrl = (hub != null && hub.url.isNotEmpty)
        ? hub.url
        : 'http://127.0.0.1:22448/';
    final hubActive = hub?.active ?? false;
    final mountedCount = hub?.mountedDevices.length ?? 0;

    return Card(
      key: const Key('android_mount_settings_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Android Mounted Storage (System Files & WebDAV)',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 8),
            Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: theme.colorScheme.surfaceContainerLow,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: theme.colorScheme.outlineVariant),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'WebDAV Hub',
                    style: theme.textTheme.labelMedium?.copyWith(
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 4),
                  SelectableText(
                    hubUrl,
                    style: theme.textTheme.bodySmall?.copyWith(
                      fontFamily: 'monospace',
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    hubActive
                        ? 'Active • $mountedCount mounted ${mountedCount == 1 ? 'device' : 'devices'}'
                        : 'Starts automatically on localhost when any device is mounted',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      OutlinedButton.icon(
                        key: const Key('copy_webdav_hub_url'),
                        onPressed: () async {
                          await Clipboard.setData(ClipboardData(text: hubUrl));
                          if (context.mounted) {
                            ScaffoldMessenger.of(context).showSnackBar(
                              const SnackBar(
                                content: Text('WebDAV Hub URL copied'),
                              ),
                            );
                          }
                        },
                        icon: const Icon(Icons.copy, size: 16),
                        label: const Text('Copy Hub URL'),
                      ),
                      OutlinedButton.icon(
                        key: const Key('rotate_webdav_password_btn'),
                        onPressed: ctrl.busy
                            ? null
                            : () async {
                                final rotated =
                                    await ctrl.rotateWebdavPassword();
                                if (rotated != null && context.mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    const SnackBar(
                                      content: Text('WebDAV password rotated'),
                                    ),
                                  );
                                }
                              },
                        icon: const Icon(Icons.password, size: 16),
                        label: const Text('Rotate Password'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 8),
            SwitchListTile(
              key: const Key('android_only_mounted_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Only show mounted devices in System Files'),
              subtitle: Text(
                ctrl.androidOnlyShowMounted
                    ? 'Only mounted devices appear in the System Files sidebar'
                    : 'All paired devices appear in System Files',
              ),
              value: ctrl.androidOnlyShowMounted,
              onChanged: ctrl.busy ? null : ctrl.setAndroidOnlyShowMounted,
            ),
            const Divider(),
            SwitchListTile(
              key: const Key('android_webdav_auth_switch'),
              contentPadding: EdgeInsets.zero,
              title: const Text('Protect local WebDAV with password'),
              subtitle: Text(
                ctrl.androidWebdavAuthRequired
                    ? 'Uses persistent HTTP Basic credentials across restarts (recommended)'
                    : 'Local apps can access mounted WebDAV URLs without a password',
              ),
              value: ctrl.androidWebdavAuthRequired,
              onChanged: ctrl.busy ? null : ctrl.setAndroidWebdavAuthRequired,
            ),
            const Divider(),
            Text(
              'Access Options',
              style: theme.textTheme.labelMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              '• System Files: Open Crodef from Android\'s built-in Files app (supports SAF local-only pickers).\n'
              '• Material Files / Solid Explorer / MiXplorer / VLC: Add $hubUrl once as a WebDAV server to browse all mounted devices.\n'
              '• ZArchiver / OEM File Managers: Enable Local Folder Mirror on a device card to sync into /storage/emulated/0/Crodef.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildTrustedRevokeCard(
    BuildContext context,
    CrodefController ctrl,
    CrodefState? state,
  ) {
    final devices = state?.trustedDevices ?? const <TrustedDevice>[];
    final theme = Theme.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Trusted Devices (${devices.length})',
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 6),
            if (devices.isEmpty)
              const Text('No trusted devices recorded.')
            else
              for (final dev in devices)
                ListTile(
                  dense: true,
                  contentPadding: EdgeInsets.zero,
                  leading: Icon(iconForOs(dev.os)),
                  title: Text(dev.name),
                  subtitle: Text(
                    dev.revoked
                        ? 'Revoked • ${dev.fingerprint}'
                        : dev.fingerprint,
                  ),
                  trailing: dev.revoked
                      ? const Chip(label: Text('Revoked'))
                      : OutlinedButton(
                          key: Key('revoke_device_${dev.id}'),
                          onPressed: ctrl.busy
                              ? null
                              : () => _confirmRevoke(context, ctrl, dev),
                          child: const Text('Revoke'),
                        ),
                ),
          ],
        ),
      ),
    );
  }

  Future<void> _confirmRevoke(
    BuildContext context,
    CrodefController ctrl,
    TrustedDevice dev,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('Revoke ${dev.name}?'),
        content: const Text(
          'This clears share ACLs for this device, disconnects active sessions, '
          'and removes any active mount.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Revoke'),
          ),
        ],
      ),
    );
    if (confirmed == true) {
      await ctrl.revokeDevice(dev.id);
    }
  }

  Widget _buildLinuxFuseCard(
    BuildContext context,
    CrodefController ctrl,
    DesktopEnvStatus? env,
  ) {
    final theme = Theme.of(context);
    final devFuse = env?.devFuseAvailable ?? false;
    final fm3 = env?.fusermount3Available ?? false;
    return Card(
      key: const Key('linux_fuse_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.terminal),
                const SizedBox(width: 8),
                Text(
                  'Linux Mount Root & FUSE3',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text('Mount Root: ${ctrl.platform.mountRoot}/<DeviceName>'),
            Text('/dev/fuse: ${devFuse ? 'Available' : 'Unavailable'}'),
            Text(
              'fusermount3: ${fm3 ? (env?.fusermount3Path ?? 'Available') : 'Missing'}',
            ),
            const SizedBox(height: 10),
            OutlinedButton.icon(
              onPressed: ctrl.openMountRoot,
              icon: const Icon(Icons.folder_open, size: 18),
              label: const Text('Open ~/Crodef'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildWindowsWinFspCard(
    BuildContext context,
    CrodefController ctrl,
    DesktopEnvStatus? env,
  ) {
    final theme = Theme.of(context);
    final installed = env?.winfspInstalled ?? false;
    final fwCmd = env?.firewallRuleCommand ?? '';
    return Card(
      key: const Key('windows_winfsp_card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                const Icon(Icons.desktop_windows),
                const SizedBox(width: 8),
                Text(
                  'Windows WinFsp & Private Firewall',
                  style: theme.textTheme.titleMedium?.copyWith(
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            const Text(r'UNC Mount Root: \\crodef\<DeviceName>'),
            Text(
              installed
                  ? 'WinFsp: Installed (${env?.winfspVersion ?? 'detected'})'
                  : 'WinFsp: Not detected — required for Explorer drive mounts',
            ),
            if (fwCmd.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                'Private Profile Firewall Command:',
                style: theme.textTheme.labelMedium,
              ),
              const SizedBox(height: 4),
              SelectableText(
                fwCmd,
                style: theme.textTheme.bodySmall?.copyWith(
                  fontFamily: 'monospace',
                ),
              ),
            ],
            const SizedBox(height: 10),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                if (!installed)
                  OutlinedButton.icon(
                    onPressed: () => ctrl.platform.openWinFspDownload(),
                    icon: const Icon(Icons.download, size: 18),
                    label: const Text('Install WinFsp'),
                  ),
                if (fwCmd.isNotEmpty) ...[
                  FilledButton.tonalIcon(
                    key: const Key('apply_windows_firewall_button'),
                    onPressed: ctrl.applyWindowsFirewallRule,
                    icon: const Icon(Icons.shield, size: 18),
                    label: const Text('Allow Private LAN Ports'),
                  ),
                  OutlinedButton.icon(
                    onPressed: () async {
                      await Clipboard.setData(ClipboardData(text: fwCmd));
                      if (context.mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(
                            content: Text('Firewall command copied'),
                          ),
                        );
                      }
                    },
                    icon: const Icon(Icons.copy, size: 18),
                    label: const Text('Copy Command'),
                  ),
                ],
              ],
            ),
            const SizedBox(height: 8),
            Text(
              'WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos '
              '(https://github.com/winfsp/winfsp)',
              style: theme.textTheme.bodySmall,
            ),
          ],
        ),
      ),
    );
  }
}
