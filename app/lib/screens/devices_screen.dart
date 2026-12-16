import 'dart:async';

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
    final supportsMounts = controller.platform.supportsDesktopMounts;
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
              Text(
                isMounted
                    ? 'Mounted: ${mount!.location}'
                    : 'Mount target: ${controller.platform.mountLocationFor(device.name)}',
                style: theme.textTheme.bodySmall,
                overflow: TextOverflow.ellipsis,
              ),
              const SizedBox(height: 6),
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
