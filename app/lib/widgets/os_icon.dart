import 'package:material_ui/material_ui.dart';

import '../models/models.dart';

/// Maps a Crodef [OsType] to a Material icon.
IconData iconForOs(OsType os) => switch (os) {
      OsType.linux => Icons.terminal,
      OsType.windows => Icons.desktop_windows,
      OsType.android => Icons.phone_android,
      OsType.macOs => Icons.laptop_mac,
      OsType.unknown => Icons.devices,
    };

/// Reusable chip showing Online / Offline status.
class StatusBadge extends StatelessWidget {
  const StatusBadge({
    super.key,
    required this.label,
    required this.active,
  });

  final String label;
  final bool active;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final bg = active ? scheme.primaryContainer : scheme.surfaceContainerHighest;
    final fg = active ? scheme.onPrimaryContainer : scheme.onSurfaceVariant;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
      decoration: BoxDecoration(
        color: bg,
        borderRadius: BorderRadius.circular(999),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(
            Icons.circle,
            size: 8,
            color: active ? Colors.green.shade600 : scheme.outline,
          ),
          const SizedBox(width: 5),
          Text(
            label,
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
                  color: fg,
                  fontWeight: FontWeight.w600,
                ),
          ),
        ],
      ),
    );
  }
}
