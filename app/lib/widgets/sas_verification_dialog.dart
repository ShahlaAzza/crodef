import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import 'os_icon.dart';

/// Prominent modal confirmation dialog for 6-digit `XXX-XXX` SAS verification.
class SasVerificationDialog extends StatelessWidget {
  const SasVerificationDialog({
    super.key,
    required this.prompt,
    required this.onDecision,
  });

  final PendingSasPrompt prompt;
  final ValueChanged<bool> onDecision;

  static Future<bool?> show(
    BuildContext context,
    PendingSasPrompt prompt,
  ) =>
      showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => SasVerificationDialog(
          prompt: prompt,
          onDecision: (approved) => Navigator.of(ctx).pop(approved),
        ),
      );

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return AlertDialog(
      icon: Icon(Icons.verified_user, color: scheme.primary, size: 32),
      title: const Text('Verify 6-Digit SAS Code'),
      content: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 400),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              'Confirm this code matches on the other device before trusting it:',
              style: theme.textTheme.bodyMedium,
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 16),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 18),
              decoration: BoxDecoration(
                color: scheme.primaryContainer,
                borderRadius: BorderRadius.circular(16),
              ),
              child: SelectableText(
                prompt.formattedCode,
                textAlign: TextAlign.center,
                style: theme.textTheme.displaySmall?.copyWith(
                  color: scheme.onPrimaryContainer,
                  fontWeight: FontWeight.bold,
                  letterSpacing: 4,
                ),
              ),
            ),
            const SizedBox(height: 16),
            ListTile(
              dense: true,
              contentPadding: EdgeInsets.zero,
              leading: Icon(iconForOs(prompt.peerOs)),
              title: Text(prompt.peerName),
              subtitle: Text(
                '${prompt.peerOs.label} • ${prompt.peerFingerprint}',
              ),
            ),
          ],
        ),
      ),
      actions: [
        OutlinedButton.icon(
          onPressed: () => onDecision(false),
          icon: const Icon(Icons.close),
          label: const Text('Reject'),
        ),
        FilledButton.icon(
          onPressed: () => onDecision(true),
          icon: const Icon(Icons.check),
          label: const Text('Approve'),
        ),
      ],
    );
  }
}
