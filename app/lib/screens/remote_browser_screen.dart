import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';

import '../models/models.dart';
import '../state/crodef_controller.dart';

/// In-app remote file browser backed by `clientReaddir`, `clientStat`, and
/// `clientReadAt`. Serves as a built-in fallback on Android vendor ROMs and
/// lets users download and open remote files with external apps (e.g. ZArchiver).
class RemoteBrowserScreen extends StatefulWidget {
  const RemoteBrowserScreen({
    super.key,
    required this.controller,
    required this.device,
    this.initialPath = '/',
    this.downloadDirResolver,
    this.fileWriter,
  });

  final CrodefController controller;
  final TrustedDevice device;
  final String initialPath;

  /// Optional override for where downloaded files are saved (useful in tests).
  final Future<Directory> Function()? downloadDirResolver;

  /// Optional override for persisting downloaded bytes to [file] (useful in
  /// widget tests running under `FakeAsync` without async `dart:io` sinks).
  final Future<void> Function(File file, Uint8List bytes)? fileWriter;

  @override
  State<RemoteBrowserScreen> createState() => _RemoteBrowserScreenState();
}

class _RemoteBrowserScreenState extends State<RemoteBrowserScreen> {
  static const int _chunkSize = 256 * 1024;

  late String _currentPath;
  List<VfsDirEntry> _entries = const [];
  bool _loading = true;
  String? _error;
  String? _downloadingName;
  double? _downloadProgress;

  @override
  void initState() {
    super.initState();
    _currentPath = _normalizePath(widget.initialPath);
    unawaited(_loadDirectory(_currentPath, initial: true));
  }

  static String _normalizePath(String path) {
    final trimmed = path.trim();
    if (trimmed.isEmpty || trimmed == '/') return '/';
    final withLeading = trimmed.startsWith('/') ? trimmed : '/$trimmed';
    return withLeading.endsWith('/') && withLeading.length > 1
        ? withLeading.substring(0, withLeading.length - 1)
        : withLeading;
  }

  String _childPath(String name) =>
      _currentPath == '/' ? '/$name' : '$_currentPath/$name';

  String? _parentPath() {
    if (_currentPath == '/') return null;
    final idx = _currentPath.lastIndexOf('/');
    if (idx <= 0) return '/';
    return _currentPath.substring(0, idx);
  }

  List<({String label, String path})> _breadcrumbs() {
    final crumbs = <({String label, String path})>[
      (label: widget.device.name, path: '/'),
    ];
    if (_currentPath == '/') return crumbs;
    final parts = _currentPath.split('/').where((s) => s.isNotEmpty);
    var acc = '';
    for (final part in parts) {
      acc = '$acc/$part';
      crumbs.add((label: part, path: acc));
    }
    return crumbs;
  }

  Future<void> _loadDirectory(String path, {bool initial = false}) async {
    final normalized = _normalizePath(path);
    if (initial) {
      _currentPath = normalized;
      _loading = true;
      _error = null;
    } else {
      setState(() {
        _currentPath = normalized;
        _loading = true;
        _error = null;
      });
    }

    final res = await widget.controller.backend.clientReaddir(
      widget.device.id,
      normalized,
    );
    if (!mounted) return;
    if (res.isOk) {
      final list = List<VfsDirEntry>.from(res.valueOrThrow)
        ..sort((a, b) {
          final aDir = a.metadata.kind == VfsNodeKind.directory ? 0 : 1;
          final bDir = b.metadata.kind == VfsNodeKind.directory ? 0 : 1;
          if (aDir != bDir) return aDir.compareTo(bDir);
          return a.name.toLowerCase().compareTo(b.name.toLowerCase());
        });
      setState(() {
        _entries = list;
        _loading = false;
      });
    } else {
      setState(() {
        _entries = const [];
        _loading = false;
        _error = res.errorOrNull?.message ?? 'Failed to list directory';
      });
    }
  }

  Future<Directory> _resolveDownloadDirectory() async {
    final custom = widget.downloadDirResolver;
    if (custom != null) {
      final dir = await custom();
      if (!dir.existsSync()) {
        await dir.create(recursive: true);
      }
      return dir;
    }

    final candidates = <String>[];
    if (Platform.isAndroid) {
      candidates.add('/storage/emulated/0/Download/Crodef');
    } else if (Platform.isWindows) {
      final profile = Platform.environment['USERPROFILE'];
      if (profile != null && profile.isNotEmpty) {
        candidates.add('$profile\\Downloads\\Crodef');
      }
    } else {
      final home = Platform.environment['HOME'];
      if (home != null && home.isNotEmpty) {
        candidates.add('$home/Downloads/Crodef');
      }
    }
    candidates.add(
      '${Directory.systemTemp.path}${Platform.pathSeparator}crodef_downloads',
    );

    for (final path in candidates) {
      try {
        final dir = Directory(path);
        await dir.create(recursive: true);
        return dir;
      } catch (_) {
        continue;
      }
    }
    return Directory.systemTemp;
  }

  Future<void> _downloadFile(
    VfsDirEntry entry, {
    required bool openAfterDownload,
  }) async {
    if (_downloadingName != null) return;
    final remotePath = _childPath(entry.name);
    setState(() {
      _downloadingName = entry.name;
      _downloadProgress = 0;
    });

    try {
      final statRes = await widget.controller.backend.clientStat(
        widget.device.id,
        remotePath,
      );
      final totalSize =
          statRes.isOk ? statRes.valueOrThrow.size : entry.metadata.size;

      final dir = await _resolveDownloadDirectory();
      final safeName = entry.name.replaceAll(RegExp(r'[\\/:*?"<>|]'), '_');
      final outFile = File('${dir.path}${Platform.pathSeparator}$safeName');
      final customWriter = widget.fileWriter;
      final sink = customWriter == null ? outFile.openWrite() : null;
      final buffer = customWriter == null ? null : BytesBuilder(copy: false);

      var offset = 0;
      try {
        while (true) {
          final remaining = totalSize > 0 ? totalSize - offset : _chunkSize;
          final toRead = remaining > _chunkSize ? _chunkSize : remaining;
          if (totalSize > 0 && toRead <= 0) break;

          final readRes = await widget.controller.backend.clientReadAt(
            widget.device.id,
            remotePath,
            offset,
            toRead > 0 ? toRead : _chunkSize,
          );
          if (!readRes.isOk) {
            throw Exception(
              readRes.errorOrNull?.message ?? 'Failed reading remote file',
            );
          }
          final chunk = readRes.valueOrThrow.bytes;
          if (chunk.isEmpty) break;
          if (sink != null) {
            sink.add(chunk);
          } else {
            buffer!.add(chunk);
          }
          offset += chunk.length;
          if (mounted) {
            setState(() {
              _downloadProgress =
                  totalSize > 0 ? (offset / totalSize).clamp(0.0, 1.0) : null;
            });
          }
          if (chunk.length < _chunkSize && totalSize <= 0) break;
        }
        if (sink != null) {
          await sink.flush();
        } else {
          await customWriter!(outFile, buffer!.takeBytes());
        }
      } finally {
        await sink?.close();
      }

      if (!mounted) return;
      var opened = false;
      if (openAfterDownload) {
        opened = await widget.controller.platform.openLocalFile(outFile.path);
      }
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            opened
                ? 'Opened ${entry.name} (${outFile.path})'
                : 'Saved to ${outFile.path}',
          ),
          action: !opened
              ? SnackBarAction(
                  label: 'Open',
                  onPressed: () {
                    unawaited(
                      widget.controller.platform.openLocalFile(outFile.path),
                    );
                  },
                )
              : null,
        ),
      );
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Download failed: $e')),
      );
    } finally {
      if (mounted) {
        setState(() {
          _downloadingName = null;
          _downloadProgress = null;
        });
      }
    }
  }

  Future<void> _showFileActions(VfsDirEntry entry) async {
    final remotePath = _childPath(entry.name);
    final statRes = await widget.controller.backend.clientStat(
      widget.device.id,
      remotePath,
    );
    final meta = statRes.isOk ? statRes.valueOrThrow : entry.metadata;
    if (!mounted) return;

    await showModalBottomSheet<void>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Icon(Icons.insert_drive_file_outlined),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      entry.name,
                      style: Theme.of(ctx).textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.w600,
                          ),
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                'Size: ${formatBytes(meta.size)} • Path: $remotePath',
                style: Theme.of(ctx).textTheme.bodySmall,
              ),
              const SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton.icon(
                      key: Key('save_local_${entry.name}'),
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(
                          _downloadFile(entry, openAfterDownload: false),
                        );
                      },
                      icon: const Icon(Icons.download),
                      label: const Text('Save Locally'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: FilledButton.icon(
                      key: Key('download_open_${entry.name}'),
                      onPressed: () {
                        Navigator.of(ctx).pop();
                        unawaited(
                          _downloadFile(entry, openAfterDownload: true),
                        );
                      },
                      icon: const Icon(Icons.open_in_new),
                      label: const Text('Download & Open'),
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final crumbs = _breadcrumbs();
    final parent = _parentPath();
    final theme = Theme.of(context);

    return Scaffold(
      appBar: AppBar(
        title: Text(widget.device.name),
        actions: [
          if (parent != null)
            IconButton(
              key: const Key('browser_up_button'),
              tooltip: 'Up',
              icon: const Icon(Icons.arrow_upward),
              onPressed: () => unawaited(_loadDirectory(parent)),
            ),
          IconButton(
            key: const Key('browser_refresh_button'),
            tooltip: 'Refresh',
            icon: const Icon(Icons.refresh),
            onPressed: () => unawaited(_loadDirectory(_currentPath)),
          ),
        ],
      ),
      body: Column(
        children: [
          Material(
            color: theme.colorScheme.surfaceContainerLow,
            child: SizedBox(
              height: 44,
              child: SingleChildScrollView(
                key: const Key('browser_breadcrumbs'),
                scrollDirection: Axis.horizontal,
                padding: const EdgeInsets.symmetric(horizontal: 12),
                child: Row(
                  children: [
                    for (var i = 0; i < crumbs.length; i++) ...[
                      if (i > 0)
                        Icon(
                          Icons.chevron_right,
                          size: 16,
                          color: theme.colorScheme.outline,
                        ),
                      TextButton(
                        key: Key('crumb_${crumbs[i].path}'),
                        style: TextButton.styleFrom(
                          padding: const EdgeInsets.symmetric(horizontal: 8),
                          minimumSize: const Size(0, 32),
                        ),
                        onPressed: () =>
                            unawaited(_loadDirectory(crumbs[i].path)),
                        child: Text(
                          crumbs[i].label,
                          style: i == crumbs.length - 1
                              ? const TextStyle(fontWeight: FontWeight.w600)
                              : null,
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
          if (_downloadingName != null) ...[
            LinearProgressIndicator(value: _downloadProgress),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
              child: Row(
                children: [
                  const Icon(Icons.downloading, size: 16),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      'Downloading $_downloadingName…',
                      style: theme.textTheme.bodySmall,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                ],
              ),
            ),
          ],
          Expanded(
            child: _buildBody(context),
          ),
        ],
      ),
    );
  }

  Widget _buildBody(BuildContext context) {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                Icons.error_outline,
                size: 40,
                color: Theme.of(context).colorScheme.error,
              ),
              const SizedBox(height: 8),
              Text(_error!, textAlign: TextAlign.center),
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: () => unawaited(_loadDirectory(_currentPath)),
                icon: const Icon(Icons.refresh),
                label: const Text('Retry'),
              ),
            ],
          ),
        ),
      );
    }
    if (_entries.isEmpty) {
      return RefreshIndicator(
        onRefresh: () => _loadDirectory(_currentPath),
        child: ListView(
          children: const [
            SizedBox(height: 96),
            Center(child: Text('This folder is empty.')),
          ],
        ),
      );
    }
    return RefreshIndicator(
      onRefresh: () => _loadDirectory(_currentPath),
      child: ListView.separated(
        key: const Key('browser_entry_list'),
        itemCount: _entries.length,
        separatorBuilder: (_, _) => const Divider(height: 1),
        itemBuilder: (context, index) {
          final entry = _entries[index];
          final isDir = entry.metadata.kind == VfsNodeKind.directory;
          return ListTile(
            key: Key('browser_entry_${entry.name}'),
            leading: Icon(
              isDir ? Icons.folder : Icons.insert_drive_file_outlined,
              color: isDir ? Theme.of(context).colorScheme.primary : null,
            ),
            title: Text(entry.name),
            subtitle: Text(
              isDir ? 'Folder' : formatBytes(entry.metadata.size),
            ),
            trailing: isDir
                ? const Icon(Icons.chevron_right)
                : IconButton(
                    key: Key('browser_download_${entry.name}'),
                    tooltip: 'Download & Open',
                    icon: const Icon(Icons.download_outlined),
                    onPressed: _downloadingName != null
                        ? null
                        : () => unawaited(
                              _downloadFile(entry, openAfterDownload: true),
                            ),
                  ),
            onTap: () {
              if (isDir) {
                unawaited(_loadDirectory(_childPath(entry.name)));
              } else {
                unawaited(_showFileActions(entry));
              }
            },
          );
        },
      ),
    );
  }
}
