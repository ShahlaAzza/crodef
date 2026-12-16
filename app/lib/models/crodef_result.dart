/// Error payload returned inside a `crodef-ffi` failure envelope:
/// `{"ok":false,"error":{"code":"...","message":"..."}}`.
class CrodefError implements Exception {
  const CrodefError(this.code, this.message);

  factory CrodefError.fromJson(Object? json) {
    if (json is Map<String, dynamic>) {
      return CrodefError(
        (json['code'] as String?) ?? 'EIO',
        (json['message'] as String?) ?? 'Unknown Crodef error',
      );
    }
    return const CrodefError('EIO', 'Malformed Crodef error payload');
  }

  /// Stable machine-readable code (`ENOENT`, `EACCES`, `PairingExpired`, ...).
  final String code;

  /// Human-readable message.
  final String message;

  @override
  String toString() => 'CrodefError($code): $message';

  @override
  bool operator ==(Object other) =>
      other is CrodefError && other.code == code && other.message == message;

  @override
  int get hashCode => Object.hash(code, message);
}

/// Typed result of a backend call mirroring the `crodef-ffi` JSON envelope.
sealed class CrodefResult<T> {
  const CrodefResult();

  /// Successful result carrying [data].
  const factory CrodefResult.ok(T data) = CrodefOk<T>;

  /// Failed result carrying [error].
  const factory CrodefResult.err(CrodefError error) = CrodefErr<T>;

  /// Parses an envelope already decoded from JSON.
  static CrodefResult<T> fromEnvelopeMap<T>(
    Object? decoded,
    T Function(Object? data) parse,
  ) {
    if (decoded is! Map<String, dynamic>) {
      return CrodefResult<T>.err(
        const CrodefError('EIO', 'FFI response is not a JSON object'),
      );
    }
    final ok = decoded['ok'];
    if (ok == true) {
      try {
        return CrodefResult<T>.ok(parse(decoded['data']));
      } catch (e) {
        return CrodefResult<T>.err(
          CrodefError('EINVAL', 'Failed to parse FFI response data: $e'),
        );
      }
    }
    return CrodefResult<T>.err(CrodefError.fromJson(decoded['error']));
  }

  bool get isOk => this is CrodefOk<T>;

  bool get isErr => this is CrodefErr<T>;

  /// Returns the data or `null` on error.
  T? get dataOrNull => switch (this) {
        CrodefOk<T>(:final data) => data,
        CrodefErr<T>() => null,
      };

  /// Returns the error or `null` on success.
  CrodefError? get errorOrNull => switch (this) {
        CrodefOk<T>() => null,
        CrodefErr<T>(:final error) => error,
      };

  /// Returns the data or throws the contained [CrodefError].
  T get valueOrThrow => switch (this) {
        CrodefOk<T>(:final data) => data,
        CrodefErr<T>(:final error) => throw error,
      };

  /// Maps successful data into another type.
  CrodefResult<R> map<R>(R Function(T data) f) => switch (this) {
        CrodefOk<T>(:final data) => CrodefResult<R>.ok(f(data)),
        CrodefErr<T>(:final error) => CrodefResult<R>.err(error),
      };
}

final class CrodefOk<T> extends CrodefResult<T> {
  const CrodefOk(this.data);

  final T data;

  @override
  String toString() => 'CrodefOk($data)';
}

final class CrodefErr<T> extends CrodefResult<T> {
  const CrodefErr(this.error);

  final CrodefError error;

  @override
  String toString() => 'CrodefErr($error)';
}
