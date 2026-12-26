#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Decompresses a Debian payload archive member (data.tar.* or control.tar.*).
/// Supports uncompressed tar, gzip, xz, zstd and legacy LZMA.
FOUNDATION_EXPORT NSData * _Nullable TCDecompressArchivePayload(NSData *data,
                                                               NSError **error);
FOUNDATION_EXPORT BOOL TCDataLooksLikeTar(NSData *data);

NS_ASSUME_NONNULL_END
