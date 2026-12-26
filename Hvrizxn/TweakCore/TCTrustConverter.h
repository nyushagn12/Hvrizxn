#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Real Mach-O ad-hoc code-signature converter.
///
/// Rebuilds a SHA-256 CodeDirectory for an arm64/arm64e dylib and writes a
/// structurally valid LC_CODE_SIGNATURE superblob. This is the same format
/// AMFI/cs_validate_codedirectory parses for ad-hoc signed libraries. It does
/// not modify kernel/SPTM state and does not bypass SPTM; it makes the dylib
/// a properly self-signed Mach-O so loaders that accept ad-hoc code accept it.
FOUNDATION_EXPORT BOOL TCTrustConvertDylib(NSString *path, NSError **error);
FOUNDATION_EXPORT BOOL TCTrustVerifyDylib(NSString *path, NSError **error);
/// Rewrites /var/jb and translated /usr/lib //Library dependencies inside a
/// Mach-O to @loader_path-relative paths under TweakCore's fakeroot. This is
/// required because dyld resolves LC_LOAD_DYLIB before our path shim can run.
FOUNDATION_EXPORT BOOL TCTrustRewriteDependencies(NSString *path,
                                                  NSString *relativeInstallPath,
                                                  NSString *rootPath,
                                                  NSError **error);
FOUNDATION_EXPORT NSDictionary<NSString *, id> * _Nullable TCTrustInspectDylib(NSString *path);

NS_ASSUME_NONNULL_END
