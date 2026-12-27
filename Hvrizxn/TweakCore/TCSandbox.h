#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Kernel-level sandbox extension escape for mobile processes (ported from
/// Cyanide's confirmed on-device technique). It rewrites the target process's
/// own sandbox extension set so the target can read TweakCore's fakeroot even
/// when the app and target have different data containers.
/// Only kernel pointers are validated before any write; failures are
/// fail-closed and never touch ucred identity fields or SPTM state.
FOUNDATION_EXPORT BOOL TCSandboxEscapeSelf(NSError **error);
FOUNDATION_EXPORT BOOL TCSandboxGrantRootAccessToProc(uint64_t procAddress,
                                                      NSError **error);
FOUNDATION_EXPORT BOOL TCSandboxGrantRootAccessToPID(pid_t pid,
                                                     NSError **error);
/// Best-effort library-validation drop for a mobile target process. It reads
/// the target csops status, locates the matching proc_ro p_csflags word, and
/// clears CS_REQUIRE_LV/CS_FORCED_LV. Fails closed if discovery is ambiguous.
FOUNDATION_EXPORT BOOL TCDisableLibraryValidation(pid_t pid,
                                                  uint64_t procAddress,
                                                  NSError **error);
/// AdvancedExec: establishes real /var/jb and /var/mobile/TweakCore links
/// using the sandbox escape and APFS inode metadata. Experimental and fail-closed.
FOUNDATION_EXPORT BOOL TCAdvancedExecPrepareRootEnvironment(NSError **error);

NS_ASSUME_NONNULL_END
