#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Kernel-level sandbox extension escape for mobile processes (ported from
/// Cyanide's confirmed on-device technique). It rewrites the target process's
/// own sandbox extension set so the target can read TweakCore's fakeroot even
/// when the app and target have different data containers.
/// Only kernel pointers are validated before any write; failures are
/// fail-closed and never touch SPTM state. FastExec/terminus never modify
/// credentials; AdvancedExec additionally attempts uid/gid 0 via its own
/// ucred credential block through TCAdvancedExecAttemptRealRoot().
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

/// AdvancedExec: one-line/multi-line diagnostics for the root environment.
/// Never mutates state; safe to call from UI, watcher and self-test.
FOUNDATION_EXPORT NSString *TCAdvancedExecRootEnvironmentStatus(void);

/// Verifies that the current process can open TweakCore's root read/write and
/// that /var/jb resolves. Returns NO and fills error when access is missing.
FOUNDATION_EXPORT BOOL TCSandboxVerifySelfAccess(NSError **error);

/// AdvancedExec only: attempts real root credentials (uid/gid 0) for the
/// TweakCore watcher by patching its own ucred posix_cred fields via KRW.
/// FastExec must never call this; FastExec stays on the mobile uid with the
/// fake-root path shim. Fails closed when the credential layout is ambiguous.
FOUNDATION_EXPORT BOOL TCAdvancedExecAttemptRealRoot(NSError **error);
FOUNDATION_EXPORT BOOL TCAdvancedExecHasRealRoot(void);
/// Describes which stage of the AdvancedExec root chain succeeded:
/// none, self-ucred, launchd-ucred, or launchd-helper.
FOUNDATION_EXPORT NSString *TCAdvancedExecRootChainMode(void);

/// AdvancedExec Stage 3 privileged file helpers executed inside launchd
/// (pid 1, uid 0, unsandboxed) through the Duo RemoteCall executor.
FOUNDATION_EXPORT BOOL TCAdvancedExecRootCreateSymlink(NSString *targetPath,
                                                        NSString *linkPath,
                                                        NSError **error);
FOUNDATION_EXPORT BOOL TCAdvancedExecRootEnsureDirectory(NSString *path,
                                                         uint32_t mode,
                                                         NSError **error);
FOUNDATION_EXPORT BOOL TCAdvancedExecRootWriteFile(NSString *path,
                                                   NSData *data,
                                                   NSError **error);

NS_ASSUME_NONNULL_END
