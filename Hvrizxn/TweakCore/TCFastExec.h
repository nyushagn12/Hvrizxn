#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Backend selection:
/// 0 = AdvancedExec (FastExec + real root environment setup; experimental)
/// 1 = FastExec (caches/fast path; experimental)
/// 2 = Terminus (classic conservative path)
FOUNDATION_EXPORT NSInteger TCFastExecBackendIndex(void);
FOUNDATION_EXPORT void TCFastExecSetBackendIndex(NSInteger index);
FOUNDATION_EXPORT BOOL TCFastExecIsEnabled(void);
FOUNDATION_EXPORT BOOL TCAdvancedExecIsEnabled(void);
FOUNDATION_EXPORT void TCFastExecSetEnabled(BOOL enabled);
FOUNDATION_EXPORT void TCFastExecReload(void);
FOUNDATION_EXPORT NSString *TCFastExecBackendName(void);

NS_ASSUME_NONNULL_END
