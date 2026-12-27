#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// FastExec is Hvrizxn's experimental fork of the Terminus execution layer.
/// It enables persistent caches and the faster install/injection pipeline.
/// The classic Terminus path remains available as a fallback.
FOUNDATION_EXPORT BOOL TCFastExecIsEnabled(void);
FOUNDATION_EXPORT void TCFastExecSetEnabled(BOOL enabled);
FOUNDATION_EXPORT void TCFastExecReload(void);
FOUNDATION_EXPORT NSString *TCFastExecBackendName(void);

NS_ASSUME_NONNULL_END
