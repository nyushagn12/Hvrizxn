#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Backend selection:
/// 0 = AdvancedExec (attempts real uid=0 root + real /var/jb environment)
/// 1 = FastExec (unrestricted mobile + fake-root path shim, fast path)
/// 2 = Terminus (classic conservative path)
typedef NS_ENUM(NSInteger, TCFastExecBackend) {
    TCFastExecBackendAdvanced = 0,
    TCFastExecBackendFast = 1,
    TCFastExecBackendTerminus = 2,
};

FOUNDATION_EXPORT NSInteger TCFastExecBackendIndex(void);
FOUNDATION_EXPORT void TCFastExecSetBackendIndex(NSInteger index);
FOUNDATION_EXPORT BOOL TCFastExecIsEnabled(void);
FOUNDATION_EXPORT BOOL TCAdvancedExecIsEnabled(void);
FOUNDATION_EXPORT void TCFastExecSetEnabled(BOOL enabled);
FOUNDATION_EXPORT void TCFastExecReload(void);
FOUNDATION_EXPORT NSString *TCFastExecBackendName(void);

/// FastExec performance telemetry. Counters are process-local and cheap to
/// update from the hot paths (process scans, shim verification, injection).
FOUNDATION_EXPORT void TCFastExecRecordMetric(NSString *key, double amount);
FOUNDATION_EXPORT NSDictionary<NSString *, NSNumber *> *TCFastExecMetrics(void);
FOUNDATION_EXPORT void TCFastExecResetMetrics(void);
FOUNDATION_EXPORT NSString *TCFastExecMetricsSummary(void);

/// Backend-tuned cache lifetimes used by the process/shim/injection caches.
/// FastExec/AdvancedExec trade a little staleness for noticeably fewer KRW
/// round trips; Terminus keeps the conservative values.
FOUNDATION_EXPORT double TCFastExecProcessCacheTTL(void);
FOUNDATION_EXPORT double TCFastExecMetadataCacheTTL(void);
FOUNDATION_EXPORT BOOL TCFastExecSkipsSimulation(void);

NS_ASSUME_NONNULL_END
