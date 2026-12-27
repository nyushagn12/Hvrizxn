#import "TCFastExec.h"
#import "TCVirtualFS.h"
#import <stdatomic.h>
#import <pthread.h>

static const NSInteger kTCBackendAdvanced = TCFastExecBackendAdvanced;
static const NSInteger kTCBackendFast = TCFastExecBackendFast;
static const NSInteger kTCBackendTerminus = TCFastExecBackendTerminus;
static _Atomic NSInteger gTCBackend = TCFastExecBackendAdvanced;
static _Atomic BOOL gTCBackendLoaded = NO;

static pthread_mutex_t gTCMetricsLock = PTHREAD_MUTEX_INITIALIZER;
static NSMutableDictionary<NSString *, NSNumber *> *gTCMetrics;

static NSString *TCFastExecConfigPath(void) {
    return [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        @"Config/fast_exec.plist"];
}

void TCFastExecReload(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:TCFastExecConfigPath()];
    NSInteger backend = kTCBackendAdvanced;
    if ([d isKindOfClass:NSDictionary.class]) {
        id rawName = d[@"backend"];
        NSString *name = [rawName isKindOfClass:NSString.class]
            ? [(NSString *)rawName lowercaseString] : nil;
        if ([name isEqualToString:@"terminus"] || [name isEqualToString:@"classic"])
            backend = kTCBackendTerminus;
        else if ([name isEqualToString:@"fastexec"] || [name isEqualToString:@"fast"])
            backend = kTCBackendFast;
        else if ([name isEqualToString:@"advancedexec"] || [name isEqualToString:@"advanced"])
            backend = kTCBackendAdvanced;
        else if (d[@"fast_exec"] != nil)
            backend = [d[@"fast_exec"] boolValue] ? kTCBackendFast : kTCBackendTerminus;
    }
    atomic_store(&gTCBackend, backend);
    atomic_store(&gTCBackendLoaded, YES);
}

NSInteger TCFastExecBackendIndex(void) {
    if (!atomic_load(&gTCBackendLoaded)) TCFastExecReload();
    return atomic_load(&gTCBackend);
}

void TCFastExecSetBackendIndex(NSInteger index) {
    if (index < 0 || index > 2) index = kTCBackendAdvanced;
    atomic_store(&gTCBackend, index);
    atomic_store(&gTCBackendLoaded, YES);
    NSString *name = index == 0 ? @"advancedexec" : index == 1 ? @"fastexec" : @"terminus";
    NSDictionary *state = @{@"backend": name, @"fast_exec": @(index != 2)};
    NSString *path = TCFastExecConfigPath();
    [[NSFileManager defaultManager] createDirectoryAtPath:
        [path stringByDeletingLastPathComponent] withIntermediateDirectories:YES
        attributes:nil error:nil];
    [state writeToFile:path atomically:YES];
}

BOOL TCFastExecIsEnabled(void) {
    return TCFastExecBackendIndex() != kTCBackendTerminus;
}

BOOL TCAdvancedExecIsEnabled(void) {
    return TCFastExecBackendIndex() == kTCBackendAdvanced;
}

void TCFastExecSetEnabled(BOOL enabled) {
    TCFastExecSetBackendIndex(enabled ? kTCBackendFast : kTCBackendTerminus);
}

NSString *TCFastExecBackendName(void) {
    NSInteger index = TCFastExecBackendIndex();
    if (index == 0) return @"AdvancedExec";
    if (index == 1) return @"FastExec";
    return @"Terminus";
}

void TCFastExecRecordMetric(NSString *key, double amount) {
    if (!key.length) return;
    pthread_mutex_lock(&gTCMetricsLock);
    if (!gTCMetrics) gTCMetrics = [NSMutableDictionary dictionary];
    NSNumber *old = gTCMetrics[key] ?: @0;
    gTCMetrics[key] = @(old.doubleValue + amount);
    pthread_mutex_unlock(&gTCMetricsLock);
}

NSDictionary<NSString *, NSNumber *> *TCFastExecMetrics(void) {
    pthread_mutex_lock(&gTCMetricsLock);
    NSDictionary *copy = gTCMetrics ? [gTCMetrics copy] : @{};
    pthread_mutex_unlock(&gTCMetricsLock);
    return copy;
}

void TCFastExecResetMetrics(void) {
    pthread_mutex_lock(&gTCMetricsLock);
    gTCMetrics = [NSMutableDictionary dictionary];
    pthread_mutex_unlock(&gTCMetricsLock);
}

NSString *TCFastExecMetricsSummary(void) {
    NSDictionary<NSString *, NSNumber *> *m = TCFastExecMetrics();
    NSMutableString *out = [NSMutableString stringWithFormat:@"backend=%@\n",
        TCFastExecBackendName()];
    NSArray<NSString *> *keys = [[m allKeys] sortedArrayUsingSelector:@selector(compare:)];
    if (!keys.count) [out appendString:@"(no metrics recorded yet)\n"];
    for (NSString *key in keys)
        [out appendFormat:@"%@=%g\n", key, m[key].doubleValue];
    return out;
}

double TCFastExecProcessCacheTTL(void) {
    switch (TCFastExecBackendIndex()) {
        case kTCBackendAdvanced: return 0.60;
        case kTCBackendFast: return 0.75;
        default: return 0.0; // classic: no process cache
    }
}

double TCFastExecMetadataCacheTTL(void) {
    switch (TCFastExecBackendIndex()) {
        case kTCBackendAdvanced: return 3.0;
        case kTCBackendFast: return 5.0;
        default: return 0.0;
    }
}

BOOL TCFastExecSkipsSimulation(void) {
    return TCFastExecIsEnabled();
}
