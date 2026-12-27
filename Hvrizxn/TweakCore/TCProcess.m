#import "TCProcess.h"
#import "TCKernel.h"
#import "TCFastExec.h"
#import "offsets_24a94425.h"
#import <pthread.h>
#import <limits.h>
#import <string.h>

// Runtime-selected Terminus RemoteCall layout for the active target profile.
enum { TCProcPIDTBSDINFO = 3 };
extern int proc_pidinfo(int, int, uint64_t, void *, int);
extern int proc_pidpath(int, void *, uint32_t);

static const KRWDuoRemoteCallOffsets *TCProcLayout(void) {
    return KRWDuoRemoteCallOffsetsForCurrentTarget();
}
static uint32_t TCProcPidOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_pid ? o->proc_pid : 0x60;
}
static uint32_t TCProcNameOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_name ? o->proc_name : 0x56d;
}
static uint32_t TCProcTaskOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_task ? o->proc_task : 0x768;
}
static uint32_t TCProcNextOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_list_next ? o->proc_list_next : 0x0;
}
static uint32_t TCProcRoOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_ro ? o->proc_ro : 0x18;
}
static uint32_t TCProcRoUcredOffset(void) {
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    return o && o->proc_ro_ucred ? o->proc_ro_ucred : 0x30;
}

typedef struct {
    uint32_t flags;
    uint32_t status;
    uint32_t xstatus;
    uint32_t pid;
    uint32_t ppid;
    uid_t uid;
    gid_t gid;
    uid_t ruid;
    gid_t rgid;
    uid_t svuid;
    gid_t svgid;
    uint32_t reserved;
    char command[16];
    char name[32];
    uint32_t nfiles;
    uint32_t pgid;
    uint32_t pjobc;
    uint32_t tdev;
    uint32_t tpgid;
    int32_t nice;
    uint64_t startSeconds;
    uint64_t startMicroseconds;
} TCProcBSDInfo;

@implementation TCProcessInfo
@end

static NSArray<TCProcessInfo *> *gTCProcCache;
static CFAbsoluteTime gTCProcCacheTime;
static NSMutableDictionary<NSNumber *, NSDictionary<NSString *, NSString *> *> *gTCMetaCache;
static NSMutableDictionary<NSNumber *, NSNumber *> *gTCMetaCacheTimes;
static pthread_mutex_t gTCProcCacheLock = PTHREAD_MUTEX_INITIALIZER;

@implementation TCProcess

+ (instancetype)shared {
    static TCProcess *process;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ process = [TCProcess new]; });
    return process;
}

- (uint64_t)allprocAddress {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) return 0;
    const KRWDuoRemoteCallOffsets *o = TCProcLayout();
    if (!o || !o->allproc) return 0;
    return o->allproc + kernel.kernelSlide;
}

- (NSString *)nameAtProc:(uint64_t)proc {
    char name[17] = {0};
    if (![TCKernel.shared readAddress:proc + TCProcNameOffset()
                               buffer:name size:sizeof(name) - 1])
        return @"";
    return [NSString stringWithUTF8String:name] ?: @"";
}

- (nullable NSString *)executablePathForPID:(pid_t)pid {
    char path[PATH_MAX] = {0};
    if (proc_pidpath(pid, path, sizeof(path)) > 0)
        return [NSString stringWithUTF8String:path];
    return nil;
}

- (nullable NSString *)bundleIDForPID:(pid_t)pid {
    NSString *path = [self executablePathForPID:pid];
    if (!path) return nil;
    NSString *infoPath = [[path stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    return [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]
        ? info[@"CFBundleIdentifier"] : nil;
}

- (uid_t)uidForPID:(pid_t)pid proc:(uint64_t)proc {
    TCProcBSDInfo info = {0};
    int copied = proc_pidinfo(pid, TCProcPIDTBSDINFO, 0, &info,
                              (int)sizeof(info));
    if (copied == (int)sizeof(info) && info.pid == (uint32_t)pid)
        return info.uid;
    // Fallback: read proc_ro->ucred->cr_uid from the kernel (read-only).
    TCKernel *kernel = TCKernel.shared;
    if (kernel.ready && proc) {
        uint64_t procRo = [kernel read64OrZero:proc + TCProcRoOffset()];
        if (procRo) {
            uint64_t ucred = [kernel read64OrZero:procRo + TCProcRoUcredOffset()];
            if (ucred) {
                uint32_t uid = 0;
                if ([kernel readAddress:ucred + 0x4 buffer:&uid size:sizeof(uid)] &&
                    uid < 65535)
                    return (uid_t)uid;
            }
        }
    }
    return (uid_t)-1;
}

- (void)invalidateProcessCache {
    pthread_mutex_lock(&gTCProcCacheLock);
    gTCProcCache = nil;
    gTCProcCacheTime = 0;
    pthread_mutex_unlock(&gTCProcCacheLock);
}

- (void)populateMetadataForProcess:(TCProcessInfo *)process {
    if (!process || process.pid <= 1) return;
    if (process.executablePath.length && process.bundleIdentifier.length) return;
    double ttl = TCFastExecMetadataCacheTTL();
    CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
    pthread_mutex_lock(&gTCProcCacheLock);
    if (!gTCMetaCache) gTCMetaCache = [NSMutableDictionary dictionary];
    if (!gTCMetaCacheTimes) gTCMetaCacheTimes = [NSMutableDictionary dictionary];
    NSDictionary *cached = gTCMetaCache[@(process.pid)];
    NSNumber *cachedAt = gTCMetaCacheTimes[@(process.pid)];
    BOOL cacheFresh = cached != nil && ttl > 0 && cachedAt != nil &&
        (now - cachedAt.doubleValue) < ttl;
    pthread_mutex_unlock(&gTCProcCacheLock);
    if (cached && !cacheFresh) {
        [TCFastExecRecordMetric(@"metadata.cache.expired", 1)];
    }
    NSString *path = cacheFresh ? cached[@"path"] : nil;
    NSString *bundle = cacheFresh ? cached[@"bundle"] : nil;
    if (!path) {
        path = [self executablePathForPID:process.pid] ?: @"";
        bundle = [self bundleIDForPID:process.pid] ?: @"";
        pthread_mutex_lock(&gTCProcCacheLock);
        gTCMetaCache[@(process.pid)] = @{@"path": path, @"bundle": bundle};
        gTCMetaCacheTimes[@(process.pid)] = @(CFAbsoluteTimeGetCurrent());
        pthread_mutex_unlock(&gTCProcCacheLock);
    } else {
        [TCFastExecRecordMetric(@"metadata.cache.hit", 1)];
    }
    process.executablePath = path;
    process.bundleIdentifier = bundle;
}

- (NSArray<TCProcessInfo *> *)mobileProcesses {
    double ttl = TCFastExecProcessCacheTTL();
    if (ttl > 0) {
        pthread_mutex_lock(&gTCProcCacheLock);
        CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
        if (gTCProcCache && now - gTCProcCacheTime < ttl) {
            NSArray *cached = gTCProcCache;
            pthread_mutex_unlock(&gTCProcCacheLock);
            [TCFastExecRecordMetric(@"process.cache.hit", 1)];
            return cached;
        }
        pthread_mutex_unlock(&gTCProcCacheLock);
    }
    NSMutableArray<TCProcessInfo *> *out = [NSMutableArray array];
    TCKernel *kernel = TCKernel.shared;
    uint64_t head = self.allprocAddress;
    if (!kernel.ready || !head) return out;
    uint64_t proc = [kernel read64OrZero:head];
    for (unsigned i = 0; proc && i < 4096; ++i) {
        uint32_t pid = [kernel read32OrZero:proc + TCProcPidOffset()];
        if (pid > 1) {
            TCProcessInfo *info = [TCProcessInfo new];
            info.pid = (pid_t)pid;
            info.procAddress = proc;
            info.taskAddress = proc + TCProcTaskOffset();
            info.name = [self nameAtProc:proc];
            info.uid = [self uidForPID:(pid_t)pid proc:proc];
            if ([self isAllowedTarget:info]) [out addObject:info];
        }
        uint64_t next = [kernel read64OrZero:proc + TCProcNextOffset()];
        if (!next || next == proc) break;
        proc = next;
    }
    if (ttl > 0) {
        pthread_mutex_lock(&gTCProcCacheLock);
        gTCProcCache = [out copy];
        gTCProcCacheTime = CFAbsoluteTimeGetCurrent();
        pthread_mutex_unlock(&gTCProcCacheLock);
        [TCFastExecRecordMetric(@"process.cache.miss", 1)];
    }
    return out;
}

- (nullable TCProcessInfo *)processForPID:(pid_t)pid {
    TCKernel *kernel = TCKernel.shared;
    uint64_t head = self.allprocAddress;
    if (!kernel.ready || !head || pid < 1) return nil;
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCProcCacheLock);
        NSArray<TCProcessInfo *> *cached = gTCProcCache;
        double ttl = TCFastExecProcessCacheTTL();
        BOOL fresh = cached && (CFAbsoluteTimeGetCurrent() - gTCProcCacheTime) < ttl;
        pthread_mutex_unlock(&gTCProcCacheLock);
        if (fresh) {
            for (TCProcessInfo *info in cached) {
                if (info.pid == pid) {
                    TCProcessInfo *copy = [TCProcessInfo new];
                    copy.pid = info.pid;
                    copy.procAddress = info.procAddress;
                    copy.taskAddress = info.taskAddress;
                    copy.name = info.name;
                    copy.uid = info.uid;
                    copy.executablePath = info.executablePath;
                    copy.bundleIdentifier = info.bundleIdentifier;
                    if (!copy.executablePath.length || !copy.bundleIdentifier.length)
                        [self populateMetadataForProcess:copy];
                    [TCFastExecRecordMetric(@"process.pid_cache.hit", 1)];
                    return copy;
                }
            }
        }
    }
    uint64_t proc = [kernel read64OrZero:head];
    for (unsigned i = 0; proc && i < 4096; ++i) {
        uint32_t found = [kernel read32OrZero:proc + TCProcPidOffset()];
        if ((pid_t)found == pid) {
            TCProcessInfo *info = [TCProcessInfo new];
            info.pid = pid;
            info.procAddress = proc;
            info.taskAddress = proc + TCProcTaskOffset();
            info.name = [self nameAtProc:proc];
            info.uid = [self uidForPID:pid proc:proc];
            info.executablePath = [self executablePathForPID:pid];
            info.bundleIdentifier = [self bundleIDForPID:pid];
            return info;
        }
        uint64_t next = [kernel read64OrZero:proc + TCProcNextOffset()];
        if (!next || next == proc) break;
        proc = next;
    }
    return nil;
}

- (nullable TCProcessInfo *)processNamed:(NSString *)name {
    for (TCProcessInfo *info in [self mobileProcesses]) {
        if ([info.name isEqualToString:name]) return info;
    }
    return nil;
}

- (BOOL)isAllowedTarget:(TCProcessInfo *)process {
    if (!process || process.pid <= 1) return NO;
    static NSSet<NSString *> *forbidden;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        forbidden = [NSSet setWithArray:@[
            @"launchd", @"kernel_task", @"thermalmonitord", @"watchdogd",
            @"amfid", @"securityd", @"installd", @"backboardd"
        ]];
    });
    if ([forbidden containsObject:process.name]) return NO;
    // Root daemons are never TweakCore targets.
    if (process.uid != (uid_t)-1) return process.uid == 501;
    // If proc_pidinfo could not describe the process, admit known mobile
    // front-end processes and app bundles whose executable path is a user app.
    if ([process.name isEqualToString:@"SpringBoard"] ||
        [process.name isEqualToString:@"Preferences"]) return YES;
    NSString *path = process.executablePath;
    if (!path) path = [self executablePathForPID:process.pid];
    if (path.length && ([path containsString:@"/Applications/"] ||
        [path containsString:@"/Bundle/Application/"] ||
        [path containsString:@"/Containers/Bundle/"])) {
        for (NSString *blocked in @[@"launchd", @"amfid", @"securityd",
                                    @"installd", @"backboardd", @"watchdogd"])
            if ([process.name isEqualToString:blocked]) return NO;
        return YES;
    }
    return NO;
}

@end
