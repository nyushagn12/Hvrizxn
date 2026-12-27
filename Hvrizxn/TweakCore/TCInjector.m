#import "TCInjector.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCVirtualFS.h"
#import "TCDeb.h"
#import "duo_milestone.h"
#import "duo_worker_io.h"
#import "krw.h"
#import "TCTrustConverter.h"
#import "TCFastExec.h"
#import "TCSandbox.h"
extern void TCTweakCoreWatcherLog(NSString *line);
#import <signal.h>
#import <dispatch/dispatch.h>
#import <limits.h>
#import <errno.h>
#import <string.h>
#import <unistd.h>
#import <sys/stat.h>
#import <pthread.h>

extern int proc_pidpath(int, void *, uint32_t);

static NSMutableSet<NSString *> *gTCSignedShimPaths;
static NSString *gTCCompatAliasRoot;
static NSMutableSet<NSNumber *> *gTCSandboxPatchedPIDs;
static NSMutableDictionary<NSNumber *, NSMutableSet<NSString *> *> *gTCInjectedPaths;
static pthread_mutex_t gTCShimCacheLock = PTHREAD_MUTEX_INITIALIZER;

static NSString *TCInjectedKey(NSString *path) {
    struct stat st = {0};
    if (stat(path.fileSystemRepresentation, &st) == 0) {
        return [NSString stringWithFormat:@"%@#%lld.%ld", path,
            (long long)st.st_mtime, (long)st.st_size];
    }
    return path;
}

static NSError *TCInjectError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.Inject" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"injection failed"}];
}

@implementation TCInjector

+ (instancetype)shared {
    static TCInjector *injector;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ injector = [TCInjector new]; });
    return injector;
}

- (nullable NSString *)bundleIDForExecutablePath:(NSString *)execPath {
    NSString *infoPath = [[execPath stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    return [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]
        ? info[@"CFBundleIdentifier"] : nil;
}

- (nullable NSString *)executablePathForPID:(pid_t)pid {
    char pathBuf[PATH_MAX] = {0};
    if (proc_pidpath(pid, pathBuf, sizeof(pathBuf)) > 0)
        return [NSString stringWithUTF8String:pathBuf];
    return nil;
}

- (BOOL)filter:(NSDictionary *)filter allowsProcess:(TCProcessInfo *)proc {
    if (![filter isKindOfClass:NSDictionary.class] || filter.count == 0)
        return YES;
    NSArray *executables = filter[@"Executables"];
    if ([executables isKindOfClass:NSArray.class] &&
        [executables containsObject:proc.name]) return YES;
    NSArray *bundles = filter[@"Bundles"];
    if ([bundles isKindOfClass:NSArray.class]) {
        if (!proc.executablePath.length || !proc.bundleIdentifier.length)
            [TCProcess.shared populateMetadataForProcess:proc];
        NSString *bundleID = proc.bundleIdentifier;
        if (!bundleID.length) {
            NSString *execPath = proc.executablePath ?: [self executablePathForPID:proc.pid];
            bundleID = execPath ? [self bundleIDForExecutablePath:execPath] : nil;
        }
        if (bundleID && [bundles containsObject:bundleID]) return YES;
    }
    if (filter[@"Bundles"] || filter[@"Executables"]) return NO;
    return YES;
}

- (NSString *)shimPathNamed:(NSString *)name {
    NSString *rootShims = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Shims"];
    [NSFileManager.defaultManager createDirectoryAtPath:rootShims
                                withIntermediateDirectories:YES
                                                 attributes:nil error:nil];
    NSString *dest = [rootShims stringByAppendingPathComponent:name];
    NSString *inBundle = [NSBundle.mainBundle.resourcePath
        stringByAppendingPathComponent:
            [NSString stringWithFormat:@"TweakCoreShims/%@", name]];
    NSFileManager *fm = NSFileManager.defaultManager;
    if ([fm fileExistsAtPath:inBundle]) {
        unsigned long long srcSize = [[fm attributesOfItemAtPath:inBundle error:nil][NSFileSize]
            unsignedLongLongValue];
        unsigned long long dstSize = [[fm attributesOfItemAtPath:dest error:nil][NSFileSize]
            unsignedLongLongValue];
        if (![fm fileExistsAtPath:dest] || srcSize != dstSize) {
            [fm removeItemAtPath:dest error:nil];
            [fm copyItemAtPath:inBundle toPath:dest error:nil];
        }
    }
    pthread_mutex_lock(&gTCShimCacheLock);
    if (!gTCSignedShimPaths) gTCSignedShimPaths = [NSMutableSet set];
    BOOL cached = [gTCSignedShimPaths containsObject:dest];
    pthread_mutex_unlock(&gTCShimCacheLock);
    if ([fm fileExistsAtPath:dest] && TCTrustInspectDylib(dest)) {
        if (TCFastExecIsEnabled() && cached) return dest;
        NSError *verifyError = nil;
        BOOL verified = cached || TCTrustVerifyDylib(dest, &verifyError);
        if (!verified) {
            NSError *signError = nil;
            verified = TCTrustConvertDylib(dest, &signError);
            if (!verified) {
                if (TCTweakCoreWatcherLog)
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"Could not sign shim %@: %@", name,
                        signError.localizedDescription ?: @"unknown"]);
            }
        }
        if (verified) {
            pthread_mutex_lock(&gTCShimCacheLock);
            [gTCSignedShimPaths addObject:dest];
            pthread_mutex_unlock(&gTCShimCacheLock);
        }
    }
    return dest;
}

- (void)installCompatShimAliases {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *compat = [self shimPathNamed:@"TweakCoreCompat.dylib"];
    if (![fm fileExistsAtPath:compat]) return;
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCShimCacheLock);
        BOOL sameRoot = [gTCCompatAliasRoot isEqualToString:TCVirtualFS.shared.rootPath];
        pthread_mutex_unlock(&gTCShimCacheLock);
        if (sameRoot && [fm fileExistsAtPath:
                [TCVirtualFS.shared.jbRootPath stringByAppendingPathComponent:
                    @"usr/lib/libsubstrate.dylib"]]) return;
    }
    NSString *jbLib = [TCVirtualFS.shared.jbRootPath
        stringByAppendingPathComponent:@"usr/lib"];
    [fm createDirectoryAtPath:jbLib withIntermediateDirectories:YES
                   attributes:nil error:nil];
    NSArray<NSString *> *aliases = @[
        @"libsubstrate.dylib", @"libhooker.dylib", @"libSandy.dylib",
        @"librocketbootstrap.dylib", @"libpreferenceloader.dylib",
        @"libblacklist.dylib",
    ];
    for (NSString *alias in aliases) {
        NSString *dest = [jbLib stringByAppendingPathComponent:alias];
        BOOL needsCopy = ![fm fileExistsAtPath:dest];
        if (!needsCopy) {
            NSError *verifyError = nil;
            if (!TCTrustVerifyDylib(dest, &verifyError) ||
                !TCTrustVerifyDylib(compat, &verifyError)) needsCopy = YES;
            unsigned long long ds = [[fm attributesOfItemAtPath:dest error:nil][NSFileSize]
                unsignedLongLongValue];
            unsigned long long cs = [[fm attributesOfItemAtPath:compat error:nil][NSFileSize]
                unsignedLongLongValue];
            if (ds != cs) needsCopy = YES;
        }
        if (needsCopy) {
            [fm removeItemAtPath:dest error:nil];
            [fm copyItemAtPath:compat toPath:dest error:nil];
        }
        chmod(dest.fileSystemRepresentation, 0755);
    }
    // Also place the real shim where rootless packages expect libsubstrate.
    NSString *substrate = [jbLib stringByAppendingPathComponent:@"libsubstrate.dylib"];
    unsigned long long substrateSize = [[fm attributesOfItemAtPath:substrate error:nil][NSFileSize]
        unsignedLongLongValue];
    unsigned long long compatSize = [[fm attributesOfItemAtPath:compat error:nil][NSFileSize]
        unsignedLongLongValue];
    if (substrateSize != compatSize) {
        [fm removeItemAtPath:substrate error:nil];
        [fm copyItemAtPath:compat toPath:substrate error:nil];
    }
    pthread_mutex_lock(&gTCShimCacheLock);
    gTCCompatAliasRoot = TCVirtualFS.shared.rootPath;
    pthread_mutex_unlock(&gTCShimCacheLock);
}

- (BOOL)performBatchInjection:(NSArray<NSString *> *)paths
                        intoPID:(pid_t)pid
                        proc:(TCProcessInfo *)proc
                      logBlock:(void (^)(NSString *line))logBlock
                         error:(NSError **)error
                   successList:(NSMutableArray<NSNumber *> *)successList {
    TCKernel *kernel = TCKernel.shared;
    if (!kernel.ready) {
        if (error) *error = TCInjectError(1, @"KRW is not ready");
        return NO;
    }
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) {
        if (error) *error = TCInjectError(2, @"target is not an allowed mobile process");
        return NO;
    }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray<NSString *> *validPaths = [NSMutableArray array];
    NSUInteger skipped = 0;
    for (NSString *path in paths) {
        if (![path isKindOfClass:NSString.class] || !path.length) continue;
        if (![fm fileExistsAtPath:path]) {
            if (logBlock) logBlock([NSString stringWithFormat:@"Skipping missing dylib: %@", path]);
            continue;
        }
        if (TCFastExecIsEnabled()) {
            pthread_mutex_lock(&gTCShimCacheLock);
            BOOL alreadyInjected = [gTCInjectedPaths[@(pid)] containsObject:
                TCInjectedKey(path)];
            pthread_mutex_unlock(&gTCShimCacheLock);
            if (alreadyInjected) {
                skipped++;
                if (logBlock) logBlock([NSString stringWithFormat:
                    @"Skipping already-injected %@ in %@ (%d)",
                    path.lastPathComponent, proc.name, pid]);
                continue;
            }
        }
        // Target processes frequently run with a umask/sandbox that rejects
        // dylibs without world read/execute bits; normalize before dlopen.
        chmod(path.fileSystemRepresentation, 0755);
        [validPaths addObject:path];
    }
    if (!validPaths.count) {
        if (skipped > 0) {
            if (successList)
                for (NSUInteger i = 0; i < skipped; ++i) [successList addObject:@(YES)];
            [TCFastExecRecordMetric(@"inject.skipped", (double)skipped)];
            return YES;
        }
        if (error) *error = TCInjectError(3, @"no existing dylib to inject");
        return NO;
    }
    TCSetDuoInjectionTarget(pid, proc.name.UTF8String);
    if (!krw_duo_remotecall_milestone_is_supported()) {
        if (error) *error = TCInjectError(4, @"target has no valid TweakCore executor profile");
        return NO;
    }
    NSError *pacError = nil;
    if (!krw_duo_pac_self_test(NULL, &pacError)) {
        if (error) *error = pacError;
        return NO;
    }
    // Terminus' Duo worker owns the bulk-read session while a session is
    // active. Close our outer session first and serialize every other KRW
    // user behind the recursive lock for the whole Duo operation.
    TCKRWLock();
    @autoreleasepool {
        pthread_mutex_lock(&gTCShimCacheLock);
        if (!gTCSandboxPatchedPIDs) gTCSandboxPatchedPIDs = [NSMutableSet set];
        BOOL already = [gTCSandboxPatchedPIDs containsObject:@(pid)];
        pthread_mutex_unlock(&gTCShimCacheLock);
        if (!already) {
            NSError *sbError = nil;
            if (proc.procAddress && TCSandboxGrantRootAccessToProc(proc.procAddress, &sbError)) {
                pthread_mutex_lock(&gTCShimCacheLock);
                [gTCSandboxPatchedPIDs addObject:@(pid)];
                pthread_mutex_unlock(&gTCShimCacheLock);
                [TCFastExecRecordMetric(@"inject.sandbox.ok", 1)];
                if (logBlock) logBlock([NSString stringWithFormat:
                    @"Sandbox root access granted to %@ (%d)", proc.name, pid]);
            } else if (logBlock) {
                if (sbError) [TCFastExecRecordMetric(@"inject.sandbox.failed", 1)];
                logBlock([NSString stringWithFormat:
                    @"Sandbox root grant to %@: %@", proc.name,
                    sbError.localizedDescription ?: @"failed"]);
            }
            if (proc.procAddress) {
                NSError *lvError = nil;
                if (TCDisableLibraryValidation(pid, proc.procAddress, &lvError)) {
                    if (logBlock) logBlock([NSString stringWithFormat:
                        @"Library validation cleared for %@ (%d)", proc.name, pid]);
                } else if (logBlock) {
                    logBlock([NSString stringWithFormat:
                        @"Library validation note for %@: %@", proc.name,
                        lvError.localizedDescription ?: @"unchanged"]);
                }
            }
        }
    }
    [kernel prepareDuoSession];
    RCDuoWorkerIOPrepareLocalToken();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RCDuoWorkerIOServer();
    });
    usleep(200000);
    RCDuoWorkerIO io = {.fd = -1};
    NSError *operationError = nil;
    if (!RCDuoWorkerIOConnect(&io, NULL, &operationError)) {
        if (error) *error = operationError;
        [kernel restoreBulkSessionAfterDuo];
        TCKRWUnlock();
        return NO;
    }
    if (!krw_duo_attach_worker_io(&io, &operationError)) {
        if (!krw_duo_worker_io_quarantined()) RCDuoWorkerIOClose(&io);
        if (error) *error = operationError;
        [kernel restoreBulkSessionAfterDuo];
        TCKRWUnlock();
        return NO;
    }
    __block BOOL started = NO;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *startError = nil;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        started = krw_duo_general_session_start(
            ^(NSString *line) { if (logBlock) logBlock(line); }, &startError);
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    if (!started) {
        krw_duo_detach_worker_io();
        if (!krw_duo_worker_io_quarantined()) {
            RCDuoWorkerIOQuiesce(&io, NULL);
            RCDuoWorkerIOClose(&io);
        }
        if (error) *error = startError ?: TCInjectError(5, @"target executor session failed");
        [kernel restoreBulkSessionAfterDuo];
        TCKRWUnlock();
        return NO;
    }

    BOOL any = NO;
    NSUInteger injectedCount = 0;
    for (NSString *path in validPaths) {
        @autoreleasepool {
            const char *utf8 = path.UTF8String;
            size_t length = strlen(utf8) + 1;
            __block NSError *opError = nil;
            __block BOOL ok = NO;
            void (^attemptDlopen)(void) = ^{
                uint64_t mallocArgs[8] = {length, 0, 0, 0, 0, 0, 0, 0};
                uint64_t remoteString = 0;
                NSError *callError = nil;
                if (!krw_duo_general_call_name("malloc", mallocArgs, &remoteString, &callError) ||
                    !remoteString) {
                    opError = callError ?: TCInjectError(6, @"remote malloc failed");
                    return;
                }
                if (!krw_duo_general_write(remoteString, utf8, length, &callError)) {
                    opError = callError ?: TCInjectError(6, @"remote path write failed");
                } else {
                    uint64_t dlArgs[8] = {remoteString, 0x102 /* RTLD_NOW | RTLD_GLOBAL */,
                                          0, 0, 0, 0, 0, 0};
                    uint64_t handle = 0;
                    ok = krw_duo_general_call_name("dlopen", dlArgs, &handle, &callError) &&
                         handle != 0;
                    if (!ok) {
                        opError = callError;
                        uint64_t errPtr = 0;
                        uint64_t zero[8] = {0};
                        if (krw_duo_general_call_name("dlerror", zero, &errPtr, nil) &&
                            errPtr > 0x100000000ULL) {
                            char errBuf[256] = {0};
                            if (krw_duo_general_read(errPtr, errBuf, sizeof(errBuf) - 1, nil) &&
                                errBuf[0]) {
                                opError = TCInjectError(6, [NSString stringWithFormat:
                                    @"target dlopen failed: %s", errBuf]);
                            }
                        }
                        if (!opError)
                            opError = TCInjectError(6,
                                @"target dlopen returned NULL (missing/invalid dylib)");
                    }
                }
                uint64_t freeArgs[8] = {remoteString, 0, 0, 0, 0, 0, 0, 0};
                uint64_t ignored = 0;
                krw_duo_general_call_name("free", freeArgs, &ignored, nil);
            };
            attemptDlopen();
            // EPERM from target dlopen usually means either the target still
            // has Require LV or its sandbox extension was not applied yet.
            // Re-apply both permissions and retry once before giving up.
            if (!ok) {
                NSString *msg = opError.localizedDescription ?: @"";
                BOOL permissionFailure = [msg localizedCaseInsensitiveContainsString:
                    @"not permitted"] ||
                    [msg localizedCaseInsensitiveContainsString:@"permission denied"] ||
                    [msg localizedCaseInsensitiveContainsString:@"code signature"] ||
                    [msg localizedCaseInsensitiveContainsString:@"invalid code"];
                if (permissionFailure && proc.procAddress) {
                    if (logBlock) logBlock([NSString stringWithFormat:
                        @"Permission failure injecting %@; re-applying sandbox/LV and retrying",
                        path.lastPathComponent]);
                    NSError *retrySb = nil;
                    TCSandboxGrantRootAccessToProc(proc.procAddress, &retrySb);
                    NSError *retryLv = nil;
                    TCDisableLibraryValidation(pid, proc.procAddress, &retryLv);
                    pthread_mutex_lock(&gTCShimCacheLock);
                    if (!gTCSandboxPatchedPIDs) gTCSandboxPatchedPIDs = [NSMutableSet set];
                    [gTCSandboxPatchedPIDs addObject:@(pid)];
                    pthread_mutex_unlock(&gTCShimCacheLock);
                    chmod(path.fileSystemRepresentation, 0755);
                    attemptDlopen();
                    if (!ok)
                        opError = TCInjectError(6, [NSString stringWithFormat:
                            @"%@ (sandbox/LV retry failed: %@ / %@)", msg,
                            retrySb.localizedDescription ?: @"sandbox unchanged",
                            retryLv.localizedDescription ?: @"LV unchanged"]);
                }
            }
            if (ok) {
                any = YES;
                injectedCount++;
                if (successList) [successList addObject:@(YES)];
                if (logBlock) logBlock([NSString stringWithFormat:@"Injected %@ into %@ (%d)",
                    path.lastPathComponent, proc.name, pid]);
                pthread_mutex_lock(&gTCShimCacheLock);
                if (!gTCInjectedPaths) gTCInjectedPaths = [NSMutableDictionary dictionary];
                NSMutableSet<NSString *> *set = gTCInjectedPaths[@(pid)];
                if (!set) { set = [NSMutableSet set]; gTCInjectedPaths[@(pid)] = set; }
                [set addObject:TCInjectedKey(path)];
                pthread_mutex_unlock(&gTCShimCacheLock);
            } else {
                if (successList) [successList addObject:@(NO)];
                if (logBlock) logBlock([NSString stringWithFormat:
                    @"Injection failed for %@ into %@: %@", path.lastPathComponent,
                    proc.name, opError.localizedDescription ?: @"unknown error"]);
                if (!operationError) operationError = opError;
            }
        }
    }
    for (NSUInteger i = 0; i < skipped; ++i) {
        if (successList) [successList addObject:@(YES)];
    }
    if (injectedCount > 0)
        [TCFastExecRecordMetric(@"inject.ok", (double)injectedCount)];
    if (injectedCount < validPaths.count)
        [TCFastExecRecordMetric(@"inject.failed", (double)(validPaths.count - injectedCount))];

    krw_duo_general_session_stop();
    krw_duo_detach_worker_io();
    if (io.fd >= 0 && !krw_duo_worker_io_quarantined()) {
        RCDuoWorkerIOQuiesce(&io, NULL);
        RCDuoWorkerIOClose(&io);
    }
    [kernel restoreBulkSessionAfterDuo];
    TCKRWUnlock();
    if (!any) {
        if (error) *error = operationError ?: TCInjectError(7, @"injection failed");
        return NO;
    }
    return YES;
}

- (void)invalidateInjectionCache {
    pthread_mutex_lock(&gTCShimCacheLock);
    gTCInjectedPaths = nil;
    gTCSandboxPatchedPIDs = nil;
    pthread_mutex_unlock(&gTCShimCacheLock);
}

- (BOOL)injectDylibAtPath:(NSString *)path
                   intoPID:(pid_t)pid
                 logBlock:(void (^)(NSString *line))logBlock
                    error:(NSError **)error {
    TCProcessInfo *proc = [TCProcess.shared processForPID:pid];
    if (!proc) {
        if (error) *error = TCInjectError(3, @"target process not found");
        return NO;
    }
    [self installCompatShimAliases];
    NSMutableArray<NSNumber *> *success = [NSMutableArray array];
    BOOL any = [self performBatchInjection:@[path] intoPID:pid proc:proc
        logBlock:logBlock error:error successList:success];
    return any && success.count && success.firstObject.boolValue;
}

- (BOOL)injectRegisteredTweaksIntoPID:(pid_t)pid
                             logBlock:(void (^)(NSString *line))logBlock
                                error:(NSError **)error {
    TCProcessInfo *proc = [TCProcess.shared processForPID:pid];
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) {
        if (error) *error = TCInjectError(10, @"target is not an allowed mobile process");
        return NO;
    }
    [self installCompatShimAliases];
    NSMutableArray<NSString *> *paths = [NSMutableArray array];
    NSUInteger shimCount = 0;
    NSString *pathShim = [self shimPathNamed:@"TweakCorePathShim.dylib"];
    if ([NSFileManager.defaultManager fileExistsAtPath:pathShim]) { [paths addObject:pathShim]; shimCount++; }
    NSString *compat = [self shimPathNamed:@"TweakCoreCompat.dylib"];
    if ([NSFileManager.defaultManager fileExistsAtPath:compat]) { [paths addObject:compat]; shimCount++; }
    if ([proc.name isEqualToString:@"Preferences"]) {
        NSString *prefsLoader = [self shimPathNamed:@"TweakCorePrefsLoader.dylib"];
        if ([NSFileManager.defaultManager fileExistsAtPath:prefsLoader]) {
            [paths addObject:prefsLoader]; shimCount++;
        }
    }
    if ([proc.name isEqualToString:@"SpringBoard"] ||
        [proc.name isEqualToString:@"Preferences"]) {
        NSString *remote = [self shimPathNamed:@"TweakCoreRemoteCall.dylib"];
        if ([NSFileManager.defaultManager fileExistsAtPath:remote]) {
            [paths addObject:remote];
            shimCount++;
        }
    }
    for (NSDictionary *entry in [TCDeb.shared registeredTweaks]) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if (![entry[@"enabled"] boolValue]) continue;
        if (![self filter:entry[@"filter"] allowsProcess:proc]) continue;
        NSString *dylib = entry[@"path"];
        if (![dylib isKindOfClass:NSString.class] || !dylib.length) continue;
        [paths addObject:dylib];
    }
    if (paths.count == 0) {
        if (error) *error = TCInjectError(11, @"no TweakCore shims available");
        return NO;
    }
    if (paths.count <= shimCount && logBlock)
        logBlock([NSString stringWithFormat:@"No matching tweaks for %@", proc.name]);
    NSMutableArray<NSNumber *> *success = [NSMutableArray array];
    BOOL any = [self performBatchInjection:paths intoPID:pid proc:proc
        logBlock:logBlock error:error successList:success];
    return any;
}

- (BOOL)hasMatchingTweakForProcess:(TCProcessInfo *)proc {
    if (!proc || ![TCProcess.shared isAllowedTarget:proc]) return NO;
    if (!proc.executablePath.length || !proc.bundleIdentifier.length)
        [TCProcess.shared populateMetadataForProcess:proc];
    if (![proc.name isEqualToString:@"SpringBoard"] &&
        ![proc.name isEqualToString:@"Preferences"]) {
        NSString *path = proc.executablePath;
        if (!path.length) path = [self executablePathForPID:proc.pid];
        if (!path.length || (![path containsString:@"/Applications/"] &&
            ![path containsString:@"/Bundle/Application/"])) return NO;
    }
    for (NSDictionary *entry in [TCDeb.shared registeredTweaks]) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if (![entry[@"enabled"] boolValue]) continue;
        if ([self filter:entry[@"filter"] allowsProcess:proc]) return YES;
    }
    return NO;
}

- (BOOL)ensureSpringBoardHook:(NSError **)error {
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb) {
        if (error) *error = TCInjectError(20, @"SpringBoard is not running");
        return NO;
    }
    [self installCompatShimAliases];
    NSString *hook = [self shimPathNamed:@"TweakCoreHook.dylib"];
    if (![NSFileManager.defaultManager fileExistsAtPath:hook]) {
        if (error) *error = TCInjectError(21, @"SpringBoard hook dylib is missing");
        return NO;
    }
    return [self injectDylibAtPath:hook intoPID:sb.pid logBlock:nil error:error];
}

- (BOOL)tcRespring {
    return [self respringSpringBoard:nil];
}

- (BOOL)respringSpringBoard:(NSError **)error {
    TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
    if (!sb) {
        if (error) *error = TCInjectError(30, @"SpringBoard is not running");
        return NO;
    }
    // Prefer doing the restart from inside SpringBoard through the same
    // guarded Duo executor. Calling kill(getpid(), SIGKILL) there restarts
    // SpringBoard without needing launchd privileges from the app sandbox.
    if (TCKernel.shared.ready && krw_duo_remotecall_milestone_is_supported()) {
        TCSetDuoInjectionTarget(sb.pid, sb.name.UTF8String);
        NSError *pacError = nil;
        BOOL respringed = NO;
        if (krw_duo_pac_self_test(NULL, &pacError)) {
            TCKRWLock();
            [TCKernel.shared prepareDuoSession];
            RCDuoWorkerIOPrepareLocalToken();
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                RCDuoWorkerIOServer();
            });
            usleep(200000);
            RCDuoWorkerIO io = {.fd = -1};
            NSError *opError = nil;
            if (RCDuoWorkerIOConnect(&io, NULL, &opError) &&
                krw_duo_attach_worker_io(&io, &opError)) {
                __block BOOL started = NO;
                dispatch_semaphore_t sem = dispatch_semaphore_create(0);
                __block NSError *startError = nil;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                    started = krw_duo_general_session_start(nil, &startError);
                    dispatch_semaphore_signal(sem);
                });
                dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
                if (started) {
                    uint64_t pidRet = 0;
                    uint64_t zeroArgs[8] = {0};
                    if (krw_duo_general_call_name("getpid", zeroArgs, &pidRet, &opError)) {
                        uint64_t killArgs[8] = {pidRet, SIGKILL, 0, 0, 0, 0, 0, 0};
                        uint64_t ignored = 0;
                        (void)krw_duo_general_call_name("kill", killArgs, &ignored, &opError);
                        respringed = YES;
                    }
                    krw_duo_general_session_stop();
                }
                krw_duo_detach_worker_io();
                if (!krw_duo_worker_io_quarantined()) {
                    RCDuoWorkerIOQuiesce(&io, NULL);
                    RCDuoWorkerIOClose(&io);
                }
            }
            [TCKernel.shared restoreBulkSessionAfterDuo];
            TCKRWUnlock();
        }
        if (respringed) {
            usleep(300000);
            return YES;
        }
    }
    if (kill(sb.pid, SIGKILL) == 0) return YES;
    if (error) *error = TCInjectError(31, [NSString stringWithFormat:
        @"could not restart SpringBoard: %s", strerror(errno)]);
    return NO;
}

@end

void TCEnsureCompatShimAliases(void) {
    [[TCInjector shared] installCompatShimAliases];
}

