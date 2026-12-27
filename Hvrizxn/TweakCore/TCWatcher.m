#import "TCWatcher.h"
#import "TCKernel.h"
#import "TCProcess.h"
#import "TCVirtualFS.h"
#import "TCInjector.h"
#import "TCDeb.h"
#import "TCTrustConverter.h"
#import "TCFastExec.h"
#import "TCSandbox.h"
#import <arpa/inet.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <sys/stat.h>
#import <sys/types.h>
#import <mach-o/dyld.h>
#import <signal.h>
#import <unistd.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <errno.h>
#import <fcntl.h>
#import <limits.h>
#import <dispatch/dispatch.h>
#import <stdatomic.h>
#import <pthread.h>
#import <time.h>

extern char **environ;

static const uint16_t kTCWatcherPort = 47211;
static const char *kTCWatcherEnd = ".\n__TC_END__\n";
static pthread_once_t gTCWatcherLogOnce = PTHREAD_ONCE_INIT;
static pthread_mutex_t gTCWatcherLogLock = PTHREAD_MUTEX_INITIALIZER;
static NSString *gTCWatcherLogPath;
static NSString *gTCWatcherStatePath;
static dispatch_queue_t gTCCommandQueue;
static _Atomic BOOL gTCWatcherStarted = NO;
static _Atomic BOOL gTCShuttingDown = NO;
static _Atomic int gTCClientCount = 0;
static time_t gTCWatcherStartTime = 0;
static _Atomic pid_t gTCLastSpringBoardPID = 0;
static BOOL TCWatcherSafeModeEnabled(void);
static void TCWatcherPrepareRootEnvironmentIfNeeded(void);
static _Atomic BOOL gTCSelfSandboxPatched = NO;
static _Atomic BOOL gTCRootEnvPrepared = NO;
static _Atomic BOOL gTCRealRootReady = NO;
static _Atomic BOOL gTCRealRootAttempted = NO;

static void TCLogInit(void) {
    gTCWatcherLogPath = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Logs/watcher.log"];
    gTCWatcherStatePath = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Runtime/watcher.state"];
    [NSFileManager.defaultManager createDirectoryAtPath:
        [gTCWatcherLogPath stringByDeletingLastPathComponent]
        withIntermediateDirectories:YES attributes:nil error:nil];
}

void TCTweakCoreWatcherLog(NSString *line) {
    if (!line.length) return;
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    pthread_mutex_lock(&gTCWatcherLogLock);
    NSString *entry = [NSString stringWithFormat:@"[%ld] %@\n",
        (long)time(NULL), line];
    int fd = open(gTCWatcherLogPath.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
        (void)write(fd, data.bytes, data.length);
        close(fd);
    }
    pthread_mutex_unlock(&gTCWatcherLogLock);
}

static void TCWatcherWriteState(NSString *state) {
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    NSString *text = [NSString stringWithFormat:@"pid=%d\nstarted=%ld\nstate=%@\n",
        getpid(), (long)gTCWatcherStartTime, state ?: @""];
    [text writeToFile:gTCWatcherStatePath atomically:YES
             encoding:NSUTF8StringEncoding error:nil];
}

BOOL TCTweakCoreIsWatcherInvocation(void) {
    return [NSProcessInfo.processInfo.arguments containsObject:@"--tc-watcher"];
}

static BOOL TCWatcherListen(int *listenerOut, NSError **error) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
            code:1 userInfo:@{NSLocalizedDescriptionKey: @"watcher socket failed"}];
        return NO;
    }
    int reuse = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kTCWatcherPort);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listener, 8) != 0) {
        close(listener);
        if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
            code:2 userInfo:@{NSLocalizedDescriptionKey:
                @"watcher port unavailable (another watcher may be running)"}];
        return NO;
    }
    *listenerOut = listener;
    return YES;
}

static int TCWatcherConnect(NSError **error) {
    for (int attempt = 0; attempt < 100; ++attempt) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) break;
        int nosig = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
        struct sockaddr_in addr = {0};
        addr.sin_len = sizeof(addr);
        addr.sin_family = AF_INET;
        addr.sin_port = htons(kTCWatcherPort);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0)
            return fd;
        close(fd);
        usleep(40000);
    }
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:3 userInfo:@{NSLocalizedDescriptionKey: @"TweakCore watcher is not reachable"}];
    return -1;
}

static BOOL TCWatcherSendAll(int fd, const void *data, size_t len) {
    const uint8_t *p = data;
    while (len) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) return NO;
        p += n; len -= (size_t)n;
    }
    return YES;
}

static NSString *TCWatcherReadResponse(int fd, NSError **error) {
    NSMutableData *data = [NSMutableData data];
    const char *end = kTCWatcherEnd;
    size_t endLen = strlen(end);
    uint8_t buf[4096];
    while (data.length < 8 * 1024 * 1024) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        [data appendBytes:buf length:(NSUInteger)n];
        const uint8_t *bytes = data.bytes;
        if (data.length >= endLen &&
            memcmp(bytes + data.length - endLen, end, endLen) == 0) {
            NSUInteger textLen = data.length - endLen;
            return [[NSString alloc] initWithBytes:bytes length:textLen
                                           encoding:NSUTF8StringEncoding] ?: @"";
        }
    }
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:4 userInfo:@{NSLocalizedDescriptionKey: @"incomplete watcher response"}];
    return nil;
}

static NSString *TCWatcherStatusLine(void) {
    TCKernel *k = TCKernel.shared;
    NSArray *tweaks = [TCDeb.shared registeredTweaks];
    NSArray *installed = [TCDeb.shared installedPackages];
    NSString *state = [NSString stringWithContentsOfFile:gTCWatcherStatePath
        encoding:NSUTF8StringEncoding error:nil] ?: @"";
    (void)state;
    return [NSString stringWithFormat:
        @"OK ready=%d profile=%@ slide=0x%llx base=0x%llx tweaks=%lu installed=%lu "
        @"watcherPid=%d uptime=%ld",
        k.ready, k.profileIdentifier ?: @"none", k.kernelSlide, k.kernelBase,
        (unsigned long)tweaks.count, (unsigned long)installed.count,
        getpid(), (long)(time(NULL) - gTCWatcherStartTime)];
}

static void TCWatcherEscapeSelfSandbox(void) {
    if (!atomic_load(&gTCSelfSandboxPatched)) {
        NSError *error = nil;
        if (TCSandboxEscapeSelf(&error)) {
            atomic_store(&gTCSelfSandboxPatched, YES);
            TCTweakCoreWatcherLog(@"Sandbox self-escape active (root read/write)");
        } else {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"Sandbox self-escape unavailable: %@",
                error.localizedDescription ?: @"unknown"]);
        }
    }
    if (TCAdvancedExecIsEnabled()) TCWatcherPrepareRootEnvironmentIfNeeded();
}

static void TCWatcherPrepareRootEnvironmentIfNeeded(void) {
    if (!TCAdvancedExecIsEnabled()) return;
    if (!atomic_load(&gTCRealRootReady) && !atomic_load(&gTCRealRootAttempted)) {
        atomic_store(&gTCRealRootAttempted, YES);
        NSError *rootError = nil;
        if (TCAdvancedExecAttemptRealRoot(&rootError)) {
            atomic_store(&gTCRealRootReady, YES);
            TCTweakCoreWatcherLog(@"AdvancedExec real root acquired (uid=0)");
        } else {
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"AdvancedExec real root unavailable (%@): %@",
                TCAdvancedExecRootChainMode(),
                rootError.localizedDescription ?: @"unknown"]);
        }
    }
    if (atomic_load(&gTCRootEnvPrepared)) return;
    NSError *rootError = nil;
    if (TCAdvancedExecPrepareRootEnvironment(&rootError)) {
        atomic_store(&gTCRootEnvPrepared, YES);
        TCTweakCoreWatcherLog(@"AdvancedExec root environment ready (/var/jb)");
    } else {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"AdvancedExec root environment: %@",
            rootError.localizedDescription ?: @"unavailable"]);
    }
}

static BOOL TCWatcherEnsureKernel(NSError **error) {
    TCKernel *k = TCKernel.shared;
    if (k.ready) {
        if (!atomic_load(&gTCSelfSandboxPatched)) TCWatcherEscapeSelfSandbox();
        if (TCAdvancedExecIsEnabled() && !atomic_load(&gTCRootEnvPrepared))
            TCWatcherPrepareRootEnvironmentIfNeeded();
        return YES;
    }
    k.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
    NSError *startError = nil;
    if (![k start:&startError]) {
        if (error) *error = startError;
        return NO;
    }
    TCWatcherEscapeSelfSandbox();
    NSError *hookError = nil;
    if (![TCInjector.shared ensureSpringBoardHook:&hookError])
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"SpringBoard hook after auto-start failed: %@",
            hookError.localizedDescription ?: @"unknown"]);
    TCWatcherWriteState(@"ready");
    return YES;
}

static NSString *TCWatcherDispatchCommand(NSString *command) {
    NSString *trimmed = [command stringByTrimmingCharactersInSet:
        NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!trimmed.length) return @"ERR empty command";
    if ([trimmed isEqualToString:@"PING"]) return @"PONG";
    if ([trimmed isEqualToString:@"STATUS"]) return TCWatcherStatusLine();
    if ([trimmed isEqualToString:@"LOGS"]) {
        NSData *data = [NSData dataWithContentsOfFile:gTCWatcherLogPath];
        if (data.length > 512 * 1024)
            data = [data subdataWithRange:NSMakeRange(data.length - 512 * 1024, 512 * 1024)];
        return data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]
                    : @"";
    }
    if ([trimmed hasPrefix:@"BACKEND "]) {
        NSString *arg = [[trimmed substringFromIndex:8]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSInteger index = 0;
        if ([arg caseInsensitiveCompare:@"CLASSIC"] == NSOrderedSame ||
            [arg caseInsensitiveCompare:@"TERMINUS"] == NSOrderedSame) index = 2;
        else if ([arg caseInsensitiveCompare:@"FAST"] == NSOrderedSame ||
                 [arg caseInsensitiveCompare:@"FASTEXEC"] == NSOrderedSame) index = 1;
        TCFastExecSetBackendIndex(index);
        if (index == 0) {
            atomic_store(&gTCRealRootAttempted, NO);
            atomic_store(&gTCRealRootReady, NO);
            if (!atomic_load(&gTCSelfSandboxPatched)) TCWatcherEscapeSelfSandbox();
            TCWatcherPrepareRootEnvironmentIfNeeded();
        }
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"Backend switched to %@", TCFastExecBackendName()]);
        return [NSString stringWithFormat:@"OK backend=%@", TCFastExecBackendName()];
    }
    if ([trimmed isEqualToString:@"SELFTEST"]) {
        NSMutableString *out = [NSMutableString stringWithString:@"OK\n"];
        TCKernel *k = TCKernel.shared;
        [out appendFormat:@"backend=%@ kernel_ready=%d profile=%@ slide=0x%llx base=0x%llx\n",
            TCFastExecBackendName(), k.ready, k.profileIdentifier ?: @"none",
            k.kernelSlide, k.kernelBase];
        TCVirtualFS *vfs = TCVirtualFS.shared;
        BOOL writable = [NSFileManager.defaultManager isWritableFileAtPath:vfs.rootPath];
        [out appendFormat:@"root=%@ real_system_path=%d writable=%d\n",
            vfs.rootPath, vfs.usingRealSystemPath, writable];
        NSArray *tweaks = [TCDeb.shared registeredTweaks];
        [out appendFormat:@"installed=%lu tweaks=%lu safe_mode=%d\n",
            (unsigned long)[TCDeb.shared installedPackages].count,
            (unsigned long)tweaks.count,
            TCWatcherSafeModeEnabled() ? 1 : 0];
        TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
        if (sb) [out appendFormat:@"springboard_pid=%d uid=%u\n", sb.pid, sb.uid];
        else [out appendString:@"springboard_pid=missing\n"];
        TCProcessInfo *prefs = [TCProcess.shared processNamed:@"Preferences"];
        if (prefs) [out appendFormat:@"preferences_pid=%d uid=%u\n", prefs.pid, prefs.uid];
        else [out appendString:@"preferences_pid=missing\n"];
        [out appendFormat:@"root_status:\n%@", TCAdvancedExecRootEnvironmentStatus()];
        [out appendFormat:@"metrics:\n%@", TCFastExecMetricsSummary()];
        for (NSString *shim in @[@"TweakCorePathShim.dylib", @"TweakCoreCompat.dylib",
                                 @"TweakCoreHook.dylib", @"TweakCorePrefsLoader.dylib",
                                 @"TweakCoreRemoteCall.dylib"]) {
            NSString *sp = [vfs.rootPath stringByAppendingPathComponent:
                [@"Shims" stringByAppendingPathComponent:shim]];
            [out appendFormat:@"shim_%@=%d\n", shim,
                [NSFileManager.defaultManager fileExistsAtPath:sp] ? 1 : 0];
        }
        return out;
    }
    if ([trimmed isEqualToString:@"FASTSTATS"]) {
        return [NSString stringWithFormat:@"OK\n%@", TCFastExecMetricsSummary()];
    }
    if ([trimmed isEqualToString:@"ROOTSTATUS"]) {
        TCWatcherPrepareRootEnvironmentIfNeeded();
        return [NSString stringWithFormat:@"OK fixed=%d real_root=%d\n%@",
            atomic_load(&gTCRootEnvPrepared) ? 1 : 0,
            atomic_load(&gTCRealRootReady) ? 1 : 0,
            TCAdvancedExecRootEnvironmentStatus()];
    }
    if ([trimmed isEqualToString:@"REINJECT"]) {
        NSError *kernelError = nil;
        if (!TCWatcherEnsureKernel(&kernelError))
            return [NSString stringWithFormat:@"ERR %@",
                kernelError.localizedDescription ?: @"KRW unavailable"];
        [TCInjector.shared invalidateInjectionCache];
        NSError *hookError = nil;
        BOOL hookOK = [TCInjector.shared ensureSpringBoardHook:&hookError];
        NSMutableString *out = [NSMutableString stringWithFormat:
            @"OK hook=%d", hookOK];
        if (!hookOK && hookError)
            [out appendFormat:@" hook_error=%@", hookError.localizedDescription];
        TCProcessInfo *prefs = [TCProcess.shared processNamed:@"Preferences"];
        if (prefs) {
            NSError *pError = nil;
            BOOL prefsOK = [TCInjector.shared injectRegisteredTweaksIntoPID:prefs.pid
                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
                error:&pError];
            [out appendFormat:@" prefs=%d", prefsOK];
            if (!prefsOK && pError)
                [out appendFormat:@" prefs_error=%@", pError.localizedDescription];
        }
        return out;
    }
    if ([trimmed isEqualToString:@"CLEARLOG"]) {
        [@" " writeToFile:gTCWatcherLogPath atomically:YES
                 encoding:NSUTF8StringEncoding error:nil];
        return @"OK log cleared";
    }
    if ([trimmed isEqualToString:@"EXPLOIT"]) {
        TCKernel *k = TCKernel.shared;
        if (k.ready) {
            TCWatcherEscapeSelfSandbox();
            NSError *hookError = nil;
            if (![TCInjector.shared ensureSpringBoardHook:&hookError])
                TCTweakCoreWatcherLog([NSString stringWithFormat:
                    @"SpringBoard hook refresh: %@", hookError.localizedDescription]);
            return [NSString stringWithFormat:@"OK slide=0x%llx base=0x%llx",
                k.kernelSlide, k.kernelBase];
        }
        k.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
        NSError *error = nil;
        if (![k start:&error]) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"exploit failed"];
        TCWatcherEscapeSelfSandbox();
        NSError *hookError = nil;
        TCProcessInfo *sbNow = [TCProcess.shared processNamed:@"SpringBoard"];
        if (sbNow) atomic_store(&gTCLastSpringBoardPID, sbNow.pid);
        BOOL hookOK = [TCInjector.shared ensureSpringBoardHook:&hookError];
        if (!hookOK)
            TCTweakCoreWatcherLog([NSString stringWithFormat:
                @"SpringBoard hook deferred: %@", hookError.localizedDescription]);
        TCWatcherWriteState(@"ready");
        return [NSString stringWithFormat:@"OK slide=0x%llx base=0x%llx hook=%d%@",
            k.kernelSlide, k.kernelBase, hookOK,
            hookOK ? @"" : [NSString stringWithFormat:@" hook_error=%@",
                hookError.localizedDescription ?: @"unknown"]];
    }
    if ([trimmed hasPrefix:@"INSTALL "]) {
        NSString *path = [[trimmed substringFromIndex:8]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        BOOL ok = [TCDeb.shared installDebAtPath:path
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
            error:&error];
        if (!ok) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"install failed"];
        [TCInjector.shared invalidateInjectionCache];
        NSMutableString *injectInfo = [NSMutableString string];
        NSError *kernelError = nil;
        if (!TCWatcherEnsureKernel(&kernelError)) {
            [injectInfo appendFormat:@"\nkernel_error=%@",
                kernelError.localizedDescription ?: @"KRW unavailable"];
            return [@"OK installed" stringByAppendingString:injectInfo];
        }
        NSError *sbInjectError = nil;
        TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
        BOOL sbOK = sb ? [TCInjector.shared injectRegisteredTweaksIntoPID:sb.pid
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
            error:&sbInjectError] : NO;
        if (sb) {
            [injectInfo appendFormat:@"\nspringboard_inject=%d", sbOK];
            if (!sbOK) [injectInfo appendFormat:@" springboard_error=%@",
                sbInjectError.localizedDescription ?: @"unknown"];
        }
        TCProcessInfo *prefs = [TCProcess.shared processNamed:@"Preferences"];
        if (prefs) {
            NSError *prefsError = nil;
            BOOL prefsOK = [TCInjector.shared injectRegisteredTweaksIntoPID:prefs.pid
                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
                error:&prefsError];
            [injectInfo appendFormat:@"\npreferences_inject=%d", prefsOK];
            if (!prefsOK) [injectInfo appendFormat:@" preferences_error=%@",
                prefsError.localizedDescription ?: @"unknown"];
        }
        return [@"OK installed" stringByAppendingString:injectInfo];
    }
    if ([trimmed hasPrefix:@"SIMULATE "]) {
        NSString *path = [[trimmed substringFromIndex:9]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        TCDebSimulation *sim = [TCDeb.shared simulateDebAtPath:path
            logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); } error:&error];
        if (!sim) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"simulation failed"];
        NSMutableString *out = [NSMutableString stringWithFormat:
            @"OK compression=%@ files=%lu dylibs=%lu signed=%d bytes=%lu\n",
            sim.payloadCompression, (unsigned long)sim.files.count,
            (unsigned long)sim.dylibs.count, sim.allDylibsSigned,
            (unsigned long)sim.totalExpandedBytes];
        for (NSString *d in sim.dylibs) [out appendFormat:@"dylib: %@\n", d];
        for (NSString *w in sim.warnings) [out appendFormat:@"warning: %@\n", w];
        for (NSString *e in sim.signErrors) [out appendFormat:@"sign_error: %@\n", e];
        for (NSString *r in sim.remoteCallScripts) [out appendFormat:@"remote: %@\n", r];
        return out;
    }
    if ([trimmed hasPrefix:@"DIAGNOSE "]) {
        NSString *path = [[trimmed substringFromIndex:9]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        return [NSString stringWithFormat:@"OK\n%@",
            [TCDeb.shared diagnoseArchiveAtPath:path] ?: @"diagnose failed"];
    }
    if ([trimmed hasPrefix:@"SIGN "]) {
        NSString *path = [[trimmed substringFromIndex:5]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        if (!TCTrustConvertDylib(path, &error))
            return [NSString stringWithFormat:@"ERR %@",
                error.localizedDescription ?: @"sign failed"];
        NSDictionary *info = TCTrustInspectDylib(path);
        return [NSString stringWithFormat:@"OK signed=%d sigSize=%d size=%d",
            [info[@"signed"] boolValue], [info[@"signatureSize"] intValue],
            [info[@"size"] intValue]];
    }
    if ([trimmed hasPrefix:@"VERIFY "]) {
        NSString *path = [[trimmed substringFromIndex:7]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSDictionary *info = TCTrustInspectDylib(path);
        if (!info) return @"ERR not a 64-bit Mach-O file";
        return [NSString stringWithFormat:@"OK signed=%d arm64=%d offset=%d size=%d",
            [info[@"signed"] boolValue], [info[@"arm64"] boolValue],
            [info[@"signatureOffset"] intValue], [info[@"signatureSize"] intValue]];
    }
    if ([trimmed hasPrefix:@"INSPECT "]) {
        NSString *path = [[trimmed substringFromIndex:8]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        TCDebPackage *pkg = [TCDeb.shared inspectDebAtPath:path error:&error];
        if (!pkg) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"inspect failed"];
        return [NSString stringWithFormat:
            @"OK id=%@\nname=%@\nversion=%@\narch=%@\ndesc=%@\nnative=%d\nicon=%@\n",
            pkg.packageID, pkg.name, pkg.version, pkg.architecture,
            pkg.packageDescription, pkg.nativeTweakCore, pkg.iconURL ?: @""];
    }
    if ([trimmed hasPrefix:@"UNINSTALL "]) {
        NSString *pid = [[trimmed substringFromIndex:10]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSError *error = nil;
        if (![TCDeb.shared uninstallPackageWithID:pid error:&error])
            return [NSString stringWithFormat:@"ERR %@",
                error.localizedDescription ?: @"uninstall failed"];
        return @"OK uninstalled";
    }
    if ([trimmed hasPrefix:@"ENABLE "]) {
        NSArray *parts = [[trimmed substringFromIndex:7]
            componentsSeparatedByString:@" "];
        if (parts.count < 2) return @"ERR usage: ENABLE path 0|1";
        NSString *path = [parts[0] stringByTrimmingCharactersInSet:
            NSCharacterSet.whitespaceCharacterSet];
        BOOL enabled = [parts[1] boolValue];
        if (![TCDeb.shared setTweak:path enabled:enabled]) return @"ERR enable failed";
        return @"OK tweak updated";
    }
    if ([trimmed isEqualToString:@"TWEAKS"]) {
        NSMutableString *out = [NSMutableString stringWithString:@"OK\n"];
        for (NSDictionary *e in [TCDeb.shared registeredTweaks]) {
            [out appendFormat:@"%@ %@ %@\n", [e[@"enabled"] boolValue] ? @"enabled" : @"disabled",
                e[@"package"] ?: @"?", e[@"path"] ?: @"?"];
        }
        return out;
    }
    if ([trimmed isEqualToString:@"PROCESSES"]) {
        NSMutableString *out = [NSMutableString stringWithString:@"OK\n"];
        for (TCProcessInfo *p in [TCProcess.shared mobileProcesses])
            [out appendFormat:@"%d uid=%u %@\n", p.pid, p.uid, p.name];
        return out;
    }
    if ([trimmed hasPrefix:@"INJECT "]) {
        NSError *kernelError = nil;
        if (!TCWatcherEnsureKernel(&kernelError))
            return [NSString stringWithFormat:@"ERR %@",
                kernelError.localizedDescription ?: @"KRW unavailable"];
        NSString *arg = [[trimmed substringFromIndex:7]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSRange space = [arg rangeOfCharacterFromSet:
            NSCharacterSet.whitespaceCharacterSet];
        NSString *pidText = space.location == NSNotFound ? arg
            : [arg substringToIndex:space.location];
        pid_t pid = (pid_t)atoi(pidText.UTF8String);
        if (pid <= 1) return @"ERR invalid pid";
        NSError *error = nil;
        BOOL ok;
        if (space.location != NSNotFound) {
            NSString *dylib = [[arg substringFromIndex:space.location]
                stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            ok = [TCInjector.shared injectDylibAtPath:dylib intoPID:pid
                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); } error:&error];
        } else {
            ok = [TCInjector.shared injectRegisteredTweaksIntoPID:pid
                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); } error:&error];
        }
        if (!ok) return [NSString stringWithFormat:@"ERR %@",
            error.localizedDescription ?: @"inject failed"];
        return @"OK injected";
    }
    if ([trimmed isEqualToString:@"INJECTALL"]) {
        NSError *kernelError = nil;
        if (!TCWatcherEnsureKernel(&kernelError))
            return [NSString stringWithFormat:@"ERR %@",
                kernelError.localizedDescription ?: @"KRW unavailable"];
        NSArray<TCProcessInfo *> *procs = [TCProcess.shared mobileProcesses];
        NSUInteger okCount = 0;
        for (TCProcessInfo *proc in procs) {
            if (proc.pid <= 1) continue;
            if ([TCInjector.shared injectRegisteredTweaksIntoPID:proc.pid
                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
                error:nil]) okCount++;
        }
        return [NSString stringWithFormat:@"OK injected=%lu/%lu",
            (unsigned long)okCount, (unsigned long)procs.count];
    }
    if ([trimmed hasPrefix:@"SAFEMODE "]) {
        NSString *arg = [[trimmed substringFromIndex:9]
            stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        NSString *path = TCVirtualFS.shared.safeModePath;
        [NSFileManager.defaultManager createDirectoryAtPath:
            [path stringByDeletingLastPathComponent] withIntermediateDirectories:YES
            attributes:nil error:nil];
        if ([arg isEqualToString:@"on"]) {
            NSDictionary *enable = @{@"*": @YES};
            [enable writeToFile:path atomically:YES];
        } else if ([arg isEqualToString:@"off"] || [arg isEqualToString:@"reset"]) {
            NSDictionary *disable = @{};
            [disable writeToFile:path atomically:YES];
        } else {
            NSDictionary *state = [NSDictionary dictionaryWithContentsOfFile:path] ?: @{};
            return [NSString stringWithFormat:@"OK safe_mode=%@", state];
        }
        return @"OK safe mode updated";
    }
    if ([trimmed isEqualToString:@"RESPRING"]) {
        NSError *kernelError = nil;
        if (!TCWatcherEnsureKernel(&kernelError))
            return [NSString stringWithFormat:@"ERR %@",
                kernelError.localizedDescription ?: @"KRW unavailable"];
        NSError *error = nil;
        if (![TCInjector.shared respringSpringBoard:&error])
            return [NSString stringWithFormat:@"ERR %@",
                error.localizedDescription ?: @"respring failed"];
        return @"OK respring";
    }
    if ([trimmed isEqualToString:@"SHUTDOWN"]) {
        atomic_store(&gTCShuttingDown, YES);
        TCWatcherWriteState(@"shutdown");
        return @"OK shutdown";
    }
    return @"ERR unknown command";
}

static void TCWatcherHandleClient(int client) {
    @autoreleasepool {
        struct timeval tv = {.tv_sec = 180, .tv_usec = 0};
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int nosig = 1;
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
        char *line = calloc(1, 65536);
        if (!line) { close(client); return; }
        size_t used = 0;
        while (used + 1 < 65536) {
            ssize_t n = recv(client, line + used, 65535 - used, 0);
            if (n <= 0) break;
            used += (size_t)n;
            char *nl = memchr(line, '\n', used);
            if (nl) { *nl = 0; break; }
        }
        if (!used) { free(line); close(client); return; }
        NSString *command = [NSString stringWithUTF8String:line] ?: @"";
        free(line);
        __block NSString *response = @"ERR watcher queue failure";
        dispatch_sync(gTCCommandQueue, ^{
            @autoreleasepool {
                response = TCWatcherDispatchCommand(command);
            }
        });
        NSData *data = [response dataUsingEncoding:NSUTF8StringEncoding];
        TCWatcherSendAll(client, data.bytes, data.length);
        TCWatcherSendAll(client, kTCWatcherEnd, strlen(kTCWatcherEnd));
        close(client);
        if ([command hasPrefix:@"SHUTDOWN"]) {
            usleep(100000);
            exit(0);
        }
    }
}

static BOOL TCWatcherSafeModeEnabled(void) {
    NSDictionary *safe = [NSDictionary dictionaryWithContentsOfFile:
        TCVirtualFS.shared.safeModePath];
    return [safe[@"*"] boolValue] || [safe[@"SpringBoard"] boolValue];
}

static void TCWatcherSetSafeMode(NSString *reason) {
    NSDictionary *state = @{@"*": @YES, @"reason": reason ?: @"automatic"};
    [state writeToFile:TCVirtualFS.shared.safeModePath atomically:YES];
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"SAFE MODE ENABLED automatically: %@", reason ?: @"unknown"]);
}

static void TCWatcherStartSpringBoardMonitor(void) {
    dispatch_queue_t q = dispatch_queue_create("com.hvrizxn.tweakcore.monitor",
                                               DISPATCH_QUEUE_SERIAL);
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,
        0, 0, q);
    dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC),
                              3 * NSEC_PER_SEC, 1 * NSEC_PER_SEC);
    __block NSMutableArray<NSNumber *> *respawnTimes = [NSMutableArray array];
    __block NSMutableSet<NSNumber *> *injectedPIDs = [NSMutableSet set];
    __block NSMutableDictionary<NSNumber *, NSNumber *> *failedAttemptTimes =
        [NSMutableDictionary dictionary];
    __block pid_t lastHookPID = 0;
    __block time_t lastHookAttempt = 0;
    __block pid_t lastPrefsPID = 0;
    __block time_t lastPrefsAttempt = 0;
    __block time_t lastAppSweep = 0;
    dispatch_source_set_event_handler(timer, ^{
        @autoreleasepool {
            if (!TCKernel.shared.ready) return;
            if (TCAdvancedExecIsEnabled() && !atomic_load(&gTCRootEnvPrepared))
                TCWatcherPrepareRootEnvironmentIfNeeded();
            if (TCWatcherSafeModeEnabled()) return;
            time_t now = time(NULL);
            TCProcessInfo *sb = [TCProcess.shared processNamed:@"SpringBoard"];
            if (sb) {
                pid_t known = atomic_load(&gTCLastSpringBoardPID);
                BOOL changed = sb.pid != known;
                if (changed) {
                    if (known != 0) {
                        [respawnTimes addObject:@(now)];
                        NSMutableArray<NSNumber *> *keep = [NSMutableArray array];
                        for (NSNumber *t in respawnTimes)
                            if (now - t.longLongValue <= 120) [keep addObject:t];
                        respawnTimes = keep;
                        if (respawnTimes.count >= 3) {
                            TCWatcherSetSafeMode(@"SpringBoard respawned 3 times within 120 seconds");
                            return;
                        }
                        TCTweakCoreWatcherLog([NSString stringWithFormat:
                            @"SpringBoard respawned (pid=%d); re-injecting TweakCore hook", sb.pid]);
                    }
                    atomic_store(&gTCLastSpringBoardPID, sb.pid);
                }
                BOOL hookDue = (sb.pid != lastHookPID) ||
                    (lastHookAttempt != 0 && now - lastHookAttempt >= 15 && sb.pid == lastHookPID &&
                     lastHookPID != 0);
                // Only retry the same PID after a failed attempt; a successful
                // injection updates lastHookPID and marks lastHookAttempt 0.
                if (hookDue && (sb.pid != lastHookPID || lastHookAttempt != 0)) {
                    lastHookPID = sb.pid;
                    lastHookAttempt = now;
                    dispatch_async(gTCCommandQueue, ^{
                        @autoreleasepool {
                            NSError *error = nil;
                            if (![TCInjector.shared ensureSpringBoardHook:&error]) {
                                TCTweakCoreWatcherLog([NSString stringWithFormat:
                                    @"SpringBoard hook injection failed (pid=%d): %@",
                                    sb.pid, error.localizedDescription ?: @"unknown"]);
                            } else {
                                // Mark success: lastHookAttempt reset so the retry
                                // block below does not fire for this PID again.
                                dispatch_async(q, ^{
                                    if (lastHookPID == sb.pid) lastHookAttempt = 0;
                                });
                            }
                        }
                    });
                }
            } else {
                lastHookPID = 0;
                lastHookAttempt = 0;
            }
            // Preferences: inject preference bundles and tweaks whenever the
            // process is new, or retry a failed injection after a short backoff.
            TCProcessInfo *prefs = [TCProcess.shared processNamed:@"Preferences"];
            if (prefs) {
                BOOL newPID = prefs.pid != lastPrefsPID;
                BOOL retry = !newPID && lastPrefsAttempt != 0 &&
                    now - lastPrefsAttempt >= 10;
                if (newPID || retry) {
                    lastPrefsPID = prefs.pid;
                    lastPrefsAttempt = now;
                    NSUInteger tweakCount = [TCDeb.shared registeredTweaks].count;
                    if (newPID || tweakCount > 0) {
                        dispatch_async(gTCCommandQueue, ^{
                            @autoreleasepool {
                                NSError *error = nil;
                                BOOL ok = [TCInjector.shared injectRegisteredTweaksIntoPID:prefs.pid
                                    logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
                                    error:&error];
                                if (!ok) {
                                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                                        @"Preferences injection failed: %@",
                                        error.localizedDescription ?: @"unknown"]);
                                } else {
                                    dispatch_async(q, ^{
                                        if (lastPrefsPID == prefs.pid) lastPrefsAttempt = 0;
                                    });
                                }
                            }
                        });
                    } else {
                        lastPrefsAttempt = 0;
                    }
                }
            } else {
                lastPrefsPID = 0;
                lastPrefsAttempt = 0;
            }
            // Inject matching tweaks into newly launched app bundles.
            if (now - lastAppSweep >= 3) {
                lastAppSweep = now;
                NSArray<TCProcessInfo *> *procs = [TCProcess.shared mobileProcesses];
                NSMutableSet<NSNumber *> *live = [NSMutableSet set];
                NSMutableArray<TCProcessInfo *> *pending = [NSMutableArray array];
                for (TCProcessInfo *proc in procs) {
                    NSNumber *pidKey = @(proc.pid);
                    [live addObject:pidKey];
                    if (proc.pid == getpid()) continue;
                    if ([proc.name isEqualToString:@"SpringBoard"] ||
                        [proc.name isEqualToString:@"Preferences"]) continue;
                    if ([proc.bundleIdentifier.lowercaseString containsString:@"com.hvrizxn"]) continue;
                    if (proc.bundleIdentifier.length == 0) {
                        NSString *path = proc.executablePath;
                        if (!path || (![path containsString:@"/Applications/"] &&
                            ![path containsString:@"/Bundle/Application/"])) continue;
                    }
                    @synchronized(injectedPIDs) {
                        if ([injectedPIDs containsObject:pidKey]) continue;
                    }
                    NSNumber *failedAt = failedAttemptTimes[pidKey];
                    if (failedAt && now - failedAt.longLongValue < 10) continue;
                    if (![TCInjector.shared hasMatchingTweakForProcess:proc]) continue;
                    @synchronized(injectedPIDs) {
                        [injectedPIDs addObject:pidKey];
                    }
                    [pending addObject:proc];
                }
                for (TCProcessInfo *proc in pending) {
                    TCTweakCoreWatcherLog([NSString stringWithFormat:
                        @"Injecting matching tweaks into %@ (pid=%d)", proc.name, proc.pid]);
                    dispatch_async(gTCCommandQueue, ^{
                        @autoreleasepool {
                            NSError *error = nil;
                            if (![TCInjector.shared injectRegisteredTweaksIntoPID:proc.pid
                                logBlock:^(NSString *line) { TCTweakCoreWatcherLog(line); }
                                error:&error]) {
                                @synchronized(injectedPIDs) {
                                    [injectedPIDs removeObject:@(proc.pid)];
                                }
                                dispatch_async(q, ^{
                                    failedAttemptTimes[@(proc.pid)] = @(time(NULL));
                                });
                                TCTweakCoreWatcherLog([NSString stringWithFormat:
                                    @"App injection failed for %@: %@", proc.name,
                                    error.localizedDescription ?: @"unknown"]);
                            } else {
                                dispatch_async(q, ^{
                                    [failedAttemptTimes removeObjectForKey:@(proc.pid)];
                                });
                            }
                        }
                    });
                }
                @synchronized(injectedPIDs) {
                    [injectedPIDs intersectSet:live];
                }
                for (NSNumber *key in failedAttemptTimes.allKeys)
                    if (![live containsObject:key])
                        [failedAttemptTimes removeObjectForKey:key];
            }
        }
    });
    dispatch_resume(timer);
}

static void *TCWatcherClientThread(void *arg) {
    int client = (int)(intptr_t)arg;
    atomic_fetch_add(&gTCClientCount, 1);
    TCWatcherHandleClient(client);
    atomic_fetch_sub(&gTCClientCount, 1);
    return NULL;
}

@implementation TCWatcher

+ (instancetype)shared {
    static TCWatcher *watcher;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        watcher = [TCWatcher new];
        if (!gTCCommandQueue)
            gTCCommandQueue = dispatch_queue_create("com.hvrizxn.tweakcore.commands",
                DISPATCH_QUEUE_SERIAL);
    });
    return watcher;
}

+ (void)runServerForever {
    pthread_once(&gTCWatcherLogOnce, TCLogInit);
    gTCWatcherStartTime = time(NULL);
    if (!gTCCommandQueue)
        gTCCommandQueue = dispatch_queue_create("com.hvrizxn.tweakcore.commands",
            DISPATCH_QUEUE_SERIAL);
    signal(SIGPIPE, SIG_IGN);
    [TCVirtualFS.shared prepareDirectories:nil];
    TCKernel.shared.logger = ^(NSString *line) { TCTweakCoreWatcherLog(line); };
    [NSProcessInfo.processInfo beginActivityWithOptions:
        NSActivityUserInitiatedAllowingIdleSystemSleep
        reason:@"TweakCore KRW watcher"];
    int listener = -1;
    NSError *error = nil;
    if (!TCWatcherListen(&listener, &error)) {
        TCTweakCoreWatcherLog([NSString stringWithFormat:
            @"Watcher listen failed: %@", error.localizedDescription]);
        TCWatcherWriteState(@"listen_failed");
        return;
    }
    TCWatcherWriteState(@"listening");
    TCTweakCoreWatcherLog([NSString stringWithFormat:
        @"Watcher listening on 127.0.0.1:47211 pid=%d", getpid()]);
    TCWatcherStartSpringBoardMonitor();
    while (!atomic_load(&gTCShuttingDown)) {
        @autoreleasepool {
            int client = accept(listener, NULL, NULL);
            if (client < 0) {
                if (errno == EINTR) continue;
                usleep(50000);
                continue;
            }
            if (atomic_load(&gTCClientCount) >= 16) {
                const char *busy = "ERR watcher busy";
                TCWatcherSendAll(client, busy, strlen(busy));
                TCWatcherSendAll(client, kTCWatcherEnd, strlen(kTCWatcherEnd));
                close(client);
                continue;
            }
            pthread_t thread;
            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&thread, &attr, TCWatcherClientThread,
                               (void *)(intptr_t)client) != 0) {
                close(client);
            }
            pthread_attr_destroy(&attr);
        }
    }
    close(listener);
    TCWatcherWriteState(@"stopped");
}

- (BOOL)ensureRunning:(NSError **)error {
    [TCVirtualFS.shared prepareDirectories:nil];
    if ([self sendCommand:@"PING" error:nil] != nil) return YES;
    if (!atomic_exchange_explicit(&gTCWatcherStarted, YES,
                                  memory_order_acq_rel)) {
        char exe[PATH_MAX] = {0};
        uint32_t size = sizeof(exe);
        if (_NSGetExecutablePath(exe, &size) == 0) {
            pid_t pid = 0;
            const char *argv[] = {exe, "--tc-watcher", NULL};
            posix_spawnattr_t attr;
            posix_spawnattr_init(&attr);
            posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);
            posix_spawn_file_actions_t actions;
            posix_spawn_file_actions_init(&actions);
            posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO,
                "/dev/null", O_WRONLY, 0);
            posix_spawn_file_actions_addopen(&actions, STDERR_FILENO,
                "/dev/null", O_WRONLY, 0);
            int rc = posix_spawn(&pid, exe, &actions, &attr,
                                 (char *const *)argv, environ);
            posix_spawn_file_actions_destroy(&actions);
            posix_spawnattr_destroy(&attr);
            if (rc == 0) TCTweakCoreWatcherLog(
                [NSString stringWithFormat:@"Spawned detached watcher pid=%d", pid]);
        }
        if ([self sendCommand:@"PING" error:nil] == nil) {
            dispatch_async(dispatch_get_global_queue(
                QOS_CLASS_USER_INITIATED, 0), ^{
                [TCWatcher runServerForever];
            });
            for (int i = 0; i < 40; ++i) {
                if ([self sendCommand:@"PING" error:nil]) break;
                usleep(50000);
            }
        }
    }
    if ([self sendCommand:@"PING" error:nil]) return YES;
    // Allow the next ensureRunning call to retry rather than wedging forever.
    atomic_store_explicit(&gTCWatcherStarted, NO, memory_order_release);
    if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
        code:5 userInfo:@{NSLocalizedDescriptionKey: @"watcher failed to start"}];
    return NO;
}

- (nullable NSString *)sendCommand:(NSString *)command error:(NSError **)error {
    int fd = TCWatcherConnect(error);
    if (fd < 0) return nil;
    struct timeval tv = {.tv_sec = 180, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    NSString *line = [command stringByAppendingString:@"\n"];
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!TCWatcherSendAll(fd, data.bytes, data.length)) {
        close(fd);
        if (error) *error = [NSError errorWithDomain:@"TweakCore.Watcher"
            code:6 userInfo:@{NSLocalizedDescriptionKey: @"could not send command"}];
        return nil;
    }
    NSString *response = TCWatcherReadResponse(fd, error);
    close(fd);
    return response;
}

- (BOOL)tcEnsureRunning {
    return [self ensureRunning:nil];
}

- (nullable NSString *)tcSend:(NSString *)command {
    return [self sendCommand:command error:nil];
}

- (NSString *)tailLogs:(NSUInteger)lines {
    NSString *logs = [self sendCommand:@"LOGS" error:nil];
    if (logs.length == 0) {
        NSData *data = [NSData dataWithContentsOfFile:
            [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:@"Logs/watcher.log"]];
        logs = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : @"";
    }
    NSArray<NSString *> *all = [logs componentsSeparatedByString:@"\n"];
    if (all.count <= lines) return logs ?: @"";
    return [[all subarrayWithRange:NSMakeRange(all.count - lines, lines)]
        componentsJoinedByString:@"\n"];
}

@end

void TCTweakCoreRunWatcherIfRequested(void) {
    if (!TCTweakCoreIsWatcherInvocation()) return;
    [TCWatcher runServerForever];
}

BOOL TCTweakCoreIsRequestedWatcher(void) {
    return TCTweakCoreIsWatcherInvocation();
}
