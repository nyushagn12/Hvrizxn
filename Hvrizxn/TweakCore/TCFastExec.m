#import "TCFastExec.h"
#import "TCVirtualFS.h"
#import <stdatomic.h>

static const NSInteger kTCBackendAdvanced = 0;
static const NSInteger kTCBackendFast = 1;
static const NSInteger kTCBackendTerminus = 2;
static _Atomic NSInteger gTCBackend = kTCBackendAdvanced;
static _Atomic BOOL gTCBackendLoaded = NO;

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
