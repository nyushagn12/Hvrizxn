#import "TCFastExec.h"
#import "TCVirtualFS.h"
#import <stdatomic.h>

static _Atomic BOOL gFastExecEnabled = YES;
static _Atomic BOOL gFastExecLoaded = NO;

static NSString *TCFastExecConfigPath(void) {
    return [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        @"Config/fast_exec.plist"];
}

void TCFastExecReload(void) {
    NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:TCFastExecConfigPath()];
    if ([d isKindOfClass:NSDictionary.class] && d[@"fast_exec"] != nil) {
        atomic_store(&gFastExecEnabled, [d[@"fast_exec"] boolValue]);
    } else {
        atomic_store(&gFastExecEnabled, YES);
    }
    atomic_store(&gFastExecLoaded, YES);
}

BOOL TCFastExecIsEnabled(void) {
    if (!atomic_load(&gFastExecLoaded)) TCFastExecReload();
    return atomic_load(&gFastExecEnabled);
}

void TCFastExecSetEnabled(BOOL enabled) {
    atomic_store(&gFastExecEnabled, enabled);
    atomic_store(&gFastExecLoaded, YES);
    NSDictionary *state = @{@"fast_exec": @(enabled)};
    NSString *path = TCFastExecConfigPath();
    [[NSFileManager defaultManager] createDirectoryAtPath:
        [path stringByDeletingLastPathComponent] withIntermediateDirectories:YES
        attributes:nil error:nil];
    [state writeToFile:path atomically:YES];
}

NSString *TCFastExecBackendName(void) {
    return TCFastExecIsEnabled() ? @"FastExec" : @"Terminus";
}
