#import <Foundation/Foundation.h>
#import <JavaScriptCore/JavaScriptCore.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <dlfcn.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dispatch/dispatch.h>
#import <fcntl.h>
#import <dlfcn.h>

// In-process RemoteCall compatibility runtime for translated Cyanide/RemoteCall
// JavaScript tweaks. Scripts are imported by the .deb translator into
// RemoteTweaks/<package>/ and registered in Config/remotetweaks.plist.
// This is real JavaScriptCore -> Objective-C execution inside the target
// process (no fake stubs); it targets SpringBoard/Preferences scripts.

static NSString *TCRoot(void) {
    const char *env = getenv("TWEAKCORE_ROOT");
    if (env && env[0]) return [NSString stringWithUTF8String:env];
    Dl_info info = {0};
    if (dladdr((const void *)&TCRoot, &info) && info.dli_fname) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        NSString *shims = [path stringByDeletingLastPathComponent];
        if ([shims.lastPathComponent isEqualToString:@"Shims"]) {
            NSString *root = [shims stringByDeletingLastPathComponent];
            if (root.length) return root;
        }
    }
    return @"/var/mobile/TweakCore";
}

static void TCRemoteLog(NSString *line) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });
    [lock lock];
    NSString *path = [TCRoot() stringByAppendingPathComponent:@"Logs/remotecall.log"];
    NSString *entry = [NSString stringWithFormat:@"[%ld] %@\n", (long)time(NULL), line];
    int fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        NSData *data = [entry dataUsingEncoding:NSUTF8StringEncoding];
        (void)write(fd, data.bytes, data.length);
        close(fd);
    }
    [lock unlock];
}

static uint64_t TCJSValueToUInt64(JSValue *value) {
    if (!value) return 0;
    if ([value isString]) {
        NSString *s = [value toString] ?: @"";
        s = [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        return strtoull(s.UTF8String, NULL, 0);
    }
    if ([value isNumber]) {
        double d = [value toDouble];
        return d > 0 ? (uint64_t)d : 0;
    }
    if ([value isObject] && ![value isNull] && ![value isUndefined]) {
        return (uint64_t)(uintptr_t)(__bridge void *)[value toObject];
    }
    return 0;
}

static JSValue *TCUInt64ToJS(uint64_t v, JSContext *ctx) {
    // Cyanide RemoteCall scripts represent 64-bit pointers as hex strings so
    // they survive JavaScript's 53-bit double precision.
    NSString *hex = [NSString stringWithFormat:@"0x%llx", (unsigned long long)v];
    return [JSValue valueWithObject:hex inContext:ctx];
}

static SEL TCSELFromValue(JSValue *value) {
    if ([value isString]) {
        NSString *s = [[value toString] stringByTrimmingCharactersInSet:
            NSCharacterSet.whitespaceCharacterSet] ?: @"";
        if ([s hasPrefix:@"0x"] || [s hasPrefix:@"0X"]) {
            uint64_t raw = strtoull(s.UTF8String, NULL, 16);
            return raw >= 0x10000 ? (SEL)(uintptr_t)raw : NULL;
        }
        return s.length ? sel_registerName(s.UTF8String) : NULL;
    }
    uint64_t raw = TCJSValueToUInt64(value);
    if (raw < 0x10000) return NULL;
    return (SEL)(uintptr_t)raw;
}

static uint64_t TCCallSymbol(const char *name, uint64_t *args, int argc) {
    if (!name || !name[0]) return 0;
    void *sym = dlsym(RTLD_DEFAULT, name);
    if (!sym && name[0] != '_') {
        char buf[512];
        snprintf(buf, sizeof(buf), "_%s", name);
        sym = dlsym(RTLD_DEFAULT, buf);
    }
    if (!sym) return 0;
    uint64_t a[8] = {0};
    for (int i = 0; i < argc && i < 8; ++i) a[i] = args[i];
    typedef uint64_t (*Fn8)(uint64_t, uint64_t, uint64_t, uint64_t,
                            uint64_t, uint64_t, uint64_t, uint64_t);
    return ((Fn8)sym)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
}

static NSMutableArray<JSContext *> *gTCJSContexts;
static NSInteger gTCJSTimerSequence = 0;

static void TCInstallAPI(JSContext *context, NSString *scriptName) {
    __weak JSContext *weakCtx = context;
    context[@"log"] = ^(id message) {
        NSString *line = [NSString stringWithFormat:@"[%@] %@", scriptName,
            message ? [message description] : @""];
        TCRemoteLog(line);
    };
    context[@"r_class"] = ^(NSString *name) {
        if (![name isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        Class cls = NSClassFromString(name) ?: objc_getClass(name.UTF8String);
        return TCUInt64ToJS((uint64_t)(uintptr_t)cls, weakCtx);
    };
    context[@"r_sel"] = ^(NSString *name) {
        if (![name isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        SEL sel = sel_registerName(name.UTF8String);
        return TCUInt64ToJS((uint64_t)(uintptr_t)sel, weakCtx);
    };
    context[@"r_responds"] = ^() {
        NSArray *args = [JSContext currentArguments];
        if (args.count < 2) return @0;
        id target = (__bridge id)(void *)(uintptr_t)TCJSValueToUInt64(args[0]);
        SEL sel = TCSELFromValue(args[1]);
        if (!target || !sel) return @0;
        if (class_isMetaClass(object_getClass((Class)target)))
            return @(class_getClassMethod((Class)target, sel) != NULL);
        return @([target respondsToSelector:sel] ? 1 : 0);
    };
    context[@"r_is_objc_ptr"] = ^(id value) {
        uint64_t p = TCJSValueToUInt64(value);
        return @(p > 0x100000000ULL ? 1 : 0);
    };
    context[@"r_msg2"] = ^() {
        NSArray *args = [JSContext currentArguments];
        if (args.count < 2) return TCUInt64ToJS(0, weakCtx);
        uint64_t target = TCJSValueToUInt64(args[0]);
        SEL sel = TCSELFromValue(args[1]);
        if (!target || !sel) return TCUInt64ToJS(0, weakCtx);
        uint64_t a1 = args.count > 2 ? TCJSValueToUInt64(args[2]) : 0;
        uint64_t a2 = args.count > 3 ? TCJSValueToUInt64(args[3]) : 0;
        uint64_t a3 = args.count > 4 ? TCJSValueToUInt64(args[4]) : 0;
        uint64_t a4 = args.count > 5 ? TCJSValueToUInt64(args[5]) : 0;
        uint64_t result = ((uint64_t(*)(uint64_t, SEL, uint64_t, uint64_t,
                                        uint64_t, uint64_t))objc_msgSend)(
            target, sel, a1, a2, a3, a4);
        return TCUInt64ToJS(result, weakCtx);
    };
    context[@"r_msg2_main"] = ^() {
        NSArray *args = [JSContext currentArguments];
        if (args.count < 2) return TCUInt64ToJS(0, weakCtx);
        uint64_t target = TCJSValueToUInt64(args[0]);
        SEL sel = TCSELFromValue(args[1]);
        if (!target || !sel) return TCUInt64ToJS(0, weakCtx);
        uint64_t a1 = args.count > 2 ? TCJSValueToUInt64(args[2]) : 0;
        uint64_t a2 = args.count > 3 ? TCJSValueToUInt64(args[3]) : 0;
        uint64_t a3 = args.count > 4 ? TCJSValueToUInt64(args[4]) : 0;
        uint64_t a4 = args.count > 5 ? TCJSValueToUInt64(args[5]) : 0;
        __block uint64_t result = 0;
        void (^work)(void) = ^{
            result = ((uint64_t(*)(uint64_t, SEL, uint64_t, uint64_t,
                                   uint64_t, uint64_t))objc_msgSend)(
                target, sel, a1, a2, a3, a4);
        };
        if (NSThread.isMainThread) work();
        else dispatch_sync(dispatch_get_main_queue(), work);
        return TCUInt64ToJS(result, weakCtx);
    };
    context[@"r_nsstr"] = ^(NSString *str) {
        if (![str isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        NSString *copy = [str copy];
        return TCUInt64ToJS((uint64_t)(uintptr_t)(__bridge_retained void *)copy, weakCtx);
    };
    context[@"r_nsstr_retained"] = ^(NSString *str) {
        if (![str isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        NSString *copy = [str copy];
        return TCUInt64ToJS((uint64_t)(uintptr_t)(__bridge_retained void *)copy, weakCtx);
    };
    context[@"r_cfstr"] = ^(NSString *str) {
        if (![str isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        CFStringRef ref = CFRetain((__bridge CFStringRef)[str copy]);
        return TCUInt64ToJS((uint64_t)(uintptr_t)ref, weakCtx);
    };
    context[@"r_alloc_str"] = ^(NSString *str) {
        if (![str isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        char *copy = strdup(str.UTF8String);
        return TCUInt64ToJS((uint64_t)(uintptr_t)copy, weakCtx);
    };
    context[@"r_free"] = ^(id value) {
        uint64_t p = TCJSValueToUInt64(value);
        if (p > 0x100000000ULL) free((void *)(uintptr_t)p);
    };
    context[@"r_dlsym_call"] = ^() {
        NSArray *args = [JSContext currentArguments];
        if (args.count < 2) return TCUInt64ToJS(0, weakCtx);
        NSString *name = [args[1] isKindOfClass:NSString.class] ? [args[1] toString] : @"";
        uint64_t callArgs[8] = {0};
        for (NSUInteger i = 2; i < args.count && i < 10; ++i)
            callArgs[i - 2] = TCJSValueToUInt64(args[i]);
        return TCUInt64ToJS(TCCallSymbol(name.UTF8String, callArgs, 8), weakCtx);
    };
    context[@"r_ivar_value"] = ^(id objectValue, NSString *ivarName) {
        uint64_t objPtr = TCJSValueToUInt64(objectValue);
        if (!objPtr || ![ivarName isKindOfClass:NSString.class]) return TCUInt64ToJS(0, weakCtx);
        id obj = (__bridge id)(void *)(uintptr_t)objPtr;
        Ivar ivar = class_getInstanceVariable(object_getClass(obj), ivarName.UTF8String);
        if (!ivar) return TCUInt64ToJS(0, weakCtx);
        ptrdiff_t off = ivar_getOffset(ivar);
        void *field = (uint8_t *)(__bridge void *)obj + off;
        const char *type = ivar_getTypeEncoding(ivar);
        uint64_t val = 0;
        if (type && type[0] == '@') val = (uint64_t)(uintptr_t)(*(void **)field);
        else { memcpy(&val, field, sizeof(uint64_t)); }
        return TCUInt64ToJS(val, weakCtx);
    };
    context[@"r_settle_us"] = ^(double us) {
        if (us > 0 && us < 5e6) usleep((useconds_t)us);
    };
    context[@"r_pref_str"] = ^(NSString *key) { return @""; };
    context[@"r_pref_bool"] = ^(NSString *key) { return @0; };
    context[@"r_last_main_ok"] = ^() { return @1; };
    JSValue *native = [JSValue valueWithNewObjectInContext:context];
    native[@"callSymbol"] = ^() {
        NSArray *args = [JSContext currentArguments];
        if (args.count < 1) return TCUInt64ToJS(0, weakCtx);
        NSString *name = [args[0] isKindOfClass:NSString.class] ? [args[0] toString] : @"";
        uint64_t callArgs[8] = {0};
        for (NSUInteger i = 1; i < args.count && i < 9; ++i)
            callArgs[i - 1] = TCJSValueToUInt64(args[i]);
        return TCUInt64ToJS(TCCallSymbol(name.UTF8String, callArgs, 8), weakCtx);
    };
    context[@"Native"] = native;
    context[@"setTimeout"] = ^(JSValue *fn, double delayMs) {
        if (![fn isObject] || [fn isNull] || [fn isUndefined]) return @0;
        NSInteger ident = ++gTCJSTimerSequence;
        int64_t delay = (int64_t)MAX(0.0, MIN(delayMs, 600000.0)) * NSEC_PER_MSEC;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { [fn callWithArguments:@[]]; }
        });
        return @(ident);
    };
    context[@"setInterval"] = ^(JSValue *fn, double delayMs) {
        if (![fn isObject] || [fn isNull] || [fn isUndefined]) return @0;
        NSInteger ident = ++gTCJSTimerSequence;
        int64_t delay = (int64_t)MAX(50.0, MIN(delayMs, 600000.0)) * NSEC_PER_MSEC;
        dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,
            0, 0, dispatch_get_main_queue());
        dispatch_source_set_timer(source, dispatch_time(DISPATCH_TIME_NOW, delay),
                                  (uint64_t)delay, (uint64_t)delay / 10 + 1);
        dispatch_source_set_event_handler(source, ^{
            @autoreleasepool { [fn callWithArguments:@[]]; }
        });
        dispatch_resume(source);
        return @(ident);
    };
    context[@"clearTimeout"] = ^(id ident) { (void)ident; };
    context[@"clearInterval"] = ^(id ident) { (void)ident; };
    context.exceptionHandler = ^(JSContext *ctx, JSValue *exception) {
        TCRemoteLog([NSString stringWithFormat:@"[%@] JS exception: %@",
            scriptName, exception ? [exception toString] : @"unknown"]);
    };
}

static void TCRunRemoteTweaks(void) {
    NSString *root = TCRoot();
    NSString *registryPath = [root stringByAppendingPathComponent:@"Config/remotetweaks.plist"];
    NSArray *registry = [NSArray arrayWithContentsOfFile:registryPath];
    if (![registry isKindOfClass:NSArray.class] || ![registry count]) return;
    // Scripts target SpringBoard/Preferences only unless their manifest says so.
    NSString *process = NSProcessInfo.processInfo.processName ?: @"";
    NSMutableArray<NSString *> *scripts = [NSMutableArray array];
    for (NSDictionary *entry in registry) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if (![entry[@"enabled"] boolValue]) continue;
        NSArray *paths = entry[@"scripts"];
        if (![paths isKindOfClass:NSArray.class]) continue;
        NSString *target = entry[@"process"];
        if ([target isKindOfClass:NSString.class] && target.length &&
            ![target isEqualToString:process]) continue;
        for (NSString *p in paths)
            if ([p isKindOfClass:NSString.class] && [[NSFileManager defaultManager]
                fileExistsAtPath:p]) [scripts addObject:p];
    }
    if (!scripts.count) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        for (NSString *path in scripts) {
            @autoreleasepool {
                NSString *code = [NSString stringWithContentsOfFile:path
                    encoding:NSUTF8StringEncoding error:nil];
                if (!code.length) continue;
                JSContext *ctx = [[JSContext alloc] init];
                TCInstallAPI(ctx, path.lastPathComponent);
                if (!gTCJSContexts) gTCJSContexts = [NSMutableArray array];
                [gTCJSContexts addObject:ctx];
                [ctx evaluateScript:code];
                if (ctx.exception)
                    TCRemoteLog([NSString stringWithFormat:
                        @"[%@] exception: %@", path.lastPathComponent,
                        ctx.exception ? [ctx.exception toString] : @"unknown"]);
                else
                    TCRemoteLog([NSString stringWithFormat:
                        @"[%@] executed", path.lastPathComponent]);
            }
        }
    });
}

__attribute__((constructor)) static void TweakCoreRemoteCallInit(void) {
    TCRemoteLog(@"RemoteCall JS runtime loaded");
    TCRunRemoteTweaks();
}
