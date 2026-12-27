#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <sys/mman.h>
#import <string.h>
#import <stdio.h>

static NSString *TCRootPath(void) {
    const char *env = getenv("TWEAKCORE_ROOT");
    if (env && env[0]) return [NSString stringWithUTF8String:env];
    Dl_info info = {0};
    if (dladdr((const void *)&TCRootPath, &info) && info.dli_fname) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        NSString *shims = [path stringByDeletingLastPathComponent];
        if ([shims.lastPathComponent isEqualToString:@"Shims"]) {
            NSString *root = [shims stringByDeletingLastPathComponent];
            if (root.length) return root;
        }
    }
    return @"/var/mobile/TweakCore";
}

BOOL TCCompatFilterAllows(NSDictionary *filter, NSString *processName,
                          NSString *bundleID) {
    if (![filter isKindOfClass:NSDictionary.class] || filter.count == 0)
        return YES;
    NSArray *executables = filter[@"Executables"];
    if ([executables isKindOfClass:NSArray.class] && processName &&
        [executables containsObject:processName]) return YES;
    NSArray *bundles = filter[@"Bundles"];
    if ([bundles isKindOfClass:NSArray.class] && bundleID &&
        [bundles containsObject:bundleID]) return YES;
    if (filter[@"Executables"] || filter[@"Bundles"]) return NO;
    return YES;
}

BOOL TCCompatIsSafeMode(NSString *processName) {
    NSString *path = [TCRootPath() stringByAppendingPathComponent:
        @"Config/safe-mode.plist"];
    NSDictionary *state = [NSDictionary dictionaryWithContentsOfFile:path];
    return [state[processName ?: @"*"] boolValue];
}

void TCCompatMarkTweakCrash(NSString *tweakPath) {
    NSString *dir = [TCRootPath() stringByAppendingPathComponent:@"Config"];
    [NSFileManager.defaultManager createDirectoryAtPath:dir
                                withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *path = [dir stringByAppendingPathComponent:@"safe-mode.plist"];
    NSMutableDictionary *state = [[NSDictionary dictionaryWithContentsOfFile:path] mutableCopy]
        ?: [NSMutableDictionary dictionary];
    NSString *key = tweakPath.lastPathComponent ?: @"unknown";
    NSInteger count = [state[key] integerValue] + 1;
    state[key] = @(count);
    if (count >= 3) state[@"*"] = @YES;
    [state writeToFile:path atomically:YES];
}

// libSandy compatibility: target processes already run with TweakCore's
// path shim and without a jailbreak sandbox dependency.
int libSandy_applyProfile(const char *profile) {
    (void)profile;
    return 0;
}

int libSandy_applyProfileWithError(const char *profile, NSError **error) {
    (void)profile; (void)error;
    return 0;
}

// RocketBootstrap pass-through when a system bootstrap implementation exists.
kern_return_t bootstrap_look_up(mach_port_t bp, const char *service_name,
                                mach_port_t *sp) {
    static kern_return_t (*orig)(mach_port_t, const char *, mach_port_t *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "bootstrap_look_up");
    if (orig) return orig(bp, service_name, sp);
    return KERN_FAILURE;
}

kern_return_t bootstrap_check_in(mach_port_t bp, const char *service_name,
                                 mach_port_t *sp) {
    static kern_return_t (*orig)(mach_port_t, const char *, mach_port_t *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "bootstrap_check_in");
    if (orig) return orig(bp, service_name, sp);
    return KERN_FAILURE;
}

kern_return_t bootstrap_register(mach_port_t bp, const char *service_name,
                                 mach_port_t sp) {
    static kern_return_t (*orig)(mach_port_t, const char *, mach_port_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "bootstrap_register");
    if (orig) return orig(bp, service_name, sp);
    return KERN_FAILURE;
}


// ---- MobileSubstrate / libhooker compatible API ----

void *MSGetImageByName(const char *name) {
    if (!name) return NULL;
    void *handle = dlopen(name, RTLD_LAZY | RTLD_NOLOAD);
    if (!handle && name[0] != '/') {
        NSString *path = [@"/var/jb/usr/lib/" stringByAppendingString:
            [NSString stringWithUTF8String:name] ?: @""];
        handle = dlopen(path.fileSystemRepresentation, RTLD_LAZY | RTLD_NOLOAD);
    }
    return handle;
}

void *MSFindSymbol(void *image, const char *name) {
    if (!name) return NULL;
    void *sym = dlsym(image ? image : RTLD_DEFAULT, name);
    if (!sym && name[0] != '_') {
        char buf[512];
        snprintf(buf, sizeof(buf), "_%s", name);
        sym = dlsym(image ? image : RTLD_DEFAULT, buf);
    }
    return sym;
}

static BOOL TCClassHasOwnInstanceMethod(Class cls, SEL sel) {
    unsigned int count = 0;
    Method *methods = class_copyMethodList(cls, &count);
    BOOL found = NO;
    for (unsigned int i = 0; i < count; ++i) {
        if (method_getName(methods[i]) == sel) { found = YES; break; }
    }
    if (methods) free(methods);
    return found;
}

void MSHookMessageEx(Class cls, SEL sel, IMP replacement, IMP *result) {
    if (!cls || !sel || !replacement) return;
    Method method = class_getInstanceMethod(cls, sel);
    if (!method) {
        // Try the metaclass for class methods.
        Class meta = object_getClass(cls);
        if (meta) method = class_getInstanceMethod(meta, sel);
        if (method) cls = meta;
    }
    if (!method) return;
    IMP original = method_getImplementation(method);
    if (result) *result = original;
    if (!TCClassHasOwnInstanceMethod(cls, sel)) {
        // Hooking an inherited method: add an override on the requested class
        // so sibling classes keep the original behavior.
        const char *types = method_getTypeEncoding(method);
        if (types && class_addMethod(cls, sel, replacement, types)) return;
    }
    method_setImplementation(method, replacement);
}

static BOOL TCProtectCodePage(void *ptr, BOOL writable) {
    size_t pageSize = 4096;
    uintptr_t page = (uintptr_t)ptr & ~(pageSize - 1);
    if (writable) {
        kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page,
            pageSize * 2, false, VM_PROT_READ | VM_PROT_WRITE |
            VM_PROT_EXECUTE | VM_PROT_COPY);
        if (kr == KERN_SUCCESS) return YES;
        return mprotect((void *)page, pageSize * 2,
                        PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
    }
    vm_protect(mach_task_self(), (vm_address_t)page, pageSize * 2,
               false, VM_PROT_READ | VM_PROT_EXECUTE);
    mprotect((void *)page, pageSize * 2, PROT_READ | PROT_EXEC);
    return YES;
}

static void *TCMakeAbsoluteTrampoline(uintptr_t target) {
    void *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) return NULL;
    uint32_t *t = (uint32_t *)tramp;
    t[0] = 0x58000050; // ldr x16, #8
    t[1] = 0xD61F0200; // br x16
    *(uint64_t *)((uint8_t *)tramp + 8) = (uint64_t)target;
    mprotect(tramp, 4096, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char *)tramp, (char *)tramp + 16);
    return tramp;
}

static BOOL TCPatchBranch(void *symbol, void *replace) {
    if (!TCProtectCodePage(symbol, YES)) return NO;
    uint32_t patch[4];
    patch[0] = 0x58000050; // ldr x16, #8
    patch[1] = 0xD61F0200; // br x16
    *(uint64_t *)&patch[2] = (uint64_t)(uintptr_t)replace;
    memcpy(symbol, patch, 16);
    __builtin___clear_cache((char *)symbol, (char *)symbol + 16);
    TCProtectCodePage(symbol, NO);
    return YES;
}

void MSHookFunction(void *symbol, void *replace, void **result) {
    if (!symbol || !replace) return;
    if (result) *result = NULL;
    uint32_t *insns = (uint32_t *)symbol;
    uint32_t first = insns[0];
    if ((first & 0xFC000000) == 0x14000000) { // b target thunk
        int32_t imm = (int32_t)(first << 6) >> 6;
        uintptr_t target = (uintptr_t)symbol + (intptr_t)(imm * 4);
        void *tramp = TCMakeAbsoluteTrampoline(target);
        if (!tramp) return;
        if (!TCPatchBranch(symbol, replace)) { munmap(tramp, 4096); return; }
        if (result) *result = tramp;
        return;
    }
    if ((first & 0xFFFFFC1F) == 0xD65F0000) { // bare ret
        void *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tramp == MAP_FAILED) return;
        *(uint32_t *)tramp = 0xD65F03C0;
        mprotect(tramp, 4096, PROT_READ | PROT_EXEC);
        __builtin___clear_cache((char *)tramp, (char *)tramp + 4);
        if (!TCPatchBranch(symbol, replace)) { munmap(tramp, 4096); return; }
        if (result) *result = tramp;
        return;
    }
    for (int i = 0; i < 4; ++i) {
        uint32_t insn = insns[i];
        BOOL unsafe = NO;
        if ((insn & 0xFC000000) == 0x14000000) unsafe = YES;
        if ((insn & 0xFC000000) == 0x94000000) unsafe = YES;
        if ((insn & 0xFF000010) == 0x54000000) unsafe = YES;
        if ((insn & 0x7E000000) == 0x34000000) unsafe = YES;
        if ((insn & 0x7E000000) == 0x36000000) unsafe = YES;
        if ((insn & 0x9F000000) == 0x10000000) unsafe = YES;
        if ((insn & 0x3B000000) == 0x18000000) unsafe = YES;
        if ((insn & 0xFE000000) == 0xD6000000) unsafe = YES;
        if (unsafe) return;
    }
    void *tramp = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) return;
    memcpy(tramp, symbol, 16);
    uint32_t *t = (uint32_t *)((uint8_t *)tramp + 16);
    t[0] = 0x58000050;
    t[1] = 0xD61F0200;
    *(uint64_t *)((uint8_t *)tramp + 24) = (uint64_t)((uintptr_t)symbol + 16);
    mprotect(tramp, 4096, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char *)tramp, (char *)tramp + 32);
    if (!TCPatchBranch(symbol, replace)) { munmap(tramp, 4096); return; }
    if (result) *result = tramp;
}

__attribute__((constructor)) static void TCCompatInit(void) {
    // Nothing global is hooked here; shims are plain exported symbols.
}
