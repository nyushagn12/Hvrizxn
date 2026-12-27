#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <limits.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

extern char **environ;

static char gHookRoot[PATH_MAX];

static void TCHookRootInit(void) {
    if (gHookRoot[0]) return;
    const char *env = getenv("TWEAKCORE_ROOT");
    if (env && env[0]) {
        strlcpy(gHookRoot, env, sizeof(gHookRoot));
        return;
    }
    Dl_info info = {0};
    if (dladdr((const void *)&TCHookRootInit, &info) && info.dli_fname) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        NSString *shims = [path stringByDeletingLastPathComponent];
        if ([shims.lastPathComponent isEqualToString:@"Shims"]) {
            strlcpy(gHookRoot, [shims stringByDeletingLastPathComponent]
                .fileSystemRepresentation, sizeof(gHookRoot));
            return;
        }
    }
    strlcpy(gHookRoot, "/var/mobile/TweakCore", sizeof(gHookRoot));
}

static NSString *TCHookRoot(void) {
    TCHookRootInit();
    return [NSString stringWithUTF8String:gHookRoot] ?: @"/var/mobile/TweakCore";
}

static NSString *TCBundleIDForExecutable(NSString *executable) {
    NSString *infoPath = [[executable stringByDeletingLastPathComponent]
        stringByAppendingPathComponent:@"Info.plist"];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    return [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]
        ? info[@"CFBundleIdentifier"] : nil;
}

static BOOL TCIsMobileSpawnTarget(NSString *executable) {
    if (!executable.length) return NO;
    NSString *name = executable.lastPathComponent ?: @"";
    if ([name isEqualToString:@"launchd"] ||
        [name isEqualToString:@"thermalmonitord"] ||
        [name isEqualToString:@"amfid"] ||
        [name isEqualToString:@"watchdogd"]) return NO;
    if ([name isEqualToString:@"SpringBoard"] ||
        [name isEqualToString:@"Preferences"]) return YES;
    if ([executable hasPrefix:@"/System/"] || [executable hasPrefix:@"/usr/"])
        return NO;
    return [executable containsString:@"/Applications/"] ||
           [executable containsString:@"/Bundle/Application/"] ||
           [executable containsString:@"/Containers/Bundle/"];
}

static NSString *TCInjectionListForExecutable(NSString *executable) {
    NSString *root = TCHookRoot();
    NSArray *registry = [NSArray arrayWithContentsOfFile:
        [root stringByAppendingPathComponent:@"Config/tweaks.plist"]];
    NSString *safePath = [root stringByAppendingPathComponent:@"Config/safe-mode.plist"];
    NSDictionary *safe = [NSDictionary dictionaryWithContentsOfFile:safePath];
    NSString *processName = executable.lastPathComponent;
    if ([safe[@"*"] boolValue] || [safe[processName] boolValue]) return nil;
    NSString *bundleID = TCBundleIDForExecutable(executable);
    NSMutableArray<NSString *> *list = [NSMutableArray array];
    [list addObject:[root stringByAppendingPathComponent:@"Shims/TweakCorePathShim.dylib"]];
    [list addObject:[root stringByAppendingPathComponent:@"Shims/TweakCoreCompat.dylib"]];
    if ([processName isEqualToString:@"Preferences"]) {
        NSString *prefsLoader = [root stringByAppendingPathComponent:
            @"Shims/TweakCorePrefsLoader.dylib"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:prefsLoader])
            [list addObject:prefsLoader];
    }
    if ([processName isEqualToString:@"SpringBoard"] ||
        [processName isEqualToString:@"Preferences"]) {
        NSString *remote = [root stringByAppendingPathComponent:
            @"Shims/TweakCoreRemoteCall.dylib"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:remote])
            [list addObject:remote];
    }
    for (NSDictionary *entry in registry) {
        if (![entry isKindOfClass:NSDictionary.class]) continue;
        if (![entry[@"enabled"] boolValue]) continue;
        NSDictionary *filter = entry[@"filter"];
        BOOL allow = YES;
        if ([filter isKindOfClass:NSDictionary.class] && filter.count) {
            allow = NO;
            NSArray *execs = filter[@"Executables"];
            if ([execs isKindOfClass:NSArray.class] &&
                [execs containsObject:processName]) allow = YES;
            NSArray *bundles = filter[@"Bundles"];
            if (!allow && [bundles isKindOfClass:NSArray.class] && bundleID &&
                [bundles containsObject:bundleID]) allow = YES;
        }
        NSString *dylib = entry[@"path"];
        if (allow && [dylib isKindOfClass:NSString.class] &&
            [NSFileManager.defaultManager fileExistsAtPath:dylib]) {
            [list addObject:dylib];
        }
    }
    return [list componentsJoinedByString:@":"];
}

static const char *TCHookMappedPath(const char *path, char *buffer, size_t size) {
    TCHookRootInit();
    if (!path) return path;
    if (strncmp(path, "/var/jb", 7) == 0 &&
        (path[7] == '\0' || path[7] == '/')) {
        snprintf(buffer, size, "%s/rootfs/var/jb%s", gHookRoot, path + 7);
        return buffer;
    }
    if (strncmp(path, "/var/mobile/TweakCore", 21) == 0 &&
        (path[21] == '\0' || path[21] == '/')) {
        snprintf(buffer, size, "%s%s", gHookRoot, path + 21);
        return buffer;
    }
    return path;
}

static int tc_posix_spawn(pid_t *pid, const char *path,
                          const posix_spawn_file_actions_t *actions,
                          const posix_spawnattr_t *attr,
                          char *const argv[], char *const envp[]) {
    static int (*orig)(pid_t *, const char *,
        const posix_spawn_file_actions_t *, const posix_spawnattr_t *,
        char *const[], char *const[]) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "posix_spawn");
    if (!orig) return ENOSYS;
    char mappedBuf[PATH_MAX];
    const char *mappedPath = TCHookMappedPath(path, mappedBuf, sizeof(mappedBuf));
    NSString *executable = mappedPath ? [NSString stringWithUTF8String:mappedPath] : @"";
    if (!TCIsMobileSpawnTarget(executable))
        return orig(pid, mappedPath, actions, attr, argv, envp);

    NSString *insert = TCInjectionListForExecutable(executable);
    if (!insert.length)
        return orig(pid, mappedPath, actions, attr, argv, envp);

    NSMutableArray<NSString *> *envList = [NSMutableArray array];
    NSString *existingInsert = nil;
    char **sourceEnv = envp ? envp : environ;
    if (sourceEnv) {
        for (char **p = sourceEnv; *p; ++p) {
            NSString *item = [NSString stringWithUTF8String:*p] ?: @"";
            if ([item hasPrefix:@"DYLD_INSERT_LIBRARIES="]) {
                existingInsert = [item substringFromIndex:22];
            } else if (![item hasPrefix:@"TWEAKCORE_ROOT="]) {
                [envList addObject:item];
            }
        }
    }
    if (existingInsert.length) insert = [insert stringByAppendingFormat:@":%@", existingInsert];
    [envList addObject:[@"DYLD_INSERT_LIBRARIES=" stringByAppendingString:insert]];
    [envList addObject:[@"TWEAKCORE_ROOT=" stringByAppendingString:TCHookRoot()]];
    char **newEnv = calloc(envList.count + 1, sizeof(char *));
    for (NSUInteger i = 0; i < envList.count; ++i)
        newEnv[i] = strdup(envList[i].UTF8String);
    int rc = orig(pid, mappedPath, actions, attr, argv, newEnv);
    for (NSUInteger i = 0; i < envList.count; ++i) free(newEnv[i]);
    free(newEnv);
    return rc;
}

__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} _tc_spawn_interpose __attribute__((section("__DATA,__interpose"))) = {
    {(const void *)tc_posix_spawn, (const void *)posix_spawn},
};

__attribute__((constructor)) static void TCHookInit(void) {
    TCHookRootInit();
    NSString *executable = [NSProcessInfo.processInfo.arguments firstObject]
        ?: @"";
    if (!TCIsMobileSpawnTarget(executable)) return;
    NSString *inject = TCInjectionListForExecutable(executable);
    if (!inject.length) return;
    for (NSString *dylib in [inject componentsSeparatedByString:@":"]) {
        if ([dylib isEqualToString:executable]) continue;
        dlopen(dylib.UTF8String, RTLD_NOW | RTLD_GLOBAL);
    }
}
