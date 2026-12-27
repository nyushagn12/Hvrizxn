#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <stdlib.h>
#import <string.h>
#import <dlfcn.h>

// Lightweight PreferenceLoader implementation for TweakCore. It exposes
// bundles listed in /var/jb/Library/PreferenceLoader/Preferences/*.plist in
// the Settings app's root list. Bundles are real NSBundles; their principal
// UIViewController class is used as the detail controller for a PSSpecifier.

static NSString *TCPrefsRootPath(void) {
    const char *env = getenv("TWEAKCORE_ROOT");
    if (env && env[0]) return [NSString stringWithUTF8String:env];
    Dl_info info = {0};
    if (dladdr((const void *)&TCPrefsRootPath, &info) && info.dli_fname) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        NSString *shims = [path stringByDeletingLastPathComponent];
        if ([shims.lastPathComponent isEqualToString:@"Shims"]) {
            NSString *root = [shims stringByDeletingLastPathComponent];
            if (root.length) return root;
        }
    }
    return @"/var/mobile/TweakCore";
}

static NSDictionary *TCReadPrefEntry(NSString *path) {
    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:path];
    if (![dict isKindOfClass:NSDictionary.class]) return nil;
    NSString *title = [dict[@"title"] isKindOfClass:NSString.class] ? dict[@"title"] : nil;
    if (!title.length) return nil;
    return dict;
}

static NSMutableArray<NSDictionary *> *TCLoadPrefEntries(void) {
    NSMutableArray *entries = [NSMutableArray array];
    NSString *root = TCPrefsRootPath();
    NSArray<NSString *> *dirs = @[
        [root stringByAppendingPathComponent:@"rootfs/var/jb/Library/PreferenceLoader/Preferences"],
        @"/var/jb/Library/PreferenceLoader/Preferences",
    ];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (NSString *dir in dirs) {
        NSArray<NSString *> *names = [[NSFileManager defaultManager]
            contentsOfDirectoryAtPath:dir error:nil];
        for (NSString *name in names) {
            if (![name.pathExtension isEqualToString:@"plist"]) continue;
            if ([seen containsObject:name]) continue;
            NSDictionary *dict = TCReadPrefEntry([dir stringByAppendingPathComponent:name]);
            if (!dict) continue;
            [seen addObject:name];
            NSMutableDictionary *copy = [dict mutableCopy];
            copy[@"_plistBasename"] = name.stringByDeletingPathExtension;
            copy[@"_plistDir"] = dir;
            [entries addObject:copy];
        }
    }
    return entries;
}

static NSBundle *TCBundleForEntry(NSDictionary *entry) {
    NSString *root = TCPrefsRootPath();
    NSString *bundleName = [entry[@"bundle"] isKindOfClass:NSString.class]
        ? entry[@"bundle"] : nil;
    if (!bundleName.length)
        bundleName = [entry[@"_plistBasename"] stringByAppendingString:@".bundle"];
    NSString *bundlePath = nil;
    if ([bundleName hasPrefix:@"/"]) {
        NSString *rest = bundleName;
        while ([rest hasPrefix:@"/"]) rest = [rest substringFromIndex:1];
        if ([rest hasPrefix:@"var/jb/"])
            rest = [rest substringFromIndex:@"var/jb/".length];
        bundlePath = [root stringByAppendingPathComponent:
            [@"rootfs/var/jb/" stringByAppendingString:rest]];
    } else if ([bundleName containsString:@"/"]) {
        bundlePath = [root stringByAppendingPathComponent:
            [@"rootfs/var/jb/Library/PreferenceBundles/" stringByAppendingString:bundleName]];
    } else {
        bundlePath = [root stringByAppendingPathComponent:
            [@"rootfs/var/jb/Library/PreferenceBundles/" stringByAppendingString:bundleName]];
    }
    NSBundle *bundle = [NSBundle bundleWithPath:bundlePath];
    if (!bundle) return nil;
    if (!bundle.loaded) [bundle load];
    return bundle;
}

static Class TCControllerClassForItem(NSDictionary *entry, NSDictionary *item) {
    NSBundle *bundle = TCBundleForEntry(entry);
    NSString *className = nil;
    if ([item[@"detail"] isKindOfClass:NSString.class]) className = item[@"detail"];
    if (!className.length && [entry[@"controller"] isKindOfClass:NSString.class])
        className = entry[@"controller"];
    if (!className.length && [item[@"controller"] isKindOfClass:NSString.class])
        className = item[@"controller"];
    Class cls = className.length ? NSClassFromString(className) : Nil;
    if (!cls && bundle) cls = bundle.principalClass;
    return cls;
}

static NSInteger gPrefsLoaderInstalled = 0;
static NSArray *(*gOriginalRootSpecifiers)(id, SEL) = NULL;

static NSArray *TCInjectedSpecifiers(id self, SEL _cmd) {
    NSArray *base = gOriginalRootSpecifiers ? gOriginalRootSpecifiers(self, _cmd) : @[];
    Class pss = NSClassFromString(@"PSSpecifier");
    if (!pss) return base;
    NSMutableArray *out = [base mutableCopy] ?: [NSMutableArray array];
    NSMutableSet<NSString *> *existing = [NSMutableSet set];
    for (id spec in out) {
        if ([spec respondsToSelector:@selector(name)]) {
            NSString *nm = [spec performSelector:@selector(name)];
            if ([nm isKindOfClass:NSString.class]) [existing addObject:nm];
        }
    }
    BOOL addedGroup = NO;
    SEL factory = NSSelectorFromString(@"preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
    Method fm = class_getClassMethod(pss, factory);
    if (!fm) return base;
    id (*specFn)(id, SEL, NSString *, id, SEL, SEL, Class, long, id) =
        (void *)method_getImplementation(fm);
    SEL setProp = NSSelectorFromString(@"setProperty:forKey:");
    void (*setFn)(id, SEL, id, id) = (void *)class_getMethodImplementation(pss, setProp);

    for (NSDictionary *entry in TCLoadPrefEntries()) {
        NSArray *items = [entry[@"items"] isKindOfClass:NSArray.class] ? entry[@"items"] : nil;
        NSMutableArray<NSDictionary *> *rows = [NSMutableArray array];
        if (items.count) {
            for (id item in items) {
                if (![item isKindOfClass:NSDictionary.class]) continue;
                NSDictionary *d = (NSDictionary *)item;
                NSString *cell = [d[@"cell"] isKindOfClass:NSString.class] ? d[@"cell"] : @"";
                if ([cell isEqualToString:@"PSGroupCell"] ||
                    [cell isEqualToString:@"PSStaticTextCell"] ||
                    [cell isEqualToString:@"PSTitleValueCell"]) continue;
                if (d[@"detail"] || d[@"controller"] || d[@"bundle"]) [rows addObject:d];
            }
        }
        if (!rows.count) [rows addObject:@{}];
        for (NSDictionary *row in rows) {
            Class detail = TCControllerClassForItem(entry, row);
            if (!detail) continue;
            NSString *title = [row[@"label"] isKindOfClass:NSString.class]
                ? row[@"label"] : nil;
            if (!title.length && [row[@"title"] isKindOfClass:NSString.class])
                title = row[@"title"];
            if (!title.length) title = entry[@"title"];
            if (!title.length || [existing containsObject:title]) continue;
            if (!addedGroup) {
                Method gm = class_getClassMethod(pss, NSSelectorFromString(@"groupSpecifierWithName:"));
                if (gm) {
                    id (*groupFn)(id, SEL, NSString *) = (void *)method_getImplementation(gm);
                    id group = groupFn(pss, NSSelectorFromString(@"groupSpecifierWithName:"), @"Hvrizxn");
                    if (group) [out addObject:group];
                }
                addedGroup = YES;
            }
            id spec = specFn(pss, factory, title, nil, NULL, NULL, detail, 1, nil);
            if (spec) {
                if (setFn) setFn(spec, setProp, @YES, @"hvrizxnEntry");
                [out addObject:spec];
                [existing addObject:title];
            }
        }
    }
    return out;
}

static void TCInstallPrefsLoader(void) {
    if (__sync_lock_test_and_set(&gPrefsLoaderInstalled, 1)) return;
    Class root = NSClassFromString(@"PSRootController");
    Class target = root;
    if (!target) target = NSClassFromString(@"PSListController");
    if (!target) return;
    SEL sel = NSSelectorFromString(@"specifiers");
    Method m = class_getInstanceMethod(target, sel);
    if (!m) return;
    gOriginalRootSpecifiers = (void *)method_getImplementation(m);
    method_setImplementation(m, (IMP)TCInjectedSpecifiers);
}

__attribute__((constructor)) static void TweakCorePrefsLoaderInit(void) {
    NSString *process = NSProcessInfo.processInfo.processName ?: @"";
    if (![process isEqualToString:@"Preferences"]) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        TCInstallPrefsLoader();
    });
}
