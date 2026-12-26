#import <Foundation/Foundation.h>
#import "TCDeb.h"
#import "TCVirtualFS.h"
#import "TCCompression.h"
#import "TCTrustConverter.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: deb_cli simulate|install|inspect <deb>...\n");
            return 2;
        }
        NSString *mode = [NSString stringWithUTF8String:argv[1]];
        int rc = 0;
        for (int i = 2; i < argc; ++i) {
            NSString *path = [NSString stringWithUTF8String:argv[i]];
            if ([mode isEqualToString:@"inspect"]) {
                NSError *error = nil;
                TCDebPackage *pkg = [TCDeb.shared inspectDebAtPath:path error:&error];
                if (!pkg) {
                    fprintf(stderr, "inspect %s failed: %s\n", argv[i],
                        error.localizedDescription.UTF8String ?: "unknown");
                    rc = 1; continue;
                }
                printf("INSPECT OK id=%s name=%s ver=%s arch=%s\n",
                    pkg.packageID.UTF8String, pkg.name.UTF8String,
                    pkg.version.UTF8String, pkg.architecture.UTF8String);
            } else if ([mode isEqualToString:@"simulate"]) {
                NSError *error = nil;
                TCDebSimulation *sim = [TCDeb.shared simulateDebAtPath:path
                    logBlock:nil error:&error];
                if (!sim) {
                    fprintf(stderr, "simulate %s failed: %s\n", argv[i],
                        error.localizedDescription.UTF8String ?: "unknown");
                    rc = 1; continue;
                }
                printf("SIMULATE OK id=%s compression=%s files=%lu dylibs=%lu signed=%d warnings=%lu\n",
                    sim.package.packageID.UTF8String,
                    sim.payloadCompression.UTF8String,
                    (unsigned long)sim.files.count, (unsigned long)sim.dylibs.count,
                    sim.allDylibsSigned, (unsigned long)sim.warnings.count);
                for (NSString *w in sim.warnings)
                    printf("  warning: %s\n", w.UTF8String);
            } else if ([mode isEqualToString:@"install"]) {
                NSError *error = nil;
                BOOL ok = [TCDeb.shared installDebAtPath:path
                    logBlock:^(NSString *line) { printf("  log: %s\n", line.UTF8String); }
                    error:&error];
                if (!ok) {
                    fprintf(stderr, "install %s failed: %s\n", argv[i],
                        error.localizedDescription.UTF8String ?: "unknown");
                    rc = 1; continue;
                }
                printf("INSTALL OK id=%s root=%s\n",
                    TCDeb.shared.installedPackages.firstObject.packageID.UTF8String,
                    TCVirtualFS.shared.rootPath.UTF8String);
                for (TCDebPackage *p in TCDeb.shared.installedPackages)
                    printf("  installed: %s %s tweaks=%lu files=%lu\n",
                        p.packageID.UTF8String, p.version.UTF8String,
                        (unsigned long)p.tweakPaths.count,
                        (unsigned long)p.installedFiles.count);
                for (NSDictionary *entry in TCDeb.shared.registeredTweaks)
                    printf("  tweak: %s enabled=%d\n",
                        [entry[@"path"] description].UTF8String,
                        [entry[@"enabled"] boolValue]);
            } else {
                fprintf(stderr, "unknown mode %s\n", mode.UTF8String);
                return 2;
            }
        }
        return rc;
    }
}
