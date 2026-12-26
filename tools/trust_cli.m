#import <Foundation/Foundation.h>
#import "TCTrustConverter.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) {
            fprintf(stderr, "usage: trust_cli <macho>... | --rewrite <macho> <relative-install-path> <root>\n");
            return 2;
        }
        int rc = 0;
        BOOL rewrite = strcmp(argv[1], "--rewrite") == 0;
        int start = rewrite ? 2 : 1;
        if (rewrite && argc < 5) { fprintf(stderr, "rewrite needs 3 args\n"); return 2; }
        int end = rewrite ? 3 : argc;
        for (int i = start; i < end; ++i) {
            NSString *path = [NSString stringWithUTF8String:argv[i]];
            if (rewrite) {
                NSString *rel = [NSString stringWithUTF8String:argv[3]];
                NSString *root = [NSString stringWithUTF8String:argv[4]];
                NSError *rewriteError = nil;
                if (!TCTrustRewriteDependencies(path, rel, root, &rewriteError)) {
                    fprintf(stderr, "rewrite %s failed: %s\n", argv[i],
                        rewriteError.localizedDescription.UTF8String ?: "unknown");
                    return 1;
                }
            }
            NSError *error = nil;
            if (!TCTrustConvertDylib(path, &error)) {
                fprintf(stderr, "convert %s failed: %s\n", argv[i],
                    error.localizedDescription.UTF8String ?: "unknown");
                rc = 1;
                continue;
            }
            NSError *verifyError = nil;
            BOOL verified = TCTrustVerifyDylib(path, &verifyError);
            NSDictionary *info = TCTrustInspectDylib(path);
            printf("%s: verified=%d info=%s\n", argv[i], verified,
                info.description.UTF8String ?: "");
            if (!verified) {
                fprintf(stderr, "verify %s failed: %s\n", argv[i],
                    verifyError.localizedDescription.UTF8String ?: "unknown");
                rc = 1;
            }
        }
        return rc;
    }
}
