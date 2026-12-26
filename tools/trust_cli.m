#import <Foundation/Foundation.h>
#import "TCTrustConverter.h"

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 2) { fprintf(stderr, "usage: trust_cli <macho>...\n"); return 2; }
        int rc = 0;
        for (int i = 1; i < argc; ++i) {
            NSString *path = [NSString stringWithUTF8String:argv[i]];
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
