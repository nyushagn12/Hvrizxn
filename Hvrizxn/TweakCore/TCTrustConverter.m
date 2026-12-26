#import "TCTrustConverter.h"
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <sys/stat.h>
#import <unistd.h>
#import <string.h>
#import <stdlib.h>
#import <CommonCrypto/CommonDigest.h>

static NSError *TCTrustError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.TrustConverter" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"trust conversion failed"}];
}

static void TCWriteBE32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void TCWriteBE64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - i * 8));
}
static uint32_t TCReadBE32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t TCReadBE64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buffer[64];
    size_t bufferLen;
} TCSHA256Ctx;
static const uint32_t TCSHA256K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static uint32_t TCRotR(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static void TCSHA256Block(TCSHA256Ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
        w[i] = ((uint32_t)p[i*4]<<24) | ((uint32_t)p[i*4+1]<<16) |
               ((uint32_t)p[i*4+2]<<8) | p[i*4+3];
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = TCRotR(w[i-15],7) ^ TCRotR(w[i-15],18) ^ (w[i-15]>>3);
        uint32_t s1 = TCRotR(w[i-2],17) ^ TCRotR(w[i-2],19) ^ (w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->state[0],b=c->state[1],c0=c->state[2],d=c->state[3];
    uint32_t e=c->state[4],f=c->state[5],g=c->state[6],h=c->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = TCRotR(e,6) ^ TCRotR(e,11) ^ TCRotR(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + TCSHA256K[i] + w[i];
        uint32_t S0 = TCRotR(a,2) ^ TCRotR(a,13) ^ TCRotR(a,22);
        uint32_t maj = (a & b) ^ (a & c0) ^ (b & c0);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c0; c0=b; b=a; a=t1+t2;
    }
    c->state[0]+=a; c->state[1]+=b; c->state[2]+=c0; c->state[3]+=d;
    c->state[4]+=e; c->state[5]+=f; c->state[6]+=g; c->state[7]+=h;
}
static void TCSHA256Init(TCSHA256Ctx *c) {
    c->state[0]=0x6a09e667; c->state[1]=0xbb67ae85;
    c->state[2]=0x3c6ef372; c->state[3]=0xa54ff53a;
    c->state[4]=0x510e527f; c->state[5]=0x9b05688c;
    c->state[6]=0x1f83d9ab; c->state[7]=0x5be0cd19;
    c->bitlen=0; c->bufferLen=0;
}
static void TCSHA256Update(TCSHA256Ctx *c, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t take = 64 - c->bufferLen;
        if (take > len) take = len;
        memcpy(c->buffer + c->bufferLen, data, take);
        c->bufferLen += take; data += take; len -= take;
        if (c->bufferLen == 64) {
            TCSHA256Block(c, c->buffer);
            c->bitlen += 512;
            c->bufferLen = 0;
        }
    }
}
static void TCSHA256Final(TCSHA256Ctx *c, uint8_t out[32]) {
    uint64_t bits = c->bitlen + c->bufferLen * 8;
    c->buffer[c->bufferLen++] = 0x80;
    if (c->bufferLen > 56) {
        while (c->bufferLen < 64) c->buffer[c->bufferLen++] = 0;
        TCSHA256Block(c, c->buffer);
        c->bufferLen = 0;
    }
    while (c->bufferLen < 56) c->buffer[c->bufferLen++] = 0;
    for (int i = 0; i < 8; ++i) c->buffer[56+i] = (uint8_t)(bits >> (56-i*8));
    TCSHA256Block(c, c->buffer);
    for (int i = 0; i < 8; ++i) {
        out[i*4] = (uint8_t)(c->state[i] >> 24);
        out[i*4+1] = (uint8_t)(c->state[i] >> 16);
        out[i*4+2] = (uint8_t)(c->state[i] >> 8);
        out[i*4+3] = (uint8_t)c->state[i];
    }
}
static void TCSHA256(const uint8_t *data, size_t len, uint8_t out[32]) {
    TCSHA256Ctx c; TCSHA256Init(&c); TCSHA256Update(&c, data, len); TCSHA256Final(&c, out);
}
static uint64_t TCPageAlign(uint64_t v, uint64_t page) { return (v + page - 1) & ~(page - 1); }

// Rewrites a thin 64-bit Mach-O as an ad-hoc signed binary.
static NSData *TCSHA1Data(NSData *data) {
    uint8_t digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1(data.bytes, (CC_LONG)data.length, digest);
    return [NSData dataWithBytes:digest length:sizeof(digest)];
}
static NSData *TCSHA256Data(NSData *data) {
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    return [NSData dataWithBytes:digest length:sizeof(digest)];
}
static NSString *TCXMLEscape(NSString *value) {
    NSString *s = value ?: @"";
    s = [s stringByReplacingOccurrencesOfString:@"&" withString:@"&amp;"];
    s = [s stringByReplacingOccurrencesOfString:@"<" withString:@"&lt;"];
    s = [s stringByReplacingOccurrencesOfString:@">" withString:@"&gt;"];
    s = [s stringByReplacingOccurrencesOfString:@"\"" withString:@"&quot;"];
    return s;
}
static NSString *TCStandardResourceRulesTail(void) {
    static NSString *tail;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        tail = @""
        @"<key>rules</key>\n"
        @"<dict>\n"
        @"<key>^.*</key>\n"
        @"<true/>\n"
        @"<key>^.*\\.lproj/</key>\n"
        @"<dict>\n"
        @"<key>optional</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>1000</real>\n"
        @"</dict>\n"
        @"<key>^.*\\.lproj/locversion.plist$</key>\n"
        @"<dict>\n"
        @"<key>omit</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>1100</real>\n"
        @"</dict>\n"
        @"<key>^Base\\.lproj/</key>\n"
        @"<dict>\n"
        @"<key>weight</key>\n"
        @"<real>1010</real>\n"
        @"</dict>\n"
        @"<key>^version.plist$</key>\n"
        @"<true/>\n"
        @"</dict>\n"
        @"<key>rules2</key>\n"
        @"<dict>\n"
        @"<key>.*\\.dSYM($|/)</key>\n"
        @"<dict>\n"
        @"<key>weight</key>\n"
        @"<real>11</real>\n"
        @"</dict>\n"
        @"<key>^(.*/)?\\.DS_Store$</key>\n"
        @"<dict>\n"
        @"<key>omit</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>2000</real>\n"
        @"</dict>\n"
        @"<key>^.*</key>\n"
        @"<true/>\n"
        @"<key>^.*\\.lproj/</key>\n"
        @"<dict>\n"
        @"<key>optional</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>1000</real>\n"
        @"</dict>\n"
        @"<key>^.*\\.lproj/locversion.plist$</key>\n"
        @"<dict>\n"
        @"<key>omit</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>1100</real>\n"
        @"</dict>\n"
        @"<key>^Base\\.lproj/</key>\n"
        @"<dict>\n"
        @"<key>weight</key>\n"
        @"<real>1010</real>\n"
        @"</dict>\n"
        @"<key>^Info\\.plist$</key>\n"
        @"<dict>\n"
        @"<key>omit</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>20</real>\n"
        @"</dict>\n"
        @"<key>^PkgInfo$</key>\n"
        @"<dict>\n"
        @"<key>omit</key>\n"
        @"<true/>\n"
        @"<key>weight</key>\n"
        @"<real>20</real>\n"
        @"</dict>\n"
        @"<key>^embedded\\.provisionprofile$</key>\n"
        @"<dict>\n"
        @"<key>weight</key>\n"
        @"<real>20</real>\n"
        @"</dict>\n"
        @"<key>^version\\.plist$</key>\n"
        @"<dict>\n"
        @"<key>weight</key>\n"
        @"<real>20</real>\n"
        @"</dict>\n"
        @"</dict>\n"
        @"</dict>\n"
        @"</plist>\n";
    });
    return tail;
}
static NSString *TCBundleRootForExecutable(NSString *path) {
    NSArray<NSString *> *parts = path.pathComponents;
    NSInteger bundleIndex = NSNotFound;
    for (NSInteger i = (NSInteger)parts.count - 1; i >= 0; --i) {
        NSString *part = parts[(NSUInteger)i];
        if ([part isEqualToString:@"_CodeSignature"] ||
            [part isEqualToString:@"Contents"]) continue;
        if ([part hasSuffix:@".bundle"] || [part hasSuffix:@".appex"] ||
            [part hasSuffix:@".framework"]) {
            bundleIndex = i;
            break;
        }
    }
    if (bundleIndex == NSNotFound || bundleIndex + 1 >= (NSInteger)parts.count)
        return nil;
    NSString *bundleRoot = [[parts subarrayWithRange:
        NSMakeRange(0, (NSUInteger)bundleIndex + 1)] componentsJoinedByString:@"/"];
    if ([bundleRoot hasPrefix:@"//"]) bundleRoot = [bundleRoot substringFromIndex:1];
    NSString *infoPath = [bundleRoot stringByAppendingPathComponent:@"Info.plist"];
    if (![[NSFileManager defaultManager] fileExistsAtPath:infoPath]) {
        infoPath = [[bundleRoot stringByAppendingPathComponent:@"Contents"]
            stringByAppendingPathComponent:@"Info.plist"];
    }
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];
    NSString *exe = [info[@"CFBundleExecutable"] isKindOfClass:NSString.class]
        ? info[@"CFBundleExecutable"] : nil;
    if (!exe.length) return nil;
    NSString *flatExe = [bundleRoot stringByAppendingPathComponent:exe];
    NSString *macExe = [[[bundleRoot stringByAppendingPathComponent:@"Contents"]
        stringByAppendingPathComponent:@"MacOS"] stringByAppendingPathComponent:exe];
    NSString *stdPath = path.stringByStandardizingPath;
    if ([stdPath isEqualToString:flatExe.stringByStandardizingPath] ||
        [stdPath isEqualToString:macExe.stringByStandardizingPath])
        return bundleRoot;
    return nil;
}
static NSArray<NSData *> * _Nullable TCBuildBundleResourceEnvelope(NSString *executablePath,
                                                                   NSError **error) {
    NSString *bundleRoot = TCBundleRootForExecutable(executablePath);
    if (!bundleRoot) return nil;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *infoPath = [bundleRoot stringByAppendingPathComponent:@"Info.plist"];
    NSString *resDir = [bundleRoot stringByAppendingPathComponent:@"_CodeSignature"];
    if (![fm fileExistsAtPath:infoPath]) {
        NSString *contents = [bundleRoot stringByAppendingPathComponent:@"Contents"];
        infoPath = [contents stringByAppendingPathComponent:@"Info.plist"];
        resDir = [contents stringByAppendingPathComponent:@"_CodeSignature"];
    }
    NSData *infoData = [NSData dataWithContentsOfFile:infoPath];
    if (!infoData) {
        if (error) *error = TCTrustError(70, @"bundle Info.plist is missing");
        return nil;
    }
    NSString *stdExe = executablePath.stringByStandardizingPath;
    NSString *stdRoot = bundleRoot.stringByStandardizingPath;
    NSString *execRel = [stdExe hasPrefix:[stdRoot stringByAppendingString:@"/"]]
        ? [stdExe substringFromIndex:stdRoot.length + 1] : stdExe.lastPathComponent;
    NSMutableArray<NSString *> *resourceRels = [NSMutableArray array];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:bundleRoot];
    for (NSString *rel in en) {
        if ([rel hasPrefix:@"_CodeSignature/"] ||
            [rel isEqualToString:@"_CodeSignature"]) continue;
        if ([rel isEqualToString:execRel] || [rel.lastPathComponent isEqualToString:@".DS_Store"])
            continue;
        NSString *abs = [bundleRoot stringByAppendingPathComponent:rel];
        BOOL isDir = NO;
        [fm fileExistsAtPath:abs isDirectory:&isDir];
        if (isDir) continue;
        NSDictionary *attrs = [fm attributesOfItemAtPath:abs error:nil];
        if ([attrs[NSFileType] isEqualToString:NSFileTypeSymbolicLink]) continue;
        [resourceRels addObject:rel];
    }
    [resourceRels sortUsingSelector:@selector(compare:)];
    NSMutableString *filesXML = [NSMutableString string];
    NSMutableString *files2XML = [NSMutableString string];
    for (NSString *rel in resourceRels) {
        NSString *abs = [bundleRoot stringByAppendingPathComponent:rel];
        NSData *data = [NSData dataWithContentsOfFile:abs];
        if (!data) continue;
        NSData *sha1 = TCSHA1Data(data);
        NSData *sha256 = TCSHA256Data(data);
        [filesXML appendFormat:@"\t\t<key>%@</key>\n\t\t<data>\n\t\t%@\n\t\t</data>\n",
            TCXMLEscape(rel), [sha1 base64EncodedStringWithOptions:0]];
        if (![rel isEqualToString:@"Info.plist"]) {
            [files2XML appendFormat:
                @"\t\t<key>%@</key>\n\t\t<dict>\n\t\t\t<key>hash</key>\n\t\t\t<data>%@</data>\n\t\t\t<key>hash2</key>\n\t\t\t<data>%@</data>\n\t\t</dict>\n",
                TCXMLEscape(rel), [sha1 base64EncodedStringWithOptions:0],
                [sha256 base64EncodedStringWithOptions:0]];
        }
    }
    NSString *xml = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        "<plist version=\"1.0\">\n<dict>\n"
        "<key>files</key>\n<dict>\n%@\t</dict>\n"
        "<key>files2</key>\n<dict>\n%@\t</dict>\n"
        "%@",
        filesXML, files2XML, TCStandardResourceRulesTail()];
    [fm createDirectoryAtPath:resDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *resPath = [resDir stringByAppendingPathComponent:@"CodeResources"];
    NSData *resData = [xml dataUsingEncoding:NSUTF8StringEncoding];
    if (![resData writeToFile:resPath atomically:YES]) {
        if (error) *error = TCTrustError(71, @"could not write bundle CodeResources");
        return nil;
    }
    const uint8_t reqBytes[12] = {
        0xfa, 0xde, 0x0c, 0x01, 0x00, 0x00, 0x00, 0x0c,
        0x00, 0x00, 0x00, 0x00
    };
    NSData *reqData = [NSData dataWithBytes:reqBytes length:sizeof(reqBytes)];
    return @[ TCSHA256Data(infoData), TCSHA256Data(reqData), TCSHA256Data(resData) ];
}

static BOOL TCSignThinData(NSMutableData *mach, NSString *identifier, NSArray<NSData *> *specialHashes, NSError **error) {
    if (mach.length < sizeof(struct mach_header_64)) {
        if (error) *error = TCTrustError(1, @"file is too small to be a Mach-O dylib");
        return NO;
    }
    struct mach_header_64 *mh = mach.mutableBytes;
    if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) {
        if (error) *error = TCTrustError(3, @"not a 64-bit arm64/arm64e Mach-O");
        return NO;
    }
    if (mh->filetype != MH_DYLIB && mh->filetype != MH_BUNDLE &&
        mh->filetype != MH_EXECUTE) {
        if (error) *error = TCTrustError(4, @"unsupported Mach-O file type");
        return NO;
    }
    uint32_t ncmds = mh->ncmds;
    uint32_t sizeofcmds = mh->sizeofcmds;
    if (sizeof(struct mach_header_64) + sizeofcmds > mach.length) {
        if (error) *error = TCTrustError(5, @"truncated load commands");
        return NO;
    }
    uint64_t firstSectionOffset = UINT64_MAX;
    BOOL hasCodeSig = NO;
    uint64_t existingDataoff = 0;
    size_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (offset + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + offset);
        if (lc->cmdsize < sizeof(struct load_command) || offset + lc->cmdsize > mach.length) {
            if (error) *error = TCTrustError(6, @"corrupt load command");
            return NO;
        }
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *sects = (const struct section_64 *)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; ++s)
                if (sects[s].offset > 0 && sects[s].offset < firstSectionOffset)
                    firstSectionOffset = sects[s].offset;
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            const struct linkedit_data_command *sig = (const struct linkedit_data_command *)lc;
            hasCodeSig = YES;
            existingDataoff = sig->dataoff;
        }
        offset += lc->cmdsize;
    }
    if (firstSectionOffset == UINT64_MAX) firstSectionOffset = mach.length;
    if (!hasCodeSig) {
        size_t lcEnd = sizeof(struct mach_header_64) + sizeofcmds;
        size_t needed = sizeof(struct linkedit_data_command);
        if (lcEnd + needed > firstSectionOffset) {
            if (error) *error = TCTrustError(7,
                @"no room in Mach-O header to add LC_CODE_SIGNATURE; re-link with -headerpad");
            return NO;
        }
        struct linkedit_data_command newLc = {0};
        newLc.cmd = LC_CODE_SIGNATURE;
        newLc.cmdsize = sizeof(newLc);
        [mach replaceBytesInRange:NSMakeRange(lcEnd, needed) withBytes:&newLc];
        struct mach_header_64 *h = mach.mutableBytes;
        h->ncmds = ncmds + 1;
        h->sizeofcmds = sizeofcmds + (uint32_t)needed;
    }
    uint64_t dataoff = existingDataoff ? existingDataoff : TCPageAlign(mach.length, 0x1000);
    if (dataoff > mach.length && existingDataoff) {
        if (error) *error = TCTrustError(8, @"invalid existing code signature offset");
        return NO;
    }
    // For a freshly added signature this zero-pads the final page so codeLimit
    // is page aligned, matching Apple's signer layout.
    [mach setLength:(NSUInteger)dataoff];
    // Re-scan pointers after mutation.
    struct linkedit_data_command *sigCmd = NULL;
    struct segment_command_64 *linkedit = NULL;
    const struct mach_header_64 *hdr = mach.bytes;
    size_t scan = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
        if (scan + sizeof(struct load_command) > mach.length) break;
        struct load_command *lc = (struct load_command *)((uint8_t *)mach.mutableBytes + scan);
        if (lc->cmdsize < sizeof(struct load_command) || scan + lc->cmdsize > mach.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE) sigCmd = (struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) linkedit = seg;
        }
        scan += lc->cmdsize;
    }
    if (!sigCmd) {
        if (error) *error = TCTrustError(9, @"LC_CODE_SIGNATURE missing");
        return NO;
    }
    uint64_t codeLimit = dataoff;
    if (!identifier.length) identifier = @"tweakcore.dylib";
    NSData *identData = [identifier dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t identOffset = 0x58;
    uint32_t nSpecial = specialHashes.count >= 3 ? 3 : 0;
    uint32_t hashOffset = identOffset + (uint32_t)identData.length + 1 + nSpecial * 32;
    uint32_t pageSize = 4096;
    uint32_t nCodeSlots = (uint32_t)((codeLimit + pageSize - 1) / pageSize);
    if (nCodeSlots == 0) nCodeSlots = 1;
    uint32_t cdLength = hashOffset + nCodeSlots * 32;
    uint32_t reqLen = nSpecial >= 2 ? 12 : 0;
    uint32_t blobCount = reqLen ? 2 : 1;
    uint32_t headerSize = 12 + 8 * blobCount;
    uint32_t cdOffset = headerSize;
    uint32_t reqOffset = cdOffset + cdLength;
    uint32_t superLength = reqOffset + reqLen;
    NSMutableData *sig = [NSMutableData dataWithLength:superLength];

    // Finalize every Mach-O header field that will be covered by the page
    // hashes BEFORE hashing page 0.
    sigCmd->dataoff = (uint32_t)dataoff;
    sigCmd->datasize = superLength;
    if (linkedit) {
        uint64_t finalLength = dataoff + superLength;
        linkedit->filesize = finalLength - linkedit->fileoff;
        linkedit->vmsize = TCPageAlign(linkedit->filesize, 0x4000);
    }
    uint8_t *s = sig.mutableBytes;
    TCWriteBE32(s + 0, 0xfade0cc0);
    TCWriteBE32(s + 4, superLength);
    TCWriteBE32(s + 8, blobCount);
    TCWriteBE32(s + 12, 0); // CSSLOT_CODEDIRECTORY
    TCWriteBE32(s + 16, cdOffset);
    if (reqLen) {
        TCWriteBE32(s + 20, 2); // CSSLOT_REQUIREMENTS
        TCWriteBE32(s + 24, reqOffset);
    }
    uint8_t *cd = s + cdOffset;
    TCWriteBE32(cd + 0, 0xfade0c02);
    TCWriteBE32(cd + 4, cdLength);
    TCWriteBE32(cd + 8, 0x20400);
    TCWriteBE32(cd + 12, 0x2 /* CS_ADHOC */);
    TCWriteBE32(cd + 16, hashOffset);
    TCWriteBE32(cd + 20, identOffset);
    TCWriteBE32(cd + 24, nSpecial);
    TCWriteBE32(cd + 28, nCodeSlots);
    TCWriteBE32(cd + 32, (uint32_t)codeLimit);
    cd[36] = 32;
    cd[37] = 2;  // SHA-256
    cd[38] = 0;
    cd[39] = 12; // 4096-byte pages
    TCWriteBE32(cd + 40, 0);
    TCWriteBE32(cd + 44, 0);
    TCWriteBE32(cd + 48, 0);
    TCWriteBE32(cd + 52, 0);
    TCWriteBE64(cd + 56, 0);
    TCWriteBE64(cd + 64, 0);
    TCWriteBE64(cd + 72, 0);
    TCWriteBE64(cd + 80, 0);
    memcpy(cd + identOffset, identData.bytes, identData.length);
    cd[identOffset + identData.length] = 0;
    if (nSpecial >= 3) {
        for (uint32_t j = 1; j <= nSpecial; ++j) {
            NSData *hash = specialHashes[j - 1];
            if (hash.length >= 32)
                memcpy(cd + hashOffset - j * 32, hash.bytes, 32);
        }
        const uint8_t reqBytes[12] = {
            0xfa, 0xde, 0x0c, 0x01, 0x00, 0x00, 0x00, 0x0c,
            0x00, 0x00, 0x00, 0x00
        };
        memcpy(s + reqOffset, reqBytes, sizeof(reqBytes));
    }
    for (uint32_t i = 0; i < nCodeSlots; ++i) {
        uint64_t pageOff = (uint64_t)i * pageSize;
        size_t pageLen = (size_t)MIN((uint64_t)pageSize, codeLimit - pageOff);
        uint8_t digest[32];
        TCSHA256((const uint8_t *)mach.bytes + pageOff, pageLen, digest);
        memcpy(cd + hashOffset + i * 32, digest, 32);
    }
    [mach appendData:sig];
    return YES;
}

static BOOL TCIsFatData(NSData *data) {
    if (data.length < 8) return NO;
    const uint8_t *b = data.bytes;
    return b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba &&
           (b[3] == 0xbe || b[3] == 0xbf);
}

// Sign every arm64/arm64e slice in a fat binary, keeping the fat layout.
static BOOL TCSignFatData(NSMutableData *mach, NSString *identifier, NSArray<NSData *> *specialHashes, NSError **error) {
    if (mach.length < 8) {
        if (error) *error = TCTrustError(10, @"truncated fat header");
        return NO;
    }
    const uint8_t *b = mach.bytes;
    BOOL is64 = b[3] == 0xbf;
    uint32_t nfat = TCReadBE32(b + 4);
    if (nfat == 0 || nfat > 32) {
        if (error) *error = TCTrustError(11, @"invalid fat architecture count");
        return NO;
    }
    size_t entrySize = is64 ? 32 : 20;
    size_t tableEnd = 8 + (size_t)nfat * entrySize;
    if (tableEnd > mach.length) {
        if (error) *error = TCTrustError(12, @"truncated fat architecture table");
        return NO;
    }
    typedef struct { uint32_t cputype, cpusubtype, align; uint32_t offset32, size32; uint64_t offset64, size64; NSUInteger keepIndex; } TCFatSlice;
    TCFatSlice *slices = calloc(nfat, sizeof(TCFatSlice));
    NSMutableArray<NSMutableData *> *keepAlive = [NSMutableArray arrayWithCapacity:nfat];
    if (!slices) {
        if (error) *error = TCTrustError(13, @"out of memory");
        return NO;
    }
    for (uint32_t i = 0; i < nfat; ++i) {
        const uint8_t *e = b + 8 + (size_t)i * entrySize;
        slices[i].cputype = TCReadBE32(e);
        slices[i].cpusubtype = TCReadBE32(e + 4);
        if (is64) {
            slices[i].offset64 = TCReadBE64(e + 8);
            slices[i].size64 = TCReadBE64(e + 16);
            slices[i].align = TCReadBE32(e + 24);
        } else {
            slices[i].offset32 = TCReadBE32(e + 8);
            slices[i].size32 = TCReadBE32(e + 12);
            slices[i].align = TCReadBE32(e + 16);
        }
        uint64_t off = is64 ? slices[i].offset64 : slices[i].offset32;
        uint64_t sz = is64 ? slices[i].size64 : slices[i].size32;
        if (off + sz > mach.length) {
            free(slices);
            if (error) *error = TCTrustError(14, @"fat slice out of bounds");
            return NO;
        }
        NSMutableData *slice = [[NSMutableData alloc] initWithBytes:(const uint8_t *)mach.bytes + off
                                                              length:(NSUInteger)sz];
        slices[i].keepIndex = keepAlive.count;
        [keepAlive addObject:slice];
    }
    BOOL modified = NO;
    for (uint32_t i = 0; i < nfat; ++i) {
        if (slices[i].cputype != CPU_TYPE_ARM64) continue;
        NSString *sliceIdent = [NSString stringWithFormat:@"%@.slice%u", identifier, i];
        NSError *sliceError = nil;
        if (!TCSignThinData(keepAlive[slices[i].keepIndex], sliceIdent, specialHashes, &sliceError)) {
            free(slices);
            if (error) *error = sliceError;
            return NO;
        }
        modified = YES;
    }
    if (!modified) {
            free(slices);
        if (error) *error = TCTrustError(15, @"fat binary has no arm64 slice");
        return NO;
    }
    // Rebuild fat container.
    uint64_t cursor = tableEnd;
    NSMutableArray<NSNumber *> *offsets = [NSMutableArray array];
    for (uint32_t i = 0; i < nfat; ++i) {
        uint64_t align = 1ULL << MIN(slices[i].align, 20u);
        if (align == 0) align = 0x4000;
        cursor = TCPageAlign(cursor, align);
        [offsets addObject:@(cursor)];
        NSMutableData *slice = keepAlive[slices[i].keepIndex];
        if (is64) {
            slices[i].offset64 = cursor;
            slices[i].size64 = slice.length;
        } else {
            slices[i].offset32 = (uint32_t)cursor;
            slices[i].size32 = (uint32_t)slice.length;
        }
        cursor += slice.length;
    }
    NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)cursor];
    uint8_t *o = out.mutableBytes;
    memset(o, 0, (size_t)cursor);
    o[0] = 0xca; o[1] = 0xfe; o[2] = 0xba; o[3] = is64 ? 0xbf : 0xbe;
    TCWriteBE32(o + 4, nfat);
    for (uint32_t i = 0; i < nfat; ++i) {
        uint8_t *e = o + 8 + (size_t)i * entrySize;
        TCWriteBE32(e, slices[i].cputype);
        TCWriteBE32(e + 4, slices[i].cpusubtype);
        if (is64) {
            TCWriteBE64(e + 8, slices[i].offset64);
            TCWriteBE64(e + 16, slices[i].size64);
            TCWriteBE32(e + 24, slices[i].align);
            TCWriteBE32(e + 28, 0);
        } else {
            TCWriteBE32(e + 8, slices[i].offset32);
            TCWriteBE32(e + 12, slices[i].size32);
            TCWriteBE32(e + 16, slices[i].align);
        }
        NSMutableData *slice = keepAlive[slices[i].keepIndex];
        [slice getBytes:o + (is64 ? slices[i].offset64 : slices[i].offset32)
                  length:slice.length];
    }
    [mach setData:out];
    free(slices);
    return YES;
}

static NSString *TCRelativeBetweenDirs(NSString *fromDir, NSString *toPath) {
    NSArray<NSString *> *from = [fromDir pathComponents];
    NSArray<NSString *> *to = [toPath pathComponents];
    NSUInteger common = 0;
    while (common < from.count && common < to.count &&
           [from[common] isEqualToString:to[common]]) common++;
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSUInteger i = common; i < from.count; ++i)
        if ([from[i] length]) [out addObject:@".."];
    for (NSUInteger i = common; i < to.count; ++i)
        if ([to[i] length]) [out addObject:to[i]];
    return [out componentsJoinedByString:@"/"] ?: @"";
}

static NSString *TCRewriteDependencyName(NSString *oldName,
                                         NSString *relativeDylibPath,
                                         NSString *rootPath) {
    if (![oldName isKindOfClass:NSString.class] || !oldName.length) return oldName;
    NSString *targetAbs = nil;
    BOOL forceFakeroot = NO;
    if ([oldName hasPrefix:@"/var/jb/"]) {
        NSString *rest = [oldName substringFromIndex:@"/var/jb/".length];
        targetAbs = [[rootPath stringByAppendingPathComponent:@"rootfs/var/jb"]
            stringByAppendingPathComponent:rest];
        forceFakeroot = YES;
    } else if ([oldName hasPrefix:@"/usr/lib/"] ||
               [oldName hasPrefix:@"/Library/"] ||
               [oldName hasPrefix:@"/Applications/"] ||
               [oldName hasPrefix:@"/etc/"] ||
               [oldName hasPrefix:@"/bin/"] ||
               [oldName hasPrefix:@"/sbin/"]) {
        NSString *rest = [oldName substringFromIndex:1];
        NSString *candidate = [[rootPath stringByAppendingPathComponent:@"rootfs/var/jb"]
            stringByAppendingPathComponent:rest];
        NSArray<NSString *> *compatNames = @[
            @"libsubstrate.dylib", @"libhooker.dylib", @"libSandy.dylib",
            @"librocketbootstrap.dylib", @"libpreferenceloader.dylib",
            @"libblacklist.dylib"
        ];
        if ([[NSFileManager defaultManager] fileExistsAtPath:candidate] ||
            [compatNames containsObject:oldName.lastPathComponent]) {
            targetAbs = candidate;
            forceFakeroot = YES;
        }
    }
    if (!forceFakeroot || !targetAbs) return oldName;
    NSString *dylibDirAbs = [rootPath stringByAppendingPathComponent:
        [relativeDylibPath stringByDeletingLastPathComponent]];
    NSString *rel = TCRelativeBetweenDirs(dylibDirAbs, targetAbs);
    if (!rel.length || [rel isEqualToString:oldName.lastPathComponent]) {
        // Fall back to a loader-relative path to the target file.
        rel = TCRelativeBetweenDirs(dylibDirAbs, targetAbs);
    }
    if (!rel.length) return oldName;
    return [@"@loader_path/" stringByAppendingString:rel];
}

static BOOL TCRewriteThinDependencies(NSMutableData *mach,
                                      NSString *relativeDylibPath,
                                      NSString *rootPath,
                                      NSError **error) {
    if (mach.length < sizeof(struct mach_header_64)) {
        if (error) *error = TCTrustError(50, @"Mach-O is too small");
        return NO;
    }
    struct mach_header_64 *mh = mach.mutableBytes;
    if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) {
        if (error) *error = TCTrustError(51, @"not a 64-bit arm64 Mach-O");
        return NO;
    }
    uint32_t ncmds = mh->ncmds;
    uint32_t oldSize = mh->sizeofcmds;
    if (sizeof(struct mach_header_64) + oldSize > mach.length) {
        if (error) *error = TCTrustError(52, @"truncated load commands");
        return NO;
    }
    uint64_t firstSectionOffset = UINT64_MAX;
    size_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (off + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > mach.length) {
            if (error) *error = TCTrustError(53, @"corrupt load command");
            return NO;
        }
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *sects = (const struct section_64 *)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; ++s)
                if (sects[s].offset > 0 && sects[s].offset < firstSectionOffset)
                    firstSectionOffset = sects[s].offset;
        }
        off += lc->cmdsize;
    }
    if (firstSectionOffset == UINT64_MAX) firstSectionOffset = mach.length;

    NSMutableData *newCmds = [NSMutableData data];
    BOOL changed = NO;
    off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < ncmds; ++i) {
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + off);
        BOOL isDylib = lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
            lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LOAD_UPWARD_DYLIB ||
            lc->cmd == LC_LAZY_LOAD_DYLIB;
        if (!isDylib || lc->cmdsize < sizeof(struct dylib_command)) {
            [newCmds appendBytes:lc length:lc->cmdsize];
            off += lc->cmdsize;
            continue;
        }
        const struct dylib_command *dc = (const struct dylib_command *)lc;
        uint32_t nameOff = dc->dylib.name.offset;
        if (nameOff < sizeof(struct dylib_command) || nameOff >= lc->cmdsize) {
            [newCmds appendBytes:lc length:lc->cmdsize];
            off += lc->cmdsize;
            continue;
        }
        const char *namePtr = (const char *)lc + nameOff;
        size_t maxLen = lc->cmdsize - nameOff;
        if (!memchr(namePtr, 0, maxLen)) {
            [newCmds appendBytes:lc length:lc->cmdsize];
            off += lc->cmdsize;
            continue;
        }
        NSString *oldName = [NSString stringWithUTF8String:namePtr] ?: @"";
        NSString *newName = TCRewriteDependencyName(oldName, relativeDylibPath, rootPath);
        if (![newName isEqualToString:oldName]) {
            changed = YES;
            NSData *newUtf8 = [newName dataUsingEncoding:NSUTF8StringEncoding];
            uint32_t newSize = (uint32_t)((nameOff + newUtf8.length + 1 + 7) & ~7u);
            NSMutableData *cmdData = [NSMutableData dataWithLength:newSize];
            uint8_t *dst = cmdData.mutableBytes;
            memcpy(dst, lc, MIN((size_t)nameOff, (size_t)lc->cmdsize));
            memcpy(dst + nameOff, newUtf8.bytes, newUtf8.length);
            dst[nameOff + newUtf8.length] = 0;
            ((struct dylib_command *)dst)->cmdsize = newSize;
            [newCmds appendData:cmdData];
        } else {
            [newCmds appendBytes:lc length:lc->cmdsize];
        }
        off += lc->cmdsize;
    }
    if (!changed) return YES;
    if (sizeof(struct mach_header_64) + newCmds.length > firstSectionOffset) {
        if (error) *error = TCTrustError(54,
            @"not enough Mach-O header padding to rewrite dylib dependencies");
        return NO;
    }
    uint32_t newSize = (uint32_t)newCmds.length;
    [mach replaceBytesInRange:NSMakeRange(sizeof(struct mach_header_64), newSize)
                     withBytes:newCmds.bytes length:newSize];
    if (oldSize > newSize) {
        uint32_t clear = oldSize - newSize;
        NSMutableData *zero = [NSMutableData dataWithLength:clear];
        [mach replaceBytesInRange:NSMakeRange(sizeof(struct mach_header_64) + newSize, clear)
                        withBytes:zero.bytes length:clear];
    }
    mh = mach.mutableBytes;
    mh->sizeofcmds = newSize;
    return YES;
}

static BOOL TCRewriteFatDependencies(NSMutableData *mach,
                                     NSString *relativeDylibPath,
                                     NSString *rootPath,
                                     NSError **error) {
    if (mach.length < 8) {
        if (error) *error = TCTrustError(55, @"truncated fat header");
        return NO;
    }
    const uint8_t *b = mach.bytes;
    BOOL is64 = b[3] == 0xbf;
    uint32_t nfat = TCReadBE32(b + 4);
    if (!nfat || nfat > 32) {
        if (error) *error = TCTrustError(56, @"invalid fat header");
        return NO;
    }
    size_t entrySize = is64 ? 32 : 20;
    size_t tableEnd = 8 + (size_t)nfat * entrySize;
    if (tableEnd > mach.length) {
        if (error) *error = TCTrustError(57, @"truncated fat table");
        return NO;
    }
    typedef struct { uint32_t cputype, cpusubtype, align; uint32_t off32, size32; uint64_t off64, size64; NSUInteger keep; } TCFS;
    TCFS *slices = calloc(nfat, sizeof(TCFS));
    NSMutableArray<NSMutableData *> *keep = [NSMutableArray arrayWithCapacity:nfat];
    for (uint32_t i = 0; i < nfat; ++i) {
        const uint8_t *e = b + 8 + (size_t)i * entrySize;
        slices[i].cputype = TCReadBE32(e);
        slices[i].cpusubtype = TCReadBE32(e + 4);
        if (is64) {
            slices[i].off64 = TCReadBE64(e + 8);
            slices[i].size64 = TCReadBE64(e + 16);
            slices[i].align = TCReadBE32(e + 24);
        } else {
            slices[i].off32 = TCReadBE32(e + 8);
            slices[i].size32 = TCReadBE32(e + 12);
            slices[i].align = TCReadBE32(e + 16);
        }
        uint64_t off = is64 ? slices[i].off64 : slices[i].off32;
        uint64_t sz = is64 ? slices[i].size64 : slices[i].size32;
        if (off + sz > mach.length) {
            free(slices);
            if (error) *error = TCTrustError(58, @"fat slice out of bounds");
            return NO;
        }
        NSMutableData *slice = [[NSMutableData alloc] initWithBytes:(const uint8_t *)mach.bytes + off
                                                             length:(NSUInteger)sz];
        if (slices[i].cputype == CPU_TYPE_ARM64) {
            if (!TCRewriteThinDependencies(slice, relativeDylibPath, rootPath, error)) {
                free(slices);
                return NO;
            }
        }
        slices[i].keep = keep.count;
        [keep addObject:slice];
    }
    uint64_t cursor = tableEnd;
    for (uint32_t i = 0; i < nfat; ++i) {
        NSMutableData *slice = keep[slices[i].keep];
        uint64_t align = 1ULL << MIN(slices[i].align, 20u);
        if (!align) align = 0x4000;
        cursor = TCPageAlign(cursor, align);
        if (is64) { slices[i].off64 = cursor; slices[i].size64 = slice.length; }
        else { slices[i].off32 = (uint32_t)cursor; slices[i].size32 = (uint32_t)slice.length; }
        cursor += slice.length;
    }
    NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)cursor];
    uint8_t *o = out.mutableBytes;
    memset(o, 0, (size_t)cursor);
    o[0] = 0xca; o[1] = 0xfe; o[2] = 0xba; o[3] = is64 ? 0xbf : 0xbe;
    TCWriteBE32(o + 4, nfat);
    for (uint32_t i = 0; i < nfat; ++i) {
        uint8_t *e = o + 8 + (size_t)i * entrySize;
        TCWriteBE32(e, slices[i].cputype);
        TCWriteBE32(e + 4, slices[i].cpusubtype);
        NSMutableData *slice = keep[slices[i].keep];
        if (is64) {
            TCWriteBE64(e + 8, slices[i].off64);
            TCWriteBE64(e + 16, slices[i].size64);
            TCWriteBE32(e + 24, slices[i].align);
        } else {
            TCWriteBE32(e + 8, slices[i].off32);
            TCWriteBE32(e + 12, slices[i].size32);
            TCWriteBE32(e + 16, slices[i].align);
        }
        memcpy(o + (is64 ? slices[i].off64 : slices[i].off32), slice.bytes, slice.length);
    }
    free(slices);
    [mach setData:out];
    return YES;
}

BOOL TCTrustRewriteDependencies(NSString *path,
                                NSString *relativeInstallPath,
                                NSString *rootPath,
                                NSError **error) {
    if (!path.length || !relativeInstallPath.length || !rootPath.length) {
        if (error) *error = TCTrustError(59, @"invalid dependency rewrite arguments");
        return NO;
    }
    NSMutableData *mach = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!mach) return NO;
    BOOL ok = TCIsFatData(mach)
        ? TCRewriteFatDependencies(mach, relativeInstallPath, rootPath, error)
        : TCRewriteThinDependencies(mach, relativeInstallPath, rootPath, error);
    if (!ok) return NO;
    if (![mach writeToFile:path options:NSDataWritingAtomic error:error]) return NO;
    return YES;
}

BOOL TCTrustConvertDylib(NSString *path, NSError **error) {
    struct stat st = {0};
    if (stat(path.fileSystemRepresentation, &st) != 0) {
        if (error) *error = TCTrustError(20,
            [NSString stringWithFormat:@"cannot stat %@", path]);
        return NO;
    }
    NSMutableData *mach = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!mach) return NO;
    NSString *identifier = path.lastPathComponent ?: @"tweakcore.dylib";
    NSError *envelopeError = nil;
    NSArray<NSData *> *specialHashes = TCBuildBundleResourceEnvelope(path, &envelopeError);
    if (!specialHashes && envelopeError) {
        if (error) *error = envelopeError;
        return NO;
    }
    BOOL ok = TCIsFatData(mach) ? TCSignFatData(mach, identifier, specialHashes, error)
                                : TCSignThinData(mach, identifier, specialHashes, error);
    if (!ok) return NO;
    if (![mach writeToFile:path options:NSDataWritingAtomic error:error]) return NO;
    chmod(path.fileSystemRepresentation, st.st_mode & 07777);
    return YES;
}

static BOOL TCVerifyThinData(NSData *mach, NSError **error) {
    if (mach.length < sizeof(struct mach_header_64)) {
        if (error) *error = TCTrustError(30, @"too small for Mach-O");
        return NO;
    }
    const struct mach_header_64 *mh = mach.bytes;
    if (mh->magic != MH_MAGIC_64) {
        if (error) *error = TCTrustError(31, @"not a thin 64-bit Mach-O slice");
        return NO;
    }
    const struct linkedit_data_command *sig = NULL;
    size_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        if (off + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > mach.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE) {
            sig = (const struct linkedit_data_command *)lc;
            break;
        }
        off += lc->cmdsize;
    }
    if (!sig || !sig->datasize) {
        if (error) *error = TCTrustError(32, @"no LC_CODE_SIGNATURE");
        return NO;
    }
    if ((uint64_t)sig->dataoff + sig->datasize > mach.length) {
        if (error) *error = TCTrustError(33, @"signature out of bounds");
        return NO;
    }
    const uint8_t *sb = (const uint8_t *)mach.bytes + sig->dataoff;
    if (TCReadBE32(sb) != 0xfade0cc0) {
        if (error) *error = TCTrustError(34, @"bad superblob magic");
        return NO;
    }
    uint32_t sbLength = TCReadBE32(sb + 4);
    uint32_t count = TCReadBE32(sb + 8);
    if (sbLength > sig->datasize || count == 0 || count > 16) {
        if (error) *error = TCTrustError(35, @"invalid superblob");
        return NO;
    }
    const uint8_t *cd = NULL;
    uint32_t cdAvail = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *idx = sb + 12 + i * 8;
        if (idx + 8 > sb + sig->datasize) break;
        uint32_t type = TCReadBE32(idx);
        uint32_t offset = TCReadBE32(idx + 4);
        if (type == 0 && offset < sbLength) {
            cd = sb + offset;
            cdAvail = sbLength - offset;
            break;
        }
    }
    if (!cd || cdAvail < 0x58 || TCReadBE32(cd) != 0xfade0c02) {
        if (error) *error = TCTrustError(36, @"missing CodeDirectory");
        return NO;
    }
    uint32_t cdLength = TCReadBE32(cd + 4);
    uint32_t version = TCReadBE32(cd + 8);
    uint32_t flags = TCReadBE32(cd + 12);
    uint32_t hashOffset = TCReadBE32(cd + 16);
    uint32_t identOffset = TCReadBE32(cd + 20);
    uint32_t nSpecial = TCReadBE32(cd + 24);
    uint32_t nCode = TCReadBE32(cd + 28);
    uint32_t codeLimit = TCReadBE32(cd + 32);
    uint8_t hashSize = cd[36], hashType = cd[37], pageSizeLog = cd[39];
    if (cdLength > cdAvail || version < 0x20000 || hashSize != 32 || hashType != 2 ||
        pageSizeLog < 12 || pageSizeLog > 16 || identOffset >= cdLength ||
        codeLimit > sig->dataoff) {
        if (error) *error = TCTrustError(37, @"invalid CodeDirectory fields");
        return NO;
    }
    uint64_t hashEnd = (uint64_t)hashOffset + (uint64_t)nCode * hashSize;
    if (hashEnd > cdLength) {
        if (error) *error = TCTrustError(38, @"hash slots out of bounds");
        return NO;
    }
    uint32_t pageSize = 1u << pageSizeLog;
    for (uint32_t i = 0; i < nCode; ++i) {
        uint64_t pageOff = (uint64_t)i * pageSize;
        size_t pageLen = (size_t)MIN((uint64_t)pageSize, codeLimit - pageOff);
        uint8_t digest[32];
        TCSHA256((const uint8_t *)mach.bytes + pageOff, pageLen, digest);
        if (memcmp(digest, cd + hashOffset + i * hashSize, 32) != 0) {
            if (error) *error = TCTrustError(39,
                [NSString stringWithFormat:@"page %u hash mismatch", i]);
            return NO;
        }
    }
    (void)nSpecial; (void)flags; (void)codeLimit;
    return YES;
}

BOOL TCTrustVerifyDylib(NSString *path, NSError **error) {
    NSData *mach = [NSData dataWithContentsOfFile:path options:0 error:error];
    if (!mach) return NO;
    if (!TCIsFatData(mach)) return TCVerifyThinData(mach, error);
    const uint8_t *b = mach.bytes;
    BOOL is64 = b[3] == 0xbf;
    uint32_t nfat = TCReadBE32(b + 4);
    for (uint32_t i = 0; i < nfat; ++i) {
        const uint8_t *e = b + 8 + (size_t)i * (is64 ? 32 : 20);
        uint32_t cputype = TCReadBE32(e);
        if (cputype != CPU_TYPE_ARM64) continue;
        uint64_t off = is64 ? TCReadBE64(e + 8) : TCReadBE32(e + 8);
        uint64_t sz = is64 ? TCReadBE64(e + 16) : TCReadBE32(e + 12);
        if (off + sz > mach.length) {
            if (error) *error = TCTrustError(40, @"fat slice out of bounds");
            return NO;
        }
        NSData *slice = [mach subdataWithRange:NSMakeRange((NSUInteger)off, (NSUInteger)sz)];
        return TCVerifyThinData(slice, error);
    }
    if (error) *error = TCTrustError(41, @"fat binary has no arm64 slice");
    return NO;
}

static NSDictionary<NSString *, id> *TCInspectThinData(NSData *mach, NSString *path) {
    if (mach.length < sizeof(struct mach_header_64)) return nil;
    const struct mach_header_64 *mh = mach.bytes;
    if (mh->magic != MH_MAGIC_64) return nil;
    BOOL hasSig = NO;
    uint32_t dataoff = 0, datasize = 0;
    uint32_t cdFlags = 0, nCodeSlots = 0;
    size_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        if (off + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > mach.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE) {
            const struct linkedit_data_command *sig = (const struct linkedit_data_command *)lc;
            hasSig = YES; dataoff = sig->dataoff; datasize = sig->datasize;
            if (dataoff + datasize <= mach.length && datasize >= 20) {
                const uint8_t *sb = (const uint8_t *)mach.bytes + dataoff;
                if (TCReadBE32(sb) == 0xfade0cc0 && TCReadBE32(sb + 8) > 0) {
                    uint32_t cdOff = TCReadBE32(sb + 16);
                    if (cdOff + 36 <= datasize && TCReadBE32(sb + cdOff) == 0xfade0c02) {
                        cdFlags = TCReadBE32(sb + cdOff + 12);
                        nCodeSlots = TCReadBE32(sb + cdOff + 28);
                    }
                }
            }
            break;
        }
        off += lc->cmdsize;
    }
    return @{
        @"path": path ?: @"",
        @"fat": @NO,
        @"arm64": @(mh->cputype == CPU_TYPE_ARM64),
        @"arm64e": @((mh->cpusubtype & 0x00ffffff) == 2),
        @"filetype": @(mh->filetype),
        @"signed": @(hasSig && datasize > 0),
        @"signatureOffset": @(dataoff),
        @"signatureSize": @(datasize),
        @"adhoc": @((cdFlags & 0x2) != 0),
        @"codeSlots": @(nCodeSlots),
        @"size": @(mach.length),
    };
}

NSDictionary<NSString *, id> * _Nullable TCTrustInspectDylib(NSString *path) {
    NSData *mach = [NSData dataWithContentsOfFile:path options:0 error:nil];
    if (!mach.length) return nil;
    if (!TCIsFatData(mach)) return TCInspectThinData(mach, path);
    const uint8_t *b = mach.bytes;
    BOOL is64 = b[3] == 0xbf;
    uint32_t nfat = TCReadBE32(b + 4);
    for (uint32_t i = 0; i < nfat; ++i) {
        const uint8_t *e = b + 8 + (size_t)i * (is64 ? 32 : 20);
        uint32_t cputype = TCReadBE32(e);
        if (cputype != CPU_TYPE_ARM64) continue;
        uint64_t off = is64 ? TCReadBE64(e + 8) : TCReadBE32(e + 8);
        uint64_t sz = is64 ? TCReadBE64(e + 16) : TCReadBE32(e + 12);
        if (off + sz > mach.length) break;
        NSData *slice = [mach subdataWithRange:NSMakeRange((NSUInteger)off, (NSUInteger)sz)];
        NSDictionary *inner = TCInspectThinData(slice, path);
        if (inner) {
            NSMutableDictionary *dict = [inner mutableCopy];
            dict[@"fat"] = @YES;
            dict[@"size"] = @(mach.length);
            return dict;
        }
    }
    return @{@"path": path ?: @"", @"fat": @YES, @"arm64": @YES,
             @"signed": @NO, @"size": @(mach.length)};
}
