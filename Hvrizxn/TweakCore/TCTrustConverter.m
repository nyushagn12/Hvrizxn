#import "TCTrustConverter.h"
#import <mach-o/loader.h>
#import <mach-o/fat.h>
#import <sys/stat.h>
#import <string.h>

static NSError *TCTrustError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.TrustConverter" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"trust conversion failed"}];
}

static uint32_t TCSwap32(uint32_t v) { return OSSwapBigToHostInt32(v); }
static void TCWriteBE32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static void TCWriteBE64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (56 - i * 8));
}

static void TCSHA256(const uint8_t *data, size_t len, uint8_t out[32]);

// Small self-contained SHA-256 implementation so the converter also works on
// platforms where CommonCrypto is unavailable.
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

BOOL TCTrustConvertDylib(NSString *path, NSError **error) {
    NSMutableData *mach = [NSMutableData dataWithContentsOfFile:path options:0 error:error];
    if (!mach) return NO;
    if (mach.length < sizeof(struct mach_header_64)) {
        if (error) *error = TCTrustError(1, @"file is too small to be a Mach-O dylib");
        return NO;
    }
    const struct mach_header_64 *mh = mach.bytes;
    if (mh->magic == FAT_MAGIC || mh->magic == FAT_CIGAM ||
        mh->magic == FAT_MAGIC_64 || mh->magic == FAT_CIGAM_64) {
        if (error) *error = TCTrustError(2,
            @"fat/universal binary: extract the arm64e slice first");
        return NO;
    }
    if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) {
        if (error) *error = TCTrustError(3,
            @"not a 64-bit arm64/arm64e Mach-O dylib");
        return NO;
    }
    if (mh->filetype != MH_DYLIB && mh->filetype != MH_BUNDLE &&
        mh->filetype != MH_EXECUTE) {
        if (error) *error = TCTrustError(4,
            @"unsupported Mach-O file type (expected dylib/bundle)");
        return NO;
    }
    uint32_t ncmds = mh->ncmds;
    uint32_t sizeofcmds = mh->sizeofcmds;
    if (sizeof(struct mach_header_64) + sizeofcmds > mach.length) {
        if (error) *error = TCTrustError(5, @"truncated load commands");
        return NO;
    }
    uint64_t firstSectionOffset = UINT64_MAX;
    struct linkedit_data_command *codeSig = NULL;
    struct segment_command_64 *linkedit = NULL;
    size_t offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (offset + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + offset);
        if (lc->cmdsize < sizeof(struct load_command) ||
            offset + lc->cmdsize > mach.length) {
            if (error) *error = TCTrustError(6, @"corrupt load command");
            return NO;
        }
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg =
                (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0)
                linkedit = (struct segment_command_64 *)lc;
            const struct section_64 *sects = (const struct section_64 *)(lc + 1);
            for (uint32_t s = 0; s < seg->nsects; ++s) {
                if (sects[s].offset > 0 && sects[s].offset < firstSectionOffset)
                    firstSectionOffset = sects[s].offset;
            }
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            codeSig = (struct linkedit_data_command *)lc;
        }
        offset += lc->cmdsize;
    }
    if (firstSectionOffset == UINT64_MAX) firstSectionOffset = mach.length;

    // If there is no LC_CODE_SIGNATURE, add one into the header padding.
    if (!codeSig) {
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
        newLc.dataoff = 0;
        newLc.datasize = 0;
        [mach replaceBytesInRange:NSMakeRange(lcEnd, needed) withBytes:&newLc];
        struct mach_header_64 *h = mach.mutableBytes;
        h->ncmds = ncmds + 1;
        h->sizeofcmds = sizeofcmds + (uint32_t)needed;
        codeSig = NULL;
        // Locate the command we just wrote.
        codeSig = (struct linkedit_data_command *)((uint8_t *)mach.mutableBytes + lcEnd);
    }

    // Signature will live at the old signature offset when present, otherwise
    // after the current file contents rounded to a 16-byte boundary.
    uint64_t dataoff = codeSig->dataoff ? codeSig->dataoff : TCPageAlign(mach.length, 16);
    if (dataoff > mach.length) {
        if (error) *error = TCTrustError(8, @"invalid existing code signature offset");
        return NO;
    }
    [mach setLength:(NSUInteger)dataoff];
    uint64_t codeLimit = dataoff;

    // Re-fetch the code signature and __LINKEDIT pointers after resizing.
    struct linkedit_data_command *sigCmd = NULL;
    linkedit = NULL;
    size_t scan = sizeof(struct mach_header_64);
    const struct mach_header_64 *scanHdr = mach.bytes;
    for (uint32_t i = 0; i < scanHdr->ncmds; ++i) {
        if (scan + sizeof(struct load_command) > mach.length) break;
        struct load_command *lc = (struct load_command *)((uint8_t *)mach.mutableBytes + scan);
        if (lc->cmdsize < sizeof(struct load_command) || scan + lc->cmdsize > mach.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE)
            sigCmd = (struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) linkedit = seg;
        }
        scan += lc->cmdsize;
    }
    if (!sigCmd) {
        if (error) *error = TCTrustError(9, @"LC_CODE_SIGNATURE vanished");
        return NO;
    }
    // Build identifier from the dylib filename.
    NSString *identifier = path.lastPathComponent ?: @"tweakcore.dylib";
    if (!identifier.length) identifier = @"tweakcore.dylib";
    NSData *identData = [identifier dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t identOffset = 0x58;
    uint32_t hashOffset = (uint32_t)((identOffset + identData.length + 1 + 3) & ~3u);
    uint32_t pageSize = 4096;
    uint32_t nCodeSlots = (uint32_t)((codeLimit + pageSize - 1) / pageSize);
    if (nCodeSlots == 0) nCodeSlots = 1;
    uint32_t cdLength = hashOffset + nCodeSlots * 32;
    uint32_t superLength = 12 + 8 + cdLength; // superblob + one blob index
    NSMutableData *sig = [NSMutableData dataWithLength:superLength];
    uint8_t *s = sig.mutableBytes;
    // CS_SuperBlob
    TCWriteBE32(s + 0, 0xfade0cc0);
    TCWriteBE32(s + 4, superLength);
    TCWriteBE32(s + 8, 1);
    TCWriteBE32(s + 12, 0); // CSSLOT_CODEDIRECTORY
    TCWriteBE32(s + 16, 20); // offset to CodeDirectory
    uint8_t *cd = s + 20;
    TCWriteBE32(cd + 0, 0xfade0c02);
    TCWriteBE32(cd + 4, cdLength);
    TCWriteBE32(cd + 8, 0x20400);
    TCWriteBE32(cd + 12, 0x2 /* CS_ADHOC */);
    TCWriteBE32(cd + 16, hashOffset);
    TCWriteBE32(cd + 20, identOffset);
    TCWriteBE32(cd + 24, 0);
    TCWriteBE32(cd + 28, nCodeSlots);
    TCWriteBE32(cd + 32, (uint32_t)codeLimit);
    cd[36] = 32; // hashSize
    cd[37] = 2;  // hashType = SHA-256
    cd[38] = 0;  // platform
    cd[39] = 12; // pageSize = 2^12
    TCWriteBE32(cd + 40, 0); // spare2
    TCWriteBE32(cd + 44, 0); // scatterOffset
    TCWriteBE32(cd + 48, 0); // teamOffset
    TCWriteBE32(cd + 52, 0); // spare3
    TCWriteBE64(cd + 56, 0); // codeLimit64
    TCWriteBE64(cd + 64, 0); // execSegBase
    TCWriteBE64(cd + 72, 0); // execSegLimit
    TCWriteBE64(cd + 80, 0); // execSegFlags
    memcpy(cd + identOffset, identData.bytes, identData.length);
    cd[identOffset + identData.length] = 0;
    for (uint32_t i = 0; i < nCodeSlots; ++i) {
        uint64_t pageOff = (uint64_t)i * pageSize;
        size_t pageLen = (size_t)MIN((uint64_t)pageSize, codeLimit - pageOff);
        uint8_t digest[32];
        TCSHA256((const uint8_t *)mach.bytes + pageOff, pageLen, digest);
        memcpy(cd + hashOffset + i * 32, digest, 32);
    }

    // Update LC_CODE_SIGNATURE and __LINKEDIT.
    sigCmd->dataoff = (uint32_t)dataoff;
    sigCmd->datasize = (uint32_t)sig.length;
    [mach appendData:sig];
    if (linkedit) {
        linkedit->filesize = (uint64_t)mach.length - linkedit->fileoff;
        linkedit->vmsize = TCPageAlign(linkedit->filesize, 0x4000);
    }
    if (![mach writeToFile:path options:NSDataWritingAtomic error:error]) return NO;
    return YES;
}

NSDictionary<NSString *, id> * _Nullable TCTrustInspectDylib(NSString *path) {
    NSData *mach = [NSData dataWithContentsOfFile:path];
    if (mach.length < sizeof(struct mach_header_64)) return nil;
    const struct mach_header_64 *mh = mach.bytes;
    if (mh->magic != MH_MAGIC_64) return nil;
    BOOL hasSig = NO;
    uint32_t dataoff = 0, datasize = 0;
    size_t off = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; ++i) {
        if (off + sizeof(struct load_command) > mach.length) break;
        const struct load_command *lc = (const struct load_command *)((const uint8_t *)mach.bytes + off);
        if (lc->cmdsize < sizeof(struct load_command) || off + lc->cmdsize > mach.length) break;
        if (lc->cmd == LC_CODE_SIGNATURE) {
            const struct linkedit_data_command *sig = (const struct linkedit_data_command *)lc;
            hasSig = YES; dataoff = sig->dataoff; datasize = sig->datasize;
            break;
        }
        off += lc->cmdsize;
    }
    return @{
        @"path": path ?: @"",
        @"arm64": @(mh->cputype == CPU_TYPE_ARM64),
        @"filetype": @(mh->filetype),
        @"signed": @(hasSig && datasize > 0),
        @"signatureOffset": @(dataoff),
        @"signatureSize": @(datasize),
        @"size": @(mach.length),
    };
}
