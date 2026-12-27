#import "TCCompression.h"
#import <string.h>
#import "Compression/xz/xz.h"
#import "Compression/zstd/zstd.h"
#import "Compression/bzip2/bzlib.h"
#import "Compression/lz4/lz4frame.h"
#import "Compression/lz4/lz4.h"
#import "Compression/lzma/LzmaDec.h"

FOUNDATION_EXPORT NSData * _Nullable TCGunzipData(NSData *data, NSError **error);

static NSError *TCCompError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.Compression" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"decompression error"}];
}

BOOL TCDataLooksLikeTar(NSData *data) {
    if (data.length < 512) return NO;
    const uint8_t *b = data.bytes;
    return memcmp(b + 257, "ustar", 5) == 0;
}

static NSData *TCXZDecompress(NSData *data, NSError **error) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        xz_crc32_init();
#ifdef XZ_USE_CRC64
        xz_crc64_init();
#endif
    });
    struct xz_dec *state = xz_dec_init(XZ_DYNALLOC, 64U << 20);
    if (!state) {
        if (error) *error = TCCompError(10, @"xz decoder init failed");
        return nil;
    }
    NSMutableData *output = [NSMutableData data];
    size_t inPos = 0;
    enum xz_ret ret = XZ_OK;
    const size_t inSize = data.length;
    const uint8_t *inBytes = data.bytes;
    uint8_t *out = malloc(1 << 20);
    if (!out) {
        xz_dec_end(state);
        if (error) *error = TCCompError(11, @"xz output allocation failed");
        return nil;
    }
    while (ret == XZ_OK) {
        struct xz_buf buf = {
            .in = inBytes,
            .in_pos = inPos,
            .in_size = inSize,
            .out = out,
            .out_pos = 0,
            .out_size = 1 << 20,
        };
        ret = xz_dec_catrun(state, &buf, 1);
        if (buf.out_pos) [output appendBytes:out length:buf.out_pos];
        inPos = buf.in_pos;
        if (ret == XZ_OK && buf.out_pos == 0 && inPos == inSize) {
            ret = XZ_BUF_ERROR;
            break;
        }
        if (output.length > (256U << 20)) {
            ret = XZ_MEM_ERROR;
            break;
        }
    }
    free(out);
    xz_dec_end(state);
    if (ret != XZ_STREAM_END) {
        if (error) *error = TCCompError(12,
            [NSString stringWithFormat:@"xz decode failed (%d)", (int)ret]);
        return nil;
    }
    return output;
}

static NSData *TCZstdDecompress(NSData *data, NSError **error) {
    unsigned long long frameSize = ZSTD_getFrameContentSize(data.bytes, data.length);
    if (frameSize != ZSTD_CONTENTSIZE_ERROR && frameSize != ZSTD_CONTENTSIZE_UNKNOWN &&
        frameSize <= (256ULL << 20)) {
        NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)frameSize];
        size_t result = ZSTD_decompress(out.mutableBytes, out.length,
                                        data.bytes, data.length);
        if (!ZSTD_isError(result)) {
            out.length = result;
            return out;
        }
    }
    ZSTD_DStream *stream = ZSTD_createDStream();
    if (!stream) {
        if (error) *error = TCCompError(20, @"zstd stream allocation failed");
        return nil;
    }
    ZSTD_initDStream(stream);
    NSMutableData *output = [NSMutableData data];
    ZSTD_inBuffer input = { .src = data.bytes, .size = data.length, .pos = 0 };
    uint8_t *chunk = malloc(1 << 20);
    if (!chunk) {
        ZSTD_freeDStream(stream);
        if (error) *error = TCCompError(21, @"zstd output allocation failed");
        return nil;
    }
    size_t ret = 1;
    while (input.pos < input.size) {
        ZSTD_outBuffer out = { .dst = chunk, .size = 1 << 20, .pos = 0 };
        ret = ZSTD_decompressStream(stream, &out, &input);
        if (ZSTD_isError(ret)) break;
        if (out.pos) [output appendBytes:chunk length:out.pos];
        if (output.length > (256U << 20)) { ret = (size_t)-1; break; }
    }
    free(chunk);
    ZSTD_freeDStream(stream);
    if (ZSTD_isError(ret) || ret != 0) {
        if (error) *error = TCCompError(22, @"zstd decode failed");
        return nil;
    }
    return output;
}

static void *TCLzmaAlloc(const ISzAlloc *p, size_t size) { (void)p; return malloc(size); }
static void TCLzmaFree(const ISzAlloc *p, void *address) { (void)p; free(address); }

static NSData *TCLZMADecompress(NSData *data, NSError **error) {
    if (data.length < 14) {
        if (error) *error = TCCompError(30, @"legacy LZMA header is too short");
        return nil;
    }
    const uint8_t *bytes = data.bytes;
    uint8_t propsByte = bytes[0];
    if (propsByte >= 9 * 5 * 5) {
        // Some .lzma producers omit the 13-byte header and store raw LZMA with
        // the standard lc=3 lp=0 pb=2 dictionary; try the alternative path.
        if (error) *error = TCCompError(31, @"legacy LZMA properties byte is invalid");
        return nil;
    }
    uint32_t dictSize = (uint32_t)bytes[1] | ((uint32_t)bytes[2] << 8) |
                        ((uint32_t)bytes[3] << 16) | ((uint32_t)bytes[4] << 24);
    uint64_t declaredSize = 0;
    for (int i = 0; i < 8; ++i)
        declaredSize |= (uint64_t)bytes[5 + i] << (8 * i);
    BOOL knownSize = declaredSize != UINT64_MAX && declaredSize <= (256ULL << 20);

    ISzAlloc alloc = { TCLzmaAlloc, TCLzmaFree };
    CLzmaDec dec;
    LzmaDec_Construct(&dec);
    const Byte *props = bytes; // props byte + little-endian dictionary size
    SRes res = LzmaDec_Allocate(&dec, props, 5, &alloc);
    if (res != SZ_OK) {
        if (error) *error = TCCompError(32,
            [NSString stringWithFormat:@"legacy LZMA allocation failed (%d)", (int)res]);
        return nil;
    }
    LzmaDec_Init(&dec);
    const uint8_t *src = bytes + 13;
    size_t srcLen = data.length - 13;
    NSMutableData *output = [NSMutableData data];
    if (knownSize) {
        NSMutableData *buf = [NSMutableData dataWithLength:(NSUInteger)declaredSize];
        SizeT destLen = (SizeT)declaredSize;
        SizeT inLen = (SizeT)srcLen;
        ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
        res = LzmaDec_DecodeToBuf(&dec, buf.mutableBytes, &destLen, src, &inLen,
                                  LZMA_FINISH_END, &status);
        if (res == SZ_OK && destLen == declaredSize) {
            buf.length = (NSUInteger)destLen;
        } else {
            LzmaDec_Free(&dec, &alloc);
            if (error) *error = TCCompError(33,
                [NSString stringWithFormat:@"legacy LZMA decode failed (%d, status %d, out %lu/%llu)",
                    (int)res, (int)status, (unsigned long)destLen,
                    (unsigned long long)declaredSize]);
            return nil;
        }
        LzmaDec_Free(&dec, &alloc);
        return buf;
    }
    uint8_t *chunk = malloc(1 << 20);
    if (!chunk) {
        LzmaDec_Free(&dec, &alloc);
        if (error) *error = TCCompError(34, @"legacy LZMA output allocation failed");
        return nil;
    }
    SizeT inPos = 0;
    BOOL finished = NO;
    while (output.length < (256U << 20)) {
        SizeT destLen = 1 << 20;
        SizeT inLen = srcLen - inPos;
        const Byte *inPtr = src + inPos;
        ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
        res = LzmaDec_DecodeToBuf(&dec, chunk, &destLen, inPtr, &inLen,
                                  LZMA_FINISH_ANY, &status);
        inPos += inLen;
        if (destLen) [output appendBytes:chunk length:destLen];
        if (res != SZ_OK) break;
        if (status == LZMA_STATUS_FINISHED_WITH_MARK) { finished = YES; break; }
        if (inLen == 0 && destLen == 0) break;
        if (inPos >= srcLen && destLen == 0) {
            finished = (status == LZMA_STATUS_FINISHED_WITH_MARK ||
                        status == LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK);
            break;
        }
    }
    free(chunk);
    LzmaDec_Free(&dec, &alloc);
    if (res != SZ_OK || !finished || !output.length) {
        if (error) *error = TCCompError(35,
            [NSString stringWithFormat:@"legacy LZMA decode failed (%d)", (int)res]);
        return nil;
    }
    return output;
}

NSString *TCArchiveCompressionName(NSData *data) {
    if (!data.length) return @"empty";
    const uint8_t *b = data.bytes;
    if (data.length >= 2 && b[0] == 0x1f && b[1] == 0x8b) return @"gzip";
    if (data.length >= 6 && b[0] == 0xfd && b[1] == 0x37 &&
        b[2] == 0x7a && b[3] == 0x58 && b[4] == 0x5a && b[5] == 0x00) return @"xz";
    if (data.length >= 4 && b[0] == 0x28 && b[1] == 0xb5 &&
        b[2] == 0x2f && b[3] == 0xfd) return @"zstd";
    if (data.length >= 3 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h') return @"bzip2";
    if (data.length >= 4 && b[0] == 0x04 && b[1] == 0x22 &&
        b[2] == 0x4d && b[3] == 0x18) return @"lz4";
    if (data.length >= 3 && b[0] == 0x5d && b[1] == 0x00 && b[2] == 0x00) return @"lzma";
    if (TCDataLooksLikeTar(data)) return @"tar";
    return @"unknown";
}

BOOL TCDataIsSupportedArchive(NSData *data) {
    NSString *name = TCArchiveCompressionName(data);
    return !([name isEqualToString:@"empty"] || [name isEqualToString:@"unknown"]);
}

static NSData *TCBzip2Decompress(NSData *data, NSError **error) {
    unsigned int capacity = 1U << 20;
    while (capacity <= (256U << 20)) {
        char *out = malloc(capacity);
        if (!out) break;
        unsigned int destLen = capacity;
        int rc = BZ2_bzBuffToBuffDecompress(out, &destLen,
            (char *)data.bytes, (unsigned int)data.length, 0, 0);
        if (rc == BZ_OK) {
            NSData *result = [NSData dataWithBytes:out length:destLen];
            free(out);
            return result;
        }
        free(out);
        if (rc != BZ_OUTBUFF_FULL) {
            if (error) *error = TCCompError(50,
                [NSString stringWithFormat:@"bzip2 decode failed (%d)", rc]);
            return nil;
        }
        capacity *= 2;
    }
    if (error) *error = TCCompError(51, @"bzip2 output too large");
    return nil;
}

static NSData *TCLZ4Decompress(NSData *data, NSError **error) {
    LZ4F_dctx *dctx = NULL;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION)) || !dctx) {
        if (error) *error = TCCompError(60, @"lz4 context init failed");
        return nil;
    }
    NSMutableData *output = [NSMutableData data];
    const uint8_t *src = data.bytes;
    size_t srcSize = data.length, srcPos = 0;
    uint8_t *chunk = malloc(1 << 20);
    if (!chunk) {
        LZ4F_freeDecompressionContext(dctx);
        if (error) *error = TCCompError(61, @"lz4 output allocation failed");
        return nil;
    }
    size_t ret = 1;
    while (srcPos < srcSize) {
        size_t dstSize = 1 << 20;
        size_t srcStep = srcSize - srcPos;
        ret = LZ4F_decompress(dctx, chunk, &dstSize, src + srcPos, &srcStep, NULL);
        if (LZ4F_isError(ret)) break;
        if (dstSize) [output appendBytes:chunk length:dstSize];
        size_t beforePos = srcPos;
        srcPos += srcStep;
        if (output.length > (256U << 20)) { ret = (size_t)-1; break; }
        if (srcStep == 0 && dstSize == 0) {
            ret = (size_t)-1;
            break;
        }
        if (ret == 0 && srcPos < srcSize) {
            // concatenated frames
            LZ4F_resetDecompressionContext(dctx);
        }
        if (srcPos == beforePos && dstSize == 0) break;
    }
    free(chunk);
    LZ4F_freeDecompressionContext(dctx);
    if (LZ4F_isError(ret) || ret != 0) {
        if (error) *error = TCCompError(62,
            [NSString stringWithFormat:@"lz4 decode failed: %s",
                LZ4F_isError(ret) ? LZ4F_getErrorName(ret) : "truncated"]);
        return nil;
    }
    return output;
}

NSData *TCDecompressArchivePayload(NSData *data, NSError **error) {
    if (!data.length) {
        if (error) *error = TCCompError(1, @"empty archive payload");
        return nil;
    }
    const uint8_t *b = data.bytes;
    if (data.length >= 2 && b[0] == 0x1f && b[1] == 0x8b)
        return TCGunzipData(data, error);
    if (data.length >= 6 && b[0] == 0xfd && b[1] == 0x37 &&
        b[2] == 0x7a && b[3] == 0x58 && b[4] == 0x5a && b[5] == 0x00)
        return TCXZDecompress(data, error);
    if (data.length >= 4 && b[0] == 0x28 && b[1] == 0xb5 &&
        b[2] == 0x2f && b[3] == 0xfd)
        return TCZstdDecompress(data, error);
    if (TCDataLooksLikeTar(data)) return data;
    if (data.length >= 14 && b[0] < 9 * 5 * 5) {
        uint32_t dictSize = (uint32_t)b[1] | ((uint32_t)b[2] << 8) |
                            ((uint32_t)b[3] << 16) | ((uint32_t)b[4] << 24);
        if (dictSize >= 4096 && dictSize <= (256U << 20))
            return TCLZMADecompress(data, error);
    }
    if (data.length >= 3 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h')
        return TCBzip2Decompress(data, error);
    if (data.length >= 4 && b[0] == 0x04 && b[1] == 0x22 &&
        b[2] == 0x4d && b[3] == 0x18)
        return TCLZ4Decompress(data, error);
    if (error) *error = TCCompError(41, @"unrecognized archive compression");
    return nil;
}
