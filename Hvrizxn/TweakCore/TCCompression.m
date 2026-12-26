#import "TCCompression.h"
#import <compression.h>
#import <string.h>
#import "Compression/xz/xz.h"
#import "Compression/zstd/zstd.h"
#import "Compression/bzip2/bzlib.h"
#import "Compression/lz4/lz4frame.h"
#import "Compression/lz4/lz4.h"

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
    dispatch_once(&once, ^{ xz_crc32_init(); });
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
        ret = xz_dec_run(state, &buf);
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

static NSData *TCLZMADecompress(NSData *data, NSError **error) {
    size_t capacity = 4U << 20;
    while (capacity <= (256U << 20)) {
        uint8_t *out = malloc(capacity);
        if (!out) break;
        size_t result = compression_decode_buffer(out, capacity,
            data.bytes, data.length, NULL, COMPRESSION_LZMA);
        if (result > 0 && result <= capacity) {
            NSData *resultData = [NSData dataWithBytes:out length:result];
            free(out);
            return resultData;
        }
        free(out);
        capacity *= 2;
    }
    if (error) *error = TCCompError(30, @"legacy LZMA decode failed");
    return nil;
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
        srcPos += srcStep;
        if (output.length > (256U << 20)) { ret = (size_t)-1; break; }
        if (ret == 0 && srcPos < srcSize) {
            // concatenated frames
            LZ4F_resetDecompressionContext(dctx);
        }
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
    if (data.length >= 3 && b[0] == 0x5d && b[1] == 0x00 && b[2] == 0x00)
        return TCLZMADecompress(data, error);
    if (data.length >= 3 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h')
        return TCBzip2Decompress(data, error);
    if (data.length >= 4 && b[0] == 0x04 && b[1] == 0x22 &&
        b[2] == 0x4d && b[3] == 0x18)
        return TCLZ4Decompress(data, error);
    if (error) *error = TCCompError(41, @"unrecognized archive compression");
    return nil;
}
