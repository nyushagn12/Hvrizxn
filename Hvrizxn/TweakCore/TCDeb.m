#import "TCDeb.h"
#import "TCFastExec.h"
#import "TCCompression.h"
#import "TCVirtualFS.h"
#import "TCTrustConverter.h"
#import "TCInjector.h"
#import <spawn.h>
#import <sys/stat.h>
#include <pthread.h>
#import <sys/wait.h>
#import <zlib.h>
#import <string.h>
#import <unistd.h>
#import <limits.h>
#import <stdlib.h>

extern char **environ;

@interface TCDebPackage ()
@property (nonatomic, copy) NSDictionary *rawFields;
@end

@implementation TCDebSimulation
@end

@implementation TCDebPackage
@end

static NSError *TCDebError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:@"TweakCore.Deb" code:code
        userInfo:@{NSLocalizedDescriptionKey: message ?: @"deb error"}];
}

NSData *TCGunzipData(NSData *data, NSError **error) {
    if (!data.length) return nil;
    const uint8_t *bytes = data.bytes;
    if (data.length < 18 || bytes[0] != 0x1f || bytes[1] != 0x8b) {
        if (error) *error = TCDebError(30, @"not a gzip stream");
        return nil;
    }
    z_stream stream = {0};
    if (inflateInit2(&stream, 16 + MAX_WBITS) != Z_OK) {
        if (error) *error = TCDebError(31, @"zlib init failed");
        return nil;
    }
    stream.next_in = (Bytef *)bytes;
    stream.avail_in = (uInt)data.length;
    NSMutableData *out = [NSMutableData dataWithCapacity:data.length * 4];
    uint8_t chunk[32768];
    int status = Z_OK;
    do {
        stream.next_out = chunk;
        stream.avail_out = sizeof(chunk);
        status = inflate(&stream, Z_NO_FLUSH);
        if (status != Z_OK && status != Z_STREAM_END) break;
        size_t produced = sizeof(chunk) - stream.avail_out;
        if (produced) [out appendBytes:chunk length:produced];
        if (out.length > (256U << 20)) { status = Z_MEM_ERROR; break; }
    } while (status != Z_STREAM_END && stream.avail_in > 0);
    inflateEnd(&stream);
    if (status != Z_STREAM_END) {
        if (error) *error = TCDebError(32, @"gzip decompression failed");
        return nil;
    }
    return out;
}

static NSArray<NSString *> *TCControlLines(NSData *data) {
    NSString *text = [[NSString alloc] initWithData:data
                                            encoding:NSUTF8StringEncoding];
    if (!text) text = [[NSString alloc] initWithData:data
                                             encoding:NSISOLatin1StringEncoding];
    return text ? [text componentsSeparatedByCharactersInSet:
        NSCharacterSet.newlineCharacterSet] : @[];
}

static NSDictionary<NSString *, NSString *> *TCParseControl(NSData *data) {
    NSMutableDictionary<NSString *, NSString *> *fields = [NSMutableDictionary dictionary];
    NSString *currentKey = nil;
    for (NSString *raw in TCControlLines(data)) {
        if (raw.length == 0) continue;
        if ([raw hasPrefix:@" "] || [raw hasPrefix:@"\t"]) {
            if (currentKey) {
                NSString *existing = fields[currentKey] ?: @"";
                NSString *joiner = existing.length ? @"\n" : @"";
                fields[currentKey] = [existing stringByAppendingFormat:@"%@%@",
                    joiner, [raw stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceCharacterSet]];
            }
            continue;
        }
        NSRange colon = [raw rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        currentKey = [raw substringToIndex:colon.location];
        NSString *value = [[raw substringFromIndex:colon.location + 1]
            stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceCharacterSet];
        fields[currentKey] = value;
    }
    return fields;
}

static NSString *TCResolveRepoURL(NSString *repoURL, NSString *path) {
    if (!path.length) return @"";
    if ([path hasPrefix:@"http://"] || [path hasPrefix:@"https://"]) return path;
    if (!repoURL.length) return path;
    if ([path hasPrefix:@"/"]) {
        NSURL *base = [NSURL URLWithString:repoURL];
        if (base.scheme && base.host) {
            NSURLComponents *components = [NSURLComponents componentsWithURL:base
                                                      resolvingAgainstBaseURL:NO];
            components.path = path;
            return components.URL.absoluteString ?: path;
        }
        return path;
    }
    if (![repoURL hasSuffix:@"/"]) repoURL = [repoURL stringByAppendingString:@"/"];
    return [repoURL stringByAppendingString:path];
}

static TCDebPackage *TCPackageFromFields(NSDictionary<NSString *, NSString *> *fields,
                                          NSString *repoURL, NSString *repoName) {
    TCDebPackage *p = [TCDebPackage new];
    p.rawFields = fields;
    p.controlFields = fields;
    p.packageID = fields[@"Package"] ?: @"";
    p.name = fields[@"Name"].length ? fields[@"Name"] : p.packageID;
    p.version = fields[@"Version"] ?: @"";
    p.packageDescription = fields[@"Description"] ?: @"";
    p.architecture = fields[@"Architecture"] ?: @"";
    p.section = fields[@"Section"].length ? fields[@"Section"] : @"Tweaks";
    p.depiction = fields[@"Depiction"] ?: @"";
    p.homepage = fields[@"Homepage"] ?: @"";
    p.maintainer = fields[@"Maintainer"] ?: @"";
    p.depends = fields[@"Depends"] ?: @"";
    p.provides = fields[@"Provides"] ?: @"";
    p.conflicts = fields[@"Conflicts"] ?: @"";
    p.replaces = fields[@"Replaces"] ?: @"";
    p.author = fields[@"Author"] ?: @"";
    p.filename = fields[@"Filename"] ?: @"";
    p.repoURL = repoURL ?: @"";
    p.repoName = repoName ?: @"";
    p.nativeTweakCore = [fields[@"X-TweakCore-Native"] isEqualToString:@"true"] ||
        [fields[@"X-TweakCore-Native"] isEqualToString:@"yes"] ||
        [fields[@"Architecture"] isEqualToString:@"tweakcore-arm64"] ||
        [fields[@"Architecture"] isEqualToString:@"iphoneos-arm64e-native"];
    p.iconSymbol = fields[@"X-TweakCore-Icon"] ?: @"";
    NSString *icon = fields[@"Icon"] ?: @"";
    p.iconURL = TCResolveRepoURL(repoURL, icon);
    return p;
}

NSArray<TCDebPackage *> *TCParsePackagesIndex(NSData *data, NSString *repoURL,
                                               NSString *repoName) {
    NSMutableArray<TCDebPackage *> *packages = [NSMutableArray array];
    NSData *plain = data;
    if (data.length >= 2 && ((const uint8_t *)data.bytes)[0] == 0x1f &&
        ((const uint8_t *)data.bytes)[1] == 0x8b) {
        plain = TCGunzipData(data, nil);
    }
    if (!plain) return packages;
    NSString *text = [[NSString alloc] initWithData:plain
                                            encoding:NSUTF8StringEncoding];
    if (!text) return packages;
    NSMutableDictionary<NSString *, NSString *> *current = [NSMutableDictionary dictionary];
    NSString *lastKey = nil;
    for (NSString *raw in [text componentsSeparatedByCharactersInSet:
            NSCharacterSet.newlineCharacterSet]) {
        if (raw.length == 0) {
            if (current[@"Package"].length) {
                [packages addObject:TCPackageFromFields(current, repoURL, repoName)];
            }
            current = [NSMutableDictionary dictionary];
            lastKey = nil;
            continue;
        }
        if ([raw hasPrefix:@" "] || [raw hasPrefix:@"\t"]) {
            if (lastKey) {
                NSString *existing = current[lastKey] ?: @"";
                current[lastKey] = [existing stringByAppendingFormat:@"\n%@",
                    [raw stringByTrimmingCharactersInSet:
                        NSCharacterSet.whitespaceCharacterSet]];
            }
            continue;
        }
        NSRange colon = [raw rangeOfString:@":"];
        if (colon.location == NSNotFound) continue;
        lastKey = [raw substringToIndex:colon.location];
        current[lastKey] = [[raw substringFromIndex:colon.location + 1]
            stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceCharacterSet];
    }
    if (current[@"Package"].length)
        [packages addObject:TCPackageFromFields(current, repoURL, repoName)];
    return packages;
}

static NSString *TCNormalizeRelativePath(NSString *path) {
    NSString *clean = path;
    while ([clean hasPrefix:@"./"]) clean = [clean substringFromIndex:2];
    while ([clean hasPrefix:@"/"]) clean = [clean substringFromIndex:1];
    clean = [clean stringByReplacingOccurrencesOfString:@"//" withString:@"/"];
    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    for (NSString *part in [clean componentsSeparatedByString:@"/"]) {
        if (!part.length || [part isEqualToString:@"."]) continue;
        if ([part isEqualToString:@".."]) {
            if (parts.count == 0) return nil;
            [parts removeLastObject];
            continue;
        }
        [parts addObject:part];
    }
    return [parts componentsJoinedByString:@"/"];
}

static NSString *TCRelativePathFromDirectory(NSString *fromDir, NSString *toPath) {
    NSArray<NSString *> *from = [fromDir pathComponents];
    NSArray<NSString *> *to = [toPath pathComponents];
    NSUInteger common = 0;
    while (common < from.count && common < to.count &&
           [from[common] isEqualToString:to[common]]) common++;
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSUInteger i = common; i < from.count; ++i) {
        if ([from[i] length]) [out addObject:@".."];
    }
    for (NSUInteger i = common; i < to.count; ++i) {
        if ([to[i] length]) [out addObject:to[i]];
    }
    return [out componentsJoinedByString:@"/"] ?: @"";
}

static NSArray<NSString *> *TCParseDependencyNames(NSString *field) {
    if (!field.length) return @[];
    NSMutableArray<NSString *> *names = [NSMutableArray array];
    for (NSString *raw in [field componentsSeparatedByString:@","]) {
        NSString *piece = [raw stringByTrimmingCharactersInSet:
            NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!piece.length) continue;
        // Alternatives: take the first alternative for availability reporting.
        NSArray *alts = [piece componentsSeparatedByString:@"|"];
        for (NSString *alt in alts) {
            NSString *clean = [alt stringByTrimmingCharactersInSet:
                NSCharacterSet.whitespaceCharacterSet];
            NSRange paren = [clean rangeOfString:@"("];
            if (paren.location != NSNotFound)
                clean = [[clean substringToIndex:paren.location]
                    stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            NSRange colon = [clean rangeOfString:@":"];
            if (colon.location != NSNotFound)
                clean = [clean substringToIndex:colon.location];
            if (clean.length) [names addObject:clean];
            break;
        }
    }
    return names;
}

@implementation TCDeb {
    NSString *_lastSimpleError;
}

+ (instancetype)shared {
    static TCDeb *deb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ deb = [TCDeb new]; });
    return deb;
}

- (NSDictionary<NSString *, NSData *> *)arMembers:(NSData *)data error:(NSError **)error {
    const uint8_t *bytes = data.bytes;
    NSUInteger magicOffset = NSNotFound;
    if (data.length >= 8) {
        for (NSUInteger i = 0; i + 8 <= MIN(data.length, (NSUInteger)4096); ++i) {
            if (memcmp(bytes + i, "!<arch>\n", 8) == 0) { magicOffset = i; break; }
        }
    }
    if (magicOffset == NSNotFound) {
        // Some downloaders wrap a deb in a gzip/xz/zstd stream or save an HTML
        // error page. Try real decompression first, then give a useful report.
        NSData *unwrapped = nil;
        if (data.length >= 2) unwrapped = TCDecompressArchivePayload(data, nil);
        if (unwrapped && unwrapped.length >= 8) {
            uint8_t *tmp = (uint8_t *)unwrapped.bytes;
            for (NSUInteger i = 0; i + 8 <= unwrapped.length; ++i) {
                if (memcmp(tmp + i, "!<arch>\n", 8) == 0) {
                    return [self arMembers:unwrapped error:error];
                }
            }
        }
        NSString *preview = [[NSString alloc] initWithBytes:bytes
            length:MIN(data.length, (NSUInteger)24)
            encoding:NSISOLatin1StringEncoding] ?: @"";
        preview = [preview stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
        if (error) *error = TCDebError(1, [NSString stringWithFormat:
            @"not an ar/deb archive (size=%lu, magic=%@)",
            (unsigned long)data.length, preview]));
        return nil;
    }
    NSMutableDictionary<NSString *, NSData *> *members = [NSMutableDictionary dictionary];
    NSUInteger offset = magicOffset + 8;
    NSString *gnuLongName = nil;
    while (offset + 60 <= data.length) {
        const char *h = (const char *)bytes + offset;
        if (h[58] != '`' || h[59] != '\n') break;
        char nameBuf[17] = {0};
        memcpy(nameBuf, h, 16);
        for (int i = 15; i >= 0 && nameBuf[i] == ' '; --i) nameBuf[i] = 0;
        NSString *name = [NSString stringWithUTF8String:nameBuf] ?: @"";
        if ([name hasSuffix:@"/"]) name = [name substringToIndex:name.length - 1];
        char sizeBuf[11] = {0};
        memcpy(sizeBuf, h + 48, 10);
        long long size = strtoll(sizeBuf, NULL, 10);
        offset += 60;
        if (size < 0 || offset + (NSUInteger)size > data.length) break;
        NSData *member = [data subdataWithRange:NSMakeRange(offset, (NSUInteger)size)];
        if ([name isEqualToString:@"//"]) {
            gnuLongName = [[NSString alloc] initWithData:member
                                                encoding:NSUTF8StringEncoding];
        } else if ([name hasPrefix:@"#1/"]) {
            NSUInteger nameLen = (NSUInteger)strtoul(name.UTF8String + 3, NULL, 10);
            if (nameLen < member.length) {
                NSString *longName = [[NSString alloc] initWithData:
                    [member subdataWithRange:NSMakeRange(0, nameLen)]
                    encoding:NSUTF8StringEncoding] ?: @"";
                longName = [longName stringByTrimmingCharactersInSet:
                    [NSCharacterSet characterSetWithCharactersInString:@"/"]];
                member = [member subdataWithRange:NSMakeRange(nameLen,
                    member.length - nameLen)];
                if (longName.length) members[longName] = member;
            }
        } else if (name.length) {
            if (gnuLongName.length && [name hasPrefix:@"/"]) {
                NSInteger index = atoi(name.UTF8String + 1);
                NSArray<NSString *> *names = [gnuLongName componentsSeparatedByString:@"/\n"];
                if (index >= 0 && (NSUInteger)index < names.count) {
                    NSString *longName = [names[index] stringByTrimmingCharactersInSet:
                        [NSCharacterSet characterSetWithCharactersInString:@"/"]];
                    if (longName.length) members[longName] = member;
                }
            }
            if (!members[name]) members[name] = member;
        }
        offset += (NSUInteger)size;
        if (offset & 1) offset++;
    }
    return members;
}

- (nullable NSData *)decompressArchiveMember:(NSString *)name
                                      member:(NSData *)member
                                       error:(NSError **)error {
    NSData *plain = TCDecompressArchivePayload(member, error);
    if (!plain && error && *error) {
        // Keep the member name in the diagnostic.
        NSInteger code = (*error).code;
        *error = TCDebError(code, [NSString stringWithFormat:
            @"%@: %@", name, (*error).localizedDescription ?: @"decompression failed"]);
    }
    return plain;
}

- (BOOL)extractTar:(NSData *)plain
            native:(BOOL)native
         baseRoot:(NSString *)baseRoot
          fileLog:(NSMutableArray<NSString *> * _Nullable)fileLog
            error:(NSError **)error {
    const uint8_t *bytes = plain.bytes;
    NSUInteger len = plain.length;
    NSUInteger offset = 0;
    NSString *longName = nil;
    NSString *longLink = nil;
    NSDictionary<NSString *, NSString *> *pax = nil;
    NSDictionary<NSString *, NSString *> *globalPax = @{};
    NSFileManager *fm = NSFileManager.defaultManager;
    while (offset + 512 <= len) {
        const uint8_t *h = bytes + offset;
        char name[101] = {0}, prefix[156] = {0}, linkname[101] = {0};
        memcpy(name, h, 100);
        memcpy(linkname, h + 157, 100);
        memcpy(prefix, h + 345, 155);
        char sizeBuf[13] = {0};
        memcpy(sizeBuf, h + 124, 12);
        unsigned long long size = strtoull(sizeBuf, NULL, 8);
        // Base-256 size encoding (used for very large members).
        if (h[124] & 0x80) {
            size = 0;
            for (int i = 1; i < 12; ++i) size = (size << 8) | h[124 + i];
        }
        char modeBuf[9] = {0};
        memcpy(modeBuf, h + 100, 8);
        mode_t mode = (mode_t)strtoul(modeBuf, NULL, 8);
        char type = h[156];
        const char *zero = "\0\0\0\0\0\0\0\0";
        if (name[0] == 0 && memcmp(h, zero, 8) == 0) break;
        // Validate the tar header checksum unless it is the old all-zero form.
        char checksumBuf[9] = {0};
        memcpy(checksumBuf, h + 148, 8);
        long claimed = strtol(checksumBuf, NULL, 8);
        unsigned long sum = 0;
        BOOL allZero = YES;
        for (int i = 0; i < 512; ++i) {
            unsigned char c = (i >= 148 && i < 156) ? ' ' : h[i];
            sum += c;
            if (i != 148 && h[i] != 0) allZero = NO;
        }
        if (!allZero && claimed > 0 && (unsigned long)claimed != sum) {
            if (error) *error = TCDebError(56,
                [NSString stringWithFormat:@"corrupt tar header at %lu", (unsigned long)offset]);
            return NO;
        }
        offset += 512;
        if (offset + size > len) {
            if (error) *error = TCDebError(50, @"truncated tar member");
            return NO;
        }
        NSData *payload = size ? [plain subdataWithRange:NSMakeRange(offset, (NSUInteger)size)]
                               : NSData.data;
        offset += (NSUInteger)((size + 511ULL) & ~511ULL);

        NSString *path = [NSString stringWithUTF8String:name] ?: @"";
        if (prefix[0]) path = [NSString stringWithFormat:@"%s/%s", prefix, name];
        if (type == 'L') {
            longName = [[NSString alloc] initWithData:payload
                                             encoding:NSUTF8StringEncoding];
            longName = [longName stringByTrimmingCharactersInSet:
                [NSCharacterSet characterSetWithCharactersInString:@"\0"]];
            continue;
        }
        if (type == 'K') {
            longLink = [[NSString alloc] initWithData:payload
                                             encoding:NSUTF8StringEncoding];
            longLink = [longLink stringByTrimmingCharactersInSet:
                [NSCharacterSet characterSetWithCharactersInString:@"\0"]];
            continue;
        }
        if (type == 'x' || type == 'g') {
            NSString *paxText = [[NSString alloc] initWithData:payload
                                                       encoding:NSUTF8StringEncoding];
            NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
            for (NSString *field in [paxText componentsSeparatedByString:@"\n"]) {
                NSRange sp = [field rangeOfString:@" "];
                if (sp.location == NSNotFound) continue;
                NSString *rest = [field substringFromIndex:sp.location + 1];
                NSRange eq = [rest rangeOfString:@"="];
                if (eq.location == NSNotFound) continue;
                out[[field substringToIndex:sp.location]] =
                    [rest substringFromIndex:eq.location + 1];
            }
            if (type == 'g') {
                NSMutableDictionary *merged = [globalPax mutableCopy];
                [merged addEntriesFromDictionary:out];
                globalPax = merged;
            } else {
                NSMutableDictionary *merged = [globalPax mutableCopy];
                [merged addEntriesFromDictionary:out];
                pax = merged;
            }
            continue;
        }
        NSDictionary *effectivePax = pax ?: globalPax;
        if (longName.length) { path = longName; longName = nil; }
        if (longLink.length) { strlcpy(linkname, longLink.UTF8String, sizeof(linkname)); longLink = nil; }
        id paxPathObj = effectivePax[@"path"];
        if ([paxPathObj isKindOfClass:NSString.class] && [(NSString *)paxPathObj length])
            path = (NSString *)paxPathObj;
        id paxLinkObj = effectivePax[@"linkpath"];
        if ([paxLinkObj isKindOfClass:NSString.class] &&
            [(NSString *)paxLinkObj length] && linkname[0] == 0)
            strlcpy(linkname, [(NSString *)paxLinkObj UTF8String], sizeof(linkname));
        pax = nil;

        NSString *normalized = TCNormalizeRelativePath(path);
        if (!normalized.length) continue;
        NSString *dest = [TCVirtualFS.shared resolvePackagePayloadPath:normalized
                                                                 native:native
                                                               baseRoot:baseRoot];
        if (!dest) {
            if (error) *error = TCDebError(51,
                [NSString stringWithFormat:@"unsafe path in payload: %@", path]);
            return NO;
        }
        NSString *parent = [dest stringByDeletingLastPathComponent];
        if (![fm createDirectoryAtPath:parent withIntermediateDirectories:YES
                            attributes:nil error:error]) return NO;
        if (type == '5') {
            if (![fm createDirectoryAtPath:dest withIntermediateDirectories:YES
                                 attributes:nil error:error]) return NO;
            chmod(dest.fileSystemRepresentation, mode ? (mode & 07777) : 0755);
            continue;
        }
        if (type == '3' || type == '4' || type == '6') continue; // devices/FIFO
        [fm removeItemAtPath:dest error:nil];
        if (type == '2') {
            NSString *target = [NSString stringWithUTF8String:linkname] ?: @"";
            NSString *destDir = [dest stringByDeletingLastPathComponent];
            if ([target hasPrefix:@"/"]) {
                BOOL mapIntoRootfs = [target hasPrefix:@"/var/jb"] ||
                    [target hasPrefix:@"/var/mobile/TweakCore"] ||
                    [target hasPrefix:@"/usr/"] || [target hasPrefix:@"/Library/"] ||
                    [target hasPrefix:@"/Applications/"] || [target hasPrefix:@"/bin/"] ||
                    [target hasPrefix:@"/sbin/"] || [target hasPrefix:@"/etc/"];
                if (mapIntoRootfs) {
                    NSString *virtualTarget = [TCVirtualFS.shared resolvePackagePayloadPath:
                        [target substringFromIndex:1] native:native baseRoot:baseRoot];
                    target = TCRelativePathFromDirectory(destDir, virtualTarget);
                } else {
                    target = target; // real system path
                }
            } else {
                // Keep relative links relative, but reject anything that escapes
                // the staging fakeroot.
                NSString *combined = [destDir stringByAppendingPathComponent:target]
                    .stringByStandardizingPath;
                if (![combined isEqualToString:baseRoot] &&
                    ![combined hasPrefix:[baseRoot stringByAppendingString:@"/"]]) {
                    if (error) *error = TCDebError(57,
                        [NSString stringWithFormat:@"symlink escapes fakeroot: %@ -> %@",
                            normalized, target]);
                    return NO;
                }
            }
            if (![fm createSymbolicLinkAtPath:dest withDestinationPath:target error:error])
                return NO;
        } else if (type == '1') {
            NSString *linkTarget = [NSString stringWithUTF8String:linkname] ?: @"";
            if ([linkTarget hasPrefix:@"/"]) linkTarget = [linkTarget substringFromIndex:1];
            NSString *normLink = TCNormalizeRelativePath(linkTarget);
            NSString *targetPath = normLink ? [TCVirtualFS.shared resolvePackagePayloadPath:normLink
                                                                                 native:native
                                                                               baseRoot:baseRoot]
                                        : nil;
            if (!targetPath || link(targetPath.fileSystemRepresentation,
                                dest.fileSystemRepresentation) != 0) {
                if (error) *error = TCDebError(52,
                    [NSString stringWithFormat:@"hardlink failed: %@ -> %@", dest, linkTarget]);
                return NO;
            }
        } else {
            if (![payload writeToFile:dest atomically:YES]) {
                if (error) *error = TCDebError(53,
                    [NSString stringWithFormat:@"could not write %@", dest]);
                return NO;
            }
            chmod(dest.fileSystemRepresentation, mode ? (mode & 07777) : 0644);
        }
        if (fileLog && ![normalized hasPrefix:@"var/mobile/TweakCore/"])
            [fileLog addObject:normalized];
    }
    return YES;
}

- (nullable NSData *)controlDataFromMembers:(NSDictionary<NSString *, NSData *> *)members
                                       name:(NSString **)nameOut
                                      error:(NSError **)error {
    NSString *key = nil;
    for (NSString *name in members) {
        if ([name hasPrefix:@"control.tar"]) { key = name; break; }
    }
    if (!key) {
        if (error) *error = TCDebError(4, @"control.tar missing");
        return nil;
    }
    NSData *plain = [self decompressArchiveMember:key member:members[key] error:error];
    if (!plain) return nil;
    if (nameOut) *nameOut = key;
    if (!TCDataLooksLikeTar(plain)) {
        if (error) *error = TCDebError(54, @"control archive is not a tar file");
        return nil;
    }
    const uint8_t *b = plain.bytes;
    NSUInteger len = plain.length, off = 0;
    while (off + 512 <= len) {
        const char *h = (const char *)b + off;
        char name[101] = {0}, sizeBuf[13] = {0};
        memcpy(name, h, 100);
        memcpy(sizeBuf, h + 124, 12);
        unsigned long long size = strtoull(sizeBuf, NULL, 8);
        off += 512;
        if (off + size > len) break;
        NSString *n = TCNormalizeRelativePath([NSString stringWithUTF8String:name] ?: @"");
        if ([n isEqualToString:@"control"])
            return [plain subdataWithRange:NSMakeRange(off, (NSUInteger)size)];
        off += (NSUInteger)((size + 511ULL) & ~511ULL);
    }
    if (error) *error = TCDebError(6, @"control file missing from control.tar");
    return nil;
}

- (nullable TCDebPackage *)inspectDebAtPath:(NSString *)path error:(NSError **)error {
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:error];
    if (!data) return nil;
    NSDictionary<NSString *, NSData *> *members = [self arMembers:data error:error];
    if (!members) return nil;
    NSData *control = [self controlDataFromMembers:members name:nil error:error];
    if (!control) return nil;
    TCDebPackage *p = TCPackageFromFields(TCParseControl(control), nil, nil);
    p.localPath = path;
    return p;
}

static NSArray<TCDebPackage *> *gTCInstalledCache;
static double gTCInstalledCacheMtime;
static pthread_mutex_t gTCInstalledCacheLock = PTHREAD_MUTEX_INITIALIZER;

- (void)invalidateInstalledCache {
    pthread_mutex_lock(&gTCInstalledCacheLock);
    gTCInstalledCache = nil;
    gTCInstalledCacheMtime = 0;
    pthread_mutex_unlock(&gTCInstalledCacheLock);
}

- (NSArray<TCDebPackage *> *)installedPackages {
    NSString *installedPath = TCVirtualFS.shared.installedPlistPath;
    struct stat ist = {0};
    double mtime = stat(installedPath.fileSystemRepresentation, &ist) == 0
        ? ist.st_mtimespec.tv_sec + ist.st_mtimespec.tv_nsec / 1e9 : 0;
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCInstalledCacheLock);
        if (gTCInstalledCache && mtime != 0 && mtime == gTCInstalledCacheMtime) {
            NSArray *cached = gTCInstalledCache;
            pthread_mutex_unlock(&gTCInstalledCacheLock);
            [TCFastExecRecordMetric(@"installed.cache.hit", 1)];
            return cached;
        }
        pthread_mutex_unlock(&gTCInstalledCacheLock);
    }
    NSArray *raw = [NSArray arrayWithContentsOfFile:installedPath];
    NSMutableArray<TCDebPackage *> *out = [NSMutableArray array];
    for (NSDictionary *dict in raw) {
        if (![dict isKindOfClass:NSDictionary.class]) continue;
        TCDebPackage *p = [TCDebPackage new];
        p.packageID = dict[@"packageID"] ?: @"";
        p.name = dict[@"name"] ?: p.packageID;
        p.version = dict[@"version"] ?: @"";
        p.packageDescription = dict[@"description"] ?: @"";
        p.architecture = dict[@"architecture"] ?: @"";
        p.section = dict[@"section"] ?: @"Tweaks";
        p.maintainer = dict[@"maintainer"] ?: @"";
        p.homepage = dict[@"homepage"] ?: @"";
        p.nativeTweakCore = [dict[@"native"] boolValue];
        p.provides = dict[@"provides"] ?: @"";
        p.author = dict[@"author"] ?: @"";
        p.depends = dict[@"depends"] ?: @"";
        p.tweakPaths = dict[@"tweakPaths"] ?: @[];
        p.installedFiles = dict[@"files"] ?: @[];
        p.remoteScripts = dict[@"remoteScripts"] ?: @[];
        [out addObject:p];
    }
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCInstalledCacheLock);
        gTCInstalledCache = [out copy];
        gTCInstalledCacheMtime = mtime;
        pthread_mutex_unlock(&gTCInstalledCacheLock);
        [TCFastExecRecordMetric(@"installed.cache.miss", 1)];
    }
    return out;
}

- (NSArray<NSString *> *)missingDependenciesForPackage:(TCDebPackage *)pkg {
    static NSSet<NSString *> *builtinDeps;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        builtinDeps = [NSSet setWithArray:@[
            @"firmware", @"mobilesubstrate", @"substrate", @"libsubstrate",
            @"libhooker", @"preferenceloader", @"rocketbootstrap", @"libsandy",
            @"libc", @"cydia", @"dpkg", @"tweakcore", @"base", @"essential",
            @"cy+cpu.arm64", @"cy+kernel.darwin", @"firmware-sbin",
            @"com.hvrizxn.tweakcore", @"libcolorpicker", @"libcephei",
            @"com.opa334.ccsupport", @"openssh", @"uikittools", @"apt",
            @"libactivator", @"libstatusbar", @"applist", @"libbulletin"
        ]];
    });
    NSMutableSet<NSString *> *available = [NSMutableSet setWithSet:builtinDeps];
    NSArray<TCDebPackage *> *installed = [self installedPackages];
    for (TCDebPackage *p in installed) {
        if (p.packageID.length) [available addObject:p.packageID];
        for (NSString *n in TCParseDependencyNames(p.provides)) [available addObject:n];
    }
    if (pkg.packageID.length) [available addObject:pkg.packageID];
    for (NSString *n in TCParseDependencyNames(pkg.provides)) [available addObject:n];
    NSMutableArray<NSString *> *missing = [NSMutableArray array];
    for (NSString *dep in TCParseDependencyNames(pkg.depends)) {
        if (![available containsObject:dep] &&
            ![available containsObject:[dep lowercaseString]])
            [missing addObject:dep];
    }
    return missing;
}

static NSArray<NSDictionary *> *gTCCachedTweaks;
static double gTCCachedTweaksMtime;
static pthread_mutex_t gTCTweaksCacheLock = PTHREAD_MUTEX_INITIALIZER;

- (void)invalidateTweaksCache {
    pthread_mutex_lock(&gTCTweaksCacheLock);
    gTCCachedTweaks = nil;
    gTCCachedTweaksMtime = 0;
    pthread_mutex_unlock(&gTCTweaksCacheLock);
}

- (NSArray<NSDictionary *> *)registeredTweaks {
    NSString *path = TCVirtualFS.shared.tweakRegistryPath;
    struct stat st = {0};
    double mtime = stat(path.fileSystemRepresentation, &st) == 0
        ? st.st_mtimespec.tv_sec + st.st_mtimespec.tv_nsec / 1e9 : 0;
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCTweaksCacheLock);
        if (gTCCachedTweaks && mtime != 0 && mtime == gTCCachedTweaksMtime) {
            NSArray *cached = gTCCachedTweaks;
            pthread_mutex_unlock(&gTCTweaksCacheLock);
            [TCFastExecRecordMetric(@"tweaks.cache.hit", 1)];
            return cached;
        }
        pthread_mutex_unlock(&gTCTweaksCacheLock);
    }
    NSArray *raw = [NSArray arrayWithContentsOfFile:path];
    NSArray *result = [raw isKindOfClass:NSArray.class] ? raw : @[];
    if (TCFastExecIsEnabled()) {
        pthread_mutex_lock(&gTCTweaksCacheLock);
        gTCCachedTweaks = [result copy];
        gTCCachedTweaksMtime = mtime;
        pthread_mutex_unlock(&gTCTweaksCacheLock);
        [TCFastExecRecordMetric(@"tweaks.cache.miss", 1)];
    }
    return result;
}

- (BOOL)setTweak:(NSString *)path enabled:(BOOL)enabled {
    NSMutableArray *tweaks = [[self registeredTweaks] mutableCopy];
    for (NSUInteger i = 0; i < tweaks.count; ++i) {
        if (![tweaks[i] isKindOfClass:NSMutableDictionary.class])
            tweaks[i] = [tweaks[i] mutableCopy];
        if ([tweaks[i][@"path"] isEqualToString:path])
            tweaks[i][@"enabled"] = @(enabled);
    }
    BOOL wrote = [tweaks writeToFile:TCVirtualFS.shared.tweakRegistryPath atomically:YES];
    if (wrote) [self invalidateTweaksCache];
    return wrote;
}

- (BOOL)mergeStaging:(NSString *)staging intoRoot:(NSString *)root
            backupDir:(NSString *)backup
                 files:(NSMutableArray<NSString *> *)installedFiles
                 error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:staging];
    NSMutableArray<NSString *> *dirs = [NSMutableArray array];
    for (NSString *rel in en) {
        NSString *src = [staging stringByAppendingPathComponent:rel];
        BOOL isDir = NO;
        [fm fileExistsAtPath:src isDirectory:&isDir];
        if (isDir) { [dirs addObject:rel]; continue; }
        NSString *dst = [root stringByAppendingPathComponent:rel];
        if ([fm fileExistsAtPath:dst]) {
            NSString *bak = [backup stringByAppendingPathComponent:rel];
            [fm createDirectoryAtPath:[bak stringByDeletingLastPathComponent]
                withIntermediateDirectories:YES attributes:nil error:nil];
            [fm removeItemAtPath:bak error:nil];
            if (![fm moveItemAtPath:dst toPath:bak error:error]) return NO;
        }
        [fm createDirectoryAtPath:[dst stringByDeletingLastPathComponent]
            withIntermediateDirectories:YES attributes:nil error:nil];
        if (![fm moveItemAtPath:src toPath:dst error:error]) return NO;
        [installedFiles addObject:rel];
    }
    for (NSString *rel in dirs) {
        [fm createDirectoryAtPath:[root stringByAppendingPathComponent:rel]
            withIntermediateDirectories:YES attributes:nil error:nil];
    }
    return YES;
}

- (BOOL)installDebAtPath:(NSString *)path
                logBlock:(void (^ _Nullable)(NSString *line))logBlock
                   error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    [TCVirtualFS.shared prepareDirectories:nil];
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:error];
    if (!data) return NO;
    NSDictionary<NSString *, NSData *> *members = [self arMembers:data error:error];
    if (!members) return NO;
    NSString *controlName = nil;
    NSData *control = [self controlDataFromMembers:members name:&controlName error:error];
    if (!control) return NO;
    TCDebPackage *pkg = TCPackageFromFields(TCParseControl(control), nil, nil);
    if (!pkg.packageID.length) {
        if (error) *error = TCDebError(7, @"deb control has no Package field");
        return NO;
    }
    NSString *dataKey = nil;
    for (NSString *name in members) {
        if ([name hasPrefix:@"data.tar"]) { dataKey = name; break; }
    }
    if (!dataKey) {
        if (error) *error = TCDebError(8, @"data.tar missing");
        return NO;
    }
    if (logBlock) logBlock([NSString stringWithFormat:
        @"Translating %@ %@ (%@)", pkg.name, pkg.version,
        pkg.nativeTweakCore ? @"native TweakCore package" : @"rootless package → /var/jb"]);
    NSData *payload = [self decompressArchiveMember:dataKey member:members[dataKey]
                                              error:error];
    if (!payload) return NO;
    if (!TCDataLooksLikeTar(payload)) {
        if (error) *error = TCDebError(55, @"data archive is not a tar file");
        return NO;
    }

    // Stage the complete payload. Nothing in the live fakeroot is changed
    // until every archive member has been extracted and validated.
    NSString *staging = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Runtime/staging-%@", NSUUID.UUID.UUIDString]];
    NSString *backup = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Runtime/backup-%@", NSUUID.UUID.UUIDString]];
    [fm createDirectoryAtPath:[staging stringByAppendingPathComponent:@"rootfs"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtPath:backup withIntermediateDirectories:YES attributes:nil error:nil];

    NSMutableArray<NSString *> *payloadFiles = [NSMutableArray array];
    BOOL extracted = [self extractTar:payload native:pkg.nativeTweakCore
                              baseRoot:staging fileLog:payloadFiles error:error];
    if (!extracted) {
        [fm removeItemAtPath:staging error:nil];
        [fm removeItemAtPath:backup error:nil];
        return NO;
    }
    (void)payloadFiles;

    // Look for injectable tweak dylibs in the staged tree before merging.
    NSMutableArray<NSString *> *tweakRelPaths = [NSMutableArray array];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:staging];
    for (NSString *rel in en) {
        if (![rel.pathExtension isEqualToString:@"dylib"]) continue;
        if (![rel containsString:@"DynamicLibraries"] &&
            ![rel containsString:@"TweakInject"] &&
            ![rel containsString:@"NativeTweaks"]) continue;
        if ([rel containsString:@"/Shims/"]) continue;
        [tweakRelPaths addObject:rel];
    }

    NSArray<NSDictionary *> *oldInstalled = [NSArray arrayWithContentsOfFile:
        TCVirtualFS.shared.installedPlistPath] ?: @[];
    NSDictionary *oldRecord = nil;
    for (NSDictionary *rec in oldInstalled)
        if ([rec[@"packageID"] isEqualToString:pkg.packageID]) { oldRecord = rec; break; }
    NSMutableArray<NSString *> *installedFiles = [NSMutableArray array];
    if (![self mergeStaging:staging intoRoot:TCVirtualFS.shared.rootPath
                  backupDir:backup files:installedFiles error:error]) {
        // Roll back files that were already moved.
        for (NSString *rel in installedFiles.reverseObjectEnumerator) {
            NSString *dst = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:rel];
            NSString *bak = [backup stringByAppendingPathComponent:rel];
            [fm removeItemAtPath:dst error:nil];
            if ([fm fileExistsAtPath:bak])
                [fm moveItemAtPath:bak toPath:dst error:nil];
        }
        [fm removeItemAtPath:staging error:nil];
        [fm removeItemAtPath:backup error:nil];
        return NO;
    }
    [fm removeItemAtPath:staging error:nil];
    [fm removeItemAtPath:backup error:nil];

    // Ensure substrate/hooker/Sandy/RocketBootstrap compatibility aliases are
    // present before dependency rewriting; then rewrite every Mach-O payload's
    // /var/jb and translated /usr/lib dependencies to @loader_path-relative
    // paths, and finally rebuild its ad-hoc SHA-256 code signature.
    TCEnsureCompatShimAliases();
    for (NSString *rel in installedFiles) {
        NSString *abs = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:rel];
        NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:abs];
        NSData *magic = [fh readDataOfLength:4];
        [fh closeFile];
        if (magic.length < 4) continue;
        const uint8_t *m = magic.bytes;
        BOOL machO = (m[0] == 0xcf && m[1] == 0xfa && m[2] == 0xed && m[3] == 0xfe) ||
                     (m[0] == 0xca && m[1] == 0xfe && m[2] == 0xba &&
                      (m[3] == 0xbe || m[3] == 0xbf));
        if (!machO) continue;
        NSError *rewriteError = nil;
        if (!TCTrustRewriteDependencies(abs, rel, TCVirtualFS.shared.rootPath,
                                        &rewriteError) && logBlock) {
            logBlock([NSString stringWithFormat:@"Dependency rewrite: %@: %@",
                rel, rewriteError.localizedDescription ?: @"failed"]);
        }
        NSError *signError = nil;
        if (!TCTrustConvertDylib(abs, &signError) && logBlock) {
            logBlock([NSString stringWithFormat:@"Trust converter: %@: %@",
                rel, signError.localizedDescription ?: @"ad-hoc signing failed"]);
        }
    }
    // Remove files that belonged to an older version of this package but are
    // no longer present in the new payload.
    NSMutableSet<NSString *> *newFileSet = [NSMutableSet setWithArray:installedFiles];
    for (NSString *oldRel in oldRecord[@"files"] ?: @[]) {
        if (![newFileSet containsObject:oldRel]) {
            NSString *oldAbs = [TCVirtualFS.shared.rootPath
                stringByAppendingPathComponent:oldRel];
            [fm removeItemAtPath:oldAbs error:nil];
        }
    }

    NSString *cacheDir = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:@"Debs"];
    NSString *cached = [cacheDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@_%@.deb", pkg.packageID, pkg.version]];
    [fm removeItemAtPath:cached error:nil];
    [fm copyItemAtPath:path toPath:cached error:nil];

    // Registry entries point at the final live fakeroot paths.
    NSMutableArray<NSDictionary *> *registry = [[self registeredTweaks] mutableCopy]
        ?: [NSMutableArray array];
    [registry filterUsingPredicate:[NSPredicate predicateWithBlock:
        ^BOOL(NSDictionary *e, NSDictionary *bindings) {
            return ![e[@"package"] isEqualToString:pkg.packageID];
        }]];
    NSMutableArray<NSString *> *tweakPaths = [NSMutableArray array];
    for (NSString *rel in tweakRelPaths) {
        NSString *dylibAbs = [TCVirtualFS.shared.rootPath
            stringByAppendingPathComponent:rel];
        [tweakPaths addObject:dylibAbs];
        NSString *plist = [[dylibAbs stringByDeletingPathExtension]
            stringByAppendingPathExtension:@"plist"];
        NSDictionary *filter = nil;
        if ([fm fileExistsAtPath:plist]) {
            NSDictionary *plistDict = [NSDictionary dictionaryWithContentsOfFile:plist];
            if ([plistDict isKindOfClass:NSDictionary.class])
                filter = plistDict[@"Filter"];
        }
        NSDictionary *entry = @{
            @"path": dylibAbs,
            @"package": pkg.packageID,
            @"enabled": @YES,
            @"filter": filter ?: @{},
        };
        BOOL updated = NO;
        for (NSUInteger i = 0; i < registry.count; ++i) {
            if ([registry[i][@"path"] isEqualToString:dylibAbs]) {
                registry[i] = entry; updated = YES; break;
            }
        }
        if (!updated) [registry addObject:entry];
    }
    [registry writeToFile:TCVirtualFS.shared.tweakRegistryPath atomically:YES];
    [self invalidateTweaksCache];

    // Import Cyanide/RemoteCall JavaScript tweaks into TweakCore's RemoteTweaks
    // directory so the runtime can execute translated remote-call payloads.
    NSMutableArray<NSString *> *remoteScriptPaths = [NSMutableArray array];
    NSString *remotePkgDir = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        [NSString stringWithFormat:@"RemoteTweaks/%@", pkg.packageID]];
    [fm removeItemAtPath:remotePkgDir error:nil];
    for (NSString *rel in installedFiles) {
        if (![rel.pathExtension.lowercaseString isEqualToString:@"js"]) continue;
        NSString *src = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:rel];
        NSData *js = [NSData dataWithContentsOfFile:src];
        if (!js.length) continue;
        NSString *text = [[NSString alloc] initWithData:js encoding:NSUTF8StringEncoding] ?: @"";
        if (!([text containsString:@"r_msg"] || [text containsString:@"r_class"] ||
              [text containsString:@"Native.callSymbol"] || [text containsString:@"RemoteCall"] ||
              [text containsString:@"nativeCallBuff"])) continue;
        NSString *dir = remotePkgDir;
        [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *dst = [dir stringByAppendingPathComponent:rel.lastPathComponent];
        [fm removeItemAtPath:dst error:nil];
        if ([fm copyItemAtPath:src toPath:dst error:nil])
            [remoteScriptPaths addObject:dst];
    }
    if (remoteScriptPaths.count) {
        NSString *plistPath = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
            @"Config/remotetweaks.plist"];
        NSMutableArray *remoteRegistry = [[NSArray arrayWithContentsOfFile:plistPath] mutableCopy]
            ?: [NSMutableArray array];
        [remoteRegistry filterUsingPredicate:[NSPredicate predicateWithBlock:
            ^BOOL(NSDictionary *e, NSDictionary *b) {
                return ![e[@"package"] isEqualToString:pkg.packageID];
            }]];
        [remoteRegistry addObject:@{@"package": pkg.packageID,
                                    @"scripts": remoteScriptPaths,
                                    @"enabled": @YES}];
        [remoteRegistry writeToFile:plistPath atomically:YES];
    }

    NSMutableArray *installed = [[NSArray arrayWithContentsOfFile:
        TCVirtualFS.shared.installedPlistPath] mutableCopy] ?: [NSMutableArray array];
    NSDictionary *record = @{
        @"packageID": pkg.packageID,
        @"name": pkg.name,
        @"version": pkg.version,
        @"description": pkg.packageDescription,
        @"architecture": pkg.architecture,
        @"section": pkg.section,
        @"maintainer": pkg.maintainer,
        @"author": pkg.author ?: @"",
        @"depends": pkg.depends ?: @"",
        @"provides": pkg.provides ?: @"",
        @"homepage": pkg.homepage,
        @"native": @(pkg.nativeTweakCore),
        @"tweakPaths": tweakPaths,
        @"remoteScripts": remoteScriptPaths,
        @"files": installedFiles,
        @"installedAt": @([[NSDate date] timeIntervalSince1970]),
    };
    BOOL replaced = NO;
    for (NSUInteger i = 0; i < installed.count; ++i) {
        if ([installed[i][@"packageID"] isEqualToString:pkg.packageID]) {
            installed[i] = record; replaced = YES; break;
        }
    }
    if (!replaced) [installed addObject:record];
    [installed writeToFile:TCVirtualFS.shared.installedPlistPath atomically:YES];
    [self invalidateInstalledCache];
    if (logBlock) logBlock([NSString stringWithFormat:
        @"Installed %@ (%lu file(s), %lu tweak dylib(s))",
        pkg.name, (unsigned long)installedFiles.count,
        (unsigned long)tweakPaths.count]);
    return YES;
}

- (nullable TCDebPackage *)tcInspect:(NSString *)path {
    NSError *error = nil;
    TCDebPackage *pkg = [self inspectDebAtPath:path error:&error];
    _lastSimpleError = error.localizedDescription ?: @"";
    return pkg;
}

- (BOOL)tcInstall:(NSString *)path {
    NSError *error = nil;
    BOOL ok = [self installDebAtPath:path logBlock:nil error:&error];
    _lastSimpleError = error.localizedDescription ?: @"";
    return ok;
}

- (BOOL)tcUninstall:(NSString *)packageID {
    NSError *error = nil;
    BOOL ok = [self uninstallPackageWithID:packageID error:&error];
    _lastSimpleError = error.localizedDescription ?: @"";
    return ok;
}

- (NSString *)lastSimpleError { return _lastSimpleError ?: @""; }

- (BOOL)uninstallPackageWithID:(NSString *)packageID error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray *installed = [[NSArray arrayWithContentsOfFile:
        TCVirtualFS.shared.installedPlistPath] mutableCopy]
        ?: [NSMutableArray array];
    NSDictionary *found = nil;
    NSUInteger idx = NSNotFound;
    for (NSUInteger i = 0; i < installed.count; ++i) {
        if ([installed[i][@"packageID"] isEqualToString:packageID]) {
            found = installed[i]; idx = i; break;
        }
    }
    if (!found) {
        if (error) *error = TCDebError(9, @"package is not installed");
        return NO;
    }
    NSMutableArray *registry = [[self registeredTweaks] mutableCopy] ?: [NSMutableArray array];
    [registry filterUsingPredicate:[NSPredicate predicateWithBlock:
        ^BOOL(NSDictionary *e, NSDictionary *bindings) {
            if ([e[@"package"] isEqualToString:packageID]) return NO;
            return ![(found[@"tweakPaths"] ?: @[]) containsObject:e[@"path"]];
        }]];
    [registry writeToFile:TCVirtualFS.shared.tweakRegistryPath atomically:YES];
    [self invalidateTweaksCache];
    NSString *remotePlist = [TCVirtualFS.shared.rootPath
        stringByAppendingPathComponent:@"Config/remotetweaks.plist"];
    NSMutableArray *remoteRegistry = [[NSArray arrayWithContentsOfFile:remotePlist] mutableCopy];
    if (remoteRegistry) {
        [remoteRegistry filterUsingPredicate:[NSPredicate predicateWithBlock:
            ^BOOL(NSDictionary *e, NSDictionary *bindings) {
                return ![e[@"package"] isEqualToString:packageID];
            }]];
        [remoteRegistry writeToFile:remotePlist atomically:YES];
    }
    [fm removeItemAtPath:[TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        [NSString stringWithFormat:@"RemoteTweaks/%@", packageID]] error:nil];
    NSArray<NSString *> *files = found[@"files"] ?: @[];
    for (NSString *rel in files) {
        NSString *abs = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:rel];
        [fm removeItemAtPath:abs error:nil];
    }
    // Prune empty directories left behind inside the fakeroot.
    NSString *rootfs = TCVirtualFS.shared.rootfsPath;
    for (NSString *rel in files) {
        NSString *dir = [[TCVirtualFS.shared.rootPath
            stringByAppendingPathComponent:rel] stringByDeletingLastPathComponent];
        while (dir.length > rootfs.length && [dir hasPrefix:rootfs]) {
            NSArray *contents = [fm contentsOfDirectoryAtPath:dir error:nil];
            if (contents.count != 0) break;
            [fm removeItemAtPath:dir error:nil];
            dir = [dir stringByDeletingLastPathComponent];
        }
    }
    [installed removeObjectAtIndex:idx];
    [installed writeToFile:TCVirtualFS.shared.installedPlistPath atomically:YES];
    [self invalidateInstalledCache];
    return YES;
}


- (nullable NSString *)diagnoseArchiveAtPath:(NSString *)path {
    NSError *error = nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&error];
    if (!data) return error.localizedDescription;
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"path: %@\nsize: %lu bytes\nmagic: %@\n", path,
        (unsigned long)data.length, TCArchiveCompressionName(data)];
    const uint8_t *b = data.bytes;
    [out appendString:@"head hex:"];
    for (NSUInteger i = 0; i < MIN(data.length, (NSUInteger)32); ++i)
        [out appendFormat:@" %02x", b[i]];
    [out appendString:@"\n"];
    NSDictionary<NSString *, NSData *> *members = [self arMembers:data error:&error];
    if (!members) {
        [out appendFormat:@"ar: %@\n", error.localizedDescription ?: @"failed"];
        return out;
    }
    [out appendString:@"ar members:\n"];
    for (NSString *name in [members.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        NSData *m = members[name];
        [out appendFormat:@"  %@ (%lu bytes, detected %@)\n", name,
            (unsigned long)m.length, TCArchiveCompressionName(m)];
        if ([name hasPrefix:@"control.tar"] || [name hasPrefix:@"data.tar"]) {
            NSError *derr = nil;
            NSData *dec = TCDecompressArchivePayload(m, &derr);
            if (dec) [out appendFormat:@"    decompressed %lu bytes, tar=%d\n",
                (unsigned long)dec.length, TCDataLooksLikeTar(dec)];
            else [out appendFormat:@"    DECOMPRESS ERROR: %@\n", derr.localizedDescription];
        }
    }
    return out;
}

- (nullable TCDebSimulation *)simulateDebAtPath:(NSString *)path
                                       logBlock:(void (^)(NSString *line))logBlock
                                          error:(NSError **)error {
    NSFileManager *fm = NSFileManager.defaultManager;
    [TCVirtualFS.shared prepareDirectories:nil];
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:error];
    if (!data) return nil;
    NSDictionary<NSString *, NSData *> *members = [self arMembers:data error:error];
    if (!members) return nil;
    NSData *control = [self controlDataFromMembers:members name:nil error:error];
    if (!control) return nil;
    TCDebPackage *pkg = TCPackageFromFields(TCParseControl(control), nil, nil);
    if (!pkg.packageID.length) {
        if (error) *error = TCDebError(7, @"deb control has no Package field");
        return nil;
    }
    NSString *dataKey = nil;
    for (NSString *name in members) {
        if ([name hasPrefix:@"data.tar"]) { dataKey = name; break; }
    }
    if (!dataKey) {
        if (error) *error = TCDebError(8, @"data.tar missing");
        return nil;
    }
    TCDebSimulation *sim = [TCDebSimulation new];
    sim.package = pkg;
    sim.payloadCompression = TCArchiveCompressionName(members[dataKey]);
    if (logBlock) logBlock([NSString stringWithFormat:@"Simulating %@ %@ (%@)",
        pkg.name, pkg.version, sim.payloadCompression]);
    NSData *payload = [self decompressArchiveMember:dataKey member:members[dataKey]
                                              error:error];
    if (!payload) return nil;
    if (!TCDataLooksLikeTar(payload)) {
        if (error) *error = TCDebError(55, @"data archive is not a tar file");
        return nil;
    }
    NSString *staging = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:
        [NSString stringWithFormat:@"Runtime/sim-%@", NSUUID.UUID.UUIDString]];
    [fm createDirectoryAtPath:[staging stringByAppendingPathComponent:@"rootfs"]
        withIntermediateDirectories:YES attributes:nil error:nil];
    NSMutableArray<NSString *> *files = [NSMutableArray array];
    BOOL ok = [self extractTar:payload native:pkg.nativeTweakCore baseRoot:staging
                      fileLog:files error:error];
    if (!ok) {
        [fm removeItemAtPath:staging error:nil];
        return nil;
    }
    NSMutableArray<NSString *> *warnings = [NSMutableArray array];
    NSMutableArray<NSString *> *dylibs = [NSMutableArray array];
    NSMutableArray<NSString *> *prefs = [NSMutableArray array];
    NSMutableArray<NSString *> *remote = [NSMutableArray array];
    NSMutableArray<NSString *> *signErrors = [NSMutableArray array];
    NSUInteger totalBytes = 0;
    BOOL allSigned = YES;
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:staging];
    for (NSString *rel in en) {
        NSString *absPath = [staging stringByAppendingPathComponent:rel];
        BOOL isDir = NO;
        [fm fileExistsAtPath:absPath isDirectory:&isDir];
        if (isDir) continue;
        NSDictionary *attrs = [fm attributesOfItemAtPath:absPath error:nil];
        totalBytes += [attrs[NSFileSize] unsignedIntegerValue];
        BOOL isSymlink = [attrs[NSFileType] isEqualToString:NSFileTypeSymbolicLink];
        NSString *ext = rel.pathExtension.lowercaseString;
        if ([rel containsString:@"PreferenceBundles"] || [rel.pathExtension isEqualToString:@"bundle"])
            [prefs addObject:rel];
        if ([ext isEqualToString:@"js"]) {
            NSString *text = [NSString stringWithContentsOfFile:absPath
                encoding:NSUTF8StringEncoding error:nil] ?: @"";
            if ([text containsString:@"r_msg"] || [text containsString:@"r_class"] ||
                [text containsString:@"Native.callSymbol"] || [text containsString:@"RemoteCall"] ||
                [text containsString:@"nativeCallBuff"]) {
                [remote addObject:rel];
            } else {
                [warnings addObject:[NSString stringWithFormat:
                    @"JavaScript payload %@ has no recognized Cyanide/RemoteCall API; kept as data.", rel]];
            }
        }
        if (isSymlink) continue;
        if ([ext isEqualToString:@"dylib"] ||
            [rel containsString:@"DynamicLibraries"] || [rel containsString:@"TweakInject"]) {
            NSDictionary *inspect = TCTrustInspectDylib(absPath);
            if (!inspect) {
                if ([ext isEqualToString:@"dylib"])
                    [warnings addObject:[NSString stringWithFormat:
                        @"%@ is not a recognized 64-bit arm64 Mach-O dylib.", rel]];
                continue;
            }
            {
                [dylibs addObject:rel];
                NSError *rewriteError = nil;
                if (!TCTrustRewriteDependencies(absPath, rel, staging, &rewriteError))
                    [warnings addObject:[NSString stringWithFormat:
                        @"%@: dependency rewrite: %@", rel,
                        rewriteError.localizedDescription ?: @"failed"]];
                NSError *signError = nil;
                if (TCTrustConvertDylib(absPath, &signError)) {
                    NSDictionary *after = TCTrustInspectDylib(absPath);
                    if (![after[@"signed"] boolValue]) {
                        allSigned = NO;
                        [signErrors addObject:[NSString stringWithFormat:
                            @"%@: signed flag missing after conversion", rel]];
                    }
                } else {
                    allSigned = NO;
                    [signErrors addObject:[NSString stringWithFormat:@"%@: %@",
                        rel, signError.localizedDescription ?: @"conversion failed"]];
                }
                NSString *plist = [[rel stringByDeletingPathExtension]
                    stringByAppendingPathExtension:@"plist"];
                if (![fm fileExistsAtPath:[staging stringByAppendingPathComponent:plist]])
                    [warnings addObject:[NSString stringWithFormat:
                        @"%@ has no filter plist; TweakCore will treat it as global.", rel]];
            }
        }
    }
    if (pkg.nativeTweakCore)
        [warnings addObject:@"Native TweakCore package: paths are installed without /var/jb translation."];
    if (remote.count)
        [warnings addObject:[NSString stringWithFormat:
            @"%lu RemoteCall/Cyanide JS script(s) detected: included in translation plan.", (unsigned long)remote.count]];
    if (!dylibs.count)
        [warnings addObject:@"No injectable dylib found in payload."];
    sim.files = files;
    sim.dylibs = dylibs;
    sim.preferenceBundles = prefs;
    sim.remoteCallScripts = remote;
    sim.warnings = warnings;
    sim.signErrors = signErrors;
    sim.totalExpandedBytes = totalBytes;
    sim.allDylibsSigned = allSigned;
    [fm removeItemAtPath:staging error:nil];
    if (logBlock) logBlock([NSString stringWithFormat:
        @"Simulation: %lu file(s), %lu dylib(s), signed=%d, %lu warning(s)",
        (unsigned long)files.count, (unsigned long)dylibs.count, allSigned,
        (unsigned long)warnings.count]);
    return sim;
}

- (nullable TCDebSimulation *)tcSimulate:(NSString *)path {
    NSError *error = nil;
    TCDebSimulation *sim = [self simulateDebAtPath:path logBlock:nil error:&error];
    _lastSimpleError = error.localizedDescription ?: @"";
    return sim;
}

@end
