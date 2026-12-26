#import "TCDeb.h"
#import "TCCompression.h"
#import "TCVirtualFS.h"
#import "TCTrustConverter.h"
#import <spawn.h>
#import <sys/stat.h>
#import <sys/wait.h>
#import <zlib.h>
#import <string.h>
#import <unistd.h>
#import <limits.h>

extern char **environ;

@interface TCDebPackage ()
@property (nonatomic, copy) NSDictionary *controlFields;
@property (nonatomic, copy) NSDictionary *rawFields;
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
        if (error) *error = TCDebError(1, ([NSString stringWithFormat:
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
    NSDictionary<NSString *, NSString *> *pax = nil;
    while (offset + 512 <= len) {
        const char *h = (const char *)bytes + offset;
        char name[101] = {0}, prefix[156] = {0}, linkname[101] = {0};
        memcpy(name, h, 100);
        memcpy(linkname, h + 157, 100);
        memcpy(prefix, h + 345, 155);
        char sizeBuf[13] = {0};
        memcpy(sizeBuf, h + 124, 12);
        unsigned long long size = strtoull(sizeBuf, NULL, 8);
        char modeBuf[9] = {0};
        memcpy(modeBuf, h + 100, 8);
        mode_t mode = (mode_t)strtoul(modeBuf, NULL, 8);
        char type = h[156];
        offset += 512;
        if (offset + size > len) {
            if (error) *error = TCDebError(50, @"truncated tar member");
            return NO;
        }
        NSData *payload = [plain subdataWithRange:NSMakeRange(offset, (NSUInteger)size)];
        offset += (NSUInteger)((size + 511ULL) & ~511ULL);
        if (name[0] == 0 && memcmp(h, "\0\0\0\0\0\0\0\0", 8) == 0) break;

        NSString *path = [NSString stringWithUTF8String:name] ?: @"";
        if (prefix[0]) path = [NSString stringWithFormat:@"%s/%s", prefix, name];
        if (type == 'L') {
            longName = [[NSString alloc] initWithData:payload
                                             encoding:NSUTF8StringEncoding];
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
            if (type == 'x') pax = out;
            continue;
        }
        if (longName.length) {
            path = longName;
            longName = nil;
        }
        if (pax[@"path"].length) path = pax[@"path"];
        if (pax[@"linkpath"].length && linkname[0] == 0)
            strlcpy(linkname, pax[@"linkpath"].UTF8String, sizeof(linkname));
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
        if (![NSFileManager.defaultManager createDirectoryAtPath:parent
                                      withIntermediateDirectories:YES
                                                       attributes:nil error:error])
            return NO;
        if (![parent isEqualToString:baseRoot] && fileLog) {
            NSString *rel = [parent substringFromIndex:MIN(parent.length, baseRoot.length + 1)];
            if (rel.length) { /* directories are implicit in files list */ }
        }
        if (type == '5') {
            if (![NSFileManager.defaultManager createDirectoryAtPath:dest
                                          withIntermediateDirectories:YES
                                                           attributes:nil error:error])
                return NO;
            continue;
        }
        [NSFileManager.defaultManager removeItemAtPath:dest error:nil];
        if (type == '2') {
            NSString *target = [NSString stringWithUTF8String:linkname] ?: @"";
            if ([target hasPrefix:@"/var/jb"] || [target hasPrefix:@"/var/mobile/TweakCore"]) {
                NSString *virtualTarget = [TCVirtualFS.shared resolvePackagePayloadPath:
                    [target hasPrefix:@"/"] ? [target substringFromIndex:1] : target
                    native:native baseRoot:baseRoot];
                NSString *destDir = [dest stringByDeletingLastPathComponent];
                target = TCRelativePathFromDirectory(destDir, virtualTarget);
            }
            if (![NSFileManager.defaultManager createSymbolicLinkAtPath:dest
                                                     withDestinationPath:target error:error])
                return NO;
        } else if (type == '1') {
            NSString *link = [NSString stringWithUTF8String:linkname] ?: @"";
            NSString *normLink = TCNormalizeRelativePath(link);
            NSString *targetPath = normLink ? [TCVirtualFS.shared resolvePackagePayloadPath:normLink
                                                                                 native:native
                                                                               baseRoot:baseRoot]
                                        : nil;
            if (!targetPath || link(targetPath.fileSystemRepresentation,
                                dest.fileSystemRepresentation) != 0) {
                if (error) *error = TCDebError(52,
                    [NSString stringWithFormat:@"hardlink failed: %@ -> %@", dest, link]);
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

- (NSArray<TCDebPackage *> *)installedPackages {
    NSArray *raw = [NSArray arrayWithContentsOfFile:
        TCVirtualFS.shared.installedPlistPath];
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
        p.tweakPaths = dict[@"tweakPaths"] ?: @[];
        p.installedFiles = dict[@"files"] ?: @[];
        [out addObject:p];
    }
    return out;
}

- (NSArray<NSDictionary *> *)registeredTweaks {
    NSArray *raw = [NSArray arrayWithContentsOfFile:
        TCVirtualFS.shared.tweakRegistryPath];
    return [raw isKindOfClass:NSArray.class] ? raw : @[];
}

- (BOOL)setTweak:(NSString *)path enabled:(BOOL)enabled {
    NSMutableArray *tweaks = [[self registeredTweaks] mutableCopy];
    for (NSUInteger i = 0; i < tweaks.count; ++i) {
        if (![tweaks[i] isKindOfClass:NSMutableDictionary.class])
            tweaks[i] = [tweaks[i] mutableCopy];
        if ([tweaks[i][@"path"] isEqualToString:path])
            tweaks[i][@"enabled"] = @(enabled);
    }
    return [tweaks writeToFile:TCVirtualFS.shared.tweakRegistryPath atomically:YES];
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

    NSString *cacheDir = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:@"Debs"];
    NSString *cached = [cacheDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@_%@.deb", pkg.packageID, pkg.version]];
    [fm removeItemAtPath:cached error:nil];
    [fm copyItemAtPath:path toPath:cached error:nil];

    // Registry entries point at the final live fakeroot paths.
    NSMutableArray<NSDictionary *> *registry = [[self registeredTweaks] mutableCopy]
        ?: [NSMutableArray array];
    NSMutableArray<NSString *> *tweakPaths = [NSMutableArray array];
    for (NSString *rel in tweakRelPaths) {
        NSString *dylibAbs = [TCVirtualFS.shared.rootPath
            stringByAppendingPathComponent:rel];
        [tweakPaths addObject:dylibAbs];
        NSError *signError = nil;
        if (!TCTrustConvertDylib(dylibAbs, &signError) && logBlock) {
            logBlock([NSString stringWithFormat:@"Trust converter: %@: %@",
                rel, signError.localizedDescription ?: @"ad-hoc signing failed"]);
        }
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
        @"homepage": pkg.homepage,
        @"native": @(pkg.nativeTweakCore),
        @"tweakPaths": tweakPaths,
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
        TCVirtualFS.shared.installedPlistPath] mutableCopy];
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
    NSMutableArray *registry = [[self registeredTweaks] mutableCopy];
    for (NSString *dylib in found[@"tweakPaths"] ?: @[]) {
        [registry filterUsingPredicate:[NSPredicate predicateWithBlock:
            ^BOOL(NSDictionary *e, NSDictionary *bindings) {
                return ![e[@"path"] isEqualToString:dylib];
            }]];
    }
    [registry writeToFile:TCVirtualFS.shared.tweakRegistryPath atomically:YES];
    for (NSString *rel in found[@"files"] ?: @[]) {
        NSString *abs = [TCVirtualFS.shared.rootPath stringByAppendingPathComponent:rel];
        [fm removeItemAtPath:abs error:nil];
    }
    [installed removeObjectAtIndex:idx];
    [installed writeToFile:TCVirtualFS.shared.installedPlistPath atomically:YES];
    return YES;
}

@end
