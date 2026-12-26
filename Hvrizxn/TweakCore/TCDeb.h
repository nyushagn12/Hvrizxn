#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface TCDebPackage : NSObject
@property (nonatomic, copy) NSString *packageID;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSString *version;
@property (nonatomic, copy) NSString *packageDescription;
@property (nonatomic, copy) NSString *architecture;
@property (nonatomic, copy) NSString *section;
@property (nonatomic, copy) NSString *depiction;
@property (nonatomic, copy) NSString *filename;
@property (nonatomic, copy) NSString *repoURL;
@property (nonatomic, copy) NSString *repoName;
@property (nonatomic, copy) NSString *iconURL;
@property (nonatomic, copy) NSString *iconSymbol;
@property (nonatomic, copy) NSString *homepage;
@property (nonatomic, copy) NSString *maintainer;
@property (nonatomic, copy) NSString *depends;
@property (nonatomic, copy) NSString *provides;
@property (nonatomic, copy) NSString *conflicts;
@property (nonatomic, copy) NSString *replaces;
@property (nonatomic, copy) NSString *author;
@property (nonatomic, copy) NSDictionary<NSString *, NSString *> *controlFields;
@property (nonatomic) BOOL nativeTweakCore;
@property (nonatomic, copy, nullable) NSString *localPath;
@property (nonatomic, strong) NSArray<NSString *> *tweakPaths;
@property (nonatomic, strong) NSArray<NSString *> *installedFiles;
@property (nonatomic, strong) NSArray<NSString *> *remoteScripts;
@end

FOUNDATION_EXPORT NSData * _Nullable TCGunzipData(NSData *data, NSError **error);
FOUNDATION_EXPORT NSArray<TCDebPackage *> *TCParsePackagesIndex(NSData *data, NSString *repoURL, NSString *repoName);

@interface TCDebSimulation : NSObject
@property (nonatomic, strong, nullable) TCDebPackage *package;
@property (nonatomic, copy) NSString *payloadCompression;
@property (nonatomic, copy) NSArray<NSString *> *files;
@property (nonatomic, copy) NSArray<NSString *> *dylibs;
@property (nonatomic, copy) NSArray<NSString *> *warnings;
@property (nonatomic, copy) NSArray<NSString *> *preferenceBundles;
@property (nonatomic, copy) NSArray<NSString *> *remoteCallScripts;
@property (nonatomic, copy) NSArray<NSString *> *signErrors;
@property (nonatomic) NSUInteger totalExpandedBytes;
@property (nonatomic) BOOL allDylibsSigned;
@end

@interface TCDeb : NSObject
+ (instancetype)shared;
- (nullable TCDebPackage *)inspectDebAtPath:(NSString *)path error:(NSError **)error;
- (BOOL)installDebAtPath:(NSString *)path
               logBlock:(void (^ _Nullable)(NSString *line))logBlock
                  error:(NSError **)error;
- (nullable TCDebSimulation *)simulateDebAtPath:(NSString *)path
                                       logBlock:(void (^ _Nullable)(NSString *line))logBlock
                                          error:(NSError **)error;
- (nullable NSString *)diagnoseArchiveAtPath:(NSString *)path;
- (NSArray<TCDebPackage *> *)installedPackages;
- (NSArray<NSString *> *)missingDependenciesForPackage:(TCDebPackage *)pkg;
- (BOOL)uninstallPackageWithID:(NSString *)packageID error:(NSError **)error;
- (NSArray<NSDictionary *> *)registeredTweaks;
- (BOOL)setTweak:(NSString *)path enabled:(BOOL)enabled;
- (nullable TCDebSimulation *)tcSimulate:(NSString *)path;
- (nullable TCDebPackage *)tcInspect:(NSString *)path;
- (BOOL)tcInstall:(NSString *)path;
- (BOOL)tcUninstall:(NSString *)packageID;
@property (nonatomic, readonly, copy) NSString *lastSimpleError;
@end

NS_ASSUME_NONNULL_END
