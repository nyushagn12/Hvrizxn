#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface TCProcessInfo : NSObject
@property (nonatomic) pid_t pid;
@property (nonatomic) uint64_t procAddress;
@property (nonatomic) uint64_t taskAddress;
@property (nonatomic, copy) NSString *name;
@property (nonatomic) uid_t uid;
@property (nonatomic, copy, nullable) NSString *executablePath;
@property (nonatomic, copy, nullable) NSString *bundleIdentifier;
@end

/// Read-only process lookup over Terminus KRW. No credential, SPTM or
/// launchd field is ever written. Only mobile-user processes are returned.
@interface TCProcess : NSObject
@property (nonatomic, readonly) uint64_t allprocAddress;
- (nullable NSString *)executablePathForPID:(pid_t)pid;
+ (instancetype)shared;
- (nullable TCProcessInfo *)processForPID:(pid_t)pid;
- (nullable TCProcessInfo *)processNamed:(NSString *)name;
- (NSArray<TCProcessInfo *> *)mobileProcesses;
- (BOOL)isAllowedTarget:(TCProcessInfo *)process;
- (void)populateMetadataForProcess:(TCProcessInfo *)process;
- (void)invalidateProcessCache;
@end

NS_ASSUME_NONNULL_END
