#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString *VZAppDocumentsPath(void);
FOUNDATION_EXPORT NSString *VZPersistentRootPath(void);
FOUNDATION_EXPORT NSString *VZBundleRuntimePath(void);
FOUNDATION_EXPORT NSString *VZBundlePayloadPath(void);
FOUNDATION_EXPORT NSString *VZBundleInstallPath(void);
FOUNDATION_EXPORT NSString *VZBundleResourcePath(NSString *name);
FOUNDATION_EXPORT BOOL VZPrepareRuntime(NSError * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSString *VZRunPath(NSString *name);
FOUNDATION_EXPORT NSString *VZLogDirectory(void);
FOUNDATION_EXPORT NSString *VZLogPath(NSString *name);

NS_ASSUME_NONNULL_END
