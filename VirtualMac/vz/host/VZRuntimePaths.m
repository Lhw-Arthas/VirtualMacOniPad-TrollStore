#import "VZRuntimePaths.h"
#import "VZRuntimeEnvironment.h"
#include <sys/stat.h>
#include <unistd.h>

static NSString *VZDocumentsDirectory(void)
{
    NSArray<NSString *> *paths = NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES);
    return paths.firstObject ?: [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
}

NSString *VZAppDocumentsPath(void)
{
    return VZDocumentsDirectory();
}

NSString *VZPersistentRootPath(void)
{
    return [VZDocumentsDirectory() stringByAppendingPathComponent:@"VirtualMac"];
}

NSString *VZBundleRuntimePath(void)
{
    return NSBundle.mainBundle.bundlePath;
}

NSString *VZBundlePayloadPath(void)
{
    return [VZBundleRuntimePath() stringByAppendingPathComponent:@"payload"];
}

NSString *VZBundleInstallPath(void)
{
    return [VZBundleRuntimePath() stringByAppendingPathComponent:@"Install"];
}

NSString *VZBundleResourcePath(NSString *name)
{
    return [VZBundleRuntimePath() stringByAppendingPathComponent:name];
}

NSString *VZLogDirectory(void)
{
    return [VZPersistentRootPath() stringByAppendingPathComponent:@"Logs"];
}

NSString *VZLogPath(NSString *name)
{
    return [VZLogDirectory() stringByAppendingPathComponent:name];
}

static NSString *VZRunDirectory(void)
{
    // Keep the pathname short enough for Darwin's sockaddr_un.sun_path.
    // Without a data container, the process temporary directory may be
    // shared. Use a per-app subdirectory even in that configuration.
    return [NSTemporaryDirectory() stringByAppendingPathComponent:@"vMac"];
}

NSString *VZRunPath(NSString *name)
{
    return [VZRunDirectory() stringByAppendingPathComponent:name];
}

// Resolve once in the UIKit host. A helper's main bundle and home directory
// can both differ from those of its parent after a persona change.
BOOL VZPrepareRuntime(NSError **error)
{
    NSFileManager *manager = NSFileManager.defaultManager;
    // Outside the file-sharing and diagnostics trees. Resolve before changing persona.
    NSString *pairing = [NSHomeDirectory() stringByAppendingPathComponent:
        @"Library/Application Support/VirtualMac/Pairing"];
    for (NSString *directory in @[VZPersistentRootPath(), VZLogDirectory(),
                                  VZRunDirectory(), pairing]) {
        if (![manager createDirectoryAtPath:directory withIntermediateDirectories:YES
             attributes:@{NSFilePosixPermissions: @0700} error:error])
            return NO;
        struct stat info;
        if (lstat(directory.fileSystemRepresentation, &info) != 0 ||
            !S_ISDIR(info.st_mode) || info.st_uid != geteuid()) {
            if (error)
                *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:EACCES
                    userInfo:@{NSFilePathErrorKey: directory}];
            return NO;
        }
    }

    NSDictionary *paths = @{
        @"VZ_DOCUMENTS_ROOT": VZAppDocumentsPath(),
        @"VZ_RUNTIME_ROOT": VZBundleRuntimePath(),
        @"VZ_STORAGE_ROOT": VZPersistentRootPath(),
        @"VZ_LOG_ROOT": VZLogDirectory(),
        @"VZ_RUN_ROOT": VZRunDirectory(),
        @"VZ_PAIR_ROOT": pairing,
        @"VZ_VMM_BIN": VZBundleResourcePath(@VZ_VMM_RELATIVE),
        @"VZ_INSTALLATION_BIN": VZBundleResourcePath(@VZ_INSTALLATION_RELATIVE),
        @"VZ_AVP_BOOTER": VZBundleResourcePath(@VZ_BOOTER_RELATIVE),
    };
    for (NSString *key in paths) {
        NSString *value = paths[key];
        if (setenv(key.UTF8String, value.fileSystemRepresentation, 1) != 0) {
            if (error)
                *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                          userInfo:nil];
            return NO;
        }
    }
    return YES;
}
