#import "VZDiagnostics.h"
#import "VZAppSettings.h"
#import "VZRuntimePaths.h"
#import "VZRuntimeEnvironment.h"
#import <UIKit/UIKit.h>
#import <errno.h>
#import <ifaddrs.h>
#import <limits.h>
#import <net/if.h>
#import <netdb.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <string.h>
#import <unistd.h>


static uint32_t VZCRC32(NSData *data)
{
    uint32_t crc = UINT32_MAX;
    const uint8_t *bytes = data.bytes;
    for (NSUInteger index = 0; index < data.length; index++) {
        crc ^= bytes[index];
        for (NSUInteger bit = 0; bit < 8; bit++)
            crc = (crc >> 1) ^ (0xedb88320U & -(int32_t)(crc & 1));
    }
    return ~crc;
}

static NSArray *VZDiagnosticsInstallationPaths(void)
{
    NSString *directory = [VZPersistentRootPath()
        stringByAppendingPathComponent:@"Installations"];
    NSMutableArray *paths = [NSMutableArray array];
    for (NSString *name in [NSFileManager.defaultManager
            contentsOfDirectoryAtPath:directory error:nil])
        [paths addObject:[directory stringByAppendingPathComponent:name]];
    return paths;
}

static void VZAppend16(NSMutableData *data, uint16_t value)
{
    [data appendBytes:&value length:sizeof(value)];
}

static void VZAppend32(NSMutableData *data, uint32_t value)
{
    [data appendBytes:&value length:sizeof(value)];
}

static NSData *VZBoundedFileData(NSString *path)
{
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!handle)
        return nil;
    unsigned long long size = [handle seekToEndOfFile];
    const unsigned long long limit = 8ULL << 20;
    [handle seekToFileOffset:size > limit ? size - limit : 0];
    NSData *data = [handle readDataToEndOfFile];
    [handle closeFile];
    return data;
}

typedef void (^VZDiagnosticEntryHandler)(NSString *name, NSData *data);

static void VZAddEntry(VZDiagnosticEntryHandler handler,
                       NSString *name, NSData *data)
{
    if (!name.length || !data.length)
        return;
    handler(name, data);
}

static void VZAppendPathStatus(NSMutableString *report, NSString *path)
{
    struct stat info = {0};
    if (lstat(path.fileSystemRepresentation, &info) != 0) {
        int error = errno;
        [report appendFormat:@"%@ lstat-error=%d (%s)\n", path, error,
                             strerror(error)];
        return;
    }
    [report appendFormat:
        @"%@ mode=%04o uid=%u gid=%u size=%lld access=%c%c%c\n",
        path, info.st_mode & 07777, info.st_uid, info.st_gid,
        (long long)info.st_size,
        access(path.fileSystemRepresentation, R_OK) == 0 ? 'r' : '-',
        access(path.fileSystemRepresentation, W_OK) == 0 ? 'w' : '-',
        access(path.fileSystemRepresentation, X_OK) == 0 ? 'x' : '-'];
}

static NSData *VZLanguageAndKeyboardData(void)
{
    NSMutableString *report = [NSMutableString stringWithFormat:
        @"Locale: %@\nPreferred languages: %@\nTime zone: %@\n"
         "Screen captured: %@\n",
        NSLocale.currentLocale.localeIdentifier,
        NSLocale.preferredLanguages,
        NSTimeZone.localTimeZone.name,
        UIScreen.mainScreen.isCaptured ? @"yes" : @"no"];
    id configured = [NSUserDefaults.standardUserDefaults
        objectForKey:@"AppleKeyboards"];
    id expanded = [NSUserDefaults.standardUserDefaults
        objectForKey:@"AppleKeyboardsExpanded"];
    [report appendFormat:@"AppleKeyboards: %@\nAppleKeyboardsExpanded: %@\n",
        configured ?: @"unavailable", expanded ?: @"unavailable"];
    [report appendString:@"Active input modes:\n"];
    NSUInteger index = 0;
    for (UITextInputMode *mode in UITextInputMode.activeInputModes) {
        [report appendFormat:@"%lu. class=%@ language=%@\n",
            (unsigned long)++index, NSStringFromClass(mode.class),
            mode.primaryLanguage ?: @"(none)"];
    }
    return [report dataUsingEncoding:NSUTF8StringEncoding];
}

static NSData *VZStorageData(void)
{
    NSMutableString *report = [NSMutableString string];
    NSArray *paths = @[VZAppDocumentsPath(), VZPersistentRootPath(), VZLogDirectory()];
    for (NSString *path in paths) {
        VZAppendPathStatus(report, path);
        struct statfs fileSystem = {0};
        if (statfs(path.fileSystemRepresentation, &fileSystem) != 0) {
            int error = errno;
            [report appendFormat:@"  statfs-error=%d (%s)\n", error,
                                 strerror(error)];
            continue;
        }
        uint64_t blockSize = (uint64_t)fileSystem.f_bsize;
        [report appendFormat:
            @"  filesystem=%s flags=0x%lx total=%llu free=%llu available=%llu\n",
            fileSystem.f_fstypename, (unsigned long)fileSystem.f_flags,
            (unsigned long long)((uint64_t)fileSystem.f_blocks * blockSize),
            (unsigned long long)((uint64_t)fileSystem.f_bfree * blockSize),
            (unsigned long long)((uint64_t)fileSystem.f_bavail * blockSize)];
    }
    return [report dataUsingEncoding:NSUTF8StringEncoding];
}

static NSData *VZNetworkData(void)
{
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) != 0) {
        return [[NSString stringWithFormat:@"getifaddrs failed: %s\n",
            strerror(errno)] dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSMutableArray *lines = [NSMutableArray array];
    for (struct ifaddrs *item = interfaces; item; item = item->ifa_next) {
        if (!item->ifa_addr)
            continue;
        int family = item->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6)
            continue;
        char address[NI_MAXHOST] = {0};
        char netmask[NI_MAXHOST] = {0};
        if (getnameinfo(item->ifa_addr, item->ifa_addr->sa_len, address,
                        sizeof(address), NULL, 0, NI_NUMERICHOST) != 0)
            strlcpy(address, "?", sizeof(address));
        if (!item->ifa_netmask ||
            getnameinfo(item->ifa_netmask, item->ifa_netmask->sa_len, netmask,
                        sizeof(netmask), NULL, 0, NI_NUMERICHOST) != 0)
            strlcpy(netmask, "?", sizeof(netmask));
        [lines addObject:[NSString stringWithFormat:
            @"%s family=%s flags=0x%x address=%s netmask=%s",
            item->ifa_name ?: "?", family == AF_INET ? "IPv4" : "IPv6",
            item->ifa_flags, address, netmask]];
    }
    freeifaddrs(interfaces);
    [lines sortUsingSelector:@selector(compare:)];
    return [[[lines componentsJoinedByString:@"\n"]
        stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
}

static NSData *VZRuntimePathData(void)
{
    NSMutableString *report = [NSMutableString string];
    for (NSString *path in @[VZBundleRuntimePath(), VZBundlePayloadPath(),
            VZBundleInstallPath(), VZBundleResourcePath(@VZ_LAUNCHER_RELATIVE),
            VZBundleResourcePath(@VZ_INSTALL_TOOL_RELATIVE),
            VZBundleResourcePath(@VZ_MUX_TOOL_RELATIVE),
            VZBundleResourcePath(@VZ_VMM_RELATIVE),
            VZBundleResourcePath(@VZ_INSTALLATION_RELATIVE),
            VZBundleResourcePath(@VZ_BOOTER_RELATIVE),
            VZBundleResourcePath(@"VZHostCompat.dylib"),
            VZPersistentRootPath(), VZLogDirectory(), VZRunPath(@"")])
        VZAppendPathStatus(report, path);
    return [report dataUsingEncoding:NSUTF8StringEncoding];
}

static void VZEnumerateDiagnosticEntries(VZDiagnosticEntryHandler handler)
{
    struct utsname systemInfo = {0};
    uname(&systemInfo);
    size_t buildLength = 0;
    sysctlbyname("kern.osversion", NULL, &buildLength, NULL, 0);
    NSMutableData *buildData = [NSMutableData dataWithLength:buildLength ?: 1];
    if (buildLength)
        sysctlbyname("kern.osversion", buildData.mutableBytes,
                     &buildLength, NULL, 0);
    NSString *osBuild = buildLength
        ? [NSString stringWithUTF8String:buildData.bytes] : @"unknown";
    NSDictionary *fileSystem = [NSFileManager.defaultManager
        attributesOfFileSystemForPath:VZPersistentRootPath() error:nil] ?: @{};
    NSDictionary *bundleInfo = NSBundle.mainBundle.infoDictionary ?: @{};
    UIScreen *screen = UIScreen.mainScreen;
    NSString *manifest = [NSString stringWithFormat:
        @"Virtual Mac diagnostics\n"
         "Created: %@\nApp version: %@ (%@)\nDevice: %s\n"
         "%@: %@ (%@)\nPhysical memory: %llu\nFree storage: %@\n"
         "Total storage: %@\nUptime: %.0f seconds\nThermal state: %ld\n"
         "Low Power Mode: %@\nProtected data available: %@\n"
         "Application state: %ld\nScreen bounds: %@\nNative bounds: %@\n"
         "Screen scale: %.2f\nNative scale: %.2f\nBundle path: %@\n"
         "Executable path: %@\nStorage directory: %@\n",
        NSDate.date, bundleInfo[@"CFBundleShortVersionString"] ?: @"unknown",
        bundleInfo[@"CFBundleVersion"] ?: @"unknown", systemInfo.machine,
        UIDevice.currentDevice.userInterfaceIdiom == UIUserInterfaceIdiomPhone
            ? @"iOS" : @"iPadOS",
        NSProcessInfo.processInfo.operatingSystemVersionString, osBuild,
        (unsigned long long)NSProcessInfo.processInfo.physicalMemory,
        fileSystem[NSFileSystemFreeSize] ?: @"unknown",
        fileSystem[NSFileSystemSize] ?: @"unknown",
        NSProcessInfo.processInfo.systemUptime,
        (long)NSProcessInfo.processInfo.thermalState,
        NSProcessInfo.processInfo.lowPowerModeEnabled ? @"yes" : @"no",
        UIApplication.sharedApplication.protectedDataAvailable ? @"yes" : @"no",
        (long)UIApplication.sharedApplication.applicationState,
        NSStringFromCGRect(screen.bounds), NSStringFromCGRect(screen.nativeBounds),
        screen.scale, screen.nativeScale, NSBundle.mainBundle.bundlePath,
        NSBundle.mainBundle.executablePath ?: @"(unknown)",
        VZPersistentRootPath()];
    VZAddEntry(handler, @"manifest.txt",
        [manifest dataUsingEncoding:NSUTF8StringEncoding]);
    VZAddEntry(handler, @"package/runtime-paths.txt", VZRuntimePathData());
    VZAddEntry(handler, @"device/language-and-keyboards.txt",
        VZLanguageAndKeyboardData());
    VZAddEntry(handler, @"device/storage-and-mounts.txt", VZStorageData());
    VZAddEntry(handler, @"device/network-interfaces.txt", VZNetworkData());
    NSData *settings = [NSPropertyListSerialization dataWithPropertyList:
        VZAppSettings.sharedSettings.dictionaryRepresentation
        format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    VZAddEntry(handler, @"Settings.plist", settings);

    NSArray *logNames = @[@"VirtualMac.log", @"vmmhook.log", @"vmm.stderr.log",
        @"vzxpchook.log", @"pvg-trace.log", @"installation.stderr.log",
        @"installationhook.log", @"installation-usb.log", @"restore-vmm.stderr.log",
        @"vz-usbmuxd.log"];
    for (NSString *name in logNames)
        VZAddEntry(handler, [@"logs" stringByAppendingPathComponent:name],
            VZBoundedFileData(VZLogPath(name)));

    NSMutableArray *inventory = [NSMutableArray array];
    NSArray *bundles = [NSFileManager.defaultManager
        contentsOfDirectoryAtPath:VZPersistentRootPath() error:nil];
    for (NSString *name in bundles) {
        if (![name.pathExtension.lowercaseString isEqualToString:@"bundle"])
            continue;
        NSString *bundlePath = [VZPersistentRootPath()
            stringByAppendingPathComponent:name];
        NSMutableDictionary *item = [NSMutableDictionary dictionary];
        item[@"Name"] = name;
        for (NSString *fileName in @[@"Disk.img", @"MachineIdentifier",
                                      @"AuxiliaryStorage", @"HardwareModel"]) {
            NSDictionary *attributes = [NSFileManager.defaultManager
                attributesOfItemAtPath:[bundlePath
                    stringByAppendingPathComponent:fileName] error:nil];
            if (attributes[NSFileSize])
                item[fileName] = attributes[NSFileSize];
        }
        [inventory addObject:item];
        NSString *configuration = [bundlePath
            stringByAppendingPathComponent:@"VirtualMac.plist"];
        VZAddEntry(handler,
            [NSString stringWithFormat:@"virtual-machines/%@/VirtualMac.plist",
                                       name],
            VZBoundedFileData(configuration));
    }
    NSData *inventoryData = [NSJSONSerialization dataWithJSONObject:inventory
        options:NSJSONWritingPrettyPrinted error:nil];
    VZAddEntry(handler, @"virtual-machines/inventory.json", inventoryData);

    for (NSString *artifactPath in VZDiagnosticsInstallationPaths()) {
        NSDirectoryEnumerator *enumerator = [NSFileManager.defaultManager
            enumeratorAtPath:artifactPath];
        NSMutableString *inventory = [NSMutableString string];
        for (NSString *relativePath in enumerator) {
            NSString *path = [artifactPath stringByAppendingPathComponent:
                relativePath];
            struct stat info = {0};
            if (lstat(path.fileSystemRepresentation, &info) != 0) {
                [inventory appendFormat:@"unreadable %@: %s\n", relativePath,
                    strerror(errno)];
                continue;
            }
            if (S_ISDIR(info.st_mode)) {
                [inventory appendFormat:@"directory %04o %@\n",
                    info.st_mode & 07777, relativePath];
                continue;
            }
            if (!S_ISREG(info.st_mode)) {
                [inventory appendFormat:@"other %04o %lld %@\n",
                    info.st_mode & 07777, (long long)info.st_size,
                    relativePath];
                continue;
            }
            [inventory appendFormat:@"file %04o %lld %@%@\n",
                info.st_mode & 07777, (long long)info.st_size, relativePath,
                info.st_size > (1LL << 20) ? @" (contents excluded)" : @""];
            NSString *extension = relativePath.pathExtension.lowercaseString;
            BOOL diagnosticText = [@[@"plist", @"log", @"txt"]
                containsObject:extension];
            if (!diagnosticText && info.st_size > (1LL << 20))
                continue;
            NSString *archiveName = [NSString stringWithFormat:
                @"restore/attempts/%@/%@", artifactPath.lastPathComponent,
                relativePath];
            VZAddEntry(handler, archiveName, VZBoundedFileData(path));
        }
        NSString *inventoryName = [NSString stringWithFormat:
            @"restore/attempts/%@/inventory.txt",
            artifactPath.lastPathComponent];
        VZAddEntry(handler, inventoryName,
            [inventory dataUsingEncoding:NSUTF8StringEncoding]);
    }
}

NSURL *VZCreateDiagnosticsArchive(NSError **error)
{
    NSString *directory = [VZPersistentRootPath()
        stringByAppendingPathComponent:@"Diagnostics"];
    if (![NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:YES attributes:nil error:error])
        return nil;
    NSDateFormatter *formatter = [[[NSDateFormatter alloc] init] autorelease];
    formatter.dateFormat = @"yyyyMMdd-HHmmss";
    NSString *path = [directory stringByAppendingPathComponent:
        [NSString stringWithFormat:@"VirtualMac-Diagnostics-%@.zip",
                                   [formatter stringFromDate:NSDate.date]]];

    [NSFileManager.defaultManager createFileAtPath:path contents:nil
                                       attributes:nil];
    NSFileHandle *archive = [NSFileHandle fileHandleForWritingAtPath:path];
    if (!archive) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain
            code:EIO userInfo:@{NSLocalizedDescriptionKey:
                @"The diagnostics archive could not be opened."}];
        return nil;
    }
    NSMutableArray *central = [NSMutableArray array];
    __block uint64_t archiveLength = 0;
    @try {
        VZEnumerateDiagnosticEntries(^(NSString *entryName, NSData *contents) {
            NSData *name = [entryName dataUsingEncoding:NSUTF8StringEncoding];
            uint64_t resultingLength = archiveLength + 30 + name.length +
                contents.length;
            if (name.length > UINT16_MAX || contents.length > UINT32_MAX ||
                resultingLength > UINT32_MAX || central.count >= UINT16_MAX)
                return;
            uint32_t offset = (uint32_t)archiveLength;
            uint32_t crc = VZCRC32(contents);
            NSMutableData *header = [NSMutableData data];
            VZAppend32(header, 0x04034b50);
            VZAppend16(header, 20); VZAppend16(header, 0);
            VZAppend16(header, 0); VZAppend16(header, 0);
            VZAppend16(header, 0); VZAppend32(header, crc);
            VZAppend32(header, (uint32_t)contents.length);
            VZAppend32(header, (uint32_t)contents.length);
            VZAppend16(header, (uint16_t)name.length); VZAppend16(header, 0);
            [archive writeData:header];
            [archive writeData:name];
            [archive writeData:contents];
            archiveLength = resultingLength;
            [central addObject:@{ @"name": name, @"size": @(contents.length),
                                  @"crc": @(crc), @"offset": @(offset) }];
        });
    } @catch (NSException *exception) {
        [archive closeFile];
        [NSFileManager.defaultManager removeItemAtPath:path error:nil];
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain
            code:NSFileWriteUnknownError userInfo:@{NSLocalizedDescriptionKey:
                exception.reason ?: @"The diagnostics archive could not be written."}];
        return nil;
    }
    uint32_t centralOffset = (uint32_t)archiveLength;
    NSMutableData *centralData = [NSMutableData data];
    for (NSDictionary *entry in central) {
        NSData *name = entry[@"name"];
        VZAppend32(centralData, 0x02014b50);
        VZAppend16(centralData, 20); VZAppend16(centralData, 20);
        VZAppend16(centralData, 0); VZAppend16(centralData, 0);
        VZAppend16(centralData, 0); VZAppend16(centralData, 0);
        VZAppend32(centralData, [entry[@"crc"] unsignedIntValue]);
        VZAppend32(centralData, [entry[@"size"] unsignedIntValue]);
        VZAppend32(centralData, [entry[@"size"] unsignedIntValue]);
        VZAppend16(centralData, (uint16_t)name.length);
        VZAppend16(centralData, 0); VZAppend16(centralData, 0);
        VZAppend16(centralData, 0); VZAppend16(centralData, 0);
        VZAppend32(centralData, 0);
        VZAppend32(centralData, [entry[@"offset"] unsignedIntValue]);
        [centralData appendData:name];
    }
    uint32_t centralSize = (uint32_t)centralData.length;
    VZAppend32(centralData, 0x06054b50);
    VZAppend16(centralData, 0); VZAppend16(centralData, 0);
    VZAppend16(centralData, (uint16_t)central.count);
    VZAppend16(centralData, (uint16_t)central.count);
    VZAppend32(centralData, centralSize); VZAppend32(centralData, centralOffset);
    VZAppend16(centralData, 0);
    [archive writeData:centralData];
    [archive synchronizeFile];
    [archive closeFile];
    chmod(path.fileSystemRepresentation, 0600);
    return [NSURL fileURLWithPath:path];
}
