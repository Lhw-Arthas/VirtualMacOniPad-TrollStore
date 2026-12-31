#ifndef VZ_MEMORY_POLICY_H
#define VZ_MEMORY_POLICY_H

// The C launcher checks the same fixed restore size as both Objective-C hosts.
#define VZ_RESTORE_MEMORY_BYTES (4ULL << 30)

#ifdef __OBJC__
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <math.h>

static NSString * const VZMemorySizeKey = @"MemorySize";
#define VZ_MINIMUM_MEMORY_BYTES (2ULL << 30)

// The editor cannot go below 2 GiB. On a host too small for that minimum
// or the fixed restore size, refuse to start with less than 1 GiB left.
static inline BOOL VZCanFitMemorySize(uint64_t bytes)
{
    return (bytes >> 30) < (NSProcessInfo.processInfo.physicalMemory >> 30);
}

static inline uint64_t VZDeviceMemoryLimit(void)
{
    // Count only whole GiB. Reserve two for iPadOS and graphics where
    // possible, including devices that report less than their nominal RAM.
    uint64_t hostGiB = NSProcessInfo.processInfo.physicalMemory >> 30;
    uint64_t availableGiB = hostGiB > 2 ? hostGiB - 2 : 0;
    return MAX(VZ_MINIMUM_MEMORY_BYTES, MIN(12ULL, availableGiB) << 30);
}

static inline uint64_t VZDefaultMemorySize(void)
{
    uint64_t hostGiB = NSProcessInfo.processInfo.physicalMemory >> 30;
    uint64_t preferredGiB = hostGiB >= 12 ? 8 : 4;
    return MIN(preferredGiB << 30, VZDeviceMemoryLimit());
}

static inline uint64_t VZMemorySizeForOptions(NSDictionary *options)
{
    id number = options[VZMemorySizeKey];
    if (![number isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)number) == CFBooleanGetTypeID())
        return VZDefaultMemorySize();

    // A plist can contain a signed or floating-point value. Bound it before
    // converting to unsigned bytes and match the editor's whole-GiB step.
    double bytes = [number doubleValue];
    if (!isfinite(bytes) || bytes <= 0)
        return VZDefaultMemorySize();
    uint64_t limit = VZDeviceMemoryLimit();
    if (bytes >= limit)
        return limit;
    return MAX(VZ_MINIMUM_MEMORY_BYTES, ((uint64_t)bytes >> 30) << 30);
}

static inline void VZNormalizeMemorySize(NSMutableDictionary *options)
{
    options[VZMemorySizeKey] = @(VZMemorySizeForOptions(options));
}
#endif
#endif
