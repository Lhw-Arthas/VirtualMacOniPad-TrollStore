#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT NSString * const VZSettingsDidChangeNotification;
FOUNDATION_EXPORT NSString * const VZLibraryLayoutKey;
FOUNDATION_EXPORT NSString * const VZAutoBootVMPathKey;
FOUNDATION_EXPORT NSString * const VZAutoBootVMIdentifierKey;
FOUNDATION_EXPORT NSString * const VZKeyboardShortcutCaptureKey;
FOUNDATION_EXPORT NSString * const VZSystemGestureSuppressionKey;
FOUNDATION_EXPORT NSString * const VZMultitaskingGestureSuppressionKey;
FOUNDATION_EXPORT NSString * const VZHomeIndicatorSuppressionKey;
FOUNDATION_EXPORT NSString * const VZShowStatusLabelKey;
FOUNDATION_EXPORT NSString * const VZAutoDeleteRestoreImageKey;
FOUNDATION_EXPORT NSString * const VZIPSWParallelDownloadsKey;
FOUNDATION_EXPORT NSString * const VZIPSWConcurrencyKey;
enum { VZIPSWDefaultConcurrency = 4, VZIPSWMaxConcurrency = 32 };
FOUNDATION_EXPORT NSString * const VZHUDVisibilityKey;
FOUNDATION_EXPORT NSString * const VZHUDCornerKey;
FOUNDATION_EXPORT NSString * const VZExternalDisplayEnabledKey;
FOUNDATION_EXPORT NSString * const VZDisplayScalingKey;
FOUNDATION_EXPORT NSString * const VZTouchDoubleTapAccommodationKey;
FOUNDATION_EXPORT NSString * const VZTouchTwoFingerScrollingKey;
FOUNDATION_EXPORT NSString * const VZTouchTwoFingerRightClickKey;
FOUNDATION_EXPORT NSString * const VZTouchLongPressRightClickKey;
FOUNDATION_EXPORT NSString * const VZShowCursorWhenUsingTouchKey;
FOUNDATION_EXPORT NSString * const VZKeyboardCrashWorkaroundKey;
FOUNDATION_EXPORT NSString * const VZExternalDisplayScrollFixKey;
FOUNDATION_EXPORT NSString * const VZScrollingSpeedKey;
FOUNDATION_EXPORT NSString * const VZHUDOpacityKey;
FOUNDATION_EXPORT NSString * const VZDebugLoggingKey;
FOUNDATION_EXPORT NSString * const VZGamepadRelayEnabledKey;
FOUNDATION_EXPORT NSString * const VZGamepadDestinationKey;
FOUNDATION_EXPORT NSString * const VZGamepadTransportKey;
FOUNDATION_EXPORT NSString * const VZGamepadTransportVirtioSocket;
FOUNDATION_EXPORT NSString * const VZGamepadTransportUDP;
FOUNDATION_EXPORT NSString * const VZDebugLoggingModeOff;
FOUNDATION_EXPORT NSString * const VZDebugLoggingModeNextBoot;
FOUNDATION_EXPORT NSString * const VZDebugLoggingModeAlways;

BOOL VZIPSWParallelDownloadsEnabled(void);
NSUInteger VZIPSWDownloadConcurrency(void);
BOOL VZConsumeDebugLoggingForBoot(void);
void VZEnableDebugLoggingForNextBoot(void);

@interface VZAppSettings : NSObject
+ (instancetype)sharedSettings;
- (BOOL)boolForKey:(NSString *)key;
- (nullable NSString *)stringForKey:(NSString *)key;
- (void)setBool:(BOOL)value forKey:(NSString *)key;
- (void)setString:(nullable NSString *)value forKey:(NSString *)key;
- (void)resetToDefaults;
- (NSDictionary *)dictionaryRepresentation;
@end

NS_ASSUME_NONNULL_END
