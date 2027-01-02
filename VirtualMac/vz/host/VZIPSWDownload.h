#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Start, cancel and completion run on the main queue. A partial image is never
// visible at the install path, even if the last range finishes first.
@interface VZIPSWDownload : NSObject
@property(atomic, readonly) int64_t countOfBytesReceived;
@property(atomic, readonly) int64_t countOfBytesExpectedToReceive;

- (instancetype)initWithURL:(NSURL *)url
                destination:(NSString *)destination
               expectedSize:(int64_t)expectedSize
                concurrency:(NSUInteger)concurrency
                 completion:(void (^)(NSError * _Nullable error))completion;
- (void)resume;
- (void)cancel;
@end

NS_ASSUME_NONNULL_END
