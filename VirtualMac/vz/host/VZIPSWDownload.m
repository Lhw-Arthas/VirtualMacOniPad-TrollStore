#import "VZIPSWDownload.h"
#import "VZAppSettings.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const int64_t VZChunkBytes = 64LL * 1024 * 1024;

static NSError *VZDownloadError(NSInteger code)
{
    return [NSError errorWithDomain:NSURLErrorDomain code:code userInfo:nil];
}

static NSError *VZFileError(int code)
{
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:code userInfo:nil];
}

// Ranges are half-open internally. The single-stream path can start with
// an unknown length. Each task has its own cursor for short-read retries.
@interface VZIPSWPart : NSObject {
@public
    int64_t cursor;
    int64_t end;
    NSUInteger retries;
    BOOL accepted;
}
@end

@implementation VZIPSWPart
@end

@interface VZIPSWDownload () <NSURLSessionDataDelegate>
@property(atomic, readwrite) int64_t countOfBytesReceived;
@property(atomic, readwrite) int64_t countOfBytesExpectedToReceive;
@property(atomic, assign, getter=isCancelled) BOOL cancelled;
@end

@implementation VZIPSWDownload {
    NSURL *_url;
    NSString *_destination;
    NSString *_temporary;
    void (^_completion)(NSError *);
    NSURLSession *_session;
    NSOperationQueue *_queue;
    NSMutableDictionary<NSNumber *, VZIPSWPart *> *_parts;
    NSString *_etag;
    int64_t _next;
    int _fd;
    NSUInteger _concurrency;
    BOOL _parallel;
    BOOL _finished;
}

- (instancetype)initWithURL:(NSURL *)url
                destination:(NSString *)destination
               expectedSize:(int64_t)expectedSize
                concurrency:(NSUInteger)concurrency
                 completion:(void (^)(NSError *))completion
{
    if ((self = [super init])) {
        _url = [url copy];
        _destination = [destination copy];
        _temporary = [[destination.stringByDeletingLastPathComponent
            stringByAppendingPathComponent:[NSString stringWithFormat:@".%@.ipsw.part",
                NSUUID.UUID.UUIDString]] copy];
        _completion = [completion copy];
        _fd = -1;
        _parts = [[NSMutableDictionary alloc] init];
        _queue = [[NSOperationQueue alloc] init];
        _queue.maxConcurrentOperationCount = 1;
        self.countOfBytesExpectedToReceive = expectedSize > 0 ? expectedSize : -1;
        _concurrency = MIN(MAX(concurrency, (NSUInteger)1), (NSUInteger)VZIPSWMaxConcurrency);
        _parallel = _concurrency > 1 && expectedSize > 1;
    }
    return self;
}

// All network callbacks, range bookkeeping and file I/O are serialized on
// _queue. A cancelled session may still enqueue callbacks from an old range.
- (void)finish:(NSError *)error
{
    if (_finished)
        return;
    _finished = YES;
    [_parts removeAllObjects];
    [_session invalidateAndCancel];
    BOOL created = _fd >= 0;
    if (created) {
        if (!error && !self.isCancelled) {
            struct stat info;
            unsigned char header[4];
            int64_t expected = self.countOfBytesExpectedToReceive;
            if (fstat(_fd, &info) != 0)
                error = VZFileError(errno);
            else if (info.st_size != self.countOfBytesReceived ||
                     (expected > 0 && info.st_size != expected) ||
                     pread(_fd, header, sizeof(header), 0) != sizeof(header) ||
                     memcmp(header, "PK\003\004", 4) != 0)
                error = VZDownloadError(NSURLErrorCannotDecodeRawData);
            else if (fsync(_fd) != 0)
                error = VZFileError(errno);
        }
        if (close(_fd) != 0 && !error)
            error = VZFileError(errno);
        _fd = -1;
    }
    // Serialize the final rename with cancellation on the main queue.
    dispatch_async(dispatch_get_main_queue(), ^{
        NSError *result = self.isCancelled ? VZDownloadError(NSURLErrorCancelled) : error;
        if (!result && rename(_temporary.fileSystemRepresentation,
                              _destination.fileSystemRepresentation) != 0)
            result = VZFileError(errno);
        if (result && created)
            unlink(_temporary.fileSystemRepresentation);
        _completion(result);
        [_completion release];
        _completion = nil;
    });
}

- (void)requestPart:(VZIPSWPart *)part
{
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:_url
        cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:60];
    [request setValue:@"identity" forHTTPHeaderField:@"Accept-Encoding"];
    if (_parallel) {
        NSString *range = [NSString stringWithFormat:@"bytes=%lld-%lld",
            (long long)part->cursor, (long long)(part->end - 1)];
        [request setValue:range forHTTPHeaderField:@"Range"];
        if (_etag)
            [request setValue:_etag forHTTPHeaderField:@"If-Range"];
    }
    NSURLSessionDataTask *task = [_session dataTaskWithRequest:request];
    part->accepted = NO;
    _parts[@(task.taskIdentifier)] = part;
    [task resume];
}

- (void)startPartAt:(int64_t)start end:(int64_t)end
{
    VZIPSWPart *part = [[[VZIPSWPart alloc] init] autorelease];
    part->cursor = start;
    part->end = end;
    [self requestPart:part];
}

- (void)fillSlots
{
    int64_t total = self.countOfBytesExpectedToReceive;
    while (_parts.count < _concurrency && _next < total && !self.isCancelled) {
        int64_t start = _next;
        _next += MIN(VZChunkBytes, total - _next);
        [self startPartAt:start end:_next];
    }
}

- (void)startSession
{
    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.HTTPMaximumConnectionsPerHost = _parallel ? (NSInteger)_concurrency : 1;
    config.URLCache = nil;
    config.timeoutIntervalForResource = 7 * 24 * 60 * 60;
    _session = [[NSURLSession sessionWithConfiguration:config delegate:self
                                       delegateQueue:_queue] retain];
    // Check a single byte first. The 206 response must bind all later ranges
    // to the same representation. A 200 here can be consumed as one stream.
    _next = _parallel ? 1 : 0;
    [self startPartAt:0 end:_parallel ? 1 : self.countOfBytesExpectedToReceive];
}

- (void)resume
{
    [_queue addOperationWithBlock:^{
        if (_finished || _session)
            return;
        _fd = open(_temporary.fileSystemRepresentation,
                   O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR, 0600);
        if (_fd < 0)
            [self finish:VZFileError(errno)];
        else if (self.isCancelled)
            [self finish:VZDownloadError(NSURLErrorCancelled)];
        else
            [self startSession];
    }];
}

- (void)cancel
{
    self.cancelled = YES;
    [_queue addOperationWithBlock:^{
        [self finish:VZDownloadError(NSURLErrorCancelled)];
    }];
}

- (void)restartSingleStream
{
    [_parts removeAllObjects];
    [_session invalidateAndCancel];
    [_session release];
    _session = nil;
    _parallel = NO;
    self.countOfBytesReceived = 0;
    if (ftruncate(_fd, 0) != 0) {
        [self finish:VZFileError(errno)];
        return;
    }
    [self startSession];
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task
    didReceiveResponse:(NSURLResponse *)response
     completionHandler:(void (^)(NSURLSessionResponseDisposition))reply
{
    VZIPSWPart *part = _parts[@(task.taskIdentifier)];
    if (session != _session || !part || self.isCancelled) {
        reply(NSURLSessionResponseCancel);
        return;
    }
    NSHTTPURLResponse *http = [response isKindOfClass:NSHTTPURLResponse.class]
        ? (NSHTTPURLResponse *)response : nil;
    int64_t length = response.expectedContentLength;
    int64_t total = self.countOfBytesExpectedToReceive;
    NSString *encoding = [http valueForHTTPHeaderField:@"Content-Encoding"];
    BOOL identity = !encoding.length || [encoding caseInsensitiveCompare:@"identity"] == NSOrderedSame;
    if (_parallel && !_etag && http.statusCode == 200) {
        _parallel = NO;
        part->end = total;
    }
    if (_parallel) {
        NSString *range = [NSString stringWithFormat:@"bytes %lld-%lld/%lld",
            (long long)part->cursor, (long long)(part->end - 1), (long long)total];
        NSString *tag = [http valueForHTTPHeaderField:@"ETag"];
        BOOL valid = http.statusCode == 206 && identity &&
            [[http valueForHTTPHeaderField:@"Content-Range"] isEqualToString:range] &&
            (length < 0 || length == part->end - part->cursor) &&
            tag.length >= 2 && [tag hasPrefix:@"\""] && [tag hasSuffix:@"\""] &&
            (!_etag || [_etag isEqualToString:tag]);
        if (!valid) {
            reply(NSURLSessionResponseCancel);
            [self restartSingleStream];
            return;
        }
        if (!_etag)
            _etag = [tag copy];
    } else {
        if (http.statusCode != 200 || !identity || length == 0 ||
            [http valueForHTTPHeaderField:@"Content-Range"] ||
            (total > 0 && length > 0 && length != total)) {
            reply(NSURLSessionResponseCancel);
            [self finish:VZDownloadError(NSURLErrorBadServerResponse)];
            return;
        }
        if (total < 0 && length > 0) {
            self.countOfBytesExpectedToReceive = length;
            part->end = length;
        }
    }
    part->accepted = YES;
    reply(NSURLSessionResponseAllow);
}

- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task
    didReceiveData:(NSData *)data
{
    VZIPSWPart *part = _parts[@(task.taskIdentifier)];
    if (session != _session || !part || self.isCancelled)
        return;
    if (!part->accepted ||
        (part->end >= 0 && data.length > (uint64_t)(part->end - part->cursor))) {
        [self finish:VZDownloadError(NSURLErrorBadServerResponse)];
        return;
    }
    const uint8_t *bytes = data.bytes;
    NSUInteger left = data.length;
    while (left) {
        ssize_t count = pwrite(_fd, bytes, left, part->cursor);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            [self finish:VZFileError(count < 0 ? errno : EIO)];
            return;
        }
        bytes += count;
        left -= count;
        part->cursor += count;
    }
    self.countOfBytesReceived += (int64_t)data.length;
}

- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task
    didCompleteWithError:(NSError *)error
{
    NSNumber *key = @(task.taskIdentifier);
    VZIPSWPart *part = [[_parts[key] retain] autorelease];
    if (session != _session || !part || self.isCancelled)
        return;
    [_parts removeObjectForKey:key];
    if (error || !part->accepted || (part->end >= 0 && part->cursor != part->end)) {
        BOOL transient = !error || ([error.domain isEqualToString:NSURLErrorDomain] &&
            (error.code == NSURLErrorTimedOut || error.code == NSURLErrorNetworkConnectionLost ||
             error.code == NSURLErrorCannotConnectToHost));
        if (_parallel && transient && part->cursor < part->end && part->retries < 2) {
            part->retries++;
            [self requestPart:part];
        } else if (_parallel && !_etag) {
            [self restartSingleStream];
        } else {
            [self finish:error ?: VZDownloadError(NSURLErrorNetworkConnectionLost)];
        }
        return;
    }
    if (_parallel)
        [self fillSlots];
    if (!_parts.count)
        [self finish:nil];
}

- (void)dealloc
{
    [_url release];
    [_destination release];
    [_temporary release];
    [_completion release];
    [_session release];
    [_queue release];
    [_parts release];
    [_etag release];
    [super dealloc];
}
@end
