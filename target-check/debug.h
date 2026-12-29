#import <Foundation/Foundation.h>

#import "kaslr_slide.h"

NS_ASSUME_NONNULL_BEGIN

// Log sink used by the probes below. May be called from any thread.
typedef void (^TerminusDebugLog)(NSString *line);

// Facts that identify the running build, one "key: value" line each.
NSArray<NSString *> *TerminusDebugInfoLines(void);

// Runs the truncated-LZFSE freed-page trigger in `directory` for up to
// `seconds` and returns a one-line verdict. Read-only: it writes only a
// temporary file inside `directory`.
NSString *TerminusDebugLeakProbe(NSString *directory, NSTimeInterval seconds,
                                 TerminusDebugLog log);

// Downloads this device's exact-build kernelcache into `outPath`.
BOOL TerminusDebugFetchKernelcache(NSString *outPath, TerminusDebugLog log);

// Runs the freed-page KASLR resolver against `kernelcachePath`. The caller
// must keep `kernelcachePath` on disk for the duration of the call.
NSString *TerminusDebugResolveKASLR(NSString *kernelcachePath,
                                    NSString *directory,
                                    unsigned timeoutSeconds,
                                    TerminusDebugLog log,
                                    KSLideStatus * _Nullable outStatus);

NS_ASSUME_NONNULL_END
