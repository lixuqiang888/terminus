#import "target_profile.h"
#import "debug.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>

static NSString *SystemValue(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

static NSString *DocumentsDirectory(void) {
    NSArray<NSURL *> *urls = [[NSFileManager defaultManager]
        URLsForDirectory:NSDocumentDirectory
               inDomains:NSUserDomainMask];
    return urls.firstObject.path ?: NSTemporaryDirectory();
}

static NSString *KernelcachePath(void) {
    return [DocumentsDirectory()
        stringByAppendingPathComponent:@"kernelcache.im4p"];
}

// The exact pair this standalone checker was prepared for. Informational only:
// the profile table remains the sole source of truth for support.
static NSString *const kExpectedMachine = @"iPhone16,2";
static NSString *const kExpectedBuild = @"24C101";

@interface TargetCheckViewController : UIViewController
@property(nonatomic, strong) UITextView *output;
@property(nonatomic, strong) NSMutableString *logText;
@property(nonatomic, copy) NSArray<UIButton *> *buttons;
@property(nonatomic, assign) BOOL busy;
@end

@implementation TargetCheckViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    NSString *machine = SystemValue("hw.machine");
    NSString *build = SystemValue("kern.osversion");
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);
    NSString *ios = UIDevice.currentDevice.systemVersion;
    BOOL expected = [machine isEqualToString:kExpectedMachine] &&
                    [build isEqualToString:kExpectedBuild];

    NSMutableString *header = [NSMutableString stringWithFormat:
        @"Terminus Target Check\n\nDevice: %@\nBuild: %@\niOS: %@\n\n"
         "Expected: %@ / %@ (%@)\n\n%@\n\n",
        machine, build, ios, kExpectedMachine, kExpectedBuild,
        expected ? @"MATCH" : @"NO MATCH",
        profile ? [NSString stringWithFormat:@"PROFILE FOUND: %@",
            KRWTargetProfileName(profile)] : @"NO PROFILE"];
    for (NSString *line in TerminusDebugInfoLines()) {
        [header appendFormat:@"%@\n", line];
    }
    [header appendString:
        @"\nNo kernel initialization or I/O is performed. The probes below are "
         "read-only: they exercise the freed-page trigger and the KASLR slide "
         "resolver.\n\n"];
    self.logText = header;

    UITextView *output = [UITextView new];
    output.translatesAutoresizingMaskIntoConstraints = NO;
    output.backgroundColor = UIColor.blackColor;
    output.textColor = UIColor.whiteColor;
    output.font = [UIFont monospacedSystemFontOfSize:13
                                            weight:UIFontWeightRegular];
    output.editable = NO;
    output.text = self.logText;
    self.output = output;
    [self.view addSubview:output];

    UIButton *leak = [self buttonWithTitle:@"LEAK PROBE"
                                    action:@selector(leakTapped)];
    UIButton *fetch = [self buttonWithTitle:@"FETCH KERNELCACHE"
                                     action:@selector(fetchTapped)];
    UIButton *kaslr = [self buttonWithTitle:@"KASLR RESOLVE 60s"
                                     action:@selector(kaslrTapped)];
    UIButton *share = [self buttonWithTitle:@"SHARE LOG"
                                     action:@selector(shareTapped:)];
    self.buttons = @[leak, fetch, kaslr, share];

    UIStackView *row1 = [[UIStackView alloc]
        initWithArrangedSubviews:@[leak, fetch]];
    row1.axis = UILayoutConstraintAxisHorizontal;
    row1.distribution = UIStackViewDistributionFillEqually;
    row1.spacing = 8;
    UIStackView *row2 = [[UIStackView alloc]
        initWithArrangedSubviews:@[kaslr, share]];
    row2.axis = UILayoutConstraintAxisHorizontal;
    row2.distribution = UIStackViewDistributionFillEqually;
    row2.spacing = 8;

    UIStackView *panel = [[UIStackView alloc]
        initWithArrangedSubviews:@[row1, row2]];
    panel.axis = UILayoutConstraintAxisVertical;
    panel.spacing = 8;
    panel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:panel];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [output.topAnchor constraintEqualToAnchor:safe.topAnchor constant:8],
        [output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                             constant:12],
        [output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                              constant:-12],
        [output.bottomAnchor constraintEqualToAnchor:panel.topAnchor
                                             constant:-8],
        [panel.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                            constant:12],
        [panel.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                             constant:-12],
        [panel.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                           constant:-8],
    ]];
}

- (UIButton *)buttonWithTitle:(NSString *)title action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont monospacedSystemFontOfSize:13
                                                     weight:UIFontWeightSemibold];
    b.backgroundColor = [UIColor colorWithWhite:0.18 alpha:1.0];
    b.layer.cornerRadius = 8;
    b.contentEdgeInsets = UIEdgeInsetsMake(12, 6, 12, 6);
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)setBusy:(BOOL)busy {
    _busy = busy;
    for (UIButton *b in self.buttons) b.enabled = !busy;
}

- (void)appendLog:(NSString *)line {
    if (!line.length) return;
    if (!NSThread.isMainThread) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self appendLog:line];
        });
        return;
    }
    NSString *text = line;
    while (text.length && [text hasSuffix:@"\n"]) {
        text = [text substringToIndex:text.length - 1];
    }
    [self.logText appendFormat:@"%@\n", text];
    self.output.text = self.logText;
    [self.output scrollRangeToVisible:NSMakeRange(self.logText.length, 0)];
}

- (void)persistLog {
    NSString *path = [DocumentsDirectory()
        stringByAppendingPathComponent:@"terminus-debug.log"];
    [self.logText writeToFile:path
                   atomically:YES
                     encoding:NSUTF8StringEncoding
                        error:NULL];
}

- (void)leakTapped {
    if (self.busy) return;
    self.busy = YES;
    NSString *docs = DocumentsDirectory();
    [self appendLog:@"\n== LEAK PROBE (8 s) =="];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *summary = TerminusDebugLeakProbe(docs, 8.0,
            ^(NSString *line) { [self appendLog:line]; });
        [self appendLog:summary];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self persistLog];
            self.busy = NO;
        });
    });
}

- (void)fetchTapped {
    if (self.busy) return;
    self.busy = YES;
    NSString *path = KernelcachePath();
    [self appendLog:@"\n== FETCH KERNELCACHE =="];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL ok = TerminusDebugFetchKernelcache(path,
            ^(NSString *line) { [self appendLog:line]; });
        [self appendLog:ok ? @"KERNELCACHE: ready" : @"KERNELCACHE: not available"];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self persistLog];
            self.busy = NO;
        });
    });
}

- (void)kaslrTapped {
    if (self.busy) return;
    NSString *kc = KernelcachePath();
    if (![[NSFileManager defaultManager] fileExistsAtPath:kc]) {
        [self appendLog:@"KASLR RESOLVE: no kernelcache yet - run FETCH KERNELCACHE first"];
        return;
    }
    self.busy = YES;
    NSString *docs = DocumentsDirectory();
    [self appendLog:@"\n== KASLR RESOLVE (60 s) =="];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *summary = TerminusDebugResolveKASLR(kc, docs, 60,
            ^(NSString *line) { [self appendLog:line]; }, NULL);
        [self appendLog:summary];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self persistLog];
            self.busy = NO;
        });
    });
}

- (void)shareTapped:(UIButton *)sender {
    [self persistLog];
    UIActivityViewController *vc = [[UIActivityViewController alloc]
        initWithActivityItems:@[self.logText]
        applicationActivities:nil];
    UIPopoverPresentationController *popover = vc.popoverPresentationController;
    if (popover) {
        popover.sourceView = sender;
        popover.sourceRect = sender.bounds;
    }
    [self presentViewController:vc animated:YES completion:nil];
}

@end

@interface TargetCheckSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation TargetCheckSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options {
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [TargetCheckViewController new];
    [self.window makeKeyAndVisible];
}

@end

@interface TargetCheckAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TargetCheckAppDelegate
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(TargetCheckAppDelegate.class));
    }
}
