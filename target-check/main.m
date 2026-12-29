#import "target_profile.h"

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

@interface TargetCheckViewController : UIViewController
@end

@implementation TargetCheckViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    NSString *machine = SystemValue("hw.machine");
    NSString *build = SystemValue("kern.osversion");
    const KRWTargetProfile *profile = KRWTargetProfileFind(machine, build);

    UITextView *output = [UITextView new];
    output.translatesAutoresizingMaskIntoConstraints = NO;
    output.backgroundColor = UIColor.blackColor;
    output.textColor = UIColor.whiteColor;
    output.font = [UIFont monospacedSystemFontOfSize:16
                                            weight:UIFontWeightRegular];
    output.editable = NO;
    output.text = [NSString stringWithFormat:
        @"Terminus Target Check\n\nDevice: %@\nBuild: %@\n\n%@\n\n%@",
        machine, build,
        profile ? [NSString stringWithFormat:@"PROFILE FOUND: %@",
            KRWTargetProfileName(profile)] : @"NO PROFILE",
        @"This checks only the exact device/build profile table. It does not test the OS vulnerability. No kernel initialization or I/O is performed."];
    [self.view addSubview:output];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [output.topAnchor constraintEqualToAnchor:safe.topAnchor constant:24],
        [output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                             constant:20],
        [output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                              constant:-20],
        [output.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                            constant:-20],
    ]];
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
