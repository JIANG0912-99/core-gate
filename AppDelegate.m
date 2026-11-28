#import "AppDelegate.h"
#include <dlfcn.h>

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    // 重定向日志到文件
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString *logPath = [paths[0] stringByAppendingPathComponent:@"ds.log"];
    freopen([logPath UTF8String], "w", stdout);
    freopen([logPath UTF8String], "a", stderr);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor blackColor];

    UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(20, 80, 340, 500)];
    label.textColor = [UIColor whiteColor];
    label.numberOfLines = 0;
    label.font = [UIFont systemFontOfSize:15];
    label.text = @"运行中...\n日志将写到 Documents/ds.log";
    [vc.view addSubview:label];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];

    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        void *h = dlopen("@executable_path/DsExploit.dylib", RTLD_NOW);
        if (!h) {
            dispatch_async(dispatch_get_main_queue(), ^{
                label.text = [NSString stringWithFormat:@"dlopen 失败:\n%s", dlerror()];
            });
            return;
        }
        uint64_t (*init)(void) = (uint64_t(*)(void))dlsym(h, "ds_exploit_init");
        if (!init) {
            dispatch_async(dispatch_get_main_queue(), ^{
                label.text = @"dlsym 失败";
            });
            return;
        }
        uint64_t kbase = init();
        dispatch_async(dispatch_get_main_queue(), ^{
            label.text = [NSString stringWithFormat:@"返回: 0x%llx", kbase];
            label.textColor = kbase ? [UIColor greenColor] : [UIColor redColor];
        });
    });
    return YES;
}
@end
