#import "AppDelegate.h"
#include <dlfcn.h>

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor blackColor];

    UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(20, 80, 340, 500)];
    label.textColor = [UIColor whiteColor];
    label.numberOfLines = 0;
    label.font = [UIFont systemFontOfSize:15];
    label.text = @"加载 exploit...\n（可能需几十秒，请等待）";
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
                label.text = @"dlsym ds_exploit_init 失败";
            });
            return;
        }
        uint64_t kbase = init();
        dispatch_async(dispatch_get_main_queue(), ^{
            if (kbase) {
                label.text = [NSString stringWithFormat:@"✅ 成功！\n\nkernel_base = 0x%llx", kbase];
                label.textColor = [UIColor greenColor];
            } else {
                label.text = @"❌ exploit 返回 0（失败）";
                label.textColor = [UIColor redColor];
            }
        });
    });
    return YES;
}
@end
