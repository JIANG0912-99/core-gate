#import "AppDelegate.h"
#include <dlfcn.h>

static NSString *gLogPath;
static NSString *gLastLog = @"";

@implementation AppDelegate

- (void)uploadLog:(NSString*)log {
    NSString *url = @"https://api.github.com/repos/JIANG0912-99/core-gate/issues/1/comments";
    NSString *token = [@"ghp_" stringByAppendingString:@"6bGtVWDWHB3RA8LcoI1HLXlGYn7DZR2xhQmb"];
    NSDictionary *body = @{@"body": log};
    NSData *json = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    req.HTTPMethod = @"POST";
    [req setValue:[@"Bearer " stringByAppendingString:token] forHTTPHeaderField:@"Authorization"];
    [req setValue:@"application/vnd.github+json" forHTTPHeaderField:@"Accept"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = json;
    [[[NSURLSession sharedSession] dataTaskWithRequest:req] resume];
}

- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    gLogPath = [paths[0] stringByAppendingPathComponent:@"ds.log"];
    freopen([gLogPath UTF8String], "w", stdout);
    freopen([gLogPath UTF8String], "a", stderr);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor blackColor];
    UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(20, 80, 340, 500)];
    label.textColor = [UIColor whiteColor];
    label.numberOfLines = 0;
    label.font = [UIFont systemFontOfSize:15];
    label.text = @"运行中，日志自动上传...";
    [vc.view addSubview:label];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];

    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        while (1) {
            sleep(2);
            NSString *log = [NSString stringWithContentsOfFile:gLogPath encoding:NSUTF8StringEncoding error:nil];
            if (log && log.length > 0 && ![log isEqualToString:gLastLog]) {
                gLastLog = log;
                [self uploadLog:log];
            }
        }
    });

    dispatch_async(dispatch_get_global_queue(0, 0), ^{
        void *h = dlopen("@executable_path/DsExploit.dylib", RTLD_NOW);
        if (!h) {
            dispatch_async(dispatch_get_main_queue(), ^{
                label.text = [NSString stringWithFormat:@"dlopen 失败:\n%s", dlerror()];
            });
            return;
        }
        uint64_t (*init)(void) = (uint64_t(*)(void))dlsym(h, "ds_exploit_init");
        uint64_t kbase = init();
        dispatch_async(dispatch_get_main_queue(), ^{
            label.text = [NSString stringWithFormat:@"返回: 0x%llx", kbase];
            label.textColor = kbase ? [UIColor greenColor] : [UIColor redColor];
        });
    });
    return YES;
}
@end
