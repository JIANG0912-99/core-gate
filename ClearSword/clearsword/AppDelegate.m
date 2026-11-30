#import "AppDelegate.h"
#import "poc.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>

#define DS_LOG_MAX_LINES 2000

static UITextView *gLogView = nil;
static int gPipeFd[2] = {-1, -1};
static pthread_t gReaderThread;

static void *ds_log_reader(void *arg) {
    (void)arg;
    char buf[4096];
    while (1) {
        ssize_t n = read(gPipeFd[0], buf, sizeof(buf) - 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        buf[n] = '\0';
        NSString *s = [NSString stringWithUTF8String:buf];
        if (!s) continue;
        dispatch_async(dispatch_get_main_queue(), ^{
            UITextView *tv = gLogView;
            if (!tv) return;
            [tv insertText:s];
            NSString *cur = tv.text;
            if (cur.length > 0) {
                if ([[cur componentsSeparatedByString:@"\n"] count] > DS_LOG_MAX_LINES) {
                    tv.text = @"(log truncated)\n";
                }
                if (tv.text.length > 0) {
                [tv scrollRangeToVisible:NSMakeRange(tv.text.length - 1, 1)];
            }
            }
        });
    }
    return NULL;
}

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application
        didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {

    UIViewController *vc = [[UIViewController alloc] init];
    vc.view.backgroundColor = [UIColor blackColor];

    gLogView = [[UITextView alloc] initWithFrame:vc.view.bounds];
    gLogView.backgroundColor = [UIColor blackColor];
    gLogView.textColor = [UIColor greenColor];
    gLogView.font = [UIFont fontWithName:@"Menlo" size:10];
    gLogView.editable = NO;
    gLogView.selectable = YES;
    gLogView.scrollEnabled = YES;
    gLogView.alwaysBounceVertical = YES;
    gLogView.autoresizingMask = UIViewAutoresizingFlexibleWidth |
                                UIViewAutoresizingFlexibleHeight;
    [vc.view addSubview:gLogView];

    fflush(stdout);
    fflush(stderr);

    if (pipe(gPipeFd) == 0) {
        dup2(gPipeFd[1], STDOUT_FILENO);
        dup2(gPipeFd[1], STDERR_FILENO);
        close(gPipeFd[1]);
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);

        pthread_create(&gReaderThread, NULL, ds_log_reader, NULL);
        pthread_detach(gReaderThread);
    }

    // 延迟一个 runloop 设 root（兜底：主方案是 Info.plist 已删 UIMainStoryboardFile）
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *w = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
        w.rootViewController = vc;
        self.window = w;
        [w makeKeyAndVisible];
    });

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        int ret = clearsword_run();
        printf("\n=== clearsword_run() returned %d ===\n", ret);
    });

    return YES;
}

- (void)applicationWillResignActive:(UIApplication *)application {}
- (void)applicationDidEnterBackground:(UIApplication *)application {}
- (void)applicationWillEnterForeground:(UIApplication *)application {}
- (void)applicationDidBecomeActive:(UIApplication *)application {}
- (void)applicationWillTerminate:(UIApplication *)application {}

@end
