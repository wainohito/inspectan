#import <Foundation/Foundation.h>

/* Talks to the inspectan socket service, reads/writes the per-user settings shared with
 * inspectan-agent, writes the systemd --user timer and runs the privileged helper. */
@interface Service : NSObject
+ (NSDictionary *)query:(NSString *)cmd;
+ (NSMutableDictionary *)loadSettings;
+ (BOOL)saveSettings:(NSDictionary *)settings;
+ (NSString *)applySchedule:(NSDictionary *)schedule;
+ (NSString *)nextRun;
+ (NSString *)onCalendar:(NSDictionary *)schedule;
+ (NSString *)agentPath;
+ (NSTask *)spawnAgent:(NSArray *)args;
/* Run inspectan-helper as root via sudo, feeding `password` on stdin. Blocks; call off the
 * main thread. Returns the exit status and fills `output`. */
+ (int)runHelper:(NSArray *)args password:(NSString *)password output:(NSString **)output;
+ (NSString *)wmAutostart;
@end
