#import "Service.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static NSString *Env(NSString *k, NSString *def)
{
  NSString *v = [[[NSProcessInfo processInfo] environment] objectForKey:k];
  return [v length] ? v : def;
}

static NSString *ConfigHome(void)
{
  return Env(@"XDG_CONFIG_HOME", [NSHomeDirectory() stringByAppendingPathComponent:@".config"]);
}

static NSString *SettingsPath(void)
{
  return [[ConfigHome() stringByAppendingPathComponent:@"inspectan"] stringByAppendingPathComponent:@"settings.json"];
}

@implementation Service

+ (NSDictionary *)query:(NSString *)cmd
{
  NSString *path = Env(@"INSPECTAN_SOCKET", @"/run/inspectan/inspectan.sock");
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0)
    return nil;
  struct timeval tv = { 10, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  struct sockaddr_un a;
  memset(&a, 0, sizeof a);
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, [path fileSystemRepresentation], sizeof a.sun_path - 1);
  if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
    close(fd);
    return nil;
  }
  NSData *req = [[NSString stringWithFormat:@"{\"cmd\":\"%@\"}\n", cmd] dataUsingEncoding:NSUTF8StringEncoding];
  if (write(fd, [req bytes], [req length]) != (ssize_t)[req length]) {
    close(fd);
    return nil;
  }
  NSMutableData *buf = [NSMutableData data];
  char chunk[65536];
  for (;;) {
    ssize_t n = read(fd, chunk, sizeof chunk);
    if (n <= 0)
      break;
    [buf appendBytes:chunk length:n];
    if (memchr(chunk, '\n', n))
      break;
  }
  close(fd);
  if (![buf length])
    return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:buf options:0 error:NULL];
  return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

+ (NSMutableDictionary *)loadSettings
{
  NSMutableDictionary *s = [NSMutableDictionary dictionaryWithDictionary:@{
    @"ack_mac" : @NO,
    @"ok_seconds" : @5,
    @"indicator" : @"auto",
    @"seen_report" : @"",
  }];
  NSMutableDictionary *sched = [NSMutableDictionary dictionaryWithDictionary:@{
    @"enabled" : @NO, @"frequency" : @"daily", @"weekday" : @0, @"day" : @1, @"hour" : @12, @"minute" : @0
  }];
  NSData *d = [NSData dataWithContentsOfFile:SettingsPath()];
  id obj = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL] : nil;
  if ([obj isKindOfClass:[NSDictionary class]]) {
    [s addEntriesFromDictionary:obj];
    if ([obj[@"schedule"] isKindOfClass:[NSDictionary class]])
      [sched addEntriesFromDictionary:obj[@"schedule"]];
  }
  s[@"schedule"] = sched;
  return s;
}

+ (BOOL)saveSettings:(NSDictionary *)settings
{
  NSString *p = SettingsPath();
  [[NSFileManager defaultManager] createDirectoryAtPath:[p stringByDeletingLastPathComponent]
                            withIntermediateDirectories:YES attributes:nil error:NULL];
  NSData *d = [NSJSONSerialization dataWithJSONObject:settings options:NSJSONWritingPrettyPrinted error:NULL];
  return d && [d writeToFile:p atomically:YES];
}

+ (NSString *)onCalendar:(NSDictionary *)sc
{
  static NSString *days[] = { @"Mon", @"Tue", @"Wed", @"Thu", @"Fri", @"Sat", @"Sun" };
  NSString *t = [NSString stringWithFormat:@"%02d:%02d:00", [sc[@"hour"] intValue], [sc[@"minute"] intValue]];
  NSString *f = sc[@"frequency"];
  if ([f isEqual:@"weekly"])
    return [NSString stringWithFormat:@"%@ *-*-* %@", days[[sc[@"weekday"] intValue] % 7], t];
  if ([f isEqual:@"monthly"])
    return [NSString stringWithFormat:@"*-*-%02d %@", [sc[@"day"] intValue], t];
  return [@"*-*-* " stringByAppendingString:t];
}

static int Run(NSString *launch, NSArray *args, NSString **out)
{
  NSTask *t = [NSTask new];
  NSPipe *p = [NSPipe pipe];
  [t setLaunchPath:launch];
  [t setArguments:args];
  [t setStandardOutput:p];
  [t setStandardError:p];
  @try {
    [t launch];
  } @catch (NSException *e) {
    if (out)
      *out = [e reason];
    return 127;
  }
  NSData *d = [[p fileHandleForReading] readDataToEndOfFile];
  [t waitUntilExit];
  if (out)
    *out = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
  return [t terminationStatus];
}

+ (NSString *)applySchedule:(NSDictionary *)sc
{
  NSString *dir = [[ConfigHome() stringByAppendingPathComponent:@"systemd"] stringByAppendingPathComponent:@"user"];
  [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];
  NSString *svc = [NSString stringWithFormat:@"[Unit]\nDescription=Inspectan scheduled scan\n\n"
                                             @"[Service]\nType=oneshot\nExecStart=%@ scan --scheduled\n",
                                             [self agentPath]];
  NSString *tmr = [NSString stringWithFormat:@"[Unit]\nDescription=Inspectan scheduled scan\n\n"
                                             @"[Timer]\nOnCalendar=%@\nPersistent=true\n\n"
                                             @"[Install]\nWantedBy=timers.target\n",
                                             [self onCalendar:sc]];
  [svc writeToFile:[dir stringByAppendingPathComponent:@"inspectan-scheduled.service"] atomically:YES
          encoding:NSUTF8StringEncoding error:NULL];
  [tmr writeToFile:[dir stringByAppendingPathComponent:@"inspectan-scheduled.timer"] atomically:YES
          encoding:NSUTF8StringEncoding error:NULL];
  NSString *out = nil;
  Run(@"/usr/bin/systemctl", @[ @"--user", @"daemon-reload" ], NULL);
  if ([sc[@"enabled"] boolValue]) {
    if (Run(@"/usr/bin/systemctl", @[ @"--user", @"enable", @"--now", @"inspectan-scheduled.timer" ], &out) != 0)
      return out;
    Run(@"/usr/bin/systemctl", @[ @"--user", @"restart", @"inspectan-scheduled.timer" ], NULL);
  } else {
    Run(@"/usr/bin/systemctl", @[ @"--user", @"disable", @"--now", @"inspectan-scheduled.timer" ], NULL);
  }
  return nil;
}

+ (NSString *)nextRun
{
  NSString *out = nil;
  Run(@"/usr/bin/systemctl",
      @[ @"--user", @"show", @"inspectan-scheduled.timer", @"-p", @"NextElapseUSecRealtime", @"--value" ], &out);
  out = [out stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
  return ([out length] && ![out isEqual:@"n/a"]) ? out : nil;
}

+ (NSString *)agentPath
{
  NSString *a = Env(@"INSPECTAN_AGENT", @"/usr/bin/inspectan-agent");
  return a;
}

+ (NSTask *)spawnAgent:(NSArray *)args
{
  NSTask *t = [NSTask new];
  [t setLaunchPath:[self agentPath]];
  [t setArguments:args];
  @try {
    [t launch];
  } @catch (NSException *e) {
    return nil;
  }
  return t;
}

+ (int)runHelper:(NSArray *)args password:(NSString *)password output:(NSString **)output
{
  NSString *helper = Env(@"INSPECTAN_HELPER", @"/usr/libexec/inspectan/inspectan-helper");
  NSTask *t = [NSTask new];
  NSPipe *in = [NSPipe pipe], *out = [NSPipe pipe];
  [t setLaunchPath:@"/usr/bin/sudo"];
  [t setArguments:[@[ @"-S", @"-k", @"-p", @"", @"--", helper ] arrayByAddingObjectsFromArray:args]];
  [t setStandardInput:in];
  [t setStandardOutput:out];
  [t setStandardError:out];
  @try {
    [t launch];
  } @catch (NSException *e) {
    *output = [e reason];
    return 127;
  }
  NSFileHandle *w = [in fileHandleForWriting];
  [w writeData:[[password stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
  [w closeFile];
  NSData *d = [[out fileHandleForReading] readDataToEndOfFile];
  [t waitUntilExit];
  *output = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] ?: @"";
  return [t terminationStatus];
}

+ (NSString *)wmAutostart
{
  NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:@"GNUstep/Library/WindowMaker/autostart"];
  NSString *cur = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:NULL] ?: @"#!/bin/sh\n";
  if ([cur rangeOfString:@"inspectan-agent"].location == NSNotFound) {
    [[NSFileManager defaultManager] createDirectoryAtPath:[p stringByDeletingLastPathComponent]
                              withIntermediateDirectories:YES attributes:nil error:NULL];
    cur = [[cur stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]]
        stringByAppendingFormat:@"\n%@ login &\n", [self agentPath]];
    if (![cur writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:NULL])
      return nil;
    [[NSFileManager defaultManager] setAttributes:@{ NSFilePosixPermissions : @0755 } ofItemAtPath:p error:NULL];
  }
  return p;
}
@end
