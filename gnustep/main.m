#import <AppKit/AppKit.h>
#import "Controller.h"

int main(int argc, const char *argv[])
{
  @autoreleasepool {
    NSApplication *app = [NSApplication sharedApplication];
    Controller *c = [Controller new];
    [app setDelegate:c];
    [app run];
  }
  return 0;
}
