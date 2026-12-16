/* Inspectan.app — GNUstep / NeXTSPACE front end for Inspectan.
 * Same functions as the GTK inspectan-gui: review findings, quarantine / delete / restore,
 * reinstall packages, approve changes, schedule scans. Privileged actions ask for the
 * password in a panel and run inspectan-helper through sudo. */
#import "Controller.h"
#import "Service.h"

static NSString *SevText(NSString *s)
{
  if ([s isEqual:@"critical"])
    return @"重大";
  if ([s isEqual:@"warning"])
    return @"警告";
  return @"情報";
}

static NSString *StatusText(id s)
{
  if (![s isKindOfClass:[NSString class]])
    return @"";
  NSDictionary *m = @{ @"accepted" : @"承認済み", @"quarantined" : @"隔離済み", @"reinstalled" : @"再インストール済み" };
  return m[s] ?: s;
}

static NSString *Str(id v)
{
  return [v isKindOfClass:[NSString class]] ? v : @"";
}

static NSTextField *Label(NSRect r, NSString *text)
{
  NSTextField *t = [[NSTextField alloc] initWithFrame:r];
  [t setStringValue:text];
  [t setEditable:NO];
  [t setSelectable:NO];
  [t setBezeled:NO];
  [t setDrawsBackground:NO];
  return t;
}

static NSButton *Button(NSRect r, NSString *title, id target, SEL action)
{
  NSButton *b = [[NSButton alloc] initWithFrame:r];
  [b setTitle:title];
  [b setTarget:target];
  [b setAction:action];
  [b setButtonType:NSMomentaryPushInButton];
  [b setBezelStyle:NSRoundedBezelStyle];
  return b;
}

static NSButton *Check(NSRect r, NSString *title, id target, SEL action)
{
  NSButton *b = [[NSButton alloc] initWithFrame:r];
  [b setButtonType:NSSwitchButton];
  [b setTitle:title];
  [b setTarget:target];
  [b setAction:action];
  return b;
}

static NSTableView *Table(NSScrollView **outScroll, NSRect r, NSArray *cols, id owner)
{
  NSScrollView *sv = [[NSScrollView alloc] initWithFrame:r];
  [sv setHasVerticalScroller:YES];
  [sv setHasHorizontalScroller:YES];
  [sv setBorderType:NSBezelBorder];
  [sv setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  NSTableView *tv = [[NSTableView alloc] initWithFrame:[[sv contentView] bounds]];
  for (NSArray *c in cols) {
    NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:c[0]];
    [[col headerCell] setStringValue:c[1]];
    [col setWidth:[c[2] floatValue]];
    [col setEditable:NO];
    [tv addTableColumn:col];
  }
  [tv setAllowsMultipleSelection:YES];
  [tv setDataSource:owner];
  [tv setDelegate:owner];
  [sv setDocumentView:tv];
  *outScroll = sv;
  return tv;
}

@implementation Controller {
  NSWindow *window;
  NSTextField *summary;
  NSButton *scanButton;
  NSButton *showInfo;
  NSTableView *findingsTable;
  NSTextView *detail;
  NSTextField *countLabel;
  NSMutableDictionary *actionButtons;
  NSTableView *quarantineTable;
  NSDictionary *report;
  NSArray *visible;   /* indices into report.findings */
  NSArray *qitems;
  NSMutableDictionary *settings;
  NSTask *scanTask;
  /* settings controls */
  NSButton *schedOn, *ackMac;
  NSPopUpButton *freq, *weekday, *indicator;
  NSTextField *mday, *hour, *minute, *okSeconds, *nextLabel, *firstbootLabel;
  NSTextField *bannerLabel;
  NSButton *bannerButton;
  NSPanel *outputPanel; /* ARC: keep the non-modal output panel alive */
  /* targets tab */
  NSTableView *targetsTable;
  NSArray *trows; /* @{dir, range, files, why, header} */
  NSTextField *targetsHead;
  NSTextView *targetsFoot;
}

- (void)applicationDidFinishLaunching:(NSNotification *)n
{
  settings = [Service loadSettings];
  [self buildMenu];
  NSArray *args = [[NSProcessInfo processInfo] arguments];
  if ([args containsObject:@"--first-run"]) {
    NSDictionary *st = [Service query:@"status"];
    if (![st[@"baseline"] boolValue] && [self firstRunPanel])
      [Service spawnAgent:@[ @"init" ]];
    [NSApp terminate:nil];
    return;
  }
  if ([args containsObject:@"--alert"] && ![self alertPanel]) {
    [NSApp terminate:nil];
    return;
  }
  [self buildWindow];
  [self refresh:nil];
  [window makeKeyAndOrderFront:nil];
}

- (void)applicationDidBecomeActive:(NSNotification *)n
{
  if (!(scanTask && [scanTask isRunning]))
    [self refresh:nil];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)app
{
  return YES;
}

/* ------------------------------------------------------------------ menu */
- (void)buildMenu
{
  NSMenu *m = [[NSMenu alloc] initWithTitle:@"Inspectan"];
  NSMenu *info = [[NSMenu alloc] initWithTitle:@"情報"];
  [info addItemWithTitle:@"情報パネル…" action:@selector(orderFrontStandardInfoPanel:) keyEquivalent:@""];
  [[m addItemWithTitle:@"情報" action:NULL keyEquivalent:@""] setSubmenu:info];
  [m addItemWithTitle:@"今すぐ検査" action:@selector(scanNow:) keyEquivalent:@"s"];
  [m addItemWithTitle:@"再読み込み" action:@selector(refresh:) keyEquivalent:@"r"];
  NSMenu *edit = [[NSMenu alloc] initWithTitle:@"編集"];
  [edit addItemWithTitle:@"コピー" action:@selector(copy:) keyEquivalent:@"c"];
  [edit addItemWithTitle:@"すべてを選択" action:@selector(selectAll:) keyEquivalent:@"a"];
  [[m addItemWithTitle:@"編集" action:NULL keyEquivalent:@""] setSubmenu:edit];
  NSMenu *win = [[NSMenu alloc] initWithTitle:@"ウインドウ"];
  [win addItemWithTitle:@"しまう" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
  [win addItemWithTitle:@"閉じる" action:@selector(performClose:) keyEquivalent:@"w"];
  [[m addItemWithTitle:@"ウインドウ" action:NULL keyEquivalent:@""] setSubmenu:win];
  [NSApp setWindowsMenu:win];
  [m addItemWithTitle:@"終了" action:@selector(terminate:) keyEquivalent:@"q"];
  [NSApp setMainMenu:m];
}

/* ------------------------------------------------------------------ window */
- (void)buildWindow
{
  const CGFloat W = 900, H = 600;
  window = [[NSWindow alloc] initWithContentRect:NSMakeRect(120, 120, W, H)
                                       styleMask:NSTitledWindowMask | NSClosableWindowMask |
                                                 NSMiniaturizableWindowMask | NSResizableWindowMask
                                         backing:NSBackingStoreBuffered
                                           defer:NO];
  [window setTitle:@"Inspectan"];
  [window setMinSize:NSMakeSize(640, 420)];
  NSView *cv = [window contentView];

  NSImageView *iv = [[NSImageView alloc] initWithFrame:NSMakeRect(10, H - 62, 52, 52)];
  [iv setImage:[NSApp applicationIconImage]];
  [iv setAutoresizingMask:NSViewMinYMargin];
  [cv addSubview:iv];
  summary = Label(NSMakeRect(70, H - 66, W - 300, 58), @"");
  [summary setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
  [cv addSubview:summary];
  scanButton = Button(NSMakeRect(W - 130, H - 44, 120, 28), @"今すぐ検査", self, @selector(scanNow:));
  [scanButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
  [cv addSubview:scanButton];
  NSButton *rb = Button(NSMakeRect(W - 222, H - 44, 86, 28), @"再読み込み", self, @selector(refresh:));
  [rb setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
  [cv addSubview:rb];

  bannerLabel = Label(NSMakeRect(10, H - 96, W - 190, 24), @"");
  [bannerLabel setTextColor:[NSColor colorWithCalibratedRed:0.6 green:0.3 blue:0 alpha:1]];
  [bannerLabel setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
  [cv addSubview:bannerLabel];
  bannerButton = Button(NSMakeRect(W - 170, H - 98, 160, 26), @"初回検査を実行", self, @selector(firstRun:));
  [bannerButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
  [cv addSubview:bannerButton];

  NSTabView *tabs = [[NSTabView alloc] initWithFrame:NSMakeRect(6, 6, W - 12, H - 108)];
  [tabs setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  NSTabViewItem *t1 = [[NSTabViewItem alloc] initWithIdentifier:@"findings"];
  [t1 setLabel:@"検査結果"];
  [t1 setView:[self findingsView:[tabs contentRect].size]];
  NSTabViewItem *t2 = [[NSTabViewItem alloc] initWithIdentifier:@"quarantine"];
  [t2 setLabel:@"隔離"];
  [t2 setView:[self quarantineView:[tabs contentRect].size]];
  NSTabViewItem *t3 = [[NSTabViewItem alloc] initWithIdentifier:@"settings"];
  [t3 setLabel:@"設定"];
  [t3 setView:[self settingsView:[tabs contentRect].size]];
  [tabs addTabViewItem:t1];
  [tabs addTabViewItem:t2];
  NSTabViewItem *t4 = [[NSTabViewItem alloc] initWithIdentifier:@"targets"];
  [t4 setLabel:@"対象"];
  [t4 setView:[self targetsView:[tabs contentRect].size]];
  [tabs addTabViewItem:t3];
  [tabs addTabViewItem:t4];
  [cv addSubview:tabs];
}

- (NSView *)findingsView:(NSSize)sz
{
  NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, sz.width, sz.height)];
  [v setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  CGFloat W = sz.width, H = sz.height;
  showInfo = Check(NSMakeRect(8, H - 28, 160, 22), @"情報も表示", self, @selector(fillFindings));
  [showInfo setAutoresizingMask:NSViewMinYMargin];
  [v addSubview:showInfo];
  countLabel = Label(NSMakeRect(W - 260, H - 28, 250, 22), @"");
  [countLabel setAlignment:NSRightTextAlignment];
  [countLabel setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin];
  [v addSubview:countLabel];

  NSScrollView *sv;
  findingsTable = Table(&sv, NSMakeRect(8, 160, W - 16, H - 194),
                        @[ @[ @"sev", @"重要度", @60 ], @[ @"title", @"内容", @300 ], @[ @"path", @"ファイル", @300 ],
                           @[ @"package", @"パッケージ", @110 ], @[ @"status", @"状態", @100 ] ],
                        self);
  [v addSubview:sv];

  NSScrollView *dsv = [[NSScrollView alloc] initWithFrame:NSMakeRect(8, 44, W - 16, 110)];
  [dsv setHasVerticalScroller:YES];
  [dsv setBorderType:NSBezelBorder];
  [dsv setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin];
  detail = [[NSTextView alloc] initWithFrame:[[dsv contentView] bounds]];
  [detail setEditable:NO];
  [detail setAutoresizingMask:NSViewWidthSizable];
  [dsv setDocumentView:detail];
  [v addSubview:dsv];

  actionButtons = [NSMutableDictionary dictionary];
  NSArray *acts = @[ @[ @"quarantine", @"隔離", @90 ], @[ @"reinstall", @"パッケージを再インストール", @200 ],
                     @[ @"accept", @"承認 (正常として登録)", @180 ], @[ @"ack-mac", @"無効のままにする", @150 ] ];
  CGFloat x = 8;
  for (NSArray *a in acts) {
    NSButton *b = Button(NSMakeRect(x, 8, [a[2] floatValue], 28), a[1], self, @selector(doAction:));
    [b setTag:(NSInteger)[acts indexOfObject:a]];
    [b setEnabled:NO];
    [v addSubview:b];
    actionButtons[a[0]] = b;
    x += [a[2] floatValue] + 6;
  }
  return v;
}

- (NSView *)quarantineView:(NSSize)sz
{
  NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, sz.width, sz.height)];
  [v setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  NSScrollView *sv;
  quarantineTable = Table(&sv, NSMakeRect(8, 70, sz.width - 16, sz.height - 78),
                          @[ @[ @"date", @"隔離日時", @150 ], @[ @"orig", @"元の場所", @330 ], @[ @"reason", @"理由", @240 ],
                             @[ @"package", @"パッケージ", @110 ] ],
                          self);
  [v addSubview:sv];
  [v addSubview:Button(NSMakeRect(8, 36, 90, 28), @"消去", self, @selector(qDelete:))];
  [v addSubview:Button(NSMakeRect(104, 36, 100, 28), @"元に戻す", self, @selector(qRestore:))];
  [v addSubview:Button(NSMakeRect(210, 36, 200, 28), @"パッケージを再インストール", self, @selector(qReinstall:))];
  NSTextField *note = Label(NSMakeRect(8, 6, sz.width - 16, 24),
                            @"隔離したファイルは /var/lib/inspectan/quarantine に権限 000 で保管されます。");
  [note setAutoresizingMask:NSViewWidthSizable];
  [v addSubview:note];
  return v;
}

- (NSView *)targetsView:(NSSize)sz
{
  NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, sz.width, sz.height)];
  [v setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  CGFloat W = sz.width, H = sz.height;
  targetsHead = Label(NSMakeRect(8, H - 28, W - 16, 22), @"");
  [targetsHead setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
  [v addSubview:targetsHead];
  NSScrollView *sv;
  targetsTable = Table(&sv, NSMakeRect(8, 104, W - 16, H - 136),
                       @[ @[ @"dir", @"ディレクトリ", @260 ], @[ @"range", @"範囲", @90 ], @[ @"files", @"対象ファイル", @170 ],
                          @[ @"why", @"理由", @300 ] ],
                       self);
  [targetsTable setAllowsMultipleSelection:NO];
  [v addSubview:sv];
  NSScrollView *fsv = [[NSScrollView alloc] initWithFrame:NSMakeRect(8, 6, W - 16, 92)];
  [fsv setHasVerticalScroller:YES];
  [fsv setBorderType:NSBezelBorder];
  [fsv setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin];
  targetsFoot = [[NSTextView alloc] initWithFrame:[[fsv contentView] bounds]];
  [targetsFoot setEditable:NO];
  [targetsFoot setAutoresizingMask:NSViewWidthSizable];
  [fsv setDocumentView:targetsFoot];
  [v addSubview:fsv];
  return v;
}

static NSString *Join(id a, NSString *sep)
{
  return [a isKindOfClass:[NSArray class]] ? [a componentsJoinedByString:sep] : @"";
}

- (void)fillTargets:(NSDictionary *)t
{
  NSMutableArray *rows = [NSMutableArray array];
  if (![t[@"type"] isEqual:@"targets"]) {
    trows = rows;
    [targetsTable reloadData];
    [targetsHead setStringValue:@"検査対象を取得できませんでした（検査サービスに接続できないか、古い版です）。"];
    [targetsFoot setString:@""];
    return;
  }
  NSArray *roots = [t[@"roots"] isKindOfClass:[NSArray class]] ? t[@"roots"] : @[];
  [targetsHead setStringValue:[NSString stringWithFormat:@"%@ で検査しているディレクトリ（%lu か所）", Str(t[@"os"]),
                                                         (unsigned long)[roots count]]];
  NSArray *groups = @[ @[ @"system", @"システム" ], @[ @"gnustep", @"GNUstep" ], @[ @"autorun", @"自動起動・定期実行" ],
                       @[ @"shell", @"シェル設定で PATH に追加されたディレクトリ" ],
                       @[ @"ldconf", @"共有ライブラリ（/etc/ld.so.conf）" ] ];
  for (NSArray *g in groups) {
    NSMutableArray *members = [NSMutableArray array];
    for (NSDictionary *r in roots)
      if ([r isKindOfClass:[NSDictionary class]] && [r[@"group"] isEqual:g[0]])
        [members addObject:r];
    if (![members count])
      continue;
    [rows addObject:@{ @"dir" : [NSString stringWithFormat:@"%@（%lu）", g[1], (unsigned long)[members count]], @"header" : @YES }];
    for (NSDictionary *r in members) {
      NSMutableArray *why = [NSMutableArray array];
      if ([r[@"aliases"] count])
        [why addObject:[NSString stringWithFormat:@"%@ からのリンク先", Join(r[@"aliases"], @"、")]];
      if ([g[0] isEqual:@"shell"])
        [why addObject:[@"PATH を追加: " stringByAppendingString:Join(r[@"from"], @"、")]];
      if ([r[@"covers"] count])
        [why addObject:[@"含む: " stringByAppendingString:Join(r[@"covers"], @"、")]];
      [rows addObject:@{
        @"dir" : [@"    " stringByAppendingString:Str(r[@"path"])],
        @"range" : [r[@"recursive"] boolValue] ? @"以下すべて" : @"直下のみ",
        @"files" : [r[@"mode"] isEqual:@"all"] ? @"全ファイル" : @"実行ファイル・ライブラリ",
        @"why" : [why componentsJoinedByString:@"　"],
      }];
    }
  }
  trows = rows;
  [targetsTable reloadData];

  NSMutableArray *foot = [NSMutableArray array];
  NSMutableArray *links = [NSMutableArray array];
  for (NSDictionary *l in t[@"links"])
    [links addObject:[NSString stringWithFormat:@"%@ → %@", Str(l[@"path"]), Str(l[@"target"])]];
  if ([links count])
    [foot addObject:[NSString stringWithFormat:@"リンク: %@（リンク先で検査しています）", [links componentsJoinedByString:@"、"]]];
  NSMutableArray *missing = [NSMutableArray array];
  for (NSDictionary *m in t[@"missing"])
    [missing addObject:Str(m[@"path"])];
  if ([missing count])
    [foot addObject:[@"このマシンに無いため対象外: " stringByAppendingString:[missing componentsJoinedByString:@"、"]]];
  [foot addObject:@"「直下のみ」はそのディレクトリ内のファイルだけを、「以下すべて」はサブディレクトリも検査します。"
                  @"「実行ファイル・ライブラリ」は実行権のあるファイルと .so・スクリプト・systemd ユニットなどです。"];
  [targetsFoot setString:[foot componentsJoinedByString:@"\n"]];
}

- (NSView *)settingsView:(NSSize)sz
{
  NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, sz.width, sz.height)];
  NSDictionary *sc = settings[@"schedule"];
  CGFloat y = sz.height - 34, L = 16, C = 200;
  NSFont *bold = [NSFont boldSystemFontOfSize:0];

  NSTextField *h = Label(NSMakeRect(L, y, 300, 20), @"定期検査");
  [h setFont:bold];
  [v addSubview:h];
  y -= 28;
  schedOn = Check(NSMakeRect(C, y, 260, 22), @"定期的に検査する", nil, NULL);
  [schedOn setState:[sc[@"enabled"] boolValue] ? NSOnState : NSOffState];
  [v addSubview:schedOn];
  y -= 30;
  [v addSubview:Label(NSMakeRect(L, y, 170, 22), @"頻度")];
  freq = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(C, y, 100, 24) pullsDown:NO];
  [freq addItemsWithTitles:@[ @"毎日", @"毎週", @"毎月" ]];
  NSArray *fk = @[ @"daily", @"weekly", @"monthly" ];
  [freq selectItemAtIndex:MAX(0, (NSInteger)[fk indexOfObject:sc[@"frequency"]] == NSNotFound ? 0 : (NSInteger)[fk indexOfObject:sc[@"frequency"]])];
  [v addSubview:freq];
  weekday = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(C + 108, y, 100, 24) pullsDown:NO];
  [weekday addItemsWithTitles:@[ @"月曜日", @"火曜日", @"水曜日", @"木曜日", @"金曜日", @"土曜日", @"日曜日" ]];
  [weekday selectItemAtIndex:[sc[@"weekday"] intValue] % 7];
  [v addSubview:weekday];
  mday = [[NSTextField alloc] initWithFrame:NSMakeRect(C + 216, y, 40, 22)];
  [mday setIntValue:[sc[@"day"] intValue]];
  [v addSubview:mday];
  [v addSubview:Label(NSMakeRect(C + 260, y, 160, 22), @"日 (毎月の場合 1〜28)")];
  y -= 30;
  [v addSubview:Label(NSMakeRect(L, y, 170, 22), @"時刻")];
  hour = [[NSTextField alloc] initWithFrame:NSMakeRect(C, y, 40, 22)];
  [hour setIntValue:[sc[@"hour"] intValue]];
  [v addSubview:hour];
  [v addSubview:Label(NSMakeRect(C + 42, y, 10, 22), @":")];
  minute = [[NSTextField alloc] initWithFrame:NSMakeRect(C + 52, y, 40, 22)];
  [minute setIntValue:[sc[@"minute"] intValue]];
  [v addSubview:minute];
  y -= 26;
  nextLabel = Label(NSMakeRect(C, y, 560, 22), @"");
  [v addSubview:nextLabel];
  y -= 22;
  [v addSubview:Label(NSMakeRect(C, y, 600, 22), @"電源が切れていて実行できなかった場合は、次回ログイン後に実行します。")];

  y -= 36;
  h = Label(NSMakeRect(L, y, 300, 20), @"表示");
  [h setFont:bold];
  [v addSubview:h];
  y -= 28;
  [v addSubview:Label(NSMakeRect(L, y, 170, 22), @"実行中の表示")];
  indicator = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(C, y, 360, 24) pullsDown:NO];
  [indicator addItemsWithTitles:@[ @"自動", @"メニューバー / パネル (StatusNotifierItem)",
                                   @"システムトレイ (wmsystemtray など)", @"Dock アプリ", @"小さな進捗ウィンドウ",
                                   @"通知のみ" ]];
  NSArray *ik = @[ @"auto", @"sni", @"xembed", @"dockapp", @"window", @"notify" ];
  NSUInteger ii = [ik indexOfObject:settings[@"indicator"]];
  [indicator selectItemAtIndex:ii == NSNotFound ? 0 : ii];
  [v addSubview:indicator];
  y -= 30;
  [v addSubview:Label(NSMakeRect(L, y, 170, 22), @"OK の表示時間 (秒)")];
  okSeconds = [[NSTextField alloc] initWithFrame:NSMakeRect(C, y, 50, 22)];
  [okSeconds setIntValue:[settings[@"ok_seconds"] intValue]];
  [v addSubview:okSeconds];

  y -= 36;
  h = Label(NSMakeRect(L, y, 300, 20), @"セキュリティ機構");
  [h setFont:bold];
  [v addSubview:h];
  y -= 28;
  ackMac = Check(NSMakeRect(C, y, 420, 22), @"AppArmor / SELinux が無効でも報告しない", nil, NULL);
  [ackMac setState:[settings[@"ack_mac"] boolValue] ? NSOnState : NSOffState];
  [v addSubview:ackMac];

  y -= 36;
  h = Label(NSMakeRect(L, y, 300, 20), @"自動起動");
  [h setFont:bold];
  [v addSubview:h];
  y -= 30;
  if ([[NSFileManager defaultManager] isExecutableFileAtPath:@"/usr/NextSpace/bin/nextspace-autostart"]) {
    /* NEXTSPACE starts the agent at login itself (nextspace-autostart) */
    [v addSubview:Label(NSMakeRect(C, y, 640, 22), @"NEXTSPACE ではログイン時に自動で起動します (設定は不要です)。")];
  } else {
    [v addSubview:Button(NSMakeRect(C, y, 280, 26), @"WindowMaker の autostart に登録", self, @selector(wmAutostart:))];
  }
  y -= 26;
  firstbootLabel = Label(NSMakeRect(C, y, 640, 22), @"");
  [v addSubview:firstbootLabel];

  [v addSubview:Button(NSMakeRect(sz.width - 140, 10, 120, 28), @"設定を保存", self, @selector(saveSettings:))];
  [v addSubview:Button(NSMakeRect(16, 10, 220, 28), @"比較用データを作り直す…", self, @selector(rebaseline:))];
  [self updateNext];
  return v;
}

/* ------------------------------------------------------------------ data */
- (void)refresh:(id)sender
{
  if (!window)
    return;
  NSDictionary *st = [Service query:@"status"];
  NSDictionary *r = [Service query:@"report"][@"report"];
  report = [r isKindOfClass:[NSDictionary class]] ? r : nil;
  NSArray *q = [Service query:@"quarantine-list"][@"items"];
  qitems = [q isKindOfClass:[NSArray class]] ? q : @[];
  [quarantineTable reloadData];
  [self fillTargets:[Service query:@"targets"]];

  BOOL needInit = st && ![st[@"baseline"] boolValue];
  [bannerLabel setStringValue:needInit ? @"比較用データがまだありません。初回検査を実行して、現在の状態を記録してください。" : @""];
  [bannerButton setHidden:!needInit];

  if (!st) {
    [summary setStringValue:@"検査サービスに接続できません (/run/inspectan/inspectan.sock)"];
  } else if (report) {
    NSDictionary *res = @{ @"ok" : @"OK", @"problems" : @"問題あり", @"resolved" : @"対処済み", @"error" : @"エラー",
                           @"cancelled" : @"中止" };
    NSString *rs = res[report[@"result"]] ?: Str(report[@"result"]);
    NSDictionary *mac = report[@"mac"];
    NSString *aa = [mac[@"apparmor"] isEqual:@"enabled"] ? @"AppArmor 有効" : @"AppArmor 無効";
    if ([mac[@"apparmor_profiles"] isKindOfClass:[NSNumber class]])
      aa = [aa stringByAppendingFormat:@" (%@ プロファイル)", mac[@"apparmor_profiles"]];
    [summary setStringValue:[NSString stringWithFormat:@"最終%@: %@\n開始 %@   終了 %@   所要時間 %@\n対象 %@ ファイル   %@",
                                                       [report[@"kind"] isEqual:@"init"] ? @"初回検査" : @"検査", rs,
                                                       Str(report[@"started_at_text"]), Str(report[@"finished_at_text"]),
                                                       Str(report[@"elapsed_text"]), report[@"stats"][@"files"] ?: @0,
                                                       aa]];
  } else {
    [summary setStringValue:@"まだ検査結果がありません"];
  }
  [firstbootLabel setStringValue:[NSString stringWithFormat:@"OS 初回起動時の自動検査: %@ (変更は dpkg-reconfigure inspectan)",
                                                            [st[@"firstboot_pending"] boolValue] ? @"待機中" : @"設定済み / 実行済み"]];
  [self fillFindings];
}

- (NSArray *)findings
{
  NSArray *f = report[@"findings"];
  return [f isKindOfClass:[NSArray class]] ? f : @[];
}

- (void)fillFindings
{
  NSMutableArray *vis = [NSMutableArray array];
  NSArray *fs = [self findings];
  NSUInteger open = 0;
  for (NSUInteger i = 0; i < [fs count]; i++) {
    NSDictionary *f = fs[i];
    BOOL info = [f[@"severity"] isEqual:@"info"];
    if (!info && ![f[@"status"] isKindOfClass:[NSString class]])
      open++;
    if (info && [showInfo state] != NSOnState)
      continue;
    [vis addObject:@(i)];
  }
  visible = vis;
  [countLabel setStringValue:[NSString stringWithFormat:@"未対処 %lu 件 / 全 %lu 件", (unsigned long)open,
                                                        (unsigned long)[fs count]]];
  [findingsTable deselectAll:nil];
  [findingsTable reloadData];
  [self selectionChanged];
}

- (NSArray *)selectedFindings
{
  NSMutableArray *out = [NSMutableArray array];
  NSIndexSet *sel = [findingsTable selectedRowIndexes];
  NSArray *fs = [self findings];
  for (NSUInteger i = [sel firstIndex]; i != NSNotFound; i = [sel indexGreaterThanIndex:i])
    if (i < [visible count])
      [out addObject:fs[[visible[i] unsignedIntegerValue]]];
  return out;
}

- (void)selectionChanged
{
  NSArray *rows = [self selectedFindings];
  NSMutableString *t = [NSMutableString string];
  for (NSDictionary *f in rows) {
    [t appendFormat:@"■ %@\n", Str(f[@"title"])];
    NSArray *keys = @[ @[ @"path", @"ファイル" ], @[ @"package", @"パッケージ" ], @[ @"signature", @"検出名" ],
                       @[ @"hash", @"BLAKE3" ] ];
    for (NSArray *k in keys)
      if ([Str(f[k[0]]) length])
        [t appendFormat:@"  %@: %@\n", k[1], f[k[0]]];
    if ([Str(f[@"detail"]) length])
      [t appendFormat:@"  %@\n", [f[@"detail"] stringByReplacingOccurrencesOfString:@"\n" withString:@"\n  "]];
    if ([Str(f[@"status"]) length])
      [t appendFormat:@"  状態: %@\n", StatusText(f[@"status"])];
    [t appendString:@"\n"];
  }
  [detail setString:t];
  for (NSString *key in actionButtons) {
    BOOL ok = [rows count] > 0;
    for (NSDictionary *f in rows)
      if (![f[@"actions"] containsObject:key] || [Str(f[@"status"]) length])
        ok = NO;
    [actionButtons[key] setEnabled:ok];
  }
}

/* ------------------------------------------------------------------ table */
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv
{
  if (tv == targetsTable)
    return (NSInteger)[trows count];
  return tv == findingsTable ? (NSInteger)[visible count] : (NSInteger)[qitems count];
}

- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row
{
  NSString *k = [col identifier];
  if (tv == targetsTable)
    return Str(trows[row][k]);
  if (tv == findingsTable) {
    NSDictionary *f = [self findings][[visible[row] unsignedIntegerValue]];
    if ([k isEqual:@"sev"])
      return SevText(f[@"severity"]);
    if ([k isEqual:@"status"])
      return StatusText(f[@"status"]);
    return Str(f[k]);
  }
  NSDictionary *q = qitems[row];
  if ([k isEqual:@"date"])
    return Str(q[@"quarantined_at_text"]);
  if ([k isEqual:@"orig"])
    return Str(q[@"orig_path"]);
  return Str(q[k]);
}

- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row
{
  if (tv == targetsTable && [cell respondsToSelector:@selector(setFont:)]) {
    BOOL h = [trows[row][@"header"] boolValue];
    [cell setFont:h ? [NSFont boldSystemFontOfSize:0] : [NSFont systemFontOfSize:0]];
    return;
  }
  if (tv != findingsTable || ![cell respondsToSelector:@selector(setTextColor:)])
    return;
  NSDictionary *f = [self findings][[visible[row] unsignedIntegerValue]];
  NSColor *c = [NSColor blackColor];
  if ([Str(f[@"status"]) length])
    c = [NSColor grayColor];
  else if ([f[@"severity"] isEqual:@"critical"])
    c = [NSColor colorWithCalibratedRed:0.75 green:0.05 blue:0.05 alpha:1];
  else if ([f[@"severity"] isEqual:@"warning"])
    c = [NSColor colorWithCalibratedRed:0.6 green:0.35 blue:0 alpha:1];
  [cell setTextColor:c];
}

- (void)tableViewSelectionDidChange:(NSNotification *)n
{
  if ([n object] == findingsTable)
    [self selectionChanged];
}

/* ------------------------------------------------------------------ panels */
- (BOOL)confirm:(NSString *)title text:(NSString *)text ok:(NSString *)ok
{
  return NSRunAlertPanel(title, @"%@", ok, @"キャンセル", nil, text) == NSAlertDefaultReturn;
}

/* Modal password panel; nil when cancelled. */
- (NSString *)askPassword:(NSString *)what
{
  NSPanel *p = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, 420, 150)
                                          styleMask:NSTitledWindowMask
                                            backing:NSBackingStoreBuffered
                                              defer:NO];
  [p setTitle:@"管理者の認証"];
  NSView *v = [p contentView];
  NSTextField *msg = Label(NSMakeRect(16, 86, 390, 50),
                           [NSString stringWithFormat:@"「%@」を実行するには、あなたのパスワードを入力してください (sudo)。", what]);
  [v addSubview:msg];
  NSSecureTextField *pw = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(16, 56, 388, 24)];
  [v addSubview:pw];
  NSButton *ok = Button(NSMakeRect(304, 12, 100, 28), @"認証", NSApp, @selector(stopModal));
  [ok setKeyEquivalent:@"\r"];
  NSButton *cancel = Button(NSMakeRect(196, 12, 100, 28), @"キャンセル", NSApp, @selector(abortModal));
  [v addSubview:ok];
  [v addSubview:cancel];
  [pw setTarget:NSApp];
  [pw setAction:@selector(stopModal)];
  [p center];
  [p setInitialFirstResponder:pw];
  [p makeKeyAndOrderFront:nil];
  [p makeFirstResponder:pw];
  NSInteger r = [NSApp runModalForWindow:p];
  NSString *s = [pw stringValue];
  [pw setStringValue:@""];
  [p orderOut:nil];
  return r == NSRunStoppedResponse ? s : nil;
}

- (void)showOutput:(NSString *)title text:(NSString *)text code:(int)code
{
  NSPanel *p = [[NSPanel alloc] initWithContentRect:NSMakeRect(0, 0, 600, 320)
                                          styleMask:NSTitledWindowMask | NSClosableWindowMask | NSResizableWindowMask
                                            backing:NSBackingStoreBuffered
                                              defer:NO];
  [p setTitle:title];
  NSView *v = [p contentView];
  NSString *head = code == 0 ? @"完了しました。" : (code == 1 && [text rangeOfString:@"sudo"].location != NSNotFound)
                                                     ? @"認証に失敗しました。"
                                                     : [NSString stringWithFormat:@"失敗しました (終了コード %d)。", code];
  NSTextField *l = Label(NSMakeRect(12, 290, 576, 22), head);
  [l setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
  [v addSubview:l];
  NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(12, 48, 576, 236)];
  [sv setHasVerticalScroller:YES];
  [sv setBorderType:NSBezelBorder];
  [sv setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
  NSTextView *tv = [[NSTextView alloc] initWithFrame:[[sv contentView] bounds]];
  [tv setEditable:NO];
  [tv setString:text ?: @""];
  [sv setDocumentView:tv];
  [v addSubview:sv];
  NSButton *close = Button(NSMakeRect(488, 10, 100, 28), @"閉じる", p, @selector(performClose:));
  [close setAutoresizingMask:NSViewMinXMargin];
  [v addSubview:close];
  [p setReleasedWhenClosed:NO];
  [outputPanel orderOut:nil];
  outputPanel = p;
  [p setHidesOnDeactivate:NO];
  [p setLevel:NSModalPanelWindowLevel];
  [p center];
  [p makeKeyAndOrderFront:nil];
}

/* Ask for the password, run the helper on a background thread, show the output, refresh. */
- (void)runHelper:(NSString *)title args:(NSArray *)args
{
  NSString *pw = [self askPassword:title];
  if (!pw)
    return;
  [window setTitle:[NSString stringWithFormat:@"Inspectan — %@ を実行中…", title]];
  [NSThread detachNewThreadSelector:@selector(helperThread:)
                           toTarget:self
                         withObject:@{ @"title" : title, @"args" : args, @"pw" : pw }];
}

- (void)helperThread:(NSDictionary *)job
{
  @autoreleasepool {
    NSString *out = nil;
    int code = [Service runHelper:job[@"args"] password:job[@"pw"] output:&out];
    [self performSelectorOnMainThread:@selector(helperDone:)
                           withObject:@{ @"title" : job[@"title"], @"out" : out ?: @"", @"code" : @(code) }
                        waitUntilDone:NO];
  }
}

- (void)helperDone:(NSDictionary *)r
{
  [window setTitle:@"Inspectan"];
  [self refresh:nil];
  /* success shows in the tables (状態 column / 隔離 tab); only failures need the output */
  int code = [r[@"code"] intValue];
  if (code != 0)
    [self showOutput:r[@"title"] text:r[@"out"] code:code];
}

/* ------------------------------------------------------------------ actions */
- (void)doAction:(NSButton *)b
{
  static NSString *keys[] = { @"quarantine", @"reinstall", @"accept", @"ack-mac" };
  NSString *key = keys[[b tag] & 3];
  NSArray *rows = [self selectedFindings];
  if (![rows count])
    return;
  if ([key isEqual:@"ack-mac"]) {
    if ([self confirm:@"AppArmor / SELinux が無効な状態を許容しますか？"
                 text:@"以後の検査ではこの項目を報告しません。設定タブからいつでも元に戻せます。"
                   ok:@"許容する"]) {
      settings[@"ack_mac"] = @YES;
      [Service saveSettings:settings];
      [ackMac setState:NSOnState];
    }
    return;
  }
  NSMutableOrderedSet *paths = [NSMutableOrderedSet orderedSet], *pkgs = [NSMutableOrderedSet orderedSet];
  for (NSDictionary *f in rows) {
    if ([Str(f[@"path"]) length])
      [paths addObject:f[@"path"]];
    if ([Str(f[@"package"]) length])
      [pkgs addObject:f[@"package"]];
  }
  NSString *plist = [[paths array] componentsJoinedByString:@"\n"];
  if ([key isEqual:@"reinstall"]) {
    if ([pkgs count] &&
        [self confirm:@"パッケージを再インストールしますか？"
                 text:[@"次のパッケージを apt で再インストールします (ネットワーク接続が必要です):\n\n"
                          stringByAppendingString:[[pkgs array] componentsJoinedByString:@"\n"]]
                   ok:@"再インストール"])
      [self runHelper:@"パッケージの再インストール" args:[@[ @"reinstall" ] arrayByAddingObjectsFromArray:[pkgs array]]];
  } else if ([key isEqual:@"quarantine"]) {
    if ([self confirm:@"ファイルを隔離しますか？"
                 text:[@"隔離領域に移動し、実行できない状態にします。隔離タブから消去または復元できます。\n\n"
                          stringByAppendingString:plist]
                   ok:@"隔離"])
      [self runHelper:@"隔離" args:[@[ @"quarantine" ] arrayByAddingObjectsFromArray:[paths array]]];
  } else if ([key isEqual:@"accept"]) {
    if ([self confirm:@"現在の状態を正常として登録しますか？"
                 text:[@"心当たりのある変更である場合のみ承認してください。\n\n" stringByAppendingString:plist]
                   ok:@"承認"])
      [self runHelper:@"承認" args:[@[ @"accept" ] arrayByAddingObjectsFromArray:[paths array]]];
  }
}

- (NSArray *)selectedQuarantine
{
  NSMutableArray *out = [NSMutableArray array];
  NSIndexSet *sel = [quarantineTable selectedRowIndexes];
  for (NSUInteger i = [sel firstIndex]; i != NSNotFound; i = [sel indexGreaterThanIndex:i])
    [out addObject:qitems[i]];
  return out;
}

- (void)qDelete:(id)s
{
  NSArray *q = [self selectedQuarantine];
  if ([q count] && [self confirm:@"隔離したファイルを消去しますか？"
                            text:[@"この操作は元に戻せません。\n\n" stringByAppendingString:[[q valueForKey:@"orig_path"] componentsJoinedByString:@"\n"]]
                              ok:@"消去"])
    [self runHelper:@"隔離ファイルの消去" args:[@[ @"delete" ] arrayByAddingObjectsFromArray:[q valueForKey:@"id"]]];
}

- (void)qRestore:(id)s
{
  NSArray *q = [self selectedQuarantine];
  if ([q count] && [self confirm:@"隔離したファイルを元の場所に戻しますか？"
                            text:[@"誤検出であることが確かな場合のみ戻してください。\n\n" stringByAppendingString:[[q valueForKey:@"orig_path"] componentsJoinedByString:@"\n"]]
                              ok:@"元に戻す"])
    [self runHelper:@"隔離ファイルの復元" args:[@[ @"restore" ] arrayByAddingObjectsFromArray:[q valueForKey:@"id"]]];
}

- (void)qReinstall:(id)s
{
  NSMutableOrderedSet *pkgs = [NSMutableOrderedSet orderedSet];
  for (NSDictionary *q in [self selectedQuarantine])
    if ([Str(q[@"package"]) length])
      [pkgs addObject:q[@"package"]];
  if ([pkgs count] && [self confirm:@"パッケージを再インストールしますか？" text:[[pkgs array] componentsJoinedByString:@"\n"] ok:@"再インストール"])
    [self runHelper:@"パッケージの再インストール" args:[@[ @"reinstall" ] arrayByAddingObjectsFromArray:[pkgs array]]];
}

- (void)rebaseline:(id)s
{
  if ([self confirm:@"比較用データを作り直しますか？"
               text:@"現在のシステムの状態をすべて正常として登録し直します。未対処の問題がある場合は先に対処してください。完了まで数分かかることがあります。"
                 ok:@"作り直す"])
    [self runHelper:@"比較用データの作り直し" args:@[ @"rebaseline" ]];
}

- (void)wmAutostart:(id)s
{
  NSString *p = [Service wmAutostart];
  if (p)
    NSRunAlertPanel(@"登録しました", @"%@", @"OK", nil, nil, p);
  else
    NSRunAlertPanel(@"登録できませんでした", @"autostart ファイルを書き込めません。", @"OK", nil, nil);
}

- (void)updateNext
{
  NSDictionary *sc = settings[@"schedule"];
  if ([sc[@"enabled"] boolValue]) {
    NSString *n = [Service nextRun];
    [nextLabel setStringValue:[NSString stringWithFormat:@"次回の予定: %@ (%@)", n ?: @"未定", [Service onCalendar:sc]]];
  } else {
    [nextLabel setStringValue:@"定期検査はオフです"];
  }
}

- (void)saveSettings:(id)s
{
  NSArray *fk = @[ @"daily", @"weekly", @"monthly" ];
  NSArray *ik = @[ @"auto", @"sni", @"xembed", @"dockapp", @"window", @"notify" ];
  settings[@"schedule"] = @{
    @"enabled" : @([schedOn state] == NSOnState),
    @"frequency" : fk[MAX(0, [freq indexOfSelectedItem])],
    @"weekday" : @(MAX(0, [weekday indexOfSelectedItem])),
    @"day" : @(MIN(28, MAX(1, [mday intValue]))),
    @"hour" : @(MIN(23, MAX(0, [hour intValue]))),
    @"minute" : @(MIN(59, MAX(0, [minute intValue]))),
  };
  settings[@"indicator"] = ik[MAX(0, [indicator indexOfSelectedItem])];
  settings[@"ok_seconds"] = @(MIN(60, MAX(1, [okSeconds intValue])));
  settings[@"ack_mac"] = @([ackMac state] == NSOnState);
  [Service saveSettings:settings];
  NSString *err = [Service applySchedule:settings[@"schedule"]];
  if (err)
    NSRunAlertPanel(@"定期検査を設定できませんでした", @"%@", @"OK", nil, nil, err);
  [self updateNext];
}

/* ------------------------------------------------------------------ scan */
- (void)scanNow:(id)s
{
  if (scanTask && [scanTask isRunning])
    return;
  scanTask = [Service spawnAgent:@[ @"scan" ]];
  if (!scanTask) {
    NSRunAlertPanel(@"inspectan-agent を起動できません", @"%@", @"OK", nil, nil, [Service agentPath]);
    return;
  }
  [scanButton setEnabled:NO];
  [scanButton setTitle:@"検査中…"];
  [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(pollScan:) userInfo:nil repeats:YES];
}

- (void)pollScan:(NSTimer *)t
{
  if (scanTask && [scanTask isRunning])
    return;
  [t invalidate];
  [scanButton setEnabled:YES];
  [scanButton setTitle:@"今すぐ検査"];
  [self refresh:nil];
}

- (BOOL)firstRunPanel
{
  return NSRunAlertPanel(@"Inspectan: 初回検査を行います",
                         @"改竄を検出するための比較用データを作成します。\n"
                         @"システム内の実行ファイルとモジュールをすべて読み取るため、数分かかることがあります (目安: 1〜3 分)。"
                         @"検査中もパソコンは通常どおり使えます。\n\n実行ボタンを押すと開始します。",
                         @"実行", @"後で", nil) == NSAlertDefaultReturn;
}

- (void)firstRun:(id)s
{
  if (![self firstRunPanel])
    return;
  scanTask = [Service spawnAgent:@[ @"init" ]];
  if (scanTask) {
    [scanButton setEnabled:NO];
    [scanButton setTitle:@"初回検査中…"];
    [bannerButton setHidden:YES];
    [NSTimer scheduledTimerWithTimeInterval:0.5 target:self selector:@selector(pollScan:) userInfo:nil repeats:YES];
  }
}

- (BOOL)alertPanel
{
  NSDictionary *r = [Service query:@"report"][@"report"];
  NSMutableArray *open = [NSMutableArray array];
  for (NSDictionary *f in ([r isKindOfClass:[NSDictionary class]] ? r[@"findings"] : @[]))
    if (![f[@"severity"] isEqual:@"info"] && ![Str(f[@"status"]) length])
      [open addObject:f];
  if (![open count])
    return YES;
  NSMutableString *t = [NSMutableString stringWithFormat:@"検査 %@〜%@ (所要時間 %@)\n\n", Str(r[@"started_at_text"]),
                                                         Str(r[@"finished_at_text"]), Str(r[@"elapsed_text"])];
  for (NSUInteger i = 0; i < MIN((NSUInteger)8, [open count]); i++)
    [t appendFormat:@"・[%@] %@ %@\n", SevText(open[i][@"severity"]), Str(open[i][@"title"]), Str(open[i][@"path"])];
  if ([open count] > 8)
    [t appendFormat:@"ほか %lu 件\n", (unsigned long)([open count] - 8)];
  return NSRunAlertPanel([NSString stringWithFormat:@"Inspectan: 問題が見つかりました (%lu 件)", (unsigned long)[open count]],
                                 @"%@", @"内容を確認して対処", @"後で", nil, t) == NSAlertDefaultReturn;
}
@end
