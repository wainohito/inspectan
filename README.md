# Inspectan — 改竄検知 (Debian 13)

debsums 相当の dpkg 整合性検査と ClamAV を組み合わせ、パッケージ管理の外で起きた変更を検出します。

## 構成

```
inspectan-gui (Python/GTK3, ユーザー権限)  ── 結果確認・対処・設定 (GNOME / KDE / Xfce / ZacOS9)
Inspectan.app (GNUstep, ユーザー権限)      ── 同上 (NextSpace-J / WindowMaker)
inspectan-agent (Rust, ユーザー権限)        ── 実行中アイコン / 進捗% / 結果通知
        │  /run/inspectan/inspectan.sock (JSON lines)
inspectan@.service (Rust, systemd)          ── 検査本体。CAP_DAC_READ_SEARCH のみ・FS 読み取り専用
        │  pkexec (GTK 版, polkit: org.inspectan.helper) / sudo (GNUstep 版, パスワードパネル)
inspectan-helper (Rust, root)               ── 隔離 / 消去 / 復元 / 再インストール / 承認
```

- 検査は sudo 不要。サービスは「全ファイルを読む」能力だけを持ち、書き込めるのは `/var/lib/inspectan` のみ。
- 隔離・削除・再インストール・承認は必ずユーザーが GUI で確認し、管理者認証 (polkit または sudo) してから実行。

## 検査の流れ

1. ルート (`/etc/inspectan/config.toml`、既定値は `/usr/share/doc/inspectan/config.toml.defaults`) を並列走査。
   既定: `/` 直下, `/usr/bin`, `/usr/sbin`, `/usr/local/{bin,sbin,lib,libexec}`, `/usr/lib*`, `/usr/libexec`, `/opt`,
   `/Applications`, `/Library`, `/usr/NextSpace`, `/etc/systemd/system`, cron。
   シェル設定で PATH / LD_LIBRARY_PATH に追加されたディレクトリと ld.so.conf のディレクトリも自動で追加。
2. ベースラインと stat (inode, size, mtime, ctime, mode, uid, gid) を比較し、変化したものだけハッシュ (BLAKE3、dpkg 管理ファイルは MD5 も)。
3. 判定
   | 状況 | 結果 |
   |---|---|
   | dpkg の md5sums と不一致 | 重大 (改変) |
   | md5 一致 かつ パッケージが前回以降に更新 (`/var/lib/dpkg/info/*.list` の ctime) | 正規の更新として自動登録 (apt / unattended-upgrades 含む) |
   | 更新記録なしで変化 | 警告 |
   | setuid/setgid 追加 | 重大 |
   | パッケージ外 → ClamAV | 検出: 重大 / 問題なし: 警告 (承認待ち) か自動登録 (`policy` 設定) |
   | パッケージのファイルが消えた (更新記録なし) | 警告 |
   | シェル設定に PATH 追加 / LD_PRELOAD, /etc/ld.so.preload | 警告 / 重大 |
   | AppArmor / SELinux 無効 | 警告 (ユーザーが許容すれば以後報告しない) |
4. 問題がなければ通知で OK と所要時間を表示して終了。問題があればダイアログ → GUI で対処。

## 計測 (開発 VM)

| | ZacDev (16 CPU) | NSJ (4 CPU) |
|---|---|---|
| 対象ファイル | 25,491 (3.6 GB) | 11,592 (1.8 GB) |
| 初回 (ClamAV 込み) | 約 1 分 20 秒 | 22.1 秒 |
| 2 回目以降 (変化なし) | **0.5 秒** | **0.3 秒** |

ClamAV は候補ファイルがある時だけ起動します。clamscan は起動ごとにウイルス定義の読み込みに 10〜60 秒かかるため、
頻繁に検査する場合は `clamav-daemon` を入れると `clamdscan --fdpass` が使われ速くなります (常駐メモリ約 1 GB)。

## 実行中の表示 (自動選択)

0. ZacOS 9 JA のメニューバー — `org.inspectan.Agent1` (セッションバス) を見て、盾と % を表示 (ZacOS9JA 側の `inspmenu.c`)
1. StatusNotifierItem — KDE Plasma, Xfce, GNOME (+AppIndicator 拡張)
2. XEmbed システムトレイ — NextSpace-J / WindowMaker の wmsystemtray など
3. Dock アプリ (64×64) — WindowMaker / NeXTSPACE
4. 小さな進捗ウィンドウ (240×64, 最前面) — トレイも通知デーモンもない X11 環境
5. 通知のみ — 上記がない環境 (10% ごとに通知を更新)

エージェントは実行中 `org.inspectan.Agent1` を所有し、メニューバーが `Attach()` を呼ぶと自分では何も描かず、
`Changed(json)` シグナルで状態 (`phase`, `percent`, `elapsed_ms`, `problems`, `init`, `label`) を送ります。
メニューの項目からは `inspectan-agent open` / `inspectan-agent cancel` が呼ばれます。
ZacOS9 (`XDG_CURRENT_DESKTOP=ZacOS9`) では 0.6 秒だけ Attach を待ち、来なければ (この機能のない版) 4 になります。
StatusNotifierItem は StatusNotifierHost が登録されている場合だけ使います。
設定タブで固定もできます (`inspectan-agent --indicator menubar|sni|xembed|dockapp|window|notify`)。

問題が見つかった時に開く GUI は、WindowMaker 実行中または inspectan-gui が無い場合は Inspectan.app
(`~/GNUstep/Applications`, `/Applications`, `/usr/local/lib/GNUstep/Applications` などを探索)、それ以外は inspectan-gui です。
`INSPECTAN_GUI` で固定できます。

## 初回検査

- 通常のインストール: 初回ログイン時に `inspectan-agent login` (XDG 自動起動) が説明ダイアログを出し、「実行」で開始。
  WindowMaker / NeXTSPACE では GUI の設定タブから `~/GNUstep/Library/WindowMaker/autostart` に登録できます。
- ISO / インストーラ: debconf `inspectan/firstboot` (既定 true、preseed 可) が有効なら、
  インストーラの chroot 内でマーカーを作成し、初回起動時に `inspectan-firstboot.service` が自動で検査します。
  ```
  d-i pkgsel/include string inspectan inspectan-gui
  inspectan inspectan/firstboot boolean true
  ```

## 定期検査

GUI の設定タブで 毎日 / 毎週 (曜日) / 毎月 (日) と時刻を選ぶと、`~/.config/systemd/user/inspectan-scheduled.timer`
を作成します (既定はオフ、`Persistent=true` で電源オフ中の分は次回ログイン後に実行)。

## 検査対象の確認

GUI の「対象」タブに、このマシンで実際に検査しているディレクトリを一覧します
(システム / GNUstep / 自動起動・定期実行 / シェル設定で PATH に追加 / ld.so.conf の分類)。
`/bin → /usr/bin` のようなリンク、設定にあってもこのマシンに無いため対象外のディレクトリも表示します。
一覧は検査サービス (root) が計算するため、他のユーザーのシェル設定から加わったディレクトリも含まれます。
CLI では `sudo inspectan targets [--json]`。

## コマンド

```
inspectan-agent scan | init | status          # ユーザー
sudo inspectan scan [--init] [--json]         # 管理者 CLI (/usr/sbin/inspectan)
sudo inspectan targets [--json]               # 検査対象ディレクトリの一覧
pkexec /usr/libexec/inspectan/inspectan-helper accept|quarantine|delete|restore|reinstall|rebaseline ...
```

## ビルド

```
DEB_BUILD_OPTIONS="parallel=6" dpkg-buildpackage -us -uc -b   # Debian 13 上で
```
crates.io からの取得が必要です (オフライン用の vendoring は未対応)。

GNUstep 版は別のソースパッケージ `inspectan-gnustep` です。リンクする GNUstep ごとにビルドが要るため、
対象の環境 (NextSpace-J など) の上でビルドします:
```
cd gnustep && dpkg-buildpackage -us -uc -b    # clang, dpkg-dev, debhelper が必要
```
NextSpace-J では他のアプリと同じ `/Applications/Inspectan.app` に入り、依存に `nextspace-j-core` が付きます。

## 既知の制約

- root を奪われた後の改竄 (ベースライン・dpkg データベース自体の書き換え) は、同一マシン上の検査では原理的に防げません。
- ClamAV は Linux 向けマルウェアの検出率が高くないため、「パッケージ外で問題なし」のファイルも既定では承認待ちとして報告します。
- GTK 版 GUI の対処には polkit の認証エージェントが、GNUstep 版には sudo 権限 (sudo グループ) が必要です。

## ライセンス

MIT License — Copyright (c) 2026 wainohito (`LICENSE`)
