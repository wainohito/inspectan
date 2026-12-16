# Inspectan — 改竄検知 (Debian 13)

debsums 相当の dpkg 整合性検査と ClamAV を組み合わせ、パッケージ管理の外で起きた変更を検出します。

## はじめての方へ

### なぜ改ざん検知が必要か

パソコンに侵入した攻撃者やマルウェアは、見つからないように居座ろうとします。よく使われる手口は次のようなものです。

- `ls` や `sudo` などのよく使うコマンドを、裏で別のことをする偽物に差し替える
- 起動のたびに動くよう、systemd や cron に自分を登録する
- シェルの設定ファイル (`~/.bashrc` など) を書き換え、`PATH` や `LD_PRELOAD` で偽のプログラムを先に読み込ませる

こうした変更は画面には何も出ないため、普段使っているだけではまず気づけません。
一方、Debian のプログラムはほぼすべてパッケージ (apt) から入り、パッケージには「正しいファイルの指紋 (ハッシュ)」が付いています。
**apt を通さずに書き換わったファイルは、それだけで怪しい**と言えます。Inspectan はこの点を調べます。

### どのように検知するか

<img src="docs/images/scanning.png" alt="検査中: 進み具合 75%、経過 4 秒" width="242"> <img src="docs/images/scan-ok.png" alt="検査完了: OK、所要 10 秒" width="242">

検査中は進み具合 (%) と経過時間が出て、問題がなければ「OK」を数秒出して消えます
(画面は小さな進捗ウィンドウの場合。デスクトップに応じてトレイ・メニューバー・Dock のアイコンにも出ます)。

1. **最初に「いまの状態」を記録します (初回検査)。** インストール後に一度だけ、対象のファイルの指紋を記録します。
   数十秒〜数分かかります。以後の検査はこの記録と比べるので、変化がなければ 1 秒もかかりません。
2. **変わったファイルを、理由で仕分けします。**
   - apt でパッケージを更新した結果の変更 → 正規の更新なので、何も言わずに記録を更新します。
   - パッケージのファイルなのに、パッケージの指紋と合わない → **改ざん**として報告します。
   - どのパッケージにも属さない新しいファイル → ClamAV (ウイルス検査) にかけ、結果と一緒に報告します。
   - 起動の仕組み・シェル設定・setuid などの、乗っ取りに使われやすい場所の変化 → 報告します。
3. **結果を知らせます。** 問題がなければ「問題は見つかりませんでした」と所要時間を数秒出して終わります。
   問題があればダイアログが出て、対処用の画面が開きます。

検査は読み取りだけで、ファイルを書き換えることはありません。sudo も要りません。
手動で「今すぐ検査」するほか、設定タブで毎日・毎週・毎月の定期検査を設定できます (既定はオフ)。
どこを調べているかは「対象」タブで確認できます。

![「対象」タブ: このマシンで検査しているディレクトリの一覧](docs/images/targets.png)

### 検知があったらどうするか

![問題が見つかると、このダイアログが出ます](docs/images/alert.png)

まず「内容を確認して対処」で一覧を開き、1 件ずつ選んで下の説明を読みます。慌ててファイルを消す必要はありません。

![検査結果: 選ぶと、下に詳しい説明が出て、取れる対処のボタンが押せるようになります](docs/images/findings.png)

上の例は、動作確認用のテストファイル (EICAR) をマルウェアとして検出し、`/usr/bin/xev` の改変と、
どのパッケージにも属さない `/usr/bin/demo-tool` を見つけたところです。

| 一覧の内容 | よくある原因 | おすすめの対処 |
|---|---|---|
| マルウェアを検出しました (重大) | ウイルス・攻撃ツール | **隔離**。心当たりがなくても、まず隔離します |
| パッケージのファイルが改変されています (重大) | 改ざん、またはディスクの故障 | **パッケージを再インストール**で正しいファイルに戻す |
| パッケージ外のファイルが追加されています (警告) | 自分で入れたソフト、または不審なファイル | 自分で入れたものなら**承認**、心当たりがなければ**隔離** |
| シェル設定に実行パスが追加されました (警告) | 開発ツールのインストール (cargo, pip など) | 心当たりがあれば**承認** |
| AppArmor / SELinux が無効です (警告) | 意図して無効にしている | 意図したものなら**無効のままにする** (以後は報告しません) |

- **隔離**はファイルを `/var/lib/inspectan/quarantine` に移し、実行も読み取りもできない状態で保管します。
  間違いだったときは「隔離」タブから**元に戻す**ことができ、不要と確かめたら**消去**します。
- **承認**は「これは正常」と記録します。次の検査からは報告されません。
- 対処には管理者のパスワードを聞かれます。検査とは違い、ファイルを動かすためです。
- 重大な項目が何度も出る、身に覚えのない承認待ちが続く、といった場合は、パスワードを変え、
  大事なデータをバックアップして、OS の再インストールも考えてください。乗っ取られたマシンを
  完全に元に戻したと言い切ることは難しいためです。

対処が終わると「状態」の欄に結果が出て、未対処が 0 件になります。

![対処後: 隔離済み・再インストール済み・承認済み](docs/images/resolved.png)

![隔離したファイルは「隔離」タブで元に戻したり消去したりできます](docs/images/quarantine.png)

### インストールと初回検査

1. [Releases](https://github.com/wainohito/inspectan/releases) から deb をダウンロードしてインストールします
   (Debian 13、amd64)。推奨パッケージとして ClamAV も一緒に入ります。
   ```
   sudo apt install ./inspectan_*_amd64.deb ./inspectan-gui_*_all.deb
   # NextSpace-J では GTK 版の代わりに GNUstep 版:
   sudo apt install ./inspectan_*_amd64.deb ./inspectan-gnustep_*_amd64.deb
   ```
2. 次にログインすると (GNOME / KDE / Xfce など)、初回検査の説明が出ます。「実行」を押すと、いまの状態の記録が始まります。
   すぐに始めたいときは、アプリ (Inspectan) を開いて「初回検査を実行」を押します。
3. あとは「今すぐ検査」を押すか、設定タブで定期検査をオンにします。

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
  WindowMaker では GUI の設定タブから `~/GNUstep/Library/WindowMaker/autostart` に登録できます。
  NEXTSPACE (NextSpace-J) ではログイン時に `nextspace-autostart` が起動するので登録は不要です (設定タブにボタンは出ません)。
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
