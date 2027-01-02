# 14_TESTING.md — E2E テストの実行と判定

対象: `root/programs/Tests`
配置: `root`

本書は、**どう実行し、どう合否を判定するか**を扱う。
テストそのものの設計方針と個々のテストの説明は
[`programs/Tests/README.md`](programs/Tests/README.md) が一次情報。

> **一次情報は本書ではない。** 迷ったら次を見ること。
>
> | 内容 | 一次情報 |
> |---|---|
> | **各テストが何を確かめるのか** | [`programs/Tests/TESTCASES.md`](programs/Tests/TESTCASES.md) |
> | テストの方針・構成・未修正項目 | [`programs/Tests/README.md`](programs/Tests/README.md) |
> | 適合上の穴の一覧 | [`programs/ANALYSIS-IdP.md`](programs/ANALYSIS-IdP.md) |
> | ビルド | [`12_BUILDING.md`](12_BUILDING.md) |
> | 設定と起動 URL | [`13_CONFIGURATION.md`](13_CONFIGURATION.md) |

---

## 1. 使い方

```powershell
cd root
.\2_RunAllTests.ps1 -Launch     # 2 つのサイトを起動 → テスト → 停止
.\2_RunAllTests.ps1             # 起動済みのサイトを叩く
.\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~RequestObjectTests"
```

1 件だけ試すときは、下の層を直接叩いてもよい。

```powershell
cd root\programs\Tests
.\test.ps1 -Launch -Filter "FullyQualifiedName~Issue186"
```

| 引数 | 意味 |
|---|---|
| `-Launch` | **net10.0 版と net48 版の両方**を起動してからテストし、終わったら停止する |
| `-Url` | net10.0 版（Kestrel）の待ち受け URL。既定 `https://localhost:44300` |
| `-NetFxUrl` | net48 版（IIS Express）の待ち受け URL。既定 `https://localhost:44302` |
| `-CrossSiteUrl` | **ID 連携の上流と別のサイトにした** net10.0 版の待ち受け URL。既定 `https://127.0.0.1:44306`（#465。下の「net48 版も同時に測る」） |
| `-NetFxCrossSiteUrl` | 同じく net48 版の待ち受け URL。既定 `https://127.0.0.1:44307`（#465） |
| `-NoNetFx` | net48 版を起動しない。その分は Skip される |
| `-NoWebUI` | **ブラウザで測るもの**（`UI-n.n`）を走らせない。**既定は走る**（ブラウザが無ければ Skip） |
| `-Filter` | `dotnet test` の `--filter` |
| `-Configuration` | `Debug`（既定）/ `Release` |
| `-OutputDir` | TRX とログの保存先。既定は `programs\Tests\E2ETests\Result`（`.gitignore` 済み） |
| `-UpdateTestCases` | テストケースの原本（`programs\Tests\TESTCASES.md`）を作り直す |
| `-UserStoreType` | サイトが使うストア（`mem` 既定 / `sql` / `ora` / `npg`）。**`mem` 以外は下の「ストアを切り替える」を読む**（#207） |
| `-ConnectionString` | `mem` 以外のときの接続文字列。省略時は環境変数から読む |
| `-Coverage` | **サイトのコード カバレッジを測る**（`-Launch` と併用。下の「カバレッジを測る」）（#294） |

### カバレッジを測る（#294）

```powershell
cd root
.\2_RunAllTests.ps1 -Launch -Coverage
# → programs\Tests\E2ETests\Result\coverage\report\index.html
```

**測るのは、テスト（`dotnet test`）ではなく、起動した 2 つのサイトである。**
E2E はサイトを外から叩くので、テストのプロセスに付く収集器（`coverlet.collector` の `XPlat Code Coverage`）では、
**サイトのコードは 1 行も数えられない。** そのため、**サイトのプロセスを `dotnet-coverage collect` の下で起動する。**

| | net10.0 版 | net48 版 |
|---|---|---|
| 起動 | `dotnet-coverage collect` → Kestrel | `dotnet-coverage collect` → IIS Express |
| セッション | `mpas-core` | `mpas-netfx` |
| 出力 | `coverage\core.cobertura.xml` | `coverage\netfx.cobertura.xml` |

- **道具は、ローカル ツールとして入れる**（`root/dotnet-tools.json`。`dotnet-coverage` と `dotnet-reportgenerator-globaltool`）。
  `-Coverage` を付けると、`dotnet tool restore` を先に回す。グローバルには入れない
- **数える DLL は `programs/Tests/coverage.settings.xml` で絞る**
  （`MultiPurposeAuthSite.dll`・`MultiPurposeAuthSite.NetCoreLibrary.dll`・`MultiPurposeAuthSite.NetFxLibrary.dll`）。
  Open棟梁 などの参照先は数えない
- **テストが終わったら、セッションを `dotnet-coverage shutdown` で閉じてから**サイトを止める。
  先にプロセスを止めると、結果が書かれない
- 2 つの結果を **ReportGenerator** で 1 つの報告（HTML・`Summary.txt`・`SummaryGithub.md`）にまとめる。
  Razor の生成コード（`AspNetCoreGeneratedDocument.*`）は除く。**要約（`Summary.txt`）は画面にも出す**
- **net10.0 版の `DOTNET_STARTUP_HOOKS`（mTLS のテスト用フック）は、`coverage\launch-core.cmd` の中で設定する。**
  `dotnet-coverage` 自身に継がれると、`System.Runtime, Version=10.0.0.0` を読めずに落ちる

**品質マップの単位の集計と、届いていない箇所の一覧は [`COVERAGE.md`](programs/Tests/COVERAGE.md)**（`.\CoverageReport.ps1`。#315）。

> **数字は E2E が届く範囲の目安である。** 外部プロバイダ（Google など）の戻りの経路のように、
> **E2E では動かせない所は、測っても上がらない。** 低い所を見て、テストを足す・足せない理由を書く、の材料にする。

### ストアを切り替える（#207）

**既定は `mem`。** これは変えない。`sql` / `ora` / `npg` は、対応する DBMS が
動いていることが前提になるため、既定にすると DBMS の無い環境でテストが回らなくなる。

> **`SessionStoreType`（#256）も、同じ理由で `mem` が既定である。**
> `redis` / `sql` を既定にすると、**Redis や SQL Server の無い環境でテストが回らなくなる。**
> **E2E はサイトを 1 インスタンスずつしか立てない**ので、共有する必要がない
> （**実測でも、置き場を変えても結果は変わらない**。下の「セッションの置き場も」）。
> **キーが無ければ `mem`** なので、書かない配備もそのまま回る。
> net48 版は `Web.config` の `sessionState` で選ぶので、この設定は読まない。

```powershell
# 接続文字列は環境変数で渡す（キー名ではなく、専用の名前を使う）
$env:MPAS_CONNSTR_SQL = '...'
.\2_RunAllTests.ps1 -Launch -UserStoreType sql
```

#### E2E 用の DBMS は `container/Store/` で立てる（#250 の段階 1）

**このリポジトリの `container/Store/` が、3 方言を定義している**（SQL Server / Oracle / PostgreSQL）。
**接続文字列・ポート・起動の手順は [`container/Store/README.md`](../container/Store/README.md) にまとめてある。**
**ID 連携の IdP 群は `container/E2E/` に在る**（下の「上流の IdP は `container/E2E/` で立てる」。#318 で `store/` から分けた）。

```powershell
cd container\Store
.\1_DockerComposeUp.bat      # DDL を流し込む（DB は起動しない）
.\2_DockerComposeDown.bat    # -v 付き。作り直せるように残さない
```

**DB は `1_DockerComposeUp.bat` では起動しない。**
**`2_RunAllTests.ps1` が、使う 1 つだけを、その実行の間だけ起動する。**

```powershell
$env:MPAS_CONNSTR_SQL = 'Data Source=localhost,1434;...'
.\2_RunAllTests.ps1 -Launch -UserStoreType sql    # 起動 → 待機 → テスト → 停止
```

| | |
|---|---|
| **対象の決め方** | **接続文字列から読めたポートが `container/Store/` のもの（1434 / 1522 / 5433）なら、その DB を扱う** |
| **触らないとき** | **ポートが読めない**（＝ 既定ポート。手動確認の LocalServicesOnDocker）**や、別の番号のとき** |
| **停めるのは自分が起動したときだけ** | **先に人が起動していた DB は、そのまま残す** |
| **切る口** | **`-NoStoreContainer`**（別ホストの DB を指すときなど） |

> **1 回に 1 ストアである**（`-UserStoreType` は単数）。
> **複数のストアを回したいときは、呼ぶ側でループする** —
> **`test.ps1` が自己完結しているので、ループすれば DB 毎に起動・停止になる。**
>
> ```powershell
> foreach ($st in @('sql','ora','npg')) {
>     .\2_RunAllTests.ps1 -Launch -UserStoreType $st -Filter "..."
> }
> ```

> **実測 2026/10/17**（全コンテナ停止の状態から、`-Filter "FullyQualifiedName~AuthFailureLockoutTests"` を 3 方言とも）。
>
> | ストア | 結果 | コンテナ |
> |---|---|---|
> | `sql` | **8 件 / 成功 7 / 失敗 0 / Skip 1**（`RT-305.7` の netfx） | 起動 → 停止 |
> | `ora` | **8 件 / 成功 7 / 失敗 0 / Skip 1** | 起動 → 停止 |
> | `npg` | **8 件 / 成功 4 / 失敗 0 / Skip 4**（netfx は起動しない） | 起動 → 停止 |
>
> **前後とも「起動中なし」を確認している。**
> **先に人が起動していた場合に止めないことも、別に測った。**

> **net48 を測るときは `aspnet_state` を忘れない**（下の「前提」の節）。
> **止まっていると netfx の全要求が HTTP 500 になり、ストアの問題に見える** — **実測で踏んだ。**

**手で起動したいときは、名前を指定する。**

```powershell
docker compose up -d sqlserver     # sql で回すとき（1434）
docker compose up -d oracle        # ora で回すとき（1522）
docker compose up -d postgres      # npg で回すとき（5433）

docker compose stop sqlserver      # 使い終わったら止める
```

> **`sqlserver` は、起動の度に `UserStore` を作り直す。**
> **`init/1_Create_UserStore.sql` の先頭が `DROP DATABASE` ＋ `CREATE DATABASE`** で、
> **`init/0_start-up.sh` はコンテナ起動の度に走る**ためである。
> **前回のデータは残らない**（E2E はサイトが初回のサインインで種データを作るので、これで良い）。
> **`oracle` と `postgres` は、再起動では流れない**
> （`oracle` は初回作成時だけ、`postgres` はデータが空のときだけ）。
>
> **このため、`sqlserver` の待機は「ポートが開いた」では足りない** —
> **DDL が流れ終わるまで待つ**（`0_start-up.sh` が `done.` を出す）。
> **その際、ログは「起動した時刻から後」だけを見る**（`--since`）—
> **`docker compose logs` は再起動をまたいで残る**ので、
> **全部を見ると前回の `done.` で通ってしまう**（実測で踏んだ）。

> **同時に 2 つ以上を起動しないこと。** **E2E は 1 回に 1 つのストアしか使わない。**
> **3 つ同時に起動すると、Docker の VM がメモリを使い切って Windows ごと固まることがある**
> （方針は LocalServicesOnDocker の `10_CHEATSHEET.md` に倣った）。

**メモリの抑え方**（`container/Store/docker-compose.yml` の頭に同じ表が在る）。

| サービス | パラメタ | 既定 | 変える変数 |
|---|---|---|---|
| `sqlserver` | `max server memory (MB)`（`sqlserver/init/0_start-up.sh` が起動の度に設定） | **300** | `SQLSERVER_BUFFER_POOL_MB` |
| `postgres` | `shared_buffers`（起動オプション `-c`） | **128** | `POSTGRES_BUFFER_POOL_MB` |
| `oracle` | **変更しない** | — | — |

> **効くのは `sqlserver`** — **イメージ本来の既定は上限なし**で、**VM のメモリに比例して大きく使う。**
> **128 未満は設定できない**（SQL Server の制限）。
> **バッファプール等の上限**なので、**プロセス全体はこれより大きくなる。**
>
> **実測 2026/10/17**（コンテナ 1 つだけを起動して `docker stats`）。
>
> | | 設定 | 実使用 |
> |---|---|---|
> | `sqlserver` | 300 MB | **766.6 MiB** |
> | `postgres` | 128 MB | **46.1 MiB** |
> | `oracle` | 変更しない（SGA 1536M / PGA 512M） | **2.342 GiB** |
>
> **`oracle` が圧倒的に重い。** **これ 1 つで、他の 2 つの合計の 3 倍近く使う** —
> **「使わない間は止める」が、ここでは一番効く。**

> **Oracle の SGA は小さくしない。** **小さくしすぎると DB が起動しなくなる。**
> **23ai Free は製品の制限で SGA ＋ PGA が 2GB まで**
> （**実測** : `sga_target` **1536M** ＋ `pga_aggregate_target` **512M** = ちょうど 2GB）。
> **メモリを空けたいときは、使わない間は止めること。**

> **`restart` は、`container/Store/` と `container/E2E/` のすべてのサービスで `"no"` にしてある**
> （DB の 3 つと IdP の 3 つ。**以前は `always`**）。
> **Docker エンジンを起動した拍子に、6 つとも一斉に復帰してメモリを食い切るのを防ぐ**
> （**実測で踏んだ** : Docker を起動しただけで 6 つとも起きていた）。
> **起動は、いつでも明示的に行う**（`up -d` / `start`）。
>
> **以前の `always` で作られたコンテナは、古い設定のままである。**
> **`down` で消す**か、**`docker update --restart=no <コンテナ名>` で変える。**
> **`update` ならデータを壊さない** — **Oracle は `down` で消すと、次の起動で再作成に数分かかる。**

> **`2_DockerComposeDown.bat` は profiles を 3 つとも並べている。**
> **並べないと DB が `down` の対象から外れ、コンテナが残る**（実測で確かめた）。**`--remove-orphans` では消えない。**

**ポートは +1 にしてある。**

| | `container/Store/`（E2E） | 既定のポート |
|---|---|---|
| SQL Server | **1434** | 1433 |
| Oracle | **1522** | 1521 |
| PostgreSQL | **5433** | 5432 |

> **なぜ +1 か。** **手動確認は
> [LocalServicesOnDocker](https://github.com/NetDevInfraWGinOSSConsortium/LocalServicesOnDocker)
> を使い続ける**（RP アプリなどもそちらに繋ぐ）。
> **既定ポートを空けておくことで、E2E 用と同時に起動できる。**
>
> **コミット済みの `ConnectionString_*` はポートを書いていない**ので、
> **既定ポート ＝ LocalServicesOnDocker** を指す。**手動確認はそのまま。**

**E2E に渡す接続文字列。**

```powershell
$env:MPAS_CONNSTR_SQL = 'Data Source=localhost,1434;Initial Catalog=UserStore;User ID=sa;Password=<pw>;Encrypt=false;'
$env:MPAS_CONNSTR_ODP = 'User Id=SCOTT;Password=<pw>;Data Source=localhost:1522/FREEPDB1;'
$env:MPAS_CONNSTR_NPS = 'HOST=localhost;PORT=5433;DATABASE=UserStore;USER ID=postgres;PASSWORD=<pw>;'
```

**`<pw>` の実値は [`container/Store/README.md`](../container/Store/README.md) の「接続文字列」を見ること。**

- **DDL は `0_CopyInitSql.ps1` が repo から流し込む**（`1_DockerComposeUp.bat` が先に呼ぶ）。
  コピー先は**生成物**で `.gitignore` 済み。**原本は `root/files/resource/.../Sql/` だけ**
- **`container/Store/` の DB は使い捨てにできる。** そのため、下の
  「古いデータベースを使い回すと、列が足りない」は **E2E 側では起きない**
  （手動側＝LocalServicesOnDocker では引き続き起こりうる）
- **Oracle の初回起動は数分かかる**（`docker compose ps` が healthy になるまで待つ）

| ストア | 接続文字列の環境変数 | 上書きされる設定キー |
|---|---|---|
| `sql` | `MPAS_CONNSTR_SQL` | `ConnectionString_SQL` |
| `ora` | `MPAS_CONNSTR_ODP` | `ConnectionString_ODP` |
| `npg` | `MPAS_CONNSTR_NPS` | `ConnectionString_NPS` |

**スクリプトに接続文字列の既定値は持たせていない。** 持たせると、それが事実上の資格情報になる。
渡していなければ、その場で止まる（どの環境変数を設定すればよいかを表示する）。

**DBMS は [LocalServicesOnDocker](https://github.com/NetDevInfraWGinOSSConsortium/LocalServicesOnDocker) で、まとめてコンテナとして起動できる**
（SQL Server / Oracle / PostgreSQL。#208 の実測はこれで行った）。
Oracle は `gvenzl/oracle-free:23-slim` で、接続先の PDB は **`FREEPDB1`**（`XEPDB1` ではない）。

切り替える前に、対象の DBMS で次が済んでいること。

1. 空のデータベース（スキーマ）を作る
2. `files/resource/MultiPurposeAuthSite/Sql/<dbms>/Create_UserStore.sql` を流す

**ロール・管理者・テスト ユーザは、サイトが初回の `/Account/Login` で作る**
（`CreateData` が `Roles` の件数で初期化済みかを判定する）。手で入れる必要はない。

> **net48 版は `npg` を選べない。** `Npgsql` の参照が `#if NETCORE` で囲まれているため、
> `-UserStoreType npg` のときは net48 版を起動しない（その分は Skip）。

> **`mem` と違い、net48 版と net10.0 版が同じデータベースを共有する。**
> `mem` は各サイトが別の入れ物なので、**ストアを変えると初めて出る失敗がある。**
>
> **実測（#242 の作業。`sql`）** : 通しで `RT-230.1`（core）が 1 件落ちた
> （`UnstructuredData` に書いた値が `/userinfo` に出ない）。
> **`UserClaimsTests` だけを回すと 8/8 通る**ので、通し実行のときだけ起きる。
> **原因は未特定。** 「両ターゲットの取り合い」は確かめたが**説明になっていない**
> （この値を書くのは `UserClaimsTests` だけで、同じクラスのケースは並列に走らない。
> 利用者の行が重複しているわけでもない）。**落ちたら、まず 1 クラスだけで回して切り分ける。**
>
> **実測（#250 の段階 1。`container/Store/` の 3 方言）** : 同じ型が**別のテストでも出た。**
>
> | ストア | 落ちたもの | 1 クラスだけで回すと |
> |---|---|---|
> | `sql` | `RT-233.2`（core） | **22/22 通る** |
> | `ora` | `RT-230.3`（core） | **8/8 通る** |
> | `npg` | 無し（210 成功 / 失敗 0） | － |
>
> **分かっていること。** **core だけ／DB ストアのときだけ／通しのときだけ／毎回 1 件だけ。**
> **落ちるテストは毎回違う**（`RT-230.1` / `RT-230.3` / `RT-233.2`）。
> **`mem` では出ない**（各サイトが別の入れ物のため）。**原因は依然として未特定。**

#### 上流の IdP は `container/E2E/` で立てる（#250 の段階 2〜3）

**ハイブリッド ID フェデレーションの「上流側」を、コンテナで 1 つ建てる。**
**下流（連携する側）はホストで動かす**（Visual Studio / `test.ps1 -Launch`）。

```powershell
cd container\E2E
.\1_PublishIdP.ps1           # publish と証明書（MPAS を直したら、先にこれ。#340）
docker compose up -d upstream
```

| | 値 | なぜ |
|---|---|---|
| URL | **`https://localhost:44301`** | 雛形が上流として書いている番号 |
| パス | **root**（`/authorize`） | `UsePathBase` を呼んでいない |
| ストア | **`mem`（固定）** | 雛形のテスト利用者が自動で作られる。上流に DB は要らない。**下流は `-UserStoreType` で切り替わるが、上流は常に `mem`**（つまり **`sql` で回すとクロス ストアになる**。5 節の対応表） |
| 証明書 | **ホストの `dotnet dev-certs`** を書き出したもの | 既に信頼済み。**ブラウザが警告を出さない** |
| ログ | `container/E2E/logs/`（`ACCESS` / `OPERATION` / `SQLTRACE`） | **ホストから読める** |

**net48 版はコンテナ化しない。** 上流は 1 つあればよく、**net10.0 版で足りる**。

> **パスの形が VS と違う。** 雛形の `IdFederation{Authorize,Token,UserInfo}Endpoint` は
> **`https://localhost:44301/MultiPurposeAuthSite/...`** を指している。これは
> **IIS Express の仮想ディレクトリ**の形で、**Kestrel（コンテナ）は root で配信する。**
> **下流はこの 3 つを `/MultiPurposeAuthSite` 抜きに向ける必要がある**
> （E2E は `appSettings__...` の環境変数で渡せる。4 節と同じ形）。
>
> **`UsePathBase` を足して VS に合わせることはしなかった。**
> E2E の net10.0 版（`https://localhost:44300`）も**既に root で配信している**ので、
> **root がこのアプリの Kestrel での通常の形である。**

**どの口も、ポートで分けている。**
**仮想パスを VS と同じにできない**（コンテナは root 配信）ため、
**パスでは分けられないからである。**

**ポートの一覧は [`13_CONFIGURATION.md`](13_CONFIGURATION.md) 13 節にだけ置く**（サイトは 13-2、E2E のコンテナは 13-3。変える・足すときに踏むところも同じ節）。

> **ポートを分けても Cookie は分かれない。**
> **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、
> **名前で分ける**（`CookieNamePrefix` / `AuthCookieName` / `sessionState:SessionCookieName`）。
> **パスが違っても解決しない**のも同じ理由である（#250 の段階 4 で実測）。
>
> **44300〜44399 は IIS Express の開発用証明書が http.sys に登録済み**なので、
> この範囲を使っている（5 節「net48 版も同時に測る」）。

**リソースはイメージに入れず、ホストの `C:\root\files\resource` をマウントする**（読み取り専用）。
**署名鍵（`X509` の pfx、`JwkSet.json`）を含む**ため、イメージに焼くべきではない。
中身は [`Readme.ja.md`](Readme.ja.md) の手順で用意されているものを、そのまま使う。

> **雛形の設定は 19 箇所が `C:/root/files/resource/...` である**
> （Windows 前提。**実測 2026/10/08**。以前の記述は 15 で、古くなっていた）。
> **Linux ではドライブ文字が効かない**ので、`docker-compose.yml` が
> **19 個すべてをマウント先（`/resource`）に振り替えている。**
> **1 つでも漏らすと、その設定を使った瞬間に落ちる**ので、
> `appsettings.json` を `"C:/root/files` で grep した数と突き合わせること。
>
> **`log4net` だけは中身（出力先）も Windows のパス**なので、
> **差し替えた構成**（`container/Common/LogConf.xml`。publish の際に `app/` へ写す）をイメージに入れてある。

#### 相互運用の相手の Keycloak も `container/E2E/` で立てる（`RT-470.*`。#470）

**自前の上流・下流どうしでは、同じ仕様の読み違いを共有する**ので、**他の実装（Keycloak）を、ID 連携の上流・下流に入れて一巡を回す**
（[`ANALYSIS-IdP.testcase.md`](programs/ANALYSIS-IdP/ANALYSIS-IdP.testcase.md) の「受けるべき要求を断る」）。
**`2_DockerComposeUp.bat` が、ほかの IdP と一緒に起動する。** **起動していなければ `RT-470.*` と、`RT-485.*` の上流を Keycloak にしたケースは Skip になる。**

| ID | 並び | 何を測るか |
|---|---|---|
| `RT-470.1` | ホストの MPAS（下流。両版） → **Keycloak（上流）** | **MPAS が、他の実装の応答（id_token・UserInfo・SAML2 の応答）を受けられるか**。別のサイト（`127.0.0.1` の下流。#465）からも |
| `RT-470.2` | RP → **Keycloak（下流）** → 上流コンテナ（net10.0 版） | **他の実装が、MPAS の応答を受けられるか** |
| `RT-470.3` | `RT-470.1` の OIDC で、**Keycloak の署名の鍵を入れ替えた後** | **MPAS が `jwks_uri` を読み直し、新しい `kid` の id_token を受けるか** |

| | 値 | なぜ |
|---|---|---|
| 版 | **`quay.io/keycloak/keycloak:26.8.1`（固定）** | タグの付け替えで、こちらが何も変えなくても動くものが変わらないように（Open棟梁 の Samples4SpRp の `container/KCK` と同じ版） |
| URL | **`https://localhost:44308`**（issuer は `/realms/mpas`） | **テストはコンテナの環境変数 `KC_HOSTNAME` から読む**（テストに URL を書かない） |
| 設定 | **`container/E2E/keycloak/mpas-realm.json`**（起動のときに取り込む。`start-dev`） | **テスト専用。状態はコンテナの中だけ**（作り直すと、取り込み直す） |
| レルムの鍵 | **`SHA256RSA_Client.pfx`**（`E2E_RESOURCE_DIR` からファイルだけを写す） | **上流の MPAS は、鍵を登録していない SP の要求を断る**（#400）ので、登録済みの鍵で要求に署名させる。**鍵の写しをリポジトリに置かない** |
| 証明書 | **`cert/aspnetapp.pfx`**（上流と同じ。ホストの `dotnet dev-certs`） | **ホストの MPAS が `/token` を呼ぶとき、信頼される** |
| メモリ | **`mem_limit: 1g`** | Java のヒープは、その 65% まで |

- **Keycloak を下流にしたときの上流は、上流コンテナ（net10.0 版）だけ**（#470 で決めた）。**ホストの MPAS は localhost だけで待ち受ける**ので、コンテナの Keycloak から `/token`・`/jwkcerts` へ届かない
- **ホストの MPAS への Keycloak の登録は、テストの中で管理画面（`/IdFederationAdmin`）から足し、終わったら消す**（構成ファイルを変えない）
- **MPAS は SAML2 の AuthnRequest に ACS の URL を入れない**（IdP の側の登録に任せる）ので、**Keycloak の SAML2 のクライアントは、下流ごと（両版 × `localhost`・`127.0.0.1`）に分けてある**。**MPAS の SP の entityID は `http://` ＋ 上流に登録した `client_id`**（`IdFederationSaml2Request.IssuerOf`）
- **Keycloak の利用者名は、上流の主体から作る**（`mpas-realm.json` の `identityProviderMappers`。OIDC は `mpas-oidc.<sub>`、SAML2 は `mpas-saml.<NameID>`）。**同じメアドの利用者を 2 つの IdP から作るので、メアドの重複を許してある**
- **CI でも回す**（#470 で決めた）。**`mem` のジョブ（`e2e-windows (mem)`・`e2e-linux (mem)`）が、`container/E2E` のサービスを名指さずに起動する**ので、Keycloak も起動する。**ほかのストアのジョブでは Skip になる**。**Open棟梁 の版（`OTR_REF`）を上げると、相互運用で振る舞いの変化に気付ける**（Keycloak は待機中に約 540MiB、`RT-470.*` の 12 件は手元で約 8 分。2026/12/08）
- **鍵の入れ替え（`RT-470.3`）は、Keycloak の管理の API で、今の鍵より優先度の高い鍵を足して測り、終わったら消す**（管理者のパスワードも、テストがコンテナの環境変数から読む）。**入れ替えの後は、65 秒待ってから送る**（下流が上流の鍵を取り直す下限は 1 分。Open棟梁 の `RemoteJwkSetStore.MinRefetchInterval`。OpenTouryo#718。`RT-363.1` と同じ）。**同じクラスのケースを順に流す**ので、入れ替えの間に、ほかのケースが古い鍵を前提にすることは無い

> **Keycloak を相手にして見つかったもの**（#470）
>
> | 何が | 直し |
> |---|---|
> | **Open棟梁 の `OAuth2AndOIDCClient.GetAccessTokenByCodeAsync` の PKCE の版が、`client_secret` を送らない**。MPAS を下流にした OIDC の連携が、Keycloak に `invalid_client` で断られた。**MPAS 同士で気付けなかったのは、MPAS が、登録で認証の方法を明示していないクライアントに PKCE だけの認証を許すため**（C-40・#294） | OpenTouryo#758 |

#### 接頭辞を付けた配備を測る（#282 / #283）

**`CookieNamePrefix` を使っている配備の Cookie 名は、通しでは現れない**
（E2E のサイトは接頭辞を使わない）。**環境変数で渡して測る。**

```powershell
# **FxContainerization=ON なので、環境変数が設定キーを上書きする**（2 節）
$env:CookieNamePrefix = 'probe_'
.\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~CookiePolicyTests"
```

**起動している間に `Set-Cookie` を見る**（別のプロセスから叩く）。
**実測（2026/10/08。`AuthCookieName` は空。サインイン後）。**

```
.probe_AspNetCore.Identity.Application          認証（枠組みの既定名 ＋ 接頭辞。#283）
.probe_AspNetCore.Antiforgery.…                AntiForgery（#282）
.probe_AspNetCore.Mvc.CookieTempDataProvider    TempData
probe_MultiPurposeAuthSiteCoreSession           セッション
probe_auth_time                                 max_age の判定
```

| 測ること | 期待 |
|---|---|
| `CookieNamePrefix` だけ | **500 にならず、認証 Cookie が `.probe_AspNetCore.Identity.Application`**（#283 より前は **500**） |
| `CookieNamePrefix` ＋ `AuthCookieName` | **`.probe_MultiPurposeAuthSite`**（従来どおり。コンテナの上流・下流はこれ） |
| `CookieNamePrefix` なし | **枠組みの既定のまま**（通しがこれ） |
| net48 版 | **`probe___RequestVerificationToken`**（既定名の先頭に `.` が無いので前に付く） |

> **通しに入れていない。**
> **接頭辞を使う配備を立てるには、サイトの起動条件を変える必要があり**、
> **`test.ps1` はサイトを 1 組しか立てない**ためである。
> **上の手順が、その代わりである。**

#### 下流もコンテナで建てる（#281）

**上流と同じイメージを、別の設定で建てる。**
**これでコンテナ 2 つだけでハイブリッド IdP 構成が取れる。**

```powershell
cd container\E2E
.\1_PublishIdP.ps1         # 用意（publish と証明書。MPAS を直したら、先にこれ）
.\2_DockerComposeUp.bat    # 上流 ＋ 上流 2 ＋ 下流 ＋ jwks を、作り直して起動する（DB は container\Store\）
.\3_DockerComposeDown.bat  # 止めて消す
```

> **用意と起動を分けてある**（#340。`container\Stub\` と同じ作法）。
> **`2_DockerComposeUp.bat` は publish しない。** **成果物がソースより古ければ警告する**（起動は止めない。`container\Common\CheckPublishFreshness.ps1`）。
>
> **イメージの中の `appsettings.json` は雛形**（`1_PublishIdP.ps1` が差し替える。手元の秘密をイメージに入れない）。
> **手元の `appsettings.json`（net10.0 版）は、起動時にマウントする。** **無ければ起動しない。**
> **E2E のテストも同じファイルを、コンテナの構成として読む**（`Tests/Container/ContainerTargets.cs`）。

**上流だけ・下流だけを建て直すなら、サービスを名指す。**

```powershell
.\1_PublishIdP.ps1              # 成果物は 1 つ。上流も下流も同じイメージ
docker compose up -d --build upstream downstream
```

> **#284 で、既定で起動するようにした**（profile を外した）。
> **`CN-*` がこの 2 つを測る**ので、起動していないとほぼ常に Skip になる —
> **「成功 0 件を NG にしている」のと同じ理屈で、測られないテストは危ない。**

| | 値 | なぜ |
|---|---|---|
| URL | **`https://localhost:44303`** | **口はポートで分ける**（上のポートの表） |
| `IssuerId` | **`https://downstream.ssoauth.opentouryo.com`** | **2 つの IdP が同じ `iss` を名乗らない**ようにする |
| `SpRp_Issuer`（改名前は `SpRp_Isser`） | **上流の `IssuerId`**（据え置き） | **こちらは「上流に期待する `iss`」**で、役割が違う |
| `IdFederationAuthorizeEndpoint` | `https://localhost:44301/authorize` | **ブラウザが行く先**なので、ホストから届く URL |
| `IdFederationTokenEndpoint` / `UserInfoEndpoint` | **`http://upstream:8080/...`** | **サーバが呼ぶ先**なので、コンテナから届く宛先 |
| `IdFederationJwkSetUri` / `IdFederationSaml2MetadataUrl` | **`http://upstream:8080/...`**（#293 の段階 3） | **鍵を引くのもサーバである。** **`https://localhost:44301` には届かない** |
| 鍵の置き場 / ログ | `container/E2E/keys-downstream` / `container/E2E/logs-downstream` | **上流と分ける**（同じ鍵の置き場を共有すると Cookie を相互に復号できる。#279） |

**どのコンテナにも要る設定は `container/Common/mpas-common.env` に 1 か所だけ置いてある**（スタブも読む）
（リソースのパス 19 件 ＋ log4net）。
**サービスごとに書くと 2 回書くことになり、片方だけ直す事故が起きる。**

> **`env_file` は LF でなければならない**（`.gitattributes` で `*.env text eol=lf` にしてある）。
> **CRLF になると値の末尾に CR が残り**、**そのパスを使った瞬間に落ちる。**

##### user store の秘密を暗号化した状態で測る（`RT-297.*`。#297）

**既定の通しは「暗号化した状態」で回している**（`test.ps1` が `UserStoreSecretPassword` を渡す）。

| | 測ること |
|---|---|
| **`RT-297.1`** | **クライアント登録の `client_secret` が往復する**（発行 → 登録 → 画面を開き直すと同じ値） |
| **`RT-297.2`** | **上流の登録の `client_secret` が往復する**（`/IdFederationAdmin`） |

**どちらも「暗号文がそのまま画面に出ていないこと」も見る。**

**DB に平文が残っていないことは、SELECT して確かめる**（**E2E からは DB を見ない** — 9 節）。

```powershell
# SQL Server（container/Store/ のコンテナ）
docker exec mpas-store-sqlserver-1 /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P '<pw>' -C -d UserStore `
  -Q "SELECT TOP 4 LEFT(ClientSecret, 24), LEN(ClientSecret) FROM Saml2OAuth2Data WHERE ClientSecret IS NOT NULL"
```

**実測（2026/10/14）** : **`enc:v1:…`（115 文字）**。**#646 の後に保存した行は `enc:v2:…`**（`13_CONFIGURATION.md`）。
**`enc:v1:` で始まらない 4 行は、空文字**（public クライアント。暗号化の対象にならない）。

> **表を足した・列を広げたら、DB を作り直すこと**（上の #292 の段階 2 と同じ）。
> **`ClientSecret` は 512 に広げた**ので、**古い DB では溢れる。**

> **暗号化すると、通しが遅くなる。**
> **実測（2026/10/14。同じ機械で 612 件の通し）。**
>
> | | 時間 |
> |---|---|
> | 暗号化の前 | **137 秒** |
> | 暗号化（鍵のキャッシュ**なし**） | **922 秒**（**6.7 倍**。PBKDF2 10 万回 × 読み出しの回数） |
> | 暗号化（鍵のキャッシュ**あり**） | **196 秒**（**＋43%**。行ごとに 1 回だけ導く） |

##### 鍵の入れ替え（ロールオーバー。`SA-2.2` / `SA-6.6`。#292 の段階 3）

| | 測ること |
|---|---|
| **`SA-2.2`** | **`/samlmetadata` が、退役前の証明書も並べて広告する**（`PreviousSigningCerFilePaths`） |
| **`SA-6.6`** | **上流が 2 本広告していても、SAML2 の ID 連携ができる**（**受け取る側は全部試す**） |

**設定は E2E にも渡してある。**

| | |
|---|---|
| ホスト（core / netfx） | `test.ps1` が `PreviousSigningCerFilePaths` を渡す（**2 本広告する状態**を作る） |
| 上流コンテナ | `container/E2E/docker-compose.yml` の `PreviousSigningCerFilePaths`（`*_Server.cer`） |
| 上流コンテナの **JWK Set** | **RSA が 2 本**（`JwkSet_Upstream.json`。**新旧を並べた状態**） |

**歯抜け（実測 2026/10/14）。**

| 壊すもの | 期待する結果 |
|---|---|
| **上流の広告の 1 本目を「署名に使っていない証明書」にする**（`RsaCerFilePath` と `PreviousSigningCerFilePaths` を入れ替える。#339 までは `SpRp_RsaCerFilePath`） | **`SA-6.*` は 12 / 12 通る**。**下流のログに `The SAML2 response was verified with key #2.`** が出る（**1 本目で失敗し、2 本目で検証した**ことの証拠） |
| 上流の JWK Set を 1 本に戻す | **`RT-140.*` は通る**（`kid` で選ぶので、本数には依らない） |

> **「通った」だけでは、どの鍵で通ったか分からない。**
> **ログの `verified with key #N` を見ること**（**2 本目以降で通ったときだけ出る**）。

##### 上流の登録を DB と管理画面で扱う（`RT-292.*`。#292 の段階 2）

**設定ファイルを書き換えずに上流を増やせること**を測る。

| | 測ること |
|---|---|
| **`RT-292.1`** | **管理画面で、足して・直して・消せる**（`/IdFederationAdmin`） |
| **`RT-292.2`** | **user store に足した上流が、サインイン画面の導線に出る**（**設定の行も残る**） |
| **`RT-292.3`** | **管理者（`SystemAdmin`）でなければ開かない** |
| **`RT-292.4`** | **上流ごとの署名鍵（`.pfx` のパスとパスワード）が往復する**（#292 の段階 4-b。**パスワードは暗号化して保管する**ので、**平文に戻ること**を見る） |

**ストアは 4 通りとも測った**（実測 2026/10/14。`RT-292.4` を足した後）。

| ストア | 結果 |
|---|---|
| `mem`（既定の通し） | **8 / 8**（core / netfx） |
| `sql`（SQL Server） | **10 / 10**（`RT-297.2` を含む） |
| `ora`（Oracle） | **10 / 10** |
| `npg`（PostgreSQL） | **5 / 5**（**netfx は PostgreSQL を使えないので Skip**。従来どおり） |

> **`RT-292.4` が測るのは、入れ物（表・辞書）と画面である。**
> **DB の行の鍵で実際に署名するところまでは測っていない** —
> **配備の `.pfx` のパスワードをテストに持たせない**ためである（9 節）。
> **指定した鍵で署名していることは、`CN-5.5`（設定の行）とその歯抜けで測っている。**

**暗号文で入っていることは、SELECT して確かめた**（実測 2026/10/14。`-UserStoreType sql`）。
**`RT-292.4` は行を消して戻す**ので、**後片付けだけを止めて 1 行残し、見てから消した。**

```powershell
docker exec mpas-store-sqlserver-1 /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P '<pw>' -C -d UserStore `
  -Q "SELECT LEFT(SigningPfxPassword, 12), LEN(SigningPfxPassword) FROM IdFederationUpstreams"
```

**`enc:v1:…`（115 文字）** — **`SigningPfxFilePath` は平文**（**パスは秘密ではない**）。**#646 の後に保存した行は `enc:v2:…`**。

**歯抜け（実測 2026/10/14）。**

| 壊すもの | 期待する結果 |
|---|---|
| `IdFederationUpstreamProvider.Unprotect` から **`SigningPfxPassword` の行を外す** | **`RT-292.4` だけが落ちる**（core / netfx とも。**パスワードが平文に戻る / 実測 = 別の値**）。**他の 8 件は通ったまま** |

> **これで「暗号化して保管し、読むときに戻している」ことが測れている** —
> **暗号化していなければ、外しても往復してしまう。**

##### 動的クライアント登録（`RT-307.*`。#307 の段階 1）

| | 測ること |
|---|---|
| **`RT-307.1`** | **`registration_endpoint` で登録でき、返った `client_id` / `client_secret` で実際に認可コードが取れる** |
| **`RT-307.2`** | **トークンが無ければ `401`**／**偽のトークンは `401` ＋ `invalid_token`**／**専用 scope を持たないトークンは `403` ＋ `insufficient_scope`** |
| **`RT-307.3`** | **2 件目以降も登録できる**（**1 利用者 n クライアント**。#307 の段階 5-a）／**別々に使え、別々に消せる** |
| **`RT-307.4`** | **メタデータの誤りは `400`**（`redirect_uris` 無し / フラグメント / 相対 URI / `jwks_uri` / **壊れた `software_statement`** / `response_types` と `grant_types` の不整合 / 専用 scope の自己付与）／**どの誤りでも登録は作られていない** |
| **`RT-307.5`** | **専用トークンは、scope が 1 本に絞られ、有効期限も短い** |
| **`RT-307.6`** | **登録した `response_types` が、認可エンドポイントで効く** |
| **`RT-307.7`** | **登録した `grant_types` が、トークン エンドポイントで効く** |
| **`RT-307.8`** | **登録した `scope` が、DB に登録したクライアントでも効く** |

**使い捨ての利用者を 2 人使う**（`ClientRegistrationTests.WithDcrAsync`）。

| | 役 |
|---|---|
| **A** | **管理 API を叩くクライアントの持ち主。** 画面から、`scope` に専用 scope（`client_registration`）を登録する（ロールは **`Admin`**） |
| **B** | **登録の所有者。** ROPC の `username` / `password` で本人になる（ロールは `User`） |

> **分けないと、A の管理クライアントと B の登録が、同じ利用者に混ざる** —
> **`Helper.GetClientIdByName` と管理画面が返すのは「所有者の先頭 1 件」**なので、
> **どちらを引くかが決まらない。**
>
> **段階 5-a-1 より前は、もっと硬く効いていた** — **B の登録が「2 件目」になって断られた**
> （**1 人 1 件だった**ため）。
>
> **A のクライアントは画面から登録する。** **動的登録では専用 scope を付けられない**
> （`RT-307.4` の (7) が、それを測っている）。

> **`test.ps1 -Launch` が `EnableDynamicClientRegistration=true` で起動する。**
> **雛形の既定は無効**（口そのものを張らない）なので、
> **既に動いているサイトへ向けたときは Skip する**
> （`DynamicClientRegistration.SkipIfNotSupportedAsync` が Discovery の
> `registration_endpoint` の有無で判定する）。
> **ROPC も要る**ので、`Flows.SkipIfGrantTypeNotSupportedAsync(client, "password")` も通す。

**`RT-307.6` は、管理画面で登録したクライアントで測る。**
**`redirect_uri` の照合が先に効く**（#187。誤りを RP へ返せるようにするため）ので、
**`redirect_uri_token` の列が空のクライアントでは `invalid_request` になり、
`response_types` の絞りまで届かない。**
**両方の列を登録し、`response_types` を `code` だけにしたクライアント**（A のもの）**で測る。**

**`RT-307.7` は、A のクライアントの `grant_types` を `password` だけにして測る。**
**認可エンドポイントは `grant_types` を見ない**ので、**認可コードは取れる。**
**その code の交換が `unauthorized_client` になる。**

**歯抜け（実測 2026/10/18）。**

| 壊すもの | 実測 |
|---|---|
| `CmnEndpoints.CheckClientResponseType` を**常に true** にする | **`RT-307.6` だけが落ちる**（core / netfx の 2 件。実測 = `access_denied`。**`unauthorized_client` で止まらなくなり、同意の段まで進む**）。**16 件 / 成功 14 / 失敗 2** |
| `CmnEndpoints.CheckClientGrantType` を**常に true** にする | **`RT-307.7` だけが落ちる**（2 件。実測 = 「`access_token` を**返してしまった**」）。**16 件 / 成功 14 / 失敗 2** |
| `Helper.FilterSupportedScopes` の**クライアントごとの絞りを外す** | **`RT-307.8` だけが落ちる**（2 件。実測 = 「登録に無い `email` が**載った**」）。**16 件 / 成功 14 / 失敗 2** |
| `Helper.GetClientScopes` の **DB 参照を外す**（= 以前の振る舞い） | **10 件が落ちる**（**`RT-307.8` だけではない**）。**専用 scope が出せなくなるので、動的登録そのものが止まる**（`403` / `insufficient_scope`）。**16 件 / 成功 6 / 失敗 10** |

> **最後の 1 行が、この段階でいちばん大事な確認である。**
> **`GetClientScopes` の DB 参照は、「絞りが効くかどうか」だけの話ではない** —
> **専用 scope を「登録に明記したクライアントにだけ出す」仕掛けが、そこに乗っている。**
> **構成ファイルだけを見ていた以前の実装では、DB に登録したクライアントに
> 専用 scope を許すことが、そもそも出来ない。**

> **`Helper.GetClientScopes` の DB 参照を外すと、`RT-198.3` / `RT-198.4` も落ちる**
> （**構成ファイルのクライアントの絞りは残るので、`netfx` 側だけ**。下の「踏んだこと」を参照）。

**実測（2026/10/18）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独） | **16 件 / 成功 16 / 失敗 0**（8 ケース × core / netfx） |
| `mem`（既定の通し） | **658 件 / 成功 652 / 失敗 0 / Skip 6**（原本 **337 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **16 件 / 成功 16 / 失敗 0** |
| `ora`（Oracle） | **16 件 / 成功 16 / 失敗 0** |
| `npg`（PostgreSQL） | **16 件 / 成功 8 / 失敗 0 / Skip 8**（netfx は PostgreSQL を使えない。従来どおり） |

> **3 方言は、新しい DDL が流れた状態で測っている**（列を 11 本足した）。
> **`mem` の通しでは `Create_UserStore.sql` が流れない**ので、**列の追加は何も確かめられない。**
> **`oracle` と `postgres` はコンテナを作り直した**（`init` は新しいコンテナでしか流れない）。
> **`docker compose rm` には必ずサービス名を付けること**（#306 で踏んだ）。

> **1 回目の通しで `RT-305.5`（netfx）が 1 件だけ落ちた。**
> **単独では通り、2 回目の通しでは 失敗 0 だった**ので、**間欠である。**
> **`RT-305.5` は「窓の中で 330 回叩き切る」テスト**で、
> **通しの窓は 20 秒**（`RateLimitWindowSeconds`）しかない。
> **通しが重くなると、叩き切る前に窓が変わって回数が 0 に戻る。**
> **RT-307 で netfx 側のケースが 16 件増えた**ので、**踏む確率は上がっている。**

###### 踏んだこと : `test.ps1 -Launch` は net48 版をビルドし直さない

**歯抜けを戻した直後、ビルドせずに通しを回して 3 件落ちた**（実測）。

| 落ちたもの | なぜ |
|---|---|
| `RT-198.3` / `RT-198.4` / `RT-307.8`（**すべて netfx**） | **net48 版が、歯抜けを入れたままのビルドで動いていた** |

**`test.ps1 -Launch` は、net10.0 版だけを `dotnet build` してから起動する。**
**net48 版は、既にビルドされている出力を IIS Express に読ませるだけ**である。

> **`CommonLibrary` を触ったら、`1_BuildAll.ps1` を回してから通すこと。**
> **core だけ直っていて netfx が古い、という状態は、
> 「片方だけ落ちる」という形で現れる**（この実装がいちばん検出したい形と同じ見え方になる）。

##### 管理 API（`RT-307.9` 〜 `.13`。#307 の段階 2）

**登録の応答で返る `registration_client_uri` と `registration_access_token`**（RFC 7592 §3 で、
**どちらも REQUIRED**）**を使って、`GET` / `PUT` / `DELETE` を叩く。**

| | 測ること |
|---|---|
| **`RT-307.9`** | **`GET` で登録の全体が読める**（`client_id` が変わらない・`registration_client_uri` と `registration_access_token` が返る・**`client_secret` は返らない**） |
| **`RT-307.10`** | **`PUT` の全置換が、実際に効く**（**新しい `redirect_uri` で認可コードが取れ、古い方では取れない**・**外した `scope` がトークンに載らない**） |
| **`RT-307.11`** | **`DELETE` は `204`（本体なし）**／**既に出ているアクセス トークンも通らなくなる**／**2 回目は `401`**／**同じ利用者が登録し直せる** |
| **`RT-307.12`** | **`registration_access_token` 以外では叩けない**（無し・偽・**段階 1 の専用 scope の AT**・**別の登録のトークン**・**知らない `client_id`** — **すべて `401`**） |
| **`RT-307.13`** | **`PUT` の誤りは `400`**（`client_id` 無し / 不一致・`redirect_uris` 無し・`client_secret` 不一致・専用 scope の自己付与）／**どの誤りでも登録は変わらない** |

**使い捨ての利用者 2 人は、段階 1 と同じ**（`WithDcrAsync`）。

> **2 つ目の登録が要るケース**（`RT-307.12` の (6)「別の登録のトークンでは触れない」）**は、
> 消してから作り直して得ている。** **段階 5-a で 2 件を同時に持てるようになった**が、
> **ケースはそのままにしてある**（**測っている観点は「別の登録のトークンでは触れない」**で、
> **2 件の作り方は関係しない**）。

> **`RT-307.12` の (5)「知らない `client_id`」は `401` であって `404` ではない**
> （RFC 7592 §2.1 〜 §2.3 の MUST）。
> **撃ち分けると「在るが触れない」ことが、外から分かってしまう。**

**歯抜け（実測 2026/10/18。どれも `RT-307` 単独の 26 件で測った）。**

| 壊すもの | 実測 |
|---|---|
| `ClientRegistrationProvider.Authorize` の**トークンの照合を、常に通るようにする** | **`RT-307.12` だけが落ちる**（core / netfx の 2 件）。**26 件 / 成功 24 / 失敗 2** |
| `ClientRegistrationProvider.Update` の **`client_id` の一致確認を外す** | **`RT-307.13` だけ**（2 件）。**26 件 / 成功 24 / 失敗 2** |
| **`Helper.HasClient` を、常に真にする**（= **段階 2 で直す前の振る舞い**） | **`RT-307.11` だけ**（2 件）。**26 件 / 成功 24 / 失敗 2** |

> **「`DELETE` で `Users.ClientID` を空にしない」という歯抜けも測ったが、1 件も落ちなかった**
> （26 件 / 成功 26）。**理由は、段階 1 の `Register` が「宙に浮いた `client_id`」を許容すること**で、
> **`!string.IsNullOrEmpty(user.ClientID) && Saml2OAuth2DataProvider.Get(user.ClientID) != null`**
> という条件なので、**行が消えていれば、`Users.ClientID` が残っていても登録し直せる。**
> **その後、空にしてはならないことが分かった**（下の「踏んだこと」）ので、
> **段階 2 の実装は空にしなかった。**
> **段階 5-a-1 で `Users.ClientID` を列ごと落としたので、この歯抜けは作れなくなった。**

> **最後の 1 行が、段階 2 でいちばん大事な確認である。**
> **以前は「クライアントがまだ在るか」の確認が効いていなかった**
> （`Helper.GetClientSecret` は**未登録でも空文字を返す**ので、`!= null` が常に真だった）。
> **`DELETE` を入れると、ここが正面から当たる** —
> **払い下げたクライアントのアクセス トークンが、期限（既定 360 分）まで通ってしまう。**

**測っていないもの。**

| | |
|---|---|
| **管理 API のレート制限**（`register_mgmt` のバケツ） | **口の表に入れただけ**で、**`429` を測っていない**（#305 の `RT-305.*` は `/token` の口で測っている。**通しを重くすると `RT-305.5` の間欠が増える**） |
| **`2000` 文字いっぱいのメタデータ** | **段階 1 と同じく、測っていない**（DDL が通ることと、短い値が動くことまで） |

**実測（2026/10/19）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **26 件 / 成功 26 / 失敗 0 / Skip 0**（13 ケース × core / netfx） |
| `mem`（既定の通し） | **661 件 / 成功 654 / 失敗 1 / Skip 6**（原本 **342 件**。**Skip は従来の 6 件のまま**）。**失敗の 1 件は `RT-305.1`（netfx）**で、**単独では通る**（下の注） |
| `sql`（SQL Server） | **26 件 / 成功 26 / 失敗 0** |
| `ora`（Oracle） | **26 件 / 成功 26 / 失敗 0** |
| `npg`（PostgreSQL） | **13 件 / 成功 13 / 失敗 0 / Skip 13**（netfx は PostgreSQL を使えない。従来どおり） |

> **`mem` の通しで `RT-305.1`（netfx）が 1 件落ちた。**
> **単独では 4 件すべて通る**（実測）ので、**間欠である。**
> **`RT-305.1` は「ポーリングが速すぎたら `slow_down`」を測る**もので、
> **要求の間隔に依る** — **通しが重いと、間隔が開いて `authorization_pending` になる**
> （**実測はまさにそれだった**）。
> **段階 1 の `RT-305.5` と同じ性質**である（#305 の窓・間隔に依るテスト）。
> **#574 で、2 回のポーリングの時間を測り、窓を過ぎてから 2 回目が届いたら新しい要求で測り直すようにした**（下の `RT-305.*` の注）。

> **3 方言は、新しい DDL（`RegistrationAccessToken` の 1 列）が流れた状態で測っている。**
> **`mem` の通しでは `Create_UserStore.sql` が流れない**ので、**列の追加は何も確かめられない。**
> **`oracle` と `postgres` はコンテナを作り直した**（`init` は新しいコンテナでしか流れない）。
> **`docker compose rm` には必ずサービス名を付けること**（#306 で踏んだ）。

> **`RT-307.9` 〜 `.13` は、列が無ければ通らない** —
> **登録の時点でハッシュを保存できず、`GET` が `401` になる。**
> **方言ごとに通ったことが、そのまま「列が在る」ことの確認になっている。**

###### 踏んだこと : DDL を変えたら `container\Store\0_CopyInitSql.ps1` を回す

**3 方言の通しが、1 回目は全件落ちた**（実測 : `sql` と `ora` は 26 件すべて、`npg` は core の 13 件すべて）。
**症状は「ログイン画面が HTTP 500」**で、**サイトのログに
`column "registrationaccesstoken" does not exist`** が出ていた。

| | |
|---|---|
| **DDL の原本** | `root\files\resource\MultiPurposeAuthSite\Sql\{sqlserver,oracle,pstgrs}` |
| **コンテナが読むもの** | `container\Store\{sqlserver,oracle,postgres}\init`（**複写。`.gitignore` 済み**） |
| **複写するもの** | **`container\Store\0_CopyInitSql.ps1`**（**`1_DockerComposeUp.bat` は起動の前に必ず呼ぶ**が、**`test.ps1` 経由の起動は呼ばない**） |

> **`sqlserver` は毎回 init を流し直す**ので、**古い複写のまま DB を作り直す** —
> **「作り直したのに古い」**という形で出る。
> **`oracle` と `postgres` は、新しいコンテナのときだけ init が流れる**ので、
> **複写とコンテナの作り直しの両方**が要る。
>
> **同じ踏み方は #245 の段階 3 でもあった**（`0_CopyInitSql.ps1` の説明に書いてある）。
> **DDL を変えた回は、必ずこれを回すこと。**

###### 踏んだこと : `Users.ClientID` は空にできない（`mem` では出ない）

**複写を直して測り直したら、`sql` で `RT-307.11` と `RT-307.12` が落ちた**
（**26 件 / 成功 22 / 失敗 4**。**`DELETE` が `204` ではなく `500`**）。

| | |
|---|---|
| 何をしていたか | **`DELETE` で `Users.ClientID` を空にしていた**（「登録し直せるように」） |
| なぜ駄目か | **`Users.ClientID` は NOT NULL で、一意索引（`ClientIDIndex`）が張られている**。**`Saml2OAuth2Data.ClientID` から `Users.ClientID` への外部キー**も在る |
| 既存の作り | **管理画面の `RemoveSaml2OAuth2Data` も、同じ理由で空にしていない**（**「一意制約エラーになるので」というコメントが残っていた**） |
| 直し | **空にしない。** **同意だけ落とす。** **登録し直せるのは、段階 1 の `Register` が「登録の行が無ければ通す」から** |

> **`mem` のストアには制約が無いので、`mem` の通しでは出ない。**
> **`mem` で 26 件すべて通っていても、DB ストアでは落ちる**という形である。
> **`Users` と `Saml2OAuth2Data` を跨いで書く変更は、必ず方言でも測ること。**
>
> **段階 5-a-1 で、この制約ごと落とした**（**所有者は `Saml2OAuth2Data.OwnerUserId` へ移した**）。
> **踏んだ記録として残す** — **教訓（跨ぐ変更は方言でも測る）は、そのまま効いている。**

##### クライアント認証の方法（`RT-307.14` 〜 `.17`。#307 の段階 3）

**`token_endpoint_auth_method` を動的登録から設定できるようにした分**を測る。
**検証する側は実装済み**（`private_key_jwt` は #239 / #129 の段階 2、`tls_client_auth` は #226）で、
**動的登録だけが断っていた。**

| | 測ること |
|---|---|
| **`RT-307.14`** | **`private_key_jwt` ＋ `jwks` で登録でき、その鍵の `client_assertion` で `/token` が通る**／**応答が方法と `jwks` を返す**／**`client_secret` も返る**（一律発行）／**その秘密では通らない** |
| **`RT-307.15`** | **`tls_client_auth` ＋ DN で登録でき、その証明書で `/token` が通る**／**Subject が違う証明書では通らない**（**既定は core だけ**） |
| **`RT-307.16`** | **登録の時点で断る 6 つ**（`private_key_jwt` に鍵なし・`tls_client_auth` に DN なし・知らない方法・`jwks` に RSA 2 本・`jwks_uri`・`device_code` × `private_key_jwt`） |
| **`RT-307.17`** | **`PUT` で方法を省くと秘密ベースに戻る**／**`jwks` は持ち越される**（**省いても消さない**）／**戻った後は秘密で交換できる** |

**使い捨ての利用者 2 人は、段階 1・2 と同じ**（`WithDcrAsync`）。

> **`RT-307.15` は、既定では net10.0 版だけを測る**（`MtlsTests` と同じ前提）。
> **net48 版（IIS Express）はテスト用 CA の手当てが要る**ので、
> **`-NetFxMtls` を付けたときだけケースを作る**（**Skip にもしない**。14_TESTING.md 5 節）。
> **前提の判定は `MtlsTests.SkipIfNoMtls` を共用する**（同じことを 2 か所に書かないため）。
> **net48 版では、登録する DN を `KnownClients.MtlsSubjectDn` に固定する**（#460）。
> net10.0 版は実行のたびに新しい DN の証明書をその場で作るが、**net48 版は `SetupNetFxMtls.ps1` の `Prepare` が作った証明書しか使えない**
> （以前は実行ごとの DN のまま、`-NetFxMtls` の通しで「証明書がありません」で落ちていた）。

###### 既存のテストに及んだ影響（**同じ事情が、配備にも及ぶ**）

**「登録された方法でなければ通さない」**ようにしたので、
**1 つのクライアントが「秘密でも鍵でも通る」ことはできなくなった。**

| | |
|---|---|
| **`TestClient`** | **秘密で認証する**（ほぼ全てのケースがそう使う）。**方法は明示しない** |
| **`TestClient_24`（新規）** | **`TestClient` を写し、`token_endpoint_auth_method` を `private_key_jwt` にした種データ。** **`RT-239.1` 〜 `.4` / `RT-129.1` を、こちらへ向けた** |
| **`FAPI2_Client`** | **構成ファイルに `token_endpoint_auth_method": "private_key_jwt"` を明記した**（fapi2。`RT-238.*` / `RT-239.5`。自己テストの FAPI2 のボタンが選ぶ。`RT-345.1`・`RT-345.2`） |
| **`FAPI2_MTLS_Client`** | **fapi2 で `tls_client_auth` を明記した**（#345。自己テストの MTLS のボタンが選ぶ。`RT-345.3`。**net10.0 版だけ**：自己テストが添える `SpRp_ClientCertPfxFilePath` の証明書は自己署名で、net48 版（IIS Express）は通さない）。**構成ファイルに無ければ `RT-345.3` は Skip** |
| **`FAPI1_PrivateKeyJwt_Client`** | **fapi1 で `private_key_jwt` を明記した**（#341。自己テストの FAPI1 のボタンが選ぶ。`RT-341.1`・`RT-341.2`（PKCE も送る。OpenTouryo#670））。**`FAPI1_Client` は明示しないまま**（`client_secret` で種別の判定まで進むことを測る E2E が使う） |
| **`TestClient2_2` / `TestClient2_3`** | **`tls_client_auth` を明記**（`FA-6.*`。**DN を登録しただけでは通らない**） |
| **`TestClient_8`** | **`private_key_jwt` を明記**（`RT-262.1`） |

> **`RT-239.1` 〜 `.3` は、以前は「交換は `client_secret`、更新や失効は `client_assertion`」と
> 混ぜていた。** **仕様（RFC 7591 §2）の `token_endpoint_auth_method` は 1 つ**であり、
> **混ぜられたのは、この実装が方法を見ていなかったから**である。
> **いまは、交換も `client_assertion` で行う**（`TokenByClientAssertionAsync`）。

> **`EX-7.*`（JWT Bearer の認可グラント）は影響を受けない** —
> **`GrantJwtBearerTokenCredentials` が自前で署名を検証する経路**で、
> **クライアント認証（`ClientAuthentication`）を通らない。**
> **SAML2 の `AuthnRequest` の署名検証と、Request Object（JAR）の検証も同じ**で、
> **登録された鍵を別の用途で使っている**ため、方法の判定は効かない。

**歯抜け（実測 2026/10/19）。**

| 壊すもの | 実測 |
|---|---|
| **`CmnEndpoints.AllowsAuthMethod` を常に true にする**（= 段階 3 より前の振る舞い） | **`RT-307.14` だけが落ちる**（core / netfx の 2 件）。**33 件 / 成功 31 / 失敗 2** |
| `ClientRegistrationProvider.Validate` の**材料の確認を外す**（鍵・DN が無くても登録させる） | **`RT-307.16` だけ**（2 件）。**33 件 / 成功 31 / 失敗 2** |
| `ParseJwks` の**同じ `kty` が 2 本の判定を外す**（先頭を採る） | **`RT-307.16` だけ**（2 件。**「RSA が 2 本」が通ってしまう**）。**33 件 / 成功 31 / 失敗 2** |

**測っていないもの。**

| | |
|---|---|
| **net48 版の `tls_client_auth`** | **テスト用 CA の手当てが要る**（`-NetFxMtls`）。**既定の通しでは、ケースを作らない** |
| **`jwks` に EC 1 本だけを登録した場合** | **`RT-307.14` は RSA で測っている**（`ParseJwks` は両方を同じ道で入れる）。**ES256 の `client_assertion` は `RT-129.1` が測る**（種データ側の登録） |
| **`client_secret_basic` と `client_secret_post` の撃ち分け** | **区別しない**（この層はどちらで来たかを知らない）。**仕様の値としては受けるが、振る舞いは同じ** |
| **デバイス フロー × 鍵だけのクライアント** | **登録では断る**（`RT-307.16` の (6)）が、**構成ファイルや画面から作った「鍵だけ」の登録**（秘密も DN も無い）**が、デバイス フローで断られること自体は測っていない** |

**実測（2026/10/19）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **33 件 / 成功 33 / 失敗 0**（**17 ケース × 2 − 1**。**`RT-307.15` は netfx のケースを作らない**） |
| `mem`（既定の通し） | **675 件 / 成功 669 / 失敗 0 / Skip 6**（原本 **346 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **33 件 / 成功 33 / 失敗 0** |
| `ora`（Oracle） | **33 件 / 成功 33 / 失敗 0** |
| `npg`（PostgreSQL） | **17 件 / 成功 17 / 失敗 0 ＋ Skip 16**（netfx は PostgreSQL を使えない。従来どおり） |

> **3 方言は、`mem` の通しと同じ版で取り直してある**（**最後の直しの後**）。
> **1 回目（直す前）と同じ値だった** — **`RT-307.*` のコードは、その直しで
> 1 行も変えていない**ため（直したのは `TestClients.cs` の種データ 1 件と、
> `RT-245.5` / `RT-129.3` の向き先だけ）。
>
> **1 回目の取り直しは、機械のメモリ不足で打ち切られた**（`sql` の途中）。
> **DB を 3 つ同時に起動しないこと**は `container\Store\docker-compose.yml` の頭にも書いてあるが、
> **`mem` の通しの直後に方言を続けると、それだけでも足りなくなることがある** —
> **1 つずつ、間でサイトを止めて回すこと。**

> **DDL を 1 列足した**（`TokenEndpointAuthMethod`）ので、**3 方言でも測る。**
> **`container\Store\0_CopyInitSql.ps1` を回すこと**（下の「踏んだこと」と同じ理由）。

##### `software_statement`（`RT-307.18` 〜 `.21`。#307 の段階 4）

**署名付きの主張を受けるようにした分**を測る。
**「署名が正しいこと」と「信頼していること」と「主張が本文に勝つこと」は別の話**なので、分けて測る。

| | 測ること |
|---|---|
| **`RT-307.18`** | **statement で登録でき、主張した値が本文（plain JSON）に勝つ**／**statement だけ・本文だけの項目も使われる**／**`software_statement` は応答に出ない**／**主張された折り返し先で実際に認可コードが取れ、本文に書いた方では取れない** |
| **`RT-307.19`** | **壊れた statement は `400` ＋ `invalid_software_statement`**（JWT でない・**署名が合わない**・`iss` 無し・`exp` 切れ・**`aud` が別の AS**） |
| **`RT-307.20`** | **知らない発行者は `400` ＋ `unapproved_software_statement`**（**署名が通る鍵で作っても**、`iss` が信頼一覧に無ければ受けない） |
| **`RT-307.21`** | **`PUT` でも statement が効く**／**壊れた statement の `PUT` は `400` で登録は変わらない**／**省いた `PUT` は本文が通る**（全置換） |

**使い捨ての利用者 2 人は、段階 1 〜 3 と同じ**（`WithDcrAsync`）。

###### 署名鍵は、配備の `SpRp_RsaPfxFilePath` を使う

**statement を署名する側（ベンダ）の鍵を、テストが持つ必要がある。**
**新しい鍵は作らず、既に在る対を使う。**

| | |
|---|---|
| **テストが署名する鍵** | **`SpRp_RsaPfxFilePath`**（`SHA256RSA_Client.pfx`）。`JwsSigner.SignRS256` |
| **サイトが検証する鍵** | **その対の `.cer`**（`SHA256RSA_Client.cer`）を、**発行者の `cer_file_path` として渡す** |
| **期待する `iss`** | **`https://vendor.opentouryo.com`**（`test.ps1` の `$script:SoftwareStatementIssuer`） |

**渡し方は `EnableDynamicClientRegistration` と同じ**（**雛形の既定は空**で、**`test.ps1` が環境変数で渡す**）。

```
net10.0 : appSettings__SoftwareStatementIssuers__e2e_vendor__issuer  ほか（節として読む）
net48   : SoftwareStatementIssuers（1 本の JSON 文字列）
```

> **`test.ps1` は、テスト側へ しるし を渡す** — **`MPAS_SOFTWARE_STATEMENT_ISS`。**
> **渡っていなければ、`RT-307.18` 〜 `.21` は Skip する**（`MtlsTests.SkipIfNoMtls` と同じ作法）。
> **`-Launch` を付けないで回したときや、コンテナを相手にしたときは、この 8 件が Skip になる。**
>
> **しるしの値を `iss` に使う**（テスト側で別に持たない）。
> **2 か所に書くと、設定を替えたときに食い違う。**

###### `RequireSoftwareStatement` は、ケースを分けずに実測した

**通しは false で回す**（**true にすると、statement を添えないケースが全部落ちる**）。
**ケースを足す代わりに、環境変数で true にして `RT-307` を 1 回回した**
（**設定ファイルを触らずに済む** — **`test.ps1` が立てる環境変数は子プロセスへ継がれる**）。

| | |
|---|---|
| **通し（false）** | **添えれば効き、添えなくても登録できる** |
| **true の 1 回** | **statement を添えないケースが落ちる**（実測は下の表）。**添えるケースは通る** |

> **`RT-307.21` が落ちるのが、いちばん大事な確認である。**
> **その (4)「statement を省いた `PUT` は本文が通る」が `400` になる** ＝
> **閉じたかった穴が、実際に閉じている。**
>
> **`PUT` に効かせたのは、そのため**である。
> **statement を保管していない**ので、**`PUT` で省かれたら「主張されていた値」を思い出せない。**

###### 既存のテストで、期待が変わったもの

| | |
|---|---|
| **`RT-307.4` の (5)** | **壊れた statement（`eyJ.eyJ.sig`）の `error`** が、**発行者を設定した配備では `invalid_software_statement`**（**設定していなければ従来どおり `unapproved_software_statement`**）。**どちらでも `400` で、登録は作られない** |

**ケースの側で、配備を見て期待を切り替えている**（`SoftwareStatementIssuer()` が空かどうか）。
**段階 3 のときのような「向き先の付け替え」は要らなかった** —
**statement は、既存のクライアントの振る舞いを変えないため**である。

**歯抜け（実測 2026/10/20）。**

| 壊すもの | 実測 |
|---|---|
| **`SoftwareStatementProvider.Merge` の優先順位を逆にする**（本文が在れば上書きしない） | **`RT-307.18` と `RT-307.21` が落ちる**（各 core / netfx の 2 件）。**41 件 / 成功 37 / 失敗 4** |
| **署名の検証を飛ばす**（`jws.Verify` の結果を見ない） | **`RT-307.19` と `RT-307.21` が落ちる**（4 件）。**41 件 / 成功 37 / 失敗 4** — **`.21` も落ちるのは、その (3)「壊れた statement の `PUT` は `400`」も 署名の検証に依っているため** |
| **発行者の照合をしない**（`SoftwareStatementIssuers.Find` が、どの `iss` でも 1 件目を返す） | **`RT-307.20` だけ**（2 件）。**41 件 / 成功 39 / 失敗 2** |

**測っていないもの。**

| | |
|---|---|
| **`ES256` で署名した statement** | **`alg` の照合は実装しているが、測っているのは `RS256` だけ**（`SigningKeys.CreateJwsFromCer` が alg → class を 1 か所で持つので、**鍵の種類が変わるだけ**） |
| **発行者の鍵の入れ替え**（新旧を並べて試す） | **出来ない**（**`Find` は一致する最初の行だけを返す**）。**段階 5 以降**（13_CONFIGURATION.md の「気をつける所」） |
| **`.cer` が読めないときの振る舞い** | **`unapproved_software_statement` に倒す**ことは実装しているが、**E2E では測っていない**（**設定を壊して回す形になる**） |
| **発行者ごとに許す範囲を絞ること** | **実装していない**（**いまは「信じるか、信じないか」の 2 択**）。段階 5 以降 |

**実測（2026/10/20）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **41 件 / 成功 41 / 失敗 0**（**21 ケース × 2 − 1**。**`RT-307.15` は netfx のケースを作らない**） |
| **`RequireSoftwareStatement` を true にした配備** | **41 件 / 成功 16 / 失敗 25**（**statement を添えないケースが落ちる**。**`RT-307.18` 〜 `.20` は通る**。**`RT-307.21` も落ちる** — **その (4)「省いた `PUT` は本文が通る」が `400` になるため** ＝ **閉じたかった穴が閉じている**） |
| `mem`（既定の通し） | **683 件 / 成功 677 / 失敗 0 / Skip 6**（原本 **350 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **41 件 / 成功 41 / 失敗 0** |

> **通しで取り違えは出なかった**（**段階 3 では、ここで 2 件出た** — 1 クライアント 1 方法の帰結）。
> **段階 4 は、既存のクライアントの振る舞いを変えていない** —
> **`software_statement` を添えない要求の道は、1 行も変わらない。**
> **増えたのは 8 件**（675 → 683）で、**Skip は従来の 6 件のまま。**
>
> **1 回目の通しは、機械のメモリ不足で打ち切られた**（テスト実行の途中）。
> **回すときは 1 つずつ、間でサイトを止めること**（段階 3 でも踏んだ）。
> **`mem` の通しの直後に方言を続けると、それだけで足りなくなることがある。**

> **方言は `sql` だけでよい。** **この段階は DDL を変えていない**（**列を 1 つも足していない**）ので、
> **`ora` / `npg` を取り直す理由が無い** — **`RT-307.18` 〜 `.21` が通る DB の道は、
> `Saml2OAuth2DataProvider.Create` / `Update` / `Get` で、段階 1 〜 3 のケースと同じ列**である。
> **`sql` を測るのは、制約が在る側で、登録の作成・更新・削除が通ることを見るため**である
> （段階 2 でそこを踏んだ。**当時の制約は `Users.ClientID` の一意索引と外部キー**で、
> **段階 5-a-1 でそれごと落とした**）。
##### 1 利用者 n クライアント（`RT-307.3` の書き換え。#307 の段階 5-a）

**所有者の置き場所を移した分**を測る。**ケースは増やさず、`RT-307.3` の意味を変えた。**

| | 測ること |
|---|---|
| **`RT-307.3`** | **2 件目も `201`**／**`client_id` / `client_secret` / `registration_access_token` が 1 件目と違う**／**どちらでも認可コードが取れる**（それぞれの折り返し先で）／**1 件目を `DELETE` しても、2 件目は `GET` で読めて認可コードも取れる** |

**段階 1 では「2 件目は `403` ＋ `access_denied`」を測っていた。**
**あれは仕様の要求ではなく、器の都合だった**ので、**ケースごと向きを変えた。**

| | いま |
|---|---|
| **所有者** | **`Saml2OAuth2Data.OwnerUserId`**（`Users.Id` を指す。行ごと） |
| **落としたもの** | **`Users.ClientID`**（列ごと）／**その一意索引**／**旧い外部キー**／**`ApplicationUser.ClientID`** |
| **上限** | **無い**（設定キーも増やしていない） |

###### 種データの利用者が要らなくなった

**以前は、E2E の種データ（#264）のクライアント 1 件につき、利用者 1 人を作っていた** —
**外部キー（`Saml2OAuth2Data.ClientID` → `Users.ClientID`）を満たすためだけ**である。
**張り替えたので、その利用者はもう作らない**（**`OwnerUserId` は空**）。

> **`ClientName` は、従来どおり入る**（**ラベル**）。
> **`Helper.GetClientName` が「登録が在るか」の判定と、`client_credentials` の `sub` に使う**
> （**同じ名前の利用者は引かない**。#294）ため、
> **消してはならない。**

###### 管理画面は、まだ 1 件だけを扱う（段階 5-a-1 の時点）

**`Saml2OAuth2DataProvider.GetFirstByOwner` で「所有者の先頭 1 件」を出していた。**
**この画面の UI テスト（`RT-277.1` / `RT-277.2` / `RT-297.1`）と、画面から登録するテスト**
（`ManageClientRegistration.RegisterWithSecretAsync`）**の振る舞いは変わらなかった。**

> **`RT-257.*` はこの画面ではない**（**サインアップと、利用者・ロール管理の画面**。#257）。
> **ここを取り違えて書いていたので、直した。**

> **どれが先頭かは決めていなかった**（`ORDER BY` を書いていない）。
> **`mem` は辞書の順、DB は索引の都合**である。
>
> **段階 5-a-2 で `client_id` の昇順に決めた** — **一覧の行が毎回入れ替わらないように**で、
> **E2E が「2 件目」を指せる**ようにもなった。

**歯抜け（実測 2026/10/20）。**

| 壊すもの | 実測 |
|---|---|
| **`Register` が `OwnerUserId` を書かないようにする** | **`RT-307.3` だけが落ちる**（core / netfx の 2 件。**(6) の「2 件目も、もう読めない」が `200`**）。**41 件 / 成功 39 / 失敗 2** |
| **`GetByOwner` が所有者で絞らないようにする**（全件返す） | **1 件も落ちない**（**41 件 / 成功 41**）。**`RT-307` 群では守られていない**（下の「測っていないもの」） |
| **`GetFirstByOwner` が常に null を返すようにする** | **41 件すべて落ちる**（成功 0）。**管理画面の経路が前提に入っているため**で、**狙いを絞れていない** |

> **`Register` の歯抜けが、足したケースの値打ちを示している。**
> **(6) を足す前は、この歯抜けで 1 件も落ちなかった** —
> **つまり「所有者を書いていること」は、どのケースでも守られていなかった。**
> **歯抜けを用意していて気付いた**ので、**(6) を足してから測り直した。**

**測っていないもの。**

| | |
|---|---|
| **既存データの移行**（`ALTER` ＋ `UPDATE` ＋ FK の張り替え ＋ 列の削除） | **E2E は毎回作り直す**（`Create_UserStore.sql`）ので、**移行の手順は測っていない。** **文書に 3 方言ぶん書いた**（`13_CONFIGURATION.md`） |
| **n 件を持つ利用者が、管理画面で保存したとき** | **画面が扱う 1 件に寄る**（**段階 5-a-1 の割り切り**）。**段階 5-a-2 で一覧にする** |
| **所有者の居ない登録**（`OwnerUserId` が空）**を、管理画面から触ること** | **出来ない**（**所有者で引くので、画面には出ない**）。**種データと構成ファイルのクライアントが、その立場** |
| **何件まで作れるか** | **上限を設けていない**ので、**件数の限界は測っていない**（**レート制限は #305 の `RT-305.*` が測る**） |
| **`GetByOwner` が所有者で絞っていること** | **`RT-307` 群では守られていない**（歯抜け b が 1 件も落ちない）。**絞りが効くのは管理画面の経路**で、**それを見るのは この画面の UI テスト**（`RT-277.*`。**`RT-257.*` ではない** — あれはサインアップと利用者・ロール管理である）。**段階 5-a-1 の時点では、どのケースも落ちなかった** — **段階 5-a-2 の `RT-277.9` が、一覧の件数で捕まえる**（下の節） |
| **所有者が n 件持つときの、管理画面の見え方** | **先頭 1 件を出すだけ**（段階 5-a-1 の割り切り）。**「どれが出るか」は決めていない**ので、**測れる形になっていない** |

**実測（2026/10/20）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **41 件 / 成功 41 / 失敗 0**（**21 ケース × 2 − 1**。**`RT-307.15` は netfx のケースを作らない**） |
| `mem`（既定の通し） | **683 件 / 成功 677 / 失敗 0 / Skip 6**（原本 **350 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **41 件 / 成功 41 / 失敗 0** |
| `ora`（Oracle） | **41 件 / 成功 41 / 失敗 0** |
| `npg`（PostgreSQL） | **21 件 / 成功 21 / 失敗 0 ＋ Skip 20**（netfx は PostgreSQL を使えない。従来どおり） |

> **DDL を変えたので 3 方言とも測る**（**列 1 つ ＋ 一意索引 ＋ 外部キーの張り替え ＋ 列の削除**）。
> **`container\Store\0_CopyInitSql.ps1` を回すこと**（段階 1・3 と同じ理由）。
>
> **`Users` と `Saml2OAuth2Data` を跨いだ変更**なので、**`mem` では出ない失敗が在り得る** —
> **段階 2 でそこを踏んだ**（`Users.ClientID` を空にして `sql` で `DELETE` が `500`）。
> **今回は、その制約ごと落としている。**
>
> **回すときは 1 つずつ、間でサイトを止めること**（段階 3・4 で踏んだメモリ不足）。
##### クライアントの鍵を `jwks_uri` から引く（`RT-309.*`。#309 の段階 1）

| | 測ること |
|---|---|
| **`RT-309.1`** | **動的登録で `jwks_uri` を登録でき、その URL に置いた鍵の `client_assertion` で `/token` が通る**（**応答に `jwks_uri` が返り、`jwks` は返らない**）／**`jwks` との併記は `400`**／**読めない URL は `400`** |
| **`RT-309.2`** | **画面から登録した `jwks_uri`**（**取りに行っていない**）**は、1 回目のクライアント認証で断られ、背景で補充された後は通る** |
| **`RT-309.3`** | **同じ URL の中身を入れ替えると、`PUT` で読み直して新しい鍵（EC / ES256）で通り、古い鍵（RSA）では通らなくなる** |
| **`RT-309.4`** | **`software_statement` の中だけで主張された `jwks_uri`** でも登録でき、**1 回目のクライアント認証から通る**（**段階 2**。段階 1 では `400` だった） |
| **`RT-363.1`** | **登録を直さずに `jwks_uri` の鍵を `kid` の違う鍵に入れ替えても、新しい鍵（ヘッダに知らない `kid`）が、取り直しの下限（1 分）を過ぎた後の 1 回目から通る**（下限の内側では断る）（OIDC Core 1.0 §10.1.1 の準用。#363。**知らない `kid` なら、`RemoteJwkSetStore.GetJwkAsync` の下限に従ってその場で取り直し、上限 3 秒まで待つ**。**`kid` の無い assertion は、以前どおり**＝`RT-309.2`）。**登録のときの取得から 1 分は取り直さない**ので、**入れ替えの後に 65 秒待ってから送る**（適合性テストも 60 秒待つ。このケースだけで約 1 分×2） |

###### 相手の `jwks_uri` は、静的配信のコンテナで用意する

**`jwks_uri` が指す先は、本来クライアント（RP）が公開する。**
**E2E のクライアントは `HttpClient` のコードで、HTTP サーバを持たない** —
**配るだけのものを 1 つ置いた**（`container/E2E/docker-compose.yml` の `jwks`。**44305**）。

| | |
|---|---|
| **中身を書くのはテスト** | **ホストの `container/E2E/jwks` に `.json` を置く**（**同じテストの中で消す**。`.json` は `.gitignore`） |
| **URL はケースごとに分ける** | **キャッシュはプロセスの中で URL ごと**なので、**同じ URL では「空の状態」を測れない** |
| **既存の `/jwkcerts` は使わない** | **あれは `JwkSet_Upstream.json` を配っており、`RT-140.*` / `CN-5.*` も見ている共有のファイル**である（**書き替える測りを入れると、戻し忘れが ID 連携を壊す**） |
| **`sendfile off`** | **bind mount したファイルを書き替えると、古い中身を返すことがある**ので、落としてある（`container/E2E/jwks-nginx.conf`） |
| **平文の http** | **実装は `https` を要求するが、ループバックだけは許している**ので、**証明書を用意していない** |

> **コンテナが上がっていなければ Skip する**（`Infrastructure/JwksUri.SkipIfNotAvailableAsync`）。
> **`container\E2E\2_DockerComposeUp.bat` は、これも一緒に起動する。**

###### 測るのは `/revoke`（`RT-309.2` / `.3`）

**クライアント認証だけを通る口**なので、**鍵の出どころだけを見られる。**
**RFC 7009 §2.1 は「トークン エンドポイントと同じクライアント認証」を求めており**、
**知らないトークンは成功**（`200`。§2.2）なので、**合否がクライアント認証だけで決まる。**

###### 踏んだこと : 使い捨ての利用者は `Admin` で作る

**クライアント登録の画面（`/Manage/AddSaml2OAuth2Data`）は、
`SystemAdmin` か `Admin` でなければ開かない**（`ManageController`）。
**`User` で作ると、画面から登録できず「前提」で落ちる。**

**`GrantTypes` を絞ってもいけない** — **画面が `ResponseTypes` との噛み合いを見る**ので、
**`password` だけを登録しようとすると、登録そのものが通らない。**

###### 起動のときの温めは、E2E では測れない（目視の手順。#309 の段階 2）

**サイトの起動は `test.ps1` が握っており、テストから再起動できない**
（**プロセスを殺すと、xUnit が並列に回している他のケースを壊す**）。
**ログで確かめる。**

| | |
|---|---|
| **出る場所** | **`C:\root\files\resource\MultiPurposeAuthSite\Log` の、net10.0 版は `OPERATION_Core.<日付>.log`**、**net48 版は `OPERATION.<日付>.log`**（**2 つのアプリで名前が違う**。同じファイルに書かないよう分けている。#434 より前の net10.0 版の設定ファイルでは `C:\root\files\resource\Log\OPERATION.<日付>.log`） |
| **出る文字列** | `The jwks_uri warm-up read <n> of <m> JWK Sets.`（**0 件でも出る** ＝ **仕掛けが動いていることの印**） |

**設定ファイル側の経路は、環境変数 1 本で確かめられる**（**net10.0 版のみ**。
**net48 版の `OAuth2ClientsInformation` は 1 本の JSON 文字列**なので、1 件足せない）。

```powershell
# **相手の JWK Set を置く**（鍵が 1 本でも入っていること — 空の keys では「read 0」になる）
Copy-Item C:\root\files\resource\MultiPurposeAuthSite\JwkSet.json C:\MultiPurposeAuthSite\container\E2E\jwks\warm.json
$env:appSettings__OAuth2ClientsInformation__e2e309warm__jwks_uri = 'http://localhost:44305/warm.json'
cd root\programs\Tests
.\test.ps1 -Launch -NoNetFx -Filter "FullyQualifiedName~DiscoveryTests"
Remove-Item Env:\appSettings__OAuth2ClientsInformation__e2e309warm__jwks_uri
```

**実測（2026/10/21）。**

| 確かめたもの | 実測 |
|---|---|
| **net10.0 版の呼び出し**（`Startup.Configure`）＋ **設定ファイルの列挙** | **`The jwks_uri warm-up read 1 of 1 JWK Sets.`**（上の手順で） |
| **net48 版の呼び出し**（`Application_Start`） | **`read 0 of 0`**（**温める対象が無くても、呼ばれていることは分かる**） |
| **user store の列挙**（`sql`） | **`read 0 of 0`** ＋ **「読めなかった」のログが出ない** ＝ **SQL は通っている**（**`jwks_uri` を持つ行が無いので 0 件**） |
| **`ora` / `npg` の列挙** | **測っていない**（**同じコードで、列名の引用だけが方言ごと**。`Saml2OAuth2DataProvider.ColumnList`） |

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **背景で補充しない**（`DiscoveryJwks.RefillInBackground` が何もしない） | **`RT-309.2` だけが落ちる**（core / netfx の 2 件。**1 回目に断られたまま、再試行しても通らない**）。**6 件 / 成功 4 / 失敗 2** |
| **登録のときに取りに行かない**（`ClientRegistrationProvider.WarmUpJwksUriAsync` が何もしない） | **`RT-309.1` と `.3` が落ちる**（4 件。**登録が `400`** ＝ **読めない扱いになる**）。**6 件 / 成功 2 / 失敗 4** |
| **`jwks` と `jwks_uri` の排他を見ない** | **`RT-309.1` だけが落ちる**（2 件。**併記が `400` にならず `201`**）。**6 件 / 成功 4 / 失敗 2** |
| **statement が主張した `jwks_uri` を温めない**（段階 1 の形に戻す） | **`RT-309.4` だけが落ちる**（2 件。**登録が `400`**）。**8 件 / 成功 6 / 失敗 2** |

> **3 つが別々のケースを落とす** — **「登録のときに取る」「背景で取る」「排他」が、
> それぞれ独立に効いている**ことの裏返しである。

**測っていないもの。**

| | |
|---|---|
| **何もせずに 1 分待つと追随すること** | **背景の取り直しの下限は 1 分**である。**E2E で 1 分待たない**ので、**`PUT` で読み直す形で測っている**（`RT-309.3`） |
| **起動のときの温め** | **E2E では測れない**（上の「目視の手順」で確かめた）。**`ora` / `npg` の列挙は測っていない** |
| **`https` の `jwks_uri`** | **ループバックの `http` で測っている**（**配信に証明書を用意していない**）。**`https` を要求する分岐は、読めない URL（`RT-309.1` の (5)）で通っている** |
| **`kid` が在るアサーション** | **`RT-309.*` は `kid` を入れずに測っている**（**在る鍵を順に試す経路**）。**`kid` で引く分岐は、`RT-140.*` が ID 連携で、知らない `kid` で取り直して待つ分岐は `RT-363.1`（#363）が通している** |
| **知らない `kid` で待つときの、残りの分岐**（#363） | **同じ URL で待っている最中の要求（待たずに断る）・3 秒の時間切れ・取得の失敗は、E2E では通らない**（静的配信のコンテナは応答を遅らせられない）。**net48 で止まらないことは、`RT-363.1` の netfx で確かめた** |

**実測（2026/10/21）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-309.*`（単独。`mem`） | **8 件 / 成功 8 / 失敗 0**（4 ケース × 2。**段階 2 で `RT-309.4` を足した**） |
| `mem`（既定の通し） | **713 件 / 成功 705 / 失敗 0 / Skip 8**（原本 **365 件**。**`jwks` のコンテナを上げて回した**） |

> **方言は回していない** — **DDL は変わっていない**（**`JwksUri` 列は #307 の段階 1 から在る**）。

> **失敗 0 を取るのに 3 回かかった**（2026/10/21）。**どちらも既知の間欠である。**
>
> | 回 | 落ちたもの | 直し |
> |---|---|---|
> | 1 | **`CN-5.1` / `.2` / `.4` / `.5`** | **コンテナの溜まり**（上の「コンテナの `mem` ストアは、回を重ねると溜まる」）。**`docker compose restart upstream upstream2 downstream`** |
> | 2 | **`RT-305.5`（netfx）** | **窓 20 秒で 330 回叩き切るテスト**（上の「口ごとのレート制限」）。**単独では成功**（netfx 5 秒 / core 20 秒） |
> | 3 | **無し** | — |
>
> **1 日に何度も回した後は、この 2 つを先に疑うこと。** **どちらも変更の経路とは別**である
> （**`CN-5.*` は公開済みイメージのコンテナ同士**、**`RT-305.5` は時間に依る**）。

##### Request Object・JARM の署名 alg（`RT-370.*`。#370）

| | 測ること |
|---|---|
| **`RT-370.1`** | **FAPI でない登録の `/ros` は、RS256・PS256（RSA の鍵）と ES256（EC の鍵）の Request Object を預かる**。Discovery も 3 つを広告する |
| **`RT-370.2`** | **FAPI の登録（fapi1・fapi2）は、RS256 の Request Object を預からず、PS256・ES256 なら預かる**（FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1） |
| **`RT-370.3`** | **alg に合う鍵が登録されていなければ預からない**（RSA の鍵だけの登録に ES256）。**alg が none も預からない** |
| **`RT-370.4`** | **PAR では、FAPI の登録の RS256 を `invalid_request_object` で断り、PS256 なら預かる** |
| **`RT-370.5`** | **JARM は、登録の `authorization_signed_response_alg`（PS256）で署名され、登録が無ければ RS256**（JARM §3）。Discovery も選べる alg を広告する |

- **FAPI の登録で Request Object を作る既存のテストは、PS256 で署名する**（`RequestObjectBuilder.CreateFapiAsync`）。
  **RS256 のままだと、測りたい理由（`exp` が無い、`client_id` が違う、など）より先に alg で断られ、測ったことにならない**
- **自己テストのクライアント（`SelfTestClient`）も、Request Object を PS256 で署名する**（ボタンはどれも FAPI の登録で預ける。`RT-246.1`）

###### 測っていないこと

| | なぜ |
|---|---|
| **登録した `request_object_signing_alg`（PS256・ES256）と違う alg の Request Object** | 絞る仕組みは #262 の `AllowsVerifyingAlg` のまま（`RT-262.*` が RS256 で測る） |
| **構成ファイルに扱えない `authorization_signed_response_alg` を書いた登録の、JARM のエラー応答** | 構成の誤りの経路（RS256 で署名して記録に残す）。構成ファイルの登録を E2E で壊せない |
| **ES256 の JARM** | PS256 で代表させた（鍵の表と `SigningKeys` の引き方は id_token と同じ）。ES256 の JARM は適合性テスト（FAPI 2.0 Message Signing。登録で ES256 を書いた）が測る |
| **画面・動的登録で `authorization_signed_response_alg` を書くこと** | `id_token_signed_response_alg` と同じ通り道（`RT-129.*`・`RT-307.*` が測る形）。E2E は構成ファイルに書いた登録（`TestClient_46`）で測った |

##### FAPI の登録のトークンの `/userinfo` は `x-fapi-interaction-id` を返す（`RT-384.*`。#384）

| | 測ること |
|---|---|
| **`RT-384.1`** | **fapi1 の登録のトークン**：要求の UUID をそのまま返す。**無い・UUID の形でない値なら、新しい UUID を返す**（FAPI 1.0 Baseline §6.2.1 の 11・§6.2.2 の 5）。**検証できた後のエラー（`openid` の無いトークンの 403）にも付く。** **FAPI でない登録のトークン・検証できないトークン（401）には付けない** |

- **付けるのは `/userinfo` だけ**（MPAS が RP に見せる保護された資源。#384 の決め）
- **FAPI の判別は、トークンの `aud` で引いた登録の `client_mode`**（`Helper.IsFapiProfileClient`。fapi1・fapi2・fapi_ciba）。MPAS 独自の `fapi` クレームには頼らない
- **値は `CmnEndpoints.FapiInteractionIdOf`**（UUID の形でなければ、要求の値を使わない。ヘッダとログに外の値を書かないため）
- **§6.2.1 の 12（ログ）は、OPERATION に 1 行残す**（client_id と値。E2E では見ない）
- **net48 は `HttpContext.Current.Response` に足す**（Web API の応答に引き継がれる。`SetNoStore` と同じ）

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi2・fapi_ciba の登録のトークン** | 判別は同じ関数（`IsFapiProfileClient`）。適合性テストの FAPI 1.0 Advanced・FAPI-CIBA が測る |
| **縛り（証明書・DPoP）のエラーの応答** | 付けるのはトークンを検証した直後で、縛りの確かめより前（`openid` の 403 と同じ位置）。fapi1 の登録で縛りの合わない要求を作りにくい |
| **前後に空白の付いた UUID** | HTTP のヘッダは前後の空白を落として届く。**36 文字ちょうどでなければ使わない**（`FapiInteractionIdOf`） |
| **ログの行** | OPERATION のログは E2E の対象外 |

##### `client_assertion` と CIBA の署名した要求で PS256 を受け、FAPI の登録・CIBA は RS256 を断る（`RT-395.*`。#395）

| | 測ること |
|---|---|
| **`RT-395.1`** | **`client_assertion`**：FAPI でない登録（`TestClient_24`）・fapi2 の登録（`FAPI2_Client`）とも **PS256 で通る**。**fapi2 の登録の RS256 は `invalid_client`**（FAPI 1.0 Advanced §8.6）。広告に PS256 が在る |
| **`RT-395.2`** | **CIBA の署名した要求**：RSA と EC の鍵を登録した fapi_ciba の登録（`TestClient4_5`）で、**PS256（RSA の鍵）でも ES256（EC の鍵）でも `auth_req_id` が返り、RS256 は `invalid_request`**（FAPI-CIBA ID1 §7.10）。広告は `PS256 ES256` |
| **`RT-129.1`（期待値を変えた）** | `token_endpoint_auth_signing_alg_values_supported` が `RS256, PS256, ES256` |
| **`RT-368.1`（確かめを足した）** | fapi2 の登録のアサーションを PS256 にし、**型を付ければ同じアサーションで PAR が通る**ことを足した（**RS256 のままだと、型の無いことより先に alg で断られ、測ったことにならない**。#395 のレビュー） |

- **検証鍵は、ヘッダの alg を受けてよいと決めてから、その alg に合う種類の鍵で作る**（`CmnEndpoints.AllowsClientAssertionAlg`・`VerifyingJwsOf`、`CmnRequestObjectEndpoint.SelectCibaVerifyingJws`。検証鍵 `JWS` を受ける版。OpenTouryo#664）
- **FAPI の登録で RS256 のアサーションを送っていた既存のテストは、PS256 で署名するようにした**（確かめる中身は変えていない）。**同梱の自己テストのクライアント（`SelfTestClient`）も、FAPI の登録のアサーションを PS256 で署名する**
- **`TestClient4_5` は `TestClient` を写して fapi_ciba にした**（`FAPI_CIBA_Client` は EC の鍵しか持たない）
- **`RT-395.2` は利用者の端末を登録する**ので、CIBA のほかのテストと同じコレクションに入れた

###### 測っていないこと

| | なぜ |
|---|---|
| **ヘッダの alg と鍵の種類が食い違う JWT**（例：`PS256` と名乗る EC の鍵の署名） | テストの署名の補助は、名乗りと鍵をそろえて作る。**食い違いは鍵を作らずに断る**（`JwsFactory.IsSameKeyType`）。Open棟梁 の `JWS` を受ける版も、ヘッダと鍵の alg が違えば `false` を返す（OpenTouryo#664） |
| **`jwks_uri` から引いた鍵での PS256** | 鍵の選び方は登録の鍵と同じ関数（`VerifyingJwsOf`）。`jwks_uri` のテスト（`RT-309.*`）は RS256 で測る |
| **fapi1・fapi_ciba の登録の RS256 の `client_assertion`** | 判定は fapi2 と同じ関数（`AllowsClientAssertionAlg`）。E2E の fapi1 の登録は秘密で認証し、fapi_ciba の private_key_jwt の登録（`TestClient4_4`）は EC の鍵しか持たない（RS256 は鍵が無いので、alg の判定を測れない） |
| **`/ros` に預ける CIBA の要求（ping・push）** | この実装は poll だけを扱い、`/ros` の CIBA の分岐（`client_notification_token` が在る要求）は E2E で作れない。鍵の選び方は `/ciba_authz` と同じ関数 |

##### FAPI の登録は、署名の alg を登録していなければ ES256 で署名する（`RT-394.*`。#394）

| | 測ること |
|---|---|
| **`RT-394.1`** | **alg を登録していない fapi1 の登録（`FAPI1_Client`）の access_token・id_token・JARM が `ES256` で、JWKS で検証できる**（FAPI 1.0 Advanced §8.6・FAPI 2.0 Security Profile §5.4.1）。**FAPI でない登録（`MVC_Sample`）は `RS256` のまま** |

- **既定は `Helper.DefaultSigningAlg` の 1 か所**（`GetIdTokenSignedResponseAlg`・`GetAuthorizationSignedResponseAlg` が使う）。**登録が在れば、従来どおりその alg**
- **#370 では見送った**（Open棟梁 の RP 側の検証が、暗号化しない ES256 を受けなかった）。**OpenTouryo#695 で直り、同梱の自己テスト（RP 側の `IdToken.Verify`・`AccessToken.Verify`・`ResponseObject.Verify`）も ES256 で通る**

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi2 の登録の access_token・JARM** | 同じ関数で決まる（fapi1 で代表させた）。fapi2 のトークンは PAR・DPoP・private_key_jwt が要り、id_token は暗号化している（中の JWS は以前から ES256。`RT-352.1`） |
| **logout_token** | 同じ `GetIdTokenSignedResponseAlg` で決まる。ログアウトの E2E はテストのクライアント（normal）で測る |

##### Redirect Binding の送り先がクエリを持っていれば、`&` でつなぐ（単体テスト `AppendQueryTests`。#393）

| | 測ること |
|---|---|
| **`Tests/UnitTests/Saml/AppendQueryTests.cs`** | **`CmnSaml2Response.AppendQuery`**：クエリを持たない送り先には `?`、持つ送り先には `&` でつなぐ（SAML Bindings §3.4.4.1 の 4）。`?`・`&` で終わる送り先には区切りを重ねない。足すものが空なら送り先のまま |

- **使うのは 2 か所**：SAML2 の ID 連携の要求（上流の SSO の口。両版の `AccountController.IdFederation`）と、IdP の役の Redirect Binding の応答（SP の登録済みの ACS URL。両版の `AccountController.Saml2`）。**以前はどちらも常に `?` でつないでいた**
- **E2E では測れない**（E2E の上流の SSO の口も、種データの ACS URL も、クエリを持たない）ので、組み立てを単体テストで確かめる
- **自己テストの SP（`HomeController.Saml2`）は変えていない**（送り先は自サイトの `Saml2RequestEndpoint` で、設定の口のパスはクエリを持たない）
- **直したのを外すと**（常に `?` でつなぐと）、`AppendQueryTests` の 3 件が落ちることを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **クエリを持つ送り先と、実際に SAML2 をやり取りすること** | E2E の上流・SP の URL はクエリを持たない。**Redirect Binding の署名は `SAMLRequest`・`SAMLResponse`・`RelayState`・`SigAlg` だけに掛かる**（SAML Bindings §3.4.4.1）ので、送り先のクエリは署名に入らない。**受ける側がクエリ全体を署名の対象にしていれば通らない**（相手の実装の問題） |

##### JWT Bearer のグラントの `assertion` を、`jwks_uri` の鍵・PS256・ES256 でも検証する（`RT-410.*`。#410）

| | 測ること |
|---|---|
| **`RT-410.1`** | **鍵を `jwks_uri` だけで登録した（動的登録の）クライアントの `assertion`**（RS256・PS256）**でトークンが出る。** **`jwks_uri` に無い鍵（ES256）・署名の合わないもの**（署名の部分を書き換えた）**は `invalid_client`**。登録の `grant_types` に `jwt-bearer` を入れる（登録したグラントだけを通すため） |
| **`RT-410.2`** | **列の鍵を持つクライアント（`TestClient`。RSA と EC）の、PS256・ES256 の `assertion` でトークンが出る。** 署名の合わないもの（ES256）は `invalid_client` |

- **足場は、`RT-408` と同じ静的配信のコンテナ**（`RT-410.1` だけ。コンテナが無ければ Skip）
- **直したのを外すと**（`jwks_uri` の鍵を使わない・RS256 だけを受ける）、**両版で `RT-410.1`・`.2` が落ちる**ことを確かめた
- **FAPI の登録の alg の制限は測らない** — **このグラントは normal の登録しか通れない**（`ClientModePolicy` の EX-7。alg を見る前に断られる）
- 既存の `EX-7.*`（RS256）は、そのまま通る

###### 測っていないこと

| | なぜ |
|---|---|
| **EC の鍵だけのクライアントへの RS256・PS256**（alg と鍵の種類の食い違いの逆向き） | 食い違う鍵を候補から外す分岐（`VerifyingJwsOf`）は、ES256 を RSA の鍵だけのクライアントへ送る `RT-410.1` で通る。逆向きは同じ分岐 |
| **列の鍵と `jwks_uri` の鍵の両方を持つクライアント**（候補を順に試す） | 動的登録は `jwks` と `jwks_uri` を両方は受けない。順に試す部分は `RT-408` と同じ作り |

##### Request Object・CIBA の署名した要求を、`jwks_uri` の鍵で検証する（`RT-408.*`。#408）

| | 測ること |
|---|---|
| **`RT-408.1`** | **鍵を `jwks_uri` だけで登録した（動的登録の）クライアントの Request Object を受ける** — 外部の `request_uri`（`/ros` と同じ検証）で認可コードまで進み、PAR の `request` は `201` で預かる（PAR のクライアント認証も `jwks_uri` の鍵）。Request Object は `kid` を付けない（登録のときに温めた控えの鍵を順に試す）。**`jwks_uri` に無い鍵（EC の鍵。`jwks_uri` には RSA の鍵だけ）で署名したもの、同じ種類の鍵（RS256）でも署名の合わないもの**（署名の部分を書き換えた。候補はあるが、どれでも検証できない）**は、外部の `request_uri` で `invalid_request_object`、PAR で `400`** |
| **`RT-408.2`** | **鍵を `jwks_uri` だけで登録した fapi_ciba のクライアント（種データの `TestClient4_6`）の、CIBA の署名した要求を受ける** — `kid` 付きの ES256。控えに無い `kid` なので、OP が取りに行く（#363）。居ない利用者を指すので `unknown_user_id`（`invalid_client`・検証の失敗にならない）。**`jwks_uri` に無い鍵（写し元の列の RSA の鍵）で署名した PS256 の要求と、同じ kid の ES256 で署名の合わない要求は `invalid_request`** |

- **足場は、`RT-374` と同じ静的配信のコンテナ**（コンテナが無ければ Skip）。**`TestClient4_6` の `jwks_uri` は `rt408_2_ciba.json` に固定**（種データのため）。鍵はテストが置き、終わったら消す
- **`RT-408.2` は、検証の失敗（`invalid_request`）の間だけ、時間（75 秒）で打ち切って送り直す** — 起動のときに温めようとした取得（鍵はまだ無い）が、取り直しの下限（1 分）に当たることがあるため。**通しでは、送り直さずに通っている**
- **直したのを外すと**（`jwks_uri` の鍵を候補に加えない・`/ciba_authz` の手前で列の鍵だけを見る）、**両版で `RT-408.1`・`.2` が落ちる**ことを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **`kid` の無い JWS で、控えが空のとき** | 待たずに断る（背景で取り直す）。クライアント認証と同じ決め（#309）。動的登録で温めた控えがあれば通る（`RT-408.1` はこちら） |
| **列の鍵が合わず、`jwks_uri` の鍵が合う組**（候補の順試し）・**同じ種類の別の鍵** | 動的登録は `jwks` と `jwks_uri` を両方は受けない。手元のテストの鍵は種類ごとに 1 本なので、署名の合わないものは、署名の部分を書き換えて作る |
| **CIBA の PS256（RSA の鍵）と `jwks_uri` の組・alg と鍵の種類が食い違う `jwks_uri` の鍵** | 突き合わせは既存の部品（`IsSameKeyType`・`VerifyingJwsOf`）を全部の候補に掛けているだけ。alg ごとの受け方は `RT-395.2`・`RT-370.*` が測る |

##### 外部の `request_uri` を取りに行き、Request Object として使う（`RT-374.*`。#374）

| | 測ること |
|---|---|
| **`RT-374.1`** | 動的登録の `request_uris` を受けて応答と `GET` に返し、`PUT` で省けば消える。**内部のアドレス・相対の値・6 件以上は `400` ＋ `invalid_client_metadata`** |
| **`RT-374.2`** | **登録した外部の `request_uri` は、取りに行って検証し、預けた `urn:` の認可の URL へ送り直して、その Request Object（`state` など）で認可コードまで進む。** 登録していない URL は `request_uri_not_supported`、署名の無いもの（`alg=none`）は `invalid_request_object`、取れないもの（404）は `invalid_request_uri`（どれもエラー画面） |

- **足場は、`jwks_uri` と同じ静的配信のコンテナ**（`http://localhost:44305`。`test.ps1` がループバックを開ける。#376）。**Request Object をそこに置いて取りに行かせる**（コンテナが無ければ Skip）
- **鍵は `jwks` で登録する**（`jwks_uri` の鍵で Request Object を検証することは `RT-408.1` で測る。#408）
- **直したのを外すと**（保存しない・取りに行かない）、net10.0 版で `RT-374.1`・`.2` が落ちることを確かめた
- **既存の `RT-362.1`**（外部の URL は `request_uri_not_supported`）は、**登録の無いクライアント**の話として、そのまま通る

###### 測っていないこと

| | なぜ |
|---|---|
| **リダイレクトを返す `request_uri`・遅い・大きい `request_uri`** | 足場は遅延を返せない。リダイレクトは返せる（`/redirect/`。#405）が、`request_uri` では測っていない（同じ専用の HttpClient で、`jwks_uri` を `RT-405.1` で測った）。HttpClient の設定（#376・#375）と、`ExternalRequestUri` の上限による |
| **同意の POST（`/authorize` の同意の口）での外部の `request_uri`** | 画面は GET で受けた `urn:` を送り返すので、外部の URL が POST で来るのは、直に送ったときだけ。取りに行って検証するところは GET と同じ（送り直しはしない） |
| **CIBA の要求・別のクライアントの鍵で署名したもの・`client_id` の食い違い** | 取ったものは `/ros` と同じ検証（`RegisterRequestObject`）に掛ける。その検証は `/ros`・PAR・#362 のテストで測っている |
| **`client_id` の無い要求・`#` 付きの登録との照合** | 処理の分岐が小さい。`ExternalRequestUri` の照合による |
| **サインインしていない利用者の往復** | 送り直しの 302 は `RT-374.2` で確かめている。その先は `urn:` の要求と同じ |

##### 署名鍵の表（`JwkSet.json`）の置き換えと重なっても 500 にしない（#407）

| | 測ること |
|---|---|
| 単体テスト `SigningJwkSetTests` | **読む関数を差し替えて**、読めないときにやり直して読めればその中身、やり直しても読めなければ（`MaxAttempts` 回やり直した後）前に読めた中身で続ける、**壊れた中身も同じに扱い、覚えない**、**ファイルが無ければやり直さず例外のまま**、**最後に読めてから 1 分を過ぎたら前の中身に落とさない**、一度も読めていなければ例外のまま、中身が変われば新しい表から引く、ほかの例外はやり直さない |
| 既存の E2E（トークンの検証・`/jwkcerts`・`RT-303.*`） | 控えた表から引いても、両版で今までどおり検証が通り、`/jwkcerts` がファイルの変更に追随すること |

- **#406 の通しで、`RT-196.6`（net10.0 版）が 1 回だけ 500 で落ちた**のが見つけたきっかけ（`RT-303.*` が `JwkSet.json` を置き換える瞬間に、ほかのテストのトークンの検証が重なった）
- **直したのを外すと**（前に読めた中身で続けないと）、単体テストが落ちることを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **E2E で、置き換えと検証を狙って重ねること** | 重なる瞬間を作れない（断続的にしか起きない）。単体テストで、読めない状態を作って測る |
| **前の中身で続けるときに、ログを書けなくても続けること** | ログの部品の失敗を作れない（単体テストでは、設定を入れてログを書かせている） |

##### 要求先の分類ごとのプロキシ（#406）

| | 測ること |
|---|---|
| 単体テスト `ProxySelectionTests` | 設定の値から組への直し方（大文字小文字・空・読めない値は既定）、`None` だけが OS の既定のプロキシも使わないこと、分類ごとの既定と切り替え、組のプロキシの作り方 |
| 既存の E2E（ID 連携・Back-Channel Logout・ログアウトまわり） | 分類ごとの HttpClient に分けても、両版で今までどおり届くこと |

###### 測っていないこと

| | なぜ |
|---|---|
| **プロキシを実際に通ること** | 手元にプロキシが無い。手で確かめるなら、手元にプロキシ（Fiddler など）を立て、分類のキーをその組にして、その分類の要求だけがプロキシに現れることを見る |
| **外部ログインのプロバイダ（Google・Microsoft）への要求** | 外部の本物のサービス |
| **Back-Channel Logout が OP のクライアント証明書を出さないこと・リダイレクトを追わないこと** | クライアント証明書を求める RP の足場、リダイレクトを返す足場が無い |
| **各 HttpClient の handler に、選んだ組が入ること**（`None` で `UseProxy` が `false` になるなど）・**起動のときの `Helper` の初期化の失敗を握ること** | handler を作る口が `private`。組の選び方（`CreateProxy`）は単体テストで測った |

##### OP が外へ出す要求に、時間と大きさの上限を掛ける（`RT-375.*`。#375）

| | 測ること |
|---|---|
| **`RT-375.1`** | **1MB を超える `jwks_uri` の応答は読まず、登録を `400` ＋ `invalid_client_metadata`（「読めない」）で断る。** 同じ鍵を、足した項目なしで置けば `201` |
| 単体テスト `OutboundHttpLimitsTests` | 既定（30 秒・1MB）、設定の値、設定が無い・読めない・1 未満なら既定 |

- **以前は、共有の HttpClient に何も設定しておらず、.NET の既定（100 秒・大きさの上限なし）だった**（直しを外すと、`RT-375.1` は 1MB を超える `jwks_uri` を読んで `201` で登録し、落ちる。net10.0 版で確かめた）
- **新しいテストは、静的配信のコンテナが無ければ Skip する**（`JwksUri.SkipIfNotAvailableAsync`。`RT-309.*`・`RT-364.*` と同じ）

###### 測っていないこと

| | なぜ |
|---|---|
| **時間の上限（30 秒）** | 応答を遅らせる足場が要る（静的配信のコンテナは遅らせられない）。HttpClient の `Timeout` に入ることは単体テストで測った |
| **ID 連携の上流・SAML のメタデータの上限** | 同じ HttpClient なので、`jwks_uri` で測った |
| **起動のときの HttpClient（既定の値）** | `Helper` が作り直す前の短い間だけ使う。`ApplyDefaults` を単体テストで測った |


##### OP が外へ出す要求で、相手の証明書の失効を確かめるかを選べる（#618）

| | 測ること |
|---|---|
| 単体テスト `OutboundCertificateRevocationTests` | 設定の値は `true` だけが確かめる（空・`false`・読めない値は確かめない）。**設定が無ければ、どの分類の HttpClient も確かめない**（以前の振る舞い）。**ある分類の設定を `true` にすると、その分類の HttpClient（共有の HttpClient・`OutboundUrlPolicy`・`BackChannelLogout`・外部ログインの handler・`WebAPIHelper`）だけが確かめる**（handler は reflection で取り出す） |
| 既存の E2E（ID 連携・Back-Channel Logout・動的登録） | 既定（確かめない）のまま、両版で今までどおり届くこと |

- **手で確かめたこと**（2027/01/01）
  - **失効した証明書を出す公開の検査用のサイト（`revoked.badssl.com`）は、確かめる設定の handler で断られる**（net48（Windows PowerShell 5.1。`HttpClientHandler` と、外部ログイン・共有の HttpClient が使う `WebRequestHandler` の両方）・.NET（PowerShell 7）とも。`AuthenticationException`。.NET は理由に `Revoked` が出る）。**確かめない設定と、ふつうの証明書のサイト（`badssl.com`）は 200**
  - **手元の設定を `CheckCertificateRevocationForIdFederation=true` にしても、`RT-140.4`（ID 連携でサインインできる）は両版で通る**（E2E の上流の証明書は自己署名で、ルートは失効を確かめない）
- **歯抜け**（2027/01/01）：5 つの HttpClient のどれか 1 つで、設定を当てる行を外す（確かめない値にする）と、単体テストが落ちる（net10.0 の分岐）

###### 測っていないこと

| | なぜ |
|---|---|
| **確かめる設定で、失効した証明書の相手を、サイトが断ること** | OS が信頼する CA と、その CA が出す CRL・OCSP の足場が要る。handler の振る舞いは手で確かめ、サイトが handler に設定を掛けることは単体テストで測った |
| **net48 の分岐（`OutboundUrlPolicy` の net48 の handler・外部ログインと共有の HttpClient の `WebRequestHandler`）に設定が掛かること** | 単体テストは net10.0 だけ（net48 の単体テストの仕組みが無い）。net48 の handler の設定が効くことは手で確かめた |
| **失効の状態が分からない相手（CRL・OCSP に届かない網）に繋がらないこと** | 外へ出られない網の足場が要る（推測。.NET の既定の振る舞い） |
| **Linux（CI の `e2e-linux`）での失効の確かめ** | 既定は確かめないので、通しの振る舞いは変わらない。Linux で確かめる設定にしたときは測っていない |

##### 動的登録で取りに行く URL の行き先を、アドレスでも絞る（`RT-376.*`。#376）

| | 測ること |
|---|---|
| **`RT-376.1`** | **内部のアドレス**（`10.0.0.1`・`192.168.0.1`・`169.254.169.254`・`[fd00::1]`）**の `jwks_uri` は、`400` ＋ `invalid_client_metadata`**（`error_description` で、行き先で断ったことを確かめる） |
| **`RT-376.2`** | **同じアドレスの `sector_identifier_uri` も、`400` ＋ `invalid_client_metadata`** |
| 単体テスト `OutboundUrlPolicyTests` | アドレスの種類（IPv4・IPv6・IPv4 を写した・持つ IPv6（NAT64・6to4）・文書化用・範囲の境界）、ループバックの設定、許可の一覧、名前解決の失敗・複数の結果、設定の読み方 |

- **以前はスキームしか見ておらず、OP が内部のアドレスへ取りに行っていた**（直しを外すと、`RT-376.*` は「読めない」で断られて落ちる。net10.0 版で確かめた）
- **E2E の通しは、`test.ps1` が `OutboundUrlAllowLoopbackHttp=true` を渡す**（静的配信の足場は `http://localhost:44305`）。**既定（閉じている）でループバックを断ることは、単体テストで測る**
- **`RT-307.16` の観測（`error_description`）が変わる**：`https://rp.example/jwks.json` は名前解決できないので、取りに行く前の判定で断るようになった（断ることは同じ）

###### 測っていないこと

| | なぜ |
|---|---|
| **`sector_identifier_uri` を接続の時点で判定すること（net10.0）・リダイレクトを追わないこと** | 接続の時点の判定は、名前解決の結果を切り替える仕掛けが要る（`IsAllowedAddress`。単体テストで測った判定を使う）。リダイレクトは、同じ専用の HttpClient で、`jwks_uri` を `RT-405.1` で測った |
| **登録の後で `jwks_uri` が内部のアドレスに変わったとき、クライアント認証で取り直さないこと** | 名前解決の結果を切り替える仕掛けが要る。判定は `IsAllowed`（単体テストで測った） |
| **判定の結果を 1 分控えること（上限 1000 件）** | 単体テストは、設定と名前解決を渡す版（控えを通らない）を測る。控えは時間に依るので、単体テストにすると待ちが要る |
| **適合性テスト（`oidcc-dynamic`）** | 回していない。`container/CTS` に `OutboundUrlAllowedHosts=localhost.emobix.co.uk` を足した（手元の `appsettings.json` にもキーを足した） |

##### クライアントが登録した `jwks_uri` を、専用の HttpClient で取りに行く（`RT-405.*`。#405）

| | 測ること |
|---|---|
| **`RT-405.1`** | **リダイレクト（302）を返す `jwks_uri` で登録すると、追わずに読めないとして `400` ＋ `invalid_client_metadata`**（`error_description` で「読めない」を確かめる）。**同じ JWK Set を、リダイレクトの先の URL で登録すれば `201`**。足場が 302 を返し、先が同じ URL であることも、テストの側で先に確かめる |

- **足場は、静的配信のコンテナの `/redirect/<名前>`**（`container/E2E/jwks-nginx.conf`。`/<名前>` へ 302。`Location` は相対。URL は `JwksUri.RedirectUrl`）。**設定を変えたら、コンテナを起こし直す**
- **#376 では、`jwks_uri` は取りに行く前の判定だけで、取得は共有の HttpClient（リダイレクトを追う）だった。** Open棟梁 の `RemoteJwkSetStore` に、呼び出しごとに HttpClient を渡せるようになった（OpenTouryo#718）ので、専用の HttpClient（`OutboundUrlPolicy.HttpClient`）を渡す
- **直す前の振る舞い（登録のときに共有の HttpClient で温める）に戻すと、net10.0 版で `RT-405.1` が落ちる**（追って `201`）ことを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **クライアント認証などの取り直し（`GetJwkAsync`）・背景の補充・起動のときの温めが、リダイレクトを追わないこと** | 登録の後で、登録した URL をリダイレクトに変える足場が要る（今の足場は、URL ごとに 200 か 302 に決まる）。渡す HttpClient は登録のときと同じ（`OutboundUrlPolicy.HttpClient`）。差分で見る |
| **ID 連携の上流の `jwks_uri` が、共有の HttpClient のままであること** | `RT-140.*`・`IdFederationUpstreamKeyTests` が、上流（コンテナ網の中）の鍵で通ることで測る |
| **接続の時点の判定（net10.0）** | `RT-376` の「測っていないこと」と同じ（名前解決の結果を切り替える仕掛けが要る） |

##### 生の UTF-8 で書いた Request Object の ASCII でない値を、PAR が書き換えない（`RT-404.*`。#404）

| | 測ること |
|---|---|
| **`RT-404.1`** | **PAR**・**`/ros`**（対照）に、生の UTF-8 で日本語の `state` を書いた Request Object を預け、`prompt=none`（サインインしていない）で `/authorize` に行く。応答の `state` が預けた値のまま |

- **以前は PAR だけが、署名付き Request Object の payload を us-ascii で文字列にしていた**ので、`状態-rt4041` が `??????-rt4041` で返った（両版。`/ros` は UTF-8）。JWT の Claims Set は UTF-8 で表す（RFC 7519 §7.1・§7.2）
- **E2E の既定の部品（`JwsSigner`）は、`System.Text.Json` の既定で ASCII でない文字を `\u72b6` のようにエスケープして書く**ので、見つからなかった。
  **生の UTF-8 で書く `RequestObjectBuilder.CreateRawUtf8Async`（`JwsSigner.SignRS256` の `rawUtf8`）を足した。** ASCII でない値でサーバの文字コードの扱いを測るときは、こちらを使う
- **直す前に、両版で `RT-404.1` が落ちることを確かめた**（テストを先に書いた）
- **生の UTF-8 で書けるのは RS256 だけ**（PS256・ES256 の登録の PAR は測っていない）。直した読み方は alg に依存しない
- **自分で出したアクセス トークンを us-ascii で読む箇所**（`CmnEndpoints.AuthorizeResponse.cs`・`CmnEndpoints.TokenIssuance.cs`）は直していない。読んだ値は範囲（#589 の前は `scopes`、今は `scope`）・`alg` にしか使わず（ASCII）、id_token はトークンの文字列から作る

##### 預けた Request Object の中の日付の形の文字列が、応答で書き換わらない（`RT-403.*`。#403）

| | 測ること |
|---|---|
| **`RT-403.1`** | **PAR**（`Z`・`+05:30`）・**`/ros`**（`-03:00`）に日付の形の `state` を預け、`prompt=none`（サインインしていない）で `/authorize` に行く。`login_required` の応答の `state` が預けた値のまま |

- **以前は、日付の形の文字列が、既定の JSON の読み方（`DateParseHandling.DateTime`）で `Date` になっていた**（OpenTouryo#662）。
  **`/authorize` で読み直すと** `2026-11-18T10:00:00Z` → `11/18/2026 10:00:00`、**預かるときに読むと** `-03:00` → 手元の時差（`+09:00`）に直った値で返った（両版）
- **預けた中身を読む 5 か所**（PAR・`/ros` が預かるとき、両版の `AccountController`・`AuthorizationCodeProvider` が読み直すとき）を、**日付に変えない読み方**（`JwtUtil.TryParseObjectAsIs`・`TryReadPayloadAsIs`。#337）にした。CIBA が `/ros` から読む箇所は #337 で直してあった
- **時差は、手元の機械の時差と違う値にする。** 手元と同じ時差（`+09:00`）では書き換わらず、直す前でも通ってしまう
- **直したのを外すと**、net10.0 版で落ちることを確かめた（`AccountController` の読み方だけを戻すと `Z` の場合、`/ros` の預かる側だけを戻すと `-03:00` の場合）

###### 測っていないこと

| | なぜ |
|---|---|
| **`dpop_jkt`・`code_challenge`・`redirect_uri` の日付の形の値が、code に正しく縛られること** | 読み方は同じ関数（`TryParseObjectAsIs`）で、`state` で測った。日付の形の鍵の指紋・PKCE の値は、現実には来ない |
| **成功の応答（サインイン後）の `state`** | 応答の `state` を作る経路は、エラー応答と同じ預けた中身 |

##### Request Object の中の、認可要求の値が文字列でなければ、預からない（`RT-377.*`。#377）

| | 測ること |
|---|---|
| **`RT-377.1`** | **PAR**：Request Object の中の `redirect_uri`・`code_challenge`・`code_challenge_method`・`dpop_jkt`・`nonce`・`prompt`・`response_mode`・`state`・`max_age` が配列・オブジェクト・数値なら、400 ＋ `invalid_request_object`（`error_description` にその名前）。文字列なら 201。**整数の `max_age` も 201**（OIDC Core 1.0 §3.1.2.1 の秒数）。**日付の形の `nonce`・`state` も 201** |
| **`RT-377.2`** | **`/ros`**：`dpop_jkt` が配列なら `request_uri` を返さない。文字列（日付の形を含む）なら返す |

- **以前は型を見ずに預かり、配列・オブジェクトだと 500 になっていた。** `nonce`・`prompt`・`response_mode` は **PAR そのもの**（`ValidateAuthZReqParam` に渡す `(string)` の変換）、`state`・`max_age`・`dpop_jkt` などは **その `request_uri` で行った `/authorize`**（`AccountController`・`AuthorizationCodeProvider.GetAuthorizationRequestParams` の `(string)` の変換。net48 はエラー画面）。**数値の `dpop_jkt` は、引き換えられない code を出していた**
- **本文が挙げたのは `dpop_jkt` だけで、別モデルのレビューで、同じ形がほかの値にも残っていると分かった。** 動かして確かめ、人と決めて #377 に含めた
- **確かめる値は `CmnRequestObjectEndpoint.StringParams` に並べた。** Request Object から文字列として読む値を足したら、ここにも足す
- **日付の形の文字列（`"2026-11-18T10:00:00Z"` など）も文字列として受ける。** PAR・`/ros` の JSON の読み方は、それを `Date` にする（OpenTouryo#662）。
  **型を `String` だけで見ると、正しい文字列を断ってしまう**（別モデルのレビューで見つかった）
- **エラー コードは `invalid_request_object`**（RFC 9101 §7。同じ関数の `claims`・中の `request_uri` と揃えた。本文の案は `invalid_request`。人と決めた）
- **`AuthorizationCodeProvider` の読み方も、文字列でなければ無いのと同じに扱う形にした**（念のための守り）
- **直したのを外すと**（型を確かめないと）、net10.0 版で `RT-377.1`・`.2` が落ちることを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **`/authorize` が 500 にならないこと** | 文字列でない値を、もう預けられない（PAR・`/ros` で断る）。`AuthorizationCodeProvider` の守りは、預かった後の値を書き換えないと通らない |
| **`/ros` の `dpop_jkt` 以外の値** | 判定は PAR と同じ関数（`AreAuthZParamsWellTyped`）。`RT-377.1` が値ごとに測る |
| **配列の `scope`・`response_type`** | **Open棟梁 の `RequestObject.Verify` が先に断る**（`The request object is not verified.`）。この判定には届かない（判定の一覧には入れてある） |
| **日付の形の値が、`/authorize` の後も元のまま保たれること** | **#403 で直した**（`RT-403.1`） |
| **`max_age` の小数・真偽値・`null`、CIBA の署名した要求（`/ros`）での型の誤り** | 断る・通す分岐は同じ関数で、`RT-377.1` が配列・整数で測る。CIBA の正しい要求が通ることは、通しの CIBA のテストが測る |

##### SAML2 の IdP は、署名を確かめられない要求を断る（`RT-400.*`。#400）

| | 測ること |
|---|---|
| **`RT-400.1`** | **鍵を登録していない SP（`TestClient_23`）の、署名の無い要求は、登録済みの ACS URL へ `Requester` のエラー応答（アサーションを入れない。`InResponseTo` は要求の ID）** |

- **以前は、鍵を登録していない SP の要求を、署名を確かめずに通していた**（`VerifySamlRequest` の「鍵がない場合は、通す」）。**メタデータは `WantAuthnRequestsSigned="true"` を広告していた**ので、振る舞いを揃えた
- **要求を直に組み立てる E2E は、署名して送るようにした**（`Saml2.SignedRequestQuery`。`SpRp_RsaPfxFilePath` の鍵。`Destination` が無ければ IdP の口の URL を補う）。**`TestClient_21`・`_22` の写す元を、鍵を持つ `TestClient` にした**
- **署名しないまま送るテスト**：`SA-5.4`（鍵を登録した SP）・`RT-390.2`（エラー応答の経路の ID）・`RT-392.1`（`Destination` の照合は署名の確かめより前。合う・無い `Destination` は `Requester`）・`RT-392.2` の (4)・`RT-400.1`
- **期待値が変わったテスト**：`RT-392.1`（合う・無い `Destination` の署名の無い要求：`Success` → `Requester`）
- **直したのを外すと**（鍵が無ければ通すと）、net10.0 版で `RT-400.1` が落ちることを確かめた

##### OIDC の ID 連携で、上流の鍵が決まらなければ断る（`RT-358.*`。#358）

| | 測ること |
|---|---|
| **`RT-358.1`** | **管理画面で、`issuer`・`jwks_uri`・discovery・証明書の無い OIDC の上流の行を足し、その上流で ID 連携すると、上流は認可コードを返すが、下流にはサインインできない** |

- **以前は、上流の鍵が決まらないと、鍵を指定しない `IdToken.Verify`（この配備の設定の鍵と `SpRp_Issuer`）に進んでいた**（1:1 のテスト構成の名残）。いまは理由をログに残して断る（両版の `AccountController.IdFederation`）
- **上流のクライアントは、既定の上流と同じもの**（`test.ps1` が `E2E_IdFederationClientId_<core|netfx>`・`E2E_IdFederationClientSecret_<core|netfx>` で渡す。サイトの `OAuth2AndOidcClientID` は後から起動した版の値で上書きされるため）
- **`aud` の確認（`IdTokenAudience`）は残した**（鍵を指定する版の照合に重ねる。人と決めた）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に落ちること** | **`container/E2E` の上流は下流と別の鍵を使う**ので、直す前も鍵の検証で落ちていた（画面は同じエラー）。**断る理由の違いはサイトのログにしか出ず**、E2E はログを読めない。「通す」側に戻らないことだけを測る |
| **期待する `issuer` は在るが、`jwks_uri` に届かず証明書も無い上流** | 同じ分岐（鍵が `null`）で断る。上流を止めずには作れない |

##### SAML2 の応答の `Audience` は SP の entityID（`RT-389.*`。#389）

| | 測ること |
|---|---|
| **`RT-389.1`** | **POST Binding の応答の `Audience` が要求の `Issuer`（"http://" ＋ client_id）と一致し、ACS URL ではない。`Recipient` は ACS URL**（SAML Profiles §4.1.4.2） |
| ~~`RT-389.2`~~ | **#445 で外した**（IdP は応答を HTTP-POST だけで返す。Redirect を求めた要求の `Audience` は `RT-445.1` が測る） |

- **IdP の役**：`SamlProviders.CmnEndpoints.CreateSamlResponse` が、要求の `Issuer` を `audience` を受ける版の `SAML2Client.CreateRedirectResponse`・`CreatePostResponse`（OpenTouryo#693）に渡す。**`iss`（client_id）は `http://` を外した値なので使わない**
- **SP の役**（自己テスト・ID 連携）：`Audience` を自分の entityID と照合する版の `VerifyResponseWithReason` にした。**自己テストの画面の Audience の行は「✓ 自分の entityID」**（`SA-1.*` が測る）
- **設定で以前の値（ACS URL）に戻す分岐は作っていない**（人と決めた）
- **直したのを外すと**（`audience` を渡さないと）、net10.0 版で `RT-389.1` と `SA-1.1`〜`.4` が落ちることを確かめた

###### 測っていないこと

| | なぜ |
|---|---|
| **ID 連携の上流が `Audience` に ACS URL を入れたときに断ること** | 上流（`container/E2E`）は同じ版の汎用認証サイトで、entityID を入れる。**通る側は `IdFederationSaml2Tests` が測る**（照合する値を取り違えると落ちる） |
| **Open棟梁 の外の SP（`SpRp_Saml2SpEntityId` を設定した Samples4SpRp など）** | E2E の範囲の外。照合の判定は Open棟梁 の `VerifyResponseWithReason`（OpenTouryo#693 が測る） |

##### SP の役で作る SAML2 の要求に、送り先の `Destination` を入れる（`RT-391.*`・`SA-6.1`。#391）

| | 測ること |
|---|---|
| **`RT-391.1`** | **自己テストの SP の 2 通りの要求**（Redirect・POST。#445 で、応答を Redirect で受ける 2 つのボタンを外した）の `Destination` が、**要求を送った先（リダイレクト先・フォームの `action`）と同じ**（SAML Bindings §3.4.5.2・§3.5.5.2 の MUST） |
| **`SA-6.1`（足した確かめ）** | **ID 連携の `AuthnRequest` の `Destination` が、上流の SSO の口と同じ** |

- **Open棟梁 の部品の更新（OpenTouryo#693）で、従来の `SAML2Client.CreateRedirectRequest`・`CreatePostRequest` が `[Obsolete]` になった。** `destination` を受ける版に替え、ビルドの `CS0618` を 0 件に戻した
- **MPAS の IdP の側も、#392 で `Destination` を照合するようになった**（`RT-392.*`）。自己テスト・ID 連携の要求は正しい `Destination` を入れるので、流れは従来どおり通る（`SA-1.1`〜`.4`・`SA-6.*`）
- **部品の更新のほかの変化**（OpenTouryo#683 の `CmnJwtToken.Verify` など）は、両版の E2E の通しで確かめた（MPAS に、その例外を catch して分岐している箇所は無い）

###### 測っていないこと

| | なぜ |
|---|---|
| **上流の IdP が `Destination` を照合して断るか** | テストの上流もこの IdP（コンテナ）。**#392 で照合するようになり、`SA-6.*` が通ることで、ID 連携の要求の `Destination` が上流の口と一致していることも確かめている** |

##### SAML2 の IdP は、要求の `Destination` を受けた口の URL と照合する（`RT-392.*`。#392）

| | 測ること |
|---|---|
| **`RT-392.1`** | **署名の無い要求**：`Destination` が受けた口と同じ・無いなら、照合は通り、署名を確かめられないので `Requester` のエラー応答（#400。以前は通っていた）。**違う・空なら捨てる**（SP へ応答を返さず、エラー画面。SAML Core 3.2.1。署名の確かめより前） |
| **`RT-392.2`** | **鍵を登録した SP の、署名した要求（Redirect）**：`Destination` が同じなら通る。**無い・違うなら捨てる**（SAML Bindings §3.4.5.2）。**署名しない要求でも、違えば（署名の検証の失敗の `Requester` ではなく）捨てる** |

- **比べる先は `OAuth2AuthorizationServerEndpointsRootURI + Saml2RequestEndpoint`**（自己テスト・ID 連携の SP が入れる値と同じ。#391）。**一字一句で比べる**（ACS URL の照合と同じ扱い）
- **署名は、テストの側で `SpRp_RsaPfxFilePath` の鍵で付ける**（`Saml2.ToSignedRedirectQuery`。実装側の部品は使わない）。(1) の対照が通ることで、署名を検証できていることも確かめる
- **照合するのは、署名の検証の後**（署名を検証できたかで「無い」を断るかが決まる）、**`ID` の形の確かめより前**（理由は OPERATION のログに 1 行）
- 直す前は、どちらも SP へ署名した応答を返していた（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **POST Binding の署名した要求** | 照合は Binding によらず、読み込んだ要求の根の要素で行う。テストの側で XML 署名を作る基盤が無い |
| **配備の前にリバース プロキシがあり、受けた URL と構成の URL が違う場合** | 比べるのは構成の URL（`OAuth2AuthorizationServerEndpointsRootURI`）。SP に知らせている URL と同じであることが前提 |

##### SAML2 の応答に、形の合わない要求の `ID`・NameID を入れない（`RT-390.*`。#390）

| | 測ること |
|---|---|
| **`RT-390.1`** | **鍵を登録していない SP**：NCName の `ID`（`_`・`.`・`-` を含む）は通り、`InResponseTo` に返る。**引用符・空白、`<`・`&` を含む `ID`、数字で始まる `ID`、`:` を含む `ID` は `Requester` で、`InResponseTo` は空、応答の構造が変わらない**（SAML Core 1.3.4） |
| **`RT-390.2`** | **鍵を登録した SP の署名の無い要求**（エラー応答の経路）でも、同じく構造が変わらない |
| **`RT-390.3`** | **NameID（EmailAddress の形式の利用者のメアド）に `<`・`&` を含むなら、アサーションを作らず `Responder`。** 使い捨ての利用者を管理画面から作る（**net48 版は要求の検証がフォームの `<` を断るので、`&` で測る**） |

- **Open棟梁 の部品は、値を文字列の置換で応答に埋め込んでいた。** 直す前は、`RT-390.1`・`.2` で `Response` の根の要素に属性が、`RT-390.3` でアサーションに要素が増えていた（net10.0 版で確かめた）
- **部品は、値を DOM の API で入れるようになった**（OpenTouryo#700。#412 で取り込んだ）。**MPAS の確かめは、多重の防御として残す**（xs:ID の形でない値を `InResponseTo` に返さない。構造を変える NameID を SP に渡さない）。
  **`InResponseTo` が空なら、部品は属性を付けない**（以前は空の属性）。テストは「空か無い」で見るので、どちらでも通る
- **要求の XML は、テストの側でエスケープして組み立てる**（`Saml2.BuildAuthnRequest`）。要求そのものは正しい XML で、IdP が取り出す値が上の文字を含む
- **エスケープはしない**（部品が値を DOM の API で入れるので、二重になる）

###### 測っていないこと

| | なぜ |
|---|---|
| **ID 連携で上流から来たメアド** | 同じ `CreateSamlResponse` の確認を通る（利用者の値として入る） |
| **`Issuer`・`Destination`・`Recipient`** | 設定と登録の値。部品が DOM の API で入れる（OpenTouryo#700。#412 で取り込んだ） |
| **NameID の `{`・XML で使えない文字** | 同じ確認（`HasXmlMarkup`）で断る。`{` は、部品が置換を順に行うので、後の置換の印（`{Recipient}` など）が書き換わるため |
| **Redirect Binding で返る応答** | 確認は応答を作る前（`VerifySamlRequest`・`CreateSamlResponse`）で、Binding によらない |
| **鍵を登録した SP の、署名した要求の NCName でない `ID`** | 署名の有無によらず同じ確認で断る（ログは署名の失敗と別の行に残す） |

##### SAML2 の IdP は、`NameIDPolicy` の無い要求を受ける（`RT-510.1`。#510）

| | 測ること |
|---|---|
| **`RT-510.1`** | **`NameIDPolicy` の要素の無い AuthnRequest（`TestClient_21` の鍵で署名し、HTTP-Redirect Binding で送る要求。応答は POST）に、`Success` の応答を返し、NameID の Format が `unspecified` で、NameID と署名がある**。**署名の正規化の方式（`CanonicalizationMethod`）は観測**にする |

- **SAML Core 3.4.1**（`NameIDPolicy` は任意の要素）。**以前は、Open棟梁 の部品（`SAML2Bindings.VerifyByXPath`）が必須にしており、IdP は要求を検証で断っていた**（**OpenTouryo#763 で任意になった**。OpenTouryo#765 で develop に入った）
- **無ければ、部品（`GetNameIDPolicyFormatInRequest`）は空文字を返し、`SamlProviders.CmnEndpoints` は `unspecified` として扱う**（MPAS のコードは変えていない。部品の更新で振る舞いが変わった）
- **OpenTouryo#763 は、署名の正規化も Inclusive から Exclusive C14N に変えた**（SAML Core 5.4.3 は Exclusive を SHOULD とする）。**検証は署名に書かれた方式に従う**ので、判定はせず観測にした。**SP の検証の互換は、通しの SAML 系**（自己テストの SP・ID 連携・Keycloak の `RT-470.*`）**で見ている**

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前（以前の部品）に `RT-510.1` が落ちること** | 新しい部品でしか回していない（以前の振る舞いは、部品のコードを読んで確かめた） |
| **HTTP-POST Binding で送る `NameIDPolicy` の無い要求** | 要素の検証の部品は Binding によらず同じ（`VerifyByXPath`）。Redirect の 1 本だけにした |
| **`Format` 属性の無い `NameIDPolicy`（`<samlp:NameIDPolicy />`）・`Format` が空の要求** | **#763 の前から受けていた**（要素の数だけを見ていた）。部品（`XmlLib.GetAttributeByXPath`）は、要素が無いときと同じく空を返し、`unspecified` になる（部品のコードを読んで確かめた。動かしてはいない） |
| **署名を、MPAS とは別の実装（.NET の `SignedXml` など）で確かめること** | E2E は応答の署名を自前では検証していない（SP の役の部品と Keycloak が検証する） |

##### SAML2 の SP の役は、`Assertion` だけを署名した応答・`Issuer` の無い応答を受け、DTD を含む XML を断る（`RT-529.*`。#529）

| | 測ること |
|---|---|
| **`RT-529.1`** | **ID 連携の ACS に、上流の本物の POST の応答を、上流の鍵（`SHA256RSA_Upstream.pfx`）で署名し直して渡す。** 対照（`Response` だけをテストの署名で署名し直したもの）・**`Assertion` だけを署名したもの**・**それから `Response` の `Issuer` を外したもの**・**`Response` の `Issuer` を外して `Response` を署名し直したもの**でサインインし、**`Assertion` だけを署名した後に NameID を書き換えたもの・`Response` の `InResponseTo`（署名の外）を別の値にしたもの・署名の無い別の `Assertion` を前に挿したもの（XML Signature Wrapping）・署名をすべて外したもの**ではサインインしない。どれも 500 にしない |
| **`RT-529.2`** | **IdP の役の `/saml2request` は、DTD を含む AuthnRequest に、500 にせず Success の応答を返さない**（Redirect は SP の鍵でクエリを署名、POST は自己テストが XML の中に署名した要求）。断り方（エラー画面か `Requester` か）は観測。**自己テストの ACS は、DTD を含む応答を受けず、理由は「応答を読めなかった」**（`Unreadable`）。**どれも、DTD を足す前の同じ要求・応答が通ることを対照にする** |
| **`RT-529.3`** | **ID 連携の ACS は、DTD を含む上流の応答で、500 にせずサインインしない**（足す前の同じ応答ではサインインする）。上流が無ければ Skip |

- **Open棟梁 の部品の更新（OpenTouryo#789）で、SP の役の検証（`SAML2Client.VerifyResponseWithReason`）が受ける応答の範囲が広がった**（SAML Profiles §4.1.4.5・SAML Core 3.2.2。OpenTouryo#769・#777）。**同じ更新で、DTD を含む XML を、署名が正しくても断るようになった**（OpenTouryo#770）。**SAML の部分の MPAS のコードは変えていない**（部品の更新で振る舞いが変わった）
- **上流の MPAS は `Response` だけを署名し、`Response` の `Issuer` も入れる**ので、通しは広がった分を踏まない。**テストの側で署名し直す**（`Saml2XmlSigner`。**.NET の `System.Security.Cryptography.Xml` で付ける**。検証する Open棟梁 の `SignedXml2` とは別の実装。E2E のプロジェクトに足したパッケージ）
- **DTD は、どこからも参照しない内部の実体 1 つ**（害は無い）。**要素は変えないので、XML の中の署名はそのまま合う**（断った理由が DTD だと分かる）
- **断る側の (5)〜(7) は、通る (2) から 1 か所だけ変えたもの**で、断った理由をそこに絞る（(8) は署名をすべて外したもの）。**(7) は、部品が `Assertion` の数（1 つだけ）で断る**ので、署名の無い `Assertion` を読む処理までは届かない（サインインしないことを測る）。**ID 連携の ACS の理由は操作ログにだけ出て、食い違い（`Conflicted`）と署名の不正は同じ文言**になるので、理由の文言では測らない
- **直す前（以前の部品）に落ちることを確かめた**：CI の版（OpenTouryo の 2830679）から建てた DLL に一時的に入れ替え、`RT-529.1`（(2) でサインインしない）・`.2`（(2) で Success を返す）・`.3`（(2) でサインインする）が両版で落ち、戻すと通った

**同じ更新で足された、期待する client_id を受ける `RequestObject.Verify`・`VerifyCiba`（OpenTouryo#780）に移した**（MPAS のコード。`CmnRequestObjectEndpoint`・`CmnCibaEndpoint`。#529）。

- **PAR の `request`・`/ros` の Request Object は中の `client_id` を、`/ciba_authz` の `request` は `iss` を、部品でも照合する。MPAS の照合も残す**（二重にする）
- **応答を変えないため、MPAS の照合（PAR の iss・中の client_id、CIBA の iss）を、署名の検証の前に回した**（部品で先に断られると、説明・エラー コードが変わる）。**変わるのは、署名が不正で、しかも iss・client_id も食い違う要求の説明だけ**（以前は「not verified」。エラー コードは同じ）
- **`/ros` の CIBA の要求は移していない**（クライアント認証が無く、照合する相手が `iss` そのものしか無い）
- **新しいテストは足していない。** 食い違いを断ることは、既存の `RT-234.5`（CIBA の iss。`invalid_request`）・`RT-294.57`（PAR の中の client_id。`invalid_request_object`）・`RT-294.59`（`/ros`）が測っている（両版で通った）

###### 測っていないこと

| | なぜ |
|---|---|
| **自己テストの ACS に、`Assertion` だけを署名した応答・`Issuer` の無い応答を渡すこと** | 検証は ID 連携の ACS と同じ部品（`VerifyResponseWithReason`）。ID 連携の ACS で測った |
| **Redirect Binding の、DTD を含む応答** | Redirect の応答は署名がクエリに在り、XML の読み方は POST と同じ部品 |
| **外部の実体（`SYSTEM`）を参照する DTD・展開を重ねる DTD（XML 爆弾そのもの）** | 部品は DTD が在るだけで断る。**害のある DTD を、通しでサイトへ送らない** |

##### ID 連携の ACS（SP の役）は、書き換えた上流の SAML の応答で、別の利用者でサインインせず、宛先・期限・発行者の違う応答を受けない（`RT-485.*`。#485）

**XML の検証そのもの（署名・付け替えの対策）は Open棟梁 の部品**（`SAML2Client.VerifyResponseWithReason`）にあり、その判定は OpenTouryo#753 が測る。
**ここでは、MPAS のコードが受け持つ所**（部品に期待値を渡す・部品が確かめた値で利用者を決める・開始で控えた状態を使う）**を、ACS の結果（サインインしたか・誰で）で測る。**
要求の一覧（`ANALYSIS-IdP.requirement.md` の 5 節）の SP の役の行から引く。

| | 測ること |
|---|---|
| **`RT-485.1`** | **上流の本物の POST の応答を書き換えても、狙った利用者（下流の 2 人目のテスト利用者。上流には居ない）でサインインしない**（サインインするなら、署名した NameID の利用者）**。** NameID の中にコメントを挟む（Exclusive C14N はコメントを落とすので、署名は合ったまま。値を短く読ませない）・Assertion だけを署名して、後ろに署名の無い Assertion を置く・署名した Assertion を Advice の中へ移す・署名した Response を署名の無い Response で包む（XML Signature Wrapping）。**Assertion だけを署名し直した応答（置く Assertion なし）でサインインすることを、上流ごとに対照にする**（断ったのが、置いた Assertion のためだと言えるように）。**属性の `mail` が既存の利用者のメアドでも、`email_verified` が無い・`false` なら、既存のアカウントに結ばず、理由の画面を出す**（#140）。対照（署名し直さずに NameID の途中へコメントを挟んだもの）は、受けたなら上流の利用者（NameID の全体）でサインインすることを見る |
| **`RT-485.2`** | **`Audience`・`Recipient`・期限（bearer の `SubjectConfirmationData` の `NotOnOrAfter` だけ、`Conditions` の `NotOnOrAfter` だけ、の 2 通り）・`Issuer` を替えて上流の鍵で署名し直した応答、`InResponseTo` の無い応答（IdP から始まる形）を受けない**（SAML Profiles §4.1.4.3・SAML Core 2.5.1.1）。対照（署名し直しただけの応答）でサインインする。**`Destination` を替えた・外した応答も受けない**（(8)・(9)。OpenTouryo#792 で部品が照らすようになり、#539 で観測から検証に上げた）。**照合する `SubjectConfirmation` が bearer でない応答・`Conditions` に評価できない条件の付いた応答も受けない**（(10)・(11)。OpenTouryo#798 で部品が断るようになり、#573 で足した） |

- **上流を MPAS（E2E のコンテナ）と Keycloak（#470）の両方にして、両版で流す**（2 × 2 × 2 件）。**書き換えた応答は、上流の鍵で署名し直す**（MPAS は `SHA256RSA_Upstream.pfx`、Keycloak はレルムの鍵 `SHA256RSA_Client.pfx`。`Saml2XmlSigner`）。署名が合わないから断った、にしない
- **Keycloak は、測る下流の管理画面で上流に足し（終わったら消す）、下流で連携を始めて、Keycloak のサインインの画面に HttpClient でレルムの利用者を入れ、ACS へ送る POST の応答を得る**（`KeycloakIdP.SamlResponseAsync`）。**Keycloak は Response と Assertion の両方を署名し、属性を返さない**（メアドは email の形式の NameID）が、どのケースも上流が MPAS のときと同じ結果だった
- **`RT-470.3` がレルムの署名の鍵を入れ替える**ので、`KeycloakInteropTests` と同じコレクション（`KeycloakIdP.RealmCollection`）に入れ、同時に走らないようにした
- **断ったことは、サインインしたか（保護された画面が開くか）と、誰でサインインしたかで見る。** **ACS が例外にしないことは、500 と、例外のエラー画面（`/Error/Index`。net48 版は例外を 302 にする）へのリダイレクトで見る。** ID 連携の ACS の理由は操作ログにだけ出る（`RT-529.1` と同じ）ので、理由の文言では測らない（`email_verified` の理由の画面だけは、文言を見る）
- **製品のコードは変えていない**

###### 測っていないこと

| | なぜ |
|---|---|
| **使った応答の送り直し**（SAML Profiles §4.1.4.5） | **受けていた。#533 で直した**（`RT-533.1`。下の節） |
| **別のブラウザで始めた連携の応答・`RelayState` の書き換え・別の開始の応答（`InResponseTo`）** | `RT-449.3` が測っている |
| **別のサイトからの戻り** | `RT-449.1`・`RT-457.1`・`RT-470.1` が測っている（ここでは HttpClient で送る） |
| **MPAS 単体の IdP の役への攻撃** | 下の節（`RT-484.*`。#484） |

##### ID 連携の ACS（SP の役）は、使った上流の SAML の応答を、2 回受けない（`RT-533.1`。#533）

| | 測ること |
|---|---|
| **`RT-533.1`** | **1 つ目のブラウザで連携を始め、上流の応答と、下流が書いた開始の状態の Cookie（`id_federation_state`）の値を控えてから、その応答でサインインする。** **2 つ目のブラウザで連携を始め、開始の状態の Cookie を控えた値に置き換えて、同じ応答を送り直すと、サインインしない**（SAML Profiles §4.1.4.5）。上流 MPAS・Keycloak × 両版 |

- **以前は、ACS が開始の状態の Cookie をブラウザから消すだけで、サーバの側に記録を残さず**、写した Cookie と応答の組は、Cookie の中の期限（20 分）まで何度でも通った
- **記録するのは、送った要求の ID**（部品が `InResponseTo` と照合した値）。**IdP から始まる応答（`InResponseTo` の無いもの）は受けない**（`RT-485.2`）ので、受ける応答はどれも開始の要求の ID と照合済みで、その ID を使い切りにすれば足りる。**Assertion の ID は部品の検証の結果に無く**、XML から読み直すと、署名した Assertion とは別の要素の ID を読む（XML Signature Wrapping）危険がある
- **記録先は、使い切りの記録の汎用の表 `UsedOnce`**（名前の空間 `saml2-request`。#533 では `client_assertion` の使い切りの表（#472）に名前の空間を分けて相乗りし、#587 で移した）。持つ期限は、Assertion の `NotOnOrAfter` と開始の状態の期限の遅い方の 60 秒後まで。**記録できないとき（表が無いなど）も断る**
- **同じブラウザでは測れない**（1 回目で Cookie が消え、2 回目は「開始の状態が無い」で断られる）ので、Cookie ごと別のブラウザに写して測る
- **直す前に落ちることを確かめた**：直したところを一時的に外すと、4 件とも送り直しでサインインした
- **`mem` は記録がプロセスごと**（複数のサーバで止めるのは DB のストアのとき）。**OIDC の ID 連携には当てていない**（上流が認可コードを 1 回だけ引き換える）

##### SAML2 の IdP の役（`/saml2request`）は、確かめられない要求・攻撃する要求を断り、署名した値で応答する（`RT-484.*`。#484）

**要求の一覧（`ANALYSIS-IdP.requirement.md` の 5.2 節）の IdP の役の行で、測るテストが無かった所と、XML への攻撃**を測る。**偽の要求は、テスト自身が SP の振りをして作る**（SP の鍵 `SpRp_RsaPfxFilePath` で署名する）。
**要求の XML の検証そのもの（署名・構造）は Open棟梁 の部品**で、ここでは **MPAS が断るか・何を返すか**を、自動送信フォームの `SAMLResponse` とエラー画面で測る。

| | 測ること |
|---|---|
| **`RT-484.1`** | **署名を確かめられない要求を、Binding と SP の鍵の有無によらず断る**（SAML Core 3.2.1）：POST の署名の無い要求（鍵あり・鍵なし）、サインイン済みの POST の署名の後の書き換え、鍵の無い SP の署名した要求（Redirect・POST）、Redirect の壊れた署名は `Requester`。**署名した POST の要求の `Destination` が違えば捨てて、エラー画面**（SAML Bindings §3.5.5.2）。**どれも HTTP のエラーの状態コードにしない**（SAML Bindings §3.4.6） |
| **`RT-484.2`** | **`Issuer` の無い要求に Assertion を返さない**（SAML Profiles §4.1.4.1）。`Format` が `entity` でない `Issuer`・古い `IssueInstant`・同じ `ID` の送り直しは観測（IdP の役の MUST に無い。今は受ける） |
| **`RT-484.3`** | **小文字の `%XX` で符号化して署名した Redirect の要求を受ける**（受けたままの値で確かめる。SAML Bindings §3.4.4.1。#294） |
| **`RT-484.4`** | **Success の応答の `Destination` が送り先、bearer の `SubjectConfirmationData` の `InResponseTo` が要求の `ID`、`Issuer` がメタデータの `entityID`**（SAML Bindings §3.5.5.2・SAML Profiles §4.1.4.2）。**メタデータの `protocolSupportEnumeration` が SAML 2.0 を含む**（SAML Metadata §2.4.1） |
| **`RT-484.5`** | **メタデータの根の要素が、`validUntil` か `cacheDuration` を持つ**（SAML Metadata §2.3.2）。**#484 で見つけた不適合を観測していた**が、どれも直した（#535〜#538、メタデータは OpenTouryo#793 の部品で `cacheDuration` が入り、#539 で検証に上げた） |
| **`RT-484.6`** | **署名していない値を読まない**：署名した要求を、署名していない別の要求（ID と ACS URL を替えたもの）の `Extensions` に入れて包む（SAML Core 5.4.2）・Redirect の `SigAlg`・`Signature` を別の要求に付け替える・署名した要求の `Issuer` の値の途中にコメントを入れる（Exclusive C14N はコメントを落とすので、署名は合ったまま。XML 1.0 §2.5）。**今は、包んだ要求・付け替えた要求を `Requester` で断り、コメントを入れた要求には `Issuer` の全体を `Audience` にして応答する** |
| **`RT-484.7`** | **XXE・外部の DTD・パラメタ実体・XML 爆弾を含む要求（Redirect・POST）を、500 にせず断り、30 秒以内に終わり、実体の URL を取りに行かない**（OpenTouryo#770。`RT-529.2` は害の無い内部の実体だけ） |
| **`RT-484.8`** | **ID 連携の上流のメタデータが同じ 4 つの型を含むと、そのメタデータを使わずに登録の倒れ先（`sso_endpoint`）へ送り、実体の URL を取りに行かない**。対照（DTD の無いメタデータ）は、メタデータの SSO の口へ送る |

- **IdP が出すすべての SAML2 の応答に、要求を知らなくても決まる形の規則を当てる**（`Saml2ResponseShape`。`SH-SAML-1`〜`7`：根の要素・`Status`、エラーなら Assertion なし、発行者がそろう・`Format`、bearer の `SubjectConfirmationData`、`AuthnStatement`・`AudienceRestriction`、`Response` か `Assertion` の署名、署名した応答の `Destination`）。**`IdPClient` の中継が、テスト対象の HTML の応答の自動送信フォームを見る**ので、`RT-484.*` に限らず、どのテストの応答でも外れたら落ちる（JSON の `ResponseShape` と同じ。#469）
- **実体の URL を取りに行かないことは、テスト自身が `http://127.0.0.1:<空いたポート>` で受けて数える**（`LocalHttpProbe`）。**テスト対象から届くことは `RT-484.8` の対照（配ったメタデータを取りに来る）が示し、数える仕組みが働くことは `RT-484.7` がテスト自身で取りに行って確かめる**
- **`RT-484.7` で断った理由が DTD だと言えるのは Redirect の側**（攻撃を足してからクエリを署名するので、署名は合う）。**POST の側は、XML の中の署名の後に実体の参照を足す型があり、署名が合わないことでも断られうる**ので、取りに行かないこと（数）が主な検証になる。**数えるのは要求の行を読めた接続だけ**（接続してすぐ切る取りに行き方は数えない）。**XML 爆弾を展開してしまうと、検証ではなく要求の待ち時間切れ（60 秒）の例外で落ちる**
- **IdP の役には SP のメタデータを読む口が無い**（#534）ので、**この配備が XML のメタデータを読む唯一の口（ID 連携の上流のメタデータ。`IdFederationSaml2Metadata`）に、XML への攻撃を当てる**（`RT-484.8`。上流の行は管理画面で足し、終わったら消す。管理画面を閉じた配備では Skip）。**メタデータは URL ごとに 1 時間キャッシュされる**ので、型ごと・実行ごとに URL を変える
- **攻撃する入力の部品**：`XmlDtdAttacks`（DTD を使う 4 つの型）・`Saml2XmlSigner.WrapSignedRequest`・`WithIssuerComment`（要求の書き換え）
- **製品のコードは変えていない**（見つけた不適合は起票し、#535〜#538・#539 で直した）

###### 測っていないこと

| | なぜ |
|---|---|
| **SP のメタデータの読み込み**（SAML Profiles §4.1.6） | **読み込む口が無い**（#534。口ができたら、XML への攻撃を当てる） |
| **Single Logout**（SAML Profiles §4.1.4.2 の `SessionIndex`） | 持たない（`ANALYSIS-IdP.function.md` の 4 節） |
| **要求の検証の判定そのもの**（部品の XML の扱い） | 部品の判定は OpenTouryo#756 が測る |

##### request_uri・refresh_token・device_code を、160 ビットの乱数から作る（`RT-541.*`。#541）

| | 測ること |
|---|---|
| **`RT-541.1`** | **PAR・`/ros` の `request_uri` の最後の `:` の後ろ、`device_code`、`refresh_token`（更新で出し直したものも）が、160 ビットを表す小文字の base32 の 32 文字（`[a-z2-7]{32}`）である**（RFC 6749 §10.10・RFC 9126 §2.2）。`request_uri` の接頭辞は観測（RFC 9126 §2.2 の `urn:ietf:params:oauth:request_uri:` は例で、この認可サーバは `urn:oauth:request:`） |
| **単体 `RandomTokenTests`** | **base32 の符号化が RFC 4648 §10 の試験ベクトル（を小文字にし、パディングを除いたもの）と一致し、作る値が 32 文字で字母の内にあり、1000 回作って重ならない** |

- **以前は `Guid.NewGuid()` 1 つ分（32 桁の 16 進。乱数は 122 ビット）で、RFC 6749 §10.10 の MUST（2^-128 以下）に届かなかった**
- **base32 にしたのは、大文字と小文字を区別しないため**（SQL Server の DDL は照合順序を指定しておらず、既定の照合は大文字小文字を区別しない。base64url では引く側で値が重なる）。**32 文字なので、保管の列（`RequestObject.Urn`・`DeviceAuthZData.DeviceCode` の 38 文字）に収まり、DDL を変えない**
- **乱数の質は外から測れない**ので、E2E は値の形で作り方が変わったことを測る
- **直す前に落ちることを確かめた**：作る処理を一時的に `Guid.NewGuid()` に戻すと、`RT-541.1` は両版とも「32 文字・16 進」で落ちた

##### この認可サーバの署名の鍵を、1 つの alg でだけ使う（`RT-571.*`。#571）

| | 測ること |
|---|---|
| **`RT-571.1`** | **jwks_uri に、Discovery の `id_token_signing_alg_values_supported` の alg ごとに、`alg` を書いた JWK が 1 本ずつ載る。RSA の JWK はどれも `alg` を持ち、`kid` が互いに違う。** RS256・RS512・PS256・PS384・PS512・ES384・ES512 で署名した id_token の `kid` は、`alg` の一致する JWK を指し、その鍵で検証でき、7 つの `kid` が互いに違う。同じ alg の access_token を `/userinfo` が受ける（`MatchJwkAlg` の対照）（RFC 8725 §3.1・RFC 7517 §4.4） |
| **`RT-571.2`** | **この認可サーバが RS256 で出した access_token・id_token を、同じ RS256 の鍵（構成ファイルの `RsaPfxFilePath`）で PS256 として署名し直し、`kid` は RS256 の鍵のままにしたものは、`/userinfo` が 401、`id_token_hint`（`prompt=none`）が `invalid_request` で断る。** 元のトークンは通る（`JwsFactory.MatchJwkAlg`。RFC 8725 §3.1） |
| **`RT-129.3` の (4)・`RT-129.7`**（#571 で変えた） | RS512・PS* の id_token の `kid` が、RS256 の `kid` と**違う**（以前は同じことを確かめていた） |
| **単体 `SigningKeysTests`** | RSA の鍵は alg ごとに別で、JWK の `alg` がその alg。鍵を設定していない alg は引けず、一覧（`AvailableAlgs`）に載らない。証明書だけの alg は一覧に載らず、署名する呼び出し元の口（`ForSigning`）でも引けない。同じ鍵を 2 つの alg に設定すると、その組を返す（`KeysSharedAcrossAlgs`。証明書が無くても、同じ pfx なら返す）。RS256 の鍵が無ければ、SAML2 の証明書のパスは空 |

- **以前は 1 本の RSA の鍵を RS256〜PS512 の 6 つで使い、jwks_uri には `alg`=RS256 の JWK 1 件だけを載せていた。** 検証は、`kid` で引いた JWK の鍵の種類だけを見て、ヘッダの alg で検証していた
- **E2E の検証の部品（`Jwks.Verify`・`HasKeyFor`）も、JWK の `alg` がヘッダの alg と違えば検証しない**ようにした（RP の立場の確かめ。`RT-129.*`・`RT-352.1`・`RT-355.1` などが通る）
- **直す前に落ちることを確かめた**：`MatchJwkAlg` を立てないと、`RT-571.2` は両版とも、偽のトークンの `/userinfo` が 200 で落ちた。`/userinfo` の確かめを一時的に外して回すと、`id_token_hint` の段も、両版とも偽のヒントに認可コードを返して落ちた（別モデルのレビューの指摘で確かめた）。`RT-571.1` は、直す前の `JwkSet.json`（RSA の JWK が 1 件）で (1) が落ちる（読んで確かめた。回していない）
- **E2E の上流のコンテナは、RS256 でない RSA の鍵を空にしている**ので、上流は RS256・ES* だけを広告する。RS384〜PS512 の鍵が無い配備（鍵を設定していない alg を広告・登録・発行しない）は、単体テストで測る
- **CIBA の要求の、鍵の alg と違う alg を断ることは、測っていない**（#552 と同じ。`fapi_ciba` で JWK の `alg` が `RS256` の登録が種データに無い）
- **測っていない分岐**：JWK に `alg` の無い鍵は従来どおり使う（部品の振る舞い。OpenTouryo#819 の単体テストが測る。MPAS の `JwkSet.json` の JWK は、どれも `alg` を持つ）。ID 連携の上流の JWK の `alg` が `RS256` でないときに、設定の証明書に倒す分岐（E2E の上流は、MPAS も Keycloak も `alg`=RS256 の鍵で署名する）
- **同じ鍵を 2 つの alg に設定する誤りは、起動の警告（`UserStoreType` が `mem` 以外）と `CreateJwkSetJson` の拒否に留まり、起動・署名は止めない**（設定の誤りで復旧できなくならないよう、`ProductionCheck` の既存の方針に合わせた）

##### 2FA の回復コードは、PBKDF2 のハッシュにして保管する（単体テスト `RecoveryCodeHashTests`。#564）

| | 測ること |
|---|---|
| **`RecoveryCodeHashTests`**（単体テスト。mem の保管） | **作った回復コードは、平文で保管せず、1 つずつ PBKDF2 のハッシュ（`$pbkdf2-sha512$i=210000$…`）で保管し、10 件が列（2000 文字）に入ること。ハッシュで照合して 1 回だけ使え、ほかのコードは使えるままであること。平文で保管したコード（#564 の前の形）は照合に使わず、数えず、別のコードを使ったときに捨てること。組のコードは共通のソルトで、組ごとにソルトが違い、照合は PBKDF2 の形だけを受けること**（ASVS 5.0.0 6.5.2） |

- **以前は、回復コードを平文で ; でつないで `TotpTokens` の行に保管した**ので、DB（`mem` の保管）を読める者は、回復コードで 2FA を越えられた（net10.0 版だけ。net48 版は回復コードが無い）
- **ハッシュは、Open棟梁 の `GetPasswordHashV3`（PBKDF2-HMAC-SHA512・210,000 回・ソルト 16 バイト。OWASP Password Storage Cheat Sheet。OpenTouryo#830）**（`SecretHasher`）。**はじめはパスワードの今の方式（`$2$`）にしたが、鍵付きの HMAC で、ストレッチが鍵の導出だけにかかり、総当たりに耐えないと別モデルのレビューで分かり、部品を Open棟梁 に足してから差し替えた**（パスワードの同じ弱点は #575）
- **1 回に作った組のコードは、共通のソルト**（組ごとに乱数で作る）なので、照合は件数によらず導出 1 回（開発機で net10.0 は約 0.15 秒、net48 は約 1 秒）。**作るときは件ごとに導出が要るので、並列にした**（人の判断。順に作ると net48 で 10 秒ほど）
- **保管の列 `TotpTokens.Value` を、3 方言とも 128 文字から 2000 文字に広げた**（人の判断。ハッシュは 1 つ 133 文字で、10 件（1,339 文字）は 128 文字に入らない。1 コード 1 行にする案は採らなかった）
- **#564 の前に平文で保管したコードは、人の判断で、照合に使わない**（数えないので、画面は残り 0 件として作り直しを促す）
- **保管の中身は外から見えない**ので、単体テストで測る。**回復コードでサインインすること（`RT-294.9`）と、同時に送って 1 回だけ使えること（`RT-316.3`）は、既存の E2E が、ハッシュにした後の経路を通る**（両版の通しと、3 方言（`sql`・`ora`・`npg`）の 2FA の群で回した）
- **直す前に落ちることを確かめた**：`CmnUserStore.Tokens.cs` を直す前の版に戻すと、`RecoveryCodeHashTests` の「平文で保管しない」「平文で保管したコードは使えない」が落ちた（照合の 2 つは、直す前の平文でも通る）

##### サインアウト（`/Account/Logout`）は、偽造防止のトークン付きの POST だけで受ける（`RT-568.1`。#568）

| | 測ること |
|---|---|
| **`RT-568.1`** | **両版で、サインインした画面の Sign-out が `/Account/Logout` へ POST する form（偽造防止のトークン付き）であること。GET の `/Account/Logout` は確認の画面（HTTP 200）を返し、サインインしたまま。トークンの無い POST でもサインインしたまま。確認の画面のトークンを付けた POST でサインアウトすること**（OWASP ASVS 5.0.0 3.5.3） |

- **以前は GET でサインアウトしていた**（両版。共通のレイアウトのボタンも GET で遷移した）。**#559 でサインアウトが SecurityStamp を変えるようにした後は、ほかのサイトが利用者をこの URL へ遷移させるだけで、その利用者のすべての端末のセッションが終わった**
- **GET は、サインアウトせずに確認の画面を出す**（古いリンク・ブックマークのため。`Views/Account/Logout.cshtml`）。サインインしていなければ Home へ戻す
- **E2E でサインアウトするときは、`IdPClient.SignOutAsync`**（確認の画面からトークンを取り、POST する）。GET で呼んでいたテスト（`RT-559.1`・`RT-310.9`・`RT-310` の `SessionIdTests`・`EndSessionTests`・ID 連携の再認証と 2FA）を置き換えた
- **トークンの無い POST の状態コードは、観測にした**（net10.0 は 400。net48 は例外の画面への 302）
- **直す前に落ちることを確かめた**：両版のコントローラを直す前の版に戻すと、`RT-568.1` の (2) が両版で落ちた（GET がサインアウトして 302 を返した）
- **ブラウザでボタンを押すことは測っていない**（ボタンは素の form の submit で、スクリプトを使わない）

##### サインインのセッションの絶対の上限と、管理者が利用者のセッションを終える操作（`RT-568.4`・`.5`・単体テスト `SessionLifetimeTests`。#568）

| | 測ること |
|---|---|
| **`RT-568.4`** | **両版で、管理者が利用者の詳細の画面の form（`POST /UsersAdmin/EndSessions/{id}`）を送ると、一覧へ戻って終えたことを知らせ、その利用者の 2 つのブラウザのセッションが、確かめの間隔のうちに終わること**（OWASP ASVS 5.0.0 7.4.5） |
| **`RT-568.5`**（`-ShortLifetimes` の回だけ） | **両版で、サインインしたセッションを 1 秒ごとに使い続け、12 秒後に管理画面の操作（非構造化データの削除）でサインインし直しても、サインインから絶対の上限（36 秒）＋ 8 秒のうちに断られること**（7.3.2） |
| 単体テスト `SessionLifetimeTests` | **サインインした時刻から数えて上限を過ぎたら断ること（ちょうども断る）、スライドで出し直しても延びないこと、時刻を持たないチケットは出した時刻から数えて書き込むこと、サインインのときに書く時刻（引き継ぐ時刻・既に在る時刻・いま）、設定の読み方** |

- **以前は、認証 Cookie がスライドで延び続け、使い続ける限りサインインしたままだった。管理者が利用者のセッションを止める手段も無かった**
- **`RT-568.5` はクラス名に `LifetimeTests` を含むので、ふだんの通しから外れる**（`TESTCASES.md` に載らない）。**`-ShortLifetimes` は `AuthCookieAbsoluteExpiresFromHours` を 0.01 時間（36 秒）にする**。ほかの `LifetimeTests` は、この上限の内で終わる（`-ShortLifetimes` の回で 12 件成功）
- **上限を、管理画面の再サインインで数え直すと、サインインし直した 12 秒後から 36 秒（サインインから 48 秒）まで通る**ので、`RT-568.5` は 44 秒で打ち切って落ちる
- **直す前に落ちることを確かめた**：管理画面の再サインインで時刻を引き継ぐ処理（両版の `ManageController.Helper.cs`）だけを外すと、`RT-568.5` が両版で「通ったまま」で落ちた。`RT-568.4` は、直す前の版には口が無い（回していない）
- **測っていないもの**：時刻を持たないチケット（#568 の前に出したもの）を、E2E で作ること（単体テストで測る）。既定の 720 時間そのもの。全員のセッションを一度に終える操作（無い）

##### サインインしているセッションを記録し、一覧して個々に終える（`RT-579.*`・`RT-559.*`・単体テスト `UserSessionProviderTests`。#579）

| | 測ること |
|---|---|
| **`RT-579.1`** | **両版で、利用者が 2 つのブラウザでサインインすると `/Manage/Sessions` に 2 件（うち 1 件が「このセッション」）が出て、もう 1 件を今のパスワードで終えると、そのブラウザのセッションは次の要求で断られ、いまのセッションは残ること**（OWASP ASVS 5.0.0 7.5.2） |
| **`RT-579.2`** | **両版で、「ほかのすべてのセッションを終了する」を送ると、ほかのブラウザは確かめの間隔のうちに断られ、いまのセッションは間隔を過ぎても残ること**（7.4.5。SecurityStamp を変え、いまのセッションだけをサインインし直す） |
| **`RT-579.3`** | **両版で、管理者が利用者の詳細の画面の一覧（2 件）から 1 件を終えると、利用者の 2 つのブラウザのうち 1 つだけが終わること**（7.4.5） |
| **`RT-579.4`** | **両版で、ほかの利用者のセッションの手がかりを送っても、その利用者のセッションは終わらないこと**（8.2.2） |
| **`RT-579.5`** | **両版で、誤ったパスワードでは、1 つを終える・ほかのすべてを終える、のどちらも終えないこと**（7.5.2） |
| **`RT-579.7`** | **両版で、1 つ目のブラウザでサインアウトせずにサインインし直しても、一覧は 2 つのブラウザの 2 件だけであること**（前の記録は Cookie が上書きされて使われないので消す。別のモデルのレビューで見つかった） |
| **`RT-559.1`・`.2`** | **両版で、サインアウトの前に写した認証 Cookie は断られ、同じ利用者が別にサインインしたセッションは、確かめの間隔を過ぎてもサインインしたままであること**（7.4.1。その端末のセッションだけを終える。人の判断） |
| 単体テスト `UserSessionProviderTests` | **同時に持てる数の設定の読み方（無い・読めない・0 以下は上限なし）、超えたときに終える記録の選び方（いま作った 1 つを含めて上限の数にし、最後に使った時刻の古いものから終える。前の SecurityStamp の記録は数えない。`SessionsToEnd`）と、画面に出す手がかりが、記録の識別子を含まず、識別子ごとに決まること** |

- **以前は、セッションをサーバの側で記録しておらず、利用者も管理者も、どの端末でサインインしているかを見られず、1 つだけを終えることもできなかった。** **#559 から #579 までは、サインアウトで SecurityStamp を変え、同じ利用者のすべての端末のセッションと refresh_token を終えていた**
- **直す前に落ちることを確かめた**：製品のコードを #579 の前の版（11bb4f83）に戻して組み直すと、`RT-579.1`〜`.5` と `RT-559.1`・`.2` が両版で落ちた（一覧・詳細の画面にセッションが出ない・口が 404・別にサインインしたセッションが断られた）。**`RT-559` で別のセッションを 1 回だけ見ていた形では、net48 版で通ってしまった**ので、上限まで見続ける形にした。**組み直さずに戻すと、net48 版は前の DLL のまま、画面だけが前の版になる**（`-Launch` は組み直さない）
- **`RT-579.1` は、一覧の form の最初の送信ボタンが押せないものであることも見る**（パスワードの欄で Enter を押すと、暗黙の送信で先頭の行の「終了する」が押され、多くは「このセッション」を終えていた。別のモデルのレビューで見つかった。**ブラウザで Enter を押しては測っていない**）
- **同時に持てる数の上限（`MaxConcurrentSessionsPerUser`）で、最も古いセッションを終えることは、通しの既定（0 ＝ 上限なし）では測れない**（選び方は単体テストで測る）。 環境変数で上限を 2 にした両版で、3 回目のサインインで最初のセッションが終わり、2・3 回目は残ることを、使い捨てのテスト（コミットしていない）で確かめた
- **測っていないもの**：識別子を持たないチケット（#579 の前に出したもの）を断ること（E2E では作れない。版を上げたときに一度サインインし直す）、記録を読めないときに断ること、10 分ごとの掃除、同時のサインインで上限を一時的に超えること

##### 認証の要素を足す・消すときは、今のパスワードを確かめ、ほかのセッションを終える（`RT-568.2`・`.3`。#568）

| | 測ること |
|---|---|
| **`RT-568.2`** | **両版で、2FA の有効化（`/Manage/EnableTwoFactorAuthentication`）は、誤ったパスワードでは有効にならず、今のパスワードで有効になること**（OWASP ASVS 5.0.0 7.5.1） |
| **`RT-568.3`** | **net10.0 版で、パスキーの削除（`/Manage/RemoveWebAuthnData`）は、誤ったパスワードでは消えず、今のパスワードで消え、同じ利用者の別にサインインしたセッションが、確かめの間隔のうちに終わること**（7.5.1・7.4.3） |

- **以前は、2FA の有効化とパスキーの削除を、セッションだけで行えた。パスキーの登録・削除では SecurityStamp が変わらず、ほかのセッションが残っていた**（パスワード・メアド・認証アプリの変更では変わる）
- **パスキーの登録も SecurityStamp を変える**が、**登録は認証器が要るので測っていない**
- **一覧を開くだけ（`publicKeys` が無い）なら、パスワードは求めない**（管理画面からの遷移が、空の POST で開く）
- **パスワードを持たない利用者は、2FA の無効化と同じく断る**（先にパスワードを設定してもらう）
- **雛形の `RequirePasswordInEditingUserNameAndEmail` を `true` にした**（利用者名の変更でパスワードを確かめる。13_CONFIGURATION.md）。既存のテストは、実際のパスワードを送っていた
- **`RT-568.3` は種データの WebAuthn の利用者で回す**（パスキーを持つのはその利用者だけ）。**ほかのセッションを切るので、その利用者を使うクラスと同じコレクション（`WebAuthnUserCollection`）に入れた**
- **`RT-294.63`（管理画面でサインインし直しただけでは `auth_time` を新しくしない）は、手順 3 の操作を、2FA の有効化から非構造化データの削除に替えた**（有効化もパスワードを確かめ、`auth_time` を書くようになったため）
- **E2E の部品が、画面の最初の form を送っていた**（`TwoFactorTests.PostFormFromAsync` が使う `Html.FormAttribute`）。**#568 の区切り 1 でレイアウトのサインアウトの form が本文の form より先に来たので、認証アプリの登録がサインアウトになっていた**。`Html.FormAttribute` は、サインアウトの form を飛ばす
- **直す前に落ちることを確かめた**：コントローラを直す前の版に戻すと、`RT-568.2`（両版）と `RT-568.3` が、誤ったパスワードで有効になる・消えるところで落ちた。**削除の SecurityStamp の変更だけを外すと、`RT-568.3` がほかのセッションが通ったままのところで落ちた**

##### 総当たりへの備え・2FA を求める設定・OTP の再利用（`RT-569.*`・単体テスト `TwoFactorRequirementTests`。#569）

| | 測ること |
|---|---|
| **`RT-569.1`**（`RateLimitSignInPerIpPermits` を入れた回だけ） | **両版で、居ない利用者名のサインインの POST が上限を超えると 429 になり、`Retry-After` が付き、画面を開く GET は通り、同じアクションに届く別のパス（`/Account/Login/569`・大文字小文字の違い）の POST も 429 になること**（OWASP ASVS 5.0.0 6.3.1。THR-MPAS-BF-2） |
| **`RT-569.2`** | **net10.0 で、パスワードの失敗でロックアウトさせた利用者が、パスキー（ブラウザの仮想の認証器）でサインインでき、その後も正しいパスワードはロックアウトで断られること**（THR-MPAS-BF-4） |
| **`RT-569.3`** | **両版で、ROPC は、2FA を有効にした使い捨ての利用者を、正しいパスワードでも `invalid_grant` で断ること**（6.3.4。ROPC が無効な配備では Skip） |
| **`RT-569.4`**（`RequireTwoFactorFor=all` の回だけ） | **両版で、2FA を有効にしていないテスト利用者のパスワードのセッションは、管理画面のほかの画面と認可エンドポイントで 2FA の設定へ送られ、Discovery は Cookie 付きでも 200、ROPC は `invalid_grant`、2FA を有効にすると進めること**（6.3.3） |
| **`RT-569.5`**（同じ回だけ） | **net10.0 で、仮想の認証器で登録したパスキーのセッションは送られず、SecurityStamp の確かめの間隔の後も送られないこと** |
| **`RT-569.6`** | **両版で、使った Email の 2FA のコードは、別のブラウザのサインインの試みで断られ、先頭に 0 を付けた形でも断られること**（6.5.1。#585 で観測から検証に上げた）。**同じ窓の中で送り直したコードが同じか**は観測 |
| **`RT-569.7`** | **net10.0 で、使った認証アプリのコードは、別のブラウザのサインインの試みで断られ、先頭に 0 を付けた形でも断られること**（6.5.1。#585 で観測から検証に上げた） |
| **`RT-585.1`** | **net10.0 で、認証アプリのコードは、2 刻み前・後のものは断られ、1 刻み後のものは通ること**（6.5.5・RFC 6238 §5.2）。**コードは、刻みの始めまで待ってから送る直前に計算する**（計算してから送るまでに境目をまたぐと、差が変わる） |
| 単体テスト `TwoFactorCodeLedgerTests` | **記録の鍵の作り方**（部品が同じ数として受ける形は同じ鍵になる。利用者・手段ごとに分かれる。確かめるだけの範囲では記録しない） |
| 単体テスト `NarrowAuthenticatorTokenProviderTests` | **TOTP の計算が RFC 6238 の付録 B の試験値と一致し、前後 1 刻みだけを受けること** |
| 単体テスト `SignInRateLimitPathTests` | **数えるパス**（`/Account/Login` とその下、大文字・小文字の違い、続けた `/`。`/Account/LoginWithTwoFactorAuthenticator` などは数えない） |
| 単体テスト `TwoFactorRequirementTests` | **求める利用者の範囲（`none`・`admin`・`all`・綴りの誤り）、2FA を有効にする画面が使えない配備では求めないこと、有効にするまでに使える画面、満たすセッション（2FA の有効・パスキーの印）** |

- **`RT-569.1`・`.4`・`.5` は、通しでは Skip する**（`test.ps1` が `RateLimitSignInPerIpPermits` を 0、`RequireTwoFactorFor` を `none` にする。全ケースが同じ送信元で、管理者も 2FA の設定へ送られるため）。**呼ぶ側が先に入れていたら尊重する**ので、単独で回す（[`10_CHEATSHEET.md`](10_CHEATSHEET.md) 1 節の「特別な構成で回す」）。`TESTCASES.md` には載らない
- **`RT-569.4`・`.5` は、種データのテスト利用者を使う**（`all` では管理者も 2FA の設定へ送られ、使い捨ての利用者を作れない）。**テストの後で 2FA を無効に戻し、登録したパスキーを消す**
- **`RT-569.6`・`.7` は、#569 では観測で、どちらも「通った（再利用を断らない）」だった。#585 で直して検証に上げた。** **記録の鍵を数に直すのを外すと、両方の先頭に 0 を付けた手順が落ち**、**認証アプリのプロバイダの差し替えを外すと `RT-585.1` が落ちる**ことを確かめた
- **直す前に落ちることを確かめた**：ロックアウトの確かめを戻すと `RT-569.2` が、ROPC の確かめを外すと `RT-569.3` が、パスキーの印を外すと `RT-569.5` が落ちた。**net10.0 のフィルタが API の口（Discovery）まで送っていたのは、`RT-569.4` で見つけた**。**`/Account/Login/569` で上限を外せたのは別モデルのレビューで見つけ、直す前の net48 で `RT-569.1` の (3) が落ちる（200）ことを確かめた**
- **ID 連携の上流のコンテナ（`container/E2E`）と適合性テストのコンテナ（`container/CTS`）も、サインインの画面の上限を 0 にする**（`docker-compose.yml`。テストの要求はどれも同じ送信元から来るので、上流にサインインするテストが 429 になった）

##### パスワードは PBKDF2 のハッシュにして保管し、古い形は照合して置き換える（`RT-575.*`・単体テスト `PasswordHashTests`。#575）

| | 測ること |
|---|---|
| **`PasswordHashTests`**（単体テスト。mem の保管） | **新しく作るハッシュは PBKDF2（本番の配備は `$pbkdf2-sha512$i=210000$…`、IsDebug の配備は `i=1000`）で、照合に通ること。古い形（`$2$`・`$0$`・ほかの方式の PBKDF2、本番の配備では回数の少ない PBKDF2）は、一致したら置き換えを求め（`SuccessRehashNeeded`）、IsDebug の配備では今より多い回数を下げず、知らない形・形の壊れた PBKDF2 は（例外にせず）通さないこと。net10.0 の `UserManagerCore` のサインインの照合（`CheckPasswordAsync`）で、`$2$` の利用者のハッシュが今の形に置き換わり、SecurityStamp とパスワードの変更日が変わらないこと。`$2$` の利用者もパスワードを変えられること。ROPC の置き換え（`CmnEndpoints.ReplaceUserPasswordHash`。private なので反射で呼ぶ）も、今の形に置き換え、SecurityStamp と変更日を変えないこと**（ASVS 5.0.0 11.4.2） |
| **`RT-575.1`** | **両版で、`$2$` のパスワードの利用者（`legacy_tanaka`）が、画面で 2 回サインインできること。誤ったパスワードでは入れないこと** |
| **`RT-575.2`** | **両版で、`$2$` のパスワードの利用者で、`/token` の `grant_type=password` で 2 回 access_token が出ること。誤ったパスワードは `invalid_grant`**（RFC 6749 §4.3） |

- **以前の `$2$`（Open棟梁 の `GetPasswordHashV2` の鍵付き版）は、ストレッチ（`StretchCount`）が HMAC の鍵の導出だけにかかり、パスワードには HMAC が 1 回かかるだけ**で、DB を読める者は総当たりできた
- **ハッシュは、Open棟梁 の `GetPasswordHashV3`（PBKDF2-HMAC-SHA512・210,000 回。OpenTouryo#830）**（`CustomPasswordHasher`。回復コード（#564）と同じ部品）。**回数は人の判断で 210,000 回に固定**（設定で変えない）。**IsDebug の配備だけ、部品の下限の 1,000 回**（人の判断。E2E はこの回数で回る。210,000 回は単体テストが、設定を本番の配備に替えて測る。`RecoveryCodeHashTests` も同じ）
- **置き換えは、net10.0 は `UserManagerCore`、net48 は `ApplicationUserManager` の `VerifyPasswordAsync`、ROPC は `CmnEndpoints` で行う。** **net10.0 の基底の置き換えは SecurityStamp を変え、#559 の確かめでほかのセッションを切る**ので、使わない。**net48 の基底（ASP.NET Identity 2）は置き換えない**
- **置き換えが競合して読み直したら、ハッシュが照合したハッシュのままのときだけ置き換える**（net10.0 の `UserManagerCore`・ROPC。その間にパスワードを変えていたら、古いパスワードで書き戻さない。2 回目の別モデルのレビューで見つかった）。**mem の保管は読み直しても同じ物が返り、競合が起きないので、測っていない**（net48 の `ApplicationUserManager` は、渡された物に 1 回書くだけで、読み直さない）
- **古い形の照合の失敗にも、今の形の照合と同じだけ時間を掛ける**（`CustomPasswordHasher`。居ない利用者にも今の形で照合する #294 とそろえ、応答の速さで置き換え前の利用者が居ることを分からせない。2 回目の別モデルのレビューで見つかった）。単体テスト `PasswordHashTests` が、本番の回数で、古い形の失敗が今の形の失敗の 4 分の 1 より速くないことを測る
- **ROPC は照合の結果を `HasFlag(Success)` で見ており、`SuccessRehashNeeded`（= 2）を成功と見ていなかった。** 比べ方を変えた
- **E2E は利用者のハッシュを書けないので、サイトが `legacy_tanaka` のサインイン（画面・ROPC）の度に、ハッシュを `$2$` に戻す**（`TestLegacyPassword`。IsDebug ＋ TestUserPWD のときだけ。利用者は画面で初めてサインインしたときに作る）
- **置き換わったかは外から見えない**ので、単体テストで測る（net10.0 の画面の経路と ROPC）。**net48 の `ApplicationUserManager` の置き換えは、測っていない**（単体テストは net10.0 だけ。E2E は `$2$` で入れることだけを見る。ハッシュの接頭辞を返すテスト用の口を足す案は、テストの口を増やすので採らなかった）。`$1$`（net48 だけ）の照合も測っていない
- **直す前に落ちることを確かめた**：`CustomPasswordHasher`・`UserManagerCore`・`Config.Account.cs` を直す前の版に戻すと、`PasswordHashTests` の 4 件が落ちた（ROPC の置き換えの 1 件と形の壊れた PBKDF2 の確かめは、別モデルのレビューの後に足した）。**ROPC の比べ方だけを `HasFlag(Success)` に戻すと、`RT-575.2` が両版で落ちた**（`RT-575.1` と、直す前の版の `RT-575.2` は、`$2$` を成功と返すので通る）
- **net48 版は、照合 1 回に CPU を約 1 秒使う**（開発機）。**210,000 回のままでは、E2E の通しが 568 秒から約 1,530 秒になった**（net48 の試験の時間の和が 1,602 秒から 5,897 秒。同時のサインインで 1 回の照合が最大 9 秒）ので、IsDebug の配備だけ 1,000 回にした

##### よく使われるパスワードと文脈に固有の語を断り、文字の組み合わせは課さない（`RT-567.*`・単体テスト `PasswordDenyListTests`。#567）

| | 測ること |
|---|---|
| **`RT-567.1`** | **両版で、サインアップで、組み合わせの規則にも通るよく使われるパスワード（`P@ssw0rd`）と、利用者名を含むパスワードを、理由（画面のエラー）つきで断り、同じ利用者名で一覧に無いパスワードなら登録できること**（OWASP ASVS 5.0.0 6.2.4・6.2.11） |
| **`RT-567.2`** | **両版で、パスワードの変更で同じく断り、今のパスワードでサインインできるままであること** |
| **`RT-567.3`** | **両版で、パスワードのリセット（メールのリンク）で `P@ssw0rd` を断り、今のパスワードでサインインできるままであること** |
| **`RT-567.4`** | **両版で、記号・数字・大文字を含まない、一覧に無いパスフレーズで登録できること**（6.2.5。雛形の既定） |

- **照合の中身（同梱の一覧の件数 97,850 件、大文字・小文字、文脈に固有の語、配備が足す一覧と読めないとき、net10.0 の検証の部品、雛形の穴埋めの値）は、単体テスト `PasswordDenyListTests` で測る**
- **net48 は `ApplicationUserManager.UpdatePassword` で照らす**（ASP.NET Identity 2 の `PasswordValidator` には利用者が渡らない）。**登録・変更・追加・リセットは、どれもこの口を通る**
- **`RT-567.4` は雛形の既定を測る**（4 つの規則を `true` にした配備では落ちる）。**手元の `appsettings.json`・`app.config` も、雛形にそろえた**
- **`RT-567.1`・`.3` は、サインアップを閉じた配備（`EnableSignupProcess`）と送信箱の無い配備で Skip する**（`AccountFlowTests` と同じ前提）
- **`AdministratorPWD`・`TestUserPWD` が一覧に在るか、文脈に固有の語を含むと、種データの利用者を作れない**（E2E が通らない）。**`[...]`（雛形の値）のままなら、管理者もテスト利用者も作らない**
- **直す前に落ちることを確かめた**：照合（`PasswordDenyList.Check`）を外すと、`RT-567.1`〜`.3` が両版で、理由が出ないところで落ちた

##### 入れ替える登録の refresh_token は、一族の最初の発行から数える絶対の期限を持つ（`RT-556.1`。#556）

| | 測ること |
|---|---|
| **`RT-556.1`** | **入れ替える登録（`MvcSample`。normal）で、認可コードのフローで得た refresh_token を照会（`/introspect`）すると、`exp` が JSON の数値で、最初の発行 ＋ 14 日（発行の前後の時刻の間）であること。2 秒待って更新し（2 回）、入れ替えた refresh_token の照会の `exp` が、最初の `exp` と同じ（延びない）こと。照会の応答と、更新で得た access_token に、一族の最初の発行の時刻のクレームが出ないこと**（ASVS 5.0.0 10.4.8・RFC 7662 §2.2） |

- **以前は、行ごとの期限（作ってから `OAuth2RefreshTokenExpireTimeSpanFromDays`。既定 14 日）だけ**で、入れ替える登録は更新のたびに行を作り直すので、**14 日の内に更新を続ければ、いつまでも使えた**（使われない期間の期限＝スライディングとしてだけ働いていた）
- **直し方は、人の判断で、既存の設定を一族の最初の発行からの絶対の期限にした**（設定は足さない）。最初の発行の時刻は、預ける値（payload）に `urn:mpas:refresh_family_issued_at` で書いて入れ替えで引き継ぎ、**読むときに外す**（access_token・照会の応答に載せない）。**DDL は変えない**（#421 の認可の ID と同じ持ち方）
- **照会は、refresh_token の `exp` に絶対の期限を返すようにした**（人の判断。RFC 7662 §2.2 の OPTIONAL。以前は、一時的な access_token の値になるので返さなかった。#200）。**寿命は日の単位**で、`-ShortLifetimes`（0 日）では「途中の更新は通り、最初の発行から期限を過ぎたら断る」を測れないので、**E2E は `exp` が延びないことを測り、期限を過ぎて断ることは単体テスト `RefreshTokenAbsoluteExpiryTests` で測る**（mem の保管で、行は新しいが最初の発行が 15 日前の値を、更新（`Receive`）でも照会（`Refer`）でも「無い」とすること、期限を過ぎた後に使用済みの値が出されたら一族を失効させること、入れ替えで時刻を引き継ぐこと。別モデルのレビューの指摘で足した）
- **期限の判定は、再利用の検知（#421）の後**：期限を過ぎた後に使用済みの refresh_token が出されても、一族と同じ認可から出した access_token を失効させる（判定を先にすると、失効させられない）
- **#556 の前に出した、時刻を持たない refresh_token** は、行ごとの期限だけを見て、次の入れ替えで、そのときの時刻を最初の発行とする（照会は `exp` を返さない）
- **直す前に落ちることを確かめた**：製品のコード（`RefreshTokenProvider.cs`・`CmnEndpoints.Token.cs`・`CmnEndpoints.Revocation.cs`・`Const.cs`）を直す前の版に戻すと、`RT-556.1` は両版とも、照会の応答に `exp` が無く落ちた（**直す前に落ちたのは、照会が `exp` を返さなかったため**で、期限が延びることそのものを E2E で見たわけではない。期限が延びないことは、直した後の `exp` の一致と単体テストで測る）
- **測っていないもの**：期限を過ぎた refresh_token を、E2E で断ること（日の単位のため。単体テストで測る）。E2E は認可コードのフローの normal の登録だけで、ROPC・入れ替えない登録（fapi2）の経路は測っていない（どれも同じ `RefreshTokenProvider.Create` を通る。入れ替えない登録は 1 本を使い続けるので、行ごとの期限がそのまま絶対の期限になる（今までと同じ））。#556 の前に出した、時刻を持たない行そのものは、公開の口からは作れないので測っていない（外す処理が null を返すことと、null なら発行の時刻にすることは、別々に単体テストで測る）

##### CSP でスクリプトの出どころを同じオリジンに絞り、画面のスクリプトを外のファイルに出す（`RT-576.*`。#576）

| | 測ること |
|---|---|
| **`RT-576.1`** | **両版で、画面（サインインの画面）・API（Discovery）・静的ファイル（サインインの画面が読む `login.js`）・ルートに合わない要求（404）の応答の CSP の `script-src` が `'self'` で、`'unsafe-inline'`・`'unsafe-eval'` を許さないこと**（`ScriptSourceTests`） |
| **`RT-576.2`**（ブラウザ） | **両版で、CSP が付いた画面で、サインインのボタン（`login.js`）・共通の初期化（`layout.js` の load のハンドラと、Open棟梁 の `common.js` の `setTimeout`。`Fx_AjaxProgressDialog` ができる・`baseUrl` が在る）・メニュー（`data-mpas-href`）・form_post の応答の自動の送信（`autosubmit.js`。RP の `redirect_uri` へ `code` と `state` が届く）・自己テストの Implicit の画面（`implicitclient.js`）が動き、ブラウザのコンソールに CSP の違反が出ないこと**（`ScriptSourceBrowserTests`） |
| 単体テスト `ViewScriptPolicyTests` | **両版の画面（`Views`）に、インラインの `script` 要素・`on*` 属性（HTML ヘルパの属性のオブジェクト `new { onsubmit = … }` を含む）・`javascript:` の URL が無いこと。サイトの JS（第三者のライブラリを除く）が `eval`・`new Function`・文字列を渡す `setTimeout` / `setInterval` を使わないこと** |
| 単体テスト `SecurityHeadersTests` | **CSP に `script-src 'self'` を足すこと、設定 `ContentSecurityPolicyScriptSrc` の元を後ろに足すこと、既に `script-src` が在れば足さないこと、設定の読み方（https のホストの元とハッシュの元だけを残し、`'unsafe-inline'`・`'unsafe-eval'`・`*`・`data:` などの弱める元と「;」「,」を含む元を捨てる）** |

- **以前は、CSP に `script-src` が無く、両版の画面がインラインのスクリプト（15 個）・`on*` 属性・`javascript:` の URL を使っていた**（#565 は `object-src`・`base-uri` まで。OWASP ASVS 5.0.0 3.4.3）
- **人の判断で、nonce は使わず `'self'`（許す一覧）だけで絞る**（3.4.3 の L2 は許す一覧でよい）。サーバの値は `data-*` 属性で渡す。**外す設定は作らない**（`ContentSecurityPolicyScriptSrc` は元を足すだけ）
- **1 回目の書き換えは、HTML の属性だけを探し、HTML ヘルパの属性のオブジェクトで出るフォームの `onsubmit = "Fx_OnSubmit();"`（両版の 74 ファイル・83 か所）を見落とした。`RT-576.2` がブラウザのコンソールの違反（「Executing inline event handler」）で見つけた**ので、印（`data-mpas-onsubmit`）と `layout.js` の `submit` のハンドラに移し、`ViewScriptPolicyTests` の探し方を広げた（`Fx_OnSubmit` の戻り値は以前も使っていなかったので、送信を止めない振る舞いは同じ）
- **Open棟梁 の雛形から写した `touryo/common.js` は、`setTimeout` に文字列を渡していた**ので、関数を渡す形に直した（雛形も OpenTouryo#832 で同じ形に直った。#577）
- **直す前に落ちることを確かめた**：`ViewScriptPolicyTests` は、直す前の版の `Login.cshtml`・`common.js` に戻すと落ち、`onsubmit` を見落としていた版でも落ちた（探し方を広げた後）。`RT-576.1`・`RT-576.2` は、`script-src` が無ければ前提で落ちる（`RT-576.2` は `script-src` を足した直後に、`onsubmit` の違反で 2 件落ちた）
- **ほかのブラウザのテストも、CSP の下で外に出したスクリプトを通る**（違反の数は数えないが、動かなければ落ちる）：RP-Initiated Logout の送り直し（`EndSessionResubmit` の `autosubmit.js`。`RT-455.*`）、SAML2 の HTTP-POST Binding（`PostBinding` の `autosubmit.js`。`RT-456.1`・`RT-457.1`）、WebAuthn の登録（net10.0 の `addwebauthn.js`。`WebAuthnProgressTests`）。フォームの `data-mpas-onsubmit`（`Fx_OnSubmit`）は、`RT-576.2` のサインインのフォームで通る
- **ブラウザのテストで `WaitForFunctionAsync` を使わない**：待つ間の判定を、画面の中で文字列から関数を作って動かすので、**CSP の `script-src 'self'` の画面では断られて例外になる**（#576 の後の通しで、`RT-449.1` が ID 連携の上流の画面で落ちた）。**`WebUi.WaitUntilAsync`（`EvaluateAsync` で繰り返し確かめる。画面の CSP を受けない）で待つ**
- **設定で弱めさせない**：設定 `ContentSecurityPolicyScriptSrc` は、はじめ「;」「,」を含む元だけを捨て、`'unsafe-inline'`・`*` なども足せた（別モデルのレビューの指摘）。https のホストの元とハッシュの元だけを残すようにした
- **測っていないもの**：2FA のプッシュの待ち受け（`verifycode.js`）・認証アプリの QR コード（`enable2fa.js`）・Client Credentials の自己テスト（`clientauthflow.js`）の画面を、CSP の下のブラウザで通すこと（端末・認証器・2FA の有効化が要る。外に出したことは `ViewScriptPolicyTests` が画面のソースで見る。`RT-560.1`・`RT-294.40` は HttpClient で待ち受けの口を測る）。管理画面（`UsersAdmin` など）の `data-mpas-onsubmit` のフォームを送ること。設定 `ContentSecurityPolicyScriptSrc` に元を書いた構成（単体テストで測る）

##### すべての応答に、ブラウザ向けのセキュリティ ヘッダを付ける（`RT-565.*`。#565）

| | 測ること |
|---|---|
| **`RT-565.1`** | **両版で、画面（サインインの画面）・API（Discovery・`/token` のエラー）・静的ファイル（サインインの画面が読むスタイル シート）・ルートに合わない要求（404）の応答に、`X-Content-Type-Options: nosniff`・`Referrer-Policy: strict-origin-when-cross-origin`・CSP の `object-src 'none'`・`base-uri 'none'`・`frame-ancestors 'self'`・`X-Frame-Options: SAMEORIGIN`（1 つ）が付き、`Strict-Transport-Security` が付かない（localhost）こと**（`SecurityHeaderTests`） |
| **`RT-565.2`** | **両版で、form_post の応答の画面には `X-Frame-Options`・`frame-ancestors` を付けず、ほかのヘッダは付くこと** |
| 単体テスト `SecurityHeadersTests` | **HSTS の値（max-age・`includeSubDomains`）と、付けない場合（http・max-age 0・ループバック）、ループバックのホストの判定（`localhost.example.com`・`mylocalhost` を当てない）、CSP に無い指令だけを足すこと。`Apply` を辞書のヘッダに通し、すべてを付けること・既に在る値（HSTS・`Referrer-Policy`・`X-Frame-Options: DENY`）を残すこと・枠に入れてよい応答では部品の `SAMEORIGIN` だけを外すこと。設定 `HstsMaxAge`（空・読めない値・負は既定、0 は付けない）・`HstsIncludeSubDomains`（外すのは `off` だけ）の読み方** |

- **以前は、画面（MVC のアクションの応答）に `X-Frame-Options` と `frame-ancestors` だけを付けていた**（#475）。`nosniff`・`Referrer-Policy` はどの応答にも無く、HSTS は net10.0 が開発環境でないときだけ 30 日だった（OWASP ASVS 5.0.0 3.4）
- **両版とも、すべての応答に付ける部品（`SecurityHeaders`）を通す。** net10.0 は `Startup.cs` のミドルウェア（`OnStarting`）、net48 は HTTP モジュール `SecurityHeadersModule`。**net48 は、はじめ `Global.asax.cs` の `Application_OnPreSendRequestHeaders` で付けたが、静的ファイルの応答で発生せず、`RT-565.1` が落ちた**ので、`preCondition` の無いモジュールにした
- **枠に入れてよい画面（form_post）の判定は、MVC のフィルタ（`FrameOptionsFilter`）が応答の印（`urn:mpas:framable`）で渡す**（画面の名前でしか分からない）
- **直す前に落ちることを確かめた**：両版の `Startup.cs`・`FrameOptionsFilter.cs`・`Web.config` を直す前の版に戻すと、`RT-565.1`・`RT-565.2` は両版とも `nosniff` が無くて落ちた
- **HSTS は E2E で「付かない」ことしか測れない**（E2E のサイトは localhost で動き、ループバックには付けない）。付ける側は単体テストで測る。**配備（localhost でないホスト・https）で付くこと（net48 のモジュールが渡す `IsSecureConnection`・`Request.Url.Host` の結線を含む）は、E2E では確かめていない**。**net48 は、前段で TLS を終端すると要求が http に見えて付かない**（`13_CONFIGURATION.md` の `HstsMaxAge`）
- **測っていないもの**：ブラウザが CSP を実際に当てたときの画面の振る舞い（`object-src`・`base-uri` を使う画面は無いことを grep で確かめた。**`script-src` は #576 で足し、`RT-576.2` がブラウザで測る**）。リダイレクト（302）の応答（同じ部品を通る）

##### Cookie に `Secure`・`HttpOnly`・`__Host-` を付け、認証 Cookie を `SameSite=Lax` にする（`RT-566.1`。#566）

| | 測ること |
|---|---|
| **`RT-566.2`** | **両版で、2FA（MobileApp）を有効にした使い捨ての利用者が、パスワードでサインインしてコードを送るまでに受けたすべての `Set-Cookie`（2FA の途中の Cookie・プッシュの 2FA の試みの Cookie を含む）が、`RT-566.1` と同じ属性と名前を持つこと**（`AccountFlowTests`。#560 の部品を使う） |
| **`RT-566.1`** | **両版で、サインインの画面・サインイン・自己テストの開始（`Saml2RedirectPostBinding`）で受けたすべての `Set-Cookie` が、`Secure` と `HttpOnly` を持ち、名前が `__Host-` で始まり、`Path=/` で `Domain` を持たないこと。認証 Cookie（`Identity.Application`・`ApplicationCookie`）が `SameSite=Lax` であること**（OWASP ASVS 5.0.0 3.3.1〜3.3.4・RFC 6265bis §4.1.3.2） |

- **以前は、接頭辞がどの Cookie にも無く、`Secure` は雛形で強制していなかった**（net10.0 は `CookieSecurePolicy` が空なら要求に合わせた。net48 は `<httpCookies>` が無く、セッション・偽造防止・`auth_time`・自己テストの値の Cookie に付かなかった）。**net48 の認証 Cookie には `SameSite` が無く、`auth_time` の Cookie には `HttpOnly` が無かった**
- **直し方は、人の判断で、`Secure` を強制する配備でだけ `__Host-` を付けた**（net10.0 は `CookieSecurePolicy` の空を強制にし、外すのは `sameasrequest` だけ。net48 は `Web.config` の `<httpCookies httpOnlyCookies="true" requireSSL="true">` と、`sessionState` の `cookieName="__Host-mas_session"`）。**名前は `Config.PrefixedCookieName` が付ける**（`CookieNamePrefix` の前に付く。`__Host-upstream_auth_time`）。**`__Host-` は `Path=/` でなければブラウザが捨てる**ので、net10.0 の枠組みの Cookie（認証・偽造防止・TempData）のパスを、アプリのパスから `/` にした。net48 の外部ログイン・2FA の Cookie は、部品の拡張メソッドでは名前と `Secure` を変えられないので、同じ形の `UseCookieAuthentication` に置き換えた
- **HttpClient は接頭辞の規則も `Secure` も見ない**ので、受けた `Set-Cookie` の属性を直に見る（`IdPClient.SetCookiesSeen`。値は控えない）
- **Open棟梁 の `SessionTimeOut` も測る**（#577）。部品は、Open棟梁 の設定 `FxCookieNamePrefix` が `__Host-` で始まるときだけ `Path=/`・`Secure` で書く（OpenTouryo#831）ので、雛形の `FxCookieNamePrefix` を `__Host-` にし、**`__Host-SessionTimeOut` を受けたことも名前で確かめる**（設定が外れて名前が戻ると、属性の確かめだけでは気付けない）。**#566 では、部品がアプリのパス（`/MultiPurposeAuthSite/`）で書いたので、名前とパスの確かめから外していた**。雛形は `FxSessionTimeOutCheck` を `off` にしており、サインインのときに値を空にして書くだけ
- **`RT-279.1` は、`test_state` の Cookie を名前の末尾で探すようにした**（`__Host-` が付くため。検証は変えていない）
- **直す前に落ちることを確かめた**：直す前の版で `RT-566.1` を回すと、両版とも `Secure` の無い Cookie で落ちた（net10.0 は偽造防止・セッション・`auth_time`・`op_session`・自己テストの値など 9 件、net48 はセッション・偽造防止・`auth_time`・自己テストの値の 7 件）
- **net48 のプッシュの 2FA の試みの Cookie は、要求のスキームで `Secure` を決めていた**（`IsSecureConnection`。明示すると `<httpCookies requireSSL>` の既定を上書きする）ので、前段で TLS を終端すると `Secure` の無い `__Host-` の Cookie になり、ブラウザに捨てられるところだった。**配備の強制（`Config.CookieSecureRequired`）でも付けるようにした**（両版。別モデルのレビューで見つかった。E2E は IIS Express が直に https で受けるので、直す前でも `RT-566.2` は通る）
- **測っていないもの**：ID 連携の途中の状態・SAML2 の預けた要求・再認証の印の Cookie（同じ `Config.PrefixedCookieName` で名前を決め、`Secure`・`HttpOnly` はもとから付けている。ID 連携の状態の Cookie の名前と `SameSite` は、`RT-449.1` の観測に `__Host-id_federation_state=None` と出る）。net10.0 の TempData の Cookie（通しの流れでは書かれなかった）。外部ログイン（Google など。雛形は無効）の部品が書く途中の Cookie（相関・nonce。**`__Host-` は付かない**ので、脅威の一覧の 3.3.1・3.3.3 は一部）。平文の http の配備（強制を外したとき、名前に `__Host-` が付かないこと。`sameasrequest`・`requireSSL="false"` の分岐）。`CookieNamePrefix` と `__Host-` の並び（`__Host-upstream_…`）は、ID 連携の上流・下流のコンテナの観測（`RT-457.1` など）に出る

##### プッシュの 2FA の承認は、通知を出したサインインの試みだけが受け取る（`RT-560.1`。#560）

| | 測ること |
|---|---|
| **`RT-560.1`** | **同じ利用者の 2 つのブラウザ（A・B）が、パスワードを通って MobileApp でコードを送る。端末の役が A の通知を `/2fa_result` で承認すると、B は A より先に問い合わせても `approved` が false で、サインインしていない。A は `approved` が true になり、サインインを終える。** B の通知を、試みの値（`attempt`）を送り返さずに承認すると 400 で、B はその後も受け取れない。通知ごとに試みの値が付き、2 つの通知で違う（OWASP ASVS 5.0.0 6.6.2） |

- **以前は、承認を利用者の Id で保管した**ので、同じ利用者の 2FA の途中にある、どのブラウザでも受け取れた（パスワードを知る者が、正規の利用者と同時に試みると、利用者が承認した通知で、先に問い合わせたほうがサインインした）。**2FA のコードでは試みを見分けられない**（時刻で決まる形なので、同じ窓の中の 2 つの試みに同じコードが出る。`RT-560.1` は 2 つのコードが同じかを観測する）
- **直し方は、人の判断で、プッシュの data に試みの値（`attempt`。`RandomToken`）を足し、認証デバイスのアプリ（`authentication_device`）が `/2fa_result` へ送り返す形にした**。同じ値を、待っているブラウザの Cookie（`mpas_2fa_push_attempt`。`HttpOnly`・`SameSite=Strict`・5 分）に控え、`TwoFactorPushStatus` は、Cookie の試みの値と、2FA の途中の利用者の両方が合う承認だけを受け取る（`TwoFactorPushProvider`）。**`/2fa_result` は、作っていない試み・ほかの利用者の試み・期限切れの承認を記録しない**（コードの不備と同じ 400）。端末のコードを手で入れて済ませる道は、今までどおり
- **net48 版の SendCode は、MobileApp のときだけ `SignInManager.SendTwoFactorCodeAsync`（プロバイダの `NotifyAsync`）を通さずに送る**（`NotifyAsync` はブラウザに触れず、試みの値を Cookie に控えられないため）
- **直す前に落ちることを確かめた**：両版の製品のコード（`TwoFactorPushProvider`・両版の `AccountController.TwoFactor.cs`・`OAuth2EndpointController.Push.cs`・`MobileAppTokenProvider`）を直す前の版に戻すと、`RT-560.1` は両版とも、B が A の通知の承認を受け取って（`approved` が true）落ちた
- **同じブラウザで送り直すと、前の試みを捨てる**（Cookie は後の試みの値になり、前の通知の承認は受け取る者が居ないので、`/2fa_result` で断る。別モデルのレビューの指摘）。**捨てるのは、そのブラウザの Cookie の値の試みだけ**（利用者の Id で一括に捨てると、パスワードを知る者が、正規の利用者の試みを捨てさせられる）
- **単体テスト `TwoFactorPushProviderTests`** で、ほかの利用者の試み・作っていない試みの承認を記録しないこと、1 回だけ受け取れること、まだ承認されていない試みは問い合わせても消えないこと、捨てた試みの承認を記録しないことを測る（別モデルのレビューの指摘）
- **測っていないもの**：認証デバイスのアプリ（Flutter）の変更は、ビルドも実機での確かめもしていない（テストが端末の役をする）。試みの期限切れ（5 分。時刻を差し替える口を持たない）。同じブラウザの送り直しと、サインインの後に Cookie を消すことは、E2E では測っていない（送り直しは単体テストだけ）。試みの値を送り返さない古いアプリは、プッシュの承認では済ませられない（手入力では済ませられる。`RT-560.1` の (6)）
- **扱っていないもの**：番号を合わせる方式（利用者が攻撃者の試みの通知をうっかり承認する、プッシュ疲れへの手当て。6.6.2 とは別）

##### 秘密を持たないクライアントは、記録した同意で同意の画面を飛ばさない（`RT-555.1`。#555）

| | 測ること |
|---|---|
| **`RT-555.1`** | **秘密を持たないクライアント（`AuthenticationDevice_Web`）で同意した後、同じ scope の認可要求を送ると、同意の画面を出し、認可コードを返さない。`prompt=none` には `consent_required` を返す。** 対照として、秘密を持つクライアント（`TestClient`）は、同意した後の `prompt=none` に認可コードを返す（ASVS 5.0.0 10.7.1・RFC 6749 §10.2・OIDC Core 1.0 §3.1.2.6） |

- **以前は、秘密を持たないクライアントでも、記録した同意で同意の画面を飛ばし、`prompt=none` に認可コードを返していた**（ほかのアプリが `redirect_uri` を横取りして始めた認可にも、利用者の関与なしに応じた。PKCE は攻撃者が作るので防げない）
- **秘密を持たないかは、#506 の判定（`CmnEndpoints.IsClientWithoutCredentials`）で決める**：方法が空か `none` で、`client_secret`・鍵・`jwks_uri` のどれも持たない登録。**秘密を持ったまま PKCE だけで引き換える登録（雛形の `Native_Application`）は、秘密を持つ側として扱う**
- **登録に `auth` を明記したクライアントは、人の判断で、今までどおり同意の画面を飛ばす**（管理者が「同意の要らない自前のアプリ」と決めて登録したもの。#294）
- **直す前に落ちることを確かめた**：両版のコントローラを直す前の版に戻すと、`RT-555.1` は両版とも、2 回目の要求が同意の画面を出さずに認可コードを返して落ちた
- **測っていないもの**：`auth` を明記した秘密を持たないクライアント（同梱の登録に無く、動的登録では `auth` を取れない。今までどおり飛ばすことは、`isAuth` を先に見るコードの読みだけに依る）、Implicit・Hybrid の要求・PAR・`/ros` の経路・`prompt=consent` との組（どれも同じ `hasConsent` の 1 か所を通る）、動的登録の秘密を持たないクライアント（`HasClient` が動的登録も引くので、同じ判定に当たる）

##### サインインしていない利用者の誤った要求は、`redirect_uri` へエラーを返す前に認証する（`RT-547.1`。#547）

| | 測ること |
|---|---|
| **`RT-547.1`** | **サインインしていないクライアントで、`redirect_uri` を照合した後に断る誤った要求（`max_age=abc`）を送ると、`redirect_uri` へエラーを返さず、サインインの画面へ送る。サインインの画面からサインインすると（`ReturnUrl` で同じ認可要求へ戻る）、`redirect_uri` へ `invalid_request` と `state` を返す。** サインインしていない別のクライアントの `prompt=none` の誤った要求は、すぐに `redirect_uri` へエラーを返す（RFC 9700 §4.11.2・RFC 6749 §4.1.2.1） |

- **以前は、サインインしているかを見ずに、`redirect_uri` へエラーを返していた**（攻撃者が登録した正しい `redirect_uri` と、わざと誤った要求で、利用者を攻撃者のサイトへ自動で送らせられた）。**人の判断で、エラー画面にするのではなく、先にサインインさせる形にした**（RP へのエラーは保つ）。変えたのは、両版の `OAuth2Authorize` の最後のエラーの返し方の 1 か所だけ（`redirect_uri` を照合できたときだけ当たる。照合できないエラーは、今までどおりエラー画面）
- **直す前に落ちることを確かめた**：両版のコントローラを直す前の版に戻すと、`RT-547.1` は両版とも、`redirect_uri` へ `invalid_request` を返して落ちた
- **測っていないもの**：`max_age` の形のほかの、`redirect_uri` を照合した後に断る確かめ（fapi1 の署名した Request Object の必須・PAR の必須・PKCE の必須など）と、PAR に預けた誤った要求（`request_uri`）でサインインから戻った後に `redirect_uri` へエラーを返すこと。どれも同じ最後の返し方を通る（預けた `request_uri` は、エラーを返すまで消えない。`RT-413.1` はサインインの前に同じ `request_uri` を使い回せることを測る）

##### ループバックの IP の `redirect_uri` を、ポートを問わずに受ける（`RT-545.1`。#545）

| | 測ること |
|---|---|
| **`RT-545.1`** | **normal の登録（TestClient_54。登録は `http://127.0.0.1:12347/cb`・`http://[::1]:12349/cb`・`http://localhost:12348/cb`）で、`127.0.0.1` のポート違い・ポート無しと `[::1]` のポート違いの `redirect_uri` に、要求のポートで認可コードを返す。** 引き換えは、要求で使った値では通り、登録の値（ポート違い）では 400 になる。**`localhost` のポート違いと、`127.0.0.1` のパス違いは、エラー画面で断る**（RFC 8252 §7.3・RFC 9700 §2.1） |

- **完全一致の唯一の例外**：`http://127.0.0.1`・`http://[::1]` で始まる登録と要求は、ポート（`:数字`。無くてもよい）を除いた残りを、正規化せずに 1 文字ずつ比べる（`CmnEndpoints.LoopbackIpUriWithoutPort`）。**`localhost` は、RFC 8252 §8.3 が NOT RECOMMENDED なので、人の判断で例外にしなかった**（完全一致なら、今までどおり受ける）。https・大文字の綴り・利用者情報（`@`）を含む URI も当てない。ループバックに見せかけた URI（`http://127.0.0.1.evil.example/`・`http://127.0.0.1@evil.example/`）とポートの字句は、単体テスト `LoopbackRedirectUriTests` で測る
- **トークン エンドポイントは変えていない**（認可要求で使った値と完全一致で比べるので、要求のポートのまま照合される）。PAR・`/ros` に預けた要求も、`/authorize` で同じ照合を通る
- **直す前に落ちることを確かめた**：照合を直す前の版に戻すと、`RT-545.1` は両版とも、ポート違いの要求がエラー画面になって落ちた
- **測っていないもの**：fapi2 の登録（PAR が必須）・PAR・`/ros` に預けた要求のポート違い、Hybrid、登録にポートが無く要求にポートがある向き（変換は単体テストで測る）、`redirect_uri` を省いた要求（登録が 1 件なら登録の値を使う。従来どおり）。どれも同じ照合（`MatchRedirectUri`）を通る
- **ポートは字句（1〜5 桁の数字）だけを見る**ので、`:0`・`:99999` も受ける（RFC 8252 §7.3 は「any port」。返し先は要求したクライアントの手元のループバックなので、害は無いと見て絞らなかった。別のモデルのレビューの指摘）

##### ループバックでない http の `redirect_uri` を、すべての登録で断る（`RT-546.1`。#546）

| | 測ること |
|---|---|
| **`RT-546.1`** | **normal の登録（TestClient_54）でも、認可コード（`code`）・Hybrid（`code id_token`）の要求は、ループバックでない http の `redirect_uri` に応答せず、エラー画面にする**（断った理由がスキームであることも見る）。**redirect_uri を確かめる前に断る要求（知らない値を含む `response_type`（`code unknown_type`））でも、エラーの返し先を決め直す経路（`ResolveErrorRedirectUri`）で、ループバックでない http へエラーを返さない。** **ループバックの http の認可コードには、認可コードを返す**（RFC 9700 §2.6） |

- **#478 では、fapi1・fapi2 と Implicit だけを断っていた**（当時の原典の OIDC Core 1.0 §3.1.2.1・§3.3.2.1 は https を SHOULD とするだけ）。**RFC 9700 §2.6 は登録種別・経路によらず禁じる（MUST NOT）ので、すべての登録に広げた。** 以前の振る舞いに戻す設定は、人の判断で作らなかった
- **`RT-478.3` は、normal の Hybrid・認可コードがループバックでない http に応答する（断らない）ことを確かめていた。** その 2 つは `RT-546.1` で逆の向きに測り、`RT-478.3` には Implicit の 2 つ（断る・ループバックは断らない）だけを残した
- **直す前に落ちることを確かめた**：判定を直す前の版に戻すと、`RT-546.1` は両版とも、エラー画面ではなく同意の画面になって落ちた
- **同梱の E2E・自己テスト・ID 連携のコンテナ・適合性テストの設定は、ループバックでない http の `redirect_uri` を使っていない**（使うのは、http を測るために登録した TestClient_52・_54 だけ）。**ただし net48 版の設定の雛形（`_app.config`）の `Native_Application` が `http://opentouryo.com/` だった**ので、net10.0 版の雛形と同じ `myapp:/oauthredirect` にした（別のモデルのレビューで見つかった。雛形から作った手元の `app.config` は変わらない）。**測っていないもの**：fapi_ciba・device の登録が認可エンドポイントへ来た場合（同じ判定を通る）

##### サインインの画面に、第三者のオリジンのスクリプト・スタイルを置かない（`RT-548.*`。#548）

| | 測ること |
|---|---|
| **`RT-548.1`** | **サインインの画面（両版。未サインイン）と WebAuthn の登録の画面（net10.0 版。サインイン済み）の `script` の `src`・`link` の `href` に、ほかのオリジンを指すものが無い**（RFC 9700 §4.2.4） |
| **`RT-548.2`**（ブラウザ。net10.0 版） | **仮想の認証器（Chrome DevTools Protocol の `WebAuthn.addVirtualAuthenticator`）で、使い捨ての利用者に WebAuthn の資格情報を登録し、Cookie を消してから WebAuthn でサインインする。** キーに触れるまでの待ち（`Registering...`・`Logging In...`）と登録の成功（`Registration Successful!`）が画面の中（`#webauthn-progress`）に出ること、第三者のオリジンへ要求しないこと、画面のスクリプトで例外が起きないことを見る |

- **以前は、両版のサインインの画面と net10.0 版の WebAuthn の登録の画面が、第三者の CDN から SweetAlert（版を固定しない）・popper.js・SweetAlert 6.10.1 の CSS を、SRI なしで読んでいた。** 人の判断で、サイトに置くのでも SRI を付けるのでもなく、**依存を外した**（net48 版は WebAuthn の導線が無く（#137）、どれも使っていなかった。popper.js はどこでも使っていなかった）。net10.0 版の `ffWebauthn.js` の 3 つのダイアログは、画面の中の表示（`showProgress`・`hideProgress`。文言は `textContent`）にした。以前のダイアログの「キャンセル」は WebAuthn の呼び出しを止めていなかったので、置き換えでは出さない
- **WebAuthn の E2E（`RT-137.*` など）は HttpClient で直に送るので、`ffWebauthn.js` を通らない。** `RT-548.2` は、ブラウザで `ffWebauthn.js` を通す、はじめての E2E である。表示は一瞬で消えることがあるので、画面の変化を `sessionStorage` に書き残すスクリプトを、各画面の読み込みの前に入れて読む。仮想の認証器を使えないブラウザでは Skip する
- **直す前に落ちることを確かめた**：画面 3 つと `ffWebauthn.js` を直す前の版に戻すと、`RT-548.1` は両版とも 3 つの CDN の資源で、`RT-548.2` は画面の中の表示が出ないことで落ちた
- **`Referrer-Policy` は #565 で付けた**（`RT-565.1`。脅威の一覧の `THR-RFC9700-4.2-1` は測る）
- **`RT-548.1` が見るのは `script` の `src` と `link` の `href` だけ**（`img`・`iframe`・CSS の `@import`・スクリプトが後から作る要素は見ない）。**画面を読み込んだときのほかのオリジンへの要求は、`RT-548.2` が WebAuthn の流れの中でだけ見る。** **未サインインで認可の要求から来たサインインの画面は、クライアントのロゴ（`logo_uri`）を、クライアントのサイトから `img` で読む**（#427。測っていない。`RT-548.1` は認可の要求を付けずに開く）

##### Open棟梁 の部品（OpenTouryo#833）への追随：ID 連携の上流の口が https でなければ、500 にせず断る・`crit` の在る JWS・RSA-SHA1 の SAML2 の署名を断る（`RT-577.*`。#577）

| | 測ること |
|---|---|
| **`RT-577.1`** | **両版で、管理画面で Token の口だけをループバックでない http（`http://upstream-rt577.invalid/token`）にした OIDC の上流の行を足し、その上流で ID 連携すると、上流は認可コードを返すが、下流の戻りはエラーの画面（HTTP 200）で、サインインしない**（`IdFederationHttpsTests`） |
| **`RT-577.2`** | **両版で、ヘッダの `crit` に理解しない拡張（`urn:mpas:e2e:unknown`）を挙げた `client_assertion`（署名は正しい）で `/revoke` を呼ぶと `401 invalid_client`、`crit` の無い同じ形の JWT は通る**（RFC 7515 §4.1.11。判定は Open棟梁 の部品の JWS の検証。OpenTouryo#813。`JwsCritHeaderTests`） |
| **`RT-577.3`** | **両版で、ID 連携の ACS（SP の役）は、上流（MPAS・Keycloak）の鍵で正しく署名していても、署名の方式が RSA-SHA1（ダイジェストが SHA-1）の応答ではサインインしない。RSA-SHA256 で署名し直した対照はサインインする**（Open棟梁 の部品の許可リスト。OpenTouryo#822。`SpRoleResponseTests`） |

- **Open棟梁 の部品（OpenTouryo#806）は、https（かループバックの http）でない口へは資格情報を送らず、`ArgumentException` で断る。以前は、下流がその例外を受けず、戻りが 500 になった**（net48 は例外の画面への 302）
- **行に上流の `issuer` を入れる**（無いと、Token の要求より前の、認可応答の `iss` の照合（#549）で断られ、この分岐に届かない。**はじめの版はそうなっており、直す前の版でも通った**。入れた後は、直す前の版で net10.0 が 500、net48 が 302 で落ちた）
- **`container/E2E` の下流は、上流（コンテナの中）へ http で送るので、`OAuth2AndOidcRequireHttps=false` にしてある**（人の判断）。入れないと、`CN-5.1`・`5.2`・`5.4`・`5.6` が落ちる
- **測っていないもの**：UserInfo の口が http のとき（Token の口と同じ形で受ける）。鍵（`jwks_uri`・discovery）・SAML2 のメタデータの取得元が http のとき。`crit` を、`client_assertion` のほかの JWS（Request Object・CIBA の要求・JWT Bearer の `assertion`・DPoP の証明）で送ったとき（同じ部品の検証を通る）
- **Open棟梁 の部品の変化のうち、測っていないもの**（テストから値を替えられないため）：
  - **SAML2 の 2048 ビット未満の RSA の鍵を断る**（OpenTouryo#828）— SP の役が使う鍵は構成の上流の証明書（2048 ビット）で、IdP の役で短い鍵の SP を登録し、その鍵で要求に署名する部品がテストに無い
  - **`IdToken.Verify` が、信頼しない相手の並んだ `aud` を断る**（OpenTouryo#804）— 上流（MPAS・Keycloak）は `aud` に下流だけを入れ、テストから足せない
  - **discovery の URL を、期待する Issuer から作った形でなければ使わない**（OpenTouryo#812）、**SAML2 のメタデータの `validUntil`・`cacheDuration`**（OpenTouryo#802）— 上流が正しい形で出すので、外れた形を出す上流がテストに無い（期限の内の上流のメタデータで、`CN-5.3`・`5.5` が通ることは確かめた）
- **`RT-577.2`・`RT-577.3` は、直す前の部品では回していない**（Open棟梁 の部品は git に無く、前の版が手元に無い）。対照（`crit` の無い JWT が通る・RSA-SHA256 で署名し直した応答でサインインする）で、署名・クレームの誤りで断られているのではないことを確かめる
- **Open棟梁 の `SessionTimeOut`**（OpenTouryo#831）は、雛形の `FxCookieNamePrefix` を `__Host-` にして、`RT-566.1` で測るようにした（`RT-566.1` の節。`container/E2E` は `__Host-upstream_` などで分け、`CN-4.1` で除くのもやめた）

##### Open棟梁 の部品（OpenTouryo#827）への追随：bearer でない確認・評価できない条件の理由と、短い鍵（`RT-573.*`。#573）

| | 測ること |
|---|---|
| **`RT-573.1`** | **自己テストの ACS（SP の役）は、照合する `SubjectConfirmation` を holder-of-key にした応答・`Conditions` に評価できない条件（`saml:Condition`）を足した応答を断り、それぞれの理由を出す**（「署名が不正」ではない。SAML Profiles §4.1.4.3・SAML Core 2.5.1.1。OpenTouryo#798 の `NotBearer`・`ConditionIndeterminate`）。IdP の鍵で署名し直した Redirect の応答（`RT-450` の足場）で測る |
| **`RT-485.2` の (10)・(11)**（#573 で足した） | **ID 連携の ACS は、同じ 2 つの応答（上流の鍵で署名し直したもの）でサインインしない**（上流は MPAS・Keycloak） |
| **`RT-573.2`** | **テストの中で作った 1024 ビットの RSA の鍵の証明書の本文で `software_statement` の発行者を足すと、その鍵で署名した statement では登録できない**（400 `unapproved_software_statement`）。**2048 ビットの鍵なら登録できる**（201）。RFC 7518 §3.3。OpenTouryo#816・#554 |
| **単体 `IdFederationKeyTests`** | **ID 連携の上流の id_token の検証鍵は、2048 ビット以上の RSA の鍵だけを使い、短い鍵・RSA でない鍵・読めない証明書は、例外にせず `null`**（`IdFederationJwks.KeyFromJwk`・`KeyFromCertificate`。部品が短い鍵の証明書を `ArgumentException` で断ることも測る） |

- **部品の判定は Open棟梁 に在る**（OpenTouryo#798：SP の役の検証、OpenTouryo#816：鍵の長さ）。**MPAS が受け持つのは、理由の表示（`CmnSaml2Response.ReasonOf`）と、部品の例外の受け方**
- **以前は、理由の表示に場合が無く、`default`（「署名が不正」）に落ちた。ID 連携の上流の証明書は、コントローラが直に `new JWS_RS256_X509` を呼び、短い鍵・読めない証明書で例外を上げていた**
- **#554（上流の ID トークンと `software_statement` の発行者の鍵の長さ）は、判定を部品に任せる形で閉じた**（MPAS の側で `HasAcceptableKeyLength` を見る形にはしていない。判定を 2 か所に置かない）
- **E2E の上流（コンテナの MPAS・Keycloak）は 2048 ビットの鍵で署名する**ので、短い鍵の上流は単体テストで測る。**単体テストが測るのは、鍵を作る所（`null` を返す所）まで**で、両版のコントローラが `null` で断る配線（#358 の既存の分岐）は、短い鍵の上流では通していない
- **上流の JWK Set の鍵が使えない（短い）ときは、設定の証明書（`cer_file_path`）が在ればそれに倒す**（無ければ断る）。倒したことは、理由のログで分かる
- **MPAS 自身の署名の鍵（`SigningKeys`・設定の pfx・cer）は対象外**：同梱の鍵は 2048 ビット（OpenTouryo#827 の影響の分析で確かめた）。短い鍵を設定すると、トークンを出す口が部品の例外で断る（配備の設定の誤りで、外から来る値ではない）
- **直す前に落ちることを確かめた**：`ReasonOf` の 2 つの場合を外すと、`RT-573.1` が両版とも「署名が不正」の理由で落ちた。`RT-573.2` は、前の部品で落ちることを確かめていない（判定は部品に在る）
- **#803（`nbf`）・#807・#813・#814・#818・#820、#819（`DecryptionAlg`・`MatchJwkAlg`）は、MPAS の使い方では手を入れる所が無かった**（部品の更新の前後で、両版の通しの数が同じだった）。`MatchJwkAlg` を `true` にするのは、#571 を直した後（#571 で、両版の起動で `true` にした）

##### Open棟梁 の部品（OpenTouryo#795）への追随：`Destination` の照合・メタデータの有効期間・2 段目の状態コード（`RT-539.*`。#539）

| | 測ること |
|---|---|
| **`RT-539.1`** | **自己テストの ACS（SP の役）は、署名した応答の `Destination` が自分の ACS URL と違う・無い応答を断り、理由に `Destination` と受けた値を出す**（「署名が不正」ではない。SAML Bindings §3.4.5.2・§3.5.5.2。OpenTouryo#792）。IdP の鍵で署名し直した Redirect の応答（`RT-450` の足場）で測る |
| **`RT-539.2`** | **IdP の役は、画面を出さずに認証できない要求（サインイン済みで `ForceAuthn`・`IsPassive` の両方）に、Responder と 2 段目の `NoPassive` を返し、自己テストの ACS は、理由に「Responder / NoPassive」と出す**（SAML Core 3.2.2.2。OpenTouryo#794）。**同じ要求の ACS URL が登録と違えば、Requester で 2 段目を書かない。`IsPassive` だけなら Success で 2 段目を書かない**（別モデルのレビューで足した） |
| **`RT-485.2` の (8)・(9)**（#539 で検証に上げた） | **ID 連携の ACS は、`Destination` の違う・無い応答（上流の鍵で署名し直したもの）でサインインしない**（上流は MPAS・Keycloak） |
| **`RT-484.5`**（#539 で検証に上げた） | **IdP の役のメタデータの根の要素は、`validUntil` か `cacheDuration` を持つ**（SAML Metadata §2.3.2。OpenTouryo#793 で部品が `cacheDuration="PT1H"` を入れる。値は観測） |
| **2 段目の状態コード**（`RT-535.5`・`RT-536.*`・`RT-537.1`・`RT-538.1`） | **`IsPassive` で断るときは `NoPassive`（#536）、要求の `Subject` が一致しないときは `UnknownPrincipal`（SAML Core 3.4.1.4。#537）、受けられない `NameIDPolicy` は `InvalidNameIDPolicy`（3.4.1.1。#538）** |

- **以前は、どれも部品が持たなかった**：署名した応答の `Destination` を照らさず（`RT-485.2` の (8) は観測）、メタデータに有効期間が無く（`RT-484.5` は観測）、状態コードは 1 段しか書けなかった（#536〜#538 は最上位だけを返していた）
- **ID 連携の上流（MPAS・Keycloak）の正しい応答は、新しい `Destination` の照合を通る**（`RT-470.*`・`RT-485.*` の通しで確かめた）
- **2 段目は、`CmnEndpoints.CreateSamlResponse` の中で状態コードを替えたときに決め直す**（ACS URL の不一致・NameID に埋め込めない文字では書かない）。**Success には書かない**
- **直す前に落ちることを確かめた**（net10.0 版）：ACS URL の不一致で 2 段目を決め直さないと `RT-539.2` の (3) が落ち、理由の `DestinationMismatch` の場合を外すと `RT-539.1` が「署名が不正」の理由で落ち、IdP の役で 2 段目を渡さないと `RT-535.5`・`RT-536.1`〜`.3`・`RT-537.1`・`RT-538.1`・`RT-539.2` が、SP の役の理由に 2 段目を添えないと `RT-539.2` が落ちた
- **部品の消えた版（OpenTouryo#788）・`[Obsolete]` の版（OpenTouryo#785）への追随は、振る舞いを変えない**（使われていない CIBA のラッパーを消し、`CreatePostRequest2` に移った）

##### SAML2 の IdP の役は、受けられない `NameIDPolicy` の形式に、エラーの応答で Assertion を入れない（`RT-538.1`。#538）

| | 測ること |
|---|---|
| **`RT-538.1`** | **受けられない形式（知らない形式・`encrypted`・`transient`）は、Requester のエラーの応答で、Assertion を入れない**（`InResponseTo` は要求の ID）。**受ける形式（`unspecified`・`emailAddress`・`persistent`）は、その形式の NameID で Success**（SAML Core 3.4.1.1・3.2.2.2） |

- **以前は `unspecified` に倒して Success を返していた**（`encrypted` は平文の NameID で、**`transient` は OIDC と同じ変わらない識別子を、transient の形式として**）。`RT-484.5` で観測していたものを、検証に上げた（`transient` は #538 で見つけて足した）
- **`encrypted` は `EncryptedID` を入れなければならない**（同じ節の MUST）が、作れないので断る。**`transient` は使い捨ての識別子を作れない**ので断る
- **状態コードは Requester、2 段目は `InvalidNameIDPolicy`**（#538 では Open棟梁 の部品が書けず Requester だけだった。OpenTouryo#794 の後、#539 で足した）
- **`NameIDPolicy` や `Format` の無い要求は、今までどおり**（`RT-510.1`。名指しが在れば、その形式。`RT-537.1`）
- **直す前に落ちることを確かめた**：判定を一時的に外すと、net10.0 版の `RT-538.1` が落ちた（知らない形式に Success）

##### SAML2 の IdP の役は、`IsPassive="true"` の要求に、画面を出さずに認証できなければ、サインインの画面へ送らずにエラーの応答を返す（`RT-536.*`。#536）

| | 測ること |
|---|---|
| **`RT-536.1`** | **未サインインで来た `IsPassive="true"` の Redirect の要求は、サインインの画面へ送らず、SP へ Responder の応答を返す**（Assertion なし・`InResponseTo` は要求の ID）。対照（`IsPassive` でない要求）は、今までどおりサインインの画面へ（SAML Core 3.4.1・3.4.1.4・3.2.2.2） |
| **`RT-536.2`** | **POST の `IsPassive="true"` の要求は、POST の口では断らずに続きの口へ送り、続きの口で未サインインなら Responder の応答を返す。** 預けた要求は 1 回だけ使う（#448・#456）。**サインイン済みのブラウザ（POST の応答が書いた Cookie をすべて写す。`IdPClient.CopyCookiesFrom`）なら、続きの口で Success** |
| **`RT-536.3`** | **サインイン済みなら、`IsPassive="true"` の要求に Success を返す。** 未サインインで `ForceAuthn` も付いた要求は、Responder で断り、再認証の印（`re_auth_at`。#535）を残さない |
| **`RT-535.5`**（#536 で検証に上げた） | **サインイン済みでも、`ForceAuthn` と `IsPassive` の両方が付いた要求は、サインアウトさせずに Responder で断る**（直に認証し直すには画面が要る。#536 で決めた。#535 では Success を観測していた） |

- **以前は `IsPassive` を読んでおらず、未サインインの要求をサインインの画面へ送っていた**（`RT-484.5` で観測していたものを、検証に上げた）
- **状態コードは Responder、2 段目は `NoPassive`**：**#536 では、Open棟梁 の部品（`SAML2Client.CreatePostResponse`）が 1 段の状態コードしか書けず、応答は部品の中で署名される**ので、Responder だけを返していた（OpenTouryo#794 の後、#539 で足した）。2 段目は任意（3.2.2.2）
- **SP のサイトからの POST には認証 Cookie が付かない**（#456）ので、POST の口では未サインインと決めない。**続きの口への 302 は画面を出さない**ので、IsPassive に反しない
- **直す前に落ちることを確かめた**：コントローラを #535 の版に戻すと、net10.0 版の `RT-536.1`〜`.3`・`RT-535.5` が落ちた

##### SAML2 の IdP の役は、`ForceAuthn="true"` の要求に、サインイン済みでも再認証を求め、再認証の後に応答する（`RT-535.*`。#535）

| | 測ること |
|---|---|
| **`RT-535.1`** | **Redirect の `ForceAuthn="true"` の要求は、サインイン済みでも応答を返さず、同じ口へ戻し（サインアウトされる）、戻った先はサインインの画面。サインインし直すと、同じ要求に Success を返す**（印が効き、繰り返さない）。**別の `ForceAuthn` の要求も、応答を返した要求の送り直しも、また再認証を求める**（印は要求ごと・一度きり）。対照（`ForceAuthn` の無い要求）は Success（SAML Core 3.4.1・SAML Profiles §4.1.3.4） |
| **`RT-535.2`** | **POST の `ForceAuthn="true"` の要求は、サインイン済みでも応答を返さず、続きの口（`saml2_resume`。#448）へ送り、続きの口はサインインの画面へ送る。サインインし直すと、続きの口が、預けた要求に Success を返す** |
| **`RT-535.3`** | **未サインインで来た `ForceAuthn="true"` の要求は、サインインの画面へ送り、1 回のサインインで Success を返す**（もう一度サインアウトさせない） |
| **`RT-535.4`** | **SP のサイトからの POST（認証 Cookie が付かない）の `ForceAuthn="true"` の要求でも、サインイン済みの利用者の続きの口は、応答を返さずに再認証を求める。サインインし直すと Success**（#456） |
| **`RT-535.5`** | **`ForceAuthn` と `IsPassive` の両方が `true` の要求は、サインイン済みの利用者をサインアウトさせず、SP へ Responder の応答を返す**（両方が true なら、画面を出して認証し直してはならない。SAML Core 3.4.1。**#536 で、観測から検証に上げた**。下の節） |
| **単体テスト `ForceAuthnTests`** | **`CmnEndpoints.IsForceAuthn`・`IsPassive`**：xs:boolean の `true`・`1`（前後の空白は落とす）だけを真にし、`True`・`false`・`0`・属性なし・読めていない要求は偽（E2E は `"true"` と属性なしだけを送る） |

- **以前は `ForceAuthn` を読んでおらず、今のセッションのまま Assertion を返していた**（`RT-484.5` で観測していたものを、検証に上げた）
- **OIDC の `prompt=login` と同じ手順**（#535 で決めた）：この要求の印を残し、**OP のセッションを終わらせ**（ほかの RP へログアウトを知らせる）、サインアウトして、同じ要求へ戻す。**印の Cookie と包み方も同じ**（`AuthTimeCookie`）で、指紋の元だけが SAML の要求（`SAMLRequest` と `RelayState`）
- **印を残すのは、利用者がサインアウトしていると分かっているときだけ**（こちらでサインアウトさせたか、未サインインのトップレベルの GET）。**SP のサイトからの POST には認証 Cookie が付かない**（#456）ので、サインイン済みかが分からず、**そこでは印を残さずに預け、続きの口で決める**（残すと、サインイン済みの利用者が、再認証なしに通る）。**HttpClient の E2E は `SameSite` を見ない**ので、`RT-535.2` は Cookie が付く POST を測り、**`RT-535.4` は、Cookie の無いブラウザで POST を送り、その応答が書いた Cookie をすべてサインイン済みのブラウザに写して**、認証 Cookie の付かない POST をまねる（`IdPClient.CopyCookiesFrom`。**1 つだけ写すと、POST で残した印を測れない**）
- **直す前に落ちることを確かめた**：`ForceAuthn` を読むところを一時的に外すと、net10.0 版の `RT-535.1`・`.2` が落ちた。**認証 Cookie の付かない POST で印を残す作りにすると、`RT-535.4` が落ちた**（再認証なしに Success）
- **`IsPassive` の要求の扱いは、下の節（`RT-536.*`。#536）**

##### SAML2 の IdP の役は、要求の `Subject` が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない（`RT-537.1`。#537）

| | 測ること |
|---|---|
| **`RT-537.1`** | **要求の `Subject` の `NameID` が今の利用者と強く一致しなければ（値と `Format`）、Requester のエラーの応答で、Assertion を入れない**（SAML Core 3.4.1.4・3.3.4、SAML Profiles §4.1.4.1）：別の利用者のメアド・別の persistent の値、メアドを unspecified として名指しした要求、修飾子（`SPNameQualifier`）付きの `NameID`・`EncryptedID`・transient・holder-of-key の `SubjectConfirmation`、今の利用者の名指しでも形の崩れたもの（`Subject` が 2 つ・`NameID` が 2 つ・子の要素を持つ `NameID`・前後に空白を足した `NameID`・中身を持つ bearer の `SubjectConfirmation`）。**識別子の無い `Subject`（bearer の `SubjectConfirmation` だけ）は、照らす利用者が無いので Success。** **今の利用者を同じ形式で名指しした要求（emailAddress・persistent・`Format` の無い unspecified、中身の無い bearer の `SubjectConfirmation` を添えたもの）は Success で、名指しの `NameID` を返す。** **`NameIDPolicy` で別の形式を求めたなら、同じ利用者を指せば、求めた形式で返す**（emailAddress で名指しして persistent を求める）。**`NameIDPolicy` が無ければ、名指しの形式で返す** |

- **以前は `Subject` を読まず、別の利用者を名指しした要求にも、今の利用者の Assertion を Success で返していた**（`RT-484.5` で観測していたものを、検証に上げた）
- **照らし方は、今の利用者から名指しの形式の `NameID` を作り、値で比べる**（受けた値から利用者を引く向きにはしない。emailAddress を引く `FindByEmail` は STS 専用モードで例外を投げる。#537 で決めた）
- **状態コードは Requester、2 段目は `UnknownPrincipal`**（`UnknownPrincipal` は 2 段目の値で、最上位に置けない。SAML Core 3.2.2.2・3.4.1.4。#537 では部品が 1 段しか出せず Requester だけだった。OpenTouryo#794 の後、#539 で足した）
- **直す前に落ちることを確かめた**：照らすところを一時的に外すと、net10.0 版で、別の利用者の名指しに Success を返した
- 未サインインの要求は、今までどおりサインインへ送り、サインインの後に照らす（ほかの利用者でサインインし直させる画面は持たない）

##### CIBA・Device のトークン要求は、`auth_req_id`・`device_code` を出したクライアントと照合する（`RT-387.*`。#387）

| | 測ること |
|---|---|
| **`RT-387.1`** | **CIBA**：別のクライアントは、承認の前も後も `invalid_grant`（CIBA Core 1.0 §11 の MUST）。**その後も、正規のクライアントは `authorization_pending`（`slow_down` でない）を受け、承認の後にトークンを受け取れる** |
| **`RT-387.2`** | **Device**：同じことを `device_code` で（RFC 8628 §3.5・RFC 6749 §5.2） |

- **照合は `CibaProvider.ReceiveTokenReq`・`DeviceAuthZProvider.ReceiveTokenReq` が、状態を見る前に行う。** 違えば `not_found` を返し、**記録（状態・ポーリングの時刻）に触れない**（呼び出し側が `invalid_grant` にする）
- **CIBA は、記録に `ClientID` 列を足した**（DDL。`13_CONFIGURATION.md`）。**Device は、記録の `TempData` の `client_id` と比べる**
- **正規のクライアントが `slow_down` を受けないこと**で、**別のクライアントの要求がポーリングの時刻を書き換えていない**ことを確かめる
- **以前は、承認済みの記録と認可コードを、照合の前に消していた**ので、別のクライアントが先に引くと、正規のクライアントが結果を受け取れなかった

###### 測っていないこと

| | なぜ |
|---|---|
| **列を足す前に作られた CIBA の要求（`ClientID` が空）** | 配備の切り替えのときだけの記録。E2E は DDL を流し直すので作れない。**照合できないので断る**（`IsIssuedTo` が空を一致としない） |
| **`TempData` が読めない Device の記録** | 自分で作る記録で、壊れた値を E2E から入れられない。**読めなければ断る** |
| **期限切れの `auth_req_id`・`device_code` を、別のクライアントが引く** | 寿命が切れるまで待つ必要があり、通しに入れられない。**照合は状態の判定より前**なので、別のクライアントには `invalid_grant` を返して記録に触れず、正規のクライアントは従来どおり `expired_token` を受ける |

##### クライアント認証の `client_assertion` の `aud` は issuer だけを受ける（`RT-398.*`。#398）

| | 測ること |
|---|---|
| **`RT-398.1`** | **`/token` の client_credentials は、トークン エンドポイントの URL を `invalid_client`（401）で断り、issuer なら通る**（RFC 10070 §4） |
| **`RT-398.2`** | **`/token` の CIBA のグラントは、issuer・トークン エンドポイントの URL を受ける**（知らない `auth_req_id` で測り、`invalid_grant`。CIBA の流れは以前のまま）。**CIBA の口・PAR の口の URL は `invalid_client`** |

- **RFC 10070**（2026 年 11 月。RFC 7523・RFC 9126 を更新）**の §4 は、クライアント認証の JWT の `aud` を issuer の唯一の値に限り、トークン エンドポイントの URL を禁じた。§5 は PAR の口の URL を外した**
- **CIBA の流れ（`/ciba_authz` と、`/token` の CIBA のグラント）だけは以前のまま**（RFC 10070 は CIBA を直接の対象にしていない。人と決めた。`/ciba_authz` は CIBA Core 1.0 §7.1 の MUST）
- **設定で以前の受け方に戻す分岐は作っていない**（人と決めた）
- **JWT Bearer グラントの `assertion`** は、トークン エンドポイントの URL も受けるまま（RFC 10070 §4 の 1。`JwtBearerAudiences`。`JwtBearerTests`）
- **E2E の `client_assertion` のヘルパーは、既定の `aud` を issuer にした**（`IdPClient.Issuer()`）。**同梱の自己テストのクライアント（`SelfTestClient.CreateClientAssertion`）も issuer にした**
- **直したのを外すと**（トークン エンドポイントの URL を受け直すと）、net10.0 版で `RT-398.1` が落ちることを確かめた
- **期待値が変わったテスト**：`RT-294.54`（トークン エンドポイントの URL を受ける → 断る）・`RT-371.2`（PAR の口の URL を受ける → 断る）

###### 測っていないこと

| | なぜ |
|---|---|
| **`/introspect`・Device の口・`/ros` のトークン エンドポイントの URL** | 判定は同じ `ClientAssertionAudiences`（口の URL を渡さない）。`/revoke`（`RT-294.54`）・`/token`（`RT-398.1`）・`/par`（`RT-371.2`）で測る |

##### `client_assertion` の `aud` に、受けた口（CIBA・PAR）の URL を受ける（`RT-371.*`。#371。PAR は #398 で issuer だけにした）

| | 測ること |
|---|---|
| **`RT-371.1`** | **`/ciba_authz` は、CIBA の口の URL を `aud` として受ける**（CIBA Core 1.0 §7.1 の MUST。`auth_req_id` が返る）。**PAR の口の URL は `invalid_client`** |
| **`RT-371.2`** | **`/par` は issuer だけを受ける**（RFC 10070 §5。201）。**PAR の口の URL・トークン エンドポイントの URL・CIBA の口の URL は `invalid_client`**（#398。#371 では PAR の口の URL を受けていた）。**`/revoke` は PAR の口の URL を受けない**（対照として、同じクライアントで issuer なら通る） |
| **`RT-371.3`** | **fapi2 の登録は、`/par` でも issuer だけ**（FAPI 2.0 Security Profile §5.3.2.1。PAR の口の URL は `invalid_client`） |

- **判定は `CmnEndpoints.ClientAssertionAudiences`**（Open棟梁 の `JwtAssertion.Verify` に渡す期待値と、`IsClientAssertionAudience` の判定を、ここで決める。#398 で `AssertionAudiences` から分けた）。**口の URL を渡すのは CIBA の口と CIBA のトークン要求だけ**（#398。以前は PAR の口も渡していた）
- **足すのはその口の URL だけ**。**クライアント認証の JWT の `jti` は使用済みとして記録していない**ので、すべての口で全部の URL を受けると、ある口に宛てたアサーションを別の口で使える
- **配列の `aud` は変えていない**（**RFC 10070 §4 が、issuer を唯一の値としない JWT を断ることを求める**。#397。`RT-294.54`。MPAS の判定（`IsAssertionAudience`）が文字列に限る。要素 2 つ以上の配列は、Open棟梁 の `JwtAssertion.Verify` も受けない（唯一の値に限る。OpenTouryo#654））
- **`RT-371.1` は利用者の端末を登録する**ので、CIBA のほかのテストと同じコレクション（`CibaTests.DeviceCollection`）に入れた

###### 測っていないこと

| | なぜ |
|---|---|
| **口の URL を、Discovery の広告から引くこと** | テストは `BaseUrl` ＋ 口のパスで作る（`RT-294.54` のトークン エンドポイントと同じ）。**サーバの側は、Discovery と同じ `OAuth2AuthorizationServerEndpointsRootURI` ＋ 設定の口のパスで作る** |
| **ES256 の PAR・RS256 の CIBA のアサーション** | alg の扱いは `aud` と別（`RT-129.1`・`RT-294.43`） |

##### `client_assertion_type` の無い `client_assertion` を受けない（`RT-368.*`。#368）

| | 測ること |
|---|---|
| **`RT-368.1`** | **型の無い `client_assertion` は、PAR でも `/revoke` でも `invalid_client`**（RFC 7521 §4.2 の REQUIRED）。**型を付ければ通る** |

- **判定は Open棟梁 の `OAuth2AndOIDCSpec.GetClientAssertion`**（両版の 6 つの口が使う）。**#368 では、MPAS の `CmnEndpoints.GetClientAssertion` で回避していた**（部品が、型が来ていなければそのまま返していた）。**部品が型を必須にした（OpenTouryo#688）ので、#412 で回避を外した**（振る舞いは同じ）
- **型が違えば断る**ことは `RT-238.3`、**従来の名前 `assertion` だけのクライアントを通す**ことは `RT-238.2` が測る

###### 測っていないこと

| | なぜ |
|---|---|
| **`/token`・Device AuthZ・CIBA・`/introspect` での型の無い `client_assertion`** | どの口も同じ `OAuth2AndOIDCSpec.GetClientAssertion` を通る（呼び出しの書き換えだけ）。PAR と `/revoke` で代表させた |
| **型の無い `client_assertion` と、正しい `client_secret` を併せて送る要求** | **アサーションを無いものとして扱うので、`client_secret` を持つ登録は秘密で認証される。** 複数の認証の方法を併せた要求を断るか（RFC 6749 §2.3）は、型の有無と別の、従来からの扱い |

##### FAPI 2.0 の登録では refresh_token を入れ替えず、秘密を持つクライアントの refresh_token は DPoP の鍵に縛らない（`RT-367.*`・`RT-311.11`。#367）

| | 測ること |
|---|---|
| **`RT-367.1`** | **fapi2 の登録は、更新で新しい refresh_token を返さず、同じ refresh_token で何度でも更新できる**（FAPI 2.0 Security Profile §5.3.2.1 の 9。RFC 6749 §6）。**2 回目は DPoP の鍵を作り直して更新する**（適合性テストと同じ形。private_key_jwt の refresh_token を鍵に縛らない。RFC 9449 §5） |
| **`RT-367.2`** | **fapi2 でない登録は、従来どおり入れ替え、前の refresh_token は `invalid_grant`**（#188） |
| **`RT-311.11`** | **秘密を持つクライアントの `refresh_token` は、DPoP の鍵に縛られない**（RFC 9449 §5。**期待値を変えた**） |

- **秘密を持つかどうかは、その要求でクライアントが何で認証したか**（`CmnEndpoints.IsConfidentialProof`。client_secret・private_key_jwt・mTLS）で決める。デバイスの経路は `DeviceAuthZClientAuthentication` が返す
- **`IsConfidentialProof` の真偽表は、単体テスト（`Tests/UnitTests/Sts/ConfidentialProofTests.cs`）で固定した**（公開クライアントを縛る側は、E2E では通らないため）
- **入れ替えない登録（fapi2）の refresh_token の有効期限は、最初に出した時点から数える**（入れ替えないので延びない）

###### 測っていないこと

| | なぜ |
|---|---|
| ~~**公開クライアントの `refresh_token` を DPoP の鍵に縛ること**~~ | **#506 で測れるようになった**（秘密を持たないクライアントが `client_id` だけで更新できる。`RT-506.2`） |
| **fapi2 の登録で、利用者が消された・パスワードを変えたときに、入れ替えない refresh_token を失効させること** | 入れ替える登録と同じ `CheckUserOfRefreshToken` で断り、続けて失効させる。利用者を消す操作を fapi2 のテストに足していない |
| **デバイスの経路で、秘密を持つクライアントの `refresh_token` を縛らないこと** | `DeviceAuthZClientAuthentication` の `confidential` を読むだけ。DPoP の証明を添えたデバイスの経路の組み合わせを足していない |

##### FAPI 2.0 の登録では、S256 の PKCE を必須にする（`RT-366.*`。#366）

| | 測ること |
|---|---|
| **`RT-366.1`** | **fapi2 の登録の PAR は、S256 だけを受け、plain・`code_challenge_method` の省略・PKCE 無しを `400` ＋ `invalid_request` で断る**（FAPI 2.0 Security Profile §5.3.2.2 の 5。**省略は plain の扱い**。RFC 7636 §4.3）。**S256 で預けた `request_uri` は、認可の口でも断られない**（Request Object の `code_challenge_method` を読む） |
| **`RT-366.2`** | **fapi2 でない登録は、従来どおり plain・PKCE 無しを受ける**（既定の `RequirePkceS256=false`） |
| **`RT-366.3`** | **PAR を使わない `/authorize`（クエリ）でも、fapi2 の登録の plain・省略・小文字の `s256`・PKCE 無しを `invalid_request` で RP へ返す**（RFC 6749 §4.1.2.1）。S256 なら code を出す |

- **判定は `CmnEndpoints.ValidateAuthZReqParam`**（PAR と `/authorize` で共通）。**`/token` の照合（`VerifyPkce`）は変えていない**
- **fapi2 の登録を使う既存のテストの認可要求・PAR に、S256 の PKCE を足した**（`FA-2.1`・`FA-6.*`・`RT-238.1`〜`.3`・`RT-336.6`。**測る段と検証は変えていない**。fapi2 は PKCE 無しの認可要求を断るようになったため。`FA-6.*` は交換に `code_verifier` も送る）

###### 測っていないこと

| | なぜ |
|---|---|
| **`RequirePkceS256=true` の配備で、認可要求の時点で plain を断ること** | 既定の配備では false。判定は fapi2 と同じ式の OR |
| **Hybrid（`code id_token` など）での fapi2 の plain** | `code` を含む `response_type` で同じ式を通る。fapi2 の登録は Hybrid を `ClientModePolicy` で先に断る |

##### Discovery の `response_modes_supported` に `jwt` を広告する（`RT-379.*`。#379）

| | 測ること |
|---|---|
| **`RT-379.1`** | **`response_modes_supported` に `jwt` が在る**（`query.jwt`・`fragment.jwt`・`form_post.jwt` も従来どおり。JARM §2.3.4）。**広告した `jwt` で要求すると、JARM（`response`）で返る**（広告と受け付けの一致） |

- **直したのは `CmnDiscoveryEndpoint` の 1 行**（`AccountController.TryResolveResponseMode` は以前から `jwt` を受けていた）
- 直す前は、`jwt` が広告に無かった（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **code 以外の `response_type` での `jwt`（`fragment.jwt` に載ること）** | 置き場所を決めるのは従来の `TryResolveResponseMode`（この Issue では変えていない）。Hybrid ＋ `fragment.jwt` は `AuthorizeReviewTests` が通る |

##### `state` を送らない要求の JARM には、`state` を入れない（`RT-378.*`。#378）

| | 測ること |
|---|---|
| **`RT-378.1`** | **`state` 無しの要求の JARM（`response` の JWT）に、`state` の名前が無い**（成功の応答・エラーの応答（`prompt=none login`）とも。`"state": null` も出さない）。**`state` を送れば、その値が入る** |

- **直したのは `CmnResponseObject.Create`**（両版の JARM の唯一の入口）。**値の無いパラメタ（null・空文字）を JWT に入れない**
- **呼び出し側（両版の `AccountController.Authorize`）は、要求に無い `state` も null のまま辞書に入れる**（成功・エラーとも）。**クエリ・フラグメントの経路（Open棟梁 の `BuildRedirectUrl`）は値の無いパラメタを省くので、JARM だけで起きていた**
- **JWT の中の名前は、`AuthZResponse.Unwrap()` の `Parameters` で見る**（JSON の null は文字列の `null` になるので、名前の有無で確かめる）
- 直す前は、(1) の JWT に `"state": null` が在った（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **空の `state`（`state=`）を送った要求** | 値の無いパラメタとして省く。**クエリの経路（`BuildRedirectUrl` の `IsNullOrEmpty`）と同じ扱い**で、JARM とクエリの振る舞いが揃う |

##### PAR の Request Object の中の `request_uri` を断る（`RT-380.*`。#380）

| | 測ること |
|---|---|
| **`RT-380.1`** | **PAR に預ける Request Object（`request`）の中に `request_uri` が在れば（空文字も）`400` ＋ `invalid_request_object`**（RFC 9126 §2.1、RFC 9101 §7。理由が `request_uri` であることも確かめる）。`request_uri` の無い Request Object は `201`。**フォームの `request_uri` は従来どおり `invalid_request`** |

- **判定は `CmnRequestObjectEndpoint.RegisterParRequest` の `request` の枝**（署名・`iss`・`client_id` を確かめた後）。**値によらず、在れば断る**
- 直す前は、(2) の要求が `201` で受けられた（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **`/ros` に預ける Request Object の中の `request_uri`** | `/ros` は RFC 9101 §5.2.1 の独自の口で、RFC 9126 の対象ではない（この Issue の範囲外） |

##### CIBA の署名した要求の寿命は 60 分まで（`RT-388.*`。#388）

| | 測ること |
|---|---|
| **`RT-388.1`** | **`exp` が `nbf` から 70 分先・`nbf` が 70 分前の要求は、`400` ＋ `invalid_request`**（FAPI-CIBA ID1 §5.2.2 の 9）。**`auth_req_id` を返さない。** 断る理由が寿命であることも `error_description` で確かめる |
| **`RT-388.2`** | **境界**：寿命がちょうど 60 分の要求は寿命では断らず（その先の確かめで止まってよい）、60 分 1 秒なら断る |

- **判定は `CmnCibaEndpoint.ValidateCibaAuthZReqParam`**（`request` と、`/ros` に預けた `request_uri` の両方の経路が通る。**テストは `request` の経路**。`/ros` の `VerifyFapiTimeClaims` は fapi1・fapi2 の登録だけで、`fapi_ciba` には掛からない）。**`nbf` が 60 分より前でなく、`exp` が `nbf` から 60 分以内**（PAR・`/ros` の FAPI の登録の `VerifyFapiTimeClaims` と同じ形。#336）
- **CIBA のすべての要求に掛ける**（CIBA は `fapi_ciba` の登録にしか許していないので、`fapi_ciba` だけに掛けるのと同じ範囲。本文の「決めること」）
- **寿命の短い要求（既定の 10 分）が通ることは `RT-233.1`・`EX-8` が測る**
- 直す前は、(1) の要求が寿命では断られず、その先の `access_denied`（端末の登録が無い）になった（net10.0 版で確かめた）

##### CIBA の署名した要求の `nbf` は、時計のずれの許容幅まで未来でも受ける（`RT-412.*`。#412）

| | 測ること |
|---|---|
| **`RT-412.1`** | **`nbf` が 5 秒先の要求は、要求の確かめを通る**（`auth_req_id`、またはその先の端末への通知の段の `access_denied`）。**90 秒先（仕様が断ることを求める 60 秒より先）の要求は `400` ＋ `invalid_request` で、`auth_req_id` を返さない**（FAPI 2.0 Security Profile §5.3.2.1 の 13、RFC 7519 §4.1.5） |

- **許容幅は Open棟梁 の `CmnJwtToken.ClockSkewSeconds`（既定 10 秒）**（OpenTouryo#689）。**部品の `RequestObject.VerifyCiba` が受けた要求を、MPAS の自前の確かめ（`CmnCibaEndpoint.ValidateCibaAuthZReqParam`）が許容幅なしで断っていた**ので、同じ幅で確かめるようにした。**`exp` には許容幅を取らない**
- **(1) は、要求の確かめを通ったことを肯定的に見る**（要求の確かめで断ると `invalid_request` になる。端末の登録が無ければ `access_denied` で止まる）
- **サイトとテストは同じ機械で動く**ので、時計はずれていない。5 秒・90 秒は、送ってから着くまでの時間より十分に大きい
- 直す前は、(1) の要求が `The request is not yet valid.` で断られた（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **`client_assertion`・`/ros`・PAR・JWT Bearer のグラントの、未来の `nbf`・`iat`** | 判定は部品（`JwtAssertion.Verify`・`RequestObject.Verify`）で、MPAS の側に自前の確かめは無い。OpenTouryo#689 のテストが測る |
| **許容幅の境界（10 秒・11 秒）と、10〜60 秒先** | 境界は、送ってから着くまでの時間で揺れる（OpenTouryo#689 のテストが測る）。**10〜60 秒先は、仕様が受けても断ってもよいとする**（FAPI 2.0 Security Profile §5.3.2.1 の Note 3）ので、既定の 10 秒という選択を E2E で固めない |

##### fapi1 の登録は、JARM の認可要求だけを受ける（`RT-381.*`。#381）

| | 測ること |
|---|---|
| **`RT-381.1`** | **fapi1 の登録で JARM でない要求（`response_mode` 無し・`query`）は `invalid_request`**（クエリは RP へ返す。PAR は `400`）。**断る理由が JARM であることも `error_description` で確かめる。** JARM（`jwt`・`query.jwt`・`fragment.jwt`・大文字の `JWT`）なら、code を URL に直接載せず、`response` の中で返す。**fapi1 でない登録は、従来どおり code をクエリで返す** |

- **FAPI 1.0 Advanced §5.2.2 の 2 は「`code id_token`、または `code` ＋ `response_mode=jwt`」を求める。MPAS は fapi1 に Hybrid を許さない**（`ClientModePolicy`。`FA-1.4`）**ので、満たせる形は `code` ＋ JARM だけ**
- **判定は `CmnEndpoints.ValidateAuthZReqParam`**（PAR と `/authorize` で共通。**`response_mode` を引数に足した**）。**経路（クエリ・PAR・`/ros`）によらない**
- **同梱の自己テストの FAPI1 のボタンは、画面で JARM を選んでいなければ `response_mode=jwt` で要求する**（両版の `HomeController.Fapi.cs`。受け口は JARM を検証して読む。`RT-341.2` で確かめる）
- **fapi1 の登録を使う既存のテストは、要求に `response_mode=jwt` を足し、応答を `AuthZResponse.Unwrap()` で読むようにした**（`FA-1.1`〜`.3`・`RT-341.*`・`RT-382.1`・`RT-383.*`・`RT-384.1`・`RT-394.1`。**測る段と検証は変えていない**）。**`RT-382.1` は、JARM を付けないと `nonce` より先に JARM で断られる**ので、**断る理由が `nonce` であることも確かめるようにした**
- **`AuthZResponse.Get` は変えていない**（`EX-6` が「JARM の応答では code を URL に直接載せない」ことを `Code` で測っているため）。**`Unwrap()` は `response` の JWT のペイロードを広げた写しを返す**（署名は確かめない。JARM の署名は JARM のテストが測る）
- 直す前は、(1) の要求に code が返った（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **`form_post.jwt`** | 同じ `IsJarmResponseMode` で JARM と判定する。返し方の違い（自動送信フォーム）は JARM のテスト（`EX-6`）が測る |
| **`/ros` に `response_mode` 無しで預けた fapi1 の `request_uri`** | Request Object の値で上書きするのは既存の振る舞い（無ければ「無い」として JARM の確かめで断る） |
| **fapi1 の Hybrid（`code id_token`）** | この確かめより前に `ClientModePolicy` が `unauthorized_client` で断る（`FA-1.4`） |

##### fapi1 の登録の `openid` の認可要求では、`nonce` を必須にする（`RT-382.*`。#382）

| | 測ること |
|---|---|
| **`RT-382.1`** | **fapi1 の登録の `openid` の要求は、`nonce` が無ければ `invalid_request`**（クエリは RP へ返す。PAR は `400`）。`nonce` が在れば code を返す。**`openid` を含まない fapi1 の要求・fapi1 でない登録は、従来どおり `nonce` 無しで通る**（OIDC Core 1.0 §3.1.2.1 では任意） |

- **判定は `CmnEndpoints.ValidateAuthZReqParam` の「OIDC チェック 2」**（PAR と `/authorize` で共通）。**`response_type` によらず、fapi1 の登録なら必須**（FAPI 1.0 Baseline §5.2.2.2 の 1）
- **Request Object の外の `nonce` は使わない**（FAPI 1.0 Advanced §5.2.2 の 10）ので、Request Object の中に無ければ「無い」として断る（適合性テストの `ensure-request-object-without-nonce-fails`）
- **fapi2 は `nonce` を求めない**（FAPI 2.0 Security Profile）ので変えていない
- 直す前は、(1) の要求に `code` が返った（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi1 の登録の Request Object（JAR）で、外にだけ `nonce` を置いた要求** | Request Object の外の値を使わないのは既存の振る舞い。適合性テストの FAPI 1.0 Advanced が測る |

##### fapi1 の登録の PAR では、S256 の PKCE を必須にする（`RT-383.*`。#383）

| | 測ること |
|---|---|
| **`RT-383.1`** | **fapi1 の登録の `/par` は、S256 だけを受け、plain・`code_challenge_method` の省略・PKCE 無しを `400` ＋ `invalid_request` で断る**（FAPI 1.0 Advanced §5.2.2 の 18）。**S256 で預けた `request_uri` は、認可の口で読み直しても断られない**（`pushed` の経路） |
| **`RT-383.2`** | **PAR を使わない fapi1 の要求（`/authorize` のクエリ）は、従来どおり PKCE 無しでも断らない**（原典は PAR の要求だけ。#383 の決め） |

- **判定は #366 と同じ `CmnEndpoints.ValidateAuthZReqParam`**。**`pushed`（`/par` と、`/authorize` で預けた要求を読むとき）で、fapi1 の登録なら fapi2 と同じ式に入れる**
- **以前は、秘密や鍵で認証する fapi1 は、PAR に PKCE 無し・plain で預けても code を引き換えられた**（公開クライアントは `/token` で S256 以外を `ClientModePolicy` が断っていた）
- 直す前は、`RT-383.1` の plain の PAR が `201` で受けられた（net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi1 の登録の、`request`（JAR）・`private_key_jwt` での PAR** | 判定は認証の方法や `request` の有無によらない（同じ `ValidateAuthZReqParam`）。適合性テストの FAPI 1.0 Advanced（`private_key_jwt`・PAR・`jarm`）が測る |

##### FAPI の登録では、`redirect_uri` を省けない（`RT-422.*`。#422）

| | 測ること |
|---|---|
| **`RT-422.1`** | **fapi2 の登録の `/par` は、`openid` の有無によらず、`redirect_uri` の無い要求を `400` ＋ `invalid_request` で断る**（FAPI 2.0 Security Profile §5.3.2.2 の 6）。**付ければ `201`** |
| **`RT-422.2`** | **fapi1 の登録は、経路（クエリ・PAR）によらず、`openid` の無い要求でも `redirect_uri` を求める**（FAPI 1.0 Baseline §5.2.2 の 9。Advanced §5.2.2 が引き継ぐ）。**クエリは、登録の 1 件へ `invalid_request` を返す**（JARM） |
| **`RT-422.3`** | **fapi2 の PAR を使わない要求（クエリ）は、`redirect_uri` ではなく PAR の必須で断られる**（#497。§5.3.2.2 の 6 が `redirect_uri` を求めるのは PAR の要求だけ。#422 の決め）。**normal の登録は、従来どおり省ける**（RFC 6749 §3.1.2.3） |

- **判定は `CmnEndpoints.ValidateAuthZReqParam`**（`CheckRedirectUri` が登録の 1 件で補った後に、**要求の `redirect_uri` が空か**を見る）。**断った理由が `redirect_uri` であることも確かめる**（`error_description`。PKCE・JARM で先に断られて「通った」ことにしない）
- **`openid` の要求は、以前から OIDC Core 1.0 §3.1.2.1 で断っていた**。変わったのは `openid` の無い要求だけ
- 測るクライアントは、どれも `redirect_uri` の登録が 1 件（2 件以上なら、以前から省けない。`RT-306.3`）
- 直す前は、`RT-422.1` の `openid` の無い PAR が `201`、`RT-422.2` のクエリが `code` を返した（判定を止めた手元の版で、net10.0 版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi1 の登録の、`request`（JAR）・`private_key_jwt` での要求** | 判定は認証の方法や `request` の有無によらない（同じ `ValidateAuthZReqParam`）。適合性テストの FAPI 1.0 Advanced が測る |
| **fapi1 の登録の `/ros` に `redirect_uri` 無しで預けた要求** | `/authorize` で預けた中身を読み直し（`OverwriteByRequestObject`）、同じ `ValidateAuthZReqParam` で断る（クエリと同じ分岐） |
| **fapi1 の `openid` の無い Implicit・Hybrid** | fapi1 の登録は JARM の `code` だけを受け（#381）、Hybrid を許さない（FA-1.4） |

- **`RT-422.3` の (1) は、PAR を使わない fapi2 の要求を、`redirect_uri` の判定ではなく PAR の必須で断ることを確かめるもの**（断る理由を `error_description` で見る）。**#497 までは、fapi2 の登録でも PAR の必須は登録の項目しだいで、この要求に code を出していた**（FAPI 2.0 Security Profile §5.3.2.2 の 3。`RT-497.1`）

##### mTLS で認証して DPoP で縛るトークンは、証明書に縛らない（`RT-423.*`。#423）

| | 測ること |
|---|---|
| **`RT-423.1`** | **`tls_client_auth` の fapi2 の登録で、DPoP の証明を添えて認可コードを交換したトークンは、`cnf.jkt` だけを持ち（`x5t#S256` が無い）、証明書なしで DPoP だけで `/userinfo` を使える**（RFC 8705 §4・§3.4・RFC 9449 §1）。**証明を添えずに `Bearer` で呼ぶと `401`**（縛りが外れていない） |
| **`RT-423.2`** | **`tls_client_auth` の normal の登録の client_credentials も同じ**（トークンを作る関数が別：`CreateFromClaims`） |
| **`RT-423.3`** | **`tls_client_certificate_bound_access_tokens` の登録は、DPoP の証明が在っても、従来どおり証明書にも縛る**（`x5t#S256` と `jkt` の両方。RFC 8705 §3.4） |

- **縛るものを決めるのは `CmnEndpoints.CheckSenderConstraint` の 1 か所**（トークンを出す 7 つの経路が通る）。**証明書を必須にしていない登録で DPoP の証明が在れば、証明書には縛らない**
- **DPoP の証明が無ければ、従来どおり認証した証明書に縛る**（`FA-6.4`・`RT-346.7`・`.12`。期待値は変えていない）
- 直す前は、`RT-423.1`・`.2` のトークンが `x5t#S256` も持ち、`RT-423.1` の DPoP だけの `/userinfo` が `401` だった（判定を止めた手元の版で、net10.0 版で確かめた）
- **mTLS を測れるのは net10.0 版だけ**（net48 版は `-NetFxMtls` のとき。`MtlsTests.MtlsTargets`）

###### 測っていないこと

| | なぜ |
|---|---|
| **refresh_token・ROPC・JWT Bearer・CIBA・device_code の経路** | どれも同じ `CheckSenderConstraint` を通り、縛るものは `x509` と `jkt` で決まる（経路ごとの分岐は無い）。E2E は、作る関数の違う 2 つ（`ProtectFromPayload`・`CreateFromClaims`）で測る |
| **net48 版の mTLS** | 証明書の準備が要る（`-NetFxMtls`）。判定は `CommonLibrary` で共通 |

##### `/token` 以外の口も、`tls_client_auth` で認証できる（`RT-461.*`。#461）

**RFC 8705 §2 の mTLS のクライアント認証は、トークン エンドポイントに限らない。** 以前は、証明書での認証を `/token`・`/device_authz` でしか測っていなかった。

| | 測ること |
|---|---|
| **`RT-461.1`** | **`/par`**：fapi2 の `tls_client_auth` の登録（`TestClient2_2`）が、登録した Subject の証明書で `201` と `request_uri` を得る（RFC 9126 §2）。**Subject が違う証明書では `invalid_client`** |
| **`RT-461.2`** | **`/ciba_authz`**：fapi_ciba の `tls_client_auth` の登録（種データの `TestClient4_7`）が、登録した Subject の証明書で認証を通る（CIBA Core 1.0 §7.1）。**居ない利用者を指す要求なので `unknown_user_id`**（利用者に通知しない。`RT-408.2` と同じ測り方）。**Subject が違う証明書では `invalid_client`** |
| **`RT-461.3`** | **`/introspect`**：normal の `tls_client_auth` の登録（`TestClient_42`）が、client_credentials で取ったトークンを、登録した Subject の証明書で照会し `active=true` を得る（RFC 7662 §2.1）。**Subject が違う証明書では `invalid_client`** |
| **`RT-461.4`** | **`/revoke`**：同じ登録で、**Subject が違う証明書の失効は `invalid_client`**、登録した Subject の証明書の失効は `200`、その後の照会は `active=false`（RFC 7009 §2.1） |

- **net48 版は `-NetFxMtls` のときだけ**（`MtlsTests.MtlsTargets`）。`test.ps1` が、これらの口にも IIS Express に証明書を求めさせる（下の「net48 版の `-NetFxMtls`」）
- **net48 版のサイトは、自己テストで自分自身の `/par`・`/ciba_authz`・`/introspect`・`/revoke` を呼ぶ**（`SelfTestClient`・`AccountController.SelfTest`）。**これらの口に証明書を求めさせても、自己テストのテストが通ることを、`-NetFxMtls` の通しで確かめた**

###### 測っていないこと

| | なぜ |
|---|---|
| **証明書が無い要求** | `FA-6.2` が `/token` で測る。判定は口によらず `CommonLibrary` で共通 |
| **`/ros`** | 証明書でクライアントを認証しない（net48 版で、クライアント認証のために証明書を読むのは `/token`・`/par`・`/ciba_authz`・`/device_authz`・`/introspect`・`/revoke`） |

##### SAML2 の SP は、ACS URL を複数登録できる（`RT-463.*`。#463）

**SP は複数の ACS を持てる**（SAML Metadata 2.0 §2.4.4）。**以前は `redirect_uri_saml` を 1 本しか登録できなかった**（OIDC の `redirect_uri_code` は #306 で n 件にした）。
**返す先は、従来どおり登録値だけ**（#276）。要求の `AssertionConsumerServiceURL` は、登録値との照合にしか使わない。

| | 測ること |
|---|---|
| **`RT-463.1`** | **2 件を登録した SP（種データの `TestClient_51`）の要求で、ACS URL が 2 件目と完全一致すれば、2 件目へ `Success`**（SAML Core 2.0 §3.4.1） |
| **`RT-463.2`** | **要求に ACS URL が無ければ、1 件目（既定）へ `Success`**（SAML Core 2.0 §3.4.1・SAML Metadata 2.0 §2.2.3 は、既定の印が無ければ並びの先頭を既定とする）。**1 件目は 512 文字を超える**ので、**3 方言で、列を 2000 文字に広げたことも測る** |
| **`RT-463.3`** | **どの登録値とも違う ACS URL なら、1 件目へ `Requester`**（要求の URL へは返さない。Assertion を入れない） |
| **`RT-463.4`** | **2 件目と大文字小文字だけ違う ACS URL も、一致としない**（完全一致で照合する） |

- 要求は `TestClient_51` の鍵（`TestClient` と同じ）で署名して送る（#400）
- **1 本だけの登録の振る舞い**は、`SA-5.1` と既存の SAML のテストが、変わらず測る
- **`AssertionConsumerServiceIndex` での指定は受けない**（以前から。登録は並びだけで、index を持たない）

##### 認可コードが再利用されたら、そのコードから出したトークンを失効させる（`RT-421.*`。#421）

| | 測ること |
|---|---|
| **`RT-421.1`** | **2 回目の引き換えは `400` ＋ `invalid_grant` で断り、1 回目の access_token（`/userinfo` が `401`）と refresh_token（`invalid_grant`）が使えなくなる**（RFC 6749 §4.1.2 の SHOULD）。access_token に認可の ID（`urn:mpas:authorization_id`）が在ることも見る |
| **`RT-421.2`** | **1 回目の refresh_token で更新して出した access_token・refresh_token も使えなくなる**（「そのコードに基づいて出したトークン」） |
| **`RT-421.3`** | **別のクライアントが自分の資格情報で使用済みのコードを出しても、`invalid_grant` で断るだけで、コードを出したクライアントのトークンは失効させない** |
| **`RT-421.4`** | **refresh_token を `/revoke` で失効させると、同じ認可の access_token も `/userinfo` が `401` になる**（RFC 7009 §2.1 の SHOULD。`ANALYSIS-IdP.md` の E-13） |
| **`RT-421.5`** | **使用済みの refresh_token が出されたら、同じ認可の access_token（更新の前と後の両方）も `401`、更新で出した refresh_token も `invalid_grant`**（E-13。一族の失効は #188） |
| **`RT-421.6`** | **PKCE のコードの 2 回目を、誤った `code_verifier` で出したら `invalid_grant` で断るだけで失効させず（1 回目の `/userinfo` は `200`）、正しい `code_verifier` で出したら失効させる**（RFC 7636 §4.6 の確かめが、引き換えより前に済むため） |

- **引き換えたコードの行は消さず、使用済みの印（`UsedDate`）を条件付きの UPDATE で立てる**（立てられた 1 つだけが引き換える。#332 の形のまま）。**行はコードの期限まで残る**ので、**再利用に気付けるのはコードの期限（既定 600 秒）まで**
- **認可の ID は、コードを作るときに決めて access_token の payload に書く**（`CmnAccessToken.CreatePayloadForCode`）。**payload は refresh_token にも引き継がれ、refresh_token の一族（`FamilyId`）も同じ値**にする。**失効は `RevocationProvider.RevokeAuthorization`**（失効の記録に `g:` ＋ ID を入れ、一族を消す）。**資源の側の検証（`CmnAccessToken.Verify`）は、`jti` に加えて認可の ID も引く**
- **PKCE・DPoP の確かめは、引き換えの前に済む**ので、**誤った `code_verifier` で出された使用済みのコードは、失効させずに断る**（コードを知るだけの相手に、正規のトークンを止めさせない。`RT-421.6`）
- **同時に来た 2 つの引き換えは、負けた側を再利用として扱う**（勝った側のトークンも失効する。refresh_token の同時の使用と同じ。`RT-332.1` は 1 回しか出ないことだけを見る）
- **E-13 も同じ仕組みで直した**：**refresh_token の一族の識別子は認可の ID**なので、**一族を失効させる箇所（`RefreshTokenProvider.Delete`・`Receive`）で、同じ ID を失効させる**（`RevocationProvider.RevokeAuthorization`）
- 直す前は、`RT-421.1`・`.2` のトークンが 2 回目の引き換えの後も、`RT-421.4`・`.5` の access_token が refresh_token の失効の後も使えた（失効の呼び出しを止めた手元の版で、net10.0 版で確かめた）
- **この変更の前に出したトークンは、認可の ID を持たない**ので、従来どおり（jti だけで判定する）
- **資源の側の検証は、認可の ID を持つ access_token で、失効の記録を引く回数が 1 回増える**（`jti` と認可の ID。DB ストアなら往復が 1 回増える）
- **device_code・CIBA は、承認済みの記録を 1 回目の引き換えで消す**ので、順に来た 2 回目は従来どおり `invalid_grant`（失効させない）。**2 つが同時に記録を読んだときだけ、内部の認可コードの再利用として 1 回目のトークンも失効する**（認可コードの同時の引き換えと同じ扱い）
- **3 方言（`sql`・`ora`・`npg`）でも回した**（列 `UsedDate` を足したため。`13_CONFIGURATION.md` に `ALTER` を書いた）

###### 測っていないこと

| | なぜ |
|---|---|
| **device_code・CIBA の内部の認可コードの再利用** | どちらも最後は同じ `AuthorizationCodeProvider.Receive` で引き換える。device_code・`auth_req_id` そのものの 2 回目は、それぞれの記録で先に断られる（`RT-332.3`・`.4`） |
| **コードの期限を過ぎた後の再利用** | 行が掃除で消えるので、存在しないコードと同じに断る（失効はさせない） |

##### テスト用の資源（`/TestResource`。`RT-425.*`。#425）

| | 測ること |
|---|---|
| **`RT-425.1`** | **`openid` の無い client_credentials のトークンで、`/TestResource` は 200（`client_id`・`scope`）。同じトークンの `/userinfo` は今までどおり 403。トークンが無ければ 401（`WWW-Authenticate` 付き）、壊れたトークンは 401 ＋ `invalid_token`**（RFC 6750 §3） |
| **`RT-425.2`** | **DPoP に縛ったトークンは、正しい証明でだけ使える**（`Bearer` で出す・証明なし・別の鍵・`ath` が別のトークン・`htu` が別の口は 401。RFC 9449 §4.3・§7.1。`Bearer` で出したものを断るのは §7.2）。**`htu` はこの口の URL** |

- **適合性テストの FAPI 2.0 の `fapi2-sp-plain-oauth`・`fapi2-sp-client-credentials` が、資源として呼ぶ口**（`container/CTS/RunTestPlan.ps1` の `ResourcePath`）。**照合は `/userinfo` と同じ製品の部品**で、**`openid` を求めないところだけが違う**
- **口は `IsDebug` で、`IsLockedDownTestEndpoints` が false のときだけ開く**（それ以外は経路を張らず、動作も 404）

###### 測っていないこと

| | なぜ |
|---|---|
| **閉じた配備で 404 になること** | 通しは口を開けた構成で回す（`/TestHybridFlow` と同じ）。**`IsLockedDownTestEndpoints=true` は `RT-431.2`（`-LockedDown` で回す。#431）**。**`IsDebug=false` は E2E では測らない**（`mem` は常に `IsDebug`。判定は単体テスト `Sts/TestResourceTests`） |
| **POST・DPoP の nonce を求める構成・FAPI の登録のトークンの `x-fapi-interaction-id`** | 照合と応答の作り方は `/userinfo` と同じ部品（`DPoPNonceTests`・`FapiInteractionIdTests` が `/userinfo` で測る）。**開くかの判定（`IsDebug`・`IsLockedDownTestEndpoints`）は単体テスト `Sts/TestResourceTests`** |
| **証明書に縛ったトークン** | 照合は `/userinfo` と同じ部品（`Fapi/MtlsTests` が `/userinfo` で測る）。**適合性テストの 2 プランは DPoP**（`sender_constrain=dpop`） |

##### 画面に出す名前（`client_name`）を、識別の名前とは別に持って出す（`RT-430.*`。#430）

| | 測ること |
|---|---|
| **`RT-430.1`** | **画面に出す名前を登録したクライアント（`TestClient_48`）は、同意の画面と、認可の要求から来たサインインの画面に、その名前が出る**（OIDC Registration 1.0 §2）。**`<`・`&` を含む名前を、生で出さない**（Razor のエスケープ） |
| **`RT-430.2`** | **画面に出す名前を書いていない構成ファイルの登録（`TestClient`）は、名前を出さない**。**識別の名前（`client_name` の `TestClient`）を名前として出さない** |
| **`RT-430.3`** | **動的登録で送った `client_name` は、応答の `client_name` で返り（RFC 7591 §3.2.1）、同意の画面に名前として出る**。**登録者の利用者名は、名前の欄に出ない** |
| **`RT-430.4`** | **`GET` で `client_name` が返り、`PUT` で省けば消える**（RFC 7592 §2.2 の全置換）。**文字列でない値・双方向の制御文字（RLO）・改行・257 文字の `client_name` は `400` ＋ `invalid_client_metadata`**、**256 文字は登録できる**（人が読む文字列だけを受ける。別モデルのレビューの指摘） |
| **`RT-430.5`** | **管理画面の「表示名」の欄で保存した名前は、同意の画面に出る。双方向の制御文字（RLO）を含む名前は出さない**（**管理画面・構成ファイルは確かめないので、出す側 `ClientDisplay` で絞る**。別モデルのレビューの指摘）。**見えない文字の分類（Cc・Cf・Zl・Zp）は単体テスト `ClientDisplayTests`** |

- **画面に出す名前**は、構成ファイルの `client_display_name`、DB の列 `ClientDisplayName`（動的登録の `client_name`・管理画面の「表示名」の欄）。**識別の名前（構成ファイルの `client_name`・DB の `ClientName` ＝ 所有者の利用者名）とは別**で、**無ければ名前を出さない**
- **出すのは `ClientDisplay`・`_ClientDisplayPartial.cshtml`**（#427 のロゴ・リンクと同じ所）
- **`RT-307.1` の補足**（以前は「`client_name` は登録しても無視する」）を直した
- 直す前は、名前の欄そのものが無く、動的登録の応答に `client_name` も無かった（`RT-430.1`・`.3` は落ちる組み立て。直す前の版で回してはいない。`.2` は直す前も通る、出さない側の確かめ）

###### 測っていないこと

| | なぜ |
|---|---|
| **構成ファイルの `client_display_name`** | 構成ファイルの登録に、このキーを書いたクライアントが無い（E2E のクライアントは DB に登録する）。読み出しは `Helper.GetRegisteredValue` で、ほかの項目と同じ経路 |
| **`client_name` が JSON の `null`・空白だけ、`software_statement` に載った `client_name`** | 「無い」にする分岐と、ほかの登録したメタデータと同じ `software_statement` の経路。動的登録の確かめは `RT-430.4` の 6 種と境界まで（別モデルのレビューの指摘。低） |
| **ロゴ・リンクが無く、名前だけのクライアントの表示** | `ClientDisplay` の判定は 4 つの値の有無を並べただけ。`RT-430.3` の動的登録のクライアントが名前だけで、同意の画面に名前が出ることを測っている |

##### fapi2 の登録は、送信者に縛れないトークン要求を断る（`RT-429.*`。#429）

| | 測ること |
|---|---|
| **`RT-429.1`** | **認可コード**：`private_key_jwt` の fapi2 の登録（`TestClient_32`。縛りの項目は立てていない）が DPoP の証明を添えずに引き換えると `invalid_request`。**断られた code は使っておらず、DPoP の証明を添えれば引き換えられ、`token_type` は `DPoP`** |
| **`RT-429.2`** | **refresh_token**：DPoP の証明が無ければ `invalid_request`、添えれば更新できる |
| **`RT-429.3`** | **client_credentials**：DPoP の証明が無ければ `invalid_request`（添えれば通ることは `RT-424.1`） |

- **FAPI 2.0 Security Profile §5.3.2.1 の 4**（送信者に縛ったトークンだけを出す）。**以前は、縛りの登録の項目（#346）を立てた登録だけを強制していた**（`ANALYSIS-IdP.md` の D-16。#429 で fapi2 についてだけ改めた）
- **判定は `CmnEndpoints.CheckSenderConstraint`**（経路と証明を受け、**その組み合わせが fapi2 に許されているときだけ**断る）。**client_secret の fapi2 は従来どおり `unauthorized_client`**（`RT-424.3`）、**`tls_client_auth` の fapi2 は証明書に縛られて通る**（`RT-424.2`・`FA-6.1`）、**normal の登録は変わらない**（`RT-398.1`）
- **fapi2 の登録でトークンを取る既存のテスト**（`RT-238.4`・`RT-239.5`・`RT-294.51`・`RT-352.1`・`RT-355.1`・`RT-367.1`）は、**DPoP の証明を添える**（`IdPClient.TokenWithDPoPAsync`。確かめる値は変えていない）
- **同梱の自己テストの FAPI2 のボタン**（`tls_client_auth` 以外）は、**DPoP で引き換え・更新し、`/userinfo` も DPoP で呼ぶ**（`SelfTestWebApi`。鍵はプロセスごとに作る）。`RT-345.1`・`.2`・`RT-246.1` が通ることで測る。**証明の `htu` は、コンテナ化の対応（`OAuth2ContainerizatedAuthSvr*`）をする前の宛先にする**（サーバは `htu` の期待値を設定から作るため。別モデルのレビューの指摘）。**コンテナの中の自己テストの FAPI2 のボタンは、E2E では測っていない**（`CN-*` は FAPI2 のボタンを押さない）
- 直す前は、`RT-429.1`〜`.3` が両版で落ちた（強制を外した手元の版で確かめた）

###### 測っていないこと

| | なぜ |
|---|---|
| **ROPC** | fapi2 には許していない（`ClientModePolicy`）ので、この強制は掛からない |
| **net48 版の mTLS** | 証明書の準備が要る（`-NetFxMtls`）。判定は `CommonLibrary` で共通 |

##### fapi1・fapi_ciba の登録も、送信者に縛れないトークン要求を断る（`RT-499.*`・`RT-502.1`。#499・#502）

| | 測ること |
|---|---|
| **`RT-499.1`** | **認可コード**：`private_key_jwt` の fapi1 の登録（`FAPI1_PrivateKeyJwt_Client`。縛りの項目は立てていない）が DPoP の証明を添えずに引き換えると `invalid_request`（理由は送信者の拘束）。**断られた code は使っておらず、DPoP の証明を添えれば引き換えられ、`token_type` は `DPoP`** |
| **`RT-499.2`** | **refresh_token**：DPoP の証明が無ければ `invalid_request`、添えれば更新できる |
| **`RT-502.1`** | **CIBA**：fapi_ciba の登録（`FAPI_CIBA_Client`）が、認証デバイスで許可された `auth_req_id` を DPoP の証明を添えずに引き換えると `invalid_request`。**断られた `auth_req_id` は使っておらず、添えれば引き換えられる**（認証デバイスが要るので、FCM の送り先が無ければ Skip） |

- **FAPI 1.0 Advanced §5.2.2 の 5**（送信者に縛ったトークンだけを出す）。**FAPI-CIBA §5.2.2 がこれを取り込む。** **#429 は fapi2 だけに入れていた**（#496 の棚卸しで見つけた）
- **判定は `CmnEndpoints.RequiresSenderConstraint`**（fapi1・fapi2・fapi_ciba で、**その経路と証明が許されているときだけ**。`CheckSenderConstraint` が使う）。**client_secret の fapi1 は従来どおり `unauthorized_client`**（`FA-1.1`・`FA-1.2`）。**縛り方は fapi2 と同じく DPoP の鍵か証明書**
- **fapi1 の `RT-499.*` は、PKCE だけの引き換え（#500）と混ぜないため、クライアント認証の在る登録で測る**
- **fapi1・fapi_ciba でトークンを取る既存のテスト**（`FA-1.1`・`FA-1.2`・`EX-8.*`・`RT-233.1`・`RT-294.43`・`.44`・`RT-305.2`・`RT-328.1`・`RT-332.4`・`RT-384.1`・`RT-387.1`・`RT-394.1`・`RT-398.2`）は、**DPoP の証明を添える**（確かめる値は変えていない）。**DPoP に縛ったトークンで `/userinfo` を呼ぶのは `IdPClient.UserInfoWithDPoPAsync`**
- **同梱の自己テストの FAPI1 のボタン**（PKCE の有無の 2 つ）**と CIBA のポーリングも、DPoP の証明を添える**（`SelfTestWebApi`）。`RT-341.1`・`.2` が通ることで測る。**FAPI1 のボタンはアサーションだけを持つので `client_id` を送らない**（サーバは `iss` から引く）

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi1・fapi_ciba の `tls_client_auth`（証明書で縛って通る側）** | 証明書を残す判定（`x509`）は種別によらず共通で、fapi2 の `RT-424.2`・`FA-6.1` が測る。net48 版は `-NetFxMtls` のときだけ |
| **fapi_ciba の `client_secret` の CIBA** | **#501 で、fapi_ciba の `client_secret` の認証そのものを断るようにした**（`RT-501.*`）。`RT-502.1` は `private_key_jwt` の登録（`FAPI_CIBA_Client`）で測る |
| **縛り方を FAPI 1.0 の MTLS に限ること** | 限らない（DPoP も受ける。fapi2 とそろえた）。**FAPI 1.0 Advanced §5.2.2 の 6 は MTLS への対応を求め、DPoP には触れない**ので、DPoP で縛ったトークンを受けるかは資源の側の判断になる |

##### fapi1・fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る（`RT-500.1`・`RT-501.*`。#500・#501）

| | 測ること |
|---|---|
| **`RT-500.1`** | **fapi1**：方法を明示していない fapi1 の登録（`FAPI1_Client`）が、PKCE（S256）だけ（クライアント認証なし）で認可コードを引き換えると `unauthorized_client`（理由は「この経路を使えない」。DPoP の証明は添える）。**対照として、normal の登録（`MVC_Sample`）は同じ形の引き換えで通る** |
| **`RT-501.1`** | **fapi_ciba の `/ciba_authz`**：秘密（`client_secret_basic`）で認証する fapi_ciba の登録（種データの `TestClient4_8`）を `unauthorized_client` で断る（理由は「CIBA に許されない認証の方法」。`auth_req_id` を返さない）。**対照として、`private_key_jwt` の `FAPI_CIBA_Client` は同じ要求で先へ進む**（居ない利用者を指すので `unknown_user_id`。利用者に通知を送らない） |
| **`RT-501.2`** | **fapi_ciba のトークン要求**：`TestClient4_8` が本文の `client_secret` で CIBA のトークンを要求すると `unauthorized_client`（DPoP の証明は添える）。**対照の `FAPI_CIBA_Client`（`client_assertion`）は、発行していない `auth_req_id` を引くところまで進む**（`invalid_grant`） |
| **`RT-501.3`** | **fapi_ciba の mTLS**：`tls_client_auth` の fapi_ciba の登録（種データの `TestClient4_7`）が、証明書で CIBA のトークンを要求すると、登録種別の判定を越えて `auth_req_id` を引くところまで進む（`invalid_grant`）。証明書に縛れるので DPoP の証明は添えない。`MtlsClientAuthEndpointsTests` にある（mTLS の準備が要る。net48 版は `-NetFxMtls` のときだけ） |

- **FAPI 1.0 Advanced §5.2.2 の 14**（クライアント認証は MTLS か `private_key_jwt`）**と 16**（パブリック クライアントを認めない）。**FAPI-CIBA §5.2.2 がこれを取り込む。** #496 の棚卸しで見つけた
- **fapi1**：`ClientModePolicy` の「認可コード × PKCE（S256）だけ」の行から fapi1 を外した。**`FA-1.1` を、PKCE だけを断る形に改めた**。`FAPI1_Client` に PKCE だけでトークンを取らせていた `FA-1.2`・`RT-384.1`・`RT-394.1` は、`FAPI1_PrivateKeyJwt_Client` で `private_key_jwt` と PKCE で取る（`FA-1.2` の、秘密で更新する段は `invalid_client` になる。登録の認証の方法で先に断る。#307）
- **fapi_ciba**：CIBA の行を `private_key_jwt`・mTLS の 2 行にし、**`/ciba_authz` も証明を突き合わせる**（`CmnCibaEndpoint.ReceiveCibaRequest`。利用者に通知を送る前）。**雛形の `FAPI_CIBA_Client` を `private_key_jwt`（EC の鍵。ES256）にした**ので、**CIBA の E2E は `client_assertion` で認証する**（`IdPClient.CibaAuthorizeWithClientAssertionAsync`・`IdPClient.ClientAssertion`。確かめる値は変えていない）
  - **種データの `TestClient4_5`・`4_6` も `private_key_jwt` にした**（`RT-395.2`・`RT-408.2`）。`RT-408.2` は `client_assertion` も `jwks_uri` の鍵で検証するので、鍵を取り直すまでの `invalid_client` の間も待つ
  - **`FA-4.1` の fapi_ciba は `TestClient4_8` で測る**（`FAPI_CIBA_Client` を秘密で送ると、登録種別の判定の前に `invalid_client` になる）
  - **同梱の自己テストの CIBA のボタンも `private_key_jwt`（ES256）で送る**（`SelfTestClient.CreateClientAssertion` は、EC の鍵だけを登録したクライアントに ES256 で作る。ポーリングのたびに作り直す）。`RT-246.2` が `/ciba_authz` の認証を通ることで測る

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-500.1`・`RT-501.*` が落ちること** | 直した後のコードでしか回していない（断る理由の `error_description` は、直した後の分岐にしか無い） |
| **fapi1 の「refresh_token × `client_secret`」の表の行**（`normal` だけを通す） | **`FA-1.2` が測っていた**が、#500 で `FAPI1_Client` がトークンを取れなくなったので、`private_key_jwt` の登録を秘密で送る形にした（`invalid_client`。登録の認証の方法で、表より先に断る）。**秘密で認証する fapi1 の登録は、認可コードも引き換えられないので、そもそも refresh_token を持てない**（表の行に届く要求を作れない） |
| **fapi_ciba の `self_signed_tls_client_auth`** | 登録の認証の方法（`AllowsAuthMethod`）が `tls_client_auth` だけを受ける（#501 より前から。この Issue の外） |
| **自己テストの CIBA のポーリング（`private_key_jwt` で引き換える側）** | 認証デバイスの承認が要る。`RT-246.2` は端末を登録しないので、`/ciba_authz`（`access_denied`）で止まる |

##### `/par` の口も、クライアント認証の証明を登録種別と経路に突き合わせる（`RT-503.1`。#503）

| | 測ること |
|---|---|
| **`RT-503.1`** | **方法を明示していない fapi1 の登録（`FAPI1_Client`）が `client_secret`（Basic）で、`client_secret_post` の fapi2 の登録（種データの `TestClient_47`。#424）が本文の `client_secret` で `/par` に預けると、どちらも `unauthorized_client`（400。理由は「この経路に許されない認証の方法」。`request_uri` を返さない）。**対照として、`private_key_jwt` の fapi1 の登録（`FAPI1_PrivateKeyJwt_Client`。PS256 の `client_assertion`）と、`client_secret` の normal の登録（`TestClient`）は、同じ形の要求（`code`・JARM・S256 の PKCE・`nonce`）を預けられる（201） |

- **FAPI 1.0 Advanced §5.2.2 の 14 と、RFC 9126 §2・§2.1 の手順 1**（PAR の口は、トークン エンドポイントと同じ方法・規則のクライアント認証）。#501 の派生で見つけた（`/par` は証明を捨てていた）
- **判定は、預ける要求の確かめの後**（経路は `response_type` で決まる）。**許されない認証で送った要求の不備（`nonce`・`redirect_uri` の欠け）は、先に `invalid_request` で返る**（`FAPI1_Client` を秘密で送る `RT-382.1`・`RT-422.*` は、この順で測っている）
- **`FAPI1_Client` を秘密で `/par` に送っていた `RT-381.1`・`RT-383.1` は、`FAPI1_PrivateKeyJwt_Client` で `client_assertion`（PS256）を送る形にした**（確かめる値は変えていない）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-503.1` が落ちること** | 直した後のコードでしか回していない（断る理由の `error_description` は、直した後の分岐にしか無い） |
| **秘密を持つ device の登録の `/par`** | 種データの `Device_Client` は秘密を持たず、`/par` の認証を通らない（`invalid_client`）。秘密を持つ device の登録は、この変更で `unauthorized_client` になる |
| **許す側の mTLS の fapi1 の `/par`** | 種データに `tls_client_auth` の fapi1 の登録が無い。**fapi2 の mTLS（`RT-461.1`。`TestClient2_2`）と、fapi2 の `private_key_jwt`（`RT-366.1` などの `FAPI2_Client`）の `/par` は、既存のテストが通しで測っている**（この判定を越えて 201） |
| **Hybrid・Implicit の `response_type` の `/par`** | FAPI の登録は使えない経路で、`ValidateAuthZReqParam` が先に断る。normal は表の `Any` の行で、変化が無い |
| **`/revoke`・`/introspect` の証明** | #504 で突き合わせた（`RT-504.*`） |

##### `/revoke`・`/introspect` も、クライアント認証の証明を登録種別と突き合わせる（`RT-504.1`・`.2`。#504）

| | 測ること |
|---|---|
| **`RT-504.1`** | **`/introspect`**：fapi1（`FAPI1_Client`。方法を明示しない。Basic）・fapi2（`TestClient_47`。`client_secret_post`）・fapi_ciba（`TestClient4_8`。`client_secret_basic`）の登録が秘密で照会すると、どれも `unauthorized_client`（400。理由は「このクライアントに許されない認証の方法」）。**対照として、`private_key_jwt` の fapi2 の登録（`FAPI2_Client`。PS256 の `client_assertion`）・fapi_ciba の登録（`FAPI_CIBA_Client`。EC の鍵。ES256）と、`client_secret` の normal の登録（`TestClient`）は、200 と `active=false`（発行していない値。JSON の真偽値） |
| **`RT-504.2`** | **`/revoke`**：同じ 3 つの登録を、同じく `unauthorized_client` で断る。**対照の 3 つは、発行していない値でも 200**（RFC 7009 §2.2） |

- **FAPI 1.0 Advanced §5.2.2 の 14**（機密クライアントの認証の方法。口を名指ししないので、クライアントを認証するすべての口に当てる。#504 の決め）と、**RFC 7009 §2.1**（トークン エンドポイントと同じ RFC 6749 §2.3 の認証）・**RFC 7662 §2.1**（何らかの認可。MPAS は同じクライアント認証にしている。#239）。#503 の派生で見つけた（両版の `OAuth2EndpointController.Revocation.cs` が証明を捨てていた）
- **経路の無い口なので、`ClientModePolicy` のどれかの経路で許す証明だけを通す**（`IsAllowedOnAnyFlow`。表の許す範囲の和集合）。**エラーは `unauthorized_client`（400。RFC 6749 §5.2）**（トークン エンドポイント・`/par`・`/ciba_authz` とそろえる。**RFC 7662 §2.3 の 401 は資格情報が無効なときで、ここは資格情報が正しい**）
- **送るトークンは、発行していない値**にする（断る理由を、認証の証明に絞るため。判定はトークンを探すより前）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-504.*` が落ちること** | 直した後のコードでしか回していない（断る理由の `error_description` は、直した後の分岐にしか無い） |
| **既知でない登録種別（空・書き間違い）の `/revoke`・`/introspect`** | 種データに無い。今は `unauthorized_client` で断る（トークン エンドポイントと同じ。以前は通していた） |
| **mTLS の FAPI の登録の `/revoke`・`/introspect`（許す側）** | 種データの mTLS の登録で `/revoke`・`/introspect` を測るのは、normal の `TestClient_42`（`RT-461.3`・`.4`）だけ。判定は同じ表の行（認可コード・CIBA の mTLS の行） |
| **公開クライアント（証明なし）** | クライアント認証を通らない（`invalid_client`）ので、この判定に届かない |
| **表に、FAPI の種別を通す `Any` の行が無いこと** | 測る単体テストは無い（`IsAllowedOnAnyFlow` の remarks に、`Any` の行に FAPI の種別を入れると、この 2 つの口も緩むと書いた） |
| **秘密を持つ device の登録** | 種データの `Device_Client` は秘密を持たない。表の Device の行が証明を問わないので、通る（変化は無い） |

##### fapi2 の登録は、PAR を使わない認可要求を断る（`RT-497.1`。#497）

| | 測ること |
|---|---|
| **`RT-497.1`** | **fapi2 の登録（`FAPI2_Client`。`require_pushed_authorization_requests` を立てていない）**の (1) 平文のクエリの認可要求（S256 の PKCE・`redirect_uri` 付き）と、(2) 同じ中身の Request Object（PS256）を `/ros` に預けた `request_uri` の認可要求を、どちらも `invalid_request`（理由は PAR の必須）で RP へ返し、code を出さない。**`/ros` は預かる**（`request_uri` を返す）。**対照として**、(3) 同じ登録が PAR で預ければ code を得る（自己テストの PAR のボタン）、(4) normal の登録（`TestClient`）は平文のクエリで code を得る |

- **FAPI 2.0 Security Profile §5.3.2.2 の 2・3**（PAR を必須にし、PAR を使わない認可要求を断る）。**以前は登録の項目を立てたときだけ断っていた**（#429 と同じ型。#496 の棚卸しで見つけた）
- **エラーは、項目を立てたときと同じ `invalid_request`**（RFC 9126 §4）。判定は `ValidateAuthZReqParam` の PAR の必須の分岐で、`redirect_uri`・送信者の拘束・PKCE の判定より前
- **fapi2 の登録で PAR を使わずに code を取っていた既存のテストは、PAR に移した**（`Flows.AuthorizeCodeViaParAsync`。`private_key_jwt` なら `client_assertion`、`tls_client_auth` なら証明書で `/par` に認証する。自己テストのボタンからは `IdPClient.StartFapi2ParSelfTestAsync`）。測る中身は変えていない（`RT-197.*`・`RT-238.4`・`RT-239.5`・`RT-294.51`・`RT-345.*`・`RT-352.1`・`RT-355.1`・`RT-367.1`・`RT-423.1`・`RT-429.1`・`.2`・`RT-471.1`・`FA-2.1`・`FA-6.*`）
- **`RT-366.3` は、クエリの PKCE を測らなくなった**（S256 を含めて PAR の必須で断られる。**断る理由が PAR の必須であることまで確かめる**。別モデルのレビュー）。**fapi2 の PKCE は PAR の口の `RT-366.1` で測る**
- **`RT-478.1` の観測**（ループバックの http のときの応答）は、`code_challenge is required.` から PAR の必須の説明に変わった（`redirect_uri` の確かめを通ることは変わらない）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-497.1` が落ちること** | 直した後のコードでしか回していない（`FAPI2_Client` は項目を立てていないので、直す前は (1)・(2) で code が出ていたはず。回して確かめてはいない。#496 の棚卸しはコードを読んで見つけた） |
| **mTLS（`tls_client_auth`）の fapi2 の登録の、PAR を使わない要求** | 判定は登録種別だけを見るので、認証の方法で変わらない。`RT-497.1` は `private_key_jwt` の `FAPI2_Client` で測る |
| **サーバ全体の `RequirePushedAuthorizationRequests`** | 従来どおり（`RT-346.2` の登録の項目と OR で効く） |
| **自己テストの「FAPI2 CC」のボタンが無いこと（画面）** | 画面の要素は測っていない。ボタンを送る口（`submit.AuthorizationCodeFAPI2`）の分岐も消した |

##### fapi1 の登録は、署名した Request Object を伴わない認可要求を断る（`RT-498.1`。#498）

| | 測ること |
|---|---|
| **`RT-498.1`** | **fapi1 の登録（`FAPI1_Client`。`require_signed_request_object` を立てていない）**の (1) 平文のクエリの認可要求（`nonce`・JARM・S256 の PKCE・`redirect_uri` 付き）を `invalid_request`（理由は署名した Request Object の必須）で RP へ返し、code を出さない。(2) 同じ中身をフォームのパラメタだけで PAR に預けると（`FAPI1_PrivateKeyJwt_Client`。`private_key_jwt`）、400 ＋ `invalid_request`（理由も同じ）で、`request_uri` を返さない。**対照として**、(3) 同じ中身の Request Object（PS256）を `/ros` に預けた `request_uri` なら code を得る、(4) PAR の `request`（JAR）なら 201 で預かる、(5) normal の登録（`TestClient`）は平文のクエリで code を得る |

- **FAPI 1.0 Advanced §5.2.2 の 1**（JWS で署名した Request Object を必須にする）。**以前は登録の項目を立てたときだけ断っていた**（#497 と同じ型。#496 の棚卸しで見つけた）
- **エラーは、項目を立てたときと同じ `invalid_request`**（PAR の口では RFC 9126 §2.3）。判定は `ValidateAuthZReqParam` の署名した Request Object の必須の分岐で、`redirect_uri`・送信者の拘束・PKCE・JARM・`nonce` の判定より前
- **fapi1 の登録で平文のクエリかフォームだけの PAR を使っていた既存のテストは、`/ros` か PAR の `request` に移した**（`Flows.AuthorizeCodeViaRosAsync`、`Flows.AuthorizeCodeViaParAsync` の `signedRequestObject`、各テストの PAR の補助）。測る中身は変えていない（`RT-381.1`・`RT-382.1`・`RT-383.*`・`RT-384.1`・`RT-394.1`・`RT-422.2`・`RT-499.*`・`RT-500.1`・`RT-503.1`・`FA-1.1`〜`1.3`）。**JARM・`nonce`・`redirect_uri`・PKCE で断ることを測るテストは、Request Object の中にその不備を入れて送り、断る理由まで確かめる**（署名の必須で先に断られて「通った」ことにしない。`RT-383.1` は理由の確かめを足した）
- **自己テストの FAPI1 の 3 つのボタンは、`/ros` に預けて送る**ので、URL のパラメタを見ていた `RT-245.6`・`RT-324.7`・`RT-341.2` は、`request_uri` の確かめに替えた（Request Object の中の値は、`RT-341.*` がボタンを結果の画面まで通して見る）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-498.1` が落ちること** | 直した後のコードでしか回していない（`FAPI1_Client` は項目を立てていないので、直す前は (1) で code が出ていたはず。#496 の棚卸しはコードを読んで見つけた） |
| **値で渡す `request` の fapi1 の要求** | この実装は値で渡す `request` を受けない（`request_not_supported`。#446） |
| **mTLS（`tls_client_auth`）の fapi1 の登録** | 判定は登録種別だけを見るので、認証の方法で変わらない |
| **サーバ全体の `RequireSignedRequestObject`** | 従来どおり（`RT-346.3` の登録の項目と OR で効く） |
| **PAR の `request` で預けた fapi1 の要求を `/authorize` で読む経路（`RT-498.1` の (4) は 201 まで）** | `RT-383.1` の (1') が、同じ形（PAR の `request`。`private_key_jwt`）の `request_uri` で `/authorize` へ進み、断られない（同意の画面か code）ことを測る |
| **自己テストの FAPI1 のボタンで、画面の `prompt`・`max_age` が効かないこと** | 測っていない（Request Object の中の値だけを使う。`max_age` は `SelfTestClient.CreateRequestObject` が 600 に決める。PAR のボタンと同じ） |
| **fapi1 の Hybrid・Implicit の平文の要求** | 署名の必須より前に、`ClientModePolicy.MayUse` が `unauthorized_client` で断る（`FA-1.4`） |

##### 秘密を持たないクライアントは、client_id だけで refresh_token を使える（`RT-506.*`。#506）

| | 測ること |
|---|---|
| **`RT-506.1`** | **秘密も鍵も持たないクライアント（`AuthenticationDevice_Web`。normal）**が PKCE で引き換えて受け取った `refresh_token` で、`client_id` だけ（秘密も証明も無し）で更新でき（200）、`refresh_token` が入れ替わる。**使用済みのものを再び出すと `invalid_grant`、入れ替えた後のものも一族ごと失効する**（#188） |
| **`RT-506.2`** | **DPoP の証明（EC）を添えて受け取った公開クライアントの `refresh_token` は、その鍵に縛られる**（RFC 9449 §5）。証明なし・別の鍵（RSA）の証明は `invalid_grant`、**断られた後も同じ値で、同じ鍵の証明なら更新でき**、入れ替えた後も縛りが続く（証明なしは `invalid_grant`） |
| **`RT-506.3`** | **秘密を持つクライアント（`TestClient`。方法は空）は、秘密なしでは `invalid_client`（401）**で、秘密を付ければ通る（対照）。**公開クライアントの `refresh_token` を、ほかの公開クライアント（`AuthenticationDevice`）の `client_id` で出すと `invalid_grant`** で、持ち主の分は消費されない |

- **RFC 6749 §6**（コンフィデンシャル クライアントか資格情報を発行したクライアントにだけ、更新での認証を求める）と **RFC 9700 §4.14.2**（公開クライアントの `refresh_token` は、送信者に縛るか入れ替える）。**以前は資格情報の認証を必須にしていた**ので、出した `refresh_token` が更新で `invalid_client` になった（OpenTouryo#762 の SPA の E2E で見つかった）
- **判定は `CmnEndpoints.IsPublicClientForRefresh`**：PKCE だけで引き換えてよい登録（方法が空か `none`）で、`client_secret`・`jwk_rsa_publickey`・`jwk_ecdsa_publickey`・`jwks_uri` のどれも無いもの。`GrantRefreshTokenCredentials` で、秘密・`client_assertion`・（`tls_client_auth` の登録の）証明書が無いときだけ通す。証明は `None`（`ClientModePolicy` の表で normal だけ）
- **`invalid_client` は 401 で返す**（RFC 6749 §5.2。トークン エンドポイントの従来の振る舞い）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-506.1` が落ちること** | 直した後のコードでしか回していない（Issue の再現は、OpenTouryo の SPA の E2E と、`invalid_client`・`Invalid credential.` の応答） |
| **方法を `none` と明示した公開クライアント** | 種データに無い（判定は空と同じく通す） |
| **鍵だけを登録した（秘密の無い）クライアントが、秘密なしで更新すること** | 判定は鍵が在れば公開と見ない（認証が要る）。種データの組み合わせを足していない |
| **公開クライアントが証明書を提示した更新** | 証明書は縛りに使わない（`x509` を捨てる）。TLS でクライアント証明書を出す公開クライアントの組み合わせを足していない |
| **資格情報を持たない FAPI の登録（fapi1・fapi2）が、`client_id` だけで更新すること** | 種データに無い。`IsPublicClientForRefresh` は真になりうるが、`ClientModePolicy` の refresh_token の行は、FAPI を `PrivateKeyJwt`・`Mtls` でしか通さないので、`unauthorized_client` で断る（コードを辿って確かめた。別モデルのレビュー）。そうした登録は、認可コードを PKCE だけで引き換えられない（#500）ので、refresh_token を受け取れない |
| **デバイスの経路で出した、normal の公開クライアントの `refresh_token`** | 発行の条件が認可コードと同じなので、同じ判定で受ける。デバイスの経路から更新までを通すテストを足していない |

##### 秘密を持たないクライアントは、client_id だけで /revoke を使える（`RT-508.*`。#508）

| | 測ること |
|---|---|
| **`RT-508.1`** | **秘密も鍵も持たないクライアント（`AuthenticationDevice_Web`。normal）**が、`client_id` だけ（秘密も証明も無し）で、自分に出した access_token と refresh_token を `/revoke` で失効でき（200）、失効させた access_token は `/userinfo` で受けられず、refresh_token は更新で `invalid_grant` になる |
| **`RT-508.2`** | **ほかの公開クライアント（`AuthenticationDevice`）の `client_id` では失効できず（`invalid_grant`）、持ち主は同じ refresh_token で更新できる。`/introspect` は `client_id` だけでは `invalid_client`（401）。秘密を持つクライアント（`TestClient`）は、秘密なしでは `invalid_client`（401）** |
| `RT-294.49` | Discovery の `revocation_endpoint_auth_methods_supported` が、トークン エンドポイントと同じ一覧（`none` を含む）。`introspection_endpoint_auth_methods_supported` は `none` を除いたまま |

- **RFC 7009 §5**（公開クライアントの要求は `client_id` を含み、失効するトークンはそのクライアントのものでなければならない）と **§2.1**（RFC 6749 §2.3 の認証情報を含める）。**以前は `/revoke` がクライアント認証を必須にしていた**ので、秘密を持たない SPA・ネイティブ アプリは、ログアウトのときに refresh_token を失効させられなかった（`invalid_client`）。**#506 の別モデルのレビューで見つかった**
- **判定は `CmnEndpoints.IsPublicClientRequest`**（refresh_token のグラントと共有）。証明は `None` で、`CheckProofOnTokenManagement`（#504）が通すのは normal だけ。提示された証明書は使わない
- **refresh_token を失効させると、同じ認可から出た access_token も失効する**（RFC 7009 §2.1 の SHOULD。従来の振る舞い）ので、`RT-508.1` は access_token を先に測る
- **`/introspect` は開かない**（資源サーバの口。RFC 7662 §2.1）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-508.1` が落ちること** | 直した後のコードでしか回していない（Issue の現象は、コードを読んで確かめた） |
| **資格情報を持たない FAPI の登録が、`client_id` だけで失効すること** | 種データに無い。`CheckProofOnTokenManagement` は `ClientModePolicy` のどれかの経路で `None` を許す登録種別だけを通す（そうした登録は、そもそもトークンを受け取れない。#500・#506）。**断り方は、以前の `invalid_client`（401）から `unauthorized_client` に変わる見込み**（公開クライアントの経路に入ってから、証明で断るため。コードを辿った。別モデルのレビュー） |
| **公開クライアントが証明書を提示した失効** | 証明書は使わない（`x509` を捨てる）。組み合わせを足していない |
| **トークンの値を知るだけの第三者が、公開クライアントの `client_id` で失効させること** | **`client_id` は秘密ではないので、トークンの値を知る者は失効させられる。** RFC 7009 §5 が受け入れている形（失効できるだけで、トークンを使えるわけではない）。測るのは「ほかのクライアントの `client_id` では失効できない」（`RT-508.2`）まで |

##### 秘密を持たないクライアントは、client_id だけで PAR を使える（`RT-507.*`。#507）

| | 測ること |
|---|---|
| **`RT-507.1`** | **秘密も鍵も持たないクライアント（`AuthenticationDevice_Web`。normal、`Device_Client`。device）**が、`client_id` だけ（秘密も証明も無し）で PKCE（S256）付きの要求を `/par` に預け、その `request_uri` で認可コードを取り、`code_verifier` で引き換えられる（200・access_token） |
| **`RT-507.2`** | **秘密を持たないクライアントでも、PKCE の無い要求は預からない（400・`unauthorized_client`）。秘密を持つクライアント（`TestClient`）は、秘密なしでは預けられない（401・`invalid_client`）** |

- **RFC 9126 §2**（PAR の口のクライアント認証は、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従う）。**トークン エンドポイントは、資格情報を持たないクライアントの認可コードを PKCE だけで引き換える**ので、PAR の口も認証を求めない。**以前は `invalid_client`（401）で断っていた**（OpenTouryo#762 の、部品を使わない CLI（Duende.IdentityModel.OidcClient）の E2E で見つかった）
- **判定は `CmnEndpoints.IsPublicClientRequest`**（refresh_token のグラント・`/revoke` と共有。#506・#508）。**提示された証明書は使わない**
- **証明は、預ける要求の PKCE**（`CmnRequestObjectEndpoint.PkceProofOf`。`code_challenge_method` が無ければ plain。RFC 7636 §4.3）。**#503 の「登録種別と証明」で、トークン エンドポイントと同じ表に突き合わせる**（認可コードの経路で、normal は S256・plain、device は S256。**Implicit・Hybrid の行は証明を問わない**ので、PKCE が無くても預かる。認可エンドポイントと同じ）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に `RT-507.1` が落ちること** | 直した後のコードでしか回していない（Issue の現象は、コードを読んで確かめた） |
| **plain の PKCE で預けること・device の登録の plain（表に無いので `unauthorized_client`）** | S256 だけを測った。表の行は、トークン エンドポイントの `RT-220.2`・`FA-3.1` が守る |
| **資格情報を持たない FAPI の登録が、`client_id` だけで預けること** | 種データに無い。**断る応答が `invalid_client`（401）から `unauthorized_client`（400）に変わる見込み**（公開クライアントの経路に入ってから、表が PKCE の証明を FAPI に許さないため）。断ること自体は変わらない |
| **公開クライアントが、署名した Request Object（`request`）で預けること・`DPoP` で縛ること** | 秘密を持たないクライアントは鍵を登録していない。DPoP の縛りは、クライアント認証によらず同じ処理（`BindDPoPProof`）を通る |
| **公開クライアントの Implicit・Hybrid の要求を、PKCE 無しで預けること** | 認可エンドポイントと同じく通る（表の `Any` の行）。測っていない |
| **公開クライアントが証明書を提示した要求・`client_secret` を付けた要求・空の秘密の Basic ヘッダ（net48）** | 証明書は使わない（`x509` を捨てる。`tls_client_auth` の登録なら公開扱いにしない）。秘密を付ければ公開扱いにせず、従来のクライアント認証で `invalid_client`。組み合わせを足していない |
| **OpenTouryo の `SpRp_CLI2`（Duende.IdentityModel.OidcClient）を相手にすること** | Open棟梁 の側の E2E（`CliLoginE2E.ps1`）で測る。こちらは同じ形の要求を E2E で送った |

##### 照会の応答に、OIDC の `nonce` を返さない（`RT-590.1`。#590）

| | 測ること |
|---|---|
| **`RT-590.1`** | **両版で、`nonce` を付けた認可コードのフローで得た access_token・refresh_token を照会すると、応答に `nonce` が無いこと**（設計。#590）。**今まで返していた項目（access_token は `iss`・`aud`・`exp`・`iat`・`nbf`・`jti`・`token_type`・`scope`・`scopes`・`client_id`、refresh_token は `iss`・`aud`・`scope`・`scopes`・`client_id`）は残り、一覧の外の項目が出ないこと** |

- **以前は、トークンの検証で積んだ `urn:oauth:claim:` のクレームを全部写していた**ので、OIDC の認可要求の `nonce` まで返していた。**写す名前を RFC 7662 §2.2 の一覧（`iss`・`aud`・`exp`・`nbf`・`iat`・`jti`）に限った**（`CmnEndpoints.IntrospectionClaimNames`）
- **根拠は設計の決定**：RFC 7662 §2.2 は、独自の項目を認める段落で、実装が独自の項目を足すことを認める（MAY）ので、`nonce` を返すことは RFC の違反ではない。**`nonce` は OIDC の認可要求・ID トークンに結び付く値で、照会の応答の項目ではない**ので返さない（人の判断。別のモデルのレビューの指摘で、根拠を「RFC 7662 §2.2」から直した）
- **トークンに `nonce` が入っていることを前提として確かめる**（入っていなければ、応答に出る元が無く測れない）
- **直す前に落ちることを確かめた**：直す前の実装で、`RT-590.1` は両版で access_token の `nonce` の確かめで落ちた
- `EX-3.1`・`EX-3.2` の観測（返った項目）から `nonce` が消えた。ほかの項目は変わっていない

##### JWT Bearer のトークンを、資源の側で利用者のトークンとして扱わない（`RT-544.3`。#586）

| | 測ること |
|---|---|
| **`RT-544.3`** | **両版で、利用者名を A の `Users.Id` にした利用者 B が、管理画面で公開鍵（RSA）を登録したクライアントで JWT Bearer（RFC 7523 §2.1）のトークンを取ると、トークンに印（`urn:mpas:client_token: true`）が在り、そのトークンで `/userinfo` を呼んでも A のメアド・利用者名が返らないこと**（RFC 9700 §4.15.1） |

- **`RT-544.1`・`.2` は client_credentials のトークンしか測っていなかった。** JWT Bearer のトークンも同じ作り方（`CmnAccessToken.CreateFromClaims` に利用者名を渡さない）を通るので今は印が付くが、**作り方を変えたときに気付けなかった**（#586）
- **トークンの `sub` が A の `Users.Id` であることを前提として確かめる**（取り違えの形を作れていなければ測れない）
- **直す前の形で落ちることを確かめた**：印を書かない形に一時的に戻すと、`RT-544.3` は両版で印の確かめで落ちた（`RT-544.1`・`.2` も落ちた）
- **`/userinfo` は、利用者の関わらないトークンに 200 で `sub` だけを返す**（誰の値も引かない）。状態は観測に残す

##### アクセス トークンと照会の応答の `client_id`・`scope`（`RT-584.*`。#584）

| | 測ること |
|---|---|
| **`RT-584.1`** | **両版で、アクセス トークン（認可コード・更新・client_credentials・Implicit）に、`client_id`（要求したクライアント）と `scope`（空白区切りの空でない文字列）が入り、独自の `scopes` が入らないこと**（RFC 9068 §2.2・§2.2.3。#589）。**同じ要求の id_token には `client_id`・`scope`・`scopes` が入らないこと** |
| **`RT-584.2`** | **両版で、照会（`/introspect`）の応答に、`scope`（空白区切りの文字列。トークンの `scope` と同じ）と `client_id`（トークンを出したクライアント）が返り、独自の `scopes` が返らないこと**（RFC 7662 §2.2。#589） |

- **トークンを作る経路は 2 つ**（クレームから作る `CreateFromClaims`：Implicit・client_credentials・JWT Bearer・ROPC、預けた payload から作る `ProtectFromPayload`：認可コード・更新・CIBA・Device）なので、両方の経路を測る
- **直す前に落ちることを確かめた**：直す前の実装で `RT-584.1`・`.2` は両版で落ちた。**id_token の側だけを直す前（残す名前に `client_id` が在る）に戻すと、`RT-584.1` の id_token の確かめが両版で落ちた**
- **JWT Bearer・ROPC・CIBA・Device のトークンは測っていない**（同じ 2 つの経路を通る）
- **#589 で独自の `scopes` を消し、「`scopes` も残る」を「`scopes` が無い」に変えた**（期待値の変更）。**消す前の書く側に一時的に戻すと、`RT-584.1`・`.2` と `RT-590.1`（一覧の外の項目）が両版で落ちた**
- **範囲を読む E2E は、`Jwt.Scopes`（`scope` を空白で分ける）で読む**（#589 の前は `scopes` の配列を読んでいた）

##### STS 専用モードのサインインと利用者の状態、ハイブリッド IdP の上流（`RT-594.*`・`RT-595.*`・`RT-582.*`・`RT-596.1`。#594・#595・#582・#596）

| | 測ること |
|---|---|
| **`RT-594.1`** | **STS 専用モードの上流コンテナ（`stsonly`）で、管理者（`AdministratorUID`）のメアドでも利用者名でもサインインでき、保護された画面でサインインの画面へ戻されない。誤ったパスワードでは入れない** |
| **`RT-595.1`** | **サインインし直しても id_token の `sub` が変わらず、2 回目の認可では同意を求めない**（OIDC Core 1.0 §5.7） |
| **`RT-595.2`** | **誤ったパスワードを `MaxFailedAccessAttemptsBeforeLockout` 回送ると、正しいパスワードでも入れない。ロックアウトの時間が過ぎれば入れる**（OWASP ASVS 5.0.0 6.3.1） |
| **`RT-595.3`** | **サインアウトの後、写した認証 Cookie が断られる。サインアウトの前に出した refresh_token は使えるまま**（OWASP ASVS 5.0.0 7.4.1。#559。**#579 で、サインアウトはその端末のセッションだけを終え、SecurityStamp を変えなくなった**。#579 までは refresh_token も `invalid_grant` で断られた） |
| **`RT-582.1`**（両版の下流） | **ホストの下流の管理画面で `stsonly` の OIDC の上流の行を足して連携すると、外のストアの利用者のメアドで下流にサインインする。別のブラウザで 2 回目に連携しても、下流の同じ利用者になる**（OIDC Core 1.0 §3.1） |
| **`RT-582.2`**（両版の下流） | **同じことを SAML2 で**（SAML Profiles §4.1） |
| **`RT-582.3`** | **`stsonly` の管理者でも、利用者の登録・属性の編集（`Manage` の 7 つ）・管理の画面（`UsersAdmin`・`RolesAdmin`・`IdFederationAdmin`・`SoftwareStatementAdmin`）が開かない。同意の記録の画面（`/Manage/ConsentGrants`）は開く**（閉じ方は画面で違うので、状態コードは観測） |
| **`RT-582.4`** | **id_token・UserInfo の `sub`・`email`・`preferred_username` は外のストアの利用者の値。ROPC は外のストアのパスワードで確かめる** |
| **`RT-596.1`** | **GDPR の個人データの削除は 500 にならず、MPAS が持つ分（影の行と子の表）を消してサインアウトする。削除の前に写した Cookie と refresh_token は断られ、外のストアの利用者は残るのでサインインし直せ、同意を求め直し、`sub` は変わらない**（#596） |
| **`RT-579.6`** | **`/Manage/Sessions` が開き、外のストアのパスワードを確かめて、ほかのブラウザのセッションを 1 つ終えられる**（OWASP ASVS 5.0.0 7.5.2。#579。影の行はパスワードのハッシュを持たないので、`HasPassword` は STS 専用モードでは真を返す） |
| **`ExternalUserDirectoryTests`**（単体テスト） | **実装は型の名前から作り、空なら既定の実装、読めない型・実装していない型なら例外**（黙って既定に倒さない）。**既定の実装の識別子は変わらず、利用者名・メアド・Id のどれで引いても同じ利用者で、設定のパスワードだけを通す。`Users` の列に入らない利用者は使わない** |
| **`ExternalUserDirectoryBinTests`**（単体テスト。#643） | **テストの `deps.json` に載らない DLL（テストの中で作る）の実装を、型の名前で作れ、その依存も同じフォルダから引く。bin の外を指すアセンブリ名（`../`・`sub/../../`・絶対パス）・在らない DLL・実装していない型は、読まずに例外で止める**（bin の外には、読めてしまう実装を置いて確かめる） |
| **`MemoryStoreListTests`**（単体テスト。`AddIfAbsent`） | **同時に呼んでも、同じものは 1 つだけ足す**（mem で影の行を 2 つ作らない） |

- **STS 専用モード**は、`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` を 3 つとも false にした配備（`Util/Sts/OnlySts`）。**利用者は外のストア（`IExternalUserDirectory`。設定 `ExternalUserDirectoryType`）で引く。** **雛形の既定の実装（`AdministratorUserDirectory`）は設定の管理者だけを返す**ので、**サインインできるのは管理者だけ**
- **MPAS の状態（失敗の数え・ロックアウト・SecurityStamp・同意・2FA など）は、外のストアの識別子を Id にした MPAS の `Users` の行（影の行）と子の表に持つ**（#595）。**#595 までは、引くたびに新しい Id で作り直して何も保管しなかった**ので、`sub` が毎回変わり、ロックアウトが効かず、サインアウトでサーバの側のセッションが終わらなかった
- **#595 で直す前に落ちることを確かめた**：#595 の前の版に戻すと、`RT-595.1`（同意を求めた）・`.2`（ロックアウトの間も入れた）・`.3`（写した Cookie が通った）が落ちた。**refresh_token を SecurityStamp に結び付けない版（区切り 1 の版）に戻すと、`RT-595.3` の refresh_token の確かめが落ちた**
- **`RT-595.2` は、管理者をロックアウトさせてから、解けるまで待って終える**（`stsonly` のロックアウトの時間は 15 秒。**同じクラス（`StsOnlySignInTests`）のテストは順に動く**ので、ほかのテストと重ならない。**`stsonly` を使うテストは、このクラスに置く**）
- **以前は誰もサインインできなかった**：メアドでは 500（STS 専用モードの `FindByEmail` が `StopUserStoreException` を投げた）、利用者名ではサインインの失敗（`FindByName` が、入力を `AdministratorUID` のメアドとしか比べなかった）。**#151 でサインインの画面が `@` を含む入力をメアドとして引くようにしてから**である
- **直す前に落ちることを確かめた**：直す前の版に戻すと、メアドのサインインで落ちた。**利用者名の一致だけを外しても、メアドのサインインで落ちた**（サインインの画面は、メアドで引いた利用者の利用者名で `PasswordSignInAsync` を呼ぶので、メアドのサインインも利用者名で引けることに頼る）
- **相手はコンテナなので、net10.0 版だけ。** **net48 版は E2E では測っていない**（#594 で、net48 版を STS 専用モードの環境変数で起動し、メアドと利用者名でサインインできることを手で確かめた。#595 で、サインアウトの後に写した Cookie が断られることと、ロックアウトが効くことを手で確かめた）
- **`stsonly` のストアは `mem`。** **DB のストアの STS 専用モードは通しで測っていない**（#595 で、net10.0 版を SQL Server のストアで起動し、影の行が 1 行だけ作られ、サインアウト・ロックアウトが効くことを手で確かめた）
- **#643 で直す前に落ちることを確かめた**：bin から読む処理を外すと、依存を引く処理を外すと、アセンブリ名の確かめを外すと、それぞれ `ExternalUserDirectoryBinTests` が落ちた。**E2E の `stsonly` は既定の実装で動かす**ので、bin に置いた実装の読み込みは、#641 の LDAP の上流（`stsldap`。`RT-641.4`〜`.8`）で測る
- **測っていないもの**：**外のストアから居なくなった利用者が引けなくなること**（既定の実装は設定の管理者を返すだけなので、居なくならない）、**DB のストアで初めて引く要求が同時に来たときに、影の行が 1 行だけになること**（主キーの制約で負けたら読み直す）、**起動で止まること**（`ExternalUserDirectory.Validate`。型の名前の判定は単体テストで測る）
- **`RT-582.1`・`.2` は、ホストの両版を下流にする**（下流の管理画面で `stsonly` の上流の行を足し、終わったら消す。OIDC の行には、`stsonly` の Discovery の口と `jwks_uri` を書く。**Discovery の URL だけでは、下流は使える上流と見なさない**）。**`stsonly` の管理者は、ホストの下流の管理者と分けてある**（compose。同じメアドだと、連携で下流の管理者に結び付く）
- **製品のコードは変えていない**（#582 はテストケースの追加）ので、直す前の版に戻す確かめは無い
- **見つけたもの**：**STS 専用モードで、GDPR の個人データの削除を押すと 500 になる**（#596 で直した。`RT-596.1`）。**閉じた管理の画面は、エラーの画面ではなく例外で 500 を返す**（STS 専用モードに限らず、`EnableAdministrationOfUsersAndRoles=false` の配備で同じ。閉じていることは守られる）
- **`RT-596.1`（#596）**：**STS 専用モードでも、利用者の削除は MPAS が持つ分を消す**（外のストアの利用者は消さない）。**#596 の前の版に戻すと、削除が 500 で落ちた**。**net48 版は E2E では測っておらず**、STS 専用モードの環境変数で起動し、削除でホームへ戻り、写した Cookie が 5 秒で断られ、サインインし直せることを手で確かめた。**DB のストア**は、net10.0 版を STS 専用モード・SQL Server のストアで起動し、削除の直後に影の行が 0 行になり、サインインし直すと別の SecurityStamp で 1 行作られることを手で確かめた（Oracle・PostgreSQL は回していない。DDL・SQL は変えていない）。**削除の後に、削除の前の Cookie で要求が来ても、SecurityStamp の確かめが Id で引くので、影の行は作り直される**（新しい SecurityStamp なので、その Cookie は断られる。外のストアに利用者が居る限り、引けば作り直すのは設計）
- **コンテナが起動していなければ Skip になる**（ほかの上流のコンテナと同じ）

##### JWT のアクセス トークンの形と、資源の側の確かめ（`RT-588.*`。#588）

| | 測ること |
|---|---|
| **`RT-588.1`** | **両版で、アクセス トークン（認可コード・更新・client_credentials・Implicit）のヘッダが、`none` でない alg の署名で `typ` が `at+jwt`、ペイロードに `iss`（この認可サーバの issuer）・`exp`・`aud`・`sub`・`iat`・`jti` が入り、`jti` は 4 つで違うこと**（RFC 9068 §2.1・§2.2）。**`aud` は在ることだけを確かめ、値（`client_id`）は観測にする**（#288） |
| **`RT-588.2`** | **両版で、`/userinfo` が、この認可サーバの RS256 の鍵で署名し直した access_token のうち、中身がそのままのものは通し、`iss` を変えたもの・`exp` を過去にしたもの・ほかの鍵（テスト用の RP の鍵。`kid` はそのまま）で署名したものを 401 と `error="invalid_token"` で断ること**（RFC 9068 §4・RFC 6750 §3.1） |

- **要求の一覧（`ANALYSIS-IdP.requirement.md`）の RFC 9068 の節（11 節）で、ほかのテストが測っていなかった行を埋める**（`client_id`・`scope` は `RT-584.1`、`typ` は `RT-302.1`・`RT-486.6`、署名と `alg=none` は `TC-6.4`、鍵の `alg` は `RT-571.2`、エラーの形は `RT-196.6`）
- **署名し直す鍵は、この認可サーバの RS256 の鍵（構成ファイルの `RsaPfxFilePath`。同梱のテスト用の鍵）**。**署名が正しくても中身で断ることを測る**ので、中身を変えずに署名し直したものが通ることを対照にする（`RT-571.2` と同じ部品の考え方）
- **直す前に落ちることを確かめた**：資源の側の `iss` の確かめを一時的に外すと `RT-588.2` が両版で落ち、`exp` の確かめだけを外しても両版で落ちた
- **`aud` に当たる行**（RFC 9068 §2.2.3・§3・§4 の `aud`・§5）**は「測らない（設計）」**（人の判断。#588）なので、資源の識別子としての `aud` は測らない

##### CIBA の署名した要求の使い切り（`RT-587.*`。#587）

| | 測ること |
|---|---|
| **`RT-587.1`** | **両版で、まったく同じ署名した要求を同時に 8 本送ると、使い切りの確かめを通る（`unknown_user_id`）のは 1 本だけで、ほかは `invalid_request` になること**（CIBA Core §7.1.1）。内訳は観測にも残す |
| **`RT-587.2`** | **両版で、あるクライアントが使った `jti` を、ほかのクライアント（`TestClient4_4`）が自分の要求に使っても断られず、そのクライアントの 2 回目は断られること** |
| 単体テスト `CibaJtiLedgerTests` | **記録を持つ期限は、要求の `exp` の 60 秒後**（60 分先の `exp` でも、Request Object のストアの期限（既定 300 秒）で消えない）。**`exp` を読めなければ期限を決めない** |

- **既定の login_hint は存在しない利用者**なので、使い切りの確かめを通った要求は `unknown_user_id` になり、通知は出さない（`RT-234.3` と同じ見分け方）
- **直す前に落ちることを確かめた**：直す前の実装（a1f29dfe の `CmnCibaEndpoint.cs`）で、`RT-587.1` は net10.0 で 6 本、net48 で 7 本が通り、`RT-587.2` は (2) が `invalid_request` で落ちた
- **記録を持つ長さは E2E では測れない**（以前の期限 300 秒を待つことになる）ので、単体テストで測る

##### 預ける要求の数の上限（`RT-511.*`。#511）

| | 測ること |
|---|---|
| **`RT-511.1`** | **期限の内に預けた要求の数が上限（`RequestObjectMaxCount`）に当たると、`/par` は `503` ＋ `Retry-After`（1〜60 秒）で断り、上限を超えて預けない。`/ros` も本文を読む前に `503` で断る。外部の `request_uri` を付けた `/authorize` は、取りに行かずに `temporarily_unavailable` のエラー画面で断る（RP へ返さない）** |
| 単体テスト `RequestObjectDepositTests` | **境目（上限ちょうどで断る）・待つ秒数（60 秒と期限の短いほう）・0 は上限なし・未設定は 10000 件・CIBA の `jti` の記録（`ciba:`。#587 で汎用の表へ移したので、切り替えの直後に残る行だけ）は数えない（`mem`）・`/ros` は口ごとのレート制限の対象** |

- **`RT-511.1` は、既定の通しでは Skip する。** **上限は全体に効く**ので、埋めると、期限（300 秒）まで、並行して走るほかのテストの PAR・`/ros` も断られる。**上限を小さく（200 件以下）して、単独で回す**：
  ```powershell
  $env:RequestObjectMaxCount = '50'
  .\2_RunAllTests.ps1 -Launch -Filter RequestObjectDepositLimitTests
  Remove-Item env:RequestObjectMaxCount
  ```
- **件数を数える SQL**（期限の内で、キーに `:` を含まない行。`RequestObjectProvider.CountLiveDeposits`）は、**3 方言（`sql`・`ora`・`npg`）でも `RT-511.1` を回して確かめた**
- **`/ros` のレート制限は、送信元ごと（`RateLimitPerIpPermits`）だけで数える**（本文の JWT の `iss` は、署名を確かめる前なので数えない）。**既定の通しは送信元ごとの上限を 0 にしている**ので、E2E では測らず、単体テストで対象の口に入っていることを測る

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に、上限なく預けられたこと** | 直した後のコードでしか回していない（Issue の現象は、コードを読んで確かめた） |
| **同時に来た要求で、上限を超えること** | 数えてから預けるまでに錠を取らない（上限は目安）。超える数は測っていない |
| **CIBA の要求が、保管が埋まっていても通ること** | 単体テストで、CIBA の `jti` の記録を数えないことだけを測った（#587 で、CIBA の `jti` の記録はこの保管に書かなくなった） |
| **期限が切れて空いた後に、また預けられること** | 300 秒待つ必要がある |
| **`/ros` の送信元ごとのレート制限が `429` を返すこと** | `RT-305.6` と同じく、既定の通しでは送信元ごとの上限を 0 にしている |
| **SQL Server の作成時刻（`smalldatetime`。分の精度）で、期限の境目の行を数えるか** | 分の精度で丸められるので、期限の境目の数え方は 1 分ほどずれうる（上限は目安） |

##### 預ける要求の大きさ（`RT-513.*`。#513）

| | 測ること |
|---|---|
| **`RT-513.1`** | **預ける値が 4000 文字を超える要求（`state` が 4500 文字）も、PAR（秘密を持たないクライアント）と `/ros` が預かり、その `request_uri` で認可コードと同じ `state` が返る** |
| **`RT-513.2`** | **上限（`RequestObjectMaxLength`。既定 65536 文字）を超える要求（`state` が 70000 文字）は、PAR が `413`（RFC 9126 §2.3。本文は `invalid_request`、理由は大きさ）、`/ros` が `invalid_request_object`（400）で断る** |
| 単体テスト `RequestObjectDepositTests` | **境目（上限ちょうどは通す）・0 は上限なし・未設定と数でない値は 65536 文字** |

- **方言の差は、`-UserStoreType` を替えて同じテストを回して測る**（`mem`・`sql`・`ora`・`npg` で回した）。**`mem` だけの通しでは、直す前も通る**
- **4500 文字は、Oracle の型を指定しないパラメタの境目（4000 文字）を超える長さ**にした（`RequestObjectProvider` は Oracle に NCLOB として渡す）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に、Oracle・PostgreSQL で 500 になったこと** | 一時的なテストで確かめた（#513 の本文）。コミットしたテストは、直した後のコードでしか回していない |
| **外部の `request_uri` で、上限を超える Request Object を取りに行ったとき** | 取りに行く先を立てていない。`/ros` と同じ `RegisterRequestObject` で断る |
| **NCLOB・text の列の大きさの限界** | 上限（既定 65536 文字）の内でしか預けない |
| **ほかの 2000 文字の列（`AuthenticationCode`・`RefreshToken`・`CustomizedConfirmation` の `Value`）** | #513 の外。**#514 で広げた**（`RT-514.*`） |

##### 管理者の利用者の編集で、検証に失敗したら、エラーを付けて出し直す（`RT-517.*`。#517）

| | 測ること |
|---|---|
| **`RT-517.1`** | **利用者名（65 文字）とメアド（257 文字）の検証に失敗すると、リダイレクトせずに（HTTP 200）、入力した値と、それぞれの欄のエラーを付けて出し直し、利用者は変えない。出し直した画面から、正しい値で更新できる** |

- **以前は、エラーを足してから編集の画面へリダイレクトしていた**ので、エラーが捨てられていた（両版）
- **利用者名の形（`UserIdentifier.IsValidUserName`）で断るときは、以前から出し直していた**（検証に成功した側の分岐）

###### 測っていないこと

| | なぜ |
|---|---|
| **出し直した画面の、ロールのチェック** | **送った選択のまま出す**ようにしたが、チェックの状態は読んでいない（E2E の部品にチェックボックスを読むものが無い） |
| **id が無い・消された利用者の編集で、検証に失敗したとき** | 一覧へリダイレクトする（出し直す利用者が無い）。測っていない |

##### 列の幅を超えるメアドを、入力の画面で断る（`RT-515.*`。#515）

| | 測ること |
|---|---|
| **`RT-515.1`** | **メアドの変更で、257 文字のメアドは入力の画面で断り（確認のメールを送らない）、256 文字のメアドは確認のリンクで変えられる**（境目） |
| **`RT-515.2`** | **サインアップで、257 文字のメアドは入力の画面で断り、利用者を作らない** |
| **`RT-515.3`** | **管理者の利用者の作成と編集で、257 文字のメアドは検証で断り（Email の欄にエラーを出す）、利用者を作らない・メアドを変えない**（編集の画面は、#517 で、検証の失敗をエラーを付けて出し直すようになった） |

- **画面の検証（`[StringLength(Const.MaxLengthOfEmail)]`）で断るので、ストアの方言によらず同じになる**（`mem`・`sql`・`ora`・`npg` で回した）
- **直す前の振る舞い**（#515 の本文の一時的なテスト）：DB のストアでは、メアドの変更のリンクを踏むと 500（net48 版はエラー画面への 302）。`mem` は長いメアドのまま変わった

###### 測っていないこと

| | なぜ |
|---|---|
| **ID 連携（OIDC・SAML2 の上流）から受けた、256 文字を超えるメアドで利用者を作る経路** | **画面を通らないので、この検証は効かない**（#515 では扱わない。人の決め）。**#516 で直した**（下の節） |
| **直す前に落ちること** | 一時的なテストで確かめた（#515 の本文。メアドの変更だけ）。サインアップ・管理者の画面は、直す前を測っていない |

##### ID 連携・外部ログインで受けた、長いメアド・名前・連携の鍵（単体テスト `UserIdentifierTests`。#516・#518）

| | 測ること |
|---|---|
| **単体テスト `UserIdentifierTests`** | **上流の名前は 64 文字まで使い、超えるか使えなければメアドの「@」より前、それも 64 文字を超えれば作らない（null）。メアドは 256 文字ちょうどまで入り、257 文字は入らない**（`NewUserNameFromExternal`・`IsWithinMaxLengthOfEmail` の境目） |
| **単体テスト `UserIdentifierTests`（#518）** | **連携の鍵（`sub`・`NameID`・外部ログインの鍵）は 256 文字ちょうどまで入り、257 文字は入らない**（`IsWithinMaxLengthOfProviderKey` の境目） |

- **E2E の `RT-516` は無い。** **上流（`container/E2E` の `upstream`・スタブ）も MPAS なので、画面で同じ上限（#515）を持ち、長いメアド・名前を返させる手段が無い**（Keycloak も列の幅は 255 文字）。
  上流のコンテナに長いメアドの利用者を作る E2E は、**コンテナを今の版で発行し直すと前提が崩れる**ので足さなかった（#516 の人の決め）
- **断る画面への経路は、手で確かめた**：#515 より前に発行した上流のコンテナ（管理者の画面で長いメアドの利用者を作れる）に 257 文字のメアドの利用者を作り、一時的なテストで連携した。
  **`mem`・`sql`・`ora`・`npg` × 両版 × OIDC・SAML2 で、理由の画面（HTTP 200）で断り、サインインしない。256 文字は連携できる**（#516 の完了コメント）。**直す前は、DB のストアでは 500（net48 版はエラー画面への 302）、`mem` は長いメアドのまま作っていた**（#516 の本文の後の一時的なテスト）

###### 測っていないこと

| | なぜ |
|---|---|
| **画面の経路の回帰（E2E）** | 上の理由で、長い値を返す上流が無い。**判定の部品の境目は単体テストで測る** |
| **名前が 64 文字に収まらずに断る経路** | 上流は常に 64 文字以内の名前を返すので、手でも届かない（単体テストだけ） |
| **外部ログイン（Google などの外部サービス）** | 測る足場が無い。判定の部品と呼び方は ID 連携と同じ |
| **連携の鍵が 256 文字を超えたときの画面の経路（#518）** | **手でも届かない**（上流の MPAS の `sub` は利用者 ID（GUID）で、SAML2 の `NameID` もメアド・利用者名の上限に収まる）。判定の部品の境目は単体テストで測り、呼ぶ箇所はメアドの確認の直後（利用者を引く前）と、ログインの管理で外部ログインを足す口（`ManageController`。外部ログインを引く前）に置いた（コードを読んで確かめた） |
| **既に結び付いている利用者で、上流のメアドが 256 文字を超えたとき** | 手でも測っていない（上流の利用者のメアドを、結び付けた後に長くする足場が無い）。**メアドの確認は、利用者を引く前に置いている**（コードを読んで確かめた） |

##### 同じ request_uri の認可要求を同時に送る（`RT-520.*`。#520）

| | 測ること |
|---|---|
| **`RT-520.1`** | **PAR に預けた同じ `request_uri` で、認可要求を同時に 10 回送っても、認可コードを返すのは 1 つだけ。ほかの 9 回は `invalid_request_uri` のエラー画面（RP へ返さない。500 にならない）** |
| **`RT-520.2`** | **Hybrid（`code id_token`）でも同じ。コード・id_token を返すのは 1 つだけ** |
| **`RT-520.3`** | **Implicit（`id_token token`）でも同じ。トークンを返すのは 1 つだけ** |

- **預けた要求は、認可応答を作り終えた時点で消す**（1 回の認可の中で何度も読むので、先に消せない。#188）。**消せた 1 つだけが応答を返す**（`RequestObjectProvider.Delete` が消せたかを返す。#332 と同じ形）
- **判定（`ConsumeRequestObject`）は 1 か所だが、呼ぶのは Code・Hybrid・Implicit の応答を作る 3 か所**なので、3 つとも通す（別モデルのレビューの指摘）
- **使い切りの判定はストアの書き込みに依る**ので、`mem`・`sql`・`ora`・`npg` で回した（`npg` は net10.0 版だけ）
- **net48 版は、直す前も起きなかった**（同じセッションの要求を 1 つずつ処理するため、と見ている。推測）

###### 測っていないこと

| | なぜ |
|---|---|
| **`/ros` で預けた `request_uri`** | **預け先・消し方・判定（`RequestObjectProvider`・`ConsumeRequestObject`）が PAR と同じ**なので、PAR で代表させた |
| **負けた要求が作った認可コード** | 誰にも渡らない（値を知る者がいない）ので、期限で消えるに任せる。外からは見えない |

##### fapi_ciba の登録の CIBA の要求は `binding_message` を求める（`RT-543.1`。#543）

| | 測ること |
|---|---|
| **`RT-543.1`** | **`/ciba_authz` : fapi_ciba の登録の要求で、`binding_message` が無い・空・空白だけなら、`invalid_request`（400）で断り、理由（`error_description`）は `binding_message` が要ること。** 対照として、`binding_message` の在る要求は、その理由では断らない（利用者の居ない `login_hint` なので、ほかの理由で断る）（FAPI-CIBA ID1 §5.2.2・CIBA Core §13） |

- **以前は、CIBA Core §7.1 の OPTIONAL のまま、`binding_message` の無い要求も受けていた。** FAPI-CIBA は「一意の認可の文脈を確かめるか、`binding_message` を求める」ことを求める。一意の認可の文脈は、仕様が形を決めておらず、MPAS には確かめる手段が無いので、`binding_message` を求める
- **エラー コードは、人の判断で `invalid_request`**（CIBA Core §13 の「必須のパラメタが無い」）。値が誤っているとき（制御文字。`RT-523.1`）は `invalid_binding_message` のまま。**制御文字の確かめが先**なので、改行・タブだけの `binding_message` は `invalid_binding_message` になり、`invalid_request` になるのは、無い・空・制御文字でない空白（半角空白など）だけのとき（別モデルのレビューの指摘。改行だけの値は `RT-523.1` の改行を含む値と同じ分岐）
- **`binding_message` の無い要求を断る前に、`jti` は使い切りの記録に書かれる**（後段のほかの確かめと同じ。直した要求は新しい `jti` で作り直す前提）
- **CIBA は fapi_ciba の登録にしか許していない**（`ClientModePolicy`）ので、実際にはすべての CIBA の要求に当たる。同梱の自己テストの CIBA は 4 文字の `binding_message` を付ける。適合性テストの FAPI-CIBA のプランは、送信箱の記録（231 件）のすべてに `binding_message` を付けていた（受け付けた要求だけが残るので、断られる要求を送るモジュールが無いことは推測）
- **期待値の変更**：`RT-294.56` は、`client_notification_token` も `binding_message` も無い要求を受けることを測っていたので、`binding_message` を入れ、`client_notification_token` が無いことだけを測るようにした。`RT-328.1` の要求にも `binding_message` を入れた（入力だけ。検証は変えていない）
- **直す前に落ちることを確かめた**：`CmnCibaEndpoint.cs` を直す前の版に戻すと、`RT-543.1` は両版とも、`binding_message` の無い要求が先へ進んで `unknown_user_id` になり、落ちた
- **判定の位置**：`binding_message` の確かめは、署名した要求の `aud`・`exp`・`nbf`・`jti`・寿命の確かめより前にある。`binding_message` を入れずにほかの理由の拒否を測るテストが、この確かめで先に断られて「通って」いないかを見た（CIBA の要求を作る部品 `RequestObjectBuilder.CreateCibaAsync` は既定で `binding_message` を入れる。自前で組み立てるのは `RT-294.56`・`RT-328.1` だけで、どちらも受けることを測る）

##### CIBA の binding_message の制御文字（`RT-523.*`。#523）

| | 測ること |
|---|---|
| **`RT-523.1`** | **`/ciba_authz` : NUL・改行（LF・CR）・タブ・DEL・C1 制御文字を含む `binding_message` は、ストアによらず `invalid_binding_message`（400。CIBA Core §13）で断る。制御文字の無い `binding_message`（ASCII でない文字を含む）は、その理由では断らない** |

- **以前は、PostgreSQL のストアだけ、NUL 文字で保管のところ（`CibaData.UnstructuredData`）が 500 になっていた**（ほかのストアは受けて、認証デバイスへの通知に載せていた）
- **`binding_message` は、認証デバイスの画面と通知に出す平文**（CIBA Core §7.1）なので、**制御文字（Unicode の Cc）を含めば断る**（`CmnCibaEndpoint`。改行・タブも断る）
- **確かめは要求を読むところ（利用者を引く前）**なので、利用者の居ない `login_hint` で測る（端末の登録・プッシュ通知は要らない）

##### 認証デバイスの受け口の長い値（`RT-522.*`。#522）

| | 測ること |
|---|---|
| **`RT-522.1`** | **`/SetDeviceToken`・`/ciba_result` : 保存する列の幅（2000 文字）ちょうどの `device_token` は受け（200）、1 つ超える長さと 70000 文字は 400 で断る。列の幅（800 文字）ちょうど・1 つ超える長さ・70000 文字の `auth_req_id` は、無い要求として 400 で断る（500 にしない）** |

- **以前は、Oracle・PostgreSQL のストアだけ 500 になっていた**（`Users.DeviceToken` は SQL Server が `nvarchar(max)`、Oracle・PostgreSQL が 2000 文字。Oracle は 4000 文字を超える文字列のパラメタを例外にする）
- **`device_token` の上限は、最も狭い方言の列の幅**（`Const.MaxLengthOfDeviceToken`。**DDL は変えていない**）。**SQL Server・`mem` でも 2000 文字を超えると 400 になる。** 定数と DDL の一致は、単体テスト `DeviceTokenLengthTests` で測る
- **`auth_req_id` は、列の幅を超えたら引かずに「無い」とする**（`CibaProvider.ReceiveResult`。`ReceiveTokenReq` と同じ。#331）
- **既定の利用者の行（`DeviceToken`）を書く**ので、`CibaTests.DeviceCollection` に入れた（CIBA の宛先を確かめる `EX-8.*` と並べて走らせない）

##### 長い scope のデバイス認可の要求（`RT-521.*`。#521）

| | 測ること |
|---|---|
| **`RT-521.1`** | **`/device_authz` : `openid email` に知らない scope を並べて、保管の列の幅（256 文字）を超える長さ・70000 文字にした `scope` を、500 にせずに受け（200 と `device_code`）、利用者が承認すると、発行できる scope（`openid email`）のトークンが出る。知らない scope はトークンに入らない** |

- **以前は、要求の scope をそのまま、`client_id` と組の JSON で `DeviceAuthZData.TempData`（3 方言とも 256 文字）に入れていた**ので、DB のストアでは長い `scope` で列の幅を超え、500 になっていた
- **保管するのは、発行する scope だけ**（`DeviceAuthZProvider.CreateTempData`。`Helper.FilterSupportedScopes` で、`scopes_supported` と登録の範囲に絞る）。**認可コードを作るとき（`GetCode`）も同じ絞り込みを通るので、発行する scope は変わらない**。**DDL は変えていない**
- **絞っても列の幅を超える**（登録の `client_id` が 220 文字ほどより長い）**なら、`invalid_request`（400）で断る**（ストアによらず同じ。`mem` にも列の幅を当てる）。**種データのクライアントでは当たらないので、E2E では測っていない**（境目は単体テスト `DeviceAuthZTempDataTests` で測る）

##### 長い scope の認可要求への同意（`RT-524.*`。#524）

| | 測ること |
|---|---|
| **`RT-524.1`** | **`openid` に知らない scope を並べて 1024 文字・1025 文字にした `scope` で、同意の画面（`prompt=consent`）で同意すると、500 にも例外のエラー画面にもならず認可コードが返る。同意の記録（`/Manage/ConsentGrants`）に知らない scope は入らない。知らない scope を足した `prompt=none` の要求は、同意を取り直さずに認可コードが返る** |

- **以前は、要求の scope をそのまま同意の記録（`ConsentGrant.Scopes`。3 方言とも 1024 文字）に書いていた**ので、DB のストアでは列の幅を超えて、同意したところで 500 になっていた（net48 版は例外のエラー画面）。**記録は前に同意した scope と合わせるので、要求が 1024 文字でも超えた**
- **同意の判定と記録は、発行する scope（`Helper.FilterSupportedScopes`。`scopes_supported` と登録の範囲）だけで行う**（`ConsentProvider`）。発行する scope だけなら、全部を合わせても列に収まるので、**DDL は変えていない**
- **知らない scope は、足しても同意を取り直さない**（以前は、足すたびに同意の画面を出し直し、`prompt=none` なら `consent_required` だった）。**発行しない scope なので、取り直す意味が無い**（RFC 6749 §3.3 は、認可サーバが要求の scope の一部を無視してよいとする）
- **記録する値が空なら書かない**（発行する scope が 1 つも無い要求。空の値は Oracle で NULL になり、列の NOT NULL に当たる）。**記録が無いままなので、次も同意を求める**
- **知らない scope の印は、実行ごとに変える**（DB のストアは実行をまたいで記録が残るので、前の実行の値と取り違えない）

##### software_statement の文字列でない aud（`RT-526.*`。#526）

| | 測ること |
|---|---|
| **`RT-526.1`** | **動的登録の口 : 署名の合う `software_statement` の `aud` がオブジェクト・数なら、500 にせず `400` ＋ `invalid_software_statement` で断る。`aud` が issuer の文字列なら受け、issuer と文字列でない値の混ざった配列も受ける** |

- **以前は、`aud` の照合（`IdTokenAudience.Matches`）が `(string)` で変えようとして例外になり、両版で 500 になっていた**（`aud` がオブジェクトのとき、配列の中にオブジェクト・配列があるとき）
- **文字列でない `aud` は一致しないとして扱い、配列の中の文字列でない要素は飛ばす。** 数・真偽は、以前は文字列に変わって比べられていたが、RFC 7519 §4.1.3 の `aud` は文字列（StringOrURI）かその配列なので、一致させない
- **同じ部品を、ID 連携（OIDC）で上流の ID トークンの `aud` を照合するところでも使う。** 上流（MPAS・Keycloak）は `aud` を文字列で出すので、E2E では測れない。**部品の境目は単体テスト `IdTokenAudienceTests` で測る**（直す前の版では 15 件のうち 6 件が落ちた）

##### 利用者名・メアドの無いサインイン（`RT-525.*`。#525）

| | 測ること |
|---|---|
| **`RT-525.1`** | **サインインの画面に、`Email`（利用者名またはメアド）の欄の無い送信・空の `Email`・空白だけの `Email` を、正しいパスワードで送っても、`Email` もパスワードも空で送っても、500 にも例外のエラー画面にもならず、サインインの画面にサインイン失敗のエラーを出す。** 正しい `Email` なら入れる（対照） |

- **以前は、`Email` が null のまま利用者を引き、例外になっていた**（net10.0 版は 500、net48 版は例外のエラー画面）。**欄の無い送信だけでなく、空の欄（既定の束ね方で null になる）でも起きていた**ので、ふつうの画面で利用者名を入れずに送っても起きた
- **`Email` に `[Required]` は付けない。** ID 連携・FIDO2 のサインインは、同じ画面の POST で `Email` を送らないか、任意の `login_hint` として送るため。**通常のサインイン（`submitButtonName=normal_signin`）の分岐だけで断る**
- **エラーの文言は、利用者が居ないときと同じ**（`Login_Error`。利用者の有無を見分けさせない）
- **`Email` もパスワードも空の送信は、以前はエラーを出さずに画面を出し直していたが、`Login_Error` を出すようになった**（パスワードだけが空のときは、従来どおりエラーを出さない）
- `RT-488.16` に、`Email` の無い送信を戻した（#488 では #525 のために外していた）
- **net10.0 版の Razor は、ASCII でない文字を文字参照（`&#x...;`）で書く**ので、画面の文言は戻してから探す

##### 読めない入力（`RT-488.*`。#488）

**口 × 値の種類の表は `ANALYSIS-IdP/ANALYSIS-IdP.testcase.md` の 2.4 節**にあり、各マスから既存のテストか `RT-488.*` を指す。ここでは `RT-488.*` だけを挙げる。
**判定は落ちないこと・形が崩れないことだけ**で、**受けてよいか（断るべきを受ける）は見ない**。

| | 測ること |
|---|---|
| **`RT-488.1`** | **`/token`** : 崩れた Basic 認証のヘッダ、各値の NUL・制御文字、70000 文字、同じ引数の 2 回 |
| **`RT-488.2`** | **`/revoke`・`/introspect`** : `token`・`token_type_hint` の NUL・制御文字・70000 文字・2 回 |
| **`RT-488.3`** | **`/ciba_authz`** : 型の違う `requested_expiry`、NUL、JWT でない・70000 文字・2 回の `request` |
| **`RT-488.4`** | **`/ciba_authz`（保管まで届く要求）** : `client_notification_token` の 800・801・1024 文字（CIBA Core §7.1 の上限）と同じ値の 2 回、NUL（#523 で戻した）・制御文字・非 ASCII の `binding_message` |
| **`RT-488.5`** | **`/device_authz`** : 保管の列（`DeviceAuthZData.TempData` の 256 文字）の幅ちょうど・1 つ超える長さ・70000 文字の `scope`（#521）、NUL、2 回 |
| **`RT-488.6`** | **`/par`** : 各値の NUL・制御文字、2 回 |
| **`RT-488.7`** | **動的登録** : 型の違うメタデータ、読めない本文、70000 文字の本文、257 文字の `client_id` のパス（`ClientRegistrationTests`） |
| **`RT-488.8`** | **`/userinfo`** : 崩れた `Authorization` ヘッダ |
| **`RT-488.9`** | **通知の受け口**（`/SetDeviceToken`・`/ciba_result`・`/2fa_result`） : 値が無い、NUL、70000 文字（`/SetDeviceToken`・`/ciba_result` は #522 で戻した）、2 回。**既定の利用者の行（`DeviceToken`）を書くので、クラスごと `CibaTests.DeviceCollection` に入れた**（#522） |
| **`RT-488.10`** | **`/authorize`** : 型の違う `max_age`・`claims`、読めない `id_token_hint`、NUL・制御文字、同じ引数の 2 回、同意を記録する列の幅（1024 文字）ちょうどと 1 つ超える `scope` への同意（`prompt=consent`。#524） |
| **`RT-488.11`** | **`/end_session`** : 読めない `id_token_hint`、NUL、2000・2001 文字の `post_logout_redirect_uri` |
| **`RT-488.12`** | **`client_assertion`（`/revoke`）** : 署名を合わせ、型の違うクレーム・無いクレーム。読めない payload、70000 文字 |
| **`RT-488.13`** | **JWT Bearer の `assertion`（`/token`）** : 署名を合わせ、型の違うクレーム。読めない payload |
| **`RT-488.14`** | **DPoP の証明（`/token`）** : 署名を合わせ、型の違うクレーム・無いクレーム。読めない payload、ヘッダの 2 つ、70000 文字 |
| **`RT-488.15`** | **Request Object** : 署名を合わせ、型の違う値を `/ros`・`/par` に預け、預かったものはその `request_uri` の `/authorize` まで送る |
| **`RT-488.16`** | **サインインの画面** : 外の・`javascript:`・NUL・2000 文字の `ReturnUrl`（GET と POST）、70000 文字・NUL のパスワード、`Email` の 2 回・`Email` の無い送信（#525 で直してから戻した） |
| **`RT-488.17`** | **同意の画面の POST** : 送り先の認可要求のクエリに、NUL・型の違う値・2 回の引数を足す |
| **`RT-488.18`** | **デバイスの承認（`/device_verify`）** : 書式の違う・NUL・空の `user_code`、10 文字・11 文字（`DeviceAuthZData.UserCode` の幅 10）・70000 文字、2 回 |
| **`RT-488.19`** | **2FA** : 数字でない・桁の違う・NUL・70000 文字・2 回のコードと回復コード（net10.0 版だけ。`TwoFactorTests`） |
| **`RT-488.20`** | **SAML（`/saml2request`）** : base64 でない・deflate で戻せない・XML でない `SAMLRequest`、NUL の `RelayState`・`SigAlg`、2 回（HTTP-Redirect）、70000 文字の `RelayState`（HTTP-POST） |
| **`RT-488.21`** | **FIDO2 の登録** : 70000 文字・NUL・配列・JSON でない attestation、数でない `sequenceNo`（net10.0 版だけ。`WebAuthnTests`） |
| **`RT-488.22`** | **動的登録の `software_statement`** : 署名を合わせ、型の違うクレーム（`ClientRegistrationTests`。`aud` がオブジェクトの値は、#526 で直してから戻した） |

- **判定**（`Infrastructure/UnreadableInput`）：**JSON の口**は、500 にならない・リダイレクトにならない（net48 版は例外をエラー画面への 302 にする）・断るならエラー応答の形。**画面の口**は、正当な断りでもリダイレクトするので、**500 と、例外のエラー画面（`/Error/Index`）へのリダイレクトだけ**を落とす（`SendScreenAsync`）
- **サイトの操作ログのエラーの行（`[ERROR]`・`[FATAL]`）の増えは観測**（合否に入れない）。既定の配置（`C:\root\files\resource\MultiPurposeAuthSite\Log`）でなければ読まない
- **署名を合わせる**のは、署名の確かめで先に断られると、中の値を読む処理に届かないため。`RT-488.12` は、型の合う `client_assertion` が通ること（対照）も観測する
- **`mem`・`sql`・`ora`・`npg` で回した**（列の幅の境界はストアに依る）。`npg` は net10.0 版だけ
- **サーバが MPAS の手前で断るもの**（net48 版の長いパス・クエリ・NUL のパス、70000 文字のヘッダ）は、500 にならないことだけを見る。**応答の前に接続を切られたことも、断られたとする**（Kestrel はヘッダの上限を超えると 431 を返して接続を閉じるので、送り終える前に閉じられると、応答を読めずに接続のリセットになる。通しの負荷でまれに起き、`RT-488.14` が落ちた。#527）

###### 測っていないこと

| | なぜ |
|---|---|
| **500 になった値**（`/device_authz` の長い `scope`、Oracle・PostgreSQL の通知の受け口の長い値、PostgreSQL の NUL の `binding_message`、同意を記録する列の幅の `scope`、`Email` の無いサインイン、`aud` がオブジェクトの `software_statement`） | **テストに入れずに起票した**（#521〜#526）。直したら、その Issue の RT で測る |
| **署名の合う `id_token_hint` の、型の違うクレーム** | OP の鍵でしか作れない（署名の合わない JWT の payload の崩れは `RT-488.10`・`.11` で測る） |
| **DPoP の証明のヘッダの `jwk` の型の違い** | テストの部品がヘッダを作る |
| **受けてよいか（断るべきを受ける）** | #488 の外（#469・#486・#487）。**受けたものは観測に残した**（JWT Bearer の配列の `scope`、Request Object の文字列の `max_age`、閉じていない JSON の動的登録など） |
| **SAML の XML の中身（署名・要素）** | #484 |

##### 状態遷移・並行（`RT-483.*`。#483）

**「状態 × 出来事」の表は `ANALYSIS-IdP/ANALYSIS-IdP.testcase.md` の 2.3 節**にあり、各マスから既存のテストか `RT-483.*` を指す。ここでは `RT-483.*` だけを挙げる。

| | 測ること |
|---|---|
| **`RT-483.2`** | **同じ `client_assertion`（同じ `jti`）で `/revoke` を同時に 10 回呼んでも、認証が通るのは 1 つだけ**（OIDC Core 1.0 §9） |
| **`RT-483.3`** | **同じ DPoP の証明（同じ `jti`）で `/userinfo` を同時に 10 回呼んでも、通るのは 1 つだけ**（RFC 9449 §11.1） |
| **`RT-483.4`** | **トークンを受け取った後の `auth_req_id` でポーリングすると、400 の `invalid_grant`**（CIBA Core §11） |
| **`RT-483.5`** | **拒否した `device_code` で、`access_denied` の後にもう一度ポーリングしても、トークンを出さず、待たせる応答（`authorization_pending`・`slow_down`）にも戻らない**（2 回目の値は観測） |
| **`RT-483.6`** | **拒否した `auth_req_id` も同じ**（CIBA Core §11） |
| **`RT-483.7`** | **別のクライアントが自分の資格情報で出した `refresh_token` は 400 の `invalid_grant` で断り、出されたクライアントは、その後も更新できる**（RFC 6749 §6・§10.4、#421 と同じ考え） |
| **`RT-483.8`** | **`/end_session` でログアウトした後の `prompt=none` は、`id_token_hint`（ログアウトの前の ID トークン）を添えても、redirect_uri へ `login_required`**（OIDC Core §3.1.2.1・§3.1.2.6） |
| **`RT-483.9`** | **届かない受け口（閉じたポート）を登録した RP があっても、`/end_session` はログアウトを終え、受け口のある RP（`TestClient_26`）に `logout_token` を届ける**（Back-Channel Logout 1.0 §2.6・§2.8） |
| **`RT-483.10`** | **期限を過ぎた `device_code` は 400 の `expired_token`**（RFC 8628 §3.5。**`-ShortLifetimes` の回だけ**） |
| **`RT-483.11`** | **期限を過ぎた `auth_req_id` は 400 の `expired_token`**（CIBA Core §11。**`-ShortLifetimes` の回だけ**） |

- **同時に 2 回は、`mem`・`sql`・`ora`・`npg` で回した**（使い切りの判定はストアの書き込みに依る）。`npg` は net10.0 版だけ
- **`RT-483.9` は受信箱を使うので `RT-310.*` と同じコレクション**、**CIBA を使うものは CIBA のコレクション**に入れ、クラスを分けた（`StateTransitionTests`・`StateTransitionBackChannelTests`・`StateTransitionLifetimeTests`）
- **`RT-483.10`・`.11` はクラス名に `LifetimeTests` を含むので、ふだんの通しから外れる**（`RT-188.*` と同じ。`TESTCASES.md` に載らない）。`-ShortLifetimes` は `DeviceAuthZExpireTimeSpanFromSeconds`・`CibaExpireTimeSpanFromSeconds` も 2 秒にする

###### 測っていないこと

| | なぜ |
|---|---|
| **PAR の同じ `request_uri` を同時に送ること** | **net10.0 版で認可コードが 5〜8 回出た**（RFC 9126 §4・§7.3 に合わない）ので、テストに入れずに **#520** を起票した。**#520 で直し、`RT-520.1` で測る** |
| **鍵の入れ替えの最中に重なった要求** | ファイルの置き換えの瞬間を E2E で作れない。単体テスト `SigningJwkSetTests`（#407）が受け持つ |
| **DPoP の証明の寿命（`iat` の窓）** | 仕様が値を定めない |
| **`RT-483.9` で、届かない RP に先に送ったこと** | 送る順は外から見えない（トークンを出した順と見て、届かない RP を先に出している） |

##### id_token を暗号化する RSA の鍵の長さ（`RT-482.*`。#482）

| | 測ること |
|---|---|
| **`RT-482.1`** | **暗号化の RSA の鍵が 1024 ビットの fapi2 の登録は、認可コードの引き換えで 400（`unauthorized_client`。`error_description` に 2048）になり、トークンを出さない。2048 ビットの鍵なら、暗号化した id_token（JWE。5 つの部分）を出す** |

- **登録は管理画面で作る**（動的登録は `client_mode` を `normal` に決める）。**認証は EC の鍵（ES256 の `client_assertion`）** — 短い RSA の鍵は認証に使えない（#477）。**EC の鍵の欄は画面に無いが、追加のときは送れば保存される**
- **鍵はテストの中で作る**（短い鍵を構成ファイルに置かない。#477 と同じ）
- **判定は `CheckClientMode` の 1 か所**で、認可エンドポイント（Implicit・Hybrid）とトークン エンドポイントのすべての経路が通る

###### 測っていないこと

| | なぜ |
|---|---|
| **認可コードの引き換え以外の経路（更新・client_credentials・JWT Bearer・Implicit・Hybrid）** | **判定は同じ 1 か所**（`CheckClientMode`）なので、引き換えで代表させた。**id_token を出さない経路（client_credentials など）も断る**（人の決め。`13_CONFIGURATION.md`）。CIBA（`fapi_ciba`）は暗号化の鍵を読まないので当たらない |
| **mTLS で認証する登録** | net48 版は `-NetFxMtls` の準備が要る。**判定は認証の方法によらない** |

##### 長い要求の認可コード・refresh_token（`RT-514.*`。#514）

| | 測ること |
|---|---|
| **`RT-514.1`** | **`nonce` が 2100 文字・4500 文字の要求（PAR に預ける）にも、認可コードを出し、`code_verifier` で引き換えると ID トークンの `nonce` が同じ値で、refresh_token で更新できる** |

- **方言の差は、`-UserStoreType` を替えて同じテストを回して測る**（`mem`・`sql`・`ora`・`npg` で回した）。**`mem` だけの通しでは、直す前も通る**
- **refresh_token の中身は、引き換えた認可コードの中身（`nonce` を含む）から作る**ので、`RT-514.1` の引き換えは refresh_token の保管（`RefreshTokenDictionary.Value`）にも長い値を書く
- **Oracle は、値を NCLOB の型のパラメタで渡す**（`Data.OracleNClob`。#513 から共有にした）

###### 測っていないこと

| | なぜ |
|---|---|
| **直す前に、Oracle・PostgreSQL で 500 になったこと** | 一時的なテストで確かめた（#514 の本文）。コミットしたテストは、直した後のコードでしか回していない |
| **`CustomizedConfirmation.Value`（メアドの変更の確認待ち）の長い値** | **広げたが、E2E では測っていない**（画面の新しいメアドに長さの上限が無いので、長いメアドで 2000 文字を超えうる。別モデルのレビューで見つかった）。**長いメアドは、確かめた後の利用者の行（`Email` は 256 文字）で別に断られうる** |

##### 承認の画面に、クライアントのロゴ・ポリシー・利用規約を出す（`RT-427.*`。#427）

| | 測ること |
|---|---|
| **`RT-427.1`** | **同意の画面に、ロゴ（`img` の `src` が `logo_uri`）・ポリシー（`policy_uri`）・利用規約（`tos_uri`）へのリンクが出る**（OIDC Registration 1.0 §2）。リンクは `target="_blank" rel="noopener noreferrer"` |
| **`RT-427.2`** | **認可の要求から来たサインインの画面にも出る**（同意を記録した後は同意の画面が出ないため）。対照として、**`ReturnUrl` が無い・認可の口でない・登録の無い `client_id` のサインインの画面には出ない** |
| **`RT-427.3`** | **https でない値（`http:`・`javascript:`・`data:`）は出さない**（出すものが無いので、枠ごと出ない） |

- **出す情報は `Util.Sts.ClientDisplay` が作り、両版の部分ビュー `_ClientDisplayPartial.cshtml` が出す**（同意の画面は `ViewBag.ClientId`、サインインの画面は `ReturnUrl` の `client_id`。`ReturnUrl` が認可の口を指すときだけ）
- **管理画面・構成ファイルの登録は絶対 URI であることしか見ない**ので、**画面に出す側で https の絶対 URI だけに絞る**（#427 で決めた）。**動的登録は http・https の絶対 URI に限る**（#459。`RT-459.1`）
- **テスト用のクライアント**は `TestClient_48`（https の 3 つ）・`TestClient_49`（`http:`・`javascript:`・`data:`）。**E2E は HTML だけを見る**（URL は取りに行かない）
- **URL の境界は単体テスト `ClientDisplayTests`**（大文字の `HTTPS`・前後の空白は通す。スキーム相対・相対・利用者情報（`user:pw@`）を持つ URI は通さない。`ReturnUrl` が同じサイトの相対パスでなければ引かない）
- **出すものが何も無いクライアントでは、枠ごと出さない**
- 直す前の画面には、測る要素（`client-display` など）が無い（`RT-427.1`〜`.3` は落ちる）

###### 測っていないこと

| | なぜ |
|---|---|
| **ロゴの画像が実際に表示されること** | 画像は利用者のブラウザが取りに行く。E2E は HTML の `img` の `src` まで |
| **画面の見た目（大きさ・並び）** | 判定できない。ロゴは高さ 64px・幅 256px までに抑えた |

##### fapi2 の登録の client_credentials（`RT-424.*`。#424）

| | 測ること |
|---|---|
| **`RT-424.1`** | **fapi2 の `private_key_jwt` の登録（`TestClient_32`）は、DPoP の証明を添えて client_credentials を使え、`token_type` は `DPoP`、`cnf.jkt` を持つ**（FAPI 2.0 Security Profile §5.3.2.1 の NOTE 2。**NOTE 2 は、詳しい安全性の分析を経たのは認可コードと CIBA の流れだけ、とも添えている**）。対照として、**同じ要求で `client_assertion` の `aud` をトークン エンドポイントの URL にすると `invalid_client`**（**fapi2 に固有の分岐ではない**。normal の登録も同じ。RFC 10070 §4。`RT-398.1`） |
| **`RT-424.2`** | **fapi2 の `tls_client_auth` の登録（`TestClient2_2`）も、証明書で認証して client_credentials を使え、その証明書に縛られる**（`cnf.x5t#S256`。§5.3.2.1 の 6。RFC 8705 §3） |
| **`RT-424.3`** | **fapi2 の `client_secret_post` の登録（`TestClient_47`）は、秘密で認証できても `unauthorized_client`**（§5.3.2.1 の 6。開けたのは非対称の証明の行だけ） |
| **`RT-424.4`** | **fapi1 の `private_key_jwt` の登録（`FAPI1_PrivateKeyJwt_Client`）は、client_credentials を `unauthorized_client`**（開けたのは fapi2 だけ） |

- **判定は `ClientModePolicy` の表**（client_credentials を、`private_key_jwt`・mTLS・それ以外の 3 行に分けた。refresh_token の行と同じ形）
- **送信者の拘束（§5.3.2.1 の 4・5）は、認可コードと同じく登録の項目で強制する**（`dpop_bound_access_tokens` など。#346。`RT-346.4`・`.7`）。**fapi2 の登録だからといって、項目の無い登録に拘束を強いることはしていない**
- 直す前は、`RT-424.1`・`.2` が `unauthorized_client` で落ちた（表の行を戻した手元の版で、両版（`.2` は net10.0 版）で確かめた）
- **fapi1 には開けていない**（FAPI 1.0 Advanced は認可コードの流れを前提にする。#424 の範囲は fapi2）。**`FA-1.1` は fapi1 × `client_secret` を見る**（`Proof.Any` の行）ので、**非対称の証明の行の除外は `RT-424.4` で見る**

###### 測っていないこと

| | なぜ |
|---|---|
| **fapi2 の client_credentials で、受ける `client_assertion` の alg を絞ること**（§5.4.1） | クライアント認証の段の判定で、グラントによらない（#395）。このテストは PS256 で送る |
| **net48 版の mTLS** | 証明書の準備が要る（`-NetFxMtls`）。判定は `CommonLibrary` で共通 |

##### PAR の `DPoP` ヘッダの鍵に、認可コードを縛る（`RT-365.*`。#365）

| | 測ること |
|---|---|
| **`RT-365.1`** | **PAR の要求に `DPoP` ヘッダを付けると、その `code` はその鍵の証明でしか引き換えられない**（RFC 9449 §10.1。**別の鍵・証明なしは `invalid_grant`**。**断られた `code` はまだ使える**。**ヘッダを付けない PAR は、従来どおり縛られない**） |
| **`RT-365.2`** | **`dpop_jkt` と `DPoP` ヘッダの鍵が違えば、PAR で `400` ＋ `invalid_request`**（§10.1 はエラー コードを決めていない。**証明は正しく、要求が食い違っている**）。**同じなら受け付け、その鍵に縛る** |
| **`RT-365.3`** | **PAR の証明が通らなければ `400` ＋ `invalid_dpop_proof`**（壊れた証明・`/token` 宛ての証明・使い回した証明）。**ほかの理由で断った PAR では、証明を使い済みにしない** |

- **縛りの実体は、預ける中身の `dpop_jkt`**（`CmnRequestObjectEndpoint.BindDPoPProof` が書き込み、`AuthorizationCodeProvider` が読む）。`/token` 側は変えていない

###### 測っていないこと

| | なぜ |
|---|---|
| **`request`（JAR）の中の `dpop_jkt` との照合** | 預ける中身を作った後の同じ所で照合している（フォームの経路と同じ）。JAR を組むテストの補助は RT-229.3 に在るが、組み合わせは足していない |
| **`nonce` を要求する配備（`EnableDPoPNonce`）での PAR の `use_dpop_nonce`** | 既定の配備では要求しない。`/token` と同じ用途の nonce・同じ `OAuth2Error` の経路（`DPoP-Nonce` を付ける） |
| **`private_key_jwt`・mTLS のクライアント、`dpop_bound_access_tokens` を必須にした登録での PAR** | クライアント認証は従来の経路のまま。`DPoP` ヘッダの扱いは認証の方法によらない。適合性テストの `fapi2-sp-private-key-jwt-dpop`（`private_key_jwt`・`dpop_bound_access_tokens` の登録）で測る |
| **空の `dpop_jkt`（`dpop_jkt=`）と `DPoP` ヘッダの組み合わせ** | 指紋と一致しないので `invalid_request` で断る（`BindDPoPProof`）。ヘッダの無い空の `dpop_jkt` は、従来どおり縛らない（`AuthorizationCodeProvider.GetDPoPJkt` が空を「申告なし」と読む） |

##### 動的登録の `sector_identifier_uri`（`RT-364.*`。#364）

| | 測ること |
|---|---|
| **`RT-364.1`** | **中身（JSON の配列）に `redirect_uris` がすべて在れば、登録できる**（`201`。**一覧に余分な URI が在ってもよい**。**応答に `sector_identifier_uri` が返る**） |
| **`RT-364.2`** | **1 つでも無ければ `400` ＋ `invalid_client_metadata`**（OIDC Registration 1.0 §5）。**同じ中身で、在る URI だけを登録すれば `201`** |
| **`RT-364.3`** | **読めなければ `400` ＋ `invalid_client_metadata`**（置いていない URL・配列でない・文字列でない要素・`https` でない http） |
| **`RT-364.4`** | **同じ `sector_identifier_uri` で登録した pairwise のクライアント 2 つは、同じ利用者に同じ `sub` を返し、付けないクライアントと、同じ `sector_identifier_uri` の public のクライアント（先に `sub` を出させる）は別の `sub`**（OIDC Core 1.0 §8.1。ホストで揃えるのは pairwise だけ）。**管理画面で保存しても `sector_identifier_uri` が残り、`sub` も変わらない** |

- **相手の `sector_identifier_uri` は、`jwks_uri` と同じ静的配信のコンテナで用意する**（`Infrastructure.JwksUri.WriteRaw`。44305。**上がっていなければ Skip**）
- **名前は回ごとに乱数を付ける**（控えは URL ごとに 1 分残るので、回し直しで前の回の控えに当たらないように）

###### 測っていないこと

| | なぜ |
|---|---|
| **取りに行く上限（10 秒・64KB）** | 静的配信のコンテナは応答を遅らせられない。大きい中身は置けるが、通しの時間に見合わない |
| **リダイレクトで別の URL から返った中身を「読めない」にすること** | 静的配信のコンテナはリダイレクトを返さない（`SectorIdentifierProvider.GetStringAsync` の最終の URL の比べ。**net48 で最終の URL が取れるかも未確認**） |
| **`redirect_uris` の無い登録で断ること** | 登録の口から届かない見込み（`response_types` の既定が `code` で、先に `redirect_uris` が必須になる）。守りとして入れた |
| **`PUT` で `sector_identifier_uri` を変える・省く** | 全置換の扱いは `RT-307.9`〜`.13` と同じ経路（`Update` の 1. の群）。**変えると以降の `sub` が変わる**ことは `13_CONFIGURATION.md` に書いた |
| **認可の無い登録の要求では、取りに行かないこと**（`jwks_uri` も） | 取りに行ったかどうかは、応答からは分からない（どちらも `401` / `403`）。**コードで確かめた**（`MayWarmUpForRegister` / `MayWarmUpForUpdate`） |
| **設定ファイルの `sector_identifier_uri`** | 設定ファイルのクライアントを足すと、他のテストの前提が変わる（`Helper.GetRegisteredValue` は動的登録と同じ口） |

##### DPoP の縛りを前と後ろへ広げる（`RT-311.10`〜`.14`。#311 の段階 4）

| | 測ること | いつ回るか |
|---|---|---|
| **`RT-311.10`** | **認可要求の `dpop_jkt` で、`code` が鍵に縛られる**（§10） | いつでも |
| **`RT-311.11`** | **秘密を持つクライアントの `refresh_token` は、鍵に縛られない**（§5。**#367 で期待値を変えた**。以前は同じ鍵に縛っていた）。**更新で出る `access_token` は、その要求の証明の鍵に縛られる** | いつでも |
| **`RT-311.12`** | **`DPoP` スキームで来た要求には `WWW-Authenticate: DPoP` ＋ `algs`** で答える（§7.1） | いつでも |
| **`RT-311.13`** | **`/token` が `nonce` を要求する**（`use_dpop_nonce` ＋ `DPoP-Nonce`。§8） | **`-DPoPNonce`** |
| **`RT-311.14`** | **保護されたリソースが `nonce` を要求する**（§9）。**`/token` の nonce は通らない** | **`-DPoPNonce`** |

###### どれも「断った後、やり直せる」ことまで見る

**`RT-311.10`** は **断られた `code` が、正しい鍵でまだ引き換えられる**こと。
**`RT-311.11`** は、#367 の後は **鍵を作り直したクライアント（別の鍵・証明なし）も更新を続けられる**こと
（**秘密を持つクライアントの `refresh_token` は縛らない**。RFC 9449 §5）。
**`RT-311.13`** は **断られた `code` が、貰った `nonce` で引き換えられる**こと。

**縛りが「利用者を閉じ出す仕掛け」になっていないことを、そこで押さえる。**

###### 歯抜け（実測 2026/10/22）

| 壊すもの | 実測 |
|---|---|
| **`code` の `dpop_jkt` を見ない** | **`RT-311.10` だけが落ちる**（**4 件 / 成功 2 / 失敗 2**） |
| **`refresh_token` の縛りを見ない** | **`RT-311.11` だけが落ちる**（**4 / 2 / 2**） |
| **チャレンジのスキームを見ない**（常に `Bearer`） | **`RT-311.12` が落ちる**（**2 / 0 / 2**） |
| **`nonce` を見ない** | **`RT-311.13` と `RT-311.14` が落ちる**（**4 / 0 / 4**。`-DPoPNonce`） |
| **ローテーションで縛りを引き継がない** | **`RT-311.11` の (7) だけが落ちる**（**4 / 2 / 2**。**下の測り漏れ**） |

> **5 つめは、最初 1 件も落ちなかった。**
> **預ける payload が、もともと `cnf.jkt` を持っている**ので、
> **書き直さなくても縛りは残る** — **効くのは「縛っていない → 縛る」の乗り換えだけ**だった。
> **そのケース（`RT-311.11` の (7)）を足してから、落ちることを確かめた。**
>
> **#367 で、`RT-311.11` を「秘密を持つクライアントの `refresh_token` は縛らない」期待に改めた**ので、
> **上の 2 行（`refresh_token` の縛り）は、いまの `RT-311.11` には当たらない**（実測は #311 の時点のもの）。
> **公開クライアントの `refresh_token` は、いまも縛る。** **#506 で公開クライアントが更新できるようになったので、`RT-506.2` で測る。**

###### 測っていないこと

| | |
|---|---|
| **成功応答の `DPoP-Nonce`** | **載せていない**（RFC 9449 は SHOULD）。**窓が切れたときに 1 往復増える** |
| **`/register` の `use_dpop_nonce`** | **チャレンジのスキームと `DPoP-Nonce` は付く**が、**error は登録の側が決める**（`invalid_token`） |
| **`nonce` の窓の境目** | **5〜10 分の線そのものは測っていない**（**別の用途の値で断ることだけ**） |
| **インスタンスを増やした配備** | **`DPoPNonceSecret` を揃えれば効く**が、**複数インスタンスは測っていない** |
| **`dpop_jkt` を Request Object（JAR / PAR）で送る経路** | **読むようにしてある**が、**測っていない**（**クエリの経路で測っている**） |
| **デバイス / CIBA の `dpop_jkt`** | **その経路に `dpop_jkt` は無い**（認可要求がブラウザを通らない） |

###### 実測（2026/10/22）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-311.*`（単独。`mem`） | **24 件 / 成功 24 / 失敗 0**（**段階 1〜4 の 12 ケース × 2 構成**。**nonce を除く**） |
| **`-DPoPNonce`**（`mem`） | **4 件 / 成功 4 / 失敗 0**（`RT-311.13` / `RT-311.14`） |
| `mem`（既定の通し） | **755 件 / 成功 747 / 失敗 0 / Skip 8**（原本 **386 件**。**1 回目で 失敗 0**） |
| **方言（`sql` / `ora` / `npg`）** | **下の節**（**DDL は変えていないが、預ける値が長くなった**） |

###### DDL は増えていないが、方言を回す

**`code` には `dpop_jkt`、`refresh_token` には `cnf.jkt` が入る** ＝ **預ける値が長くなった。**
**Oracle の `Value` は `NVARCHAR2(2000)` 固定**なので、**溢れないことを実機で見る。**

**「DDL が増えたら方言」ではなく、「DB に書く値が変わったら方言」である。**

##### DPoP の証明の使い回しを断る（`RT-311.8` / `RT-311.9`。#311 の段階 3）

| | 測ること |
|---|---|
| **`RT-311.8`** | **一度使った証明は、二度と通らない**（`/userinfo` と `/token` の両方）。**新しい `jti` なら通る。** **検証に通らなかった証明の `jti` は、焼かれない** |
| **`RT-311.9`** | **台帳は鍵ごと**である（**別の鍵が同じ `jti` を使っても、互いを塞がない**） |

###### `RT-311.8` の 6 手

| | 期待 |
|---|---|
| (1) 証明を添えて `/userinfo` | **200** |
| (2) **同じ証明をもう一度** | **401** |
| (3) 新しい `jti` の証明 | **200**（**断りは「使い回し」に対するもので、トークンも鍵も壊れていない**） |
| (4) **`/token` で、同じ証明を 2 回**（**コードは取り直す**） | **1 回目は 200**、**2 回目は `invalid_dpop_proof`（400）** |
| (5) 同じ `jti` で、まず壊れた証明（`htu` が別の口） | **401** |
| (6) **同じ `jti`** で、正しい証明 | **200**（**焼けるのは通った証明だけ**） |

> **(4) でコードを取り直している**のは、**コードの使い回しで断られては、何を測ったのか分からない**ため。
> **(5)(6) は「記録を検証の最後に置いた」ことを測っている** —
> **先に記録すると、壊した証明を投げるだけで相手の `jti` を奪える。**

###### `RT-311.9` は「作りの選択」を測っている

**`jti` だけを台帳の鍵にすると、`jti` の値はクライアントが決めるので、
先に使われた値は他の相手が使えなくなる。**
**EC と RSA の 2 本のトークンで、同じ `jti` を使い**、
**どちらも通ることと、同じ鍵でなら断られることを、並べて見る。**

###### 歯抜け（実測 2026/10/22）

| 壊すもの | 実測 |
|---|---|
| **記録しない**（`TryRecord` が常に true） | **`RT-311.8` と `RT-311.9` の両方が落ちる**（**4 件 / 成功 0 / 失敗 4**）。**`.9` の最後の手（同じ鍵なら断る）も、台帳を見ている** |
| **`jti` だけを台帳の鍵にする** | **`RT-311.9` だけが落ちる**（**4 件 / 成功 2 / 失敗 2**。**「鍵が違えば塞がらない」で 401 になる**） |
| **検証の前に記録する**（`htm` / `htu` / `iat` を見る前） | **`RT-311.8` の「焼けるのは通った証明だけ」だけが落ちる**（**4 件 / 成功 2 / 失敗 2**） |

> **3 つめの歯抜けは、警告が 1〜2 件出る**（`if (false)` の後ろが到達不能になる）。
> **歯抜けの間だけ**なので、そのまま測ってよい。

###### 測っていないこと

| | |
|---|---|
| **窓を過ぎた行が消えること** | **掃除は最初の記録で 1 回走る**（`DELETE` は 3 方言とも流れている）が、**「6 分前の行だけが消える」ことは測っていない**（**時刻を進める手立てが無い**） |
| **同じ `jti` が同時に 2 本来たとき** | **主キーに任せている**が、**競走そのものは測っていない** |
| **インスタンスを増やした配備** | **`mem` では効かない**（**別のプロセスには記録が見えない**）。**表に持てば効く**が、**複数インスタンスは測っていない** |
| **`DPoP-Nonce` / `dpop_jkt` / `refresh_token` の縛り** | **段階 4 で入った**（`RT-311.10`〜`.14`） |

###### 実測（2026/10/22）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-311.*`（単独。`mem`） | **18 件 / 成功 18 / 失敗 0**（段階 1 の 4 ＋ 段階 2 の 3 ＋ 段階 3 の 2 ケース × 2 構成） |
| `mem`（既定の通し） | **749 件 / 成功 741 / 失敗 0 / Skip 8**（原本 **383 件**。**1 回目で 失敗 0**） |
| **方言（`sql`）** | **18 件 / 成功 18 / 失敗 0** |
| **方言（`ora`）** | **18 件 / 成功 18 / 失敗 0** |
| **方言（`npg`）** | **18 件 / 成功 9 / 失敗 0 / Skip 9**（**net48 は PostgreSQL を使えない**ので、その分は Skip） |

> **方言は回さなければならない**（**表が 1 つ増えている**）。
> **測るのは、新しい表に対する 3 つの口**である —
> **`INSERT`（初回）／ 一意制約の違反 → 存在確認（2 回目）／ `DELETE`（掃除）。**
> **掃除は最初の記録で走る**（前回の掃除の時刻の初期値が最小値）ので、**3 つとも通っている。**

> **パラメタの接頭辞を 1 か所に寄せた** — **Oracle だけ `:` である**。
> **`mem` と SQL Server では `@` のままでも動く**ので、**口ごとに書くと気付かずに残る。**

##### DPoP を保護されたリソースで照合する（`RT-311.5`〜`.7`。#311 の段階 2）

| | 測ること |
|---|---|
| **`RT-311.5`** | **縛ったトークンは、`Authorization: DPoP …` ＋ 証明（`ath` 付き）なら `/userinfo` で使える** |
| **`RT-311.6`** | **出し方を変えると断られる**（**6 通り**）。**最後に、正しい出し方なら また使える** |
| **`RT-311.7`** | **縛っていないトークンは、従来どおり `Bearer` で通る** |

###### `RT-311.6` の 6 通り

| 出し方 | 期待 |
|---|---|
| **`Bearer` で出す**（証明なし） | **401** |
| **`Bearer` で出すが、正しい証明を添える** | **401**（**スキームを見ている**） |
| **`DPoP` スキームだが、証明が無い** | **401** |
| **`ath` が、別のトークンの指紋** | **401** |
| **別の鍵（RSA）で署名した証明** | **401**（**署名は正しく、`cnf.jkt` と合わないだけ**） |
| **`htu` が別の口**（`/token` への証明） | **401** |

> **2 番目は、歯抜けで見つかった測り漏れ**である（下の「歯抜け」）。
> **証明を添えずに `Bearer` で出すのは、証明が無いから落ちる** —
> **スキームを見ているかどうかは、証明を添えて初めて分かる。**

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **照合しない**（`VerifyDPoPBinding` が常に true） | **`RT-311.6` が落ちる**（**6 件 / 成功 4 / 失敗 2**）。**`RT-311.5` と `RT-311.7` は通ったまま** |
| **`ath` を見ない** | **`RT-311.6` の「`ath` が別のトークン」だけが落ちる**（**6 件 / 成功 4 / 失敗 2**。**検証 3 で止まる**） |
| **スキームを見ない**（`Bearer` でも証明を受け取る） | **`RT-311.6` の「`Bearer` ＋ 正しい証明」だけが落ちる**（**6 件 / 成功 4 / 失敗 2**） |

> **3 つめは、最初は 1 件も落ちなかった** — **その出し方を測っていなかった**ためである。
> **ケースを足してから、落ちることを確かめた。**
> **歯抜けは「テストが何を見ていないか」を見つける道具**でもある。

###### 歯抜けを外したら、必ずビルドし直す

**`inj.py … off` はソースを戻すだけ**である。**戻した後にビルドしないと、
前のバイナリで測ることになる。**

**net48 は、ここで食い違う** — **`dotnet test` は net10.0 側を作り直すが、
IIS Express が配る net48 の出力は、前のビルドのまま**である。
**「core は通るのに netfx だけ落ちる」**という形で出る（**実際に 1 回踏んだ**）。

###### 測っていないこと

| | |
|---|---|
| **`WWW-Authenticate` のスキーム** | **段階 4 で `DPoP` にした**（`RT-311.12`） |
| **`/register` ／ CIBA ／ デバイス ／ 2FA の口** | **同じ判定を通している**が、**測っていない**（**`/userinfo` で測っている**） |
| **縛っていないトークンを `DPoP` スキームで出した場合** | **通る**（**実測 200**。仕様は明示していない）。**観測として記録し、判定にしていない** |
| **`jti` の使い回し** | **段階 3 で入った**（`RT-311.8` / `RT-311.9`） |

###### 実測（2026/10/21）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-311.*`（単独。`mem`） | **14 件 / 成功 14 / 失敗 0**（段階 1 の 4 ケース ＋ 段階 2 の 3 ケース × 2 構成） |
| `mem`（既定の通し） | **745 件 / 成功 737 / 失敗 0 / Skip 8**（原本 **381 件**。**1 回目で 失敗 0**） |
| 方言（`sql` / `ora` / `npg`） | **回していない** — **DDL も列も増えていない** |

##### DPoP で鍵の持ち主に縛る（`RT-311.1`〜`.4`。#311 の段階 1）

| | 測ること |
|---|---|
| **`RT-311.1`** | **Discovery が `dpop_signing_alg_values_supported` を広告する**（**`ES256` / `RS256` が在り、`none` は無い**）。**mTLS の広告はそのまま** |
| **`RT-311.2`** | **認可コードの `/token` に証明を添えると、`token_type` が `DPoP` になり、`cnf.jkt` が鍵の指紋と一致する** |
| **`RT-311.3`** | **証明が無ければ `bearer`**（`cnf` も無い）。**`refresh_token` の経路でも縛れる** |
| **`RT-311.4`** | **壊した証明は `invalid_dpop_proof`（400）で断る**（**6 通り**）。**断った要求は `refresh_token` を消費していない** |

###### 証明はテスト側で組む

**実装のコードは使わない**（`JwsSigner.SignDPoP`）。
**ヘッダに公開鍵（`jwk`）を入れ、`typ` を `dpop+jwt`** にして、**テスト用クライアントの鍵で署名する**
（既定は **ES256**。`SpRp_EcdsaPfxFilePath`）。

**`cnf.jkt` の期待値も、テスト側で独立に計算する**（`JwsSigner.DPoPJkt`。RFC 7638）。
**DPoP の鍵は登録が要らない** — **その場の鍵で縛られる。**

###### `htu` は広告された値を使う

**サーバは設定から `htu` を作る**ので、**Discovery の `token_endpoint` と同じ値**である。
**テストはそれを `htu` に入れ、叩く先だけ `ToLocalUrl` で読み替える**
（**開発では待ち受けの URL が設定と違うことが在る**）。

###### 壊し方（`RT-311.4`。実測 2026/10/21）

| 壊し方 | 断る根拠 |
|---|---|
| **`typ` が `JWT`** | §4.2（**別の用途の JWT を受けない**） |
| **`htm` が違う**（GET） | §4.3 |
| **`htu` が別の口** | §4.3 |
| **`iat` が古い**（10 分前） | §4.3 |
| **`jti` が無い** | §4.2 |
| **署名が合わない** | §4.3 |

> **`jwk` に秘密鍵が混ざった証明は、測っていない** —
> **ヘッダを後から書き替えると署名が合わなくなり、「署名が合わない」と区別が付かない**ためである
> （**実装では見ている**）。

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **`cnf` に `jkt` を書かない** | **`RT-311.2` と `RT-311.3` の「`cnf.jkt` が一致する」だけが落ちる**（**8 件 / 成功 4 / 失敗 4**。**`token_type` は `DPoP` のまま** — **印だけ付いて縛れていない状態**） |
| **`htu` を見ない** | **`RT-311.4` の「`htu` が別の口」だけが落ちる**（**8 件 / 成功 6 / 失敗 2**） |
| **`token_type` を切り替えない** | **`RT-311.2` と `RT-311.3` の `token_type` だけが落ちる**（**8 件 / 成功 4 / 失敗 4**。**`cnf.jkt` は入ったまま** — **クライアントが縛られたことに気付けない状態**） |

###### 測っていないこと

| | |
|---|---|
| **保護されたリソースでの照合** | **段階 2 で入った**（`RT-311.5`〜`.7`） |
| **`jti` の使い回し** | **段階 3 で入った**（`RT-311.8` / `RT-311.9`） |
| **`DPoP-Nonce` / `dpop_jkt` / `refresh_token` の縛り** | **段階 4 で入った**（`RT-311.10`〜`.14`） |
| **`iat` の窓の境目** | **5 分（過去）/ 1 分（未来）の線そのものは測っていない**（**10 分前で落ちることだけ**） |
| **device / CIBA の経路** | **証明は受けるようにしたが、測っていない**（**縛る必要が薄い経路**である） |

###### 実測（2026/10/21）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-311.*`（単独。`mem`） | **8 件 / 成功 8 / 失敗 0**（4 ケース × 2 構成） |
| `mem`（既定の通し） | **739 件 / 成功 731 / 失敗 0 / Skip 8**（原本 **378 件**。**1 回目で 失敗 0**） |
| 方言（`sql` / `ora` / `npg`） | **回していない** — **DDL も列も増えていない**（**トークンの中身と応答だけの変更**） |

##### ブラウザ経由でログアウトを伝える（`RT-310.7`〜`.9`。#310 の段階 3）

| | 測ること |
|---|---|
| **`RT-310.7`** | **Discovery が `frontchannel_logout_supported` と `frontchannel_logout_session_supported` を広告する**。**`check_session_iframe` は出ていない**（Session Management は見送り） |
| **`RT-310.8`** | **`/end_session` が `iframe` の画面を返す**（**302 ではなく 200**）。**URL に `iss` と `sid` が付く**。**その URL を叩くと RP に届く**。**登録が無い RP の `iframe` は無い**。**画面の後は、登録された戻り先へ `state` 付きで進む** |
| **`RT-310.9`** | **`/Account/Logout` でも画面が出る**。**登録が在る RP が 1 つも無ければ、画面は出ない**（**302 のまま**） |

###### E2E はブラウザの代わりをする

**`HttpClient` は `iframe` を開かない。**
**テストが画面から `src` を取り出して、自分で叩く。**
**叩かれたことは受信箱で見る**（`/Account/FrontChannelLogoutBox`）。

| 口 | |
|---|---|
| `GET /Account/FrontChannelLogoutClient` | **叩かれたことを覚える**（`iss` と `sid`） |
| `GET /Account/FrontChannelLogoutBox` | **覚えているものを返す**（`?clear=true` で空にする） |

> **どちらも `IsLockedDownTestEndpoints` で閉じる。** **閉じている配備では Skip する。**

###### 画面が出る条件に気を付ける

**登録が在る RP が 1 つでも居れば、応答が 302 から 200 に変わる。**
**だから、Back-Channel の測り（`RT-310.5` / `.6`。302 を見ている）とは
別のクライアントを使っている。**

| クライアント | 登録 | ログアウトの応答 |
|---|---|---|
| **`TestClient_26`** | `backchannel_logout_uri` | **302**（従来どおり） |
| **`TestClient_28`** | `frontchannel_logout_uri` | **200**（`iframe` の画面） |

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **`iframe` を 1 つも出さない** | **`RT-310.8` と `RT-310.9` が落ちる**（**6 件 / 成功 2 / 失敗 4**。**302 が返る**）。**`RT-310.7`（広告）は通ったまま** |
| **`sid` を付けない**（`iss` だけ） | **`RT-310.8` と `RT-310.9` の「sid が id_token と同じ」が落ちる**（**6 件 / 成功 2 / 失敗 4**） |
| **登録を見ずに、全ての相手を `iframe` に入れる** | **`RT-310.8` の「iframe の数」が 2 になり、`RT-310.9` の「登録が無ければ画面が出ない」も落ちる**（**6 件 / 成功 2 / 失敗 4**） |

###### 測っていないこと

| | |
|---|---|
| **本物の `iframe`** | **ブラウザで開いていない**（**テストが URL を叩いている**）。**`display:none` の `iframe` が実際に要求を出すこと自体は、ブラウザの振る舞い**である |
| **進むまでの待ち** | **`meta refresh` の 2 秒は測っていない**（**画面の HTML だけを見ている**） |
| **再認証の経路の画面** | **`prompt=login` / `max_age` / 別のアカウントでログイン**でも同じ口を呼んでいるが、**測っていない**（**登録が在る RP が居るときだけ画面が出る**） |
| **届いたかどうか** | **仕様上、OP には分からない**（`iframe` の中は見えない）。**Back-Channel と補い合う** |

###### 実測（2026/10/21）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-310.*` ＋ `RT-232.*`（単独。`mem`） | **32 件 / 成功 32 / 失敗 0** |
| `mem`（既定の通し） | **731 件 / 成功 723 / 失敗 0 / Skip 8**（原本 **374 件**。**1 回目で 失敗 0**） |
| `sql`（SQL Server） | **44 件 / 成功 44 / 失敗 0** |
| `ora`（Oracle） | **44 件 / 成功 44 / 失敗 0** |
| `npg`（PostgreSQL） | **44 件 / 成功 22 / 失敗 0 ＋ Skip 22**（netfx は PostgreSQL を使えない。従来どおり） |

> **DDL を変えたので 3 方言とも測る**（**`Saml2OAuth2Data` に列がもう 1 つ**）。
> **`container\Store\0_CopyInitSql.ps1` を回し、コンテナを作り直すこと。**
>
> **`RT-232.*` も一緒に回す** — **「Front-Channel は広告しない」を見ていた検証**を、
> **広告するようになったことに合わせて直した**ためである（#232 の測りの更新）。

##### ログアウトを RP へ伝える（`RT-310.4`〜`.6`。#310 の段階 2）

| | 測ること |
|---|---|
| **`RT-310.4`** | **Discovery が `backchannel_logout_supported` と `backchannel_logout_session_supported` を広告する**（**`frontchannel_logout_supported` は段階 3 で出た** — `RT-310.7`） |
| **`RT-310.5`** | **`/end_session` でサインアウトすると、`backchannel_logout_uri` を登録した RP に `logout_token` が POST される**（**中身も見る**）。**登録が無い RP には届かない** |
| **`RT-310.6`** | **同意画面を出しただけ・拒否された RP には伝えない**（**段階 2 の冒頭で直した**） |

###### 受け口は、このサイト自身である

**Back-Channel Logout は「OP が RP を叩く」**ので、**RP の側に口が無いと測れない。**
**E2E のクライアントは HTTP サーバを持たない**ので（#309 で `jwks_uri` の足場を
別のコンテナにしたのと同じ事情）、**このサイトが自分の RP も兼ねる**
（`test_self_code` と同じ考え方）。

| 口 | |
|---|---|
| `POST /Account/BackChannelLogoutClient` | **受け取って覚える**（プロセス内。20 件まで） |
| `GET /Account/BackChannelLogoutBox` | **覚えているものを返す**（`?clear=true` で空にする） |

> **どちらも `IsLockedDownTestEndpoints` で閉じる。** **閉じている配備では Skip する。**
> **測る前に受信箱を空にする**（前のケースの通知が混ざらないように）。

###### 通知は背景で送られるので、待つ

**要求の経路では待たない**（net48 では同期の要求スレッドで待つと詰まる。#309 の起票）。
**サインアウトの応答が返った後に届く**ので、**届くまで待つ**（最大 15 秒）。

> **netfx 版では、1 回目の送信に 10 秒を超えることが在った**（実測）。
> **`HttpClient` の初回の接続**（TLS・プロキシの判定）が乗るためと見ている。

###### logout_token の何を見るか

| | |
|---|---|
| **`aud`** | **登録した RP の `client_id`** |
| **`sid`** | **その RP の `id_token` と同じ値**（**違えば、RP はどのセッションか分からない**） |
| **`sub` / `jti` / `iss`** | **在ること** |
| **`events`** | **`http://schemas.openid.net/event/backchannel-logout` が在ること** |
| **`nonce`** | **無いこと**（**入っていると `id_token` と見分けが付かず、RP でサインインに使われる恐れが在る**） |
| **ヘッダ** | **`typ` が `logout+jwt`**、**`kid` が在る** |

> **署名の検証はしていない。** **鍵は `id_token` と同じ**（`kid` も同じ引き方）なので、
> **`/jwkcerts` で検証できることは `RT-302.*` が押さえている。**

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **伝えない**（`NotifyBySession` で何もしない） | **`RT-310.5` と `RT-310.6` が落ちる**（**6 件 / 成功 2 / 失敗 4**）。**`RT-310.4`（広告）は通ったまま** — **広告と実装が食い違っていても、広告だけでは分からない** |
| **`logout_token` に `nonce` を入れる**（MUST NOT） | **`RT-310.5` の「nonce は入っていない」だけが落ちる**（**6 件 / 成功 4 / 失敗 2**） |
| **台帳への書き込みを、認可の分岐の手前に戻す**（段階 1 の形） | **`RT-310.6` だけが落ちる**（**6 件 / 成功 4 / 失敗 2**。**実測値まで出る** : `届いた（トークンを受けていない相手に伝えている）`） |
| **消してから伝える**（`ClearOpSession` の順序を逆にする） | **`RT-310.5` と `RT-310.6` が落ちる**（**6 件 / 成功 2 / 失敗 4**。**届いた数が 0**）。**「消す前に読む」が効いていることの裏返し**である |

###### 測っていないこと

| | |
|---|---|
| **再送** | **しない**（仕様も求めていない）。**届かなかった RP がどうなるかは測っていない** |
| **応答しない RP** | **1 件 10 秒で諦める**（**背景なので、ログアウトの応答は待たされない**）。**その待ちは測っていない** |
| **`op_session` が無いときの送り返し** | **`op_session_retry` の印で 1 回だけ送り返す**（#310 の段階 2 の冒頭）。**同時に 2 本来る競合そのものは測っていない** |
| **Front-Channel Logout** | **段階 3。** **広告していないことは `RT-310.4` で見ている** |

###### 実測（2026/10/21）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-310.*`（単独。`mem`） | **12 件 / 成功 12 / 失敗 0**（段階 1 の 3 ケース ＋ 段階 2 の 3 ケース × 2 構成） |
| `mem`（既定の通し） | **725 件 / 成功 717 / 失敗 0 / Skip 8**（原本 **371 件**。**1 回目で 失敗 0**） |
| `sql`（SQL Server） | **38 件 / 成功 38 / 失敗 0** |
| `ora`（Oracle） | **38 件 / 成功 38 / 失敗 0** |
| `npg`（PostgreSQL） | **38 件 / 成功 19 / 失敗 0 ＋ Skip 19**（netfx は PostgreSQL を使えない。従来どおり） |

> **DDL を変えたので 3 方言とも測る**（**`Saml2OAuth2Data` に列が 1 つ増えた**）。
> **`container\Store\0_CopyInitSql.ps1` を回し、コンテナを作り直すこと。**
>
> **流したのは `BackChannelLogoutTests` ＋ `SessionIdTests` ＋ 登録の画面**
> （`ManageSaml2OAuth2DataTests`）**＋ 利用者の削除**（`ManageGdprTests` / `UsersAdminTests`）。
> **増えた列は `Saml2OAuth2DataProvider` の INSERT / SELECT / UPDATE に入る**ので、
> **DDL が揃っていなければ、クライアント登録の書き込みが全部落ちる**
> （**種データの投入で落ちるため、サイトが上がらない**）。
>
> **回すときは 1 つずつ、間でサイトを止めること。**

##### `sid`（OP のセッションの識別子）を `id_token` に出す（`RT-310.*`。#310 の段階 1）

| | 測ること |
|---|---|
| **`RT-310.1`** | **`id_token` に `sid` が出る**。**同じセッション・同じ RP なら 2 回目も同じ値**（**台帳から引けている**）。**`refresh_token` で取り直しても同じ** |
| **`RT-310.2`** | **同じセッションでも、RP ごとに別の値**（**`pairwise` の `sub` を分けた意味を消さない**） |
| **`RT-310.3`** | **サインアウトして入り直すと、同じ RP でも変わる**（**セッションを識別している**） |

###### 値そのものは見ない

**`sid` は guid** で、**意味を持たない。** **測るのは「同じか、違うか」だけ**である
（**報告にも値を出さない** — **どの RP に何を名乗ったかは、配備の情報**である）。

###### 台帳（`SessionClient`）の確かめ方

| | |
|---|---|
| **引けていること** | **`RT-310.1` の (2)** が、それである（**引けなければ 2 回目が別の値になる**） |
| **RP ごとに行が在ること** | **`RT-310.2`**（**行ごとに別の `sid`**） |
| **消していること** | **E2E では見えない** — **新しいセッションでは、どの行も引かれない**ため。**SQL が通ることは、方言の通しで確かめる**（**段階 2 では、消す順序が測れる** — **消してから伝えると `RT-310.5` が落ちる**。歯抜けで実測した） |
| **DDL** | **`SessionClient` 表が増えている**ので、**方言の通しが要る**（`dialects.ps1`） |

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **台帳から引かず、毎回新しい `sid` を作る** | **`RT-310.1` だけが落ちる**（core / netfx の 2 件。**2 回目が別の値になる**）。**6 件 / 成功 4 / 失敗 2** |
| **RP ごとに分けず、セッションの識別子をそのまま `sid` にする** | **`RT-310.2` だけが落ちる**（2 件。**2 つの RP に同じ値が出る**）。**6 件 / 成功 4 / 失敗 2** |
| **サインアウトで台帳を消さない**（Cookie だけ落とす） | **どのケースも落ちない**（**6 件 / 成功 6**）。**上の「消していること」の裏返し**である — **新しいセッションでは、残った行が引かれない**ので、**外からは区別できない** |

###### 測っていないこと

| | |
|---|---|
| **掃除** | **10 分間隔で、`AuthCookieExpiresFromHours` ＋ 1 日より古い行を消す**（`13_CONFIGURATION.md`）。**E2E で 1 日待たない** |
| **Front-Channel / Back-Channel Logout** | **Back-Channel は段階 2**（`RT-310.4`〜`.6`）、**Front-Channel は段階 3**（`RT-310.7`〜`.9`）**で入った**。**`RT-232.1` の「広告しない」を見ていた検証は、広告するようになったことに合わせて直した** |
| **`sid` が入らない経路** | `grant_type=password` / `client_credentials` / CIBA / Device（**ブラウザのセッションを経ていない**）。**クレームを付けないことは、実装では決めてあるが測っていない** |

###### 実測（2026/10/21）

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-310.*`（単独。`mem`） | **6 件 / 成功 6 / 失敗 0**（3 ケース × 2） |
| `mem`（既定の通し） | **719 件 / 成功 711 / 失敗 0 / Skip 8**（原本 **368 件**。**1 回目で 失敗 0**） |
| `sql`（SQL Server） | **20 件 / 成功 20 / 失敗 0** |
| `ora`（Oracle） | **20 件 / 成功 20 / 失敗 0** |
| `npg`（PostgreSQL） | **20 件 / 成功 10 / 失敗 0 ＋ Skip 10**（netfx は PostgreSQL を使えない。従来どおり） |

> **DDL を変えたので 3 方言とも測る**（**表 1 つ ＋ 一意索引 1 つ ＋ 索引 1 つ ＋ 外部キー 1 つ**）。
> **`container\Store\0_CopyInitSql.ps1` を回し、コンテナを作り直すこと**（**新しい DDL で初期化される**）。
>
> **流したのは `SessionIdTests` ＋ 利用者の削除**（`ManageGdprTests` / `UsersAdminTests`）。
> **新しい表は `Users.Id` への外部キー（`ON DELETE CASCADE`）を持つ** ＝ **「跨いで書く変更」**なので、
> **削除の経路も方言で測る**（上の「`Users` と `Saml2OAuth2Data` を跨ぐ変更は…」と同じ理由）。
>
> **回すときは 1 つずつ、間でサイトを止めること**（#307 の段階 3・4 で踏んだメモリ不足）。

##### 発行者の台帳を DB ＋ 画面で持つ（`RT-308.*`。#308）

| | 測ること |
|---|---|
| **`RT-308.1`** | **画面から足して・直して・消せる**（一覧に出る／直した表示名と上限が出る／消えると一覧から消える） |
| **`RT-308.2`** | **DB に PEM を貼った発行者の statement で、登録が通る**（**`CerFilePath` は空** ＝ **本文だけで検証**）／**台帳から消すと、その場で `unapproved_software_statement` に変わる** |
| **`RT-308.3`** | **設定ファイルに在る鍵は、画面から足せない**（**同じ鍵なら設定が勝つ**）／**設定の行は、この画面に出ない** |

**鍵（`IssuerKey`）は対象ごとに分ける**（`e2e_rt308_core` / `…_netfx`）—
**DB ストアでは 2 つのサイトが 1 つの DB を共有する**ので、**同じ鍵だと奪い合う**（#260 と同じ事情）。

**署名する鍵と、貼る証明書は、構成ファイルに在る対を使う**
（**`RsaPfxFilePath` ↔ `RsaCerFilePath`**（空なら `SpRp_RsaCerFilePath`。#339）。どちらも `SHA256RSA_Server`）。
**`SpRp_RsaPfxFilePath`（Client.pfx）とは対になっていない**ので、取り違えないこと。

###### 歯抜け（実測 2026/10/21）

| 壊すもの | 実測 |
|---|---|
| **DB を読まない**（`Co.SoftwareStatementIssuers.List()` が設定だけを返す） | **`RT-308.2` が落ちる**（core / netfx の 2 件。**登録が `201` ではなく `400`**）。**6 件 / 成功 4 / 失敗 2** |
| **PEM を解析しない**（貼られた本文を 1 本の Base64 として扱う） | **`RT-308.2` が落ちる**（2 件。**同じ手順**）。**6 件 / 成功 4 / 失敗 2** |
| **設定の鍵との重複を見ない**（`IsInSetting` が常に false。両アプリ） | **`RT-308.3` が落ちる**（2 件。**再表示されず `302` で足せてしまう**）。**6 件 / 成功 4 / 失敗 2** |

> **上の 2 つは、同じケースの同じ手順で落ちる** —
> **`RT-308.2` が「DB の読み」と「PEM の解析」の両方を通っている**ことの裏返しである。

###### 踏んだこと : テストが後片付けをしていなかった

**歯抜け（重複を見ない）を入れたら、設定と同じ鍵の行が実際に作られた。**
**`RT-308.3` はそれを消していなかった。**

| | |
|---|---|
| なぜ気付きにくいか | **`mem` では消える**（サイトを落とせば消える）。**DB ストアでだけ残る** |
| 直し | **`finally` で消す**（**作ったテストが、同じテストの中で消す**） |

**測っていないもの。**

| | |
|---|---|
| **`CerBody` に Base64（DER）を貼る形** | **PEM で測っている**（**解析は同じ 1 か所**だが、**Base64 の側は未測定**） |
| **本文とパスを混ぜたとき**（入れ替えの途中） | **実装は「本文 → パス」の順**だが、**E2E では測っていない** |
| **`CerBody` が壊れているとき** | **その鍵を飛ばして次を試す**ことは実装したが、**測っていない** |
| **画面の認可**（`SystemAdmin` でなければ開かない） | **`RT-257.9` が `UsersAdmin` で測っている**のと同じ門番だが、**この画面では測っていない** |

**実測（2026/10/21）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-308.*`（単独。`mem`） | **6 件 / 成功 6 / 失敗 0**（3 ケース × 2） |
| `mem`（既定の通し） | **705 件 / 成功 697 / 失敗 0 / Skip 8**（原本 **361 件**） |
| `sql`（SQL Server） | **57 件 / 成功 55 / 失敗 0 / Skip 2** |
| `ora`（Oracle） | **57 件 / 成功 55 / 失敗 0 / Skip 2** |
| `npg`（PostgreSQL） | **57 件 / 成功 29 / 失敗 0 / Skip 28**（netfx は PostgreSQL を使えない。従来どおり） |

> **方言は `RT-307.*` ＋ `RT-308.*` を流した** — **表を足した影響は、
> `software_statement` の既存の経路にも出得る**ためである。

> **表を新設したので、3 方言とも DB を作り直して測る**（`container\Store\0_CopyInitSql.ps1` → コンテナを作り直し）。
> **回すときは 1 つずつ、間でサイトを止めること**（#307 で踏んだメモリ不足）。
> **回し終えた方言のコンテナも止めること**（上の「表を足したら」の囲みと同じ）。

##### 発行者ごとの上限と、鍵の入れ替え（`RT-307.25` / `.26`。#307 の段階 6）

| | 測ること |
|---|---|
| **`RT-307.25`** | **範囲内の `scope` は通る**／**範囲外を主張すると `unapproved_software_statement`**／**本文（plain JSON）に書いても同じく断る**／**`PUT`（RFC 7592）でも効く** |
| **`RT-307.26`** | **1 本目の鍵で署名した statement は通る**／**2 本目の鍵でも通る**（**入れ替えの間**）／**どちらでもない鍵は `invalid_software_statement`** |

**`test.ps1` が渡すもの**（**サイトへ渡した値と、同じ値をテストへ渡す**）。

| | 値 |
|---|---|
| **上限** | **`allowed_scope` = `openid email`** ／ **`allowed_grant_types` = `authorization_code refresh_token urn:ietf:params:oauth:grant-type:device_code`** |
| **証明書 2 本** | **`SHA256RSA_Client.cer`**（`SpRp_RsaPfxFilePath` の対）＋ **`SHA256RSA_Server.cer`**（`RsaPfxFilePath` の対） |
| しるし | `MPAS_SOFTWARE_STATEMENT_ALLOWED_SCOPE` ／ `MPAS_SOFTWARE_STATEMENT_ROLLOVER`（**無ければ Skip**） |

> **上限は、既存のケースが登録する範囲までに絞ってある** —
> **`RT-307.*` が登録するのは `openid` と `openid email` だけ**（実測で確かめた）。
> **広く取ると「範囲の外」に当たる scope が無くなり、`RT-307.25` が Skip になる**（実測で踏んだ）。

###### 踏んだこと : 鍵は「配備側に配られているもの」から選ぶ

**最初 `SHA256RSAClientCert.cer` を 2 本目に選んだが、2 本目の鍵で署名した statement が通らなかった。**

| | |
|---|---|
| 何が起きていたか | **その `.cer` は、リポジトリには在るが `C:/root/files/resource/X509` に配られていない** |
| なぜ気付きにくいか | **`.pfx` は配られている**ので、**テスト側の署名は成功する**。**サイト側だけが検証できない** |
| 直し | **配備側に在る `SHA256RSA_Server.cer`（`RsaPfxFilePath` の対）に替えた** |

> **サイトが読むのは配備側**である。**リポジトリに在ることは、配られていることを意味しない。**

###### 踏んだこと : `test.ps1` の行継続

**行末が文字列のまま、次の行を `+` で始めると、PowerShell は構文エラーになる**
（**テストの起動ごと失敗する**）。**行末に `+` かバッククォートを置くこと。**

> **`.ps1` は、変更したら実行すること**（`11_CODING.md` 5 節）。**読んでも分からない。**

###### 歯抜け（実測 2026/10/20）

| 壊すもの | 実測 |
|---|---|
| **発行者の上限を見ない**（`allowed_scope` を常に空として扱う） | **`RT-307.25` の (2) で落ちる**（core / netfx の 2 件。**範囲外の主張が `201`**）。**51 件 / 成功 47 / 失敗 2 / Skip 2** |
| **鍵を 1 本目しか試さない** | **`RT-307.26` の (2) で落ちる**（2 件。**2 本目の鍵で署名した statement が `400`**）。**51 件 / 成功 47 / 失敗 2 / Skip 2** |
| **本文（plain JSON）由来の値を見ない**（statement のクレームだけ見る） | **`RT-307.25` の (3) で落ちる**（2 件。**本文に書けば通ってしまう**）。**51 件 / 成功 47 / 失敗 2 / Skip 2** |

> **上の 2 本は、同じケースの別の手順で落ちている** —
> **`RT-307.25` が「statement 由来」と「本文由来」の両方を見ていること**の裏返しである。

**測っていないもの。**

| | |
|---|---|
| **`allowed_grant_types` の範囲外** | **実装は `scope` と同じ 1 か所**（`IsWithin`）だが、**測ったのは `scope` だけ** |
| **鍵が 3 本以上のとき** | **2 本で測っている**（**順に試す作り**なので、本数で振る舞いは変わらない） |
| **読めない証明書が混ざったとき** | **他の鍵を試す**ことは実装したが、**E2E では測っていない**（**配備側に在る鍵だけを渡している**） |
| **管理画面からの書き替えの監査ログ** | **ログに残すことは実装した**が、**E2E からサイトのログを読む仕掛けが無い**ので測っていない |

**実測（2026/10/20）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **51 件 / 成功 49 / 失敗 0 / Skip 2**（**26 ケース × 2 − 1**。`RT-307.15` は netfx のケースを作らない。**Skip は `.23` / `.24` の netfx**） |
| `mem`（既定の通し） | **699 件 / 成功 691 / 失敗 0 / Skip 8**（原本 **358 件**） |
| `sql`（SQL Server） | **51 件 / 成功 49 / 失敗 0 / Skip 2** |

> **DDL は変えていない**（**列を 1 つも足していない**）ので、**`ora` / `npg` は取り直していない。**

##### `client_credentials` 経路（`RT-307.22` 〜 `.24`。#307 の段階 5-b）

**利用者のパスワードを使わずに登録する経路**を測る。

| | 測ること |
|---|---|
| **`RT-307.22`** | **画面で作ったクライアント**（`scope` 入り）**で `client_credentials` → 登録でき、所有者はそのクライアントの所有者**／**scope は専用 scope 1 本**／**所有者の利用者名を変えても切れない** |
| **`RT-307.23`** | **構成ファイルの `owner`（利用者名）から所有者が決まる**（**その人の管理画面の一覧に出る**） |
| **`RT-307.24`** | **所有者の決まらないクライアントでは `403` ＋ `access_denied`**（**トークン自体は取れる** — 止まるのは `/register` の側） |

###### `RT-307.23` / `.24` は net48 では Skip する

**構成ファイル発のクライアントを、`test.ps1` が net10.0 版にだけ渡している**ためである。

| | |
|---|---|
| **net10.0** | **設定を「節」として読む**ので、**クライアントを 1 件ずつ足せる**（`appSettings__OAuth2ClientsInformation__<id>__<属性>`） |
| **net48** | **1 本の JSON 文字列**なので、**足すと雛形の 7 件を全て置き換えてしまう** |

**`RT-307.15` と同じ作法**である（**片方だけのケースを作る**）。
**しるしは対象ごとに置く**（`MPAS_CORE_DCR_CC_*`）。
**process 全体に置くと、net48 のケースも「渡された」と見なして落ちる**（実測で踏んだ）。

###### `RT-307.22` は、わざと利用者名を変える

**これを挟まないと、新しい道を測れない**（**歯抜けで気付いた**）。

| | |
|---|---|
| なぜか | **登録の `ClientName` には所有者の利用者名が入る**（段階 5-a）。**`client_credentials` の `sub` は `ClientName`** なので、**`sub` から利用者が引けてしまう** — **「クライアントの所有者から引く」道を通らない** |
| 直し | **登録を作った後に、所有者の利用者名を変える。** **`ClientName` は古い名前のまま残る**（**ラベルだから**）ので、**`OwnerUserId` から引く道だけが残る** |
| おまけ | **「利用者名を変えても切れない」という段階 5-a-1 の主張**を、**正面から測ることになった** |

###### 歯抜け（実測 2026/10/20）

| 壊すもの | 実測 |
|---|---|
| **構成ファイルの `owner` を見ない**（常に空を返す） | **`RT-307.23` だけが落ちる**（core の 1 件。netfx は Skip）。**47 件 / 成功 44 / 失敗 1 / Skip 2** |
| **クライアントの所有者を引かない**（段階 5-a の振る舞いに戻す） | **`RT-307.22`（core / netfx の 2 件）と `RT-307.23`（1 件）が落ちる**。**47 件 / 成功 42 / 失敗 3 / Skip 2** |
| **断り方を `401` ＋ `invalid_token` に戻す** | **`RT-307.24` だけが落ちる**（1 件）。**47 件 / 成功 44 / 失敗 1 / Skip 2** |

> **`RT-307.22` は、最初この歯抜けで落ちなかった**（上の「わざと利用者名を変える」）。
> **歯抜けを 1 本ずつ入れていて気付いた**ので、**ケースを直してから測り直した。**

###### `EnableClientCredentialsGrantType` を false にして 1 本

**「グラントを閉じていても、専用 scope のトークンは出る」**ことを測った（**別に 1 本回す**）。

| | 実測（2026/10/20） |
|---|---|
| 通し全体 | **695 件 / 成功 660 / 失敗 27 / Skip 8** |
| **`RT-307.22` / `.23` / `.24`** | **すべて成功**（`.22` は core / netfx とも。`.23` / `.24` は core。netfx は Skip） |

> **失敗は、すべて `client_credentials` を他の目的で使っているケース**である
> （`TC-5.*` / `RT-198.1` / `RT-198.3` / `RT-237.*` / `RT-196.*` / `RT-129.1` / `RT-245.5` /
> `RT-262.1` / `FA-6.3`）。**グラントを閉じたのだから、落ちるのが正しい。**
>
> **この 1 本は「細い道が通ること」を見るための測定**で、**通しの合否としては採らない**
> （**雛形の既定は `true`**）。

**測っていないもの。**

| | |
|---|---|
| **`owner` の利用者が居ない場合** | **実装は `403` に倒す**（**`GetOwnerUserId` が空を返す**）が、**E2E では測っていない**（**`RT-307.24` は「`owner` を書いていない」側**で測っている） |
| **ROPC を閉じた配備** | **`EnableResourceOwnerPasswordCredentialsGrantType=false` では、`RT-307.*` の大半が Skip になる**（**前提の口が無い**）ので、**その形では回していない** |
| **net48 の構成ファイル発のクライアント** | **渡す仕掛けが無い**（上の表）。**実装は同じ 1 か所**（`Helper.GetOwnerUserId`）である |

**実測（2026/10/20）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-307.*`（単独。`mem`） | **47 件 / 成功 45 / 失敗 0 / Skip 2**（**24 ケース × 2 − 1**。`RT-307.15` は netfx のケースを作らない。**Skip は `.23` / `.24` の netfx**） |
| `mem`（既定の通し） | **695 件 / 成功 687 / 失敗 0 / Skip 8**（原本 **356 件**。**Skip は従来の 6 件 ＋ `.23` / `.24` の netfx 2 件**） |
| `sql`（SQL Server） | **47 件 / 成功 45 / 失敗 0 / Skip 2** |

> **DDL は変えていない**（**列を 1 つも足していない**）ので、**`ora` / `npg` は取り直していない。**

##### 管理画面の一覧（`RT-277.9` 〜 `.11`。#307 の段階 5-a-2）

**画面から n 件を扱えるようにした分**を測る。

| | 測ること |
|---|---|
| **`RT-277.9`** | **画面から 2 件登録でき、一覧に 2 件とも出る**／**並びは `client_id` の昇順**／**2 件目を指して編集でき、1 件目は変わらない**／**編集では `client_id` を作り直すボタンが出ない** |
| **`RT-277.10`** | **自分の物でない `client_id` では、編集画面が開かない**（**種データのクライアント** ＝ 所有者が居ない行で測る）／**在りもしない `client_id` でも同じように断る**／**削除も通らず、その行は残る** |
| **`RT-277.11`** | **一覧から 1 件だけ消せる**（**残りは残る**）／**消した行は、もう開けない** |

**`RT-277.*` は共用のテスト利用者で測る**（**利用者はターゲットごとに分かれている**。#260）。
**同じクラスのケースは順に走る**ので、**互いに登録を奪い合わない** —
**別のクラスの `RT-305.4` や `RT-277.8` は、使い捨ての利用者に移してある**（#305 の段階 3）。

###### 画面の形（段階 5-a-1 からの差）

| | 段階 5-a-1 | **段階 5-a-2** |
|---|---|---|
| `/Manage/Index` | **「追加 / 変更 ＋ 削除」を出し分ける** | **件数 ＋ 一覧への導線 1 本**（**削除は一覧の行から**） |
| 一覧 | **無い** | **`/Manage/Saml2OAuth2DataList`**（`ConsentGrants` と同じ流儀） |
| 編集 | **所有者の先頭 1 件を黙って出す** | **`?clientId=…` で指す**（**所有者で照合** — 他人の行は `Error` 画面） |
| 保存 | **`client_id` が違えば、古い 1 件を消して作る** | **自分の持ち物なら更新、無ければ作成**（**古い行は消さない**） |
| 削除 | **引数なし。先頭 1 件を消す** | **行から `clientId` を渡す**（**空では何も消さない**） |

> **`client_secret` は一覧に出さない。**
> **行の VM（`Saml2OAuth2DataRowViewModel`）が、その値を持っていない** —
> **出し忘れでは防げない**ので、**器ごと分けてある**（`registration_access_token` も同じ）。

###### 歯抜け（実測 2026/10/20）

| 壊すもの | 実測 |
|---|---|
| **`GetByOwnerAndClientID` が所有者を照合しない**（誰の登録でも返す） | **`RT-277.10` だけが落ちる**（core / netfx の 2 件）。**12 件 / 成功 10 / 失敗 2** |
| **`GetByOwner` が所有者で絞らない**（全件返す） | **12 件 / 成功 4 / 失敗 8**（`RT-277.1` / `.9` / `.10` / `.11` / `RT-297.1`）。**捕まえるが、狙いは絞れていない** — **他人の行が何件混ざるかは回ごとに変わる**ので、**落ちる組み合わせも変わる** |
| **削除が `clientId` を見ない**（先頭 1 件を消す ＝ 段階 5-a-1 の振る舞い） | **`RT-277.11` だけが落ちる**（2 件）。**12 件 / 成功 10 / 失敗 2** |

> **この 3 本が、ケースの穴を 2 つ見つけた。** **どちらも、直す前は 1 件も落ちなかった。**
>
> | 穴 | 直し |
> |---|---|
> | **`RT-277.10` が「種データのクライアント」で測っていた** | **あれは構成ファイル発で、`Saml2OAuth2Data` に行が無い** — **照合しなくても null になる。** **「他人の行」は、本当に行が在る物でなければ測れない** → **使い捨ての利用者に、本物の登録を作らせた** |
> | **`RT-277.11` が「登録した順の 1 件目」を消していた** | **一覧の並びは `client_id` の昇順**なので、**たまたま一致すると、先頭を消す歯抜けと食い違わない** → **一覧の 2 行目を消す**ようにした |

###### 踏んだこと : ケースの番号が衝突すると、原本から押し出される

**足したケースに `RT-277.3` 〜 `.5` を付けたが、その番号は既に使われていた**
（**WebAuthn の資格情報の削除・利用者名の変更・パスワードの変更**）。

| | |
|---|---|
| **何が起きたか** | **原本は id で畳む**ので、**新しいケースが既存の 3 件を押し出した**（**原本から 3 件消えた**） |
| **なぜ気付きにくいか** | **テストは 689 件すべて通る。** **押し出された 3 件も走っている** — **原本にだけ出てこない** |
| **気付いた手がかり** | **「原本を作り直しました（350 件）」が増えていなかった**（**3 件足したのに同じ件数**）。**`git diff` で消えた見出しが見えた** |
| 直し | **`RT-277.9` 〜 `.11` に付け替えた**（**`.1` 〜 `.8` は埋まっていた**） |

> **番号は、ファイルをまたいで 1 つの空間である。**
> **`RT-277.*` は 5 つのファイルに散っている**（この画面・GDPR・属性・WebAuthn ×2）。
> **足す前に `grep -o "RT-277\.[0-9]*"` で空き番を見ること。**
>
> **件数が増えることを確かめるのが、いちばん安い検算**である。

**測っていないもの。**

| | |
|---|---|
| **ページング・並び替え・検索** | **実装していない**（**上限を設けていない**ので、**件数が増えたときの見え方は測れない**） |
| **自分と他人が、同時に n 件持つときの一覧** | **`RT-277.10` は「他人の 1 件が混ざらないこと」まで**（**使い捨ての利用者に本物の登録を作らせて見る**）。**両方が複数持つ形では測っていない** |
| **`client_secret` の作り直し**（編集中に押す） | **ボタンは出したまま**だが、**押した後の往復は測っていない**（`RT-297.1` は新規の経路で測る） |

**実測（2026/10/20）。**

| | 結果 |
|---|---|
| クリーン ビルド | **net48 / net10.0 とも エラー 0 / 警告 0** |
| `RT-277.*` ＋ `RT-297.1`（単独。`mem`） | **12 件 / 成功 12 / 失敗 0**（**6 ケース × 2**） |
| `mem`（既定の通し） | **689 件 / 成功 683 / 失敗 0 / Skip 6**（原本 **353 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **12 件 / 成功 12 / 失敗 0** |

> **DDL は変えていない**（**列を 1 つも足していない**）ので、**`ora` / `npg` は取り直していない。**
> **`sql` を回すのは、画面の作成・更新・削除が制約の在る側でも通ることを見るため**である。

##### クライアントあたり複数 `redirect_uri`（`RT-306.*`。#306）

| | 測ること |
|---|---|
| **`RT-306.1`** | **2 件登録して、どちらの `redirect_uri` でも認可コードが取れる**／**折り返し先が、指定したほうになる** |
| **`RT-306.2`** | **登録に無い `redirect_uri` は通らない**／**登録値の接頭辞も通らない**（前方一致にしていない） |
| **`RT-306.3`** | **2 件登録のとき、`redirect_uri` の省略は通らない** |

**使い捨ての利用者で測る**（`UsersAdmin` で作って消す。**ロールは `Admin`**）。
**当時はクライアント登録が 1 人 1 件**だったので、
**共用の利用者で登録すると、`RT-277.1` や `RT-305.4` と登録を奪い合った**（#305 の段階 2 で踏んだ）。

> **#307 の段階 5-a-1 で 1 人 n 件になったので、「奪い合って消える」形では起きない。**
> **それでも使い捨てのままにする** — **管理画面が扱うのは所有者の先頭 1 件**なので、
> **共用の利用者に登録を増やすと、画面を使うケースがどれを引くか決まらない。**

> **登録する値は `ManageClientRegistration.RegisterWithSecretAsync` の
> 「項目を差し込める」多重定義で入れる**（#306 で足した）。
> **画面から拾ったフォームの値を、「追加」の直前に置き換える**だけなので、
> **画面が出していない項目は差し込めない。**

> **「1 件登録なら省略できる」（下位互換）は、この一式では測らない。**
> **既存のケースの大半が、まさにその経路で回っている** —
> **`Flows.AuthorizeCodeAsync` は `redirect_uri` を既定で送らない。**
> **通しが失敗 0 であること自体が、その確認になっている。**

**歯抜け（実測 2026/10/18）。**

| 壊すもの | 期待する結果 |
|---|---|
| `CheckRedirectUri` の照合を **1 本目だけ**にする（= 以前の振る舞い） | **`RT-306.1` だけが落ちる**（core / netfx の 2 件。**2 本目の `redirect_uri` で `code` が返らない** / 実測 = 「返らない（`error` も無し）」）。**`RT-306.2` / `.3` は通ったまま**（6 件 / 成功 4 / 失敗 2） |

**実測（2026/10/18）。**

| | 結果 |
|---|---|
| `RT-306.*`（単独） | **6 件 / 成功 6 / 失敗 0**（3 ケース × core / netfx） |
| `mem`（既定の通し） | **642 件 / 成功 636 / 失敗 0 / Skip 6**（原本 **329 件**。**Skip は従来の 6 件のまま**） |
| `sql`（SQL Server） | **6 件 / 成功 6 / 失敗 0** |
| `ora`（Oracle） | **6 件 / 成功 6 / 失敗 0** |
| `npg`（PostgreSQL） | **6 件 / 成功 3 / 失敗 0 / Skip 3**（netfx は PostgreSQL を使えない。従来どおり） |

> **3 方言は、新しい DDL が流れた状態で測っている。**
> **列の幅を広げた変更なので、`mem` の通しだけでは何も確かめられない** —
> **`mem` では `Create_UserStore.sql` が流れない。**
>
> **`oracle` と `postgres` は、コンテナを作り直さないと `init` が流れない**（再起動では流れない）。
> **`0_CopyInitSql.ps1` で新しい DDL を置いてから、コンテナを消して回した。**
> **`docker compose rm` には必ずサービス名を付けること** —
> **付けないと、止めてある IdP の 3 コンテナまで消える**（実測で踏んだ）。

##### 断りを送信元ごとにし、`/token` のパスワードも数える（`RT-305.7` / `RT-305.8`。#305 の段階 4）

| | 測ること |
|---|---|
| **`RT-305.7`** | **クライアント認証の断りが、失敗を重ねた送信元だけに効く** — **別の送信元は、同じ `client_id` でも通る**／**待てば元の送信元も通る** |
| **`RT-305.8`** | **`/token` の `grant_type=password` を上限まで間違えると、正しいパスワードでも `invalid_grant`（誤パスワードと同じ `error_description`）**／**待てば `access_token` が出る** |

**断っている間の `error` は、#443 で `access_denied` から `invalid_grant` にした**（RFC 6749 §5.2）。**パスワードの誤り・利用者が居ないときの `invalid_grant` は `RT-443.1`**（どちらも `400`、`error_description` も同じ）。

**`RT-305.7` は、`X-Forwarded-For` で送信元を名乗って測る。**
**E2E は 1 台のホストから回る**ので、**送信元を変える手が他に無い。**

| | |
|---|---|
| **net10.0 版だけ** | **net48 版は転送ヘッダを戻さない**（`Request.UserHostAddress` そのまま） |
| **既定の通しでは Skip** | **通しは `UseForwardedHeaders` を off で回る**ので、**どの回も送信元が 127.0.0.1 になり、鍵が分かれない** |

**`RT-305.7` は単独で回して測る。**

```powershell
$env:UseForwardedHeaders = 'on'
$env:ForwardedHeadersKnownProxies = '127.0.0.1,::1'

.\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~RT30507"

Remove-Item Env:UseForwardedHeaders
Remove-Item Env:ForwardedHeadersKnownProxies
```

> **この単独の回しに `-UpdateTestCases` を付けないこと。**
> **原本が、この 1 件だけに置き換わる**（`RT-305.6` と同じ事情）。
> **`RT-305.7` は `TESTCASES.md`（原本）に載らない** — **通しでは Skip される**ため。

> **値は `on` である。** **`true` では効かない**
> （`Config.UseForwardedHeaders` が `on` と比べている。`13_CONFIGURATION.md` 7 節）。
> **実測で踏んだ** : **`true` を渡して、ミドルウェアがそもそも入らず、
> 転送ヘッダが無視されて `RT-305.7` の (4) が 401 になった**。
> **「黙って何も起きない」形で落ちる**ので、気付きにくい。
>
> **`::1` も挙げておくこと。**
> **`localhost` は IPv6 ループバックに解決され得る**ので、
> **サイトから見た接続元が `127.0.0.1` ではないことがある** —
> **前段として信用していないアドレスからの `X-Forwarded-For` は、黙って無視される。**

> **`ForwardedHeadersKnownProxies` を省くと、この測定自体は通ってしまう**が、
> **それは「クライアントが送信元を詐称できる」状態**である。
> **本番では必ず指定すること**（`13_CONFIGURATION.md`）。

**`RT-305.8` は、使い捨ての利用者で測る**（`UsersAdmin` で作って消す）。
**クライアント認証は、どの回も正しい秘密で通す** —
**測るのは利用者のパスワードの数え**であって、`client:` の数えではない。

> **`test.ps1` が `MaxFailedAccessAttemptsBeforeLockout=20` / `DefaultAccountLockoutTimeSpanFromSeconds=5` を渡して回る。**
> **上限を高くしてあるのは、`TC-4.2` が共用のテスト利用者で意図的にパスワードを間違える**ためである
> （**雛形の 5 回では、そこで枠を使ってしまう**）。**本番の既定は 5 回 / 300 秒。**

> **`AuthFailureWindowSeconds=60` も渡している**（段階 4）。
> **これは「数えた分の寿命」**で、**上限まで叩くのに掛かる時間より長くないと、
> 数が積まれる前に忘れてしまう** — **`RT-305.3` / `.4` / `.7` が断りに届かなくなる。**
> **断る長さ（5 秒）とは別の設定**である。

**歯抜け（実測 2026/10/17）。**

| 壊すもの | 結果 |
|---|---|
| `AuthFailureProvider.ClientKey` から **送信元を外す**（= 段階 2 の鍵に戻す） | **`RT-305.7` の 1 件だけが落ちた**（core。「別の送信元は HTTP 200 / 実測 = 401」）。**同時に回した `RT-305.3` / `RT-305.4` / `RT-305.8` の 6 件は通ったまま** |
| ROPC で **パスワードの失敗を数えない**ようにする（`IncrementAccessFailedCount` を呼ばない。= 段階 3 までの振る舞い） | **`RT-305.8` の 2 件だけが落ちた**（「正しいパスワードでもトークンが出ない / 実測 = **出てしまった（断りが効いていない）**」）。**`RT-305.3` / `RT-305.4` / `RT-305.7` の 5 件は通ったまま** |

> **1 件目を戻したことも、2 件目の回で確かめている**（`RT-305.7` が成功に戻った）。

**実測（2026/10/17）。**

| | 結果 |
|---|---|
| `mem`（既定の通し） | **636 件 / 成功 630 / 失敗 0 / Skip 6**（原本 **326 件**。**Skip は従来の 2 件 ＋ `RT-305.6` の 2 件 ＋ `RT-305.7` の 2 件**） |
| **`RT-305.7`**（単独。転送ヘッダを取り込む） | **core 成功 / netfx Skip**。**20 回失敗した送信元は正しい秘密でも断られ、別の送信元は同じ `client_id` で 200** |
| **`RT-305.8`**（通しに含まれる） | **core・netfx とも成功** |
| `sql`（SQL Server） | **10 件 / 成功 9 / 失敗 0 / Skip 1**（`RT-305.3` / `.4` / `.7` / `.8` ＋ `RT-277.1`。**`RT-305.7` の netfx だけ Skip**） |

> **`RT-305.8` が `sql` で通ることには意味がある** —
> **この経路は `Users` 表に書く**（`AccessFailedCount` / `LockoutEndDateUtc` を `CmnUserStore.Update` で）。
> **`mem` では辞書なので、書き込みの方言は測れない。**

**掃除の `DELETE` は 3 方言とも測った**（実測 2026/10/17）。

**そのままでは測れない。** **`PruneInterval` が 100 で、しかも `PruneExpired` は例外を握る**ので、
**方言の誤りがあっても「黙って掃除されないだけ」になる**
（**ph2 で npg の `INSERT` に別名を書いて落ちたのと同じ型の誤り**が、今度は静かに通ってしまう）。

**`PruneInterval` を 1 にし、`catch` で投げ直すようにして**測った（計測後に戻した）。

| ストア | 結果 |
|---|---|
| `sql`（SQL Server） | **8 件 / 成功 7 / 失敗 0 / Skip 1** |
| `ora`（Oracle） | **8 件 / 成功 7 / 失敗 0 / Skip 1** |
| `npg`（PostgreSQL） | **8 件 / 成功 4 / 失敗 0 / Skip 4**（netfx は従来どおり起動しない） |

> **段階 4 で表も列も増えていない。** **増えたのは、この `DELETE` 1 本だけ**である
> （鍵の文字列は長くなるが、`nvarchar(256)` に収まる）。

##### 口ごとのレート制限（`RT-305.5` / `RT-305.6`。#305 の段階 3）

| | 測ること |
|---|---|
| **`RT-305.5`** | **`client_id` ごとの上限を超えると `429` ＋ `Retry-After`**／**別の口は止まらない**／**窓が変わればまた通る** |
| **`RT-305.6`** | **送信元ごとの上限を超えると `429` ＋ `Retry-After`**（`/jwkcerts` の読み出し） |

**`RT-305.5` は、使い捨ての「利用者」を作って、その利用者でクライアントを登録して測る。**
**窓の中で叩き切る必要がある**ので、**10 本ずつ並べて叩く**（窓が変わると回数は 0 に戻る）。

> **使い捨てのクライアント登録だけでは足りなかった**（実測）。
> **管理画面が扱うのは、その利用者の 1 件**（`/Manage/AddSaml2OAuth2Data`）なので、
> **共用のテスト利用者で登録すると、同じ `client_id` を他のケースと分け合う**
> （**当時は DB 側も 1 人 1 件だった**。#307 の段階 5-a-1 で**画面だけがこの形**になった）。
>
> | 実測 | 何が落ちたか |
> |---|---|
> | `RT-305.5` を共用の利用者で登録 | **`RT-305.5` の復帰**（窓が変わればまた通る）**だけが落ちた** — **連打の枠を `RT-305.4` と食い合っていた** |
> | `RT-305.5` だけ使い捨ての利用者にした | **今度は `RT-277.1`（登録の 3 回押し）と `RT-305.4` が落ちた** — **この 2 つが共用の利用者の登録を奪い合っていた**（**`RT-305.5` が偶然その間に挟まって隠れていた**） |
>
> **`RT-305.4` も使い捨ての利用者にした**（`UsersAdmin` で作って消す。**ロールは `Admin`** —
> **この画面は `SystemAdmin` か `Admin` でなければ開かない**）。
> **共用の利用者の登録を触るのは `RT-277.1` だけになった。**
>
> **「使い捨て」は、クライアントではなく利用者の単位で要る。**

> **通しの設定は `RateLimitPerClientPermits=300` / `RateLimitWindowSeconds=20`**（`test.ps1`）。
> **低くすると通しが壊れる** — **共用のクライアントで、多数のケースが同じ口を叩く。**
> **本番の既定は 120 回 / 60 秒**（雛形）。

**`RT-305.6` は、既定の通しでは Skip する。**

> **送信元ごとの上限は、通しでは 0（制限しない）にしてある。**
> **通しの全ケースが `127.0.0.1` を共有する**ので、**有効にすると無関係なケースが `429` を受ける**
> （**実測** : `RateLimitPerIpPermits=50` で `RT-305.5` と一緒に回すと、
> **`RT-305.5` の 300 回超の連打が `/revoke` の送信元の枠を使い切り、`RT-305.4` が `429` になった**）。
>
> **だから単独で回して測る**（`test.ps1` は、**先に入っている値だけは尊重する**）。
>
> ```powershell
> $env:RateLimitPerIpPermits = '50'
> .\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~RT30506"
> Remove-Item Env:RateLimitPerIpPermits
> ```
>
> **実測**（2026/10/16。**core・netfx とも成功**）： **51 回目で `429`**（上限 50 回 / 20 秒）、
> **`Retry-After` は窓の残り秒数。**
>
> **`RT-305.6` は `TESTCASES.md`（原本）に載らない。**
> **原本は通しの結果から作る**ので、**通しで Skip するケースは入らない**（`RT-188` と同じ事情）。
> **この単独の回しに `-UpdateTestCases` を付けないこと**（付けると、その 2 件だけの原本に置き換わる）。

**歯抜け（実測 2026/10/16）。**

| 壊すもの | 期待する結果 |
|---|---|
| `RateLimitProvider.Check` が **常に null**（= 通す）を返すようにする（従来の振る舞い） | **`RT-305.5` の 2 件だけが落ちる**（「上限 300 ＋ 30 回まで叩いても `429` にならなかった」）。**同時に回した `RT-305.1` 〜 `RT-305.4` の 8 件は通ったまま** |
| 同じ状態で `RT-305.6` を単独で回す（上限 50 回） | **`RT-305.6` の 2 件が落ちる**（「80 回叩いても `429` にならなかった」） |

> **net48 版は、`2_RunAllTests.ps1` ではビルドされない**（`test.ps1` が建てるのは net10.0 版だけ）。
> **歯抜けを両方で測るには、`1_BuildAll.ps1` を回してから流すこと。**
> **これを忘れると、net48 版だけ古い振る舞いのまま測ってしまう**（実測で踏んだ）。

**通しの実測（2026/10/16）。**

| | 結果 |
|---|---|
| `mem`（既定の通し） | **632 件 / 成功 628 / 失敗 0 / Skip 4**（原本 325 件。**Skip は従来の 2 件 ＋ `RT-305.6` の 2 件**） |
| `sql`（SQL Server） | **8 / 8**（`RT-305.3` 〜 `RT-305.5` ＋ `RT-277.1`。**使い捨ての利用者を作って消す経路**を DB ストアでも確かめた） |

> **`ora` / `npg` は回していない。**
> **段階 3 はプロセスの中だけで数える**（表も SQL も増えていない）ため、
> **ストアによる差が出る余地が無い。**
> **一緒に直した `RT-305.4`（段階 2）は利用者の作成・削除を通る**ので、**`sql` で確かめた。**

##### 認証の失敗を数える（`RT-305.3` / `RT-305.4`。#305 の段階 2）

| | 測ること |
|---|---|
| **`RT-305.3`** | **`user_code` を上限まで間違えると、正しい `user_code` でも通らない**／**待てば通る** |
| **`RT-305.4`** | **クライアント認証を上限まで失敗すると、正しい秘密でも `invalid_client`**／**待てば 200**（**鍵は段階 4 で「クライアント ＋ 送信元」になった**。**このケースは 1 つの送信元から測るので、振る舞いは変わらない**） |

**どちらも使い捨ての利用者で測る**（`UsersAdmin` で作って消す）。
**`RT-305.4` は、その利用者でクライアントを 1 件登録する**（`/Manage/AddSaml2OAuth2Data`。**ロールは `Admin`**）。
**共用のテスト利用者やクライアントを断ると、並行して走る他のテストが落ちる**
（**「使い捨て」は、クライアントではなく利用者の単位で要る**。#305 の段階 3 の節）。
**管理画面が扱うのは、その利用者の 1 件**なので、**共用の利用者に登録を増やしても解けない**
（**#307 の段階 5-a-1 より前は、DB 側も 1 人 1 件だった**）。

> **上限は高くしてある**（`test.ps1` が **`AuthFailureMaxAttempts=20`** / `AuthFailureLockoutSeconds=5`）。
> **低くすると通しが壊れた**（実測）：
> **負の経路のケースが、共用のクライアントで意図的にクライアント認証を失敗させる**ので、
> **3 回では本筋のケースが 401 になった**（`RT-196.3` / `RT-196.4` / `EX-3.5` ほか **5 件**）。
> **本番の既定は 5 回 / 300 秒**（雛形）。

**歯抜け（実測 2026/10/16）。**

| 壊すもの | 期待する結果 |
|---|---|
| `AuthFailureProvider.IsLockedOut` が **常に false** を返すようにする（= 従来の振る舞い） | **`RT-305.3` / `RT-305.4` の 4 件だけが落ちる**（「正しい資格情報でも通らない」が崩れる）。**同時に回した Device / CIBA / ポーリングの 19 件は通ったまま** |

**ストアは 4 通りとも測った**（実測 2026/10/16。**表を足したので DB は作り直し**）。

| ストア | 結果 |
|---|---|
| `mem`（既定の通し） | **通し 628 / 失敗 0 / Skip 2** |
| `sql`（SQL Server） | **20 / 20**（`RT-305.*` ＋ 失効の一式） |
| `ora`（Oracle） | **8 / 8** |
| `npg`（PostgreSQL） | **4 / 4**（netfx は従来どおり Skip） |

> **PostgreSQL で 1 度落ちた**（実測）。
> **`INSERT` の列に別名を書いていた**ためである
> （`"failurekey" AS "FailureKey"` は **SELECT でしか書けない**）。
> **SELECT 用と INSERT 用を分けた**（`IdFederationUpstreamProvider` と同じ形）。
> **`sql` / `ora` では別名を使わないので、この誤りは出なかった** —
> **4 ストアを回す意味がここに出た。**

##### ポーリングの間隔（`RT-305.*`。#305 の段階 1）

**既定の通しは「`slow_down` 有効」で回る**（雛形の `EnablePollingSlowDown` が `true`、
`interval` は 5 秒）。

| | 測ること |
|---|---|
| **`RT-305.1`** | **Device** : 1 回目は `authorization_pending`／**続けて叩くと `slow_down`**／**`interval` ＋ 1 秒待つと `authorization_pending` に戻る**（= 要求を消していない） |
| **`RT-305.2`** | **CIBA** : 同じ 3 段（**認証デバイスの登録が前提**なので、`EX-8.*` と同じ段取りを踏む） |

> **2 回目の `slow_down` は、時間の窓の中で確かめる**（#574）。**通しの負荷で 2 回目が `interval` を過ぎてから届くと、`slow_down` が返らないのが正しい**ので、**1 回目を送る直前から 2 回目の応答までを測る。** **サーバは時刻を秒で切り捨てて比べる**ので、**経過が `interval - 1` 秒（既定で 4 秒）未満なら判定し、過ぎていれば新しい要求で測り直す**（3 回まで。`LockoutWindow` と同じ考え方）。**3 回とも過ぎたら「判定できない」で落とす**（通ったことにしない）。**経過は実測の文面に出る**（ふだんは 0.1〜0.2 秒）。
> **確かめたこと**：2 回のポーリングの間に一時的に `interval` 秒の待ちを入れると、両版とも 3 回測り直して「判定できない」で落ちた（#574）。
> **限界**：**窓は `interval - 1` 秒なので、`interval` が 1〜2 秒の配備では、ほぼ必ず「判定できない」で落ちる**（構成ファイル・コンテナの既定はどれも 5 秒）。**原因がサーバの側（1 回目の時刻の記録が 2 回目に間に合わない）なら、窓の中で起きれば落ちる**が、**窓を過ぎた試みに重なると測り直しで隠れる**（#574 の失敗は、#305 の段階 1 で同じ形を見たときの実測（間隔が開いていた）と、ふだんの経過（0.1〜0.2 秒）から、応答の遅れと見た）。

> **`PollingSlowDownTests` は、CIBA 系と同じ collection に入れてある。**
> **`Users.DeviceToken` は 1 つの列**なので、**並行して書くと互いの宛先を壊す**
> （実測 : **`RT-233.1` が「別の宛先」で落ちた**）。
> **`[Collection(CibaTests.DeviceCollection)]` を付けて直列化した。**

**歯抜け（実測 2026/10/16）。**

| 壊すもの | 期待する結果 |
|---|---|
| `PollingThrottle.TooFast` が **常に false** を返すようにする（= 従来の振る舞い） | **`RT-305.1` / `RT-305.2` の 4 件だけが落ちる**（「`slow_down` を返す / 実測 = `authorization_pending`」）。**同時に回した Device / CIBA の 23 件は通ったまま** |

**ストアは 4 通りとも測った**（実測 2026/10/16。**列を足したので DB は作り直し**）。

| ストア | 結果 |
|---|---|
| `mem`（既定の通し） | **通し 624 / 失敗 0 / Skip 2** |
| `sql`（SQL Server） | **49 / 49**（`RT-305.*` ＋ Device / CIBA の一式） |
| `ora`（Oracle） | **27 / 27** |
| `npg`（PostgreSQL） | **13 / 13**（netfx は従来どおり Skip） |

> **SQL Server は、再起動では DDL が流れないことがある**（実測）。
> **`UserStore` が出来ていなければ、初期化スクリプトを手で叩く。**
>
> ```powershell
> docker exec mpas-store-sqlserver-1 bash /init/0_start-up.sh
> ```

##### `/jwkcerts` のキャッシュ（`RT-303.*`。#303）

**既定の通しは「キャッシュ有効」で回る**（`test.ps1` が **`JwkSetCacheMaxAgeSeconds=300`** を渡す）。

| | 測ること |
|---|---|
| **`RT-303.1`** | **`ETag` が付く**／**`Cache-Control` が設定どおり**（正なら `public, max-age=`、0 なら `no-store`）／**`If-None-Match` に `304`**（本文なし）／**2 回取っても中身と `ETag` が同じ** |
| **`RT-303.2`** | **鍵の入れ替えに追随する** — **`JwkSet.json` を触ると、次の要求で `ETag` と本文が変わる** |

> **`RT-303.2` は、`JwkSet.json` の末尾に空白を 1 つ足して戻す。**
> **鍵は変えない**ので、**並行して走る他のテストのトークン検証を壊さない。**
> **`finally` で必ず戻す**（落ちた回でも、鍵の配布を壊さない）。
> **構成の絶対パスにファイルが無い配備では Skip する。**

> **期待値は環境変数を先に見る**（`test.ps1` は環境変数で渡し、**環境変数が構成ファイルより強い**）。
> **構成ファイルだけを見ると、通しの実際の設定と食い違う**（実測で踏んだ）。

**歯抜け（実測 2026/10/16）。**

| 壊すもの | 期待する結果 |
|---|---|
| `JwkSetDocument.StampOf` が **更新時刻と長さを見ない**ようにする（覚えたまま返す） | **`RT-303.2` だけが落ちる**（core / netfx とも。「`ETag` が変わる（読み直した）/ 実測 = **変わらない（覚えたまま）**」）。**`RT-303.1` は通ったまま** — **ヘッダと `304` は、覚え方に関係なく成り立つ** |

##### 発行するトークンのヘッダ（`RT-302.1`。#302 の段階 1）

**`jku` は出さない**（`ANALYSIS-IdP.md` の D-10。経緯は
[`13_CONFIGURATION.md`](13_CONFIGURATION.md) 「署名鍵」の節）。

| 見るもの | |
|---|---|
| **`jku` が無い** | access_token / id_token / **JARM の `response`** の 3 つ |
| **`kid` が在る** | 同上（**鍵を引く手掛かりはこちら**） |
| **`typ` が種類どおり** | **access_token は `at+jwt`**（RFC 9068 §2.1）、**id_token と JARM は `JWT`**（#302 の段階 2） |

> **`jku` は、他のテストでは代わりにならない。**
> **検証は `kid` で引いている**ので、**`jku` を消しても付けても、他のケースは通る**
> （**だからこのケースが要る**）。
> **`typ` は逆で、噛み合っていないと通し全体が落ちる**（下の歯抜け）。

**歯抜け（実測）。**

| 壊すもの | 期待する結果 |
|---|---|
| `CmnAccessToken.SelectJwsForSigning` に **`jku` を戻す**（2026/10/15） | **`RT-302.1` だけが落ちる**（core / netfx とも。**実測値まで出る** : `在る（https://localhost:44300/jwkcerts）`）。**同時に回した `EX-6.*` / `TC-*` の 18 件は通ったまま** |
| **出す側だけ `typ` を `JWT` に戻す**（受ける側は `at+jwt` を期待したまま。2026/10/16） | **75 件が落ちる**（`/userinfo` が `invalid_token`、`/introspect` が `active=false`、CIBA の端末登録が 401 …）。**access_token を使う経路が全部**落ちる ＝ **出す側と受ける側が噛み合っていることの証拠** |

**受ける側が期待する `typ`。**

| 検証する口 | 期待 | |
|---|---|---|
| `CmnAccessToken.VerifyAccessToken` | **`at+jwt`** | `/userinfo`・リソース サーバ・`/introspect`・`/revoke` が通る道 |
| `CmnAccessToken.VerifySignature` | `JWT` | **`id_token_hint`**（RP-Initiated Logout）。**access_token を渡されたら落ちる** |

> **Open棟梁 の既定（引数なしの `Verify`）は `typ` を照合しない**（Open棟梁 #611 の決め事）。
> **期待値は呼ぶ側が決める** — **ライブラリは、来た JWT が access_token か id_token かを知り得ない。**

> **配備のとき、発行済みの access_token は検証に通らなくなる**（`typ` が `JWT` のため）。
> **有効期限が切れるまでの間だけ**で、**`refresh_token` で取り直せば新しい `typ` になる**
> （`refresh_token` は JWS ではなく `RefreshTokenProvider` が持つ）。
> **コンテナ（`container/E2E/`）は公開済みのイメージで動く**ので、**作り直すまでは `JWT` のまま**である
> （**上流・下流とも自分で出して自分で検証する**ので、混在していても通る）。

##### 書き込みの失敗を握らなくした（#300）

**user store の層は、例外を握って正常に戻っていた**（`catch` → `SQLTRACE` に書く → 何事も無く戻る）。
**書き込みでそれをやると `IdentityResult` は成功**になり、**画面はリダイレクトし、データは変わらない。**
**書き込みの 16 か所だけ、投げ直すようにした**（読み取りは従来どおり握る）。

**これで、隠れていた不具合が 1 件出た。**

| | |
|---|---|
| どこ | `CmnUserStore.AddClaim` の **PostgreSQL の `INSERT`** |
| 何が | **列を 5 つ挙げて値を 4 つ渡していた**（`id` は `serial` なので挙げてはいけない） |
| DB の答え | **`42601: INSERT has more target columns than expressions`**（**構文の誤りなので、1 度も成功し得ない**） |
| 影響 | **PostgreSQL では、利用者のクレームが 1 件も保存されていなかった**（ID 連携が運ぶメアド・利用者名の属性を含む） |
| いま | **直した。** `userclaims` は **2 件**入っている（ID 連携の通しの後。実測） |

**握るのを止めたから出た**ことが、**両方の向きで測れている**（実測 2026/10/15。`npg` の通し）。

| 実装 | `INSERT` の誤り | 結果 |
|---|---|---|
| **握る**（従来） | **在る** | **322 / 失敗 0**（**緑。クレームは保存されていない**） |
| **投げ直す**（#300） | **在る** | **6 件が落ちる**（`RT-140.4` / `.5`、`SA-6.1` / `.2` / `.4` / `.6`。**ID 連携の経路**） |
| **投げ直す**（#300） | **直した** | **322 / 失敗 0**（**緑。クレームが保存される**） |

**4 ストアで測った**（実測 2026/10/15）。

| ストア | 通し |
|---|---|
| `mem` | **612 / 失敗 0 / Skip 2** |
| `sql`（SQL Server） | **612 / 失敗 0 / Skip 2** |
| `ora`（Oracle） | **612 / 失敗 0 / Skip 2** |
| `npg`（PostgreSQL） | **322 / 失敗 0 / Skip 292**（netfx は従来どおり Skip） |

> **読み取りを握るのは、そのままにした。**
> **「居ない」と区別が付かない**のは確かだが、**Skip や「居ない」で成り立っている経路**
> （種データの作成など）が在り、**1 件ずつ意味を決める必要がある。**

> **`StopUserStoreException` は、以前から投げ直していた**
> （`Logging.MySQLLogForEx` の中。**STS 専用の配備で user store を止める**ための例外）。
> **今回入れた `throw;` は、その後ろに置いてある。**

##### コンテナの `mem` ストアは、回を重ねると溜まる

**実測（2026/10/15）** : **1 日に通しを 8 回ほど回した後、`CN-5.4` / `CN-5.5` が落ちた**
（**2 つ目の上流との連携で、下流がサインインさせない**）。
**`docker compose restart upstream upstream2 downstream` で元に戻った**（23 / 23）。

> **コンテナは公開済みのイメージで動く**ので、**手元の修正とは無関係**である
> （**それが切り分けになる** — **コンテナだけが落ちるなら、まず溜まりを疑う**）。

##### GDPR の消去は、行ごと消す（`RT-277.8`。#299）

**消去（`POST /Manage/DeleteGdprPersonalData`）は、利用者の行ごと消す**
（`UserManager.DeleteAsync`。**#299 でそう改めた**）。
**子の行は外部キー（`ON DELETE CASCADE`）が落とす** — `UserRoles` / `UserLogins` /
`UserClaims` / `TotpTokens` / `FIDO2Data` / `ConsentGrant` / `SubjectIdentifier` /
**`Saml2OAuth2Data`（その利用者が登録したクライアント）**。

> **#307 の段階 5-a-1 で、この cascade の経路が変わった** —
> **`Saml2OAuth2Data.ClientID` → `Users.ClientID` から、`OwnerUserId` → `Users.Id` へ**である。
> **1 人が n 件持てるようになったので、n 件とも落ちる**（`RT-307.3` の (6) が測る）。

> **以前は属性を潰す実装だった**（利用者名・メアドを利用者 id で塗り潰す）。
> **潰す対象の `Users.UserName` / `Users.ClientID` は、どちらも外部キーの参照先**であり、
> **`ON UPDATE` の指定は 3 方言とも 1 本も無い**（= NO ACTION）。
>
> **実測（SQL Server。トランザクションを張って試し、ロールバックした）。**
>
> | 試した `UPDATE` | 結果 |
> |---|---|
> | `UPDATE Users SET UserName = Id`（WebAuthn の資格情報を持つ利用者） | **`FK.FIDO2Data.Users_UserName` で弾かれる** |
> | `UPDATE Users SET ClientID = Id`（クライアントを登録した利用者） | **`FK.Saml2OAuth2Data.Users_ClientID` で弾かれる**（**この列は段階 5-a-1 で落とした**） |
>
> **例外は握られる**（`CmnUserStore.Update`。[#300](https://github.com/OpenTouryoProject/MultiPurposeAuthSite/issues/300)）ので、
> **画面は成功に見えて、1 列も消えていなかった。**
> **`ON UPDATE CASCADE` で逃げる道も無い**（**Oracle に `ON UPDATE` 節が無い**）。
>
> **Oracle では、資格情報も登録も無い利用者でさえ消去が落ちていた**
> （`LockoutEndDateUtc` に `DateTime.MaxValue` を入れていて `ORA-01841`）。
> **これも #299 で直した**（`null` ＝ この製品の既定値）。

**`RT-277.8` は、消される側に 3 つ持たせてから消す。**

| 持たせるもの | なぜ |
|---|---|
| 属性データ（`UnstructuredData`） | **潰す対象**だった値 |
| **クライアント登録**（`/Manage/AddSaml2OAuth2Data`） | **以前はこれが在ると消去が FK で弾かれた**。**ロールは `Admin`**（この画面は `SystemAdmin` か `Admin` でなければ開かない） |
| ロール（`Admin`） | **`UserRoles` も cascade で落ちる**ことの確認 |

**見るのは 3 つ**（**別々のことを見ている**）。

| | |
|---|---|
| **サインインできない** | **行が無くても、属性が潰れていても成り立つ**（以前の実装では `EmailConfirmed = false` が効いていた。実測） |
| **一覧に元の利用者名・メアドが出ない** | 潰す実装でも成り立つ |
| **一覧に利用者 id も出ない** | **行ごと消えたときだけ**成り立つ（**潰す実装では、id の名前で残っていた**） |

**ストアは 4 通りとも測った**（実測 2026/10/14）。

| ストア | 結果 |
|---|---|
| `mem`（既定の通し） | **通し 612 / 失敗 0 / Skip 2** |
| `sql`（SQL Server） | **通し 612 / 失敗 0 / Skip 2** |
| `ora`（Oracle） | **`RT-277.*` ＋ WebAuthn の削除 ＋ クライアント登録で 11 / 11**（netfx 1 件は Skip） |
| `npg`（PostgreSQL） | **2 / 2**（netfx は Skip） |

> **`mem` ストアには外部キーが無い。**
> **`CmnUserStore.Delete` が消すのは、利用者・ロールの対応・`sub` の対応表だけ**なので、
> **WebAuthn の資格情報は画面の側で消している**（`FIDO.DataProvider.DeleteByUser`）。
> **同意の記録とクライアント登録は、`mem` では残る**（**プロセスを畳めば消える**ストアである）。
> **DB ストアでは cascade が全部落とす。**

##### 連携キーの幅（`UserLogins`。#292）

**上流が n 件になったので、`LoginProvider` / `ProviderKey` を 512 / 256 に広げた**
（経緯と `ALTER` は [`13_CONFIGURATION.md`](13_CONFIGURATION.md) 7 節）。

**E2E では測れない。** **長い `iss` / entityID を名乗る上流が、この仕掛けに無い**ためである
（コンテナの上流は `mem` ストアなので、表の幅を通らない）。
**代わりに、3 方言の境界を実機で測った**（実測 2026/10/14）。

| 方言 | 512 / 256 | 513 文字 |
|---|---|---|
| SQL Server | **入る** | **弾かれる**（「文字列またはバイナリ データは切り捨てられます」） |
| Oracle | **入る** | **弾かれる**（`ORA-12899`） |
| PostgreSQL | **入る** | **弾かれる**（`value too long for type character varying(512)`） |

**測ったあとの行は消してある**（`Users` への FK が在るので、既存の利用者の行に挿した）。

> **到達性の記憶を読み直していた**（テスト基盤。`TestEnv.IsReachable`）。
> **並行して走る別のテストが、再試行のために `null` に戻している**ことがあり、
> **`npg` の通しで netfx の 2 件が Skip にならず
> `Nullable object must have a value` で落ちていた**（実測）。**false を返すように直した。**

> **表を足したら、DB を作り直すこと。**
> **PostgreSQL と Oracle は、初期化スクリプトを「最初の 1 回」しか流さない** —
> **コンテナを起動し直しても、足した表は増えない**（実測）。
>
> ```powershell
> cd container\Store
> .\0_CopyInitSql.ps1                      # repo の DDL を init に流し込む
> docker compose rm -sfv postgres oracle    # **作り直す**（sqlserver は毎回流れる）
> docker compose up -d postgres oracle
> ```
>
> **回し終えた方言のコンテナは止めること**（`docker compose stop <service>`）。
> **止めないと 3 つとも上がったまま残る** — **ポートは衝突しない**（1434 / 1522 / 5433）ので
> **気付かないまま、メモリだけを食う**（**#308 の 3 方言で踏んだ**）。
> **消さずに止めるだけでよい**（次に回すときに作り直す）。

> **製品コードで歯抜けを測るときは、先に `1_BuildAll.ps1` を回すこと。**
> **net48 版は IIS Express が「ビルド済みの出力」を配信する**ので、
> **ビルドせずに `test.ps1` を回すと、古い実装のまま通ってしまう**
> （実測 : `Co.IdFederationUpstreams` から DB の読み出しを外したとき、
> **core だけ落ち、netfx は通った**。`dotnet run` は起動時に作り直す）。

##### STS 専用モードの上流コンテナ（`stsonly`。#594・#582）

**STS 専用モードの配備（利用者のストアを連携するだけの上流）を測るために在る**（`RT-594.1`・`RT-595.*`・`RT-582.*`）。

| | 値 | なぜ |
|---|---|---|
| URL | **`https://localhost:44309`** | 口はポートで分ける |
| STS 専用モード | **`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` を 3 つとも `false`** | 3 つとも false で STS 専用モードになる（`Util/Sts/OnlySts`） |
| `IssuerId` | **`https://stsonly.ssoauth.opentouryo.com`** | ほかの IdP と同じ `iss` を名乗らない |
| 署名鍵 | **`SHA256RSA_Upstream.*` ＋ `JwkSet_Upstream.json`**（上流 1 と同じ） | 鍵を分ける理由が無い（下流は上流の行の証明書で確かめる） |
| `CookieNamePrefix` | **`stsonly_`** | Cookie はポートで分かれない（RFC 6265 §8.5） |
| 鍵・ログの置き場 | `container/E2E/keys-stsonly` / `container/E2E/logs-stsonly` | 他と分ける（#279） |
| クライアント | **ホストの両版の下流と同じ `*c1`・`*f2`**（上流 1 と同じ秘密・折り返し口） | 下流の折り返し口は、上流によらず 1 つ |
| `AdministratorUID`・`AdministratorPWD` | **テスト用の値**（compose に書く。ホストの下流の管理者と違うメアド） | **同じメアドだと、連携（`RT-582.1`・`.2`）で下流の管理者に結び付く**（#582） |
| `DefaultAccountLockoutTimeSpanFromSeconds` | **`15`**（雛形は 300） | **`RT-595.2` が管理者をロックアウトさせ、解けるまで待つ**（利用者は管理者 1 人だけ。#595） |

- **サインインできるのは管理者（`AdministratorUID`）だけ**（外のストアの既定の実装 `AdministratorUserDirectory`。種データの利用者は居ない）。**`ContainerTargets.BothContainers` には入れない**
- **起動は、ほかのコンテナと同じ**（`2_DockerComposeUp.bat`）。**止まっていると `RT-594.1`・`RT-595.*`・`RT-582.*` が Skip になる**

##### LDAP のサーバ（`ldap`）と、STS 専用モード（LDAP）の上流コンテナ（`stsldap`。#641）

**利用者のストアを LDAP に持つ組織の IdP を測るために在る**（`RT-641.4`〜`.8`）。

| | 値 | なぜ |
|---|---|---|
| `ldap` | **OpenLDAP**（`container/E2E/ldap`。alpine 3.23）。**ホストへは出さない**（compose の網の中の `ldap:389`）。**データは永続にしない**（作り直すたびに、種の利用者に戻る） | E2E の中で閉じる |
| 種の利用者 | `ou=people,dc=e2e,dc=example` の `ldapuser1`・`ldapuser2`（`@ldap.e2e.example`）、`ldap641`・`ldap641b`（`@e2e641.example`）、メアドが同じ `ldapdup1`・`ldapdup2`（2 人）と `ldaptri1`〜`3`（3 人）、uid が同じ `dupuid641`（2 人）・`triuid641`（3 人。`ou=extra`・`ou=extra2` に置く）（`ldap/entrypoint.sh`） | 1 人に決まる確かめ・検索の上限を超える場合・ドメインの通しを測る |
| パスワード | **compose の環境変数**（`LDAP_ADMIN_PASSWORD`・`LDAP_SERVICE_PASSWORD`・`LDAP_USER_PASSWORD`。テスト用の値） | リポジトリのファイルに書かない（9 節） |
| 読む権限 | **MPAS が検索に使う DN（`cn=mpas,ou=services,dc=e2e,dc=example`）だけ**。パスワードは bind の照合にだけ使える | 匿名では読めない |
| 認証なしの bind | **わざと許す**（`allow bind_anon_dn`） | 許すサーバでも空のパスワードで入れないことを測る（`RT-641.6`） |
| ファイル記述子の上限 | **1024**（compose の `ulimits`） | 既定の上限のままでは、slapd が 600 MiB ほどを使った |
| `stsldap` の URL | **`https://localhost:44312`** | 口はポートで分ける（44310・44311 は `container/Stub`・`container/CTS` が使う） |
| `stsldap` の外のストア | **`ExternalUserDirectoryType` に LDAP のサンプル**、`LdapUserDirectoryServer=ldap:389`、**`LdapUserDirectoryUseSsl=false`** | compose の網の中なので平文。**配備では LDAPS にする** |
| `stsldap` のほかの設定 | **`stsonly` の写し**（`IssuerId` は `https://stsldap.ssoauth.opentouryo.com`、`CookieNamePrefix` は `stsldap_`、鍵・ログは `keys-stsldap`・`logs-stsldap`） | 他と分ける |
| `stsldap` のクライアント | **ホストの両版の下流（`*c1`・`*f2`）と、下流コンテナ（`*da`）** | 下流コンテナの `upstream3_ldap`・`upstream3_ldap_saml2` の行が使う（`RT-641.7`・`.8`） |
| 上流のイメージ | **`libldap2` を入れる**（`app/Dockerfile`） | Linux の `System.DirectoryServices.Protocols` が使う（#644） |

##### 2 つ目の上流コンテナ（`upstream2`。#292 の段階 1）

**上流が n 件になったことを測るために在る**（`CN-5.4` 〜 `CN-5.6`）。

| | 値 | なぜ |
|---|---|---|
| URL | **`https://localhost:44304`** | 口はポートで分ける |
| `IssuerId` | **`https://upstream2.ssoauth.opentouryo.com`** | **3 つの IdP が同じ `iss` を名乗らない**ようにする |
| 署名鍵 | **`SHA256RSA_Upstream2.*` ＋ `JwkSet_Upstream2.json`** | **上流 1 とも下流とも別の鍵**（`CN-1.5` が 3 つとも違うことを見る） |
| `CookieNamePrefix` | **`upstream2_`** | Cookie はポートで分かれない（RFC 6265 §8.5） |
| 鍵・ログの置き場 | `container/E2E/keys-upstream2` / `container/E2E/logs-upstream2` | 他と分ける（#279） |

**下流コンテナには、上流 2 件が登録してある**（`IdFederationUpstreams__upstream1*` / `__upstream2*`）。
**鍵とメタデータを引く宛先は、コンテナの中から届くもの**（`http://upstream2:8080/...`。#293 の段階 3）。
**ブラウザが行く先（`authorize` / SSO）は、ホストから届く URL**（`https://localhost:44304/...`）。

**鍵を作るとき**（`root/files/resource/X509` で実行する）。

```
GenRsaCertForUpstreamByOpenSSL.bat Upstream2
```

**その後、上流 2 用の JwkSet を作り直す**（`CommandLineTools/CreateJwkSetJson` を、
`RsaCerFilePath` ＝ `SHA256RSA_Upstream2.cer` / `JwkSetFilePath` ＝ `JwkSet_Upstream2.json`
の設定で 1 回）。**`C:\root\files\resource` にも配置する**（コンテナはそこをマウントする）。

> **`.bat` は CRLF でなければならない**（`.gitattributes` の `*.bat text eol=crlf`）。
> **LF だと cmd が行を割り、`set` / `if` が働かない**（実測。#292 の段階 1 で直した）。
>
> **UTF-8 の日本語の `rem` 行は、CP932 のコンソールで「認識されていません」と出ることがある。**
> **既存の `GenClientCertByOpenSSL.bat` も同じ**（実測）。**鍵の生成そのものには影響しない。**

##### SAML2 の ID 連携も、コンテナ 2 つで測る（`CN-5.3`。#293 の段階 3）

**`CN-5.1` / `CN-5.2` は OIDC である。** **SAML2 の脚は `CN-5.3` で初めてコンテナを通る。**

**`SA-6.*` とは、測っている配備が違う。**

| | 下流 | 設定の出どころ |
|---|---|---|
| `SA-6.*` | **ホスト**（Kestrel / IIS Express） | `test.ps1` の環境変数 |
| **`CN-5.3`** | **コンテナ** | **compose の環境変数** |

> **鍵を引く宛先を間違えると、倒れ先しか測れない。**
> **`IdFederationSaml2MetadataUrl` / `IdFederationJwkSetUri` はサーバが呼ぶ**ので、
> **`https://localhost:44301` ではコンテナの中から届かない**（待ち受けは 8080 / 8081）。
>
> **実測（2026/10/13。直す前）** : 下流コンテナのログに
> `The SAML2 metadata could not be read. (empty response)` /
> `The discovery document could not be read. (empty response)`。
> **一巡は通っていたが、通っていたのは設定の `.cer`（倒れ先）である。**
>
> **直した後** : `The SAML2 metadata was read. (sso: found, signing certificates: 1)` /
> `The JWK Set was read from the configured URL.`
>
> **メタデータが書く SSO の口は、上流の公開 URL**（`https://localhost:44301/saml2request`。
> `OAuth2AuthorizationServerEndpointsRootURI` から作る）なので、
> **コンテナの中の宛先で引いても、ブラウザが行く先は正しい。**

**歯抜け（実測 2026/10/13。どちらも `CN-5.3` だけが落ち、`CN-5.1` / `CN-5.2` は通ったまま）。**

| 壊すもの | 落ちる所 |
|---|---|
| 上流に登録した `jwk_rsa_publickey`（下流コンテナの分）を**別の鍵に** | **`StatusCode` が `Requester`**（**上流が (2) を検証している**。#293 の段階 2） |
| **メタデータを届かない宛先に戻し、倒れ先の `.cer` を下流自身の証明書に** | **ACS がエラー画面**（**(3) は上流の鍵でなければ検証できない**。#293 の段階 1） |

> **`CN-5.1` / `CN-5.2` が通ったままなのが正しい。**
> **OIDC の (2) には署名が無く、(3) の鍵は `IdFederationJwkSetUri` から引いている。**

##### (2) の署名鍵を上流ごとに指定する（#292 の段階 4-a）

**`container/E2E/docker-compose.yml` の下流コンテナは、上流 2（SAML2）の行に
`signing_pfx_file_path` を書いてある**（**値は共通設定と同じ `*_Client.pfx`** だが、
**明示指定の経路を通すため**である）。

**歯抜け（実測 2026/10/14）。**

| 壊すもの | 期待する結果 |
|---|---|
| **上流 2 の `signing_pfx_file_path` を別の鍵に**（`*_Upstream.pfx`） | **`CN-5.5` だけが落ちる**（`StatusCode` が **`Requester`** ＝ **上流が登録鍵で (2) を検証して弾いた**）。**`CN-5.3`（上流 1。共通設定の鍵）と他の 4 件は通ったまま** |

> **「通った」だけでは、指定した鍵で署名したかが分からない。**
> **別の鍵を指すと落ちること**で、**行の値が効いていること**を確かめている。

##### 上流が n 件（`CN-5.4` 〜 `CN-5.6`。#292 の段階 1）

**下流コンテナに上流 2 件を登録し、2 つ目を指して連携する。**
**どちらへ行くかは、画面の導線が送る `IdpKey`**（空なら先頭の 1 件 ＝ 従来の押し方）。

| | 測ること |
|---|---|
| **`CN-5.4`** | **2 つ目の上流（鍵も `issuer` も違う OP）と OIDC で連携できる**。**「鍵の違う OP と連携できる」ことは、ここで初めて測れる**（#289 の完了コメントの限界） |
| **`CN-5.5`** | **同じことを SAML2 で**（`entityID` の照合も相手ごと） |
| **`CN-5.6`** | **上流が違っても、同じ（検証済みの）メアドなら同じ下流の利用者になる**（アカウント リンク。#140 の段階 1・3） |

> **`CN-5.6` は、上流ごとに別の `IdPClient`（別の Cookie の入れ物）で測る。**
> **1 つの入れ物で続けると、上流 1 のサインインが残り、
> 上流 2 の連携が失敗しても「同じ利用者」に見えてしまう**（**歯抜けで実測**。直した）。

**歯抜け**（実測 2026/10/13。**compose の `IdFederationUpstreams__upstream2__*` を壊す**）。

| 壊すもの | 期待する結果 |
|---|---|
| `issuer` を上流 1 の値に | **`CN-5.4` / `CN-5.6` が落ちる**（`id_token` の `iss` が合わず、サインインできない）。**`CN-5.5` は通ったまま**（SAML2 は別の行） |
| `client_id` を上流 1 の値に | **`CN-5.4` / `CN-5.6` が落ちる**（**上流 2 に未登録**なので `code` が返らない）。**`CN-5.5` は通ったまま** |
| `IdpKey` を送らない | **上流 1 へ行く**（既定の選び方。**`CN-5.1` がその経路**である） |

##### 初めての利用者を作らない上流（`RT-633.1`・`.2`。#633）

**下流コンテナに、上流 2 を指す「作らない」行（`upstream2_synced`・`upstream2_synced_saml2`。`create_users=false`）を足してある。**
**相手・鍵・`client_id` は `upstream2`・`upstream2_saml2` と同じで、印だけが違う**ので、結果の違いは印から来る。
**上流の利用者は、テストのたびに上流 2 の管理画面で作る**（管理画面で作る利用者はメアドが確認済みなので、上流は `email_verified` を true で返す）。

| | 測ること |
|---|---|
| (1) | 下流に居ない利用者を、作らない行で連携すると、サインインせず、理由の画面（#628 と同じ文面）になる |
| (2) | 対照：下流に居ない別の利用者を、作る行で連携すると、作ってサインインする |
| (3) | 下流の管理画面で同じメアドの利用者を事前に作ると、作らない行でも、その利用者に結び付いてサインインする |
| (4) | 結び付いた後も、作らない行でサインインする |

- **下流コンテナは net10.0 版なので、E2E で測るのは net10.0 版だけ**（人の判断）。**両版のサイトの E2E は上流を単数キーで持ち**、そこで印を立てると、ほかの ID 連携のテストが利用者を作れない。
  **net48 版は、`test.ps1` に一時的に `IdFederationCreateUsers=false` を足して両版で回し、操作ログに、作らずに断った行（OIDC の `default`・SAML2 の `default_saml2`）が出ることを手で確かめた**（2026/12/31）
- **歯抜け**（実測 2026/12/31）：判定（`AccountLink.MayCreateUserOnIdFederation`）を常に作るにすると、`RT-633.1`・`.2` は (1) の「下流にサインインしない」で落ちる。**下流のイメージを作り直さないと、直す前の版が載らない**（`docker compose restart` では古いイメージのまま。`up -d --build` で作り直す）

##### ID 連携だけでサインインさせるドメイン（`RT-639.*`。#639）

**テスト専用のドメイン `e2e639.example` を、両版のサイトの単数キーの上流（`IdFederationEmailDomains`。`test.ps1`）と、下流コンテナの作らない行（`upstream2_synced`・`upstream2_synced_saml2` の `email_domains`）に書いてある。**
**ほかのテストの利用者（`@example.com`）には効かない。** 利用者はテストのたびに管理画面で作って消す。

| | 対象 | 測ること |
|---|---|---|
| `RT-639.1` | 両版のサイト | そのドメインの利用者は、正しいパスワードでもサインインせず、理由が出る。誤ったパスワードには理由を出さない。ROPC は `invalid_grant`。対照に、ほかのドメインの利用者は同じパスワード（と ROPC）で入れる |
| `RT-639.2` | 両版のサイト ← 上流 1 | そのドメインの上流の利用者は、ドメインを書いた上流（単数キー）からの ID 連携（OIDC・SAML2）で入れる |
| `RT-639.3` | net10.0 版のサイト（ブラウザ） | パスキーを登録してからメアドをそのドメインに変えると、同じパスキーでサインインせず、理由が出る（対照に、変える前は入れる） |
| `RT-639.6` | 両版のサイト ← 上流 1 | そのドメインの上流の利用者で ID 連携でサインインし、利用者の管理画面でパスワードを決めても、メアドをドメインの外へ変えられない。ほかのドメインの利用者は、メアドをそのドメインへは変えられず、ほかのドメインへは変えられる（対照） |
| `RT-639.4`・`.5` | 下流コンテナ ← 上流 2 | そのドメインの利用者は、ドメインを書いていない行（`upstream2`・`upstream2_saml2`）からの ID 連携では、作るところでも結び付いた後でも断り、ドメインを書いた行からは入れる（`.4` は OIDC、`.5` は SAML2） |

- **外部ログイン（ソーシャル）は、E2E に相手が無い**ので、判定を単体テスト（`IdFederationEmailDomainsTests`）で測る
- **net48 版にはパスキーのサインインが無い**（#137）ので、`RT-639.3` は net10.0 版だけ
- **歯抜け**（実測 2026/12/31）：判定（`AccountLink.MaySignInWithoutIdFederation`・`MaySignInByIdFederation`）を常に通すにすると、`RT-639.1`（両版）・`.3`・`.4`・`.5` が落ち、通す側の `RT-639.2` は通ったまま。下流のイメージも作り直して載せた（上の `RT-633` と同じ）。**メアドの変更の判定（`AccountLink.MayChangeEmail`）を常に通すにすると、`RT-639.6` が両版で落ちる**（#641 で、`RT-639.6` の手順を、下流の管理画面でパスワードを持つ利用者を先に作り、上流から ID 連携で結び付ける形に変えた後も、同じく両版で落ちる）
- **確認のリンクの口（`/Manage/EmailConfirmation`）の断りは、E2E で測っていない**（設定を足す前に送ったリンクの場合だけ当たり、通しの中では設定を変えられない）

##### メアドが未確認の利用者（`RT-642.*`。#642）

| | 対象 | 測ること |
|---|---|---|
| `RT-642.1` | 両版のサイト ← 上流 1 | 上流の利用者と同じメアドで下流にサインアップした（メアドが未確認の）利用者には、ID 連携（OIDC・SAML2）で結び付けず、理由の画面を出す。上流の利用者の名前で別の利用者も作らない |
| `RT-642.2` | 両版のサイト | ROPC は、サインアップした（メアドが未確認の）利用者を、正しいパスワードでも `invalid_grant` で断る |

- **外部ログイン（ソーシャル）は、E2E に相手が無い**ので、判定を単体テスト（`AccountLinkConfirmedEmailTests`）で測る
- **歯抜け**（実測 2026/12/31）：判定（`AccountLink.CheckLinkToExistingUser` の確認済みの判定と、ROPC の確認済みの判定）を外すと、`RT-642.1`・`.2` が両版で落ちる（結び付いてサインインし、ROPC はトークンを出す）

##### 利用者の一括取り込み（`RT-640.*`。#640）

**管理画面の [一括取り込み]（`/UsersAdmin/Import`）で、ID 連携の上流の利用者を事前に登録する。** 利用者はテストのたびに名前を変えて作り、消す（メアドのドメインはテスト専用の `e2e640.example`）。

| | 対象 | 測ること |
|---|---|---|
| `RT-640.1` | 両版のサイト | 通った行だけを作る（ロールは空なら User、パスワードは無いのでサインインできない）。`@` を含む利用者名・管理のロール・一覧の中で重なる行は作らない。既に在る利用者（利用者名か、大文字小文字だけ違うメアドが一致）は飛ばしてメアドを変えない。同じ一覧を取り込み直しても何も作らない |
| `RT-640.2` | 両版のサイト | SystemAdmin でない利用者は、画面を開けず、偽造防止のトークンを付けて送っても作らない |
| `RT-640.3` | 両版のサイト | 行の数が上限（雛形の既定 1000）を超えた一覧（1001 行）では、どの行も作らず、理由を出す |
| `RT-640.4` | 両版のサイト ← 上流 1 | 上流の利用者と違う利用者名・同じメアドで取り込んだ利用者に、上流からの ID 連携（OIDC）で結び付き、上流の利用者名で新しい利用者を作らない |

- **一覧の読み方と行ごとの確かめの細かい場合は、単体テスト（`UserImportTests`）で測る**

##### 上流で管理する利用者と、LDAP の上流（`RT-641.*`。#641）

**ハイブリッド IdP の通し：LDAP（`ldap`）→ STS 専用モードの上流（`stsldap`）→ 下流**（下の「上流コンテナ」の `ldap`・`stsldap`）。
**`RT-641.1`〜`.3` は、両版のサイトの単数キーの上流の `e2e639.example`（#639 と同じテスト専用のドメイン）で、`RT-641.7`・`.8` は、下流コンテナの `upstream3_ldap`・`upstream3_ldap_saml2` の行の `e2e641.example` で測る。**

| | 対象 | 測ること |
|---|---|---|
| `RT-641.1` | 両版のサイト | そのドメインのメアドでは、サインアップできず、理由が出る（利用者を作らない） |
| `RT-641.2` | 両版のサイト | そのドメインの利用者には、パスワードの失念でメールを送らない（画面は同じ）。メアドをそのドメインへ変える前に送ったリセットのリンクでも、パスワードを決めさせない |
| `RT-641.3` | 両版のサイト ← 上流 1 | そのドメインの利用者は、管理画面で、パスワードの設定・変更、利用者名の変更、パスキーの登録（net10.0 版）、外部ログインの追加、アカウントの削除を断られる（画面を開く GET と、送る POST の両方）。同意の一覧・セッションの一覧・2FA の電話の画面は使える。対照に、ほかのドメインの利用者はパスワードを変える画面を開ける |
| `RT-641.4` | `stsldap` | サインインの画面で、LDAP の利用者が、利用者名（`uid`）でもメアド（`mail`）でも入れ、どちらでも同じ `sub`（UUID の形。LDAP の `entryUUID` から作る）になる |
| `RT-641.5` | `stsldap` | ROPC で、LDAP のパスワードでトークンが出る。`sub` は 2 回とも同じで、別の LDAP の利用者とは違う |
| `RT-641.6` | `stsldap` | 誤ったパスワード・居ない利用者・フィルタの挿し込み（`ldapuser*`・`*`・`ldapuser1)(uid=*`・`*@ldap.e2e.example`）・2 人が持つメアドと uid・3 人が持つメアドと uid（検索の上限（2 件）を超える。画面は 500 にしない）・空のパスワードでは、画面でも ROPC でも入れない（RFC 4515 §3・RFC 4513 §5.1.2） |
| `RT-641.7`・`.8` | 下流コンテナ ← `stsldap` | 下流の一括取り込み（#640）で事前に登録した LDAP の利用者だけが、作らない行（#633）からの ID 連携で入り、メアドで結び付く。同じドメインの登録していない利用者は、作らない理由の画面で断る。入った利用者は、管理画面のパスワードの設定（開くのも送るのも）を断られる。別のブラウザの 2 回目も同じ利用者（`.7` は OIDC、`.8` は SAML2） |
| `IdFederationEmailDomainsTests`（単体テスト） | — | 下流でアカウントを作る・変える操作の判定（`AccountLink.MayManageAccountWithoutIdFederation`）は、サインインの判定と同じドメインの判定 |
| `ExternalUserDirectoryTests`（単体テスト） | — | **空のパスワードは、外のストアの実装へ渡さない**（どのパスワードも通す実装でも通さない） |

- **LDAP の利用者は、LDAP のサンプル（`root/programs/Samples/LdapUserDirectory`）で引く**（外のストアの差し込み口 `IExternalUserDirectory`。#595）。**`1_PublishIdP.ps1` がサンプルを発行してサイトの bin に写し**、`stsldap` の設定 `ExternalUserDirectoryType` が読む（#643 の bin から読む処理を、E2E で踏む）
- **LDAP の利用者のパスワードは、`ldap` のコンテナの環境変数（`LDAP_USER_PASSWORD`）から読む**（テストに書かない。9 節）。**`ldap` か `stsldap` が止まっていると、`RT-641.4`〜`.8` が Skip になる**
- **`ldap` は、認証なしの bind（DN と空のパスワード）をわざと許す**（OpenLDAP の既定は断る）。**許すサーバでも空のパスワードで入れないこと**を測るため
- **ROPC の `username` は利用者名で引く**（通常のモードと同じ。メアドでは引かない）ので、**ROPC で 1 人に決まる確かめを測るのは、同じ uid を持つ利用者**（`dupuid641`・`triuid641`。ほかの OU に置く）。メアドの入力は、画面で測る
- **誤ったパスワードは、`ldapuser2` で送る**（`stsldap` のロックアウトの数えに入る。`ldapuser1` のサインインを測るテストと重ねない）
- **下流コンテナは `mem` のストアで、テストの間は消えない**ので、`RT-641.7`・`.8` が事前に登録した `ldap641` は残す（2 回目の実行では、取り込みが「既に在る」として飛ばす。観測に残る）
- **歯抜け**（実測 2026/12/31）：
  - 区切り 1 の判定（`AccountLink.MayManageAccountWithoutIdFederation`）を常に通すにすると、`RT-641.1`〜`.3` が両版で落ちる
  - LDAP のサンプルのフィルタの値のエスケープ、1 人に決まる確かめ、空のパスワードの断りを、それぞれ外すと `RT-641.6` が落ちる
  - **MPAS の入口（`ExternalUserDirectory.CheckPassword`）の空のパスワードの断りを、直す前の判定（`password == null`）に戻すと、`ExternalUserDirectoryTests` が落ちる。入口を直した後は、サンプルの空のパスワードの断りだけを外しても `RT-641.6` は通る**（以前は、ROPC が空のパスワードを実装へ渡していた）
  - `RT-641.7`・`.8` は、#633・#640・#641 の振る舞いを通しで踏むテストで、新しい判定は無い
  - **別モデルのレビューで、`RT-641.3` が GET の口に偏っていた**（`SetPassword`・`ChangeUserName`・`AddWebAuthnData` は、POST の断りだけを外しても落ちなかった）ので、POST を足した。**net10.0 版の POST `SetPassword` の断りだけを外すと、`RT-641.3` が net10.0 版で落ちる**
- **測っていないもの**：**外部ログインの戻り（`/Manage/ExternalLoginCallback`）の断り**（E2E に外部ログインの相手が無い）、**net48 版の STS 専用モードで LDAP を引くこと**（コンテナは net10.0 版だけ）、**LDAPS**（E2E は compose の中の平文の LDAP。サンプルの既定は LDAPS）、**Windows での LDAP の実装**（#644 の現象は Linux だけと見ている）、**LDAP の側で利用者を作り直して `entryUUID` が変わったときの影の行**、**AD**（識別子が `objectGUID`（バイナリ）なので、サンプルは合わない）

##### 利用者名とメアドは、大文字小文字を区別せずに引く（`RT-645.*`。#645）

| | 対象 | 測ること |
|---|---|---|
| `RT-645.1` | 両版のサイト | 登録と大文字小文字の違う利用者名でも、メアドでも、サインインの画面で入れる（対照に、登録のとおりの利用者名でも入れる） |
| `RT-645.2` | 両版のサイト | 大文字小文字だけ違う利用者名・メアドでのサインアップは、画面にエラーを出し、利用者を作らない（エラーの画面にしない） |
| `NormalizeKeyTests`（単体テスト） | — | net48 版が作る正規化した値（`ApplicationUser.NormalizeKey`）は、ASP.NET Core Identity の既定（`UpperInvariantLookupNormalizer`）と同じ値になる（トルコ語の文化でも） |

- **以前は、net48 版だけ、利用者名・メアドを元の列とそのままの値で比べた**ので、**Oracle のストアでは大文字小文字を区別し**、引けない利用者を作りに行って、正規化した列の一意制約で落ちた（`ORA-00001`。一括取り込みの `RT-640.1` で見つけた）。**SQL Server は既定の照合順序に任せていた**（区別する照合順序の DB では同じことが起きた）。**#645 で、net48 版も 3 方言とも正規化した列で比べる**（net10.0 版と同じ）
- **`mem` と SQL Server のストアの通しでは、直す前も通る。Oracle のストアの net48 版で測る**（直す前は `RT-645.1`・`.2`・`RT-640.1` が net48 版で落ち、net10.0 版は通った。実測 2027/01/01）
- **net48 版は PostgreSQL を使えない**（Npgsql の参照が `#if NETCORE`。`test.ps1`）ので、`npg` では net48 版の分が Skip になる
- **歯抜け**（実測 2027/01/01）：`NormalizeKey` を以前の形（文化に依る `ToUpper()`）にすると、`NormalizeKeyTests` が落ちる（トルコ語の文化の `i`、正規化していない結合文字）
- **歯抜け**（実測 2026/12/31）：行の数の上限の判定と管理のロールの断りを外し、net10.0 版の取り込みの口の認可を外すと、`RT-640.1`（両版）・`.2`（net10.0 版）・`.3`（両版）が落ちる。**`RT-640.4` は通る側**（結び付けは #140 からの振る舞い）で、このときは `.3` が作った 1001 人で一覧が流れて落ちた（判定には関わらない）

##### 画面と登録の認可・鍵の暗号化の alg（`RT-648.*`。#648）

| | 対象 | 測ること |
|---|---|---|
| `RT-648.1` | 両版のサイト | 発行者の管理画面（`/SoftwareStatementAdmin`）は、`SystemAdmin` を持たないテスト利用者では一覧・作成の画面が開かず、作成の POST で行ができない（同じ鍵で管理者が作れる） |
| `RT-648.2` | 両版のサイト | クライアントの登録の画面は、`User` のロールだけの使い捨ての利用者では一覧・作成の画面が開かず、作成の POST で登録ができず（同じ `client_id` で `Admin` のテスト利用者が作れる）、削除の POST でほかの利用者の登録が消えない |
| `RT-648.3` | 両版のサイト | 動的登録の `POST`・`PUT` に `client_mode=fapi2` を足しても、登録種別は `normal` のまま（登録の画面で見る） |
| `RT-648.4` | 両版のサイト | 登録の画面の POST に、欄の無い項目（`OwnerUserId`・`RegistrationAccessToken`・`JwkECDsaPublickey`）を足しても、所有者は自分のままで、足したトークンで管理の API（RFC 7592）は 401 になり、足した EC の鍵では認証できない |
| `RT-648.5` | 両版のサイト | Discovery の `id_token_encryption_alg_values_supported` は `RSA-OAEP` だけで、暗号化の alg の一覧のどれにも `RSA1_5` が無い |

- **#599 で、両版のコントローラを読んで確かめただけで、テストで測っていなかった認可**を測る（`THR-ASVS-8.2.1`・`8.2.3`・`11.3.1`）
- **以前は、登録の画面の作成の POST が、画面に欄の無い `RegistrationAccessToken`（管理の API のトークンのハッシュ）と `JwkECDsaPublickey` を、フォームの値のまま保管した**（更新は現行の行から持ち越していた）。**#648 で、作成でも受けない**。**`RT-482.1` は EC の鍵を動的登録の `jwks` で入れ、画面で fapi2 に直す形にした**（部品 `DynamicClientRegistration.RegisterOwnedAsync`）ので、**動的登録が閉じた配備では Skip する**
- **歯抜け**（実測 2027/01/01）：net10.0 版の門番（発行者の管理画面のロールの確かめ、登録の画面の `[Authorize(Roles = …)]`）を外すと `RT-648.1`・`.2` が落ち、作成の POST の門番だけを外しても POST の確かめで落ちる。Discovery に `RSA1_5` を足すと両版の `RT-648.5` が落ちる。動的登録が `client_mode` を読む版では両版の `RT-648.3` が落ちる。登録の画面の直しを外すと両版の `RT-648.4` が（管理の API の GET が 200 になり）落ち、EC の鍵の直しだけを外しても（EC の鍵で認証できて）落ちる
- **削除の POST は、所有者でも照合する**（`GetByOwnerAndClientID`）ので、門番だけを外しても `RT-648.2` の削除の確かめは通る（門番と所有者の照合を合わせて測る）

##### 利用者ストアの秘密の暗号と、pairwise の sub・persistent の NameID（`RT-646.*`。#646）

| | 対象 | 測ること |
|---|---|---|
| `RT-646.1` | 両版のサイト | 管理画面で、`saml:`（SAML2 の persistent の NameID の Sector の接頭辞）で始まる `client_id` の登録は作られない（同じ形で、接頭辞の無い `client_id` は作られる） |

- **利用者ストアの秘密は AES-256-GCM（`enc:v2:`）で書き、MAC の無い AES-CBC（`enc:v1:`）は読むだけにした。** pairwise の `sub` と SAML2 の persistent の NameID は、戻せない HMAC-SHA256 で作って表（`SubjectIdentifier`）に記録し、表でだけ引く（`THR-ASVS-11.3.2`・`11.3.3`・`11.4.4`）
- **暗号文と作り方は、単体テストで測る**（`SecretProtectorTests`・`PairwiseSubjectTests`。固定の値は .NET の標準の `AesGcm`・`HKDF`・`HMACSHA256` で作った）。**E2E は、暗号化した秘密で認証できること（`RT-297.1`）と、pairwise の `sub` で `/userinfo` が引けること（`PairwiseTests`）を、これまでどおり測る**
- **歯抜け**（実測 2027/01/01）：net10.0 版の `saml:` の確かめを外すと、net10.0 版の `RT-646.1` が落ちる。`SecretProtector` の AAD を空にした版と HKDF の Expand の番号を変えた版、PPID の区切りの 0x00 を外した版で、別の実装の固定の値を読むテストが落ちる

##### 推測できないはずの値を、暗号論的な乱数の 160 ビットで作る（`RT-647.*`。#647）

| | 対象 | 測ること |
|---|---|---|
| `RT-647.1` | 両版のサイト | OP のセッションの値（Cookie `op_session`）と認可コードが、160 ビットを表す小文字の base32（32 文字）である |
| `RT-647.2` | 両版のサイト（ID 連携の上流のコンテナ） | ID 連携（RP の役）で上流の認可要求に付ける `nonce` が、同じ形である（上流が止まっていれば Skip する） |

- **OWASP ASVS 5.0.0 11.5.1 は、推測できないはずの値を暗号論的な乱数から 128 ビット以上で作ることを求め、UUID を認めない**（`THR-ASVS-11.5.1`）。**以前は、認可コードが UUID 2 つ分、OP のセッションの値・セッションの記録の識別子・SecurityStamp（net48 版と STS 専用モードの影の行）が UUID 1 つ、上流へ送る `nonce`（と自己テストの RP の `nonce`）が英数字 20 文字（約 119 ビット）だった**
- **net48 版の SecurityStamp は、部品（ASP.NET Identity 2）が `Guid.NewGuid()` で作ってストアに渡す**ので、ストアの `SetSecurityStampAsync` で渡された値を使わずに `RandomToken` を書く
- **乱数の質は外から測れない**ので、値の形で作り方を確かめる（`RT-541.1` と同じ）。**セッションの記録の識別子と SecurityStamp は外から見えないので、形を測っていない**（働くことは、セッションの一覧・サインアウト・2FA・STS 専用モードの E2E が測る）
- **歯抜け**（実測 2027/01/02）：直す前の内容に戻すと両版の `RT-647.1`・`.2` が落ち、OP のセッションの値だけを戻しても両版の `RT-647.1` が落ちる

##### 制御文字を含む利用者名と、操作ログの偽造（`RT-657.*`。#657）

| | 対象 | 測ること |
|---|---|---|
| `RT-657.1` | 両版のサイト | サインアップで、改行を含む利用者名を断り、理由を出し、利用者を作らず、操作ログに偽の行が入らない |
| `RT-657.2` | 両版のサイト | 利用者の管理画面の利用者名の変更で、同じく断り、利用者名は元のまま |
| `RT-657.3` | 両版のサイト | 管理者の利用者の作成で、同じく断る |
| `RT-657.4` | 両版のサイト | 管理者の利用者の編集で、改行を含む利用者名へ変えるのを断り、利用者名は元のまま |
| 単体テスト `UserIdentifierTests` | — | 制御文字（C0・DEL・C1・U+2028・U+2029）を含む利用者名は使えず、境目の外（U+007E・U+00A0・U+2027 など）は使える。外部の名前・メアドの「@」より前も同じ（通らなければ作らない） |
| 単体テスト `OperationLogLineTests` | — | 操作ログの行の改行・制御文字を `%XX` にし、制御文字を含まない行は変えない（既にいる利用者の名前でも行を分けない） |

- **入れる名前は「この回だけの前半 + CR LF + 偽の行」。** 偽の行は、この回だけの目印を持つので、並べて走るほかのテストの行と混ざらない（`SiteLog.ForgedLineAsync`）。**名前は 64 文字（画面の上限）に収める**（超えると、長さの確かめで先に断られ、制御文字の確かめを測らない）
- **E2E が測る口は、サインアップ・利用者名の変更・管理者の作成と編集の 4 つ。** 一括取り込み（`UserImport`）と外部ログイン・ID 連携（`NewUserNameFromExternal`。通らなければ作らず、呼び出し元の 6 か所は #516 の null の扱いで断る）は、同じ `IsValidUserName` の判定を単体テストで測る
- **符号化は `%` を残す**（Open棟梁 の `EncodeTrailingField`）ので、名前に書いた文字の `%0A` と、符号化した改行は、ログの上で見分けられない（行は分かれない）
- **操作ログの書き出しの口（`Logging.MyOperationTrace`）の符号化は、#657 の後は制御文字を含む利用者を作れないので、E2E では測れない**（単体テストで測る）
- **歯抜け**（実測 2027/01/02）：利用者名の確かめと書き出しの口の符号化の両方を外すと、両版の `RT-657.1`〜`.3` が落ち、両版の操作ログに偽の行が 11 行ずつ入った（`RT-657.4` は、その後に足し、利用者名の確かめだけを外した版で両版とも落ちた）。`ToOperationLine` を素通しにすると、`OperationLogLineTests` が 10 件落ちる。利用者名の確かめだけを外すと、作られた利用者の行（両版で 22 行）は、どれも `%0D%0A` に符号化されて 1 行に収まった（書き出しの口がつながっていること）

##### 認証と認可の失敗を、操作ログに残す（`RT-654.*`。#654）

| | 対象 | 測ること |
|---|---|---|
| `RT-654.1` | 両版のサイト | サインインの画面で、居る利用者のパスワードを誤ると、`password/wrong_password` の行が残り、どの行にも送ったパスワードが無い |
| `RT-654.2` | 両版のサイト | 居ない利用者名で送ると、`password/unknown_user` の行が、入れた値（`entered: "…"`）と一緒に残る |
| `RT-654.3` | 両版のサイト | パスワードを続けて誤ると、ロックアウトが掛かった行（`lockout_started`）と、その後の試みの行（`locked_out`）が残る（2 回目が窓を過ぎたら観測） |
| `RT-654.4` | 両版のサイト | ROPC で、パスワードの誤りと居ない利用者の行が、クライアントと一緒に残る（ROPC を無効にした配備では Skip） |
| `RT-654.5` | 両版のサイト | コードの 2FA（Email）の誤り・ロックアウトが掛かった行・その後の試みの行が残る（`2fa_code`） |
| `RT-654.6` | net10.0 版 | 認証アプリのコードと回復コードの誤りの行が残る（`2fa_authenticator`・`2fa_recovery_code`） |
| `RT-654.7` | 両版のサイト | ロールの無い利用者が、利用者の管理画面とロールで閉じた画面（`/Manage/Saml2OAuth2DataList`）を開くと、`Authorization failed [… reason: forbidden …]` の行が残る |

- **行は、この回だけの利用者名で引く**（`SiteLog.AuthenticationFailureAsync`・`AuthorizationFailureAsync`）。並べて走るほかのテストの行と混ざらない
- **net48 版の部品（ASP.NET Identity 2）は、ロックアウトを掛けた試みにはふつうの失敗を返し、次の試みからロックアウトの画面を出す**ので、`RT-654.5` は上限の 1 回先まで送る。**理由は、部品の戻り値ではなく、試みの前と後のロックアウトの状態で決める**
- **測っていないもの**：プッシュの 2FA の失敗（認証デバイスの承認が要る）、パスキーの失敗（ブラウザの仮想の認証器が要る）、管理画面の `not_authenticated`・`locked_down`（サインインしていない要求の行は、利用者で引けない。`locked_down` は、管理画面を閉じた構成が要る。`not_authenticated` を書くのは、クラスに `[Authorize]` の無い利用者とロールの管理画面だけ）
- **歯抜け**（実測 2027/01/02）：失敗の行を書く口を空にすると両版の `RT-654.1`〜`.4` が、2FA の失敗を書く口を空にすると両版の `RT-654.5` と `RT-654.6` が、認可の失敗を書く口を空にすると両版の `RT-654.7` が落ちた

##### 目視の手順（実測 2026/10/08）

**両方を作り直した状態から 1 巡測った。**

| 手順 | 実測 |
|---|---|
| 1. 両方の Discovery | **`issuer` が違う**（`https://ssoauth.opentouryo.com` / `https://downstream.ssoauth.opentouryo.com`） |
| 2. 下流の `jwkcerts` | **鍵が 4 つ**（マウントした署名鍵まで読めている） |
| 3. 上流でサインイン | HTTP 302 |
| 4. 下流で「ID 連携でサインイン」 | 上流の `/authorize` へリダイレクト |
| 5. 1 回目 | **同意画面**（#280 と同じ。同意を 1 度整える）→ `code` |
| 6. 下流へ戻す | `/Manage/Index` が **HTTP 200**（サインインできた） |
| 7. 2 回目 | **同じ利用者**（`super_tanaka`）。連携キーが `(iss, sub)` であること |
| 8. Cookie | **上流・下流が並んだ**（下記） |

```
.upstream_MultiPurposeAuthSite        .downstream_MultiPurposeAuthSite
upstream_auth_time                    downstream_auth_time
upstream_MultiPurposeAuthSiteSession  downstream_MultiPurposeAuthSiteSession
```

**`token` / `userinfo` が `http://upstream:8080` で届いていることは、6 で分かる**
（届いていなければ `/Manage/Index` は 200 にならない）。

##### AntiForgery の Cookie も、名前が分かれる（✅ 修正済み。#282）

**#281 の時点では、AntiForgery だけが同じ名前であった**（`CookieNamePrefix` が掛かっていなかった）。
**片方がもう片方のトークンを上書きし、ログに復号失敗が残っていた。**

| | AntiForgery の Cookie 名 |
|---|---|
| #282 より前 | 上流 `.AspNetCore.Antiforgery.xxxxxxxxxxx` / 下流 `.AspNetCore.Antiforgery.xxxxxxxxxxx`（**同じ**） |
| #282 より後 | 上流 `.upstream_AspNetCore.Antiforgery.…` / 下流 `.downstream_AspNetCore.Antiforgery.…`（**分かれた**） |

**実測（2026/10/08。#282 の後）** : ID 連携を 2 巡させて、
**`The antiforgery token could not be decrypted.` が両方とも 0 件**（直す前は上流 5 件 / 下流 10 件）。

> **名前は DataProtection の識別子から導かれる**（net10.0 版。実測）。
> **#279 で `SetApplicationName` を入れたので、`DataProtectionKeyPath` を設定した配備同士は、
> パスが違っても同じ名前になる。** そのため、**接頭辞で分けるのが必須になった。**

#### 上流コンテナの自己テスト（#250）

**自己テストは「サーバが自分自身を WebAPI で呼ぶ」**（`client_credentials` など）。
**コンテナの中からは、外向けのホスト名・ポートに届かない。**

```
コンテナ内   localhost:8080  : OPEN      ← 待ち受け（HTTP）
コンテナ内   localhost:8081  : OPEN      ← 待ち受け（HTTPS）
コンテナ内   localhost:44301 : CLOSED    ← ホスト側の公開ポート。**届かない**
```

**`docker-compose.yml` が `OAuth2ContainerizatedAuthSvrEPRootURI` に
`http://localhost:8080` を与えている。** `Helper.GetContainerizatedAuthZServerUri` が、
`Helper` を通る WebAPI 呼び出しの宛先をこれに差し替える（**Windows でないときだけ働く**）。

> **HTTP のループバックにしてある。** HTTPS（8081）にすると、
> **コンテナの中でホストの開発用証明書を検証できず**、証明書を信頼させる手当てが要る。
> **自分自身への呼び出しなので、コンテナの外には出ない。**

**実測（`/Home/Saml2OAuth2Starters` のボタンを叩いた結果）。**

| ボタン | 結果 |
|---|---|
| `ClientCredentialsFlow` | **`access_token` が返る** |
| `ResourceOwnerPasswordCredentialsFlow` | **`access_token` が返る** |
| `JWTBearerTokenFlow` | **`access_token` が返る** |
| `DeviceAuthZGrant` | 応答画面（`DeviceAuthZResponse`）まで進む |
| `FAPI_CIBA_Profile` | `access_denied : The authentication device is not registered.`（**認証デバイスの登録が要る**。`RT-246.3` が Skip なのと同じ理由） |

**画面遷移を伴うもの**（認可エンドポイントへブラウザが飛ぶ Authorization Code / Implicit / Hybrid / PKCE、
および mTLS を使う FAPI2）は、**ここでは測っていない。**
**mTLS はクライアント証明書の持ち込みが要る**ので、コンテナでは動かない。

**起動できたかは、ディスカバリで確かめる。**

```powershell
Invoke-RestMethod https://localhost:44301/.well-known/openid-configuration
Invoke-RestMethod https://localhost:44301/jwkcerts   # 鍵が 4 つ出る（実測 2026/10/08）
```

**`jwkcerts` が返れば、マウントした署名鍵まで読めている。**

> **DataProtection の鍵の置き場（#251）も、ここで効いている。**
> `appSettings__DataProtectionKeyPath=/keys` を `container/E2E/keys` にマウントしてあるので、
> **コンテナを作り直してもサインインが切れない。**
>
> **実測** : サインインしてから `docker restart` / `docker compose rm -sf` + `up` を
> それぞれ 2 回。**4 回とも `/Manage/Index` は 200**（サインインは維持された）。
>
> **起動を待たずに叩くと、サインイン画面に飛ばされる。** 判定の前に
> `jwkcerts` が返るまで待つこと（決め打ちの `sleep` では足りないことがある）。

**ID フェデレーションの目視・E2E は、まだこれから**（5 節「ID フェデレーション」）。

### 4 つのストアの実測

**実測 2026/10/06**（#272 を全部入れた後。`prompt` の 4 値すべての E2E を含む）。
ビルドは net48 / net10.0 とも エラー 0 / 警告 0。

| ストア | 成功 | 失敗 | Skip | 備考 |
|---|---|---|---|---|
| `mem`（既定） | **510** | **0** | 1 | `RT-246.3` core（mTLS フックの副作用） |
| `sql` | **510** | **0** | 1 | 同上 |
| `ora` | **510** | **0** | 1 | 同上 |
| `npg` | **257** | **0** | 254 | **net48 版を起動しないぶんが Skip**（`Npgsql` が `#if NETCORE`。netfx 253）＋ 上記 1 件 |

> **同じ日の推移**（どれも 4 ストアとも失敗 0）。
>
> | 時点 | `mem` / `sql` / `ora` | `npg` | 増えたもの |
> |---|---|---|---|
> | #269 | 490 | 247 | — |
> | #270 | 492 | 248 | `RT-270.1`（core / netfx） |
> | #271 | 492 | 248 | （増えていない。E2E を足していない） |
> | #272 の段階 1 | **498** | **251** | `RT-272.1`〜`RT-272.3`（× 2 対象） |
> | #272 の段階 2 | **506** | **255** | `RT-272.4`〜`RT-272.7`（× 2 対象） |
> | #272 の `prompt` の残り | **510** | **257** | `RT-272.8` / `RT-272.9`（× 2 対象） |
>
> **段階 2 では、作り直した DB でだけ落ちるものが 1 件出た**（`sql` の `RT-188.4`）。
> **`prompt=none` を自分で送るテストが、先に走ったテストの同意に依存していた**ためで、
> **対象ごとに 1 度同意を通す**形に直した（上の「同意を記録するようになった」）。
>
> **`ora` で `RT-186.1` が 1 度落ちたが、再現しなかった**（下の「以前の実測」の揺れと同種と見ている）。

**DB ストアだけで出る失敗が 3 つ出た。** どれも直してある（下記）。

> **#260 を直したときの記録（2026/10/03）** : 4 ストアとも **474 / 0 / 3**
> （`npg` は 239 / 0 / 238）。**その後 #261〜#267 でケースが増え**、
> **#263 で `RT-245.4` の Skip が外れた**（C-10 を直したため）。

#### DB ストアだけで出た失敗（#266 で踏んだ）

**`mem` では出ない。** **種データがストアに書かれるようになって初めて出た**（#264）。

| | 症状 | 原因 | 直し方 |
|---|---|---|---|
| 1 | **`core` が 247 件 Skip**（`sql`） | **初回の種データ作成が重く**（クライアント登録 17 件）、並行して走ったクラスの**到達性プローブが 10 秒で時間切れ**。`_reachable = false` を掴むと、その対象が全部 Skip になる | **プローブを 3 回まで試す**（`TargetInfo.Probe`。間隔 5 秒） |
| 2 | **`npg` で 190 件失敗**（`GET /Account/Login` が HTTP 500） | **画面の選択肢（`Ddl*Items`）が登録 JSON に直列化されていた。** 登録 1 件が **3,108 文字**になり、**Oracle / PostgreSQL の `UnstructuredData`（2000 文字）に収まらない**（`22001`） | **`Ddl*Items` に `[JsonIgnore]`**（`ManageAddSaml2OAuth2DataViewModel`） |
| 3 | 2 を直しても、**長い登録はまだ入らない** | **`UnstructuredData` の型が 3 方言で揃っていない**（#269） | **Oracle は `NCLOB`、PostgreSQL は `text`**（下記） |

> **2 は、画面から登録するときにも起きていた**（E2E が画面登録を駆動していなかったので見えていなかった）。

#### `UnstructuredData` の型を 3 方言で揃えた（#269）

**揃っていなかった。** **SQL Server だけ上限が無く、Oracle と PostgreSQL は 2000 文字**だった。
**SQL Server で保存できる登録が、Oracle / PostgreSQL では保存できない**という形である。

| テーブル | SQL Server | Oracle | PostgreSQL |
|---|---|---|---|
| `Users` / `FIDO2Data` / `CibaData` | `nvarchar(max)` | **`NVARCHAR2(2000)` → `NCLOB`** | **`varchar(2000)` → `text`** |
| ~~`Saml2OAuth2Data`~~ | — | — | — | **#270 で列を落とした** |

**Oracle は単純に広げられない。** **`NVARCHAR2` は 2000 文字（4000 バイト）が上限**で、
**`MAX_STRING_SIZE = EXTENDED`**（データベース全体の設定。戻せない）か **`NCLOB`** しかない。
**配備側の設定に踏み込まない**ので `NCLOB` にした。

**クライアント登録は全項目が 1 つの JSON に入っていた**（`Saml2OAuth2Data.UnstructuredData`）ので、
**画面から入れられる範囲でも 2000 文字を超えた** —
`Const.MaxLengthOfUri`（**512**）の項目が 5 つ ＋ JWK 2 本（約 890 文字）。

> **そのクライアント登録は、#270 で専用列に切り出した。**
> **`Saml2OAuth2Data` に `UnstructuredData` 列はもう無い**（下の「専用列に切り出した」）。
> **列ごとに幅を決めたので、この節の問題はクライアント登録には起きない。**
> **残る 3 表（`Users` / `FIDO2Data` / `CibaData`）には引き続き効く**ので、#269 の型を揃えたことは無駄になっていない。

- **E2E** : **`RT-269.1`**（`web_origins` 24 件 ＋ 長い `redirect_uri` 2 つで
  **2000 文字を超える登録**を作り、**先頭と末尾のオリジンの両方で CORS が通る**ことを見る）
- **`mem` では幅の問題を測れない**（辞書なので上限が無い）。**効くのは `sql` / `ora` / `npg`**
- **既存のデータベースは作り直すのが早い**（`container/Store/` は使い捨て）。
  **`ALTER` で広げるなら**、PostgreSQL は `ALTER TABLE ... ALTER COLUMN ... TYPE text`、
  **Oracle は `NVARCHAR2` から `NCLOB` へ直接変更できない**ので
  **列を足して移してから入れ替える**

#### 同意（consent）を記録するようになった（#272 の段階 2）

**これが E2E に一番広く響いた変更である。**

**記録が無いクライアントに `prompt=none` で認可を求めると `consent_required`** になる。
**`Flows.AuthorizeCodeAsync` は常に `prompt=none` を付けていた**ので、そのままでは通らない。

| 直したところ | |
|---|---|
| `Flows.AuthorizeCodeAsync` | **`prompt=none` を付けない**。代わりに**同意画面が出たら「許可」まで進める**（`AuthorizeAndGrantAsync`） |
| `TargetInfo.EnsureSeedData` | **対象ごとに 1 度だけ、構成ファイルのクライアントの同意を通す**（`EnsureConsentSeed`） |
| `Flows.EnsureConsentAsync` | **`prompt=none` を自分で送るテスト**が先に呼ぶ口 |
| `RT-247.1` | 観測点を「同意画面まで進む」から**「再びサインインへ送られない」**へ（記録が在ると同意画面を飛ばすため） |
| `HomeController`（自己テスト） | **OIDC のボタンの固定の `prompt=none` を外した**。付けたままだと**記録が無い配備で初回に必ず `consent_required`** になる |
| `AccountController`（**ID 連携**） | **このときは見落としていた。** **#287 で外した**（同じ理由。**利用者が押す導線で UI を禁じていた**） |
| `RT-247.1` の手順 4 | **URL の形だけを見る**（辿らない）。**辿ると再認証が起き、手順 5 が測れなくなる** |

> **順序で結果が変わるのが一番危い。**
> `prompt=none` を送るテストは **12 フイルに散っている**ので、
> **先に走ったテストが同意を通していたかどうかで合否が変わる**ことになる。
> **実際に、`mem` では通るのに作り直した `sql` で `RT-188.4` が落ちた。**
> そのため、**種データと同じところで 1 度だけ通す**形にしてある。

> **自己テスト画面も忘れない。**
> **`HomeController` の OIDC ボタンは `prompt=none` を固定で付けていた**ので、
> **同意を記録するようになった時点で、新しい配備では使えなくなっていた。**
> **E2E では見えなかった** — 上の種データが同意を通していたためである。
> **人が指摘して気付いた。**

**通すのは構成ファイルのクライアントだけである。**
**種データの `TestClient_19` は、「記録が無いこと」を測るために在る**ので、
**どのテストも「許可」を押してはならない**（押すと DB ストアで 2 回目から測れなくなる）。

- **E2E** : `RT-272.4`（記録が無ければ `consent_required`）/
  `RT-272.5`（`prompt=consent` は記録が在っても出す）/
  `RT-272.6`（**拒否** → `access_denied`。E-6）/
  `RT-272.7`（**管理画面からの取り消し**） /
  `RT-272.8`（**`prompt=login`**。再認証と、印で繰り返しにならないこと）/
  `RT-272.9`（**`prompt=select_account`**。同意画面と「別のアカウントでログイン」）
- **DDL 3 方言に `ConsentGrant` 表を足した。** **`container/Store/` は作り直す**こと

##### 「認可の後は管理画面が 302 になる」は、調べたら誤りだった

**一度そう観測して、そのまま書いていた。** **後で測り直したら再現しなかった。**

**認可フローの前後で `/Manage/Index` を測った実測**（2026/10/06。net10.0）。

| 時点 | `/Manage/Index` | Cookie |
|---|---|---|
| サインイン直後 | **200** | `.AspNetCore.Identity.Application` ほか 4 件 |
| 認可の GET（同意画面）の後 | **200** | **同一** |
| 同意の POST（code 発行）の後 | **200** | **同一** |

**認可フローはセッションを壊していない。**
`RT-272.7` は**同じクライアントで通る**ので、別の `IdPClient` にする回避策も外した。

**当時の 302 の正体は、下の `FooterScriptsSection` の漏れであったと見ている**
（net48 は `customErrors` が例外を 302 に変えるため）。
**ただし、`/Manage/Index`（この画面とは関係がない）を 302 と観測した説明にはなっていない。**
**そこは分からないままである。**

**教訓は、「1 度の観測を原因と混同しない」こと。**
**回避策を入れる前に、切り分けの測定をすればよかった。**
今回は、**`/Manage/Index` も 302 だった**という 1 行の観測を根拠に、
**「認可フローがセッションを壊す」という説を置いてしまった。**

##### 画面を足したときは、`FooterScriptsSection` を忘れない

**共通の `_Layout.cshtml` が `RenderSection("FooterScriptsSection", required: true)` を持つ。**
**書かないと、画面を開いたときに落ちる。**

| 系統 | そのときの見え方 |
|---|---|
| net10.0 | **HTTP 500**（例外がそのまま返る） |
| net48 | **HTTP 302**（`customErrors` がエラー画面へ送る） |

**net48 の 302 は「未認証」と見分けがつかない。**
**認証を疑って時間を使った**が、原因は画面側だった。
**net10.0 側の 500 を先に見れば、すぐに分かる**（ログに例外の文面が出る）。

#### SAML2 の E2E を足した（#275 / #276）

**DDL は変えていないが、種データの `client_id` を変えたので `container/Store/` は作り直す**こと。

**種データの `client_id` を変えたら、必ず作り直す。**
**古い `client_id` の登録が残り、テストが古い値を引く**（**種データは init SQL が入れる**）。

> **#307 の段階 5-a-1 より前は、もっと硬い形で落ちた** —
> **`Saml2OAuth2Data.ClientID` が `Users.ClientID` への外部キーを持っていた**ので、
> **古い id の利用者が残っていると、新しい id の登録を入れられなかった。**
>
> ```
> INSERT ステートメントが FOREIGN KEY 制約 "FK.Saml2OAuth2Data.Users_ClientID" と競合しています。
> ```
>
> **いまは外部キーが `OwnerUserId` → `Users.Id` に張り替わり、種データは所有者を持たない**ので、
> **この形では出ない。** **作り直す理由は上の 1 行に変わった。**

**種データは `CreateData`（`GET /Account/Login`）の中で作られる**ので、
**ここで落ちると `/Account/Login` そのものが落ちる。**

| 症状 | |
|---|---|
| **net10.0 版** | `GET /Account/Login` が **HTTP 500** |
| **net48 版** | **HTTP 302**（`customErrors` が例外をリダイレクトに変える） |
| **E2E** | **`__RequestVerificationToken` が取れず、サインインを要する全件が落ちる**（実測 416 / 543） |

**「ほぼ全件が落ちる」ときは、まず `/Account/Login` を 1 回叩くこと。**
**個々のテストを追っても何も分からない**（どれも同じ 1 行で落ちている）。

> **`client_id` の接頭辞の付け方に注意。**
> **`e2e0tcNN` の `NN` は `TestClient_NN` ではない。**
> `TestClient2_2` が `e2e0tc22`、`TestClient2_3` が `e2e0tc23`、
> `TestClient4_2` が `e2e0tc42`、`TestClient4_3` が `e2e0tc43` を使っている。
> **`TestClient_22` に `e2e0tc22` を取ろうとして衝突した**（#275）。
> **先に在る方が登録され、こちらは「登録されていない」ことになり、**
> **SAML の応答が返らないという形で出た。** SAML の分は `e2e0saNN` にしてある。

#### オンライン決済サービスを取り下げ、`Users.PaymentInformation` を落とした

**DDL が変わったので、`container/Store/` は作り直すこと**
（`2_DockerComposeDown.bat` → `1_DockerComposeUp.bat`）。

| | |
|---|---|
| **落とした列** | `Users.PaymentInformation`（3 方言）。**支払元情報（Stripe / PAY.JP の顧客 ID）だった** |
| **種データ** | **`TestClient_15` の `redirect_uri_code` を、記号 `test_self_code_manage` から実 URL（`https://rtc10.example/cb`）に変えた** |

> **経緯は `programs/CommonLibrary/ANALYSIS.md` の 13 節。**
> **もともと SaaS 基盤にしたかった**ので決済を実装していたが、
> **認証基盤に注力する**ことにし、**維持の手間に見合わない**ため取り下げた。
> **管理画面の「トークンを取る」も同時に落とした**
> （**決済の WebAPI `/ChageToUser` を呼ぶためのもの**だった）。

**種データは「登録が無ければ入れる（在れば触らない）」**ので、
**登録値を変えたときは、作り直さないと古い値のままになる。**

> **実測（2026/10/09）** : `mem` と `sql` は 561/0/1 で通ったが、
> **`npg` だけ `RT-C10.1` が落ちた。**
> **DB を見ると `TestClient_15` の `redirect_uri_code` が
> `test_self_code_manage` のまま**だった（`sql` 側は新しい値が入っていた）。
> **コードの不具合ではなく、作り直していない `container/Store/` の側である。**

**列が残っていても、アプリは動く**（`SELECT *` で読み、INSERT・UPDATE では触らない）。
**実測 : 列が在る `sql` の DB に対して 561/0/1 で通った。**
**使っている DB から落とすなら、手で `ALTER TABLE ... DROP COLUMN` する。**

#### WebAuthn を復活させ、`Users.FIDO2PublicKey` を落とした（#137）

**DDL が変わったので、`container/Store/` は作り直すこと**
（`2_DockerComposeDown.bat` → `1_DockerComposeUp.bat`）。

| | |
|---|---|
| **落とした列** | `Users.FIDO2PublicKey`（3 方言）。**MsPass（Microsoft Passport）専用だった** |
| **表はそのまま** | `FIDO2Data`（`PublicKeyId` / `UserName` / `UnstructuredData`） |
| **入れ物の形が変わった** | `UnstructuredData` に入れる JSON は**自前の `StoredCredential`** になった（以前は `Fido2NetLib.Development.StoredCredential`。**`Development` 名前空間は 3.0 で消えた**） |

**古い行は読めない。** とはいえ、**測った時点で `FIDO2Data` は 0 行だった**
（`container/Store/` の `sql`。#270 の調査）ので、**実際に読む行は存在しない。**

- **E2E** : `RT-137.1`（登録の要求）/ `RT-137.2`（認証の要求）/
  `RT-137.3`（壊れた入力を封筒に入れて 200 で返す）/ `RT-137.4`（challenge を使い回していない）
- **net48 版は退役した**ので、`RT-137.1` / `RT-137.2` の netfx 側は**「口が無いこと」を測る**

##### 登録と認証そのものは、この基盤では測れない

**`navigator.credentials` を呼ぶのはブラウザである。**
**attestation / assertion を作るには、仮想認証器（CDP の WebAuthn ドメイン）が要る。**
**E2E の大半は HttpClient だけなので、ここは測らないと決めてある。**
**描画は `Tests/WebUI`（`UI-n.n`）で測る**（#277 の段階 7）。

**測っているのは、要求を組み立てる段と、壊れた入力の扱いである。**
**「通った」の範囲を広く読まないこと。**

##### 歯が立つことの確かめ方（実施済み）

| 崩したところ | 結果 |
|---|---|
| `appsettings.json` の `FIDOServerMode` を `none` にした | **core の 4 件が落ちた**（netfx の 2 件は通る。そういうテストだから） |
| `CredentialGetOptions` を 1.x の `UserVerificationRequirement.Discouraged` 固定に戻した | **`RT-137.2`（core）だけが落ちた** |

**netfx 側の 2 件は「無いこと」を測っている**ので、
**歯を確かめるには退役させた画面を戻すことになる。それはやっていない。**

#### CORS の許可オリジンのキャッシュをやめた（#271）

**`GetCorsAllowedOrigins` は毎回作るようになった。**
**話題になるのは「要求ごとに DB を読むのか」だが、**
**引くのは `Origin` 付きの要求のときだけ**である。

| | |
|---|---|
| **引く口** | `MpasBrowserApi` ポリシーのみ（`/token` `/userinfo` `/SetDeviceToken` `/ciba_result` `/2fa_result`） |
| **公開情報の口** | **全開なので引かない**（`MpasPublicDocs`） |
| **通しの中で `Origin` を送る箇所** | **12**（すべて `CorsTests`） |

**通しの所要時間は、この変更の指標にならない。**
`sql` は**同じコードで 170 秒と 229 秒**を記録しており、
このセッションでは **131〜229 秒**の幅で変動した。
**1 要求あたりのコストは、下のように別で測る。**

##### 1 要求あたりのコスト（実測 2026/10/06）

**同じミドルウェアで A/B にする。**
**一覧を引くポリシー（`MpasBrowserApi`）と、引かないポリシー（`MpasPublicDocs`。全開）**に、
**同じプリフライト（`OPTIONS`）を 300 回ずつ**当てる。
**プリフライトなので、本体の処理は走らない。**

| `UserStoreType` | 引かない | 引く | **差** |
|---|---|---|---|
| `mem` | 0.22 ms（p50 0.20） | 0.29 ms（p50 0.28） | **＋0.07 ms** |
| `sql`（`container/Store/` 1434、19 行） | 0.22 ms（p50 0.20） | **2.10 ms**（p50 2.05 / p95 2.80 / 最大 7.86） | **＋1.9 ms** |

**尺度の参考** : 同じ機械で `GET /.well-known/openid-configuration`（200。
Discovery の JSON を組む）が **平均 0.96 ms**（p95 1.26）。

**キャッシュが当たっていた頃のコストは、「引かない」の 0.2 ms 相当**である
（錠を取って `List` を返すだけ）。**DB ストアでは 1 要求あたり約 1.9 ms の上乗せ**になった。

| | |
|---|---|
| **払うのはクロスオリジンの要求だけ** | `Origin` が無ければ **CORS の評価そのものが走らない** |
| **SPA の 1 回の呼び出し** | **プリフライト ＋ 本体の 2 要求**なので、実質 **＋約 3.8 ms**（`sql`） |
| **測っていないこと** | **`/token` 自体のコストとの比**。署名と DB 書き込みを伴うので相対的には小さいはずだが、**数値は持っていない** |
| **条件** | **ローカルの Docker の SQL Server** での値。**DB が遠い配備では比例して増える** |

**重くなったときは `IDistributedCache`**（#256）。
**redis 往復 1 回に置き換わる**が、**net10.0 だけ**で、
`SessionStoreType` が `mem` なら効かない。

###### 測り方の記録（同じことをするなら）

**クライアント側の時間では測れない。**
PowerShell の `HttpClient` では **1 要求約 9 ms のオーバヘッド**が乗り、
**0.2〜2 ms の信号が埋もれる。**

**実際に一度しくじった。** PowerShell で測った「＋0.72 ms / ＋0.19 ms」は、
**要求がサーバに届いていなかった**（Kestrel のログに 4 行しか無かった）。
**数値が出ていても、当たっているとは限らない。**

```powershell
# サイトを単体で起動する（パスの前置きは付かないので、口は / 直下）
cd root\programs\MultiPurposeAuthSiteCore\MultiPurposeAuthSiteCore\bin\Debug\net10.0
$env:FxContainerization = 'ON'; $env:ASPNETCORE_URLS = 'https://localhost:44300'
Start-Process .\MultiPurposeAuthSite.exe -RedirectStandardOutput "$env:TEMP\mpas.out.log"

# 種データを作らせる（これが無いと登録が 0 件になる）
Invoke-WebRequest https://localhost:44300/Account/Login -SkipCertificateCheck

# curl で当てる（url = を並べると接続を使い回す）
curl.exe --config preflight.cfg

# 時間は Kestrel のログから読む
#   "Request finished HTTP/1.1 OPTIONS <url> - 204 - - 2.0510ms"
```

**`Access-Control-Allow-Origin` が返っていることを先に確かめること。**
**許可されていなくても 204 は返る**ので、状態コードだけでは分からない。

**E2E は足していない。**
**この変更で消える「最長 60 秒の窓」は、インスタンス 1 つでは見えない**
（サイトは 1 インスタンスずつしか立てない）。
**利用者の削除で消える側は 1 インスタンスでも見える**が、
**種データのクライアントを消すことになり、同じ通しの他のテストを壊す**。
**許可オリジンの計算そのものは `RT-265.1` / `RT-266.1` / `RT-269.1` が見ている。**

#### クライアント登録を専用列に切り出した（#270）

**`Saml2OAuth2Data` は `ClientID` ＋ `UnstructuredData`（JSON 1 列）だった。**
**17 列にした**（属性名と同じ列名。幅は `Const.MaxLengthOfUri` などに合わせてある）。

**測るときに注意が要るのは 1 列だけである。**

| | |
|---|---|
| **`RequirePkce` は、登録項目で唯一の `bool`** | **方言ごとに形が違う** — SQL Server `bit` / PostgreSQL `boolean` / **Oracle は `NUMBER(3)` の `-1`**（`Users` の bool 列と同じ流儀） |
| **そこが落ちても、画面とビルドは黙っている** | **「登録で PKCE を必須にしたつもりのクライアントが、PKCE 無しを受け入れる」**になる |
| **既存の `RT-221.1` では測れない** | `RequirePKCE_Client`（旧 `TestClient6`）は**構成ファイル側**なので、`Helper` は user store を見に来ない |

- **E2E** : **`RT-270.1`**（**画面登録側**の `require_pkce`。種データ `TestClient_18`）
- **歯が立つことを確かめてある** : `mem` の複製と Oracle の書き込みを
  それぞれ `false` / `0` に崩して、**両方で落ちる**ことを見た
  （Oracle は**行を消してから回す**こと。種データは**登録が無いときだけ書く**ので、
  行が残っていると壊した書き込みが走らず、**通ってしまって測れない**）
- **幅の実測**（`sql` / `npg` / `ora` とも同じ） : 19 行。`WebOrigins` 最大 **503**、
  `JwkRsaPublickey` 最大 **586**、`RedirectUriSaml` 最大 **486**
  — **以前はこれを全部足して 1 列に入れていた**ので 2000 文字を超えていた

**以前の実測（2026/10/02）** : `sql` と `ora` は**毎回 1 件ほど落ちていた**
（`RT-230.3` / `RT-233.2` など。回すたびに変わる）。

#### 同じ行を 2 つのものが書くと、間欠で落ちる — **✅ 直した（#260）**

**原因は 3 つあった。どれも「同じ利用者の行を、2 つのものが書く」ことである。**

| | 誰と誰が | 直し方 |
|---|---|---|
| 1 | **net48 版と net10.0 版**（DB ストアでは 1 つの DB を共有する） | **テスト利用者をサイトごとに分けた**（`super_tanaka_core` / `_netfx`） |
| 2 | **CIBA の端末登録（`DeviceToken`）と、非構造化データ（`UnstructuredData`）** | **同じコレクションに入れた**（並行させない） |
| 3 | **`UsersAdmin` と `RolesAdmin`**（同じ管理者でサインインする） | 同上 |

**`mem` では 1 が起きない**（各サイトが自前のストアを持つ）。**2 と 3 は `mem` でも起こりうる。**

**1 の仕組み。** `test.ps1` が、サイトごとに接尾辞を渡す。

| 渡す先 | 環境変数 | 値 |
|---|---|---|
| サイト（種データの名前に付く） | `TestUserSuffix` | `_core` / `_netfx` |
| テスト（同じ値を見る） | `MPAS_CORE_TESTUSER_SUFFIX` / `MPAS_NETFX_TESTUSER_SUFFIX` | 同上 |

**製品の既定は空**（＝ `super_tanaka` / `tanaka`）。**接尾辞を与えるのは `test.ps1` だけ**である。

> **上流（ID フェデレーションの IdP）には渡さない。**
> 上流は `container/E2E/` のコンテナで**自分のストアを持つ**ので、分ける必要が無い。
> 渡すと「上流に居ない利用者」でサインインしようとして落ちる（`TestEnv.UpstreamUserName`）。

> **DB を作り直さなくてよい。**
> **初期化済みの DB でも、テスト利用者だけは「居なければ作る」**ようにした
> （`AccountController.CreateTestUsers`）。接尾辞を変えても追随する。

**2 と 3 は、xUnit のコレクションで直列化している。**
**同じコレクションのクラスは並行しない**という仕組みで、#224 から在るもの（`DeviceCollection`）を広げた。

| コレクション | 入っているクラス |
|---|---|
| 既定の利用者の行を書くテスト | `CibaTests` / `CibaRequestTests` / `CibaClientModeTests` / `UserClaimsTests` |
| 管理画面（管理者でサインインする） | `UsersAdminTests` / `RolesAdminTests` |

**実測での見分け方。**

| 症状 | 原因 |
|---|---|
| `RT-230.*` で、入れた `usd1` / `usd2` が**消える** | 端末登録が同じ行を書いた（2） |
| `RolesAdmin` / `UsersAdmin` の画面が **302**（サインイン画面へ） | もう片方の変更で**認証 Cookie が無効になった**（3。`SecurityStamp`） |

> **サインアウトするテストは、使い捨ての利用者で回す**（#559。`Infrastructure/ThrowawayUser.cs`）。
> **サインアウト（`/Account/Logout`・`/end_session`）は SecurityStamp を変える**ので、**同じ利用者のほかのセッションも、確かめの間隔（雛形 10 秒）のうちに終わる。**
> **共有のテスト利用者でサインアウトすると、並列に走るほかのクラスのセッションが切れる。** テストのたびに管理画面から利用者を作り、終わったら消す（管理画面を閉じた配備では Skip になる）。
> **サインアウトするテストを足すなら、`ThrowawayUser.CreateAsync` の利用者で回す**（`logoutUser.Client()`、`SignedInClientAsync(targetKey, logoutUser.UserName)`）。

> **実行順への依存も 1 つ直した**（#260）。
> **サイトは `GET /Account/Login` と `GET /Account/Register` でしか種データを作らない。**
> `RT-210.1` は `/ros` と `/ciba_authz` しか叩かないので、
> **他のテストがサインインしていなければ、利用者が居なかった**（`unknown_user_id`）。
> **単独で回すと必ず落ちていた。** いまはテストの中で 1 回踏んでから進む。

#### net10.0 版が `ora` / `npg` でロールを付けられなかった — **✅ 直した（#257 で判明）**

**ASP.NET Core Identity は、ストアに「正規化した名前」（大文字）を渡す。**
**`CmnUserStore` の DBMS 分岐は、`Roles.Name`（生の名前）と突き合わせていた。**

| ストア | 以前 | 結果 |
|---|---|---|
| `mem` | **`NormalizedName`**（`#if NETCORE` で分けてあった） | 通っていた |
| `sql` | `Name` | **照合順序が大文字小文字を区別しないので、偶然通っていた** |
| `ora` / `npg` | `Name` | **一致せず、副問い合わせが NULL になり、挿入が失敗していた** |

```
ORA-01400: ("SCOTT"."UserRoles"."RoleId")にはNULLは挿入できません。
```

**直し方** : `AddToRole` / `RemoveFromRole` / `UpdateRoles` の 3 方言（9 文）で、
**`#if NETCORE` のときだけ `NormalizedName` 列と突き合わせる**
（`GetRoles` は**生の名前を返す**ので、そのまま）。

**なぜ見つけにくかったか。**

- **例外が握り潰される**（`catch { Logging.MySQLLogForEx(ex); }`）。
  **画面にもテストにも出ず、「ロールが付いていない」だけが残る**
- **種データの作成は 1 回しか走らない**（`IsDBMSInitialized`）。
  **最初に失敗すると、作り直すまで直らない**
- **net48 版（Identity 2.x）は正規化しない**ので、同じ DB でも**そちらの経路では付いていた**
- **`SystemAdmin` を要求する画面が無かった**（#257 の管理画面のテストが、初めてそこを踏んだ）
- **記録は `root/files/resource/MultiPurposeAuthSite/Log/SQLTRACE_Core.*.log`**（`MySQLLogForEx` の出力。#434 より前は `resource/Log/SQLTRACE.*.log`）

**実測（直した後）** : `npg` の `UserRoles` に **6 行**（管理者 3 ＋ `super_tanaka` 2 ＋ `tanaka` 1）が入り、
**管理画面の 9 ケースが Skip されなくなった**（`ora` も同じ）。

### 古いデータベースを使い回すと、列が足りない（#245 の段階 3 で踏んだ）

**DDL は更新されるが、既に作ってあるデータベースは更新されない。**
移行スクリプトは持っていないため、**使い回すなら DDL と突き合わせること。**

**実際に起きたこと。** `npg` と `ora` の `RefreshTokenDictionary` に、
**#188 で足した 2 列（`FamilyId` / `UsedDate`）が無かった。**
`sql` は作り直してあったので揃っていた。

> **列だけでなく、表が増えることもある。**
> **#151 の段階 2 で `SubjectIdentifier` を足した**（16 表 → **17 表**）。
> **`container/Store/`（E2E）は `2_DockerComposeDown.bat` → `1_DockerComposeUp.bat` で作り直せば済む。**
> **手動確認の DB（LocalServicesOnDocker）は、自分で `Create_UserStore.sql` を流し直すこと。**
> 表が無いと、**サインイン（`sub` の記録）で落ちる。**

> **種データの「利用者名」も変わった**（#151 の段階 3。**実測 2026/10/02**）。
> **古い DB の利用者名はメアドのまま**である（当時は「利用者名＝メアド」だった）。
>
> | | 古い DB に入っている値 | いまの種データ |
> |---|---|---|
> | テスト利用者 | `super_tanaka@gmail.com` | **`super_tanaka`** |
> | 管理者 | `daisuke...@...`（メアド全体） | **メアドの `@` より前** |
>
> **`CreateData` は「初期化済みなら何もしない」**ので、**作り直さない限り直らない。**
>
> **#294 で、テスト利用者のメアドのドメインも `@gmail.com` から `@example.com` に変えた**（実在するドメインを避けるため）。
> **古い DB のテスト利用者は `@gmail.com` のまま**で、メアドでのサインイン（`SM-4.2`）などが落ちる。**同じく、DB を作り直す。**
> **症状は「サインインに失敗しました（HTTP 200）」が全件**に出る
> （実測 : `sql` で **339 件 失敗**）。**列が足りないときより分かりにくい。**
> **`container/Store/` は作り直すこと**（`2_DockerComposeDown.bat` → `1_DockerComposeUp.bat`）。

- 症状は **HTTP 500 が 67 件**（`42703: column "familyid" ... does not exist`）。
  **トークンが出ないので、関係の無いケースまで巻き添えで落ちる**（85 件 失敗）
- **エラーはサイトのログに出る**（`programs\Tests\E2ETests\Result\MpasSite.out.log`）。
  E2E の失敗メッセージは「`前提: access_token が返ること`」までしか言わない

**突き合わせ方**（列の一覧を出して、DDL と比べる）。

```powershell
# PostgreSQL
docker exec -e PGPASSWORD=<pw> <container> psql -U postgres -d UserStore -tAc `
  "SELECT table_name || '.' || column_name FROM information_schema.columns WHERE table_schema='public'"

# Oracle（"..." で囲った大文字小文字混在の名前で作ってある）
select lower(table_name)||'.'||lower(column_name) from user_tab_columns;
```

**足りないだけなら、作り直さずに足せる。**

```sql
-- PostgreSQL（行が無ければ NOT NULL をそのまま足せる）
ALTER TABLE RefreshTokenDictionary
    ADD COLUMN FamilyId varchar(64) NOT NULL, ADD COLUMN UsedDate timestamp;

-- Oracle（行が在ると ORA-01758 になる。NULL 可で足す → 埋める → NOT NULL にする）
ALTER TABLE "RefreshTokenDictionary" ADD ("FamilyId" NVARCHAR2(64), "UsedDate" DATE);
UPDATE "RefreshTokenDictionary" SET "FamilyId" = SUBSTR("Key", 1, 64) WHERE "FamilyId" IS NULL;
COMMIT;
ALTER TABLE "RefreshTokenDictionary" MODIFY ("FamilyId" NOT NULL);
```

> **`Create_UserStore.sql` を流し直すのが正道である。** 上は**行を消さずに済ませる**手順で、
> **古い行が残ることを承知で使うもの**である（テスト用のストアなので、それで困らない）。

> **`mem` と違い、状態が残る。** 同じデータベースを使い回すと、前回のテスト ユーザや
> クライアント登録がそのまま残る。作り直したいときは、データベースを作り直す。

### セッションの置き場も、3 通りで測った（#256）

**`SessionStoreType` は `UserStoreType` と直交する。** 回し方は同じで、
**`appsettings.json` を書き換えてから net10.0 版を建て直す**（環境変数の口は作っていない）。

```powershell
# appsettings.json の SessionStoreType / SessionStoreConnectionString を書き換えてから
cd root
.\1_BuildAll.ps1 -Only net10.0 -SkipClean
.\2_RunAllTests.ps1 -Launch
```

**2026/10/06 の実測**（`UserStoreType` は `mem`）。

| `SessionStoreType` | 成功 | 失敗 | Skip | 置き場に入ったか |
|---|---|---|---|---|
| `mem`（既定。**キー無しも同じ経路**） | 490 | 0 | 1 | － |
| `redis` | 490 | 0 | 1 | **Redis のキーが 1 → 27 件に増えた**（`redis-cli dbsize`） |
| `sql` | 490 | 0 | 1 | **`dbo.SessionCache` に 26 行**（`SELECT COUNT(*)`） |

**「通った」だけでは足りない。** `mem` でも全部通るので、
**置き場に本当に書かれたかを、ストア側から数えて確かめる。**

**Skip 1 件は `core` の未修正項目**（6 節）で、この設定とは関係しない。

**接続文字列を空にすると、起動時に落ちることも確かめた**（`InvalidOperationException`）。
**歯が立つことの確認** — 空のまま起動を通してしまうと、
**画面が 500 を返すだけで理由が分からない**（`IDistributedCache` は遅延で落ちるため）。

**E2E に専用のテストは足していない。**
**どの置き場を使っているかは、外から叩いて区別できない**（同じ画面が同じように動く）。
**通し × 3 通り ＋ ストア側の件数**が、この変更の検証である
（`UserStoreType` の 4 ストアと同じ測り方）。

### テスト専用クライアントは、種データで作る（#264）

**E2E は、構成ファイルに無いクライアント登録を要る**（`TestClient_8` など）。
**サーバ側の種データが、テスト利用者の登録（`saml2OAuth2Data`）として作る。**

```
root/programs/CommonLibrary/Util/Test/TestClients.cs   表（16 件）
    ↓  AccountController.CreateTestUsers（IsDebug ＋ TestUserPWD）
利用者 1 人 ＝ クライアント登録 1 件（client_name は利用者名そのもの）
```

| | |
|---|---|
| **構成ファイルに残すもの** | 自己テスト画面が選ぶもの（`TestClient` は名前で、`FAPI1_Client`〜`RequirePKCE_Client` は登録の種別で。`HomeController`）、`IdFederation`、サンプル RP |
| **種データで作るもの** | **E2E だけが使うもの**（16 件。`Tests/README.md`） |

- **`-Launch` は要らない。** **手で起動したサイトに対しても測れる**
- **`client_id` は固定値。** **`TestClients.Entries` と `Flows.KnownClients.SeededClientIds`
  を同じ値にしておくこと**（E2E は構成ファイルを読む作りで、user store は読めない）
- **件数の上限が無い。** user store は 1 件ずつ別の行になる

> **種データは `GET /Account/Login` でしか作られない**（`CreateData`。#210 で踏んだ）。
> **`TargetTestBase.Client` が 1 度だけ呼んで揃えている**（`TargetInfo.EnsureSeedData`）。
>
> **これを入れる前は、サインインしないテストが 401 で落ちた**（`RT-237.*`）。
> **環境変数で渡していた頃はプロセス開始から在った**ので、順番に依存しなかった。
> **寄せたことで「作られるまで無い」状態が生まれ、先に走るクラスに依存して間欠で落ちた。**
> **PowerShell 5.1 の通しで出た**（7 では、たまたま先にサインインするクラスが走って通っていた）。

#### 以前は環境変数で差し込んでいて、件数に上限があった（#262 で踏んだ）

**net48 版だけ、クライアント一覧を 1 本の環境変数で渡していた。**

```
net10.0 : appSettings__OAuth2ClientsInformation__<client_id>__<項目>   … 1 件ずつ足せる
net48   : OAuth2ClientsInformation                                      … 一覧ごと差し替える
```

**1 件増えるごとに約 1.3 KB 伸び**（写す元が JWK 2 本を持つため）、
**Windows の環境ブロックは変数すべてで 32,767 文字**までだった。

| 差し込み件数 | `OAuth2ClientsInformation` の長さ |
|---|---|
| 16 件（#262 の時点） | 約 26.2 KB |
| 17 件 | 約 27.5 KB（**他の変数と合わせて上限を超える**） |
| **0 件（#264 の後）** | **差し込まない**（構成ファイルの 7.4 KB だけ） |

**超えると、こう出た。** **同じ罠は他の環境変数でも起こりうる**ので、残しておく。

- **IIS Express は起動する**（ポートは開き、プロセスも残る）
- **が、全要求が HTTP 500 になる。** `/.well-known/openid-configuration` も 500
- **`Log` に例外が出ない。** `IisExpress.out.log` には `HTTP status 500.0` だけが並ぶ
- **`SmokeTests` が 12 件すべて落ちる**ので、「net48 版が起動していない」ようにしか見えない

**切り分けは、同じ `applicationhost.config` で手で起動すること。**
**手で起動すると 200 が返る**なら、原因はコードではなく**環境変数**である
（手での起動は `test.ps1` の環境変数を引き継がないため）。

```
& "$env:ProgramFiles\IIS Express\iisexpress.exe" /config:<生成された applicationhost.config> /site:MultiPurposeAuthSite
```

## 2. 構造

**3 層になっている。** OpenTouryo が `root/programs/*.ps1` から `CS/*.bat` を呼ぶのと同じ形。

```
root/2_RunAllTests.ps1          呼び出しと集計（TRX を読む）
  └ programs/Tests/test.ps1     どう起動して、どう流すか
      └ dotnet test → E2ETests  xUnit
```

分けてある理由。

- `test.ps1` は **`Tests` フォルダから直接叩ける入口**になる。1 件だけ流すときに使う
- `2_RunAllTests.ps1` は**集計だけ**を持つ。起動方法が変わっても、こちらは影響を受けない

## 3. テストは外から叩く

テストはアプリを **HTTP で外から叩く。** 実装側のクラス（`CmnEndpoints` / `Helper` など）を参照しない。

JWT のデコードも Request Object の署名も、テスト側で独立に実装している。
**同じコードで作って同じコードで読むと、型や値の誤りを検出できない**ためである。

このため、**サイトが動いていることが前提**になる。

**同梱の自己テスト（`/Home/Saml2OAuth2Starters`）とは役割が違う。**
自己テストは **Open棟梁 のクライアント ライブラリ**を使い、**人が目で確かめる**ための場で、
E2E は**自前の実装で外から叩き、合否を判定する。**
**E2E から自己テストを駆動してよい**（`IdPClient.StartSelfTestAsync`）。
Open棟梁 のクライアントを通る経路はそこしか無いので、**相互接続性の回帰だけは E2E が押さえる**
（`RT-197` / `RT-246`）。線引きの全文は
[`programs/MultiPurposeAuthSiteCore/ANALYSIS.md`](programs/MultiPurposeAuthSiteCore/ANALYSIS.md) 7 節。

## 4. 起動する URL を合わせる（重要）

**サイトは、構成ファイルに書かれた URL で待ち受けている必要がある。**

アプリ同梱の自己テスト（FAPI2 / CIBA / Device AuthZ）は、
サーバ自身が `OAuth2AuthorizationServerEndpointsRootURI` へ **HTTP で折り返す。**
叩き先と構成が食い違うと、その折り返しが接続不能になり **HTTP 500** になる。

**https で動かすこと。**
認証まわりの Cookie は `SameSite=None` で発行されるため、**http では保持されない。**
`max_age` を使うフロー（FAPI2）は `auth_time` Cookie を見るので、http だとエラー画面になる。

Visual Studio（IIS Express）で起動する分には、構成ファイルのままなので食い違わない。
`-Launch` は、**構成ファイルを書き換えずに、環境変数で上書きしてから**起動する。

```
OAuth2AuthorizationServerEndpointsRootURI
OAuth2ClientEndpointsRootURI
FcmOutboxDirectory
MailOutboxDirectory
```

`FcmOutboxDirectory` は、プッシュ通知の送信箱（テスト用）。サイトは FCM に送らず、ここにファイルを書く。
テストは `MPAS_CORE_FCM_OUTBOX` / `MPAS_NETFX_FCM_OUTBOX` で場所を受け取り、認証デバイスの代わりに読む（CIBA の `EX-8`）。

`MailOutboxDirectory` は、メールの送信箱（テスト用。#294）。**`IsDebug` のとき**、サイトはメールを JSON ファイル
（`destination` / `subject` / `body`）としてここへ書く。テストは `MPAS_CORE_MAIL_OUTBOX` / `MPAS_NETFX_MAIL_OUTBOX` で
場所を受け取り（`Result/mail/core`・`…/netfx`。起動のたびに空にする）、**メールでしか届かない値**
（メアドの確認・パスワードのリセットのリンク、2FA のコード）を読む（`MailOutbox`。`RT-294.26`〜`.29`・`.34`）。
**SMS も、件名 `SMS`・宛先を電話番号にして、ここへ書く**（#479。テストは電話番号で探す。`RT-479.1`）。
**渡されていなければ、それを使うテストは Skip する**（起動済みのサイトを叩くとき）。

Open棟梁 の `GetConfigParameter` は、`appSettings` の `FxContainerization` が `ON` のとき
**設定ファイルより環境変数を優先する**（net48 / net10.0 の両方）。
**キー名がそのまま環境変数名になる。** 接頭辞は付かない。

このため、**net48 版を `app.config` の URL に置く必要がない。**
別のポートへ寄せられるので、2 つのサイトを同時に立てても衝突しない。

> **環境変数は、子プロセスの起動時に写される。**
> 2 つのサイトへ別々の URL を渡せるのは、この性質による。
> 起動の直前に書き換えること。後から変えても、動いている側には効かない。

詳細は [`13_CONFIGURATION.md`](13_CONFIGURATION.md)。

## 5. 判定基準

### 識別子

テストには識別子が付いている。**原本と報告は、これで突き合わせる。**

| 接頭辞 | 対象 | 置き場所 |
|---|---|---|
| `SM-n` | 疎通（テスト基盤そのものの確認） | `Tests/SmokeTests.cs` |
| `TC-n.n` | 基本テストケース（OAuth 2.0 / OIDC の基本的な検証項目） | `Tests/Basic/` |
| `EX-n.n` | 拡張仕様（Revocation / Introspection / Device / Hybrid / response_mode / JWT Bearer / CIBA） | `Tests/Extended/` |
| `RT-<Issue>.n` | 個別 Issue の回帰（`RT-186.2` なら #186 の 2 番目） | `Tests/Issues/` |
| `RT-C<n>.n` | **公開の Issue を持たない項目**の回帰（`RT-C10.1` なら `ANALYSIS-IdP.md` の C-10） | `Tests/Issues/` |
| `FA-n.n` | FAPI（クライアント登録 ＝ `client_mode` ごとに通る経路） | `Tests/Fapi/` |
| `21-n.n` | OAuth 2.1（許されない経路の抑止） | `Tests/OAuth21/` |
| `SA-n.n` | **SAML2**（Web Browser SSO。#275） | `Tests/Saml/` |
| `CN-n.n` | **コンテナ配備**（疎通と配備固有。#284） | `Tests/Container/` |
| `UI-n.n` | **ブラウザでしか測れないもの**（描画・JavaScript。#277 の段階 7） | `Tests/WebUI/` |

#### `UI-n.n`（ブラウザで測るもの）

| | |
|---|---|
| **ここに置くもの** | **ブラウザでしか測れないもの**。**描画**（見て分かるか）、**JavaScript が要る画面**、**ブラウザ側の Cookie の扱い** |
| **ここに置かないもの** | **HttpClient で測れるもの。** 分野別のフォルダに置く |
| 駆動 | Playwright for .NET（Chromium → Chrome → Edge の順に、入っているものを使う） |
| ブラウザが無いとき | **Skip**（`playwright.ps1 install chromium`、または Chrome / Edge を入れる） |
| 既定 | **走る。** **動かしたくなければ `-NoWebUI`** |

> **なぜ要るか。** **#277 の段階 6 の不具合**
> （Bootstrap 5 の `.form-control` が `appearance: none` を付け、**チェックの印が描かれなかった**）は、
> **HttpClient では原理的に見えない。** **値は正しく往復していた。**

**ブラウザには、クライアント証明書を渡している**（`Infrastructure/WebUi.cs`）。

**`test.ps1 -Launch` は、mTLS を測るために
`ClientCertificateMode.AllowCertificate` で net10.0 版を起動する**（`MtlsTestHook`。#226）。
**「無くても通す」設定だが、TLS では、サーバが証明書を要求する。**
**HttpClient は持っていなければ空で答えて先に進むが、
ブラウザは「どれを出すか」を人に選ばせる**ので、**画面の無い Chromium はそこで止まる。**

> **実測（2026/10/10）** : **`goto` が 30 秒で時間切れ**になり、**失敗した要求は 0 件**。
> **同じサイトに HttpClient では届いていた**（同じ通しの中の他のテストは全部通る）。
> **フックを読ませずに起動すると、同じ通しの中で 10 秒で通った**ので、**原因はこれだけである。**
> **その場で作った自己署名の証明書を渡して解決した**（**サーバは発行元を問わない**ので、
> **何かを認証しているわけではない**）。**実測 : 同じ通しの中で通る。**

> **`test.ps1` を続けて何度も回すと、net48 版（IIS Express）の起動が失敗することがある**
> （`net48 版が起動できませんでした（終了コード ）`。**実測 2026/10/14**）。
> **`iisexpress.exe` の残りを落として、少し間を置くと通る。**
> **同じ構成を手で起動すると落ちない**ので、**起動の間隔の問題**である。
>
> ```powershell
> Get-Process iisexpress -ErrorAction SilentlyContinue | Stop-Process -Force
> ```

> **それでも、まれに同じ時間切れが出る**（実測 2026/10/13。通し 1 回で `UI-1.1` が 30 秒で時間切れ）。
> **単体では 14 秒で通り、次の通しでも通った**（593 成功 / 失敗 0）。
> **続けて落ちるのでなければ、退行ではない** — **ただし「落ちたから退行ではない」とは読まないこと。**
> **単体で回し、通しをもう 1 度回して、2 回とも通ることを見てから先へ進む。**

### どのテストが、どのサイトとどのストアを使うか（#284）

**上流が常に `mem` であることと、下流が `-UserStoreType` で切り替わることが、
別々に書いてあって組み合わせとして読めなかった**ので、1 枚にした。

| 識別子 | サイト | ストア |
|---|---|---|
| `SM-n` | ホストの core / netfx | **`-UserStoreType`**（`mem` / `sql` / `ora` / `npg`） |
| `TC-n.n` | 同上 | 同上 |
| `EX-n.n` | 同上 | 同上 |
| `RT-<Issue>.n` / `RT-C<n>.n` | 同上 | 同上 |
| **`RT-140.n`**（ID 連携） | **ホストの core / netfx ＋ 上流コンテナ** | **下流 = `-UserStoreType` / 上流 = `mem` 固定**（**クロス ストア**） |
| `FA-n.n` | ホストの core / netfx | `-UserStoreType` |
| `21-n.n` | 同上 | 同上 |
| `SA-n.n` | 同上 | 同上 |
| **`SA-6.n`**（SAML2 の ID 連携） | **ホストの core / netfx ＋ 上流コンテナ** | **下流 = `-UserStoreType` / 上流 = `mem` 固定**（**クロス ストア**。`RT-140.n` と同じ） |
| `SA-7.n`（アサーションの属性） | ホストの core / netfx | `-UserStoreType`（**上流コンテナは要らない**。自己テストの口で測る） |

> **「この配備の値」はサーバ側のキー**である（#290・#339。`JwkSetUri` / `RsaCerFilePath` ほか）。
> **上流（相手）の値だけが `IdFederation*` のキー**に在る
> （`IdFederationJwkSetUri` / `IdFederationOidcDiscoveryUrl` / `IdFederationOidcCerFilePath` ほか）。
> **`test.ps1` が渡しているのも、その `IdFederation*` だけ**である。

> **`SA-6.*` の上流の値は、上流のメタデータから引いている**（#291。`test.ps1` が URL を渡している）。
> **設定の口（`…RequestEndpoint`）と鍵（`…CerFilePath`）は受け皿**である。
>
> **歯抜けの測り方**（実測 2026/10/13。`SA-6.*` の 8 件で測った）。
>
> | 壊すもの | 期待する結果 |
> |---|---|
> | **設定の口と鍵の両方**を壊す（メタデータは生かす） | **8/8 通る**（**メタデータが使われている**ことの確認） |
> | **メタデータの URL**を別の `entityID` のサイトに（下流コンテナ） | **8/8 通る**（照合で弾き、設定に倒れる。ログに `The SAML2 metadata entityID did not match the expected entityID.`） |
> | **メタデータの URL**を届かない口に | **8/8 通る**（ログに `The SAML2 metadata could not be read.`） |
> | **メタデータと鍵の両方**を壊す | **`SA-6.1` / `SA-6.2` / `SA-6.4` が落ちる**（`SA-6.3` は署名に依存しないので通る） |

> **Open棟梁 の複製を更新したら、コンテナも作り直すこと**（`1_BuildAll.ps1 -Libs Force` → `1_PublishIdP.ps1` → `docker compose up -d --build`）。
> **実測（Open棟梁 #603 / #604 の取り込み。2026/10/12）** : **複製だけを更新して回すと 20 件が落ちた** — **`SigAlg` の扱い**（`SA-1.1` / `SA-1.3` / `RT-246.4` / `RT-246.7` / `SA-6.*`）と、**自己テストの `aud` の確認**（`RT-246.1` / `RT-246.6` / `RT-232.9`）である。
> **どちらも「確認するようになった」ことによる失敗**であり、緩む方向ではない。
| **`CN-n.n`** | **下流コンテナ ＋ 上流コンテナ** | **両方 `mem` 固定**（切り替えない） |
| **`RT-470.n`**（相互運用） | **ホストの core / netfx ＋ Keycloak**（`RT-470.2` は **Keycloak ＋ 上流コンテナ**だけ） | **下流 = `-UserStoreType` / Keycloak・上流 = コンテナの中**（`RT-470.2` はストアによらない） |
| **`UI-n.n`** | **ホストの core だけ**（net48 版には WebAuthn の口が無い。#137） | `-UserStoreType` |

**役割分担で言うと、こうなる。**

| | 測るもの |
|---|---|
| ホストの core / netfx（`mem` / `sql` / `ora` / `npg`） | **実装**（方言ごとの SQL を含む） |
| `RT-140.*` | **ID 連携の機能**（OIDC） ＋ **連携キーの永続**（クロス ストア） |
| **`SA-6.*`** | **ID 連携の機能**（**SAML2**。#286） |
| `SA-7.*` | **アサーションの属性**（#286 の段階 4。**メアド・利用者名・`email_verified`**） |
| **`CN-*`** | **配備の差**（コンテナ特有のもの） |

> **クロス ストアは、ただ通っているだけでない。**
> **実測（2026/10/08。`-UserStoreType sql`）** : `RT-140.2`〜`.7` が core / netfx ともに OK。
> 下流の `UserLogins` に **連携キー `(iss, sub)` の行が 2 件**入り、
> **2 回目はそれを引いて同じ利用者になる**（`RT-140.5`）。
> **`mem` では静的な辞書で済むところが、`sql` では方言ごとの SQL（`CmnUserStore`）を通る。**

> **段階に分けた Issue は、段階ごとに番号を伸ばす**。
> 例 : **#272 の段階 1** は `RT-272.1`〜`RT-272.3`で、
> **段階 2（同意の永続化）はその続き番号になる。**

報告書の一覧と詳細、原本は、この順（**SM → TC → EX → RT → FA → 21 → SA → CN**）に並ぶ。

**土台から順に並べる。**
SM が倒れていれば、TC の合否は読む意味がない。
サイトに届いていない・サインインできていない、という話であって、
**仕様に適合しているかどうか以前**だからである。
同じ理由で、拡張（EX）は基本（TC）の上に乗っている。
TC が倒れている状態の EX は、拡張の問題なのか土台の問題なのかを判断できない。RT も同じ。

先に出る群が倒れていたら、**後ろは読まずに原因を潰す。**

### 報告は 2 つに分かれている

**説明と結果を混ぜない。**

| | 場所 | いつ変わるか |
|---|---|---|
| **原本**（何を・何を根拠に確かめるのか） | `programs\Tests\TESTCASES.md` | **テストを変えたときだけ**。リポジトリに入れる |
| **報告**（その回に何が起きたか） | `Result\E2ETests.report.md` | 実行のたび。`.gitignore` 済み |

観点・根拠・手順は実行しても変わらないので、毎回刷り直さない。
報告は「検証・観測の期待と実測」だけを持ち、冒頭から原本へリンクする。

**妥当性を評価するときは、両方を渡すこと。**

原本はテストの記録から生成する。**テスト コードが一次情報**である。

**`Skip` にしているテストは実行されないので、記録が出ない。**
そのぶんは「保留中のテストケース」として、`Skip` の理由から別枠で載る。
このため **`Skip` の理由は「未修正」で始め、Issue 番号・実測日・実測結果を書く**

```powershell
.\2_RunAllTests.ps1 -Launch -UpdateTestCases
```

> **原本を作り直すときは、IdP の 3 コンテナも起こしておくこと**
> （`container\E2E\2_DockerComposeUp.bat`。**アプリを直したなら、先に `1_PublishIdP.ps1`**）。
> **止めたまま作り直すと、`CN-*` と `RT-140.4` 以降が原本から消える** —
> **通しで Skip されたケースは記録が出ないので、載らない**（上の `Skip` の話と同じ）。
>
> **実測 2026/10/18（#306）** : コンテナを止めたまま回して **原本が 302 件に縮んだ**
> （起こして回し直すと **329 件**。通しも **Skip 49 → 6**）。

### net48 版も同時に測る

**`-Launch` は 2 つのサイトを立てる。** **原本のケースを、両系統に同じだけ流す。**
実測 2026/10/06 : **491 件**（原本 248 件 × 2 − 片系統だけのもの）。**成功 490 / 失敗 0 / Skip 1**。**数は増え続けるので、ここに書いた値は目安である**（正確な数は実行結果と `TESTCASES.md` を見る）。

| 対象 | 待ち受け | 立て方 |
|---|---|---|
| net10.0 | `https://localhost:44300` | Kestrel（ビルド済みの `MultiPurposeAuthSite.exe`） |
| net48 | `https://localhost:44302` | IIS Express |
| net10.0（上流と別のサイト） | `https://127.0.0.1:44306` | Kestrel（同じ exe をもう 1 つ） |
| net48（上流と別のサイト） | `https://127.0.0.1:44307` | IIS Express（構成のファイルを分けて、もう 1 つ） |

> **上流と別のサイトにした下流（#465）。**
> **`SameSite` の「サイト」はポートを含まない**ので、`localhost` の下流（44300・44302）は、上流のコンテナ（`https://localhost:44301`）と**同じサイト**になる。
> **`127.0.0.1` で開けば別のサイト**になり、上流からの戻りの POST が別のサイトから届く（**Cookie の `SameSite` が効く**）。
> **測るのは `RT-449.1`・`RT-457.1` の「別のサイト」のケースだけ**（テストの対象のキーは `core_xs`・`netfx_xs`。`AllTargets` には入らない）。
>
> - **URL・ID 連携のクライアント・テスト利用者の接尾辞（`_core_xs`・`_netfx_xs`）・送信箱・ログの名前だけを替えて**起動する（ほかの設定は同じ）。ログは `<名前>_Xs` に出す（同じファイルを取り合わないため）
> - **上流には、`127.0.0.1` の戻り先を持つクライアントを別に登録してある**（`container/E2E/docker-compose.yml`。SAML2 の SP は要求に ACS URL を入れないので、上流は登録の先頭へ返す。同じクライアントに並べられない）
> - **以前は、上流が返す自動送信のページを Playwright の経路で横取りし、架空の別のサイトのページから送らせていた。** 経路の中で追ったリダイレクトの `Set-Cookie` がブラウザに渡らず、Linux の CI で、本物のフローには無い理由で落ちた（#457）ので、やめた
> - **カバレッジ（`-Coverage`）は取らない**（2 つ目のサイトは包まない）
> - **リダイレクトで移った画面（上流・下流のサインインの画面）のボタンは、`WebUi.ClickToSendAsync` で押す**（#509）。**画面のスクリプトが動く（`readyState` が `loading` でなくなる）のを待ってから押し、5 秒たっても要求が出なければ 1 回だけ押し直す**（報告書の補足に「押し直した」と残る）。**以前は、通しの負荷で、ハンドラが付く前に押して送信が出ず、まれに落ちた**（#468 で足した手掛かりで分かった）。**戻りの要求の印は、ヘッダ（`Origin`・Cookie）を控えた後に立てる**（先に立てると、`Origin` を読む前に確かめて「Origin: 空」で落ちた）

> **`dotnet run` は使わない。**
> アプリを子プロセスとして起動するため、親（`dotnet`）を止めてもアプリが残り、
> 次回の起動がポートを奪われる。ビルド済みの exe を直接起動すれば、
> 止めた時点で確実に終わる。

**報告書は 1 回の実行で上書きされる。**
別々に測ると、後から測った方しか残らない。**両方を残したいなら、同じ実行で測る。**

net48 版は ASP.NET なので Kestrel では動かない。`test.ps1` は IIS Express の雛形

```
%ProgramFiles%\IIS Express\config\templates\PersonalWebServer\applicationhost.config
```

を読み、サイト 1 つ分を書き換えて `Result\applicationhost.config` に出す。

- 物理パス : `programs\MultiPurposeAuthSite\MultiPurposeAuthSite`
- バインド : `https` の `*:44302:localhost`（上流と別のサイトにした下流は、`Result\applicationhost.xs.config` に `*:44307:127.0.0.1`。**管理者は要らない**。#465）
- 44300〜44399 は IIS Express の開発用証明書が http.sys に登録済みなので、そのまま使える

**仮想ディレクトリは作らない。**
待ち受け URL は環境変数で構成へ反映されるので（4 節）、
`/MultiPurposeAuthSite` の下に置く必要がない。アプリはサイト直下に置く。

立てられないときは、**理由を出してその対象を Skip する。** 失敗にはしない。

| 状況 | 見るところ |
|---|---|
| `-NoNetFx` を付けた | 意図的に測らない |
| IIS Express が無い | `%ProgramFiles%\IIS Express\iisexpress.exe` |
| net48 版がビルドされていない | `1_BuildAll.ps1`（`bin\MultiPurposeAuthSite.dll`） |

> **`.vs` を消すと、Visual Studio 用の `applicationhost.config` は消える。**
> `1_DeleteDir.bat` の削除対象に `.vs` が入っているため。
> `test.ps1` が使うのは自前で作る方なので、こちらは影響を受けない。

### mTLS（`FA-6`）と、net48 版の `-NetFxMtls`

**mTLS（クライアント証明書）のテストは、既定では net10.0 版だけを測る**（#226）。
`-Launch` は、テスト専用のフック `programs/Tests/MtlsTestHook` を net10.0 版にだけ読ませ、
発行元を問わずにクライアント証明書を受け付けさせる（アプリのコードは変えない）。
証明書はテストがその場で作る自己署名のもので、証明書ストアには入れない。

**net48 版（IIS Express）は、準備だけを手動で行い、`-NetFxMtls` を付けて回す。**
IIS は信頼できない証明書を、アプリより前で **HTTP 403.16** として断る。
自己署名の証明書を通す設定は IIS に無いので、**テスト用 CA をコンピューターの信頼されたルートに入れる**（管理者権限）。
`-NetFxMtls` を付けなければ、net48 版のケースは作らない（Skip にもならない）。

> **実施済み（2026/09/23。Windows 11 / IIS Express 10）。**
> net48 版でも `FA-6` の 4 件が通った（`-NetFxMtls` 付きで 276 件 / 失敗 0 / Skip 0）。
>
> **測り直した（2026/09/29。#245 の段階 3）** : **414 成功 / 失敗 0 / Skip 4**
> （Skip は `RT-245.4` ×2 ＝ C-10 未修正、`RT-246.3` ×2 ＝ mTLS フックの副作用。core 2 / netfx 2）。
> **既定の通し（410 / 0 / 3）と比べて、`FA-6` の netfx が 5 件増え、`RT-246.3` の netfx が Skip に回った。**
> 手順は [`SetupNetFxMtls.ps1`](SetupNetFxMtls.ps1)（下記）。
>
> **測り直した（2026/12/04。#460）** : **1356 成功 / 失敗 0 / Skip 12**
> （Skip は既定の通しと同じもの。レート制限・構成ファイルの所有者など、配備の設定や版で決まるもの）。
> **#459 の確かめで回したときは、`RT-307.15`・`RT-346.12` の netfx が落ちていた**（1354 / 2 / 12。原因は `RT-307.15` の節と、下の「要求させる口」の注記）。
> **CI は `-NetFxMtls` を回さない**ので、手元で回すまで気付けなかった。
>
> **測り直した（2026/12/04。#461）** : **1364 成功 / 失敗 0 / Skip 12**（`RT-461.1`〜`.4` の core・netfx の 8 件が増えた）。
> **`/par`・`/ciba_authz`・`/introspect`・`/revoke` に証明書を求めさせても、net48 版の自己テスト**
> （`RT-197.1`・`RT-246.1`（PAR）・`RT-246.2`（CIBA）・`RT-324.6`・`RT-341.*`・`RT-345.*` など）**は通った**。
>
> **管理者権限と後片付けが要るため、通しの一部にはしていない。**
> **`-NetFxMtls` を付けない限り、`FA-6` の net48 版は測られない**（net10.0 版は毎回測っている）。
> **失効の情報（CRL）を持たない証明書でも、IIS は通した。**
>
> **クライアント証明書を要求させるのは、クライアントを証明書で認証する口と、証明書に紐づくトークンを照合する口だけ**
> （`applicationhost.config` の `location path="MPAS48/…"`。`/token`・`/par`・`/ciba_authz`・`/device_authz`・`/introspect`・`/revoke`・`/userinfo`）。
> `/userinfo` は証明書に紐づくトークン（`cnf`）の照合、ほかは mTLS のクライアント認証に要る。**本番の手引き（`13_CONFIGURATION.md` の mTLS の節）と同じ口である。**
> **掛けていない口には証明書が渡らず、`tls_client_auth` の認証は `invalid_client` になる** —
> **`RT-346.12`（`/device_authz` を証明書で認証する）の netfx が、そのために落ちていた**（#460）。
> **`/par`・`/ciba_authz`・`/introspect`・`/revoke` は #461 で足した**（`RT-461.1`〜`.4`）。
> **サイト全体に掛けない。** net48 版の FAPI2 の自己テスト（サーバが自分自身を HTTPS で呼ぶ）が
> 証明書を求められて止まり、`RT-197.1` が 60 秒で時間切れになる（実測で切り分けた）。
>
> なお、**5.1 で起動待ちが 90 秒で失敗する不具合**が、この手順で見つかって直っている（#226）。
> 証明書のネゴシエーションが入ると、サーバ証明書の検証がランスペースの無いスレッドで呼ばれるため、
> `ServerCertificateValidationCallback` が**スクリプト ブロックでは実行できない**。
> `test.ps1` は、コンパイルしたデリゲートを使う（`11_CODING.md` 5 節）。

**手順は [`SetupNetFxMtls.ps1`](SetupNetFxMtls.ps1) にある**（#245 の段階 3 でファイルにした）。
**シークレットは含まない。** 私有鍵は証明書ストアの中で生成され、スクリプトには現れない
（`Trust` が読む `.cer` は**公開部分だけ**）。

```powershell
cd root
.\SetupNetFxMtls.ps1 -Action Prepare   # 通常の PowerShell。CA ＋ クライアント証明書 2 枚を作る
.\SetupNetFxMtls.ps1 -Action Trust     # **管理者**。CA を信頼されたルートに入れる
.\2_RunAllTests.ps1 -Launch -NetFxMtls # 通常の PowerShell（証明書を作った利用者）
.\SetupNetFxMtls.ps1 -Action Cleanup   # **管理者**。必ず行う（信頼されたルートに残さない）

.\SetupNetFxMtls.ps1 -Action Check     # いま何が在るかを見る
```

**`Prepare` と `Trust` を分けてあるのは、証明書の入る先が違うからである。**
`TestCertificate.ForTarget` は、netfx のとき **`CurrentUser\My` を Subject で引く**。
**管理者の PowerShell が別アカウントなら、証明書は別の利用者のストアに入り、テストから見えない**
（症状は「証明書がありません」）。同じアカウントで昇格するなら、まとめて実行しても同じ結果になる。

- **`-UpdateTestCases` は付けない。** 原本に netfx の mTLS ケースが混ざる
- `Prepare` / `Check` は、**Subject が E2E の定数（`Flows.cs` / `MtlsTests.cs`）と一致することを確かめる。**
  綴りが違えば、その場で止まる
- 別アカウントで `Prepare` / `Trust` をするなら、**両方に同じ `-CerPath` を渡す**（`%TEMP%` が違う）

**期待する結果**（既定の通しは 410 成功 / 失敗 0 / Skip 3）。

| 変わるところ | 期待 |
|---|---|
| `FA-6.1`〜`FA-6.5` の **netfx** | **5 件増えて成功**（付けないと対象すら作られない） |
| `RT-246.3` の **netfx** | **成功 → Skip**（netfx もクライアント証明書を要求するため。既知の副作用） |
| 失敗 | **0 のまま** |

### ID フェデレーション（#140 / #250 の段階 5）

**E2E で駆動している**（`RT-140.4` 〜 `RT-140.7`）。**上流の IdP が要る。**

| | |
|---|---|
| `RT-140.4` | 連携でサインインできる（**PKCE(S256)** を付け、**`prompt` を付けない**ことも見る。#287） |
| `RT-140.5` | **二度目の連携でも同じ利用者**になる（連携キーが `(iss, sub)` であること） |
| `RT-140.6` | **上流が未サインインなら成立しない**（**上流がサインイン画面を出し、`code` は返らない**） |
| `RT-140.7` | 連携の認可応答にも **`iss`** が付く（#252 が実経路で効いていること） |
| `RT-549.1` | **`iss` を返すと広告している上流の、`iss` の無い認可応答を断る**（RFC 9207 §2.4。#549）。上流の form_post から `iss` の欄を消して戻りの口へ送り、500 にせず、下流にサインインしないことを見る。**下流の設定は `iss` を求めるかを書かないので、上流の Discovery の `authorization_response_iss_parameter_supported`（true）で決まる経路を測る**（`iss` が在れば通ることは `RT-140.4`） |

> **`iss` を求めるかの判定（#549）**：上流の登録の設定（`require_authorization_response_iss`・単数キー `IdFederationRequireAuthorizationResponseIss`）→ 上流の Discovery の広告 → どちらでも分からなければ求めない。**設定の経路と、Discovery を読めない・`issuer` が違うときの判定は、単体テスト `IdFederationIssRequirementTests` で測る**（E2E の下流の設定は変えていない）。**直す前に落ちることを確かめた**：判定を一時的に常に「求めない」にすると、`RT-549.1` は両版とも「サインインした」で落ちた。**同梱の上流 2 つと Keycloak（`RT-470.*`）は、どれも true を広告し `iss` を返す**ので、ID 連携の既存のテストは変わらず通る（実測 2026/12/16）。
> **測っていないもの**：設定の値を上流の登録へ写す処理（単数キー・行の `require_authorization_response_iss`。単体テストは、登録に値を入れたときに Discovery を読まずに従うことまで）。`RT-549.1` は断った理由（`iss`）を応答では見分けられない（下流はエラーの画面を出すだけで、理由はログに残す）ので、直す前に落ちることで、`iss` の判定が効いていることを確かめた。**Discovery を読めないときは、広告していた上流でも従来どおり受ける**（人の判断。上流の Discovery が一時的に落ちただけでサインインを止めない。強制するなら設定を `true` にする）。

> **上流は、下流と別の RSA 鍵を使う**（#293 の段階 1）。
> **`container/E2E/docker-compose.yml` の upstream が `*_Upstream.pfx` / `.cer` と
> `JwkSet_Upstream.json` に向けている**（**EC の 3 本は共有**）。
>
> | | 公開している RSA の `kid`（実測 2026/10/13） |
> |---|---|
> | 上流（44301） | `ZB2dUcdK9F7wPQ38…` |
> | 下流（44303） | `W8YPrSZDTP6XB0VT…` |
>
> **鍵を作り直すときは `root/files/resource/X509/GenRsaCertForUpstreamByOpenSSL.bat`**、
> **その後に上流用の JwkSet を作り直す**（`CreateJwkSetJson` を上流の設定で 1 回）。
>
> **歯抜け（鍵が本当に分かれているか）** : **メタデータ / discovery を落とし、
> (3) の倒れ先を「下流自身の証明書」に向ける**と、
> **`RT-140.4` / `.5` と `SA-6.1` / `.2` / `.4` が落ちる**（**16 件中 10 件**。実測 2026/10/13）。
> **鍵が同じだった頃は、この取り違えが通っていた。**
>
> **上流は (2)（下流が送る `AuthnRequest`）の署名も検証する**（#293 の段階 2）。
> **`container/E2E/docker-compose.yml` の E2E クライアント 3 件に `jwk_rsa_publickey` を登録してある**
> （値は `*_Client.cer` の JWK）。
>
> **歯抜け（署名が検証されているか）** : **登録鍵を別の鍵に差し替える**と、
> **`SA-6.1` / `.2` / `.4` が落ち、`RT-140.*` は通ったまま**になる
> （**16 件中 6 件が失敗**。実測 2026/10/13）。
> **OIDC の (2) には署名が無い**ので、**SAML 側だけが落ちるのが正しい。**

##### 歯抜けのうち 2 つは、常設のケースにした（#293 の段階 4）

**歯抜けは、本来「人が壊して確かめる手順」である。**
**配備を壊さずに測れるものは、通しに入れた方がよい** — **手順は、やらなければ測られない。**

| | ケース | 何が落ちたら気付けるか |
|---|---|---|
| **(2) の署名の検証** | **`SA-6.5`** | **上流の `jwk_rsa_publickey` の登録**（外れると、#400 の後は鍵が無いので断られ、`SA-6.*` の正常系が落ちる。以前は「鍵がない場合は、通す」に入った） |
| **脚ごとの鍵の分離** | **`CN-1.5`** | **上流コンテナの `RsaPfxFilePath` / `JwkSetFilePath` の上書き**（外れると上流と下流が同じ鍵になる） |

**`SA-6.5` は、配備を壊さない。**
**製品が署名した本物の `AuthnRequest` の、署名だけを 1 バイト反転して送る**
（`Saml2.ReplaceQueryValue`。**`SAMLRequest` と `SigAlg` は 1 文字も触らない**）。

**どちらも「落ちることを確かめてから」入れた**（**制御実験**。実測 2026/10/13）。

| 外したもの | 結果 |
|---|---|
| 上流の `jwk_rsa_publickey`（ホストの E2E クライアント 2 件） | **`SA-6.5` が core / netfx とも失敗**（`Requester` の所が **`Success`**） |
| 上流コンテナの `*_Upstream` への上書き 3 件 | **`CN-1.5` が失敗**（`kid が違う` の所が **同じ `W8YPrSZD…`**） |

> **落ちることを見ていないケースは、歯抜けの代わりにならない。**
> **「通っている」だけでは、測れていないのと区別が付かない。**

**手順のまま残すもの**（**配備を壊さないと測れない**）。

| | なぜ常設にしないか |
|---|---|
| **(3) の検証鍵の取り違え**（メタデータ / discovery を落とし、鍵を下流自身の証明書に） | **下流の設定を書き換える**ことになる（`test.ps1` / compose の環境変数）。**通しの中では替えられない** |
| **メタデータ / discovery の優先順**（設定の `.cer` だけを壊す、など） | 同上。**倒れ先に落ちて通る**ことを見る測り方なので、**合否では表せない** |

> **上流の `id_token` の検証鍵は、上流の discovery から引いている**（#289 の段階 2）。
> **discovery の URL も `test.ps1` が渡している**（`IdFederationOidcDiscoveryUrl`。
> **空なら `IdFederationAuthorizeEndpoint` の基底から組み立てる**）。
> **設定の `.cer`**（`IdFederationOidcCerFilePath`）**は受け皿**である。
>
> **歯抜けの測り方**（実測 2026/10/12）。
>
> | 壊すもの | 期待する結果 |
> |---|---|
> | **設定の `.cer` だけ**を別の証明書に | **通る**（**discovery が優先される**ことの確認） |
> | **discovery の宛先**を別の issuer のサイトに（下流コンテナ） | **通る**（`issuer` 不一致で弾き、`.cer` に倒れる。ログに `The discovery issuer did not match the expected issuer.`） |
> | **discovery の宛先**を届かない口に | **通る**（ログに `The discovery document could not be read.`） |
> | **両方**（discovery も `.cer` も壊す） | **`RT-140.4` / `RT-140.5` が落ちる**（**自分の JWK Set に落ちて通ってしまうことが無い**） |
> | **設定の discovery の URL だけ**を届かない口に（`.cer` も壊す） | **`RT-140.4` / `RT-140.5` が落ちる**（**設定が組み立てより先に見られている**ことの確認。ログに `The discovery document could not be read.`） |

**上流を先に建てておくこと。** 建っていなければ、**この 4 件（×2 ターゲット）だけが Skip される。**

```powershell
cd container\E2E
.\1_PublishIdP.ps1
docker compose up -d upstream
```

> **建て忘れると、黙って Skip される。** 「全テスト OK」と出ても、**連携は測れていない。**
> **Skip の件数**（サマリに出る）と、**Skip の理由**で気付くこと。

> **上流は「作り直さないと古いまま」である。** ここが一番踏みやすい。
> **アプリを直したら、必ず `1_PublishIdP.ps1` と `docker compose up -d --build upstream` を回す。**
>
> **実測（#250 の段階 5）** : `FormPost.cshtml` を直した（#252）あと、**上流を作り直さずに**
> `RT-140.7` を回して落ちた。**下流は新しく、上流だけが古い**という状態で、
> **「直したはずのものが直っていない」ように見える。**

#### 作り直すと、同意の記録が消える（#280）

**上流は `UserStoreType=mem`** なので、
**作り直すと同意の記録（#272 の段階 2）も消える**
（`Sts.ConsentProvider.ConsentGrants` は静的な辞書）。

**記録が無い上流では、同意画面で止まる**（**どこでも「許可」を押さないため**）。

> **`prompt=none` を外す前**（#287 より前）は、**`consent_required` で終わっていた**
> （OIDC Core §3.1.2.6。**IdP の側は仕様どおりである**）。

**実測（2026/10/08。作り直した直後の通し）** : **6 件が落ちた**
（`RT-140.4` / `.5` / `.7` × core / netfx）。症状は
`RT-140.4 code が返る / 期待=code あり 実測=**無し**` で、**退行に見える。**

**#280 で、テスト側が前提を整えるようにした**
（`IdFederationTests.EnsureUpstreamConsentAsync`）。

- **1 度だけ叩き、同意画面が出たら「許可」を押す**
- **記録が在れば同意画面は出ない**ので、何もしない（**余分な往復もしない**）
- **上流が未サインインならログイン画面が返る**ので、押さない
  （`RT-140.6` の意味は変わらない）

> **「許可が押せること」は測っていない。** 測るのは ID 連携の一巡である。
> **整えられなければ「`code` が返らない」として落ちる**ので、
> **前提の失敗が隠れることはない。**

**実測（#280 の後。同じく作り直した直後）** : `IdFederationTests` は **8 / 8 OK**。
上流のログでは **`consent_required` が 2 回**（core / netfx の 1 回目）出たあと、
**同意画面が 2 回描画され**、そのあと `code` が返っている。

**下流の同意（`RT-272` 系）とは別の話である。**
`TestClient_19` / `TestClient_20` は、**下流の「記録が無い状態」を測るために在る。**

**下流の設定は `test.ps1` が差し込む**（`Set-IdFederationEnv`）。

| 設定 | 値 |
|---|---|
| `OAuth2AndOidcClientID` / `Secret` | **ターゲットごとに別のクライアント**（`redirect_uri` は 1 件に 1 つのため） |
| `IdFederationRedirectEndpoint` | そのサイトの URL ＋ `/Account/IDFederationRedirectEndPoint` |
| **`IdFederationSaml2*`（4 本）** | **SAML2 の ID 連携**（#286 の段階 2）。上流の SSO の口・自分の ACS・期待する上流の Issuer・上流の署名証明書 |

**上流のエンドポイント（`IdFederation{Authorize,Token,UserInfo}Endpoint`）は上書きしない。**
**構成ファイルの値が、そのままサイトの向き先である。**
**テストはその値を読んで上流を探す**ので、上書きすると、両者がずれたときに気付けなくなる。

**上流側のクライアント登録は `container/E2E/docker-compose.yml` にある**（`IdFederationE2ECore` / `IdFederationE2ENetFx`）。
**雛形の `IdFederation` クライアントは手動確認（VS）用**で、`/MultiPurposeAuthSite` 付きのまま残してある。

**SAML2 の ID 連携は、同じクライアントに `redirect_uri_saml` を足して使う**（#286 の段階 2）。
**上流は `Issuer`（`http://` ＋ `client_id`）で SP を引く**ので、**OIDC と同じ登録で足りる。**
**返す先は登録値から解決する**ので、**下流の ACS を 1 文字違わず登録すること**（#263 と同じ照合）。

> **実測（2026/10/10。#286 の段階 2）** : **下流コンテナ ⇔ 上流コンテナで一巡した。**
> **2 度目も同じ利用者**（連携キー `(上流の EntityID, NameID)` で引けている）。
> **ログに `has signed in with a SAML2 ID federation` が出る。**

**上流は `preferred_username` も返す**（`docker-compose.yml` の `UserClaimsMapping`。#151 の段階 4）。
**`subject_types` の既定が `public` になり、`sub` は利用者 ID になった**ので、
**下流が新規に作る利用者名は、`preferred_username` から取る**
（無ければメアドの `@` より前。`13_CONFIGURATION.md`「ID 連携・外部ログインで作られる利用者名」）。

> **入れ忘れても連携は成立する**（鍵はメアドなので）。
> **変わるのは、新規に作られる利用者の名前だけ**である。

**#140 の段階 3 で、この経路をまとめて直した**
（連携キーを `(iss, sub)` へ／認可応答の `iss` を検証／PKCE(S256) を追加／
要求スコープを標準だけに／`Helper` のホスト書き換えを回避）。
**ビルドと通し（414 件）で「他を壊していないこと」までは確かめたが、
経路そのものは動かしていない。**

**上流のコンテナは #250 の段階 2〜3 で建った**（1 節「上流の IdP は `container/E2E/` で立てる」）。
**段階 4 で、下流の設定をそこへ向け、目視が net48 版・net10.0 版の両方で通った。**
**段階 5 で E2E に入れた**（`RT-140.4` 〜 `RT-140.7`。5 節「ID フェデレーション」）。
**上流を建て忘れると Skip される**ので、そこだけは人が見ること。

#### 目視の手順（#250 の段階 4）

1. **上流を建てる。**

   ```powershell
   cd container\E2E
   .\1_PublishIdP.ps1
   docker compose up -d upstream
   ```

2. **上流でサインインしておく。** `https://localhost:44301/Account/Login`
   **先にセッションを作っておくと、確かめたい経路だけを通せる。**
   **無くても構わない**（**上流がサインイン画面を出す**。#287 で `prompt=none` を外した）。

3. **下流を VS から動かす**（net48 版 / net10.0 版のどちらでも）。
   **どちらも `https://localhost:44300/MultiPurposeAuthSite` で待ち受ける**ので、
   **上流に登録済みの `IdFederation` クライアントの `redirect_uri_code` と一致する。**

4. **下流の `/Account/Login` で「ID連携でサインイン」を押す。**

**向け先は雛形に入れてある**（`_appsettings.json` / `_app.config`）。**書き換えは要らない。**

> **Cookie の名前を、上流と下流で分けてある**（#250 の段階 4）。
> **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、
> `localhost:44300`（下流）と `localhost:44301`（上流）は **Cookie を共有する。**
> 名前が同じだと、次の 2 つが起きる（**どちらも実測した**）。
>
> | 同名の Cookie | 症状 |
> |---|---|
> | セッション（`MultiPurposeAuthSiteCoreSession`） | **上流のサインインが下流のセッションを消す** → `state` / `nonce` が読めず「エラー」画面 |
> | 認証（`.AspNetCore.Identity.Application`） | **後にサインインした側が相手を蹴り出す** → 連携は正常終了するのに**下流がサインイン状態にならない** |
>
> **`docker-compose.yml` が、上流に別名と接頭辞を与えている**（#250 の段階 4 / #255）。
> **雛形の既定は空＝従来どおり**なので、**1 サイトだけの配備には影響しない。**
>
> **接頭辞は、名前を決められるものすべてに掛かる**（実測）。
>
> ```
> .upstream_MultiPurposeAuthSite                     認証（サインイン）
> upstream_Identity.External                         外部ログイン・ID 連携の途中
> upstream_MultiPurposeAuthSiteSession               セッション
> upstream_auth_time / upstream_re_auth_at           max_age の判定
> .upstream_AspNetCore.Mvc.CookieTempDataProvider    画面のメッセージ
> ```
>
> **先頭が `.` のものは、その後ろに接頭辞が入る**（`.` は host-only を表す慣習なので潰さない）。
>
> **サインインの Cookie だけでは足りない。** **外部ログイン（`Identity.External`）は
> ID フェデレーションの途中で使う**ので、ここが混ざると連携が壊れる。
> `auth_time` は**再認証の要否**、TempData は**画面のメッセージ**に効く。
>
> **`CookieNamePrefix` で分けられないものが 1 つある。**
>
> | Cookie | いまの扱い |
> |---|---|
> | `SessionTimeOut` | **Open棟梁 の部品が名前を決める**（`FxHttpCookieIndex`）ので、MPAS の `CookieNamePrefix` は掛からない。**構成で Open棟梁 の設定 `FxCookieNamePrefix` を分けた**（`__Host-upstream_`・`__Host-upstream2_`・`__Host-downstream_`。#577。以前は分けず、`CN-4.1` で除いていた）。雛形は `FxSessionTimeOutCheck` を `off` にしており、読まれない |
>
> **net48 版は、そもそも同名になりにくい**（実測）。
> セッションは `mas_session`、AntiForgery は `__RequestVerificationToken` で、
> **net10.0 版の名前と重ならない。TempData は Cookie に載らない**（セッションに載る）。
> **ただし net48 版どうしを同じホストに立てると、`__RequestVerificationToken` が衝突する。**
> **いまの構成では起きない**（上流は net10.0 版のコンテナ 1 つ）。
>
> **net48 版の下流では、もともと起きない**（Owin の既定名が `.AspNet.ApplicationCookie` で、
> net10.0 版と重ならないため）。**net10.0 版の下流でだけ出る。**
>
> **上流のコンテナを作り直す前に触っていたブラウザには、古い Cookie が残る。**
> 直したあとも直らないときは、**`localhost` の Cookie を消してから試すこと。**

| 設定 | 値 |
|---|---|
| `IdFederationAuthorizeEndpoint` | `https://localhost:44301/authorize` |
| `IdFederationTokenEndpoint` | `https://localhost:44301/token` |
| `IdFederationUserInfoEndpoint` | `https://localhost:44301/userinfo` |
| `IdFederationRedirectEndpoint` | `https://localhost:44300/MultiPurposeAuthSite/Account/IDFederationRedirectEndPoint` |

> **`/MultiPurposeAuthSite` を外した**（#250 の段階 4）。**コンテナは root で配信する。**
> 付いていたのは IIS Express の仮想ディレクトリの形で、**上流の実体が無かった。**

#### 上流側は、下流を通さずに測ってある（#250 の段階 4）

**下流がすることを、そのまま上流に対して行って確かめた。**

| 手順 | 結果 |
|---|---|
| 上流でサインイン | OK |
| `/authorize`（`prompt=none` / PKCE S256 / `response_mode=form_post`） | **200。`code` と `state` が自動送信フォームで返る** |
| `/token`（`code` ＋ `code_verifier` ＋ Basic 認証） | **`access_token` / `id_token` / `refresh_token`** |
| `id_token` の `iss` / `aud` / `nonce` | `https://ssoauth.opentouryo.com` / `06d2…`（一致）/ 一致 |
| `/userinfo` の `sub` | **`id_token` の `sub` と一致**（OIDC Core §5.3.2） |
| `/userinfo` の `email_verified` | **`true`**（C-23 の判定を通る） |
| `code_verifier` を外した `/token` | **400 で拒否**（C-22 の守り） |

**残っているのは「下流がこれを受け取って、利用者を作る／結び付ける」ところだけである。**

#### 失敗したら、下流の OPERATION ログを見る（#253）

**`Error` 画面が出たときの理由は、すべて OPERATION ログに出る**（`C:\root\files\resource\MultiPurposeAuthSite\Log\OPERATION_Core.<日付>.log`。net48 版は `OPERATION.<日付>.log`）。

```
The state of the authorization response did not match the session. (response: len=32, session: (empty))
The id_token of the ID federation was not accepted. (verified: True, nonce matched: False)
The token response of the ID federation had no id_token.
The iss of the authorization response did not match the expected issuer.
The sub of /userinfo did not match the sub of the id_token.
The id_token had no iss claim.
The ID federation redirect endpoint is locked down. (IsLockedDownTestEndpoints)
The ID federation did not complete. (the error view was returned)
```

**最後の 1 行は、経路の終わりを示す受け皿である。**
**それだけが出ていたら、利用者の作成か外部ログインの追加に失敗している**（そこは `AddErrors` するだけで画面に出ない）。

> **`state` / `nonce` の値そのものは出さない**（`(empty)` か `len=<長さ>` だけ）。
> **切り分けに要るのはそこまでである。**

> **目視で 2 つ見つけた**（#250 の段階 4）。**どちらも E2E では出なかった。**
>
> | 見つけたもの | 出る側 |
> |---|---|
> | **Cookie の名前が上流と下流で同じ**（認証 / セッション） | **net10.0 版の下流だけ**（net48 版は Owin の既定名が違う） |
> | **`OAuth2AndOIDCClient.HttpClient` が初期化されていない** | **net48 版だけ**（net10.0 版は `Program.Main` で入れている） |
>
> **後者は #140 の段階 3 の副作用である。** ID フェデレーションが `Helper` を通さなくなり、
> **`Helper` のコンストラクタが設定していた `HttpClient` が入らなくなった**（`/token` で null 参照）。
> **`Global.asax.cs` の `Application_Start` で、net10.0 版と同じように入れる**ようにした。
>
> **この 2 つは、E2E に入れていれば見つかった。** 段階 5 の理由がここにある。

> **`sub` は利用者 ID（GUID）である。** 上流の `IdFederation` クライアントに
> `subject_types` の登録が無く、**既定（`public`）に従うため**（#151 の段階 4。
> **それより前は利用者名＝メアドが入っていた**）。
> **連携キー `(iss, sub)` はこの値で作られる。**
>
> **既定を変えると、既存の連携は鍵が合わなくなる。**
> **その場合はメアドで引き直して、新しい鍵を足す**
> （下流の `IDFederationRedirectEndPoint`。**上流が `email_verified` を言っている必要がある**）。
> **つまり張り直しは自動で起きる**が、**上流が検証済みと言わない場合は結び付けない。**

> **`id_token` には `email` / `email_verified` が入らない。**
> 下流は **`/userinfo` から読む**ので、C-23 の判定はそちらで通る。

> **上流はコンテナ 1 つで、下流は 2 つとも E2E が立てるサイトである。**
> `-Launch` が立てる 2 サイト（net48 / net10.0）を、**どちらも同じ上流へ向ける。**
>
> **Cookie は 1 つの入れ物で扱う**（`IdPClient` の `CookieContainer`。ブラウザと同じ）。
> **上流と下流が同じホストでも成り立つのは、Cookie 名を分けたからである**（#250 の段階 4）。

### 画面の言語（#348）

**テストは、画面の文言を日本語で見分ける**（「エラーが発生しました」など。SAML・CIBA の自己テストの画面）。
**リソースの既定（ニュートラル）は英語で、日本語は `.ja.resx`** なので、**OS の表示言語が英語の機械では、そのままだと英語の画面になって落ちる**
（GitHub Actions のランナーで 18 件が落ちた）。**テストの足場が日本語にそろえる**（製品は変えていない）。

| 版 | 画面の言語の決まり方 | そろえ方 |
|---|---|---|
| net48 | `Web.config` の `uiCulture="auto"`（**要求の `Accept-Language`**） | **E2E のクライアントが `Accept-Language: ja-JP` を送る**（`IdPClient.UseJapanese`。ブラウザは Playwright の `Locale = "ja-JP"`） |
| net10.0 | **要求の言語を見ず、OS の表示言語** | **`-Launch` が起動のフック（`MtlsTestHook`）に `MPAS_TEST_UI_CULTURE=ja-JP` を渡し、既定の表示言語と書式を ja-JP にする**（渡さなければ何もしない。スタブは渡さない） |

- **日本語の OS の手元では、結果は変わらない。** 日本語でない OS の開発機でも、E2E が通るようになる
- **既に動いているサイトへ向けたとき（`-Launch` 無し）の net10.0 版は、そのサイトの OS の言語のまま**である

### Linux で回す（#435）

**net10.0 版の E2E は、Linux でも回せる**（PowerShell 7 の `test.ps1`）。CI のジョブ `e2e-linux`（[`12_BUILDING.md`](12_BUILDING.md) 11 節）と同じことを、手元では **.NET 10 の SDK のコンテナ**（`mcr.microsoft.com/dotnet/sdk:10.0`。pwsh が入っている）で行える。

| Linux での違い | 内容 |
|---|---|
| net48 版 | **起動しない**（`-NoNetFx` が立つ）。その分は Skip になる |
| `-Coverage` | **使えない**（起動に `cmd.exe`、子のプロセスを辿るのに `Win32_Process` を使う） |
| 設定ファイル | **`New-E2ESettings.ps1 -ResourceDir <場所>` で雛形から作る**。雛形のパスの `C:/root/files/resource` をその場所に置き換え、`root/files/resource` をそこへ写す（log4net の構成の書き出し先も、写しの方だけ置き換える）。**既にある設定ファイルは上書きしない**（`-Force`） |
| 証明書のパス | テストと `test.ps1` は、**net10.0 版の構成ファイルの `RsaCerFilePath`（空なら `SpRp_RsaCerFilePath`）のフォルダ**から作る（直書きしない。`AppConfig.X509Path`） |
| 開発用証明書 | `dotnet dev-certs https --trust` の後、`SSL_CERT_DIR="$HOME/.aspnet/dev-certs/trust:/usr/lib/ssl/certs"`（サイトが自分を呼ぶ口が検証するため） |
| ブラウザ | `E2ETests/bin/Debug/net10.0/playwright.ps1 install --with-deps chromium` |
| 画面の言語 | 上の「画面の言語」の足場で日本語になる（SDK のコンテナで確かめた） |

**SDK のコンテナで試すときの注意**（#435 で踏んだ）。

- **リポジトリは読み取り専用でマウントし、コンテナの中に写してから建てる**（手元の `bin`・`obj` は Windows のビルドのもの）。**手元の `appsettings.json` は写さない**（秘密を含む。`New-E2ESettings.ps1` で作り直す）
- **ID 連携のコンテナ（`container/E2E`）は、手元のものを共有する**（`--network host`）。**上流のパスワードは手元の実ファイルのもの**なので、テスト専用の値で作った下流からは**上流にサインインできない**。**繰り返すと、上流のテスト利用者がロックアウトされ、手元の Windows の通しの ID 連携も落ちる**（作り直す：`docker compose up -d --force-recreate`）。ID 連携は CI（上流も同じ設定ファイルから作る）で測る
- **静的配信のコンテナ（44305。`jwks_uri` など）は、ホストの `container/E2E/jwks` を配る。** テストはそこに書くので、**写しの同じ場所に、ホストのフォルダをマウントする**
- **コンテナのテスト（CN-*）は `docker` で様子を読む**ので、docker の CLI とソケット（`/var/run/docker.sock`）が要る（無ければ Skip）
- **Linux でだけ落ちるテストは、.NET の OS ごとの違いを疑う** — **`Uri.TryCreate` は、Unix では `/` で始まる値を `file` の絶対 URI にする**ので、動的登録で相対パスの `redirect_uris` が通っていた（`RT-307.4` の (3)。#437 で直した）

### 画面を駆動するテスト（#257）

**サインアップ（`/Account/Register`）と管理画面（`/UsersAdmin` / `/RolesAdmin`）を、HTTP で叩いている。**
**どれも、それまで 1 件も無かった**（#151 の段階 3 の不具合 2 件が、目視まで出てこなかった）。

| | |
|---|---|
| `RT-257.1` | 利用者名とメアドを入れると、サインアップできる |
| `RT-257.2` | 利用者名に `@` → **モデル全体のエラー**になる |
| `RT-257.3` | 利用者名が空／メアドが空 → **それぞれの欄のエラー**になる（あべこべにならない） |
| `RT-257.4` | メアドの形式が不正 → メアドの欄のエラー |
| `RT-257.5` | 一覧に、利用者名とメアドが**別の列**で出る |
| `RT-257.6` | **作成の検証エラーで 500 にならず**、ロールの選択肢が出たまま再表示される |
| `RT-257.7` | 作成でき、編集画面に 2 つの値が別々に出る |
| `RT-257.8` | **編集の検証エラーで 500 にならず**、ロールのチェックボックスが出たまま再表示される |
| `RT-257.9` | **管理画面は `SystemAdmin` のときだけ開く**（付与の前後を 1 つで通す） |
| `RT-257.10` | ロールの一覧に、種データの 3 つのロールが出る |
| `RT-257.11` | ロールを作ると一覧に出て、削除すると消える |
| `RT-257.12` | ロールの詳細に、属する利用者が出る（**0 人の分岐も通す**） |
| `RT-257.13` | ロール名が空のとき、500 にならず、その欄のエラーになる |

**#258 で管理画面を net10.0 版へ移植したので、`AllTargets` で両系統を測っている。**

#### 登録し直し・パスワードの失念・リセット（`RT-294.4`〜`.7`。#294）

**`AccountController.SignUp.cs` のレビューで見つけた穴を、直した形で押さえる**（`SignupRecoveryTests`）。
**どれも、それまで 1 度も踏んでいなかった経路である。**

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.4` | 確認待ちのメアドで登録し直しても、**既存の利用者が残り、新しい利用者は作られない**（画面は成功のときと同じ） | **古い利用者を消して、送られてきたパスワードで作り直していた** |
| `RT-294.5` | パスワードの失念は、**居ないメアドでも、居るメアドと同じ確認画面**になる | **居なければ入力画面を出し直していた**（画面の違いで存在が分かった） |
| `RT-294.6` | 利用者が居ないメアド検証・リセット（GET / POST の 4 か所）は、**500 にならずエラー画面**になる | **500** |
| `RT-294.7` | リセット画面は、**code が合わなければエラー画面**で、**メアドを出さない** | **code を見ずにメアドを出していた** |
| `RT-294.14` | **メールの送信に失敗しても**、サインアップ・パスワードの失念は**普段どおりの画面**になり、**サイトは落ちない**（両版） | **`async void` で送っていて、失敗が処理されない例外になった**（net10.0 版はプロセスが落ちた） |

> **メールの中身は測れない**（`IsDebug` では送らずにデバッグ出力へ書くだけ）。
> **そのため、画面と利用者の一覧（`/UsersAdmin`）で判定する。**
> **同じ利用者へのメールの間隔**（`MailResendIntervalSeconds`）**も、送ったかどうかを画面に出さない作りなので、E2E では測れない。**
>
> **`RT-294.14` は、送信の失敗を認証サイトに起こさせる**（#294）。
> **`IsDebug` のとき、宛先が `@e2e-mail-failure.invalid`（`CmnEmail.FailureDomainForTest`。RFC 2606 の `.invalid`）なら、送信を例外にする。**
> **本番（`IsDebug=false`）では効かない。** 失敗は OPERATION ログに「could not be sent」として残る（E2E では読まない）。

#### 2 要素認証（`RT-294.8`〜`.13`。#294）

**`AccountController.TwoFactor.cs` のレビューで見つけた穴を、直した形で押さえる**（`TwoFactorTests`）。
**2FA の画面は、それまで 1 度も通していなかった。**
**TOTP（認証アプリ）は net10.0 版にしかない**ので、TOTP を使うケースは `CoreOnly` である。
**認証アプリの役は、テストが RFC 6238 で計算して務める**（共有鍵は登録画面の `otpauth://` から取る）。

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.8` | TOTP でサインインすると **`auth_time` と OP のセッションの Cookie が書かれ**、**1 回間違えても戻り先へ戻る** | **セッションを初期化していなかった**／**再表示で戻り先を失った** |
| `RT-294.9` | 回復コードでサインインしても同じ | **同上**。**mem ストアでは 500**（`CmnUserStore.UpdateTotpToken` の `break` 抜け） |
| `RT-294.10` | 2FA の途中でなければ、TOTP・回復コードの画面は**エラー画面** | **誰でも開けた** |
| `RT-294.11` | TOTP を続けて間違えると、**ロックアウトの画面**（404 にならない） | **404**（`Lockout` のアクションが無い） |
| `RT-294.12` | 画面に出していない手段を選ぶと、**送らずに選び直し** | **知らない値は TOTP として扱っていた** |
| `RT-294.13` | コードの 2FA（Email）で間違えると**文言が出て**、**ブラウザ記憶は既定で入っていない**（両版） | **net10.0 版は文言が出なかった**／**両版ともブラウザ記憶が既定で入っていた** |

> **プッシュ承認（MobileApp）は測れない**（認証デバイスが要る）。

#### 認可エンドポイント（`RT-294.15`〜`.22`。#294）

**`AccountController.Authorize.cs` のレビューで見つけた穴を、直した形で押さえる**（`AuthorizeReviewTests`。両版）。

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.15` | `/device_verify` は、**AntiForgery トークンが無ければ承認しない**（機器は `authorization_pending` のまま） | **承認された**（トークンを検証していなかった） |
| `RT-294.16` | **同意の記録が無い Hybrid** は、`prompt=none` なら **`consent_required`**（フラグメント）、無ければ**同意画面** | **同意を確かめずにトークンを発行した** |
| `RT-294.17` | **`auth_time` の Cookie を平文に書き換えても**、`max_age` の再認証は飛ばせない | **飛ばせた**（平文の Cookie を信じていた） |
| `RT-294.18` | **再認証の印の Cookie を平文で置いても**、`prompt=login` の再認証は飛ばせない | **飛ばせた**（有るか無いかしか見ていなかった） |
| `RT-294.19` | Hybrid のエラーを `fragment.jwt` で求めると、**`iss` / `aud` / `exp` の入った JWT** で返る | **エラーは常に query の平文**。Implicit の JARM は `aud` / `exp` / `iss` を入れなかった |
| `RT-294.20` | Hybrid に `response_mode=query` は使えない（**`invalid_request` がフラグメントで返る**） | **`error` が空のまま返った** |
| `RT-294.21` | **Request Object（PAR）と違う `client_id`** を付けると、エラー画面になる | **確かめずに上書きした** |
| `RT-294.22` | **同意画面のボタンを送らない POST** は、`invalid_request` を RP へ返す | **画面の値を組まずに画面を返した** |

> **`TestClient_19` には、どのテストも「許可」を押さない**（同意の記録を残さない。#272 の段階 2）。
>
> **`RT-272.8` も変えた。** **再認証の印は、再認証を求めた要求に結び付けた**ので、
> **再認証の後は同じ要求で戻ると認可コードが返り、別の要求（`state` が違う）の `prompt=login` は、また再認証になる。**
> 以前は印がどの要求にも効いたので、別の要求で認可コードが返っていた。

#### ID 連携の戻り先・外部ログイン（`RT-294.23`〜`.25`。#294）

**`AccountController.*.cs` の全体のレビューで見つけた穴を、直した形で押さえる**（`AccountReviewTests`。両版）。

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.23` | OIDC の ID 連携でサインインすると、**連携を始めた画面の ReturnUrl へ戻る** | **常に Home へ戻した**（認可要求の途中で使うと、RP への認可が続かなかった） |
| `RT-294.24` | SAML2 の ID 連携でも同じ | **同上** |
| `RT-294.25` | **登録されていない外部ログインの provider** は、500 にならずサインイン画面へ戻す | **500**（net10.0 版） |

> **`IdFederation.FederateAsync` / `Saml2Federation.FederateAsync` に ReturnUrl を渡せるようにした**（渡さなければ、従来どおり）。
>
> **測れていないもの。** 外部ログイン（Google など）の戻りの経路（結果を見る・クレームの入れ替え・name が無い場合）は、E2E では動かせない。
> **同じ利用者を同時に初めて連携したときの直列化**（`UserCreationLock`）は、上流の新しい利用者を作れないので測っていない
> （**以前の通しで SA-6.6 が落ちた形**は、これで起きなくなるはずである）。

#### メールを使う流れ・失敗の口・自己テスト（`RT-294.26`〜`.40`。#294）

**カバレッジ（`-Coverage`）で、`AccountController` の通っていない所を見て足した**（`AccountFlowTests`。両版）。
**修正を押さえるケースではなく、通していなかった経路を通すケースである。**

| | 確かめること | 通していなかった理由 |
|---|---|---|
| `RT-294.26` | サインアップ → **確認のメールのリンク**を踏むと、サインインできるようになる（確認の前はできない） | **リンクはメールでしか届かない** |
| `RT-294.27` | パスワードの失念 → **リセットのメールのリンク**で、新しいパスワードにできる（古いものでは入れない）。正しい code なら画面にメアドが出る | **同上** |
| `RT-294.28` | **確認待ちの利用者**は、パスワードが合っても違っても、サインインしない（画面にエラー） | **確認待ちの利用者でサインインするテストが無かった**（C-33） |
| `RT-294.29` | コードの 2FA（Email）で、**メールのコード**を入れると、戻り先へ戻り、`auth_time` が書かれる | **コードはメールでしか届かない**（`RT-294.13` は間違いの経路だけ） |
| `RT-294.30` | 外部ログインの戻りの口は、**プロバイダのエラー・Cookie 無し**を 500 にせず、サインインもしない | **外部プロバイダは E2E で動かせない**（失敗の口だけは叩ける） |
| `RT-294.31` | ID 連携の受け口（OIDC の Redirect エンドポイント・SAML2 の ACS）は、**連携を始めていない要求**をエラー画面で断る | **失敗の経路を叩いていなかった** |
| `RT-294.32` | **使われている利用者名**でサインアップすると、画面にエラーを出し、**作らない**（先の利用者のメアドも変わらない） | **利用者の作成が失敗する経路**（`AddErrors`）を通していなかった |
| `RT-294.33` | メアドの確認・リセットは、**パラメタが無い・code が違う・確認の入力が合わない**と通さない（パスワードは変わらない） | **`RT-294.6` / `.7` は「利用者が居ない」経路だけ** |
| `RT-294.34` | パスワードの失念を続けて送っても、**リセットのメールは 1 通だけ**（画面は同じ） | **画面は変えない**ので、**送信箱でしか数えられない**（C-31） |
| `RT-294.35` | 2FA の途中でなければ、**コードの 2FA の口**（`SendCode` / `VerifyCode` の GET・POST、`TwoFactorPushStatus`。net10.0 版は TOTP・回復コードの POST も）を通さない | **`RT-294.10` は TOTP・回復コードの GET だけ** |
| `RT-294.36` | 2FA のコードのメールが**送れなければ**、手段の選択の画面を出し直し、文言を出す | **送信の失敗の経路**（#214 の catch）を通していなかった |
| `RT-294.37` | パスワードを続けて間違えると、**ロックアウトの画面**になり、正しいパスワードでも入れない（**確認済み・確認待ちとも**） | **`RT-294.11` は TOTP だけ**。確認待ちの経路（C-33）は数えていなかった |
| `RT-294.38` | 自己テストの結果画面のボタン（UserInfo・リフレッシュ・照会・取り消し）が動き、**取り消したトークンは照会で無効** | **自己テストは結果画面までしか通していなかった** |
| `RT-294.39` | 自己テストの受け口（認可コード・Implicit）は、**検証できない JARM をエラー画面で断る**（500 にしない） | **Implicit の受け口は 1 度も叩いていなかった**。**叩いたら 500 だった**（B-10。直した） |
| `RT-294.40` | プッシュの 2FA（MobileApp）で、**端末が `/2fa_result` で承認すると、待っているブラウザのサインインが完了する** | **`RT-213.1` は `/2fa_result` の失敗の口だけ** |

> **`RT-294.26`〜`.29` と `.34` は、メールの送信箱（4 節の `MailOutboxDirectory`）を使う。** `-Launch` でなければ Skip する。
> **`RT-294.40` は、プッシュ通知の送信箱（`FcmOutboxDirectory`）を使い、テストが端末の役をする**（宛先のデバイス・トークンで探す）。
>
> **`RT-294.37` の上限は、`-Launch` では 20 回である**（`MaxFailedAccessAttemptsBeforeLockout`。共用の利用者でわざと間違えるケースがあるため）。
> **確認待ちの利用者は、上限に達した次の要求でロックアウトの画面になる**（確認済みは、達した要求で）。
> **テストは上限を環境変数・構成ファイルから読み、上限 ＋ 1 回まで送る。**
> 最初は 20 回で打ち切っていて、確認待ちだけ「ロックアウトしない」ように見えた（**作りの不具合ではなかった**）。
>
> **`RT-294.30` の出口は、版で違う。** net10.0 版はサインイン画面へリダイレクトし、
> net48 版は失敗の画面（`ExternalLoginFailure`）を出す。**どちらも「500 にせず、サインインしない」ので、両方を受け入れる。**

#### `CmnEndpoints.*.cs` のレビューで見つけた不具合（`RT-294.41`〜`.59`。#294）

**`CmnEndpoints.*.cs` のレビューで見つけ、直したものを押さえる**（`CmnEndpointsReviewTests`。両版）。

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.41` | normal の登録のクライアントは、**Device グラントでも refresh_token を受け取り**、それで更新できる | **作って保存するだけで、応答に入れていなかった** |
| `RT-294.42` | DPoP で縛ったトークンを `/introspect` で照会すると、**`cnf.jkt` が証明の鍵の指紋**である | **`jkt` を返していなかった**（mTLS の `x5t#S256` だけ返していた） |
| `RT-294.43` | **CIBA を `/ciba_authz` から `/token` まで `client_assertion`（private_key_jwt）で通せる** | **`/ciba_authz` は 500**（フォームに無い `client_id` で code を作っていた）、**`/token` は `client_assertion` を読まなかった** |
| `RT-294.44` | CIBA の**発行していない `auth_req_id`** は `invalid_grant` | **内部の状態名（`not_found`）を error に入れていた** |
| `RT-294.45` | **JWT Bearer の壊れた assertion**（JWT でない・`iss` が文字列でない・登録の無い `iss`）は 400 / 401 | **JWT でない値と、`iss` が文字列でない値で 500** |
| `RT-294.46` | **scope を省いた**トークン要求（client_credentials / password / JWT Bearer）でもトークンが取れる | **500**（null の `Split`） |
| `RT-294.47` | **CIBA の壊れた request**（payload が配列・`iss` がオブジェクト）は 400 | **500** |
| `RT-294.48` | **他のクライアントが出した refresh_token** は、消費せずに断る（**持ち主はその後も更新できる**） | **消費してから断っていた**（持ち主が次に使うと、一族ごと失効した） |
| `RT-294.49` | Discovery の **revoke の認証方法**がトークン エンドポイントと同じ一覧（`none` を含む。#508）、**introspect の認証方法**が、そこから `none` を除いたもの | **秘密の 2 つしか広告していなかった**。**#508 で、revoke は公開クライアントを `client_id` だけで受けるので `none` も広告する** |
| `RT-294.50` | **client_credentials のトークンは、クライアントと同じ名前の利用者が居ても、その利用者に結び付かない**（`sub` はクライアント名。`/userinfo` は利用者のメアドを返さない） | **同じ名前の利用者の `sub` になった**（S3） |
| `RT-294.51` | **fapi2 のクライアントが、PKCE と private_key_jwt を併用して認可コードを引き換えられる**（違う `code_verifier` では通らない） | **`code_verifier` が在ると `client_assertion` を無視した**（fapi2 は通らなかった） |
| `RT-294.52` | **方法を明示したクライアントは PKCE だけでは引き換えられず、`none` のクライアントは PKCE だけで引き換えられる**（秘密では通らない） | **登録に関わらず PKCE だけで引き換えられた**（C-40） |
| `RT-294.53` | **scope を省いた認可要求**でも code が返る | **500** |
| `RT-294.54` | **client_assertion の `aud` は issuer だけを受ける**（トークン エンドポイントの URL・配列は 500 にせず `invalid_client`。**issuer を含む要素 2 つ以上の配列も断る**（RFC 10070 §4。#397・#398）） | **issuer は `invalid_client`、配列は 500** |
| `RT-294.55` | **grant_types に `implicit` が無いクライアントの Hybrid** は、同意の前に `unauthorized_client` | **同意の後で `server_error`** |
| `RT-294.56` | **poll の CIBA は、`client_notification_token` の無い request で受け付ける**（`binding_message` は、#543 で fapi_ciba の登録に求めるので入れて送る。`RT-543.1`） | **`invalid_request`** |
| `RT-294.57` | **PAR の Request Object の `client_id` が、認証したクライアントと違えば `invalid_request_object`** | **受け付けて、別のクライアントの名義で預けた**（C-41） |
| `RT-294.58` | **合わない `code_verifier` は `invalid_grant`**（PKCE だけ・`client_secret` ＋ PKCE とも。秘密が違えば `invalid_client`） | **`invalid_client`**（A-17） |
| `RT-294.59` | **`/ros` の Request Object の `client_id` が、署名したクライアント（`iss`）と違えば預からない**（同じなら従来どおり） | **預けて、別のクライアントの名義になった**（C-46） |
| `RT-542.1` | **DPoP で縛ったアクセス トークンを `/introspect` で照会すると、`token_type` が `DPoP`**（縛っていないものは `bearer` のまま。RFC 9449 §6.2。#542） | **縛りの有無を見ずに `bearer` を返していた**（直す前は、両版とも `bearer` で落ちることを確かめた）。**測るのは authorization_code で出したトークンだけ**（refresh_token の更新・client_credentials などで DPoP に縛ったもの、mTLS と DPoP の両方で縛ったものは測っていない。縛りの印は、どの口でも JWT の `cnf.jkt` から 1 か所（`CmnAccessToken.Create.cs`）で付くので、同じに決まると読んだ） |

> **`client_registration` 専用トークンの `expires_in`**（以前は配備ぜんたいの期限を返していた）は、**`RT-307.5` に足した。**
> **`response_type=id_token` を Implicit を閉じた配備で断る**ことは、**`RT-314.4`**（`-NoImplicit` で回す）。
> **`FA-2.1` の PKCE だけの拒否は、`unauthorized_client` から `invalid_client` に変わった**
> （**方法を明示した登録は、認証の段で断られる**。C-40）。
> **`RT-294.50` / `.52` / `.55` / `.57` は種データの `TestClient_30`〜`_34` を使う**
> （`.50` は**管理画面で同じ名前の利用者を作り、終わったら消す**）。
> **`RT-294.43` は TestClient4_4**（種データ。fapi_ciba ＋ `private_key_jwt`。アサーションは ES256）を使い、
> **プッシュ通知の送信箱を使う**ので、`-Launch` でなければ Skip する。
>
> **測れていないもの。** **Basic の照合で失敗を 2 回数えていた**こと（`GetBasicCredentials`）は、
> 上限の手前の数を外から読めないので測っていない（**読んで直した**）。
> **JWT Bearer の alg の名乗りの照合**（RS256 以外を名乗る assertion を断る）も、
> 名乗りを変えると署名も合わなくなるので、E2E では区別できない。

#### `ManageController.*.cs` のレビューで見つけた不具合（`RT-294.60`〜`.62`。#294）

**管理画面（`ManageController.*.cs`）のレビューで見つけ、直したものを押さえる。**

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.60` | **認証アプリの登録画面を開いただけでは、TOTP は登録されない**（管理画面は登録済みと出さず、サインインの手段にも出ない）。**間違えて出し直しても同じ鍵**、正しいコードで登録される（net10.0 版。`TwoFactorTests`） | **開いただけで鍵を保存していた** |
| `RT-294.61` | **いまと同じメアドへの変更は、文言付きで断られる**。**他の利用者のメアドは、新しいメアドと同じ確認の画面**になる（両版。`ManageUserAttributeTests`） | **利用者名と比べていた**。**どちらも何も言わずに出し直した**（使われているメアドが分かった） |
| `RT-294.62` | **利用者名を変えると、WebAuthn の資格情報が付いて来て、元の名前には残らない**（net10.0 版。`ManageWebAuthnTests`） | **資格情報を移していなかった**（C-47） |

> **`RT-294.62` は種データの利用者（`webauthn_tanaka`）の名前を変え、元の名前で利用者を作り直す**
> （**メアドは別にする** — 変えた利用者が元のメアドを持ったままなので、種データでは作り直せない）。
> **終わったら両方を消し**、**元の名前の利用者と資格情報は、次にサインイン画面を開いたときに種データが作り直す。**
> **同じ利用者を使う `RT-277.3`・`UI` の描画のテストとは、同じコレクションに入れて並べない**（`ManageWebAuthnTests.WebAuthnUserCollection`）。
>
> **測れていないもの。** **パスワードの確認**（2FA を有効にした利用者が必ず失敗していた）は、
> **#294 の当時の既定の配備では確認しなかった**（`RequirePasswordInEditingUserNameAndEmail`。#568 で雛形の既定を `true` にした）ので測っていない。
> **外部ログインの結び付け・解除**（C-48、最後の手段の保護、他の利用者の結び付け）は、上流の外部ログインが要るので測っていない。**読んで直した。**

#### `ManageController.*.cs` の 2 回目のレビューで見つけた不具合（`RT-294.63`〜`.65`。#294）

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.63` | **パスワードを確かめた直後は `max_age=2` で先へ進み、非構造化データの削除（サインインし直すだけ）の直後は再認証を求める**（両版。`TwoFactorTests`。#568 の前は 2FA の有効化で測っていたが、有効化もパスワードを確かめるようにしたので替えた） | **サインインし直すたびに `auth_time` を「いま」にしていた**（C-49） |
| `RT-294.64` | **2FA の無効化は、パスワードが無い・間違いなら行わず、正しければ行う**。無効化のフォームにパスワードの入力欄が在る（両版。`TwoFactorTests`） | **セッションだけで無効にできた** |
| `RT-294.65` | **同じブラウザで、利用者 A の後に B がサインインすると、B の登録画面には A と別の鍵が出る**。A の鍵のコードでは B は登録されない（net10.0 版。`TwoFactorTests`） | **前の利用者が見た鍵を出していた** |

> **`RT-294.63` は秒単位の判定を待つ**（3 秒を 2 回。`RT-247.1` と同じ事情）。
>
> **測れていないもの。** **電話番号の削除・外部ログインの解除のパスワード**は、SMS・上流が要るので測っていない
> （**2FA の無効化と同じ補助（`VerifyPasswordAsync`）を通る**）。
> **メアドの変更の通知（変更前のメアドへも）と SecurityStamp の更新、宛先ごとの間隔、SMS の失敗、mem での値の戻し、
> クレームの入れ替え（発行元ごと）、結び付けの照合、`client_id` の重複、アカウント記憶の引き継ぎ**も測っていない。**読んで直した。**

#### `ManageController.*.cs` の 3 回目のレビューで見つけた不具合（`RT-294.66`〜`.69`。#294）

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.66` | **認証アプリを登録した後は、登録画面を開いても鍵を出さず、管理の画面へ戻す**（POST も受けない）（net10.0 版。`TwoFactorTests`） | **保存済みの鍵を何度でも出していた**（C-50） |
| `RT-294.67` | **回復コードの再発行と認証アプリのリセットは、パスワードが無い・間違いなら行わず、正しければ行う**（net10.0 版。`TwoFactorTests`） | **セッションだけで行えた**（C-51） |
| `RT-294.68` | **メアドの変更は、設定によらずパスワードを確かめる**（入力欄が在り、無い・間違いなら確認の画面へ進まない）（両版。`ManageUserAttributeTests`） | **既定の設定では確かめなかった**（C-51） |
| `RT-294.69` | **パスキーの登録の段階 0 は、パスワードが無い・間違いなら options を返さない**（net10.0 版。`WebAuthnTests`） | **セッションだけで足せた**（C-51） |

> **パスキーの登録の段階 0 は、パスワードを送るようになった**（`IdPClient.WebAuthnCreationOptionsAsync`。既定はテスト利用者のパスワード）。
>
> **測れていないもの。** **電話番号の追加のパスワード**は、SMS が要るので測っていない（**同じ補助を通る**）。**読んで直した。**
> （#479 で SMS も送信箱に書くようになり、電話番号の追加と確かめは `RT-479.1` が通る。パスワードを誤ったときは、まだ測っていない）

#### `CmnUserStore.*.cs` のレビューで見つけた不具合（`RT-294.70`。#294）

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.70` | **管理画面で SystemAdmin を外すと、入り直した後は管理画面が開かない**（両版。`UsersAdminTests`） | **net10.0 版の mem では、外しても外れなかった**（C-52） |

> **直す前の実装で、net10.0 版が落ちることを確かめた**（net48 版は、もともと通る）。
>
> **測れていないもの。** **外部ログインの照合の大文字小文字**（C-53）は SQL Server の照合順序で起きるので、mem で回す E2E では測れない。
> **クレームの削除・一覧の揃え・回復コードの空入力・ロックアウトの終了日時・利用者の削除の後始末**も測っていない。**読んで直した。**

#### `CmnUserStore.*.cs` の 2 回目のレビューで見つけた不具合（`RT-294.71`・`.72`。#294）

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.71` | **利用者を消したら、その人の refresh_token で更新できない**（`invalid_grant`）（両版。`RefreshTokenUserTests`） | **消された利用者の access_token を取り続けられた**（C-54） |
| `RT-294.72` | **パスワードを変えたら、それより前の refresh_token は照会が `active=false`、更新は `invalid_grant`**。**照会に、預けたハッシュが出ない**（両版。`RefreshTokenUserTests`） | **パスワードを変えても使えた**（C-54） |

> **確認を外した実装で、両版とも落ちることを確かめた。**
>
> **測れていないもの。** **Oracle の空のクレーム**・**SQL Server の外部ログインの照合**は、mem で回す E2E では測れない。**読んで直した。**

#### `OAuth2EndpointController.*.cs` のレビューで見つけた不具合（`RT-294.73`〜`.80`。#294）

| | 確かめること | 以前の振る舞い |
|---|---|---|
| `RT-294.73` | **認証デバイス用の 3 つの口は、RP のトークンを 401 で断り、認証デバイスのトークンは受ける**（両版） | **どの RP のトークンでも通った**（C-55） |
| `RT-294.74` | **`/token` : `grant_type` が無ければ `invalid_request`、未知・大文字なら `unsupported_grant_type`**（両版） | **どちらも `invalid_grant`** |
| `RT-294.75` | **`/device_authz` の `expires_in` / `interval` は JSON の数値**（両版） | 文字列 |
| `RT-294.76` | **CIBA : `requested_expiry` が数値でなければ `invalid_request`、大きすぎれば上限で返す。応答の数値**（両版） | 検証・上限が無く、応答は文字列 |
| `RT-294.77` | **`/device_authz` を `private_key_jwt` で通せる**（両版） | **401（`client_assertion` を読まなかった）** |
| `RT-294.78` | **`/revoke`・`/introspect` : 資格情報も token も無ければ 401、資格情報だけなら 400**（両版） | 認証していなくても 400 |
| `RT-294.79` | **`/par` : 同じ名前のパラメタが 2 回来たら `invalid_request`、1 回なら 201**（両版） | **カンマでつないで受けた** |
| `RT-294.80` | **`/userinfo` : POST でも 200 とクレーム。openid の無いトークン（client_credentials）には 403 / `insufficient_scope`**（両版） | **GET だけ。openid 無しでも 200** |

> **`RT-294.73` は、判定を外した実装で、net10.0 版が落ちることを確かめた。**
>
> **認証デバイスの役をするテストは、認証デバイスのクライアント（`AuthenticationDevice_Web`。PKCE）でトークンを取る**
> （`Flows.RunAuthenticationDeviceFlowAsync`）。**それ以外のトークンは、もう通らない。**
>
> **`RT-307.16` の (6)（動的登録で `device_code` × `private_key_jwt` を断る）は外した**（受けるようにしたため）。
>
> **`/userinfo` が openid の無いトークンを断るようにした**ので、**`EX-4.3`（デバイス フロー）は要求に openid を含め、
> `RT-294.38`（自己テストの結果画面のボタン）は自己テストの OIDC の経路（`AuthorizationCode_OIDC`）で通す**ようにした。

#### 認可は、付与の前後で測る（`RT-257.9`）

**門番（`Authorize`）とメニューの出し分けは、どちらも `SystemAdmin` を見る。**
**`Admin` では開かない**（雛形のテスト利用者は `User` / `Admin` しか持たない）。

1. 使い捨ての利用者を**管理画面から作る**（`EmailConfirmed=true` で作られるので、そのままサインインできる）
2. その利用者では**一覧が開かず、メニューに導線も出ない**
3. 管理者が **`SystemAdmin` を付与**する
4. **入り直すと開き、導線も出る**
5. 利用者を削除する

> **入り直さないと効かない。** ロールは**サインインのときに Cookie のクレームへ入る**ので、
> **付与しただけでは、その人の今のセッションは変わらない**（テストは `force: true` で入り直す）。
>
> **種データの利用者には付与しない。** 戻し忘れると、
> **DB ストアで権限が残り続け、他のテストの前提が変わる。**

#### 判定は、文言に依存させない

**画面の言語は配備（サーバの既定カルチャ）で変わる。**
**タイトルや見出しの文字列では判定しない。**

| 見るもの | 意味 |
|---|---|
| 入力欄の `name` が在るか（`Html.HasField`） | **どの画面が返ってきたか** |
| 欄に `input-validation-error` が付くか（`Html.HasFieldError`） | **その欄のエラー**（属性が足したもの） |
| 付かずに要約だけに出るか | **モデル全体のエラー**（`ModelState.AddModelError("", …)`） |

**この差で「あべこべ」を測っている。**
**空欄は欄のエラー、`@` はモデル全体のエラー**で、**それが入れ替わっていたのが元の不具合**だった。

#### 管理画面は、管理者で入る

**門番（`Authorize`）とメニューは、どちらも `SystemAdmin` ロールを見る。**
**雛形のテスト利用者（`super_tanaka`）は `User` / `Admin` しか持たない**ので開けない。
**`IdPClient.SignInAsAdministratorAsync`** が、構成ファイルの
`AdministratorUID` / `AdministratorPWD` で入り直す（**値は出力しない**）。

> **`EnableAdministrationOfUsersAndRoles` が false なら Skip される**
> （`UsersAdmin.SkipIfLockedDownAsync`）。

#### 作った利用者は、同じテストの中で消す

**`mem` では再起動で消えるが、DB ストアでは残る。**
**次の回の一覧に積み上がる**ので、**作ったテストが `UsersAdmin/Delete` で消す**
（削除そのものの確認にもなる）。利用者名には `Guid` を混ぜて、衝突を避けている。

> **net48 版は、作成でロールを選ばないと一覧へ戻らない。**
> `params string[]` に何も来ないと **null** になり、
> **利用者は作られるのに作成画面が再表示される**（net10.0 版は空の配列が来るので戻る）。
> **#257 で作った非対称ではなく、元から在る。** テストはロールを 1 つ付けて作っている。

### `subject_types` の既定（#151 の段階 4）

**既定は `public` である**（#151 の段階 4 で変え、段階 5 で独自値を廃止した）。
E2E で 2 件測っている。

| | |
|---|---|
| `RT-151.1` | **`subject_types` を書かないクライアントの `sub` が、利用者名ではなく利用者 ID**（GUID）である |
| `RT-151.2` | **`public` の `sub` は、クライアントが違っても同じ**（`pairwise` との対照） |

**使うのは `TestClient_6` / `TestClient_7`**（**構成ファイルには無い。** 種データが作る。#264）。

> **既に使った `client_id` では、既定を測れない。**
> **発行した `sub` は対応表に記録される**ので（#151 の段階 2）、
> **設定を変えても、その組み合わせでは以前の値が返る**（それが段階 2 の目的である）。
> **新しい `client_id` を使うと、表に行が無いので、新しい既定で作られる。**
>
> **だから、既定の判定は「新しい client_id でだけ」行うこと。**
> `TestClient` や `MVC_Sample` で `sub` の値を決め打ちすると、
> **`mem` では新しい既定、使い回した DB では以前の値**になり、ストアによって結果が変わる。

**`sub` の値そのもので「誰か」を判定しているテストは、すべて直した**（段階 4）。

| 直したところ | いまの判定 |
|---|---|
| `TC-6.2`（id_token の必須クレーム） | **`sub` が `/userinfo` の `sub` と一致する**（OIDC Core §5.3.2） |
| `TC-6.5` / `RT-196.7`（`/userinfo`） | **`sub` が `id_token` の `sub` と一致する** |
| `EX-4.3`（Device AuthZ） | **`/userinfo` の `email`** が承認した利用者である |
| `TC-4.1`（ROPC） | トークンの **`email`** が認証した利用者である |

> **`sub` は「同じ利用者・同じ RP なら同じ値」であることに意味がある。**
> **値の形は、配備（既定を変える前か後か）によって違う。**

### DPoP の nonce（`RT-311.13` / `RT-311.14`）と `-DPoPNonce`

**`nonce` は既定では要求しない**（**要求すると、`nonce` を知らないクライアントが全部止まる**）。
そこで `-DPoPNonce` が、**要求する設定でサイトを起動する**（#311 の段階 4）。

```powershell
.\2_RunAllTests.ps1 -Launch -DPoPNonce -Filter "FullyQualifiedName~DPoPNonceTests"
```

- **`-Filter` と併せて使う。** **`nonce` を知らない証明は全部断られる**ので、他の DPoP のテストは落ちる
- **既定の通しでは、`RT-311.13` / `RT-311.14` を除外している**（`test.ps1` が
  `FullyQualifiedName!~DPoPNonceTests` を足す）。
  **xUnit は「ケースが 0 件の Theory」を失敗として数える**ため（`-ShortLifetimes` と同じ事情）
- そのため **この 2 件は `TESTCASES.md`（原本）に載らない。**
  **`-DPoPNonce` の実行で `-UpdateTestCases` を付けないこと**
- **チャレンジのスキーム（`RT-311.12`）は、要求しない配備でも測れる**ので、
  **別のクラス**（`DPoPChallengeTests`）**に在り、通しで走る**

> **実測 2026/10/22（#311 の段階 4）** : **4 成功 / 失敗 0 / Skip 0**（`mem`。net48 版も 44302 で起動した）。
> **鍵（`DPoPNonceSecret`）も渡している** — **渡さないとプロセスごとのランダムになる。**

### Implicit を閉じた配備（`RT-314`）と `-NoImplicit`

**通しは Implicit を開けて起動する**（廃止したフローの回帰を測るため。#220）。
そのため、**閉じた配備の振る舞いは通しでは測れない。**
`-NoImplicit` が、**`EnableImplicitGrantType` を false にしてサイトを起動する**（#314）。

```powershell
.\2_RunAllTests.ps1 -Launch -NoImplicit -Filter "FullyQualifiedName~ImplicitDisabledTests"
```

| | 測ること |
|---|---|
| **`RT-314.1`** | **Discovery が `token` を含む response_type を広告しない**（`code` / `code id_token` は広告する） |
| **`RT-314.2`** | **`token` / `id_token token` / `code token` / `code id_token token` を `unsupported_response_type` で断り、access_token を返さない** |
| **`RT-314.3`** | **`code id_token` は従来どおり通る**（閉じすぎていないこと） |

- **`-Filter` と併せて使う。** **Implicit / Hybrid（`token` を含むもの）のテストは落ちる**
- **既定の通しでは除外している**（`test.ps1` が `FullyQualifiedName!~ImplicitDisabledTests` を足す。`-DPoPNonce` と同じ事情）
- そのため **この 3 件は `TESTCASES.md`（原本）に載らない。** **`-NoImplicit` の実行で `-UpdateTestCases` を付けないこと**

> **実測 2026/10/24（#314）** : **6 成功 / 失敗 0 / Skip 0**（`mem`。net10.0 版・net48 版の両方）。
> **直す前のコードでは測っていない**（`RT-314.2` の `code token` / `code id_token token` は、
> 直す前は access_token を返していた — コードを読んで確かめた）。

### テスト用の口を閉じた配備（`RT-431`）と `-LockedDown`

**通しはテスト用の口を開けて起動する**（自己テスト・Logout の受信箱・`/TestResource` を使うテストがあるため）。
そのため、**本番の構成（`IsLockedDownTestEndpoints=true`）で口が閉じていることは、通しでは測れない。**
`-LockedDown` が、**`IsLockedDownTestEndpoints` を true にして両版のサイトを起動する**（#431）。

```powershell
.\2_RunAllTests.ps1 -Launch -LockedDown -Filter "FullyQualifiedName~LockedDownTests"
```

| | 測ること |
|---|---|
| **`RT-431.1`** | **`TestHybridFlow` は、決めた経路（net10.0 `/TestHybridFlowWebAPI`・net48 `/TestHybridFlow`）からも、既定の経路（net10.0 `/OAuth2ResourceServer/TestHybridFlow`・net48 `/api/OAuth2ResourceServer/TestHybridFlow`）からも 404** |
| **`RT-431.2`** | **`TestResource`（#425）も、両方の経路から 404** |
| **`RT-431.3`** | **Logout の受け口と受信箱（`/Account/BackChannelLogoutClient`・`BackChannelLogoutBox`・`FrontChannelLogoutClient`・`FrontChannelLogoutBox`）、`api/Values`（net10.0）も 404** |

- **以前は、`TestHybridFlow` を経路を張らないことでだけ閉じていた。** **既定の経路（`{controller}/{action}`）から動作に届いた**（#431。動作は `code=dummy` で 500 になった）。
  **ほかの口は、動作の中でも閉じていた**（`RT-431.2`・`.3` は、それを固定する）
- **`-Filter` と併せて使う。** **自己テスト・受信箱を使うテストは落ちる**
- **既定の通しでは除外している**（`test.ps1` が `FullyQualifiedName!~LockedDownTests` を足す。`-NoImplicit` と同じ事情）
- そのため **この 3 件は `TESTCASES.md`（原本）に載らない。** **`-LockedDown` の実行で `-UpdateTestCases` を付けないこと**

> **実測 2026/11/24（#431）** : **6 成功 / 失敗 0 / Skip 0**（`mem`。net10.0 版・net48 版の両方）。
> **直す前のコードでは、両版とも `RT-431.1` の既定の経路が 500 で落ちた**（ほかは 404 で通った）。

### 有効期限（`RT-188`・`RT-483.10`・`.11`）と `-ShortLifetimes`

**既定の寿命（認可コード 600 秒・Request Object 300 秒・refresh_token 14 日・device_code と auth_req_id 600 秒）を待つのは現実的でない。**
そこで `-ShortLifetimes` が、寿命をごく短くしてサイトを起動する（#188。device_code・auth_req_id は #483 で足した）。

```powershell
.\2_RunAllTests.ps1 -Launch -ShortLifetimes -Filter "FullyQualifiedName~LifetimeTests"
```

- **`-Filter` と併せて使う。** 寿命が短いので、他のテストは落ちる
- **既定の通しでは、`RT-188` を除外している**（`test.ps1` が `FullyQualifiedName!~LifetimeTests` を足す）。
  既定の寿命では測れず、**xUnit は「ケースが 0 件の Theory」を失敗として数える**ため
- **除外は名前の部分一致である。** **クラス名に `LifetimeTests`・`DPoPNonceTests`・`ImplicitDisabledTests`・`LockedDownTests` を含めると、既定の通しから黙って外れる**
  （#388 で `CibaRequestLifetimeTests` と名付け、`-Filter` で回しても 0 件になった。`CibaRequestExpiryTests` に改めた）
- そのため **`RT-188` は `TESTCASES.md`（原本）に載らない。**
  原本は通しの結果から作るので、`-ShortLifetimes` の実行で `-UpdateTestCases` を付けないこと
  （付けると、その 10 件だけの原本に置き換わる）

> **実測 2026/12/10（#483）** : **10 成功 / 失敗 0 / Skip 0**（`mem`。`RT-188.*` の 6 件と `RT-483.10`・`.11` の 4 件）。

> **実測 2026/09/29（#245 の段階 3）** : **6 成功 / 失敗 0 / Skip 0**（`mem`）。
> **net48 版も 44302 で起動した。** 以前に見られた起動待ちの時間切れは、**再現しなかった**。

### 取り違えは検出する

**net48 版と net10.0 版は、構成ファイルの既定ではどちらも同じ URL を指している。**
`-Launch` は別のポートへ寄せるが、手で立てた場合や `testsettings.json` で
URL を指定した場合は、**同じ URL を 2 回測ることが起こり得る。**

そのままだと**同じアプリを 2 回測って「両方 OK」と報告する。**（実際にやった）

このため、応答ヘッダで**どちらのアプリが応答したのか**を確かめている。

| | 見分け方 |
|---|---|
| net48 | `X-AspNet-Version` が付く |
| net10.0 | `Server: Kestrel` |

期待と食い違う場合は、そのターゲットを Skip して理由を残す。

```
net10.0版 (MultiPurposeAuthSiteCore) のはずの https://localhost:44302 に、
net48版（ASP.NET Framework）が応答しました。同じURLで構成されているため取り違えます。
片方を別のURLにするか、順番に実行してください。
```

報告書の「叩いた先」も、**`-Url` の値ではなく、実際に応答したアプリ**から作る。
引数を書き写すだけでは、測れていない対象まで「叩いた」ことになってしまう。

```
| 叩いた先 | net10.0版 (MultiPurposeAuthSiteCore) (https://localhost:44300)
            / 応答: net10.0（Kestrel）
            net48版 (MultiPurposeAuthSite) (https://localhost:44302)
            / 応答: net48（ASP.NET Framework / Microsoft-IIS/10.0） |
```

個々のテストの記録にも残る。

```
対象: net48版 (MultiPurposeAuthSite) (https://localhost:44302)
      / 応答: net48（ASP.NET Framework / Microsoft-IIS/10.0）
```

### TRX を読む

コンソールの集計行（`テストの合計数: ...`）は**ロケールで変わる。**
TRX（XML）の `outcome` は `Passed` / `Failed` / `NotExecuted` で固定なので、こちらを読む。

`test.ps1 -TrxPath` が出力先を受け取る。`2_RunAllTests.ps1` がそれを渡している。

### 合否

| 条件 | 判定 |
|---|---|
| 失敗 0 件、かつ**成功 1 件以上** | `OK`（終了コード `0`） |
| 失敗 1 件以上 | `NG`（`1`） |
| **成功 0 件** | `NG`（`1`） |
| TRX が出ていない | `NG`（`1`）。テストの起動そのものに失敗している |

**成功 0 件を NG にしているのが肝。**
サイトを起動し忘れると全件 Skip になり、「失敗 0 件」で緑に見えてしまう。
それがいちばん危ない。

### Skip は失敗ではない

テストは net10.0 版と net48 版の**両方に同じものを流す**（`[SkippableTheory]` ＋ `AllTargets`）。
クロスコンパイルで下位互換版を維持しているので、
**「片方だけ直っている」状態を検出できること**を最優先にしている。

起動していない対象は Skip する。net48 版は IIS Express での手動起動が前提で、
常に動いているとは限らないため、そこで落とさない。

**Skip は 2 種類ある。混ぜて数えると、どちらも見えなくなる。**

```
  Skip 30 件の内訳
        28  netfx          ← そのサイトが起動していないだけ（環境）
         2  (対象なし)     ← 未修正と分かっている項目（仕様）
```

**いま、未修正を理由に `Skip` にしているものは無い**（最後の `RT-245.4` は #263 で外した）。
**既定の通しで残る 1 件は `RT-246.3` core** で、**mTLS フックの副作用**（#226。環境の側）である。

`2_RunAllTests.ps1` は、テスト名の `targetKey: "..."` で切り分けて内訳を出す。

### 適合性テスト（OpenID Foundation の Conformance Suite。#350）

**E2E とは別に、外部の基準で測る**（`QUALITY.md` 2 節「外部の基準を、最終的な正とする」。`ANALYSIS-IdP.md` の D-14）。
**E2E は、このリポジトリが書いたテスト**なので、書いた側と同じ仕様の読み違いを共有しうる。

| | |
|---|---|
| 置き場所 | **`container/CTS/`**（Conformance Suite（版を固定）と、相手の OP（net10.0 版・`mem`）。手順と仕組みは `container/CTS/README.md`） |
| 回し方 | `2_DockerComposeUp.ps1`（`.bat` でもよい。Linux は pwsh）→ **`RunTestPlan.ps1 -Plan <プラン>`** → `CompareResults.ps1`（基準と比べる）→ `3_DockerComposeDown.ps1`。並べて回して基準と比べるまでを 1 回で行うなら `RunPlans.ps1`（#439）。プランの一覧は `container/CTS/README.md`（OIDC の 11・FAPI の 14。FAPI の組は、MPAS が対応する認証・縛り・要求と応答の形を確かめるもの。足さないものと理由も同じ README。#416） |
| いつ回すか | **リリースの前に全プラン**（**CI の `conformance.yml` が master 宛ての PR で回す**。#439）、**適合性テストで見つかった不適合を直す Issue では `fixed` の前にそのプラン**（手元。報告書で理由を読むため）（`QUALITY.md` 2 節）。手元で 1 つずつ回すと、全プランで 3 時間ほど、OIDC だけなら 1 時間 15 分ほど（56 の組で 3 時間。うち OIDC の 42 の組で 75 分、#426 で足した 31 の組がその 52 分。#426 の実測。#416 の 25 プランでは 2 時間 10 分） |
| 相手 | **net10.0 版だけ**（判定の大半は `CommonLibrary` で共通。両版の差は E2E が測る） |
| 結果 | `container/CTS/out/`（結果の JSON・報告書の zip）と、Conformance Suite の画面。**コミットしない**（配備ごとの値と、テスト利用者のパスワード・クライアントの秘密鍵を含む） |
| 合否 | **E2E の通しには入れない**（Conformance Suite とメモリを使うため、別に回す）。`RunTestPlan.ps1` の終了コードは、FAILED・時間切れが 1 つでもあれば 1（WARNING・REVIEW は数えない）。**今の正しい形でも FAILED・時間切れが残るので、合否はモジュールごとの基準（`container/CTS/ResultBaseline.csv`）との比較で決める**（`CompareResults.ps1`。良くなった方向も差とする。#439） |

**落ちたものは、次の順で仕分ける**（#350 の段階 2〜4 で回したときの型）。

| 仕分け | 見分け方 | 扱い |
|---|---|---|
| **環境の不足** | 設定の欄が無い（`GetStaticClientConfiguration`）、ブラウザの自動操作が合わない（`WebRunner` の `Unable to locate element`・`Unexpected URL`）、登録の項目の立て忘れ（FAPI の強制の項目は既定で false。#346）など | `container/CTS` を直す（設定の雛形・`docker-compose.yml`・`RunTestPlan.ps1`） |
| **自動では回せない** | 利用者の拒否や、同じ画面への 2 回の訪問を区別する操作が要る | `container/CTS/README.md` に書き、合否から外して読む |
| **自動操作のぶれ** | サインインのボタンを押しても `POST /Account/Login` が OP に届いていない（OP の ACCESS ログで見る）。**#440 で原因（ボタンのハンドラを jQuery の ready の後に付けていた）を直したので、今は出ないはず** | 回し直す。同じモジュールで続けて落ちるなら、改めて見る（**画面がボタンの送信を、ready の後のハンドラに頼っていないか**） |
| **OP の不適合** | 上のどれでもなく、仕様の節と照らして OP の振る舞いが外れている | **原因ごとに Issue にする**（仕様の節を原典で確かめてから。セキュリティの弱点の疑いなら、公開する前に人に聞く） |

- **1 つの不適合で、プランの大半が止まることがある**（#370・#371）。そのときは、直した後に回し直し、その先の結果を改めて仕分ける
- **自動操作の `match` の `*` は、クエリの中にも当たる。** **認可の URL は `redirect_uri` に Conformance Suite の callback の URL を（符号化せずに）載せる**ので、
  **`*/test/*/callback*` は認可のエラー画面にも当たる**（#368。callback を待つ手順は `https://localhost.emobix.co.uk:8443/test/*/callback*` と、先頭から書く）
- **REVIEW（画面の写しで合否を付ける判定）は、エージェントが合否を付け、人がその表を承認する。** 自動では、待った画面が出たことまでしか確かめていないので、
  `container\CTS\ExtractReview.ps1` で報告書から OP の応答を取り出し、基準（`ReviewBaseline.csv`）と比べる（全プランの実行のたび。#417。`container/CTS/README.md` の「REVIEW の見方」）
- **CI（`.github/workflows/conformance.yml`。#439）**：`ubuntu-latest` で、56 の組を 10 の群に分けて並列に回す（`RunPlans.ps1`。基準と比べ、違ったモジュールだけを回し直し、REVIEW の材料も比べる）。
  契機は **master 宛ての PR・手動（入力 `plans` でプランを絞れる）・週 1 回**。**残すのは結果の JSON と差の一覧だけ**（設定の JSON と報告書は秘密を含むので残さない）。
  **違ったモジュールは 2 回まで回し直し、それでも残った差は落とす**（#439 では 8 回にし、残ったぶれを警告に留めていた。原因を #440 で直したので外した）。
  **CI で差が出たら、手元でそのプランを回して報告書で理由を読み、上の表で仕分ける**（`container/CTS/README.md`「基準との比較と、CI」）

## 6. 未修正の項目の扱い

**未修正だと分かっている項目は、期待する動作を書いたうえで `Skip` にする。**
消さずに残すのは、直したときに `Skip` を外すだけで検証できるようにするため。

`Skip` の理由には、**Issue 番号・実測日・実測結果**を書く。

```csharp
[SkippableTheory(Skip = "未修正（#197）。実測（2026/09/09, net10.0）では、"
    + "誤った redirect_uri を送ってもトークンが発行される。")]
```

現在 `Skip` にしているものは
[`programs/Tests/README.md`](programs/Tests/README.md) の「未修正の項目」にある。

## 7. 実行結果の例

```
================ サマリ ================

対象     結果 成功 失敗 Skip   秒
-------- ---- ---- ---- ---- ----
E2ETests OK    220    0    1 146.7

  Skip 1 件の内訳
         1  (対象なし)

  対象ごとの Skip は、そのサイトが起動していないだけのことが多い。
  (対象なし) は、未修正として Skip 指定しているもの（Tests\README.md）。

  所要時間 : 2.4 分
  TRX      : C:\MultiPurposeAuthSite\root\programs\Tests\E2ETests\Result\E2ETests.trx
  ログ     : C:\MultiPurposeAuthSite\root\programs\Tests\E2ETests\Result\E2ETests.log
  報告書   : C:\MultiPurposeAuthSite\root\programs\Tests\E2ETests\Result\E2ETests.report.md
  原本     : C:\MultiPurposeAuthSite\root\programs\Tests\TESTCASES.md

  全テスト OK
```

## 8. 前提条件

| 前提 | 備考 |
|---|---|
| ビルド済み | `1_BuildAll.ps1`、または Visual Studio |
| 設定ファイル | `appsettings.json` / `app.config`。テストは**ここから資格情報を読む** |
| `UserStoreType` | **既定は `mem`**。テスト ユーザは初回アクセスで作られ、再起動で消える。`sql` / `ora` / `npg` に切り替えるときは 1 節「ストアを切り替える」（#207） |
| `SessionStoreType` | **既定は `mem`**（#256）。**そのままで回る**— E2E は 1 インスタンスずつなので共有が要らない。`redis` / `sql` でも測れる（1 節「セッションの置き場も」）。`sql` にするなら `Create_SessionCache.sql` を流しておく。**net10.0 版だけ**（net48 版は下の `aspnet_state`） |
| 証明書 | `SpRp_RsaPfxFilePath` の pfx。Request Object の署名に使う |
| `FxContainerization` | `ON`。**待ち受け URL の上書きに要る**（4 節）。雛形には入っている |
| IIS Express | net48 版を測るときだけ。無ければその分が Skip される |
| **ASP.NET 状態サービス**（`aspnet_state`） | **net48 版を測るときだけ。** `Web.config` が `mode="StateServer"`（`tcpip=127.0.0.1:42424`）なので、**止まっていると画面が HTTP 500 になる**（下記） |

#### net48 版の画面が 500 になるのに、ログに例外が出ないとき

**`aspnet_state` が止まっていないかを見る。** **スタートアップが「手動」なので、OS の再起動で止まる。**

```powershell
Get-Service aspnet_state          # Stopped なら
Start-Service aspnet_state        # 管理者権限が要る
```

##### 毎回起動しなくて済むようにする

**スタートアップは既定で「手動」である。**
**OS を再起動すると止まる**ので、**net48 版を測る環境では「自動」にしておくと楽である。**

**管理者権限の PowerShell で、次の 2 行。**

```powershell
Set-Service aspnet_state -StartupType Automatic   # 次回以降は OS の起動と同時に上がる
Start-Service aspnet_state                        # いますぐ上げる
```

**管理者権限でないシェルからやるときは、昇格を起こす。**
**`net start aspnet_state` も `Start-Service` も、昇格していなければ断られる**
（「システム エラー 5。アクセスが拒否されました。」/ `Cannot open 'aspnet_state' service`。**実測で踏んだ**）。

```powershell
# UAC の確認が出るので、画面で承認する
Start-Process powershell -Verb RunAs -ArgumentList `
    '-NoProfile','-Command','Set-Service aspnet_state -StartupType Automatic; Start-Service aspnet_state'
```

**入ったかを確かめる**（昇格は要らない）。

```powershell
Get-Service aspnet_state | Select-Object Name, Status, StartType
#   Status = Running / StartType = Automatic なら良い
```

> **自動にしてもメモリの負担は小さい**
> （セッションを持たなければ数 MB。**DB のコンテナとは桁が違う** — 1 節「メモリの抑え方」）。

> **net48 版を測らないなら、上げなくてよい。**
> **`-NoNetFx` で回せば、その分は Skip になるだけである。**

**見分け方。** **`/.well-known/openid-configuration` は 200 を返すのに、`/Account/Login` が 500** になる。
**Web API の口はセッションを使わないが、画面は使う**ためである。
**応答の本文に理由が出る**（「セッション状態要求をセッション状態サーバーに対して作成できませんでした」）。
**アプリのログ（`root/files/resource/MultiPurposeAuthSite/Log`）には出ない。** ASP.NET が先に落としている。

> **全部の口が 500 になるときは、別の原因**である（`OAuth2ClientsInformation` を
> 環境変数で渡していた頃の、環境ブロックの上限。1 節）。
> **画面だけが 500 なら、まずこのサービスを疑う。**

**`-Launch` は、mTLS のテスト（`FA-6`）のために net10.0 版にクライアント証明書を要求させる**
（`Tests\MtlsTestHook`。#226。net48 版は `-NetFxMtls` のときだけ）。
**その状態では、アプリ自身の内部呼び出し（自己テスト）も証明書を提示する**
（`Helper` の `HttpClient` が `SpRp_ClientCertPfxFilePath` を添える）。
サーバは**証明書を提示したクライアントをコンフィデンシャル扱いにする**ので、
**公開クライアントで始める自己テストが `invalid_client` になる**（`/device_authz` の `Device_Client`。旧 `TestClient3`）。
**製品の欠陥ではなく、測り方の都合である。** そのため `RT-246.3` は、要求している側を Skip する。

**構成ファイルの既定では、net10.0 版と net48 版は同じ URL を指している。**
`-Launch` は環境変数で別のポートへ寄せるので、**同時に測れる。**
手で立てるときは、片方を別の URL にすること。
取り違えは検出して Skip する（5 節「取り違えは検出する」）。

## 9. 秘密情報を出さない

`TestUserPWD` / `client_secret` / pfx のパスワードは、
実行時に**アプリ自身の構成ファイルから読み出す。** テスト側は値を持たない。

`client_id` も直書きしない。環境ごとに違う（`CreateClientsIdentity.exe` で生成する）ので、
`client_name`（`TestClient` / `MVC_Sample` など）から引く。

**テストの出力にトークンや秘密情報を書かないこと。**
`JsonResponse.ToString()` はキー名とエラーだけを出す。

```
HTTP 200 / keys=[access_token, expires_in, id_token, refresh_token, token_type] / error=-
```

## 10. テストを足すとき

1. `programs/Tests/E2ETests/Tests/` に置く。ファイル ヘッダは既存に合わせる（[`11_CODING.md`](11_CODING.md)）
2. `TargetTestBase` を継承し、`[SkippableTheory]` ＋ `[MemberData(nameof(AllTargets))]` にする
   - net10.0 版でしか成立しないものだけ `CoreOnly` を使う
3. `client_id` は `Flows.Registration(client, KnownClients.XXX)` で引く
4. **未修正の挙動を見つけたら、期待する動作を書いて `Skip`。** Issue を起こして番号を書く
5. 標準からのズレなら、[`programs/ANALYSIS-IdP/ANALYSIS-IdP.function.md`](programs/ANALYSIS-IdP/ANALYSIS-IdP.function.md) にも反映する（あちらが適合上の穴の一覧。#399）

**画面（HTML）の中身を日本語で判定するときは、実体参照を戻してから比べる。**
**net10.0 版の Razor は非 ASCII を数値文字参照（`&#x8A8D;` など）で出す**が、net48 版はそのまま出す。
そのため `html.Contains("認証要求が…")` は **net48 版だけ通る**（`RT-246.2` で踏んだ）。
`System.Net.WebUtility.HtmlDecode` を通してから判定する。

**手順・観点・補足（`Step`・`Report`・`Note`）の文面に、実行のたびに変わる値（作った利用者名・コード・乱数）を入れない。**
**これらの文面は `TESTCASES.md` に載る**ので、作り直すたびに、テストの振る舞いは変わらないのに差分が出る
（`RT-570.1` の利用者名は #578、`RT-569.7` の TOTP のコードは #591 で外した）。
**観測（`Observe`）にも入れない**（前回の値と比べるので、通しのたびに「観測の変化」に出る）。値は判定のコードの中だけで使う。
