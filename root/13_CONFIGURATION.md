# 13_CONFIGURATION.md — 設定ファイルの扱い

対象: `root/programs`（net48 版 / net10.0 版）
配置: `root`

本書は**「設定がどこにあり、どう読まれ、どう上書きされ、どこで踏むか」**を扱う。
**個々のキーが何を意味するかは書かない。** それは値の隣（雛形のコメント）にある。

> **一次情報は本書ではない。** 迷ったら次を見ること。
>
> | 内容 | 一次情報 |
> |---|---|
> | 各キーの意味 | `_appsettings.json` / `_app.config` のコメント |
> | 秘密の報告方法 | [`../SECURITY.md`](../SECURITY.md) |
> | ビルド | [`12_BUILDING.md`](12_BUILDING.md) |
> | テストからの参照 | [`14_TESTING.md`](14_TESTING.md) |
>
> **例外：使うポートは、値の索引を本書の 13 節に置く**（ポートは何か所にも散らばり、1 か所だけ変えると食い違うため）。

---

## 1. 設定ファイルの種類

| ターゲット | 実体 | 雛形 | 行数 |
|---|---|---|---|
| net10.0 | `programs/MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/appsettings.json` | `_appsettings.json` | 約 520 |
| net48 | `programs/MultiPurposeAuthSite/MultiPurposeAuthSite/app.config` | `_app.config` | 約 480 |

**実体は 2 つとも `.gitignore` 済み。** 実際の資格情報を含むため。

> **4 つは、キーの並びも説明も揃えてある。**
> **`_appsettings.json` が元**で、そこから
> `_app.config` / `appsettings.json` / `app.config` へ写す。
>
> | | |
> |---|---|
> | **値** | **ターゲットごとに違う**（net48 はパスが Windows 形式、URL に仮想パスが付く）ので、**写さない** |
> | **net48 だけの設定** | `webpages:*` / `PreserveLoginUrl` / `ClientValidationEnabled` / `UnobtrusiveJavaScriptEnabled`。**先頭にまとめてある** |
> | **net10.0 だけの設定** | `SessionStoreType` / `SessionStoreConnectionString` / `FIDOServerMode` / `DataProtectionKeyPath` / `UseHttpsRedirection` / `CookieSecurePolicy` / `UseForwardedHeaders` / `ForwardedHeadersKnownProxies`。**説明ごと `_app.config` には写さない** |
>
> **片方だけ直すとズレる。** **並べ替えや説明の加筆は、4 つとも同じ形にすること。**

```
/root/programs/MultiPurposeAuthSite/MultiPurposeAuthSite/app.config
/root/programs/MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/appsettings.json
/root/programs/Tests/E2ETests/testsettings.json
```

**設定を変えたら、雛形（`_` 付き）にも反映する。** clone した人が見るのは雛形だけである。

## 2. net10.0 — `appsettings.json`

3 つのセクションを持つ。

```json
{
  "connectionStrings": { ... },
  "sessionState":      { ... },
  "appSettings":       { ... }   ← ほとんどはここ
}
```

**コメント（`//`）と末尾カンマを含む JSONC である。** 素の `JsonSerializer` では読めない。
機械で読むときは次を指定する。

```csharp
new JsonDocumentOptions()
{
    CommentHandling  = JsonCommentHandling.Skip,
    AllowTrailingCommas = true
}
```

### 環境変数で上書きできる

**階層の区切りは `__`（アンダースコア 2 つ）。**

```
set appSettings__OAuth2AuthorizationServerEndpointsRootURI=https://localhost:44300
```

**net48 版にはこの仕組みが無い。** これは ASP.NET Core の構成の仕組みである。
ただし、次の `FxContainerization` は**両方で使える。**

> **設定ファイルに無いキーは、環境変数だけでは効かない**（実測。2026-09-17）。
> 上書きであって、追加ではない。**新しいキーを試すときは、先にファイルへ足すこと。**
>
> **ただし、「節」として読む設定は例外**（実測。2026-09-22、#224）。
> クライアント一覧（`OAuth2ClientsInformation`）は節ごと読む（`GetAnyConfigSection`）ので、
> `appSettings__OAuth2ClientsInformation__<client_id>__<項目>` で**ファイルに無いクライアントを足せる。**
> 1 個の値として読むキー（`GetConfigValue`）は、上のとおり足せない。
> net48 はクライアント一覧を 1 個の値（JSON 文字列）として読むので、
> `FxContainerization=ON` のうえで `OAuth2ClientsInformation` を**一覧ごと差し替える**必要がある。
> **E2E は、これを使っていない**（#264）。テスト専用のクライアントは
> **利用者の登録（`saml2OAuth2Data`）として種データで作る**ので、
> **net48 の「一覧ごと差し替える」が要らない**（`Tests/README.md`）。
> **一覧ごと差し替えると、環境ブロックの 32,767 文字に当たる**（`14_TESTING.md` 1 節）。

### `FxContainerization` — 環境変数を優先する（net48 / net10.0 の両方）

`appSettings` の `FxContainerization` を `ON` にすると、
Open棟梁 の `GetConfigParameter` が**設定ファイルより環境変数を優先する。**

```
<add key="FxContainerization" value="ON" />   app.config
"FxContainerization": "ON",                   appsettings.json
```

**キー名がそのまま環境変数名になる。** 接頭辞は付かない。

```
set OAuth2AuthorizationServerEndpointsRootURI=https://localhost:44302
set OAuth2ClientEndpointsRootURI=https://localhost:44302
```

`root/programs/Tests/test.ps1 -Launch` は、これを使って
**2 つのサイトを別々の URL で同時に立てている**（[`14_TESTING.md`](14_TESTING.md) 4 節）。
net48 版を `app.config` の URL に置く必要がないのは、この仕組みによる。

> **`ON` にしただけでは、動きは変わらない。**
> 環境変数が定義されていなければ、設定ファイルの値が使われる。

### `FcmOutboxDirectory` — プッシュ通知の送信箱（テスト用）

**本番では空のままにする。** 設定すると、サーバはプッシュ通知（CIBA、2FA のモバイル アプリ）を FCM に送らず、
このディレクトリに JSON ファイルとして書く。E2E テストが、認証デバイスの代わりにそれを読む（#196）。
送信箱を使うときは、Firebase の資格情報（`FirebaseServiceAccountKey`）を読まない。

`root/programs/Tests/test.ps1 -Launch` が、上の `FxContainerization` の仕組みで、**環境変数として**サイトごとに設定する
（`Tests/E2ETests/Result/fcm/core`・`…/netfx`）。構成ファイルに書く必要は無い。

> **ファイルには、device_token や 2FA のコードがそのまま書かれる。**

### `MailOutboxDirectory` — メールの送信箱（テスト用）

**本番では空のままにする。** **`IsDebug` が true のとき**に設定すると、サーバはメールを
このディレクトリに JSON ファイル（`destination` / `subject` / `body`）として書く（#294）。
（`IsDebug` のときは、もともと SMTP に送らず、デバッグ出力に書くだけである。）
E2E テストが、**メールでしか届かない値**（メアドの確認・パスワードのリセットのリンク、2FA のコード）をそれから読む。
`IsDebug` が false なら、設定しても書かない。

`root/programs/Tests/test.ps1 -Launch` が、`FcmOutboxDirectory` と同じく**環境変数として**サイトごとに設定する
（`Tests/E2ETests/Result/mail/core`・`…/netfx`）。構成ファイルに書く必要は無い。

> **ファイルには、確認・リセットのリンク（code 入り）や 2FA のコードがそのまま書かれる。**

## 3. net48 — `app.config`

**`Web.config` から取り込まれる外部 `appSettings` ファイルである。**

```xml
<!-- Web.config -->
<appSettings file="app.config" />
```

このため **`app.config` のルート要素は `<configuration>` ではなく `<appSettings>`。**
`<configuration><appSettings>` を期待して読むと、何も取れない。

```xml
<appSettings>
  <add key="OAuth2AuthorizationServerEndpointsRootURI" value="https://localhost:44300/MultiPurposeAuthSite" />
  ...
</appSettings>
```

## 4. クライアントの登録 — `OAuth2ClientsInformation`

**同じ内容が、2 つの形で入っている。**

| ターゲット | 形 |
|---|---|
| net10.0 | **入れ子の JSON オブジェクト** |
| net48 | **JSON 文字列**（`value='...'` の中に丸ごと） |

```json
"OAuth2ClientsInformation": {
  "67d328bfe8604aae83fb15fa44780d8b": {
    "client_secret": "...",
    "redirect_uri_code": "test_self_code",
    "client_name": "TestClient",
    // "subject_types" は書かなければ public（既定。下記）
    // "id_token_signed_response_alg" は書かなければ RS256（既定。下記）
    // "token_endpoint_auth_signing_alg" / "request_object_signing_alg" は
    //   書かなければ絞らない（#262。下記）
    "jwk_rsa_publickey": "..."
  },
  ...
}
```

**`client_id` は環境ごとに違う。** `CommandLineTools` の `CreateClientsIdentity.exe` で生成する。
このため、**コードやテストに `client_id` を直書きしない。** `client_name` から引くこと。

### `redirect_uri` は 1 クライアントに n 件登録できる（#306）

**`redirect_uri_code` / `redirect_uri_token` は、空白区切りで複数書ける。**

```json
"redirect_uri_code": "https://rp.example.com/callback https://localhost:5001/callback"
```

| | |
|---|---|
| **何に効くか** | **開発・ステージング・本番を 1 つの `client_id` で共存**させられる。**Web とモバイルのカスタム スキーム**（`com.example.app:/oauth2redirect`）**も 1 件で扱える** |
| **区切りは空白** | **URI に空白は入らない**（RFC 3986 §2。入れるなら `%20`）ので曖昧にならない。**カンマは使わない** — **`sub-delims` に含まれ、URI に入り得る**（同 §2.2）。**`scope` が空白区切り**（RFC 6749 §3.3）なのと同じ流儀 |
| **照合** | **要求の `redirect_uri` が、登録のいずれかと完全一致**すればよい（`Ordinal`。**前方一致にはしない**。#263 / C-10） |
| **管理画面** | **1 行の入力のまま**（空白で区切って入れる） |
| **DB** | **`Saml2OAuth2Data` の列幅が 2000 文字**（`Const.MaxLengthOfUriList`）。**列は増やしていない** |

**要求で `redirect_uri` を省略できるかは、登録の件数で決まる。**

| 登録の件数 | 要求で省略したとき |
|---|---|
| **1 件** | **その 1 件を使う**（**従来どおり**。既存の配備・既存の RP はそのまま動く） |
| **2 件以上** | **`invalid_request`** — **どれを使うべきか決められない。****RFC 6749 §3.1.2.3 は、複数登録しているなら要求に含めること**としている |
| 0 件 | **`invalid_request`**（従来どおり。未登録） |

> **1 本から 2 本に増やした時点で、その RP は `redirect_uri` を送る必要がある。**
> **多くの RP は既に送っている**（OIDC Core §3.1.2.1 は常に必須としている）。

> **記号**（`test_self_code` など。下の「折り返し先の記号」）**は要素ごとに解決される。**
> **記号と絶対 URL を混ぜて並べてよい。**

> **既存のデータベースには列幅の変更が要る**（#306）。
> **`Create_UserStore.sql` を流し直す**か、**`ALTER` で広げる。**
>
> ```sql
> -- SQL Server
> ALTER TABLE [Saml2OAuth2Data] ALTER COLUMN [RedirectUriCode]  [nvarchar](2000) NULL
> ALTER TABLE [Saml2OAuth2Data] ALTER COLUMN [RedirectUriToken] [nvarchar](2000) NULL
>
> -- Oracle
> ALTER TABLE "Saml2OAuth2Data" MODIFY ("RedirectUriCode" NVARCHAR2(2000));
> ALTER TABLE "Saml2OAuth2Data" MODIFY ("RedirectUriToken" NVARCHAR2(2000));
>
> -- PostgreSQL
> ALTER TABLE Saml2OAuth2Data ALTER COLUMN RedirectUriCode  TYPE varchar(2000);
> ALTER TABLE Saml2OAuth2Data ALTER COLUMN RedirectUriToken TYPE varchar(2000);
> ```
>
> **広げないままでも、1 本だけの登録は従来どおり入る**（512 文字まで）。

> **`redirect_uri_saml`（ACS）は、#463 で同じ形（n 件・空白区切り）にした**（下の「SAML2」の「返す先の守り」）。
> **#306 では触っていなかった**（ACS は「返す先は常に登録値」という別の論点を持つ。#276）。
> **既存のデータベースで n 件を登録するには、列 `RedirectUriSaml` を 2000 文字に広げる**（#463。**1 本だけの登録は、広げなくても従来どおり入る**（512 文字まで））。
>
> ```sql
> -- SQL Server
> ALTER TABLE [Saml2OAuth2Data] ALTER COLUMN [RedirectUriSaml] [nvarchar](2000) NULL
>
> -- Oracle
> ALTER TABLE "Saml2OAuth2Data" MODIFY ("RedirectUriSaml" NVARCHAR2(2000));
>
> -- PostgreSQL
> ALTER TABLE Saml2OAuth2Data ALTER COLUMN RedirectUriSaml TYPE varchar(2000);
> ```
>
> **`post_logout_redirect_uri` は、#426 で同じ形（n 件・空白区切り）にした**（下の「`post_logout_redirect_uri`」）。

> **`web_origins`（#265）は、元から空白・カンマ区切りの列挙**である。
> **入力の上限だけが 1 本ぶんのままだった**ので、#306 で列挙用に揃えた（列は元から無制限）。

### `subject_types` — `sub` に何を入れるか

| 値 | `sub` | |
|---|---|---|
| **`public`** | 利用者の内部 ID | **既定**（OIDC Core 8 章） |
| `pairwise` | **クライアントごとに違う PPID** | OP だけが戻せる（#140 の段階 2） |

**扱うのはこの 2 つだけである**（#151 の段階 5）。
**書かなければ `public`** で、**画面（`Manage/AddSaml2OAuth2Data`）の選択肢も、この 2 つ**になる。

> **`sub` は「その RP の中で利用者を指す識別子」**で、表示や照合のための属性ではない。
> **利用者名を渡したいなら `UserClaimsMapping` で `preferred_username` に対応付ける**
> （#151 の段階 1。下の設定表）。

#### 独自値 `uname` は廃止した（#151 の段階 5）

**かつては `uname`（`sub` に利用者名を入れる独自値）が在り、それが既定だった。**

| | |
|---|---|
| 何が問題だったか | **以前は「利用者名＝メアド」**だったので、**`sub` としてメアドが全ての RP に渡っていた** |
| 代わり | **`preferred_username`**（#151 の段階 1） |
| 廃止の順序 | 段階 4 で**既定を `public` に**、段階 5 で**値そのものを廃止** |

**設定に `"subject_types": "uname"` が残っていても、エラーにはならない。**
**`pairwise` 以外は `public` として扱う**ので、**`public` と同じ振る舞いになる。**
**`subject_types_supported` にも出さない。**

#### 既定値を変えても、発行済みの `sub` は動かない

**RP は `sub` を利用者の主キーとして保存する。** 値が変わると、**RP 側では全員が別人になる。**

**そうならないのは、発行した `sub` を表に記録しているため**である（#151 の段階 2。`SubjectIdProvider`）。

| | |
|---|---|
| **既に `sub` を発行した（クライアント × 利用者）** | **表の値を返し続ける**（＝ 以前と同じ値。昔の利用者名のままのこともある） |
| **まだ発行していない組み合わせ** | **いまの設定（既定は `public`）で作る** |

**つまり、既定値の変更が効くのは「これから」だけである。**
**既存の配備で `sub` を `public` に揃えたいなら、表の行を消す**ことになる
（消すと、その RP から見て別人になる）。

### `id_token_signed_response_alg` — 署名アルゴリズム（#129 の段階 2〜4）

| 値 | ダイジェスト | パディング | 鍵 | 設定キー | |
|---|---|---|---|---|---|
| **`RS256`** | SHA-256 | PKCS #1 v1.5 | RSA | `RsaPfxFilePath` | **既定**（書かなければこれ。**FAPI の登録は `ES256`**。下の注） |
| `RS384` | SHA-384 | 同上 | **RSA（alg ごとに別の鍵。#571）** | `Rs384PfxFilePath` | |
| `RS512` | SHA-512 | 同上 | 同上 | `Rs512PfxFilePath` | |
| `PS256` | SHA-256 | **RSASSA-PSS** | 同上 | `Ps256PfxFilePath` | #129 の段階 4。**FAPI が求める値** |
| `PS384` | SHA-384 | **RSASSA-PSS** | 同上 | `Ps384PfxFilePath` | 同上 |
| `PS512` | SHA-512 | **RSASSA-PSS** | 同上 | `Ps512PfxFilePath` | 同上 |
| `ES256` | SHA-256 | － | EC（**P-256**） | `EcdsaPfxFilePath` | **FAPI の登録の既定**（書かなければこれ。#394） |
| `ES384` | SHA-384 | － | EC（**P-384**） | `Ecdsa384PfxFilePath` | #129 の段階 3 |
| `ES512` | SHA-512 | － | EC（**P-521**） | `Ecdsa512PfxFilePath` | 同上。**曲線は 521**（512 ではない） |

**access_token と id_token の両方に効く**（2 つは同じ alg になる）。
**既知でない値を書いた登録は、入口で拒否される**（`unauthorized_client`。#224 と同じ方針）。
**画面（`Manage/AddSaml2OAuth2Data`）からも選べる**（選択肢は、上の表のうち鍵を設定した alg。#571）。

**鍵は alg ごとに 1 本で、9 本ある**（RFC 8725 §3.1。#571。下の「この認可サーバの署名の鍵も、1 つの alg でだけ使う」）。

| | |
|---|---|
| **RSA は 6 本**（`RS*` と `PS*` が alg ごとに別） | **#571 より前は 1 本を 6 つの alg で共有していた。** `kid` は kty / n / e から作る（RFC 7638）ので、**alg ごとに違う値**になる |
| **EC は 3 本**（`ES256` / `ES384` / `ES512`） | **曲線が alg に紐づく**（JWA）ので、**鍵そのものが別**。`kid` も別になる |

> **`jwkcerts` の JWK は、どれも `alg` にその鍵の alg を持つ**（RFC 7517 §4.4。#571。以前は RSA の 1 件の `alg` が `RS256` で、PS256 などの署名と食い違っていた）。

**alg → 鍵の対応は `SigningKeys`（`CommonLibrary/TokenProviders`）の表 1 か所**にあり、
**発行・検証・Discovery の広告・`jwkcerts` の生成が、すべてその表を見る**（#129 の段階 3 / D-9）。

> **CIBA（`client_mode=fapi_ciba`）は `ES256` 固定**で、登録値では上書きしない
> （FAPI-CIBA が `PS256` / `ES256` を求めるため）。
> **FAPI の登録（`client_mode=fapi1`・`fapi2`）は、この値を書かなければ `ES256`**（#394）。**FAPI は `RS256` を認めない**
> （FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1）ため（JARM も同じ。下の `authorization_signed_response_alg`）。
> **#370 までは FAPI の登録も `RS256` だった**（Open棟梁 の RP 側の検証 `CmnJwtToken.Verify` が、暗号化しない `ES256` の JWT を受けなかった。OpenTouryo#695 で直った）。
> **既定が変わるので、FAPI の登録でこの値を書いていない RP・リソース サーバは、`ES256` を検証できる必要がある**（鍵は `jwks_uri` に載り、`kid` で引ける）。
> **`ES256` の鍵（`EcdsaPfxFilePath`）が要る。** 雛形の構成ファイルには入っている（CIBA・fapi2 の暗号化した id_token の中の JWS も使う）。**外している配備で、alg を書いていない FAPI の登録があれば、鍵を設定するか、登録に alg を書く。**
> **RSA の鍵のまま移るなら、この値に `PS256` を書く**（FAPI の要件に合う。RP・リソース サーバは PS256 を検証できる必要がある）。
> **`RS256` のままにしたい FAPI の登録は、この値に `RS256` を書く**（FAPI の要件には合わない）。
> **fapi2 で id_token を暗号化する（`jwk_rsa_publickey` を登録した）クライアントは、この値を書かなければ、
> id_token の中の JWS も access_token も `ES256` になる**（#355 では、中の JWS だけ `ES256` で access_token と食い違っていた。#394 でそろった）。
> **書けば、中の JWS も access_token も、その alg になる。**

### この認可サーバの署名の鍵も、1 つの alg でだけ使う（#571）

**1 つの鍵は、ちょうど 1 つの alg で使う**（RFC 8725 §3.1 の MUST）。**以前は 1 本の RSA の鍵（`RsaPfxFilePath`）を `RS256`・`RS384`・`RS512`・`PS256`・`PS384`・`PS512` の 6 つで使っていた**（登録の鍵の側は #552 で直した）。

| alg | 署名の鍵（pfx・パスワード） | 証明書（cer） |
|---|---|---|
| `RS256` | `RsaPfxFilePath`・`RsaPfxPassword`（以前のまま） | `RsaCerFilePath`（空なら `SpRp_RsaCerFilePath`） |
| `RS384`・`RS512` | `Rs384PfxFilePath`・`Rs384PfxPassword`／`Rs512…` | `Rs384CerFilePath`／`Rs512CerFilePath` |
| `PS256`・`PS384`・`PS512` | `Ps256PfxFilePath`・`Ps256PfxPassword`／`Ps384…`／`Ps512…` | `Ps256CerFilePath`／`Ps384CerFilePath`／`Ps512CerFilePath` |

- **鍵（pfx）を設定していない alg は、扱わない**（`SigningKeys.AvailableAlgs`）：Discovery の `id_token_signing_alg_values_supported`・`authorization_signing_alg_values_supported` に載せず、その alg の登録（`id_token_signed_response_alg`・`authorization_signed_response_alg`）は断り（`unauthorized_client`。動的登録は `invalid_client_metadata`）、管理画面の選択肢にも出さない
- **同梱の雛形には、6 本とも入れた**（`root/files/resource/X509` の `RS384_Server`・`RS512_Server`・`PS256_Server`・`PS384_Server`・`PS512_Server`。パスワードは `test`。作り方は `GenRsaCertPerAlgByOpenSSL.bat`。**テスト用の鍵なので、本番では作り直す**）
- **同じ鍵を 2 つ以上の alg に設定していたら**（同じ pfx・cer を 2 つのキーに書くなど）、**起動時に `ProductionCheck` が警告し**（`UserStoreType` が `mem` 以外のとき）、**`CreateJwkSetJson` は `JwkSet.json` を作らずに終わる**（終了コード 1）
- **検証でも確かめる**：この認可サーバが発行したトークン（access_token・`id_token_hint`）は、**`kid` で引いた JWK の `alg` がヘッダの `alg` と違えば受けない**（Open棟梁 の `JwsFactory.MatchJwkAlg`。両版の起動で `SigningKeys.UseOneAlgPerJwk` が立てる。OpenTouryo#819）。**プロセス全体に効く**ので、ID 連携の上流の JWK（RS256 に固定）も、JWK の `alg` が `RS256` でなければ使わず、設定の証明書（`IdFederationOidcCerFilePath`）に倒す。**JWK に `alg` が無ければ、従来どおり使う**
- **SAML2 の署名は `RS256` の鍵のまま**（`RsaPfxFilePath`。メタデータの証明書も `RsaCerFilePath`）
- **E2E の上流のコンテナ（`container/E2E/docker-compose.yml`）は、`RS256` でない RSA の鍵のキーを空にしている**（下流と同じ鍵にしないため。上流は RS256・ES* だけを扱う）

**移行**（#571 より前の構成ファイルのまま動かすとき）：

| 状態 | 振る舞い | すること |
|---|---|---|
| 新しいキー（`Rs384PfxFilePath` ほか）が無い | **`RS384`・`RS512`・`PS256`・`PS384`・`PS512` を広告せず、その alg を登録したクライアント（FAPI の `PS256` を含む）は `unauthorized_client` になる** | **鍵を作って 5 つのキーを書き**（同じ鍵を使い回さない）、**`CreateJwkSetJson` で `JwkSet.json` に足す**（下の「署名鍵の入れ替え」の 1・2 の順で、RP が新しい `kid` を引けるようにしてから） |
| `JwkSet.json` が以前のまま（RSA の JWK の `alg` が `RS256` だけ） | 以前の鍵で `PS256` などとして発行したトークンは、**検証で断る**（JWK の `alg` が `RS256` のため） | 寿命の短いトークンなので、作り直した後は発行し直しになる |

**E2E** : `RT-571.1`（Discovery の alg ごとに JWK が 1 本ずつ、id_token の `kid` が `alg` の一致する JWK を指す）／`RT-571.2`（RS256 の鍵の `kid` で `PS256` を名乗る access_token・`id_token_hint` を断る）／`RT-129.3`・`RT-129.7`（RS512・PS* の `kid` が RS256 と違う）。**単体テスト** : `SigningKeysTests`。

### `authorization_signed_response_alg` — JARM の署名アルゴリズム（#370）

**JARM の応答（`response_mode` が `*.jwt` のときの `response`）の署名 alg**（JARM §3）。

| 登録 | 署名 alg |
|---|---|
| 書かない | **`RS256`**（JARM §3 の既定。従来どおり）。**FAPI の登録は `ES256`**（#394。理由は上の注と同じ） |
| 書く | **その alg**（**上の表のうち、鍵を設定したもの**。鍵も上の表と同じ。#571） |
| **書ける値の外** | **入口で拒否する**（`unauthorized_client`。id_token と同じ） |

- **以前は `RS256` に固定で、登録で選べなかった**（FAPI 2.0 Message Signing の JARM を満たせなかった。#370）
- **画面・動的登録（RFC 7591）・構成ファイルで書ける。** Discovery の `authorization_signing_alg_values_supported` は上の表のうち、鍵を設定したもの（#571）
- **列 `AuthorizationSignedResponseAlg` が増える**（`Saml2OAuth2Data`。`Create_UserStore.sql` には入っている）。**既に配備された DB には、列を足すこと**（空 ＝ 既定）

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [AuthorizationSignedResponseAlg] [nvarchar](16) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("AuthorizationSignedResponseAlg" NVARCHAR2(16) NULL);
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN AuthorizationSignedResponseAlg varchar(16) NULL;
```

## 検証する側の alg を、クライアント単位で絞る（#262）

**`id_token_signed_response_alg`（上記）は「発行する側」である。**
**こちらは「受ける側」** — **そのクライアントから、どの alg で来るか**を宣言する
（OIDC Registration 1.0 §2）。

| 登録項目 | 効く口 | 書ける値 |
|---|---|---|
| `token_endpoint_auth_signing_alg` | `/token` の `client_assertion`（`private_key_jwt`） | **`RS256` / `ES256`** |
| `request_object_signing_alg` | Request Object（`/ros` / `/par` / `request`） | **`RS256` / `PS256` / `ES256`**（#370） |

**どちらも、書かなければ絞らない**（＝ 従来どおり）。**画面からも選べる**（先頭が「絞らない」）。

### 何が変わるか

**`client_assertion` で効く。**

**クライアントが RSA と ECDSA の公開鍵を両方登録していると、
`RS256` でも `ES256` でも認証が通る**（登録された鍵を順に試すため）。
**`token_endpoint_auth_signing_alg` を書くと、その alg だけに絞れる。**

| 登録 | 振る舞い |
|---|---|
| 書かない | **両方通る**（従来どおり） |
| `RS256` | **`ES256` のアサーションは通らない** |
| **書ける値の外**（例 : `PS256`） | **通らない**（不正な登録として拒否。#224 と同じ方針） |

**E2E** : `RT-262.1`（絞ると `ES256` が通らない）／`RT-129.1`（絞らなければ両方通る）。

### Request Object の alg と鍵（#370）

**検証鍵は、ヘッダの `alg` と登録の鍵から作る**（`CmnRequestObjectEndpoint.SelectVerifyingJws`）。
**以前は `RS256` だけ**だった（上流の `RequestObject.Verify` の版が `JWS_RS256_Param` 決め打ちだった。検証鍵を受ける版は OpenTouryo#664）。

| `alg` | 検証に使う登録の鍵 |
|---|---|
| `RS256`・`PS256` | `jwk_rsa_publickey` |
| `ES256` | `jwk_ecdsa_publickey`（P-256） |

- **alg に合う鍵が登録されていなければ断る**（例：RSA の鍵だけの登録に `ES256`）。**`jwks_uri` の鍵は、まだ使わない**（`private_key_jwt` は使う）
- **FAPI の登録（`client_mode=fapi1`・`fapi2`）は、`request_object_signing_alg` を書かなくても `PS256`・`ES256` に限る**
  （FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1）。**以前は `RS256` を受けていたので、`RS256` で署名している FAPI の RP は通らなくなる**
- **PAR のエラー**：受けられない alg は `invalid_request_object`（RFC 9101 §7）、alg に合う鍵が無ければ `invalid_request`（従来の文言）

> **CIBA の `request` は対象外**である（**仕様でも別の登録項目** `backchannel_authentication_request_signing_alg`）。
> **`PS256`・`ES256` を受ける**（#395。以前は `ES256` 固定）。鍵は、`PS256` なら `jwk_rsa_publickey`、`ES256` なら `jwk_ecdsa_publickey`。
> **`RS256` は受けない**（FAPI-CIBA ID1 §7.10）。`backchannel_authentication_request_signing_alg` の登録は扱っていない。

### `client_assertion` の alg と鍵（#395）

**検証鍵は、ヘッダの `alg` と登録の鍵（`jwk_rsa_publickey`・`jwk_ecdsa_publickey`・`jwks_uri` の鍵）から作る**（Request Object と同じ表）。
**受けるのは `RS256`・`PS256`・`ES256`**（以前は `RS256`・`ES256`。`PS256` は #395 で足した）。

- **登録 `token_endpoint_auth_signing_alg` を書けば、その alg だけを受ける**（#262）
- **FAPI の登録（`client_mode=fapi1`・`fapi2`・`fapi_ciba`）は、`PS256`・`ES256` だけを受ける**（FAPI 1.0 Advanced §8.6、FAPI 2.0 Security Profile §5.4.1、FAPI-CIBA ID1 §7.10）。
  **以前は `RS256` を受けていたので、`RS256` で署名している FAPI のクライアントは `invalid_client` になる**（`PS256` の鍵は `RS256` と同じ RSA の鍵）
- **JWT Bearer グラント（`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` の `assertion`）は、`RS256` だけのまま**

### 1 つの鍵は 1 つの alg でだけ使う（#552）

**登録の鍵（`jwk_rsa_publickey`・`jwk_ecdsa_publickey`・`jwks_uri` の鍵）は、それぞれ 1 つの alg でだけ署名を確かめる**（RFC 8725 §3.1 の MUST）。
**以前は鍵の種類しか見ず、1 つの RSA の鍵で `RS256` と `PS256` の両方を受けていた。**
`client_assertion`・Request Object・CIBA の署名した要求・JWT Bearer のグラントの `assertion` の、すべてに当てる（`CmnEndpoints.VerifyingJwsOf`）。

| 順 | 鍵の alg |
|---|---|
| 1 | **JWK の `alg`**（RFC 7517 §4.4）。**文字列でなければ、その鍵は使わない** |
| 2 | JWK に `alg` の無い RSA の鍵は、**その JWT の登録項目の alg**（`token_endpoint_auth_signing_alg`・`request_object_signing_alg`）。**JWT Bearer のグラントは登録項目が無いので、`token_endpoint_auth_signing_alg` が RSA の alg（RS・PS）ならそれを使う**（`client_assertion` と同じ alg にそろえる。**このグラントを使えるのは normal の登録だけ**なので、下の既定は `RS256`） |
| 3 | それも無ければ **既定**：FAPI の登録（`fapi1`・`fapi2`・`fapi_ciba`）と CIBA の要求は **`PS256`**、ほかは **`RS256`** |

- **EC の鍵は、曲線で alg が 1 つに決まる**（P-256 は `ES256`）ので、JWK に `alg` が無くても変わらない
- **同梱の構成ファイルの FAPI の登録（`FAPI1_Client`・`FAPI1_PrivateKeyJwt_Client`・`FAPI2_Client`・`FAPI2_MTLS_Client`）の `jwk_rsa_publickey` は、JWK の `alg` を `PS256` にした**（鍵は変えていない。以前は `RS256` と書いたまま `PS256` で使っていた）
- **移行**：JWK の `alg` と違う alg（`RS256` と書いた鍵での `PS256` など）、または `alg` の無い RSA の鍵での既定でない alg で署名している RP は、`invalid_client`（Request Object は `invalid_request`）になる。
  **JWK の `alg` を、署名に使う alg にする**（`jwks`・`jwks_uri`・管理画面の鍵）か、**登録の alg（`token_endpoint_auth_signing_alg` など）を書く**
- **JWK の `alg` と登録の alg が食い違う鍵（JWK は `RS256`、`token_endpoint_auth_signing_alg` は `PS256` など）は、どちらの alg でも使えない**（ヘッダの alg は登録の alg で絞られ、鍵は JWK の `alg` でだけ使う）。**登録のときには断らない**ので、両方をそろえる
- **同じ RSA の鍵を、口ごとに別の alg で使える余地は残る**（JWK に `alg` が無く、`token_endpoint_auth_signing_alg` と `request_object_signing_alg` が違う登録）。**JWK に `alg` を書けば 1 つに決まる**

**E2E** : `RT-552.1`（`client_assertion`。JWK の `alg`・登録の alg・既定の 3 通り）／`RT-552.2`（JWT Bearer のグラント）／`RT-552.3`（Request Object）／`RT-395.1`（JWK の `alg` が `RS256` の鍵の `PS256` は `invalid_client`）。CIBA の要求は、鍵の alg と違う alg を断ることを測っていない（`fapi_ciba` で JWK の `alg` が `RS256` の登録が種データに無い）。

### `client_assertion` の `aud`（#398）

**クライアント認証の `client_assertion` の `aud` は、issuer（Discovery の `issuer`。設定の `IssuerId`）だけを受ける**（**RFC 10070 §4・§5**。2026 年 11 月。RFC 7523・RFC 9126 を更新）。

| 口 | 受ける `aud` |
|---|---|
| `/token`（CIBA のグラントを除く）・`/par`・`/revoke`・`/introspect`・`/ros`・Device の口 | **issuer だけ** |
| `/ciba_authz`・`/token` の CIBA のグラント | issuer・トークン エンドポイントの URL（`/ciba_authz` は CIBA の口の URL も。CIBA Core 1.0 §7.1。**RFC 10070 は CIBA を直接の対象にしていない**） |
| JWT Bearer グラントの `assertion`（クライアント認証ではない） | issuer・トークン エンドポイントの URL（RFC 10070 §4 の 1） |

- **以前は、fapi2 以外の登録でトークン エンドポイントの URL も受け、`/par` では PAR の口の URL も受けていた。** それらを `aud` にする RP は `invalid_client` になる
- **移行：RP の `client_assertion` の `aud` を issuer にする**（RFC 10070 §6 は、クライアントを先に、または合わせて更新するよう勧めている）。issuer を `aud` にする RP は、以前の版の MPAS でも通る
- **設定で以前の受け方に戻すことはできない**（検証を緩める分岐を作らない。#398 で決めた）
- 同梱の自己テストのクライアントは、issuer を `aud` にする

### `client_assertion`・JWT Bearer の `assertion` の寿命（#626）

**`exp` が今から 60 分（時計のずれ 10 秒を足す）より先の JWT は断る**（RFC 7523 §3 の MAY。CIBA の署名した要求・FAPI の Request Object と同じ 60 分）。`client_assertion` は `invalid_client`、JWT Bearer グラントの `assertion` は `jti` の有無によらず `invalid_grant`。

- **以前は上限が無く、使い切りの記録（#472・#550）が `exp` まで溜まった**（`jti` の無い JWT Bearer の `assertion` は、`exp` まで何度でも使えた）
- **寿命の長い `assertion` を作っていたクライアントは、断られるようになる。** 60 分以内（数分）で作り直す
- **上限は定数で、設定では変えられない**（人の判断）。同梱の自己テストは 30 秒・5 分で作る（JWT Bearer の画面は、以前はアクセス トークンの寿命（既定 360 分）で作っていた）

### 一覧は 1 か所から作る

**受ける集合は `CmnEndpoints.TokenEndpointAuthSigningAlgs` /
`CmnEndpoints.RequestObjectSigningAlgs` / `CmnEndpoints.CibaRequestSigningAlgs`** にあり、
**広告（Discovery）と、登録値の検証と、画面の選択肢が、同じものを見る。**
（発行する側が `SigningKeys` の表 1 か所を見るのと、同じ考え方。#129 の段階 3）

### JWT Bearer グラントの `sub`（#553）

**JWT Bearer グラント（`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`）の `assertion` の `sub` は、`client_id`（= `iss`）だけを受ける**（RFC 7523 §3 の 2.B・RFC 8725 §3.8）。違えば `invalid_grant`（RFC 7523 §3.1）。
MPAS は、このグラントをクライアント自身の資格として扱う（出すトークンの `sub` はクライアント。利用者を名乗る形は無い）。
**以前は `sub` を照らさず、どんな値でもトークンを出していたので、`sub` に `client_id` でない値を入れていたクライアントは、断られるようになる**（Open棟梁 の `JwtAssertion.Create` は `sub` に `iss` を入れるので、それで作る assertion は変わらない）。

### JWT Bearer グラントの `assertion` の使い切り（#550）

**`assertion` に `jti` が在れば、`client_assertion` と同じ使い切りの記録（`iss` と `jti` の組）に書き、記録済みなら `invalid_grant`**（RFC 8725 §2.8）。
**クライアント認証に使った `client_assertion` を、グラントの `assertion` として送ると断られ、同じ `assertion` の 2 回目も断られる。**
**`jti` の無い `assertion` は、記録せずに受ける**（RFC 7523 §3 は `jti` を MAY とする）。**同じ `assertion` を使い回していたクライアントは、毎回作り直す必要がある。**
**記録の表は `client_assertion` と同じ**（DDL は変えていない）。

### 署名鍵の入れ替え（ローテーション。D-9）

**RP は `jwkcerts` をキャッシュする。** したがって**順序が要る。**

| | すること | なぜ |
|---|---|---|
| 1 | 新しい鍵を作り、**`jwkcerts` に先に載せる**（まだ署名には使わない） | **RP が新しい `kid` を引けるようにしてから**署名を切り替える |
| 2 | **RP のキャッシュが切れるのを待つ** | キャッシュの寿命は RP 側の都合。待たないと「知らない `kid`」で弾かれる |
| 3 | **設定の `*PfxFilePath` を新しい鍵に向け、再起動** | ここから新しい `kid` で署名が始まる |
| 4 | **旧いトークンの寿命が過ぎたら、旧い `kid` を `jwkcerts` から外す** | `OAuth2AccessTokenExpireTimeSpanFromMinutes` を過ぎれば、旧い鍵で検証する相手はいない |

**1 は `CreateJwkSetJson` が行う**（`CommandLineTools`）。

```
CreateJwkSetJson.exe
```

**このツールは `SigningKeys` の表を回して、`jwkcerts` に載せる鍵を決める**
（表をソース参照しているので、**アプリが署名に使う鍵と食い違わない**）。
**追記しかしない**ので、**1 を繰り返しても旧い鍵は消えない。**
**4（旧い鍵を外す）は `JwkSet.json` を手で編集する**（＝ 消すのは人が決める）。

**`JwkSet.json` は、配備中に直接上書きしない。** 書いている間にサイトが読むと、`IOException` で HTTP 500 になることがある（#325）。別名で書いてから置き換える。

**置き換えの瞬間に重なった要求も、500 にしない**（#407）。アクセス トークンの検証と `/jwkcerts` は、`SigningJwkSet` で読む。
**ファイルが変わっていなければ控えた中身を使い、読めない・壊れている（直接上書きの書きかけ）ときは短く待ってやり直し（3 回まで）、それでもだめなら前に読めた中身で続ける**（OPERATION のログに残す）。**ただし、最後に読めてから 1 分まで**（過ぎたら以前どおり例外。権限の誤りや壊れたままの状態を、黙って通し続けない）。
**ファイル・フォルダが無いときは、前の中身に落とさず、以前どおり例外**（意図して撤去したなら、古い表を出し続けない）。
**以前は、検証が要求のたびにファイルを読んでいて、置き換えの瞬間に重なった要求が 500 になった。**
**直接上書きは、書きかけの中身を読み続けると、前の中身のままになる**ので、置き換える手順は変わらない。

> **広告（Discovery）と公開鍵（`jwkcerts`）が揃っていることは E2E で測っている**（`RT-129.6`）。
> **表に alg を足したのに `CreateJwkSetJson` を回していない**という食い違いは、そこで落ちる。

### パスワードの規則（#567）

**利用者が決めるパスワード（サインアップ・変更・追加・リセット、管理者とテスト利用者の作成）は、次で断る**（両版。OWASP ASVS 5.0.0 6.2）。

| 設定 | 雛形 | 何を断るか |
|---|---|---|
| `RequiredLength` | `8` | 短いパスワード（6.2.1） |
| `RequireNonLetterOrDigit`・`RequireDigit`・`RequireLowercase`・`RequireUppercase` | **`false`**（#567 の前は `true`） | **文字の組み合わせは課さない**（6.2.5。NIST SP 800-63B-4 §3.1.1.2 も禁じる）。組み合わせの規則は、推測しやすい形（`Password1!`）に寄せるだけだったため |
| （設定なし） | — | **よく使われるパスワード**（6.2.4）。同梱の一覧（英国 NCSC の `PwnedPasswordTop100k.txt`。大文字・小文字を区別しない 97,850 件。出典は `CommonLibrary/Password/CommonPasswords.NOTICE.md`）と、**パスワードの全体**を照らす |
| `PasswordDenyListFilePath`（新設） | 空 | **配備が足す一覧**（1 行に 1 つ。UTF-8）。**漏えいしたパスワードの一覧を置く場所**（6.2.12）。空なら同梱の一覧だけ |
| `PasswordContextWords`（新設） | `MultiPurposeAuthSite,OpenTouryo` | **文脈に固有の語**（6.1.2・6.2.11。`,` 区切り）。**利用者名・メアドとその `@` の前は、自動で加わる**。この語を**含む**パスワードを断る。4 文字に満たない語は使わない。**利用者名が一般の語（`john`・`user` など）だと、その語を含むパスフレーズも断る**（利用者には、理由（「利用者名…を含めないでください」）が画面に出る） |

- **長さは 8 文字のまま**（人の判断）。**2FA を求めない配備では、15 文字以上（`RequiredLength` を `15`）を推奨する** — NIST SP 800-63B-4 §3.1.1.2 は、1 要素のパスワードに 15 文字以上を求め（SHALL）、多要素の一部なら 8 文字以上とする。ASVS 5.0.0 6.2.1 も 15 文字以上を強く勧める。MPAS の 2FA は利用者が選ぶ（任意）ので、雛形では 8 文字にした
- **漏えいしたパスワードの照合は、外部の API（Have I Been Pwned など）には送らない**（人の判断。パスワードのハッシュの一部も外へ出さない）。照らすなら、配備が一覧をファイルで置く（6.2.12 は一部）
- **一覧は最初に使うときに 1 回だけ読む。** `PasswordDenyListFilePath` のファイルを置き換えたら、サイトを起動し直す。**読めなければ、ログ（OPERATION）に書き、同梱の一覧だけで続ける**（サインアップなどを 500 にしない）
- **雛形の穴埋めの値（`[...]`）のままの `AdministratorPWD` では、管理者を作らない**（ログに書く）。**`TestUserPWD` が `[...]` のままなら、テスト データを撒かない。** 組み合わせの規則を外したので、雛形の値（`[Please fill in this input item.]`）が長さだけで規則に通るため
- **既存の配備の設定は書き換えない。** 組み合わせの規則を外すなら、4 つを `false` にする。照合（一覧・文脈に固有の語）は、設定によらず効く
- **既存のパスワードは照らさない**（次に変えるときに照らす）。**`AdministratorPWD`・`TestUserPWD` が一覧に在るか、文脈に固有の語を含むと、管理者・テスト利用者を作れない**（管理者は、作れなかった理由をログに書く）

#### 照らすものの置き場所・件数・限界

| | よく使われるパスワード | 配備が足す一覧（漏えいしたパスワード） | 文脈に固有の語 |
|---|---|---|---|
| **置き場所** | **DLL の中**（`CommonPasswords.txt` を CommonLibrary に埋め込む。ファイルの配備は要らない） | **ディスク**（`PasswordDenyListFilePath` のファイル） | 一覧としては置かない。**照らすたびに**、設定と利用者の値から作る |
| **持ち方** | 最初に照らすときに 1 回だけ読み、**メモリ**（`HashSet`）にプロセスが終わるまで持つ | 同じ 1 回で読み、**同じ `HashSet` に足す** | 持たない（照らし終えたら捨てる） |
| **件数** | ファイルは 100,000 行。大文字・小文字を区別せずに重複を除いた **97,850 件**（単体テスト `PasswordDenyListTests` で確かめる） | **既定（雛形の `PasswordDenyListFilePath` が空）では 0 件**（同梱の一覧だけで照らす）。ファイルを置くと、その件数だけ増える（同梱の一覧と重なる分は増えない） | 利用者ごとに **3〜5 件**（雛形の設定 2 語 ＋ 利用者名・メアド・その `@` の前。4 文字に満たない語と重複を除く） |
| **照らし方** | パスワードの**全体と一致**（大文字・小文字を区別しない。NIST SP 800-63B-4 §3.1.1.2） | 同じ | 語を**含む**か（大文字・小文字を区別しない）。サイト名に数字・記号を足した形を防ぐため |

- **文脈に固有の語にしないもの**：利用者名・メアドを `.`・`_` で分けた部分（`yamada.taro` の `yamada`）、メアドのドメイン、氏名などのプロファイルの項目、サイトの URL（要るなら `PasswordContextWords` に足す）
- **照らすのは、パスワードを決めるときだけ**（サインインのたびには照らさない）。**理由は 1 つだけ出す**（一覧を先に、文脈に固有の語を後に照らす。net48 は、組み合わせの規則を `true` にした配備なら、その規則が先）
- **資源（見積もり。測っていない）**：メモリは同梱の一覧で数 MB（サイトのプロセスごと。net48 版と net10.0 版で 1 つずつ）。最初の読み込みは数十ミリ秒、照らす 1 回はハッシュ表の引き 1 回（件数によらず一定）。パスワードを決める要求が必ず払うハッシュの計算（PBKDF2。net10.0 で約 0.15 秒、net48 で約 1 秒）より何桁も小さい。DLL は約 1 MB 大きくなる
- **漏えいしたパスワードの照合（6.2.12）は一部である。**
  - **既定（`PasswordDenyListFilePath` が空）では、照らすのは同梱の一覧だけ。** 同梱の一覧は Pwned Passwords（当時約 5 億件）の上位 10 万件なので、漏えいしたパスワードのうち、上位 10 万件に入らないものは通る
  - **配備が足す一覧も、まるごとメモリに載せる。** 数万〜数百万件までが目安で、Have I Been Pwned の全体（10 億件ほど）は載らない。全体を照らすには、ディスクの上で引く形（並べたハッシュの二分探索・DB）か、外部の API が要る（外部の API は使わないと決めた）
  - **断る理由は、よく使われるパスワードと同じ文言**（漏えいとしての理由は出さない）。一覧のファイルは同梱しておらず、取り方も書いていない。実際の漏えいの一覧を置いて測ったことは無い（単体テストは、一時ファイルを足して照らせることだけを測る）

### パスワードのハッシュ（#575）

**パスワードは、Open棟梁 の `GetPasswordHashV3`（PBKDF2-HMAC-SHA512・210,000 回・ソルト 16 バイト。OpenTouryo#830）でハッシュにして保管する**（OWASP ASVS 5.0.0 11.4.2）。

- **回数は設定で変えない**（人の判断。配備で弱めさせない）。**設定 `StretchCount` は削除した**（以前の形 `$2$` のストレッチの回数。残っていても読まない）
- **ただし `IsDebug` の配備（`IsDebug` が true か、mem のストア）だけ、部品の下限の 1,000 回にする**（人の判断。210,000 回では E2E の通しが約 2.7 倍になった）。2FA の回復コード（#564）も同じ。**デバッグで作った DB は、本番に持ち越さない** — 持ち越しても、パスワードは次のサインインで 210,000 回に置き換わる（今より少ない回数のハッシュは置き換え、多いものは下げない）が、それまでのパスワードと、作り直すまでの回復コードは弱いまま。本番の起動の確かめ（`ProductionCheck`）は `IsDebug` を警告する
- **#575 の前に作ったハッシュ（`$1$`・`$2$` など）も照合し、通ったら今の形に置き換える**（画面のサインイン・パスワードの確認・ROPC）。**パスワードの変更日と SecurityStamp は変えない**ので、ほかのセッションは切れない
- **net48 版は、照合 1 回に CPU を約 1 秒使う**（開発機。net10.0 版は約 0.15 秒）。総当たりの要求は、ロックアウト（`MaxFailedAccessAttemptsBeforeLockout`）とレート制限で抑える

### サインインのセッションの寿命（#568）

**認証 Cookie には、2 つの上限がある。**

| 設定 | 雛形 | 何の上限か |
|---|---|---|
| `AuthCookieExpiresFromHours`（と `AuthCookieSlidingExpiration`） | 336 時間（14 日）・スライドする | **何もしない時間の上限**（使うたびに延びる） |
| **`AuthCookieAbsoluteExpiresFromHours`**（#568） | **720 時間（30 日）** | **絶対の上限**（サインインしてから数える。使い続けても、管理画面でサインインし直しても延びない） |

- **以前は絶対の上限が無く、使い続ける限り、いつまでもサインインしたままだった**（OWASP ASVS 5.0.0 7.3.2）
- **理由**：MPAS の既定のサインインはパスワード（と任意の 2FA）で、**NIST SP 800-63B-4 の AAL1 は、再認証の全体の上限を 30 日以下とし、何もしない時間の上限を求めない**（AAL2 は 24 時間以下と 1 時間以下）。**AAL2 以上を求める配備は、2 つとも短くする**
- **サインインした時刻は、認証のチケットの中に入れる**（`SessionLifetime`。別の Cookie には置かない）。**時刻を持たない、#568 の前に出したチケットは、チケットを出した時刻（スライドで新しくなる）から数える**
- **無い・読めない・0 以下・10 年を超える値は 720 時間にする**（絶対の上限を外す設定は作らない）。**小数を書ける**（E2E の `-ShortLifetimes` は 0.01 時間）。**既存の配備の設定ファイルにキーが無くても 720 時間で効く**
- **上限を過ぎたら、サインインの画面へ送る**（OPERATION のログに 1 行）。**発行済みのトークン（access_token・refresh_token）は、それぞれの期限のまま**（セッションとは別）
- **管理者は、利用者の詳細の画面（`/UsersAdmin/Details`）から、その利用者のすべてのセッションを終えられる**（SecurityStamp を変える。#568。OWASP ASVS 5.0.0 7.4.5）。確かめ（`SecurityStampValidateIntervalFromSeconds`。雛形 10 秒）の間隔のうちに終わる

### サインインしたセッションの記録 — `UserSessions`（#579）— DDL が増える

**サインインのたびに、サーバの側に記録を作り、要求のたびに記録が在るかを確かめる**（`UserSessionProvider`）。**記録の識別子は、認証のチケットの中に置く。**

| 断るチケット | 理由 |
|---|---|
| **記録の識別子を持たない**（#579 の前の版が出したもの） | **版を上げると、すべての利用者が一度サインインし直す**（人の判断。#579） |
| **記録が無い**（サインアウト・一覧で終えた・掃除した） | 終えたセッション |
| **記録と利用者か SecurityStamp が合わない** | SecurityStamp を変えた（パスワードの変更・ほかのすべてを終える）セッション |
| **記録を読めない**（DB の障害） | **記録の無いセッションを通さない**（DB に繋がらない間は、誰も使えない） |

- **サインアウトは、その端末のセッションだけを終える**（記録を消す。人の判断。#579）。**#559 から #579 までは、サインアウトで SecurityStamp を変え、同じ利用者のすべての端末のセッションを終えていた**
- **そのため、サインアウトの前に RP へ出した refresh_token は、サインアウトの後も使える**（人の判断。refresh_token はブラウザのセッションと切り離す。**#559 から #579 までは、サインアウトで失効していた**）。**失効させるのは `/revoke`（RFC 7009）と、SecurityStamp を変える操作**（パスワードの変更・下の「ほかのすべてを終える」・管理者の「すべてを終える」）。RP へのサインアウトの伝達は、Back-Channel・Front-Channel Logout（下の節）
- **利用者は `/Manage/Sessions` で、サインインしているセッション**（サインインした時刻・最後に使った時刻・ブラウザ・IP アドレス）**を見て、1 つを終える・ほかのすべてを終える**（OWASP ASVS 5.0.0 7.5.2）。**終える前に今のパスワードを確かめる**（7.5.2 は、終える前に少なくとも 1 つの要素で認証し直すことを求める）。**ほかのすべてを終えるのは SecurityStamp を変えるので、refresh_token も失効する。** **STS 専用モードでも開く**（パスワードは外のストアで確かめる）
- **管理者は、利用者の詳細の画面で、その利用者のセッションを 1 つずつ終えられる**（7.4.5。すべてを終えるのは上の `EndSessions`）
- **最後に使った時刻は 1 分ごとに書き直す。** **IP アドレスは接続の送信元**（前段のプロキシの後ろでは、`ForwardedHeaders` などで送信元を直さない限り、プロキシのアドレスになる）
- **サインアウトせずにサインインし直すと**（別の利用者でも）、**そのブラウザの前の記録を消す**（Cookie は上書きされる）
- **サインインから `AuthCookieAbsoluteExpiresFromHours` ＋ 1 日を過ぎた記録は、書き込みのついでに 10 分に 1 回消す**

| 設定 | 雛形 | 意味 |
|---|---|---|
| **`MaxConcurrentSessionsPerUser`**（#579） | **0（上限なし）** | **1 人の利用者が同時に持てるセッションの数**（OWASP ASVS 5.0.0 7.1.2）。**超えたサインインでは、最後に使った時刻が最も古いセッションを終える**（新しいサインインは断らない。断ると、乗っ取った側が上限まで埋めて、正規の利用者を締め出せる）。**数えるのは、いまの SecurityStamp の記録だけ。** 無い・読めない・0 以下は上限なし。**同時のサインインでは、互いを数えずに通るので、一時的に上限を超えうる**（上限は、できる限りで守る。次のサインインで数え直す） |

**既に配備された DB には、表を足すこと**（`Create_UserStore.sql` には入っている）。**足さないと、誰もサインインできない**（記録を作れず、次の要求で断られる）。

```sql
-- SQL Server
CREATE TABLE [UserSessions](
    [Id] [nvarchar](38) NOT NULL,
    [UserId] [nvarchar](38) NOT NULL,
    [StampHash] [nvarchar](64) NOT NULL,
    [CreatedDate] [datetime] NOT NULL,
    [LastUsedDate] [datetime] NOT NULL,
    [UserAgent] [nvarchar](256) NULL,
    [IpAddress] [nvarchar](45) NULL,
    CONSTRAINT [PK.UserSessions] PRIMARY KEY NONCLUSTERED ([Id] ASC)
)
CREATE NONCLUSTERED INDEX [IX_UserSessions.UserId] ON [UserSessions] ([UserId] ASC)
ALTER TABLE [UserSessions] WITH CHECK ADD CONSTRAINT [FK.UserSessions.Users_UserId] FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
```

**Oracle / PostgreSQL も同じ形**（`Create_UserStore.sql` の 3 方言を参照。**Oracle は `NVARCHAR2` と `DATE`、PostgreSQL は `varchar` と `timestamp`、索引の名前は PostgreSQL だけ `IX_UserSessions_UserId`**）。**`UserAgent`・`IpAddress` は 3 方言とも NULL を許す**（Oracle は空の文字列を NULL として持つ）。

> **`mem` では表は要らない**（プロセス内の辞書に持つ）。**インスタンスを増やすなら、DB のストアにする**（`mem` の記録はインスタンスごとなので、別のインスタンスへ振られた要求は断られる）。
> **セッションの記録は、GDPR の個人データの書き出し（`/Manage/ManageGDPRData`）には入れていない**（削除では、外部キーと `mem` の削除で消える）。

### 認証の経路と強さ（#569）

**サインインの経路と、経路ごとの要素・備えは、次のとおり**（OWASP ASVS 5.0.0 6.1.3・6.3.4。**この表に無い経路は持たない**）。

| 経路 | 要素 | 2FA | 版 | 備え |
|---|---|---|---|---|
| パスワード（`/Account/Login`） | パスワード | 利用者が有効にしたら求める（下の手段） | 両版 | 利用者ごとのロックアウト、送信元ごとの上限（`RateLimitSignInPerIpPermits`）、パスワードの規則（#567） |
| 2FA の手段：Email・SMS のコード | 受け取り先を持つこと | — | 両版 | 失敗はロックアウトに数える。**寿命と再利用は下の「OTP の寿命と 1 回だけ」** |
| 2FA の手段：認証アプリ（TOTP） | 鍵を持つこと | — | net10.0 | 同上。**回復コード**（10 個。使い切り。ハッシュで保管。#564）で代えられる |
| 2FA の手段：プッシュの承認 | 登録した端末 | — | 両版 | 承認は 5 分で切れ、1 回取り出すと消え、出したサインインの試みにだけ渡す（#560） |
| パスキー（WebAuthn） | 認証器 ＋ 利用者の確認（PIN・生体） | **それ自体を多要素として扱う**（2FA を通らない） | net10.0 | 利用者の確認は required（#561）。**ロックアウトの間も通す**（下の「総当たりへの備え」） |
| ID 連携・外部ログイン | 上流の認証 | **2FA を有効にした利用者には求める**（#562） | 両版 | 再認証を上流へ伝える（#563） |
| ROPC（`grant_type=password`） | パスワード | **行えないので、2FA を有効にした利用者と、2FA を求める利用者（`RequireTwoFactorFor`）を断る**（`invalid_grant`。#569）。**メアドが未確認の利用者も断る**（画面のサインインとそろえる。#642） | 両版 | **雛形の既定で無効**（`EnableResourceOwnerPasswordCredentialsGrantType`）。ロックアウトは画面と同じ数え |

- **認可エンドポイント・SAML2 の IdP の口は、サインインのセッションに乗る**（上の経路のどれかでサインインした利用者に応じる）
- **#569 の前は、ROPC が 2FA を有効にした利用者にも、パスワードだけでトークンを出していた。** ROPC を有効にしている配備では、2FA を有効にした利用者は ROPC で入れなくなる
- **#642 の前は、ROPC がメアドの未確認の利用者にもトークンを出していた**（画面のサインインは入れず、確認のメールを送り直す）。ROPC を有効にしている配備では、メアドの未確認の利用者は ROPC で入れなくなる。**サインアップの途中の利用者のほか、ID 連携・外部ログインで、上流が検証済みと言わなかったメアドで作った利用者（`EmailConfirmedForNewUser`）も当たる**（メアドを確認すれば入れる）
- **上流の登録の `email_domains`（単数キーは `IdFederationEmailDomains`）に入るドメインのメアドの利用者は、そのドメインを書いた上流からの ID 連携でだけサインインする**（#639）。**パスワード・パスキー・ROPC・外部ログイン（ソーシャル）と、ほかの上流からの ID 連携は断る**（上流の側の認証（2FA・無効化）を、下流の経路で越えさせない）。管理者も例外にしない

#### 2FA を求める — `RequireTwoFactorFor`（#569）

| 値 | 求める利用者 |
|---|---|
| `none`（雛形） | 誰にも求めない（2FA は利用者が選ぶ） |
| `admin` | ロールが `SystemAdmin`・`Admin` の利用者 |
| `all` | すべての利用者 |

- **求められた利用者が 2FA を有効にしていなければ、2FA を有効にするまで、管理画面の 2FA の設定（`/Manage/Index`。「2 要素認証を有効にしてください」を出す）へ送る**（OWASP ASVS 5.0.0 6.3.3）。サインインの経路（パスワード・ID 連携・外部ログイン）は問わない
- **送らない画面**：2FA の設定と、それに要る画面（電話番号・認証アプリ・回復コード・パスキーの登録）、サインイン・サインアウト、エラーの画面。**認可エンドポイント・SAML2 の IdP の口も送る**（パスワードだけのセッションで、RP へ認可を出さない）。**API の口（トークン・Discovery・JWKS など）には掛けない**
- **パスキーでサインインしたセッションは通す**（net10.0。上の表）
- **まだ 2FA を有効にしていない利用者は、パスワードを知る者が先に自分の要素（認証アプリ・パスキー）を登録しうる**（求めてから利用者が登録するまでの間。パスワードを入れ直させても防げない）。**パスワードが漏れた疑いのある利用者は、パスワードをリセットしてから求めるか、運用で登録を先に済ませる**
- **綴りの誤りは `all` として扱う**（弱い側に倒さない）。**2FA を有効にする画面が使えない配備**（`EnableEditingOfUserAttribute` か `CanEdit2FA` が `false`）**では効かない**（誰も先へ進めなくなるため）
- **E2E の通しでは `none` にする**（`test.ps1`。管理者も求められると、ほかのケースが回らない）。`all` は単独で回す（`Tests/README.md`）

### 総当たりへの備え（#569）

**総当たり・クレデンシャル スタッフィング・ロックアウトの悪用への備えは、次のとおり**（OWASP ASVS 5.0.0 6.1.1・6.3.1）。

| 備え | 設定 | 雛形 | 何を止めるか |
|---|---|---|---|
| 利用者ごとのロックアウト | `MaxFailedAccessAttemptsBeforeLockout`・`DefaultAccountLockoutTimeSpanFromSeconds`・`UserLockoutEnabledByDefault` | 配備の値 | 1 人の利用者のパスワード・2FA のコードを当てる（画面と ROPC の失敗を合わせて数える。同時の要求も数える） |
| **サインインの画面の、送信元ごとの上限**（#569） | **`RateLimitSignInPerIpPermits`**（窓は `RateLimitWindowSeconds`） | **30**（0 か未設定なら制限しない） | **多くの利用者に少しずつ試す**（パスワード スプレー）。**1 つの送信元が締め出せる利用者の数** |
| 口ごとのレート制限 | `RateLimitPerClientPermits`・`RateLimitPerIpPermits` | 120・600 | トークンなどの口への要求（下の「口ごとのレート制限」） |
| 認証の失敗の数え | `AuthFailureMaxAttempts` ほか | 配備の値 | クライアント認証・`user_code` の当て推量（下の「認証の失敗を数える」） |

- **サインインの画面の上限は、`/Account/Login` の POST（既定のルートで同じアクションに届く `/Account/Login/x` と、大文字・小文字の違い・続けた `/` も）を、成否を問わずに送信元ごとに数え、超えたら 429 と `Retry-After` を返す**（画面を開く GET は数えない）。**口ごとのレート制限とは別に数え、口ごとの制限がオフでも効く。** **前段にプロキシを置く配備では、送信元のアドレスの扱い（口ごとのレート制限と同じ）を確かめる**
- **ロックアウトの悪用**（利用者名を知る者が、わざと間違えてほかの利用者を締め出す）**には、送信元ごとの上限で、1 つの送信元が締め出せる数を抑え、パスキー（net10.0）はロックアウトの間も通す**（人の判断。パスキーは利用者の確認が必須の、当てられない要素で、ロックアウトは失敗の数えだけで掛かる）。**パスワードと 2FA のコードは、ロックアウトの間は正しくても通さない**。**ロックアウトが失敗の数えだけで掛かることが前提**で、管理者がロックアウトを手で掛ける操作を足すなら、パスキーを通すかを見直す
- **数えは、サイトのプロセスのメモリに持つ**（`RateLimitProvider`。口ごとのレート制限と同じ仕組みで、データストアには書かない。利用者ごとのロックアウトはデータストアの利用者の行に持つ）。そのため：
  - **サイトを起動し直すと、数えは 0 に戻る**（窓の途中でも、上限まで改めて送れる）
  - **複数のインスタンス（サーバ・コンテナ・Web ガーデン）に分けた配備では、インスタンスごとに数える。** 前段が要求を振り分けると、1 つの送信元が送れる数は、おおむね「上限 × インスタンスの数」まで緩くなる。厳しく抑えるなら、`RateLimitSignInPerIpPermits` をインスタンスの数で割った値にするか、前段（WAF・ロード バランサ）で送信元ごとに制限する
  - **固定窓なので、窓の境目では、瞬間的に上限の 2 倍まで通りうる**（「口ごとのレート制限」の限界と同じ）
- **E2E の通しでは、サインインの画面の上限を 0 にする**（`test.ps1`。全ケースが同じ送信元のため）

### OTP の寿命と 1 回だけ（#569・#585）

**2FA のコードは、1 回だけ使わせる**（OWASP ASVS 5.0.0 6.5.1。#585）。**#569 までは部品（ASP.NET Identity）の既定のままで、確かめに通ったコードを、寿命の間は何度でも受けていた。**

| 手段 | 寿命 | 使ったコードの再利用 |
|---|---|---|
| Email・SMS のコード | **3 分の刻みの前後 2 刻み**を受ける（**最長でおよそ 9 分**。部品の既定。net10.0 は部品のソースで確かめた。net48 は ASP.NET Identity 2 の同じ形の部品） | **断る**（#585。両版。`RT-569.6`）。**同じ刻みのうちに送り直すと、同じコードになる**ので、**使った後は、次の刻みまで（最長 3 分）、そのコードではサインインできない** |
| 認証アプリ（TOTP。net10.0） | **30 秒の刻みの前後 1 刻み**を受ける（**最長でおよそ 90 秒**。#585 で部品の既定の前後 2 刻み（最長でおよそ 150 秒）から狭めた。`NarrowAuthenticatorTokenProvider`。`RT-585.1`） | **断る**（#585。`RT-569.7`） |
| プッシュの承認 | **5 分**（`TwoFactorPushProvider`） | 1 回取り出すと消える。**承認したコードでのサインインも、使ったコードとして記録する** |
| 回復コード | 使うまで | 1 回だけ（`RT-316.3`） |

- **使ったコードは、利用者・手段・コードの組で記録する**（`TwoFactorCodeLedger`。記録の表は下の `UsedOnce`）。**使ったことのあるコードは、誤ったコードと同じに断る**（サインインの失敗として数える）
- **コードは数に直してから記録する**（部品は、先頭の 0・符号・空白・`-` を除いて数として比べる。文字のままでは、使ったコードが別のコードとして通る）
- **認証アプリを有効にするときに確かめたコードも、使ったものとして記録する**（有効にした直後に、同じコードではサインインできない。次の刻みのコードを使う）
- **ASVS 5.0.0 6.5.5 は、TOTP の寿命を 30 秒まで、帯域外のコードを 10 分までとする。** **認証アプリのコードは前後 1 刻みを受ける**（後ろへ 1 刻みは、送る間の遅れのため（RFC 6238 §5.2 の推奨）。前へ 1 刻みは、端末の時計のずれのため（§5.2 の外の判断）。人の判断。#585）ので、**最長でおよそ 90 秒通り、30 秒を字のとおりには満たさない**（1 回だけなので、横取りしたコードを使えるのは、利用者より先に使ったときだけ）
- **電話番号の変更のコードは、変更すると SecurityStamp が変わり、通らなくなる**（記録しない）

### 要素を失ったとき（#569）

**要素を失った利用者が、どう入り直すか**（OWASP ASVS 5.0.0 6.4.4）。

| 失ったもの | 入り直し方 | 版 |
|---|---|---|
| パスワード | **パスワードのリセット**（登録したメアドに届くリンク）。**2FA を有効にしていれば、リセットの後のサインインでも 2FA を求める** | 両版 |
| 認証アプリ | **回復コード**（登録のときに出す 10 個。管理画面で出し直せる。出し直すと前のものは使えない） | net10.0 |
| 2FA の手段の 1 つ（端末・電話） | **残った手段**（Email・SMS・認証アプリ・プッシュのうち、使えるもの）を選ぶ | 両版 |
| パスキー | **パスワード（と 2FA）でサインインし、管理画面で消して登録し直す** | net10.0 |
| すべての 2FA の手段 | **MPAS には手順が無い**（管理者が利用者の 2FA を無効にする画面も無い）。**配備が、登録と同じ水準で身元を確かめる手順を決め、DB で直す** | 両版 |

- **6.4.4 は一部である**（最後の行）。管理者の画面で 2FA を外す口を足すなら、その口が弱い入り直しの経路にならないよう、身元の確かめ方を一緒に決める

### 利用者名とメアド（#151 の段階 3）

**利用者名とメアドは、別の項目である。** **サインインはどちらでも通る。**

| | |
|---|---|
| サインインの入力 | **1 つの欄**（「利用者名またはメアド」）。**`@` を含めばメアド**として引く |
| 利用者名 | **`@` を使えない**（含めると、入力がどちらなのか決まらなくなる） |
| メアド | **常に在って一意**（`FindByEmailAsync` が成り立つ必要がある） |

> **`RequireUniqueEmail` の設定は削除した。**
> 以前は「利用者名＝メアド」か「メアドを持たない」の二択だった。
> **両方でサインインできるようにしたので、二択が成り立たない**
> （メアドを外すと、サインインもパスワード再設定もできなくなる）。
>
> **既存の配備は、そのまま動く。** **既存の利用者名は書き換えていない**ので、
> **メアド形式の利用者名が残る。** その利用者は**メアドとして引かれる**が、
> **値が同じなので同じ利用者に当たる。**
> **`@` の禁止は、新しく作る・変えるときだけ掛かる。**

**画面を 2 つ削除した**（#151 の段階 3 で引退させ、**段階 5 で消した**）。

| 消した画面 | なぜ在ったか |
|---|---|
| `Manage/AddEmail` | **メアドを持たない利用者**に、後から足すためのもの |
| `Manage/RemoveEmail` | 同様に、外すためのもの |

**メアドは常に在って一意**（サインインの識別子）になったので、どちらも成り立たない
（外すと、サインインもパスワード再設定もできなくなる）。
**アクションもビューも無いので、叩くと 404 になる。**

**メアドの変更は `Manage/ChangeEmail`**（門番は `CanEditEmail`）、
**利用者名の変更は `Manage/ChangeUserName`**（門番は `AllowEditingUserName`）。

**利用者名の変更で今のパスワードを確かめるかは、`RequirePasswordInEditingUserNameAndEmail` で決める**（メアドの変更は、設定によらず常に確かめる。#294）。
**雛形（`_appsettings.json`・`_app.config`）の既定は `true`**（#568。OWASP ASVS 5.0.0 7.5.1 は、認証に関わる属性を替える前に再認証を求める。利用者名はサインインの識別子である）。
**以前の雛形は `false` だった。** 既存の配備の設定ファイルは書き換えないので、確かめるなら `true` にする。
**2FA の有効化・無効化、パスキーの登録・削除、電話番号の変更、回復コードの作り直しは、設定によらず今のパスワードを確かめる**（#294・#568）。

#### ID 連携・外部ログインで作られる利用者名（#151 の段階 4）

**上流が返す `sub` は、利用者名ではない**（既定が `public` ＝ 利用者 ID）。
**そこで、下流が新規に作るときの名前は、この順で決める。**

| 順 | 使う値 | いつ |
|---|---|---|
| 1 | **`preferred_username`** | 上流が返していて、利用者名として使えるとき |
| 2 | **メアドの `@` より前** | 返っていないとき |

> **`sub` は見ない。** 段階 4 より前の上流（`subject_types=uname`）では `sub` が利用者名だったが、
> **下位互換は維持しない**と決めてある。
>
> **結び付ける鍵はメアド**なので、**名前がどちらになっても、同じ利用者に結び付く。**
> ここで決まるのは**新規に作るときの名前だけ**である。
>
> **上流（相手の OP）に `preferred_username` を出してもらうには、上流側の設定が要る**
> （`UserClaimsMapping`）。**汎用認証サイト同士なら、上流にこれを入れる。**
> **ID 連携の要求スコープには `profile` が入っている**ので、対応付けがあれば返る。

| `client_name` | 用途 |
|---|---|
| `TestClient` | 自己テスト用（`redirect_uri` は `test_self_code` / `test_self_token`） |
| `FAPI1_Client` | FAPI1（`client_mode` = `fapi1`。旧 `TestClient1`）。**`token_endpoint_auth_method` を明示していない**（E2E が `client_secret` で使う。#341）。**明示していないので、トークンは取れない**（fapi1 は `client_secret` も PKCE だけの引き換えも断る。#500） |
| `FAPI1_PrivateKeyJwt_Client` | **FAPI1 の自己テストが使う**（`client_mode` = `fapi1`、**`token_endpoint_auth_method` = `private_key_jwt`**。#341） |
| `FAPI2_Client` | FAPI2（`client_mode` = `fapi2`。Request Object を使う。旧 `TestClient2`）。**`token_endpoint_auth_method` = `private_key_jwt`**（自己テストの FAPI2 のボタンが使う） |
| `FAPI2_MTLS_Client` | **自己テストの MTLS のボタンが使う**（`client_mode` = `fapi2`、**`token_endpoint_auth_method` = `tls_client_auth`**。秘密を持たない。#345）。**Subject は `SpRp_ClientCertPfxFilePath` の証明書に合わせる**（`CN=MPAS Test Client`）。**サイトがクライアント証明書を求めていないと使えない**（VS から起動した IIS Express は既定で求めない。E2E の `-Launch` の net10.0 版で測る） |
| `Device_Client` | Device Authorization Grant（`client_mode` = `device`）。**`client_secret` を持たない**（パブリック クライアント。旧 `TestClient3`）。**`refresh_token` を受け取り、`client_id` だけで更新できる**（#634。以前は device の登録に refresh_token を出さなかった） |
| `FAPI_CIBA_Client` | CIBA（`client_mode` = `fapi_ciba`。旧 `TestClient4`）。**`token_endpoint_auth_method` = `private_key_jwt`**（EC の鍵。ES256。fapi_ciba は MTLS か `private_key_jwt` に限る。#501）。自己テストの CIBA のボタンが使う |
| `RequirePKCE_Client` | **クライアント単位で PKCE を必須**（`require_pkce`。#221。旧 `TestClient6`） |
| `MVC_Sample` ほか | 絶対 URL の `redirect_uri` を持つサンプル |

> **自己テスト画面は、`TestClient` を名前で、ほかを登録の種別で選んでいる**（`HomeController`）。
> **`FAPI1_Client`〜`FAPI_CIBA_Client` は `client_mode` の合う最初の 1 件、`RequirePKCE_Client` は normal で `require_pkce` = `true` の最初の 1 件**である。
> **FAPI1・FAPI2 だけは、`token_endpoint_auth_method` = `private_key_jwt` の登録を優先する**（#341）。
> **MTLS のボタンは、fapi2 で `tls_client_auth` を明示した登録だけを選ぶ**（無ければ始めずに理由を出す。#345）。
> **FAPI2 のボタンのトークン要求・PAR と、結果の画面の更新・取り消し・照会は、登録の `token_endpoint_auth_method` で送る**（明示していない登録は、FAPI2 の引き換え・PAR は `private_key_jwt`、結果の画面のボタンは `client_secret_basic`。#345）。
> **自己テストは `private_key_jwt` で認可コードを引き換える**が、**方法を明示していない登録では通らない**（#307 の段階 3。登録が空なら `client_secret` だけ）。
> 一方、**fapi1 の登録は `client_secret` では認可コードを引き換えられない**（`ClientModePolicy`）。
> **つまり方法を明示していない fapi1 の登録は、自己テストの送り方では、どの方法でも引き換えられない**ので、**写して使うなら `private_key_jwt` を明示すること。**
> **明示した登録が無ければ、従来どおり最初の 1 件**を選ぶ（配備済みの構成ファイルでも、画面は動く）。
> **名前を変えても選べるが、その種別の登録を消すと、画面のその選択肢が動かない。**
> 旧 `TestClient5`（登録の `scope` で制限した例。#198）は E2E だけが使うので、E2E の種データ（`TestClient_36`）に移した。

> **E2E だけが使うクライアントは、ここには無い**（#264）。
> **テスト利用者の登録（`saml2OAuth2Data`）として種データが作る**
> （`CommonLibrary/Util/Test/TestClients.cs`。`IsDebug` ＋ `TestUserPWD` のときだけ）。
> **一覧を環境変数で差し替えると、環境ブロックの 32,767 文字に当たる**ため
> （`14_TESTING.md` 1 節）。

### `scope` — 要求してよいスコープ（任意）

**クライアントごとに、発行してよいスコープを制限する。** RFC 7591 §2 の client metadata と同じく、
スペース区切りで並べる。

```json
"scope": "openid profile email"
```

発行するスコープは、次の 3 つをすべて満たすものになる。

1. クライアントが要求した
2. Discovery の `scopes_supported` にある（認可サーバが扱う）
3. 登録の `scope` にある

| 登録 | 扱い |
|---|---|
| **項目が無い** | 3 は見ない（`scopes_supported` の範囲だけ）。**既存の登録はこのまま動く** |
| 空文字列 | どのスコープも許さない |

要求を拒否（`invalid_scope`）するのではなく、許されないスコープを外して発行する。
外したときは、トークン応答の `scope` に実際に発行したものを返す（RFC 6749 §5.1）。

**次の 2 つだけは、倒し方が逆である** — **項目が無ければ出さない。** **登録に明記したクライアントにだけ出す。**

| scope | 働き | 逆にする理由 |
|---|---|---|
| `client_registration` | クライアント登録の管理 API を叩ける（#307 の段階 1） | **登録を作れる強い権限**なので、既定で持たせない |
| `auth` | **同意画面を出さずに code を返す**（認証だけ。発行は `auth` と `openid` に絞る）（#294） | **同意を求めるかを、クライアントに決めさせない**（決めるのは登録を管理する人。Keycloak の「Consent Required」と同じ考え方） |

> **どちらも、動的登録では付けられない**（`invalid_client_metadata`）。
> **配るのは、構成ファイルか管理画面（`/Manage/AddSaml2OAuth2Data`）からだけ。**

> **`auth` は、以前は要求に付けるだけで効いた**（#294 で改めた）。
> **`auth` で同意画面を飛ばしていたクライアントは、登録の `scope` に `auth` を足すこと。**
> 足さなければ、**初回に同意画面が出る**（同意すれば、次からは同意の記録で飛ばす。#272）。
> **`prompt=none` だけで動くクライアントは、初回が `consent_required` になる。**

> `CreateClientsIdentity` はこの項目を出力しない。必要なクライアントにだけ、手で足す。

### `post_logout_redirect_uri` — ログアウト後の戻り先（任意。#232）

**RP からのログアウト（`/end_session`）の後に、RP へ戻してよい URL。**
OpenID Connect RP-Initiated Logout 1.0 §3.1 の `post_logout_redirect_uris` に当たる。
**n 件を空白で区切って書ける**（`redirect_uri_*` と同じ形。#306。**以前は 1 本だった**ので、#426 で揃えた）。

```json
"post_logout_redirect_uri": "https://rp.example.com/logged_out https://localhost:5001/logged_out"
```

| 登録 | 扱い |
|---|---|
| **項目が無い** | **ログアウトはできるが、RP へは戻さない**（自サイトの画面に戻る） |
| 有る | **どれかと完全一致**したときだけ戻す（**大文字小文字も区別する**。§3 は exactly match）。**記号（`test_self_logout`）は要素ごとに解決される** |

**既存のデータベースには列幅の変更が要る**（#426。**1 本だけの登録は、広げなくても従来どおり入る**（512 文字まで））。
**`Create_UserStore.sql` を流し直す**か、**`ALTER` で広げる。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ALTER COLUMN [PostLogoutRedirectUri] [nvarchar](2000) NULL

-- Oracle
ALTER TABLE "Saml2OAuth2Data" MODIFY ("PostLogoutRedirectUri" NVARCHAR2(2000));

-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ALTER COLUMN PostLogoutRedirectUri TYPE varchar(2000);
```

**口（エンドポイント）の URL は、設定キー `OAuth2EndSessionEndpoint`**（既定 `/end_session`）。
**既に配備された設定ファイルに無くても動く**（無ければ既定値を使う）。Discovery の
`end_session_endpoint` にも、この値が出る。

**`id_token_hint` が無い要求では、登録が有っても戻さない**（§3 の MUST）。
戻り先の正しさを確かめる手段が無いため。

> `CreateClientsIdentity` はこの項目を出力しない。必要なクライアントにだけ、手で足す。
> 画面（`/Manage/AddSaml2OAuth2Data`）から登録したクライアントでも設定できる。


### DPoP — 鍵の持ち主にトークンを縛る（#311 の段階 1）

**漏えいした `access_token` を、持っているだけでは使えないようにする**仕組みである（RFC 9449）。

| | 縛り方 | 配れる相手 |
|---|---|---|
| **mTLS**（RFC 8705。従来から在る） | **クライアント証明書**（`cnf.x5t#S256`） | **証明書を配れる相手だけ** |
| **DPoP**（#311） | **要求ごとの「鍵を持っている証明」**（`cnf.jkt`） | **SPA / ネイティブ**（**パブリック クライアント**）**にも使える** |

**両方を同時に使ってもよい。** **その場合は `cnf` に両方入る。**

#### 段階 1 でできること

| | |
|---|---|
| **`/token` で証明を受ける** | **`DPoP` ヘッダ**（本文のパラメタではない）。**7 つのグラント全部**で受ける |
| **`cnf.jkt` を書く** | **証明の公開鍵の指紋**（RFC 7638）。**`access_token` に入る** |
| **`token_type` を変える** | **`DPoP`**（証明が通ったときだけ。**それ以外は `bearer`**） |
| **広告する** | **`dpop_signing_alg_values_supported`**（**署名に使える `alg`**。`SigningKeys` の表） |

**段階 1 で入らなかったもの**（**どれも、その後の段階で入った**）。

| | 段階 |
|---|---|
| ~~**保護されたリソースで照合する**（`Authorization: DPoP …` ＋ `ath`）~~ | **段階 2 で入った**（下の節） |
| ~~**`jti` の使い回しを拒む**（記録と掃除が要る）~~ | **段階 3 で入った**（下の節） |
| ~~**`DPoP-Nonce`・認可要求の `dpop_jkt`・`refresh_token` の縛り**~~ | **段階 4 で入った**（下の節） |

> **段階 1 では、縛った印が付くだけ**である。
> **印を見て拒むのは保護されたリソース側**であり、**それは段階 2 で入れた。**

#### 証明の何を見るか（RFC 9449 §4.3）

| 見るもの | 断る理由 |
|---|---|
| **JWS の形**（3 つの部分） | 壊れた値を受けない |
| **`typ` が `dpop+jwt`** | **別の用途の JWT を証明として受けない** |
| **`alg` が扱える非対称のもの** | **`none` は入っていない**（`SigningKeys` の表） |
| **`jwk` が在り、公開鍵だけであること** | **秘密鍵が混ざった証明を、そのまま検証して通さない** |
| **`alg` と鍵の種類が合っていること** | **P-256 の鍵で `ES512` を名乗らせない**（#129 の段階 3 と同じ判定） |
| **署名が、その `jwk` で検証できること** | **鍵を持っていることの証明**である |
| **`jti` が在ること** | **使い回しの検出は段階 3**。**段階 1 は「在ること」だけ** |
| **`htm` / `htu` が要求と合っていること** | **別の口・別のメソッドへの証明を使い回させない** |
| **`iat` が窓の中であること** | **古い証明を使い回させない** |

**`htu` は設定から作る**（`OAuth2AuthorizationServerEndpointsRootURI` ＋ `OAuth2TokenEndpoint`）。
**要求の `Host` ヘッダは信じない** — **信じると、照合が「相手の言うとおり」になって意味を失う。**

| 窓 | 既定 | なぜ |
|---|---|---|
| **過去** | **5 分** | **狭すぎると時計のズレで落ちる** |
| **未来** | **1 分** | **時計のズレの分だけ**（**作り置きを許さない**） |

> **設定キーは増やしていない**（#310 の掃除の間隔と同じ扱い）。
> **使い回しを止めるのは、`jti` の記録（段階 3）と `DPoP-Nonce`（段階 4）である。**

#### 断り方

**証明が在って通らなければ、`invalid_dpop_proof` で断る**（RFC 9449 §5。**HTTP 400**）。

| | |
|---|---|
| **黙って `bearer` に落とさない** | **落とすと、縛ったつもりのクライアントが縛られない** |
| **断るのはグラントの入口** | **`code` や `refresh_token` を消費する前**である（**断られた後、同じ資格情報で作り直せる**） |
| **ログに残すのは理由だけ** | **証明も `jkt` も出さない**（**鍵の指紋は、そのクライアントを辿れる値**である） |


#### 保護されたリソースでの照合（#311 の段階 2）

**段階 1 では、縛った印（`cnf.jkt`）が付くだけ**だった。**段階 2 で、その印を見て拒む。**

| | |
|---|---|
| **受け付けるスキーム** | **`Authorization: DPoP <token>`**（RFC 9449 §7.1）。**`Bearer` も従来どおり読む** |
| **足して見るもの** | **`ath`**（**提示されたトークンの指紋**）と、**証明の鍵が `cnf.jkt` と同じであること** |
| **縛っていないトークン** | **これまでどおり通る**（**`Bearer` でも `DPoP` スキームでも**） |
| **縛ったトークンを `Bearer` で出した要求** | **断る**（**縛りを「使う側の出し方」で外せてはいけない**） |

**照合を入れた口**（**トークンを受け取る口は、すべて同じ判定を通る**）。

| 口 | |
|---|---|
| **`/userinfo`** | **本来の「保護されたリソース」** |
| **動的クライアント登録**（`/register`） | **専用 scope のトークンで叩く**（#307 の段階 5-b） |
| **CIBA の結果 / デバイス トークンの登録 / 2FA の結果** | **端末やブラウザが叩く小さな口**。**同じ判定を通す** |

> **`registration_access_token`（RFC 7592）は対象外である** —
> **あちらは JWT ではなく、登録の行に突き合わせる資格情報**であり、**DPoP の話に乗らない。**

##### `htu` は「要求のパスから設定の URL を引く」

**要求から使うのはパスだけ**である（`CmnDPoP.EndpointUriOf`）。**`Host` ヘッダは見ない。**

| | |
|---|---|
| **なぜ** | **`Host` を信じると、`htu` の照合が「相手の言うとおり」になって意味を失う** |
| **どう引くか** | **設定キーで持っている口のパス**（`OAuth2UserInfoEndpoint` など）**と末尾で突き合わせ、URL は設定のルートから作る** |
| **仮想ディレクトリ** | **末尾の一致で見る**ので、`/MultiPurposeAuthSite/userinfo` でも引ける |
| **当てが無い口** | **空を返す** ＝ **照合は通らない**（**知らない口では縛りを緩めない**） |

**`htm` は、実際の HTTP メソッド**である（**要求のメソッドそのもの**なので、偽れば偽ったメソッドで処理される）。

##### 段階 2 では `Bearer` のままだったもの

**`WWW-Authenticate` のスキームは、段階 2 では `Bearer` のまま**だった
（RFC 9449 §7.1 は `DPoP` を求めている）。
**段階 4 で `DPoP` にした**（**`algs` 付き**。下の節） —
**チャレンジに `algs` と `nonce` を載せるのは、`DPoP-Nonce` と同時に要るため**である。

#### 証明の使い回しを断る（#311 の段階 3）— DDL が増える

**段階 1・2 は、証明が「正しいこと」しか見ていなかった** —
**正しい証明を横から写し取れば、そのまま通せた**（RFC 9449 §11.1）。
**段階 3 で「一度使った証明は、二度と通らない」ようにする。**

| | |
|---|---|
| **どこで効くか** | **`/token` と保護されたリソースの両方** — **同じ検証（`CmnDPoP.Verify`）を通る**ので、**口ごとの抜けが無い** |
| **断り方** | **`/token` は `invalid_dpop_proof`（400）**、**保護されたリソースは 401**（**他の証明の誤りと同じ**） |
| **何を記録するか** | **証明の指紋だけ**（下の表） |
| **いつ記録するか** | **検証に通った後** — **壊れた証明で `jti` を焼かせない**（下の節） |

##### 台帳（使い切りの記録の表 `UsedOnce`）

**使った証明は、使い切りの記録の汎用の表 `UsedOnce` に、名前の空間 `dpop-proof` で記録する**（下の「使い切りの記録の表 — `UsedOnce`」）。
**指紋は、鍵の指紋（`jkt`）と `jti` を組にして、ハッシュした値**（43 文字）。**持つ期限は、記録した時刻に、証明が通りうる長さ（`iat` の窓の過去 ＋ 未来）を足した時刻**。

> **#311 の段階 3 から #587 までは、専用の表 `DPoPProof`（`ProofId`・`CreatedDate`）に記録していた。** #587 で `UsedOnce` へ移し、表 `DPoPProof` を消した（配備の手順は、下の節）。

> **`mem` では表は要らない**（プロセス内の辞書に持つ）。
> **ただし `mem` は、インスタンスを増やすと効かない** —
> **別のプロセスには、記録が見えない。** **表に持てば、増やしても効く。**

##### `jti` だけを台帳の鍵にしない

**`jti` の値はクライアントが決める。**
**`jti` だけを鍵にすると、先に使われた値は、他の相手が使えなくなる** —
**よく使われる値を先に撃つだけで、相手の要求を断らせられる。**
**`jkt` と組にすれば、台帳は「鍵ごと」になる**（RFC 9449 §11.1）。

**組にしてから指紋にする**のは、2 つの理由からである。

| | |
|---|---|
| **長さが決まる** | **`jti` は相手が決める値**で、**長さに上限が無い**（**列に収まらない**） |
| **値を持たない** | **`jkt` は、そのクライアントを辿れる値**である（**ログに出さないのと同じ理由**） |

##### 記録できたかどうかで決める（読んでから書かない）

**「在るか読む → 無ければ書く」は、同時に 2 本来たときに両方とも通る。**
**主キーの一意性に判定させる** — **挿入できた方だけが初回**である
（**`mem` では `ConcurrentDictionary.TryAdd` が同じ役目**を果たす）。

| 挿入が失敗したとき | |
|---|---|
| **一意制約の違反** | **2 回目である**（**狙いどおり**）。**方言ごとの例外の型では見分けず、行が在るかで見分ける** |
| **それ以外**（表が無い・繋がらない） | **通さない**（**記録できない ＝ 使い回しを止められない**）。**理由はログに残す** |

##### 記録は、検証の最後に行う

**先に記録すると、壊した証明を投げるだけで、相手の `jti` を奪える** —
**断りの仕掛けが、別の邪魔立てに使われる。**
**焼くのは、通った証明だけ**である。

##### 掃除

| | |
|---|---|
| **どれだけ持つか** | **`iat` の窓の分だけ**（**過去 5 分 ＋ 未来 1 分 ＝ 6 分**）。**窓を過ぎた証明は、記録が無くても通らない** |
| **いつ消すか** | **書き込みのついでに、5 分に 1 回**（**常駐の仕組みは増やさない**。`RequestObject` と同じ流儀） |
| **遅れたら** | **断りが増える方に転ぶだけ**である（**取りこぼしにはならない**）。**`jti` は要求ごとに新しくする値**なので、**残った行で困る相手は居ない** |

> **長さは `CmnDPoP` の窓から引いている**（**台帳の側に書かない**）。
> **短くすると、消した分だけ使い回しが通る** — **片方だけ直して食い違うのを防ぐ。**

**設定キーは増やしていない**（**窓も掃除の間隔も定数**。段階 1 と同じ扱い）。

#### 縛りを、前と後ろへ広げる（#311 の段階 4）

**段階 1〜3 が縛っていたのは `access_token` だけ**だった。
**その手前（`code`）と、その先（`refresh_token`）には、縛りが無かった。**
**段階 4 で、そこを閉じる。** ＋ **チャレンジを `DPoP` にし、`nonce` を要求できるようにする。**

| | |
|---|---|
| **`dpop_jkt`**（認可要求） | **「このコードは、この鍵でしか引き換えない」と先に言う**（RFC 9449 §10） |
| **`refresh_token` の縛り** | **縛った `access_token` と一緒に出た `refresh_token` は、同じ鍵でしか使えない**（§5） |
| **`WWW-Authenticate: DPoP`** | **`DPoP` スキームで来た要求には、`DPoP` ＋ `algs` で答える**（§7.1） |
| **`DPoP-Nonce`** | **要求する配備では、`nonce` をサーバが決める**（§8 / §9。**既定は要求しない**） |

##### `dpop_jkt` — コードを鍵に縛る

**認可要求に `dpop_jkt`（鍵の指紋）を付けると、そのコードはその鍵でしか引き換えられない。**

| | |
|---|---|
| **どこで受けるか** | **認可要求のパラメタ**。**Request Object（JAR / PAR）の中でも読む** — **そこを忘れると、その経路だけ縛りが外れる**（#197 と同じ落ち方） |
| **どこに持つか** | **コードに紐付ける**（`AuthenticationCodeDictionary` の値。**DDL は増えない**） |
| **断り方** | **`invalid_grant`**（**`invalid_dpop_proof` ではない** — **証明は正しく、「このコードのものではない」**） |
| **消費しない** | **断るときにコードを消費しない** — **正しい持ち主がやり直せる** |
| **付けなければ** | **何も変わらない**（PKCE の `code_challenge` と同じ扱い） |

> **デバイス / CIBA の経路には `dpop_jkt` が無い**（**認可要求がブラウザを通らない**）。
> **`/token` で証明を受ければ、`access_token` は縛られる。**

##### `refresh_token` の縛り

**`access_token` だけを縛っても、更新で縛りの無いものに乗り換えられる**なら、
**縛りは寿命の分しか効かない。** **漏えいして困るのは、むしろ長命な `refresh_token` の方**である。

| | |
|---|---|
| **どこに持つか** | **預ける payload の `cnf.jkt`**（`CmnAccessToken.BindJkt`。**DDL は増えない**） |
| **いつ縛るか** | **公開クライアントで、証明が通って `access_token` を縛ったとき**（認可コード / 更新 / デバイス） |
| **秘密を持つクライアント** | **縛らない**（RFC 9449 §5。**クライアント認証で既に縛られている**。#367）。**client_secret・private_key_jwt・mTLS で認証した要求**のこと。**以前に縛って出したものも、次の更新で外れる**。**更新で出る `access_token` は、その要求の証明の鍵に縛る** |
| **ローテーション** | **公開クライアントなら引き継ぐ。** **縛っていないものを証明付きで更新したときは、そこで縛る** |
| **断り方** | **`invalid_grant`。** **消費しないで断る** — **一族ごと失効させては、持ち主が巻き込まれる**（#188 の段階 3） |
| **逆向き** | **縛っていない `refresh_token` を、証明を添えて使うのは通る**（RFC 9449 も禁じていない） |

> **いまは、公開クライアント（`token_endpoint_auth_method=none`）は `refresh_token` の経路で認証できない**（クライアント認証を必須にしている）。
> **そのため、縛った `refresh_token` を更新で照合する場面は、いまは無い**（#367）。

> **`client_mode=fapi2` の登録は、`refresh_token` を入れ替えない**（FAPI 2.0 Security Profile §5.3.2.1 の 9。#367）。
> **更新で新しい `refresh_token` を返さず、同じものを使い続ける。** **有効期限は、最初に出した時点から数える**（入れ替えないので延びない）。
> **ほかの登録は、従来どおり入れ替える**（使用済みが再び出されたら一族ごと失効。#188 の段階 3）。

##### `WWW-Authenticate: DPoP`

| | |
|---|---|
| **スキーム** | **`DPoP` スキームで来た要求には `DPoP`**、**それ以外は従来どおり `Bearer`** |
| **`algs`** | **証明の署名に使える alg**（**Discovery の `dpop_signing_alg_values_supported` と同じもの**） |
| **両方は並べない** | **できるが、`Bearer` だけを知るクライアントが 2 つ目を読めるとは限らず、得るものが無い** |

##### `DPoP-Nonce`（既定では要求しない）

**`nonce` は「サーバが今出した値」を証明に入れさせる仕掛け**である（RFC 9449 §8） —
**写し取った証明が、後から使えなくなる。**

| 設定キー | 既定 | |
|---|---|---|
| **`EnableDPoPNonce`** | **`false`** | **要求すると、`nonce` を知らないクライアントが全部止まる** |
| **`DPoPNonceSecret`** | 空 | **`nonce` を計算する鍵。** **空ならプロセスごとのランダム** |

| | |
|---|---|
| **断り方** | **`/token` は `use_dpop_nonce` ＋ 400**（§8）、**保護されたリソースは `use_dpop_nonce` ＋ 401**（§9。**チャレンジである**） |
| **渡し方** | **`DPoP-Nonce` 応答ヘッダ**（**断った応答に付ける**） |
| **消費しない** | **`/token` の断りでは、コードを消費しない** — **言われたとおり出し直せば通る** |
| **用途は 2 つに分ける** | **`/token` の nonce と、保護されたリソースの nonce は別物**（§9。**混ぜると片方で貰った値が通る**） |
| **作り方** | **「鍵 ＋ 用途 ＋ いまの時間帯」から計算する**（**台帳を持たない**）。**使える長さは 5〜10 分** |
| **照合** | **いまと 1 つ前の時間帯の値と比べるだけ**（**相手から来た文字列を解析しない**） |

> **インスタンスを増やす配備では、`DPoPNonceSecret` を設定すること。**
> **設定しないと、要求が別のインスタンスへ行くたびに断られ、やり直しが終わらない。**

> **成功応答に、新しい `nonce` を載せていない**（RFC 9449 は SHOULD）。
> **窓（5〜10 分）が切れたときに、1 往復増える。**

#### 既定の挙動は変わらない

| | |
|---|---|
| **`DPoP` ヘッダが無ければ** | **従来どおり `bearer`**（`cnf` も書かない）。**保護されたリソースも、従来どおり通る**（段階 2） |
| **RP の追随** | **要らない**（**使いたいクライアントだけが対応すればよい**） |
| **設定キー** | **段階 4 で 2 つ増えた**（`EnableDPoPNonce` / `DPoPNonceSecret`）。**既定は「要求しない」**ので、**挙動は変わらない** |
| **DDL** | **段階 3 で、表が 1 つ増えた**（`DPoPProof`。上の節。**#587 で `UsedOnce` へ移し、消した**）。**DPoP を使う配備だけが足す必要が在った**。**段階 4 では増えない** |

> **FAPI 2.0 は Sender-Constrained を必須**とし、**mTLS か DPoP のいずれか**を求めている。
> **mTLS が在れば満たせる**ので、**この製品は従来も「mTLS で」なら適合できた。**
> **DPoP で満たす配備では、クライアント認証に `private_key_jwt` を組み合わせる**
> （**mTLS を使わないため**。`private_key_jwt` は #307 の段階 3 で入っている）。

### `client_assertion` を 1 回だけ使わせる（#472）— DDL が増える

**OIDC Core 1.0 §9 は、`private_key_jwt` のクライアント認証の JWT を 1 回だけ使うことを MUST で求め、`jti` を REQUIRED とする。**
**以前は `jti` を記録しておらず、漏れた JWT を `exp` まで何度でも使えた**（#294 で RFC 7523 §3 の MAY として見送っていた）。

| | |
|---|---|
| **どこで効くか** | **`client_assertion` を受けるすべての口**（`/token`・`/par`・CIBA・`/revoke`・`/introspect`・デバイスの認可）— **同じ判定（`CmnEndpoints.ClientAuthentication`）を通る**。**口を問わず 1 回**（ある口で使った JWT は、別の口でも通らない） |
| **断り方** | **`invalid_client`（401）**（ほかのクライアント認証の誤りと同じ） |
| **`jti` の無い JWT** | **断る**（**1 回だけを確かめられない**。#472 で決めた）。**Open棟梁 の `JwtAssertion` は、作るたびに新しい `jti` を入れる** |
| **何を記録するか** | **`iss` と `jti` の組の指紋**（43 文字。**`jti` だけにしない** — **ほかのクライアントの `jti` を先に使って、塞げないようにする**。DPoP の証明と同じ考え方） |
| **いつ記録するか** | **署名・`iss`・`aud`・期限・認証の方法を確かめた後**（**壊れた JWT で `jti` を焼かせない**） |
| **DPoP の nonce を求める配備**（`EnableDPoPNonce`） | **`use_dpop_nonce` は、`client_assertion` を使い切る前に返す**（`/token` はもともと DPoP が先。**PAR は、クライアント認証の前に証明を記録せずに下見する**（`CmnDPoP.PreVerify`））。**nonce を入れた証明でやり直すとき、同じ `client_assertion` を送ってよい**（RFC 9449 §8。`RT-472.3`）。**そのため PAR は、`DPoP` ヘッダが通らなければ、クライアント認証の誤りより先に `invalid_dpop_proof`・`use_dpop_nonce` を返す**（`/token` と同じ優先順位。以前の PAR は `invalid_client` が先だった） |
| **どれだけ持つか** | **JWT の `exp` の 60 秒後まで**（**`exp` を過ぎた JWT は、記録が無くても通らない**。**部品の検証は `exp` と同じ秒も通し、DB を共有するサーバの時計は少しずれうる**ので、余裕を持たせた） |
| **いつ消すか** | **書き込みのついでに、5 分に 1 回**（`UsedOnce`） |
| **JWT Bearer のグラント（RFC 7523 §2.1）の `assertion`** | **`jti` が在れば、同じ記録に当てる**（#550。クライアント認証に使った JWT をグラントに流用させない。RFC 8725 §2.8）。**`jti` が無ければ当てない**（RFC 7523 §3 は MAY。#472 で見送りを決めた。`ANALYSIS-IdP.function.md`） |

**記録は、使い切りの記録の汎用の表 `UsedOnce` に、名前の空間 `jwt-assertion` で持つ**（下の「使い切りの記録の表 — `UsedOnce`」）。
**表が無いと、`private_key_jwt` のクライアント認証が通らなくなる** — **記録できないものは通さない**ためである
（**`private_key_jwt` を使うクライアントが居ない配備には、何も起きない**）。
**SAML2 の ID 連携（上流の SAML2 の IdP でのサインイン）も、使った応答を同じ表に記録する**ので、表が無いと通らなくなる（SAML Profiles §4.1.4.5。#533。`IdFederationSaml2Replay`。名前の空間 `saml2-request`。**送った要求の ID を記録し、Assertion の期限と開始の状態の期限の遅い方の 60 秒後まで持つ**）。

> **#472 から #587 までは、専用の表 `ClientAssertion`（`AssertionId`・`KeepUntil`）に記録し、SAML2 の応答も名前の空間を分けて相乗りしていた。** #587 で `UsedOnce` へ移し、表 `ClientAssertion` を消した（配備の手順は、下の節）。
> **`mem` では表は要らない**（プロセス内の辞書に持つ）。**インスタンスを増やすと効かない**のは DPoP の証明と同じ。
> **設定キーは増やしていない**（持つ長さも掃除の間隔も定数）。
> **RP の追随**：**同じ JWT を使い回していたクライアントは、2 回目から `invalid_client` になる**（要求ごとに作り直す）。

### 使い切りの記録の表 — `UsedOnce`（#585）

**一度使った値を、期限まで二度と通さないための、汎用の記録の表**（`UsedOnceProvider`）。**名前の空間（`Kind`）で用途を分ける。**

| 名前の空間 | 何を記録するか | いつまで持つか |
|---|---|---|
| `jwt-assertion` | 使った `client_assertion` と JWT Bearer の `assertion`（`iss` と `jti` の組。上の「`client_assertion` を 1 回だけ使わせる」） | JWT の `exp` の 60 秒後 |
| `saml2-request` | ID 連携（SAML2）で使った応答の、送った要求の ID | Assertion の期限と開始の状態の期限の遅い方の 60 秒後 |
| `dpop-proof` | 使った DPoP の証明（`jkt` と `jti` の組） | 記録した時刻 ＋ 証明が通りうる長さ |
| `ciba-jti` | 使った CIBA の署名した要求（`iss` と `jti` の組。`/ciba_authz`） | 要求の `exp` の 60 秒後 |
| `2fa-code` | 使った 2FA のコード（利用者・手段・コードの組。上の「OTP の寿命と 1 回だけ」） | Email・SMS・プッシュは 10 分、認証アプリは 3 分 |

| | |
|---|---|
| **何を記録するか** | **名前の空間と、値の指紋の組**（指紋は SHA-256 の Base64url。43 文字） |
| **どう判定するか** | **一度の書き込みで決める**（主キーの違反なら 2 回目。読んでから書かない） |
| **いつ消すか** | **書き込みのついでに、5 分に 1 回**、持つ期限（`KeepUntil`）を過ぎた行を消す |
| **記録できないとき** | **通さない**（使い回しを止められないため） |

**既に配備された DB には、表を足すこと**（`Create_UserStore.sql` には入っている）。
**足さないと、2FA・`private_key_jwt`（`client_secret_jwt`）のクライアント認証・DPoP・SAML2 の ID 連携・CIBA が通らなくなる**（使った値を記録できないものは通さないため。**どれも使っていない配備には、何も起きない**）。

```sql
-- SQL Server
CREATE TABLE [UsedOnce](
    [Kind] [nvarchar](32) NOT NULL,
    [Id] [nvarchar](64) NOT NULL,
    [KeepUntil] [datetime] NOT NULL,
    CONSTRAINT [PK.UsedOnce] PRIMARY KEY NONCLUSTERED ([Kind] ASC, [Id] ASC)
)
```

**Oracle / PostgreSQL も同じ形**（`Create_UserStore.sql` の 3 方言を参照。**Oracle は `NVARCHAR2` と `DATE`、PostgreSQL は `varchar` と `timestamp`**）。

> **`mem` では表は要らない**（プロセス内の辞書に持つ）。**インスタンスを増やすと、インスタンスごとに記録する**。
> **CIBA の署名した要求の `jti` は、#587 まで `RequestObject` の表に `ciba:` の接頭辞で相乗りしていた。** 読んでから書いていたので同時に届いた同じ要求が両方とも通りえ、鍵が `jti` だけだったのでほかのクライアントの要求を塞げ、記録が Request Object のストアの期限（既定 300 秒）で消えていた（要求は最長 60 分通る）。**#587 でこの表へ移し、一度の書き込みで決め、`iss` と組にし、要求の `exp` まで持つようにした。**

#### 古い表 `ClientAssertion`・`DPoPProof` を消す（#587）

**#587 より前の版から上げるときは、`UsedOnce` を足して（上の DDL）、古い 2 つの表を消す。** **古い表の記録は、`UsedOnce` へ写さない**（人の判断。#587）。

```sql
-- SQL Server
DROP TABLE [ClientAssertion]
DROP TABLE [DPoPProof]
-- Oracle
DROP TABLE "ClientAssertion";
DROP TABLE "DPoPProof";
-- PostgreSQL
DROP TABLE ClientAssertion;
DROP TABLE DPoPProof;
```

- **写さないので、切り替えの直後は、古い表に記録した値をもう一度使える** — 使った `client_assertion` は、その `exp` の 60 秒後まで（**クライアントが決める `exp` しだいで、長くなりうる**）、DPoP の証明は数分、SAML2 の応答は、開始の状態の期限（`IdFederationStateCookie.Lifetime`）か Assertion の期限まで
- **この間を塞ぎたい配備は、切り替えの前にサイトを止め、受けていた値の期限が過ぎるのを待ってから、新しい版を起動する**（`private_key_jwt` のクライアントが、どれだけ先の `exp` で JWT を作るかを確かめる）
- **表を消す前に新しい版を起動しても、新しい版は古い表を読まない**（消すのは、使わなくなった表を片付けるため）
- **`RequestObject` の表に残る CIBA の `jti` の行（`Urn` が `ciba:` で始まる）は、消さなくてよい**（新しい版は読まず、預けた要求の数にも数えず、10 分ごとの掃除で消える）。**この行も `UsedOnce` へは写らない**ので、切り替えの直後は、使った CIBA の要求をその `exp` までもう一度使える（**以前の版でも、記録は 300 秒で消えていた**）

### `sid` — OP のセッションの識別子（#310 の段階 1）

**ログアウトを他の RP へ伝えるには、「どのセッションか」を言う手段が要る**
（Front-Channel / Back-Channel Logout。#310 の段階 2・3）。
**段階 1 では、その手段（`sid`）と、伝える先の台帳だけを入れてある。**

| | |
|---|---|
| **どこに出るか** | **`id_token`**（OIDC Core §2）。**`access_token` にも入る** — **`id_token` は access_token のクレーム集合から作る**ため |
| **いつ入るか** | **認可の口（`/authorize`）を通ったとき**。**ブラウザのセッションが在る経路だけ** |
| **入らない経路** | `grant_type=password` / `client_credentials` / CIBA / Device Authorization Grant（**ブラウザのセッションを経ていない**）。**クレームを付けない**（**嘘の値を出さない**） |
| **`refresh_token`** | **引き継ぐ**（取り直した `id_token` にも同じ値が入る） |
| **Discovery** | **`backchannel_logout_supported`（段階 2）と `frontchannel_logout_supported`（段階 3）を出した**。**`check_session_iframe` は出さない**（Session Management は見送り） |

#### RP ごとに別の値である

**セッション単位で 1 つにすると、`sub` を `pairwise` にしている配備で、
2 つの RP が突き合わせたときに同じ利用者だと分かってしまう**（**`sub` を分けた意味が消える**）。

**仕様が求めるのは「その RP に出した `id_token` の `sid` と、
その RP へ送る `logout_token` の `sid` が同じこと」**なので、**RP ごとに別の値でよい**
（OIDC Back-Channel Logout 1.0 §2.4）。

#### セッションの識別子は Cookie が持つ

| | |
|---|---|
| **Cookie の名前** | **`op_session`**（**接頭辞が掛かる**。#255 の `CookieNamePrefix`） |
| **中身** | **guid。** **`sid` そのものではない** — **台帳を引くための鍵**である |
| **作る / 消す** | **サインインで作り、サインアウトで消す**（`/Account/Logout` / `/end_session` / 再認証） |
| **属性** | **`HttpOnly` ＋ `Secure`。** **期限を付けない**（セッション Cookie。**ブラウザを閉じれば終わる**） |
| **無いとき** | **認可の口で作る** — **「次回から自動的にサインイン」で認証 Cookie だけが残っている**ことが在り、**そのときもセッションとして扱う**（**新しい `sid` になる**） |

#### 台帳（`SessionClient`）— DDL が増える

**「このセッションで、どのクライアントに、どの `sid` を名乗ったか」**を持つ。
**ここからログアウトを伝える先を引く**（段階 2。下の節）。
**行が在る ＝ その相手にトークンを発行した**ということである。

| 列 | |
|---|---|
| `SessionId` | **PK。** Cookie が持つ値 |
| `ClientID` | **PK** |
| `Sid` | **そのクライアントに名乗った `sid`**（guid）。**逆引き用に一意索引**を張ってある |
| `UserId` | `Users.Id`（**`ON DELETE CASCADE`** — **利用者を消せば消える**） |
| `CreatedDate` | **掃除の基準** |

**既に配備された DB には、表を足すこと**（`Create_UserStore.sql` には入っている）。

```sql
-- SQL Server
CREATE TABLE [SessionClient](
    [SessionId] [nvarchar](38) NOT NULL,
    [ClientID] [nvarchar](256) NOT NULL,
    [Sid] [nvarchar](38) NOT NULL,
    [UserId] [nvarchar](38) NOT NULL,
    [CreatedDate] [smalldatetime] NOT NULL,
    CONSTRAINT [PK.SessionClient] PRIMARY KEY NONCLUSTERED ([SessionId] ASC, [ClientID] ASC)
)
CREATE UNIQUE NONCLUSTERED INDEX [IX_SessionClient.Sid] ON [SessionClient] ([Sid] ASC)
CREATE NONCLUSTERED INDEX [IX_SessionClient.UserId] ON [SessionClient] ([UserId] ASC)
ALTER TABLE [SessionClient] WITH CHECK ADD CONSTRAINT [FK.SessionClient.Users_UserId]
    FOREIGN KEY([UserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE
```

**Oracle / PostgreSQL も同じ形**（`Create_UserStore.sql` の 3 方言を参照。
**Oracle は `NVARCHAR2` と `DATE`、PostgreSQL は `varchar` と `timestamp`**）。

> **`mem` では表は要らない**（プロセス内の辞書に持つ）。
> **`mem` の後始末は実装が行う** — **利用者の削除で、その人の行も消える**
> （DB は外部キーが消す）。

#### 掃除

**サインアウトを通らずに捨てられたセッションの行**が残るため、
**書き込みのついでに、古い行をまとめて消す**（常駐の仕組みは増やさない。`AuthorizationCodeProvider` と同じ流儀）。

| | |
|---|---|
| **間隔** | **10 分**（定数） |
| **消す線** | **`AuthCookieExpiresFromHours` ＋ 1 日**より古い行（**Sliding で延びることが在る**ので猶予を足している） |

> **設定キーは増やしていない。**
>
> **Sliding でその線を超えて生き続けたセッションでは、同じ RP でも `sid` が替わる**
> （**行が消えた後に、作り直すため**）。**RP からは新しいセッションに見える** —
> **段階 2 では、替わる前の `sid` への通知が届かない**ことになる。
> **最終利用の時刻で掃除する形に変えれば消えるが、認可のたびに 1 行更新することになる**ので、段階 1 では採っていない。
> **段階 2 では、この副作用がそのまま「通知が届かないセッション」になる**（下の節）。

### Back-Channel Logout — ログアウトを RP へ伝える（#310 の段階 2）

**OP のセッションが終わっても、RP のセッションは残る。**
**伝えなければ、利用者はこのサイトから出たのに、RP では入ったまま**になる。
**段階 2 では、そのセッションが触った RP へ、サーバ間で知らせる。**

| | |
|---|---|
| **何を送るか** | **`logout_token`**（署名付きの JWT）を、**`logout_token=…` の 1 項目**として POST する |
| **どこへ** | **`backchannel_logout_uri` の登録が在る相手だけ**（**無ければ伝えない**） |
| **誰に** | **そのセッションでトークンを発行した相手**（`SessionClient` の行。#310 の段階 1） |
| **いつ** | **サインアウトの 5 か所**（`/Account/Logout` / `/end_session` / `prompt=login` の再認証 / `max_age` の再認証 / 別のアカウントでログイン） |
| **広告** | **`backchannel_logout_supported`** ＋ **`backchannel_logout_session_supported`**（どちらも true。**`sid` を必ず入れる**ため） |

> **Front-Channel Logout も広告している**（段階 3。下の節）。
> **Session Management（`check_session_iframe`）は見送った**ので、**広告しない** —
> **できないことを広告しない。**

#### 登録（`backchannel_logout_uri`）— 列が 1 つ増える

| | |
|---|---|
| **どこで登録するか** | **クライアント登録の画面**（`Saml2OAuth2Data`）**と、設定ファイル**（`OAuth2ClientsInformation` の `backchannel_logout_uri`） |
| **動的登録でも設定できる**（#426） | **OIDC の動的登録のメタデータ**（Back-Channel Logout 1.0 §2.2）。**行き先のアドレスも確かめ**（`OutboundUrlPolicy`）、**動的登録したクライアントへは、送るときにも確かめる**（プロキシの組は `ProxyForClientRegisteredUrls`）。**`PUT` で省けば消える**。**#310 では「RFC 7591 のメタデータではない」として受けなかったが、原典と合わなかった** |
| **URL の規則** | **`https` のみ。** **ループバックの `http` だけ許す**（**鍵の出どころと同じ規則**。#309） |
| **候補** | **`test_self_bclogout`**（**自己テスト用**。下の「受け口」） |

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [BackChannelLogoutUri] [nvarchar](512) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD "BackChannelLogoutUri" NVARCHAR2(512) NULL;
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN BackChannelLogoutUri varchar(512) NULL;
```

> **`backchannel_logout_session_required` は持たない。**
> **この実装は `logout_token` に必ず `sid` を入れる**ので、**RP ごとに持つ意味が無い。**

#### `logout_token` の中身

| クレーム | |
|---|---|
| `iss` / `aud` / `iat` / `jti` | **必ず入る**（`aud` はその RP の `client_id`） |
| `events` | **`{"http://schemas.openid.net/event/backchannel-logout":{}}`** |
| `sid` | **必ず入る**（**その RP に出した `id_token` と同じ値**。RP ごとに別） |
| `sub` | **引ければ入る**（**`pairwise` の登録では PPID**。`id_token` と同じ値） |
| `nonce` | **入れない**（**入れると `id_token` と見分けが付かず、RP でサインインに使われる恐れが在る**） |
| `exp` | **入れる**（**2 分**。仕様は求めていないが、**拾われたトークンの使い回しを拒めるようにする**） |

**ヘッダの `typ` は `logout+jwt`。** **鍵と `alg` は `id_token` と同じ**
（`id_token_signed_response_alg` の登録に従う。**`kid` も同じ引き方**なので、
**RP は `jwks_uri` の同じ鍵で検証できる**）。

#### 送り方（**要求の経路では待たない**）

| | |
|---|---|
| **台帳を読む** | **サインアウトの要求のスレッドで**（**消す前に読む**。消してしまうと伝える先が分からない） |
| **送る** | **背景で**（`Task.Run`）。**直列に、1 件 10 秒まで** |
| **再送** | **しない**（仕様も求めていない）。**結果はログに残る** — `The back-channel logout notified n of m RPs.` |

> **なぜ待たないのか。**
> **net48 では、同期の要求スレッドで `await` の継続を待つと詰まる**（#309 の起票で踏んだ）。
> **応答しない RP が 1 つ在るだけで、ログアウトの画面が返らなくなる**のも困る。
>
> **ログには URL も `client_id` も出さない**（**どの RP と繋がっているかは配備の情報**である）。**数だけ残す。**

#### 受け口（**測るためのもの**）

**Back-Channel Logout は「OP が RP を叩く」**ので、**RP の側に口が無いと確かめられない。**
**このサイトは自分の RP も兼ねている**（`test_self_code` と同じ考え方）。

| 口 | |
|---|---|
| `POST /Account/BackChannelLogoutClient` | **受け取って覚える**（プロセス内。**20 件まで**） |
| `GET /Account/BackChannelLogoutBox` | **覚えているものを返す**（`?clear=true` で空にする） |

> **どちらも `IsLockedDownTestEndpoints` で閉じる**（**本番では必ず閉じること**）。
> **開いていれば、他人のログアウトの通知を読まれる。**
> `ProductionCheck` が `IsLockedDownTestEndpoints` の警告を出すのは、この種の口が在るためである。


### Front-Channel Logout — ブラウザ経由で伝える（#310 の段階 3）

**Back-Channel（段階 2）では届かない RP が在る。**
**受け口を持てない RP**（**ブラウザの中だけで動く RP**）**には、ブラウザに叩かせるしかない。**

| | 誰が RP を叩くか | 届く相手 |
|---|---|---|
| **Back-Channel**（段階 2） | **OP のサーバ**（POST） | **受け口を持てる RP** |
| **Front-Channel**（段階 3） | **利用者のブラウザ**（`iframe`） | **ブラウザの中だけで動く RP** も届く |

**両方を登録してもよい。** **登録が在る方だけが動く。**

#### 何が起きるか

1. **サインアウトの経路で、台帳から「このセッションが触った RP」を読む**（**消す前**）
2. **`frontchannel_logout_uri` の登録が在る相手の URL に、`iss` と `sid` を付ける**
3. **その URL を `iframe` に並べた画面を返す**（`Views/Account/FrontChannelLogout.cshtml`）
4. **ブラウザが `iframe` を開く** ＝ **RP が自分のセッションを閉じる**
5. **画面は、少し待ってから進む先へ移る**（`meta refresh`。**2 秒**）

| 呼び出し元 | 画面の後に進む先 |
|---|---|
| `/end_session` | **登録された `post_logout_redirect_uri`**（`state` 付き。無ければ Home） |
| `/Account/Logout` | Home |
| `prompt=login` / `max_age` の再認証・別のアカウントでログイン | **同じ認可要求の URL**（**そのまま続ける**） |

> **登録が在る RP が 1 つも無ければ、画面は出ない。**
> **その配備では、応答も導線も従来どおり**である（**リダイレクトで終わる**）。

> **進む先に、外から来た URL は入らない。**
> **`post_logout_redirect_uri` は登録と完全一致を確かめた後の値**であり、
> **他は自分の URL** である（**オープン リダイレクタにしない**）。

#### 登録（`frontchannel_logout_uri`）— 列がもう 1 つ増える

| | |
|---|---|
| **どこで登録するか** | **クライアント登録の画面と、設定ファイル**（`OAuth2ClientsInformation` の `frontchannel_logout_uri`） |
| **動的登録でも設定できる**（#426） | **OIDC の動的登録のメタデータ**（Front-Channel Logout 1.0 §2）。**URL の規則は下と同じ**。**`PUT` で省けば消える** |
| **URL の規則** | **`https` のみ。** **ループバックの `http` だけ許す**（**ブラウザが開くので、平文だと混在コンテンツで止められることも在る**） |
| **候補** | **`test_self_fclogout`**（**自己テスト用**） |

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [FrontChannelLogoutUri] [nvarchar](512) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD "FrontChannelLogoutUri" NVARCHAR2(512) NULL;
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN FrontChannelLogoutUri varchar(512) NULL;
```

> **`frontchannel_logout_session_required` は持たない。**
> **この実装は必ず `iss` と `sid` を付ける**ので、**RP ごとに持つ意味が無い**
> （`backchannel_logout_session_required` と同じ判断）。

#### 広告

**`frontchannel_logout_supported` ＋ `frontchannel_logout_session_supported`**（どちらも true）。

**`check_session_iframe` は出さない** — **Session Management は見送った**
（**third-party cookie を読む仕組み**で、**現代のブラウザでは効かなくなりつつある**）。

#### 受け口（**測るためのもの**）

**本来は RP が持つ口**だが、**このサイトは自分の RP も兼ねている。**

| 口 | |
|---|---|
| `GET /Account/FrontChannelLogoutClient` | **叩かれたことを覚える**（`iss` と `sid`。20 件まで） |
| `GET /Account/FrontChannelLogoutBox` | **覚えているものを返す**（`?clear=true` で空にする） |

> **どちらも `IsLockedDownTestEndpoints` で閉じる**（**本番では必ず閉じること**）。

#### Front-Channel の限界（**仕様の側の限界**）

| | |
|---|---|
| **届いたか分からない** | **`iframe` の中で何が起きたかは、OP には見えない。** **Back-Channel なら 2xx が返る** |
| **ブラウザが閉じられたら終わり** | **画面を閉じられると、残りの `iframe` は開かれない**（**待ち時間を長くしても、確実にはならない**） |
| **third-party cookie の遮断** | **RP の Cookie が送られないことが在る** — **だから `sid` を URL に載せる**（§2） |

**この 2 つは補い合う。** **両方登録するのが、いちばん確実である。**

#### `op_session` が無い認可要求は、1 回だけ送り返す（#310 の段階 2 の冒頭）

**Cookie が無いまま 2 本の認可要求が同時に来ると、それぞれが別のセッションの識別子を作り、
ブラウザには最後の 1 つしか残らない。** **残らなかった方は、サインアウトでも消えない**
（**掃除まで残り、「もう居ないセッション」の通知先として生き続ける**）。

**そこで、認可の口で `op_session` が無ければ、Cookie を置いて同じ URL へ送り返す**
（**戻ってきた 2 本は、同じ識別子になる**）。

| | |
|---|---|
| **送り返しは 1 回だけ** | **`op_session_retry=1` の印で見分ける**（再認証の `re_auth_at` と同じ考え方） |
| **なぜ印が要るか** | **Cookie を置けない文脈が在る** — **third-party cookie を遮る設定のブラウザで、iframe から `prompt=none`** を投げた場合など。**印が無いと永久に送り返す** |
| **印が在って Cookie が無いとき** | **そのまま続ける**（**識別子はその場で作る**。**台帳は 1 行だけ残る**） |

**台帳に書くのは「code / token を実際に作る直前」である。**
**段階 1 では認可の口に入った時点で書いていた**ので、
**同意画面を見せただけの相手・拒否された相手も、伝える先に残っていた**
（**その RP に「この利用者が来た」ことを教えてしまう**）。

### FAPI の要件を、登録ごとに強制する（#346）

**FAPI 1.0 Advanced・FAPI 2.0 の要件のうち、使わない要求を断る手段が無かった 4 つを、登録の項目にした。**
**名前は標準のメタデータ**で、**値は真偽値**。**どれも既定は `false`**（強制しない ＝ 従来どおり）。
経緯は [`ANALYSIS-IdP.md`](programs/ANALYSIS-IdP.md) の D-16。

| 登録の項目（標準の名前） | 定義 | 立てると | 列（`Saml2OAuth2Data`） |
|---|---|---|---|
| `require_pushed_authorization_requests` | RFC 9126 §6 | **PAR で預けた `request_uri` の無い認可要求を断る** | `RequirePar` |
| `require_signed_request_object` | RFC 9101 §10.5 | **署名付きの Request Object で送られていない認可要求を断る** | `RequireSignedRequestObject` |
| `dpop_bound_access_tokens` | RFC 9449 §5.2 | **DPoP の証明の無いトークン要求を断る**（`refresh_token` も） | `DPoPBoundAccessTokens` |
| `tls_client_certificate_bound_access_tokens` | RFC 8705 §3.4 | **クライアント証明書の無いトークン要求を断る**（`refresh_token` も。RFC は「エラーにするか、縛らないトークンを出すかはサーバが決める」としていて、**ここでは断る**） | `TlsCertBoundAccessTokens` |

**断る所とエラー**（段階 2）:

| 項目 | 断る所 | エラー |
|---|---|---|
| PAR・署名付きの Request Object | **認可エンドポイント**（`redirect_uri` を確かめた後なので、**エラーは RP へ返る**） | `invalid_request`（RFC 9126 §4。RFC 9101 §10.5 はコードを決めていないので揃えた） |
| 署名付きの Request Object（フォームだけの PAR） | **PAR の口**（預ける時点で） | **400** ＋ `invalid_request`（RFC 9126 §2.3） |
| DPoP・クライアント証明書 | **トークン エンドポイントの全グラント**（`refresh_token` を含む。**code などを消費する前**） | `invalid_request`（**`invalid_dpop_proof` は「証明が在って通らない」ときのコード**なので使わない） |
| DPoP・クライアント証明書（`token` を含む `response_type`。Implicit・Hybrid） | **認可エンドポイント**（エラーは RP へ返る。PAR の口でも同じ） | `unauthorized_client`（RFC 6749 §4.2.2.1。**そこで出す access_token は縛れない**ので、この経路を許さない） |

- **fapi2 の登録（`client_mode=fapi2`）は、この 2 つの項目によらず、送信者の拘束を必須にする**（#429。FAPI 2.0 Security Profile §5.3.2.1 の 4）。**DPoP の証明も、証明書（`tls_client_auth` で認証したもの）も無いトークン要求を、`invalid_request` で断る**（全グラント。**code などを消費する前**）。**client_secret の fapi2 のように、そもそも許されない組み合わせは、従来どおり `unauthorized_client`**。**ほかの登録種別は、従来どおり項目を立てたときだけ** — **#424 までは fapi2 も項目しだいで、項目を立てていない `private_key_jwt` の fapi2 に、縛りの無い Bearer のトークンを出していた**
- **fapi1・fapi_ciba の登録（`client_mode=fapi1`・`fapi_ciba`）も、fapi2 と同じく必須にした**（#499・#502。FAPI 1.0 Advanced §5.2.2 の 5。FAPI-CIBA §5.2.2 が取り込む）。**認可コード・refresh_token・CIBA のトークン要求に、DPoP の証明か証明書が要る。** **以前は項目を立てたときだけ縛っていた**ので、**項目を立てずに Bearer のトークンを取っていた fapi1・fapi_ciba の RP は、DPoP の証明を添えるか、`tls_client_auth` で認証する必要がある**（normal・device の登録は変わらない）
- **fapi1・fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る**（#500・#501。FAPI 1.0 Advanced §5.2.2 の 14・16。FAPI-CIBA §5.2.2 が取り込む）。**fapi1 は PKCE だけ（クライアント認証なし）の認可コードの引き換えを、fapi_ciba は `/ciba_authz`・CIBA のトークン要求の `client_secret` の認証を、`unauthorized_client` で断る。** **以前は通していた**ので、**そうしていた RP は、`token_endpoint_auth_method` を `private_key_jwt`（鍵を登録する）か `tls_client_auth` にする必要がある**（方法を明示していない登録は `client_secret` でしか認証できない。#307）。normal・device の登録は変わらない（PKCE だけの引き換えは、normal・device に残る）
- **`/par` の口も、fapi1・fapi2 の登録のクライアント認証を MTLS か `private_key_jwt` に限る**（#503。FAPI 1.0 Advanced §5.2.2 の 14・RFC 9126 §2）。**以前は `/par` が `client_secret` の認証で要求を預けていた**（トークン エンドポイントは断るので、トークンは出なかった）。**`token_endpoint_auth_method` を明示せずに秘密で `/par` を使っていた FAPI の RP は、`unauthorized_client` になる**ので、`private_key_jwt` か `tls_client_auth` にする。**秘密を持つ `device` の登録も、`/par` を使えなくなる**（`device` は PKCE だけの引き換えに限る）
- **`/revoke`・`/introspect` も、fapi1・fapi2・fapi_ciba の登録のクライアント認証を MTLS か `private_key_jwt` に限る**（#504。FAPI 1.0 Advanced §5.2.2 の 14。RFC 7009 §2.1 はトークン エンドポイントと同じ認証を求め、RFC 7662 §2.1 の「何らかの認可」も MPAS は同じクライアント認証にしている）。**以前は秘密でも取り消し・照会できた。** **`token_endpoint_auth_method` を明示せずに秘密で `/revoke`・`/introspect` を呼んでいた FAPI の RP（ログアウトのときの取り消しなど）は、`unauthorized_client` になる**ので、`private_key_jwt` か `tls_client_auth` にする。**`client_mode` を書き間違えた（既知でない）登録も、この 2 つの口で断られる**（トークン エンドポイントは以前から断る）
- **fapi2 の登録（`client_mode=fapi2`）は、`require_pushed_authorization_requests` によらず、PAR を必須にする**（#497。FAPI 2.0 Security Profile §5.3.2.2 の 2・3）。**PAR を使わない認可要求（平文のクエリ・`/ros` に預けた `request_uri`）を、認可エンドポイントで `invalid_request` で断る**（エラーは RP へ返る）。**以前は項目を立てたときだけ断っていた**ので、**項目を立てずに、クエリか `/ros` で認可要求を送っていた fapi2 の RP は、`/par` に預ける必要がある**。**同梱の自己テストの「Test Authorization Code Flow (FAPI2 CC)」（`/ros` に預ける）のボタンは消した**（「FAPI2 CC, PAR」・「FAPI2 CC, PAR, MTLS」を使う）。normal・fapi1・device の登録は変わらない
- **fapi1 の登録（`client_mode=fapi1`）は、`require_signed_request_object` によらず、署名した Request Object を必須にする**（#498。FAPI 1.0 Advanced §5.2.2 の 1）。**平文のクエリの認可要求は、認可エンドポイントで `invalid_request` で断り**（エラーは RP へ返る）、**フォームのパラメタだけの PAR は 400 ＋ `invalid_request` で断る。** **以前は項目を立てたときだけ断っていた**ので、**項目を立てずに、クエリかフォームだけの PAR で認可要求を送っていた fapi1 の RP は、署名した Request Object（PS256・ES256）を PAR の `request` で送るか、`/ros` に預けた `request_uri` で送る必要がある**（登録に公開鍵（`jwk_rsa_publickey`・`jwks_uri` など）が要る）。**同梱の自己テストの FAPI1 の 3 つのボタンは、署名した Request Object を `/ros` に預けて送るようにした**（PKCE の有無などボタンの違いは変えない。**ただし、画面の `prompt`・`max_age` は効かず、Request Object に `max_age=600` が入る**。FAPI 1.0 Advanced §5.2.2 の 10 で Request Object の中の値だけを使うため。PAR のボタンと同じ）。normal・fapi2・device の登録は変わらない
- **秘密も鍵も持たないクライアント（登録の `token_endpoint_auth_method` が空か `none` で、`client_secret`・`jwk_rsa_publickey`・`jwk_ecdsa_publickey`・`jwks_uri` のどれも無いもの。SPA・ネイティブ アプリ）は、`refresh_token` のグラントを `client_id` だけで使えるようになった**（#506。RFC 6749 §6）。**以前は、PKCE で引き換えて受け取った `refresh_token` が、更新で `invalid_client` になった。** **守りは、入れ替え（使用済みを再び出すと一族ごと失効する）と、DPoP の証明を添えたときの鍵の縛り**（RFC 9700 §4.14.2）。**秘密を持つクライアントは、方法が空でも従来どおり認証が要る。** **公開クライアントに `refresh_token` を使わせたくない配備は、そのクライアントの登録の `grant_types` から `refresh_token` を外す**（発行もしなくなる）
- **秘密も鍵も持たないクライアントは、`/revoke` も `client_id` だけで使えるようになった**（#508。RFC 7009 §5）。**自分に出したトークンだけを失効でき**、ほかのクライアントのトークンは従来どおり `invalid_grant` で断る。**以前は `invalid_client` で、ログアウトのときに refresh_token を失効させられなかった。** **Discovery の `revocation_endpoint_auth_methods_supported` に `none` が出る**（`introspection_endpoint_auth_methods_supported` は出さない。`/introspect` は従来どおり認証が要る）
- **秘密も鍵も持たないクライアントは、PAR（`/par`）も `client_id` だけで使えるようになった**（#507。RFC 9126 §2）。**認可コードの経路では、預ける要求に PKCE（S256。normal の登録は plain も。`RequirePkceS256` の配備は S256 だけ）が要り、無ければ `unauthorized_client` で断る**（トークン エンドポイントで引き換えられないため。Implicit・Hybrid は、認可エンドポイントと同じく PKCE を問わない）。**以前は `invalid_client`（401）で、Discovery の PAR の口を既定で使うライブラリ（Duende.IdentityModel.OidcClient など）が、秘密を持たないクライアントでサインインできなかった。** 秘密を持つクライアントは、従来どおり認証が要る
- **預ける口（`/par`・`/ros`、外部の `request_uri` を取りに行く `/authorize`）は、期限の内に預かる要求の数に上限を持つ**（#511。設定 `RequestObjectMaxCount`。**既定 10000 件**・0 で上限なし）。**上限に当たったら、`/par`・`/ros` は `503` ＋ `Retry-After`（本体なし）、`/authorize` の外部の `request_uri` は取りに行かずに `temporarily_unavailable` のエラー画面で断る。** **全体の件数**で、クライアントごとではない。**そのため、上限に当たっている間は、ほかのすべてのクライアントの預け入れ（FAPI の登録の PAR を含む）も、期限で空くまで断られる**（保管を使い切らせないことを優先した。#511 の決め）。**1 つの送信元から埋める速さは、口ごとのレート制限で抑える**（雛形の `RateLimitPerIpPermits` 600 回 / 60 秒なら、1 つの送信元で 10000 件に届くまで約 17 分）。クライアントごとは口ごとのレート制限 `RateLimitPerClientPermits` に任せる（預けた要求は期限で切れるので、レート制限があれば、1 つのクライアントの生きている件数は「上限 × 期限 ÷ 窓」で抑えられる）。**CIBA の使い切りの `jti` の記録（同じ保管）は数えず、断らない。** **`/ros` も口ごとのレート制限の対象に足した**（本文は JWT なので、入口では `client_id` が分からず、**送信元ごと**（`RateLimitPerIpPermits`）だけで数える）。**数えてから預けるまでに錠を取らない**ので、同時の要求の数だけ上限を超えうる
- **預ける要求 1 件の大きさに、上限を持つ**（#513。設定 `RequestObjectMaxLength`。**既定 65536 文字**・0 で上限なし）。**数えるのは保管に入れる値（預ける要求の JSON）の文字数で、超えたら `/par` は `413`（Payload Too Large。本文は `invalid_request`。RFC 9126 §2.3）、`/ros` は `invalid_request_object`（400）、外部の `request_uri` は `invalid_request_object` のエラー画面で断る。** **以前は、Oracle・PostgreSQL のストアだけ、預ける値が 2000 文字を超えると 500 になり、SQL Server・`mem` は上限なしで預かっていた**（**SQL Server・`mem` でも、65536 文字を超える要求は断られるようになった**）。 **Oracle・PostgreSQL の `RequestObject.Value` の列を、NCLOB・text に広げた**（SQL Server の `nvarchar(max)` とそろえた。DDL を変えた）
- **Oracle・PostgreSQL のストアで、認可コードと refresh_token の保管、メアドの変更の確認待ちの列（`AuthenticationCodeDictionary.Value`・`RefreshTokenDictionary.Value`・`CustomizedConfirmation.Value`）を、NCLOB・text に広げた**（#514。SQL Server の `nvarchar(max)` とそろえた。DDL を変えた）。**以前は、`nonce` などの長い要求（PAR に預ければ 65536 文字まで送れる）に認可コードを出すところで 500 になっていた**
- **メアドの変更・サインアップ・管理者の利用者の作成と編集の画面で、256 文字を超えるメアドを、入力の検証のエラーにする**（#515。利用者の行の `Email` の列の幅。`Const.MaxLengthOfEmail`）。**以前は、DB のストアでは書くところで 500 になっていた**（メアドの変更は、確認のメールまで送り、リンクを踏んだところで 500）。**`mem` のストアでは、以前は受け付けていた**
- **管理者の利用者の編集（`/UsersAdmin/Edit`）で入力の検証に失敗したら、リダイレクトせずに、入力した値と項目ごとのエラーを付けて出し直す**（#517。両版）。**以前はエラーを出さずに編集の画面へリダイレクトしていた**（管理者には、更新されなかったことが分からなかった）。**ロールのチェックは、送った選択のまま出す**
- **ID 連携（OIDC・SAML2）と外部ログインで、上流から受けたメアドが 256 文字を超えたら、利用者を作らず・結び付けずに、理由の画面（外部ログインの失敗の画面）で断る**（#516。両版）。**以前は、DB のストアでは利用者を作るところで失敗していた**（net10.0 版は 500、net48 版はエラー画面への 302）。**`mem` のストアでは、長いメアドのまま利用者を作っていた。** **既に結び付いている利用者でも、上流が返すメアドが 256 文字を超えれば断る**
- **ID 連携・外部ログインで新しく作る利用者の名前を、画面（サインアップ・管理者の作成）と同じ 64 文字（`Const.MaxLengthOfUserName`）にそろえた**（#516）。**上流の名前（`preferred_username`・`uid`・外部ログインの名前）が 64 文字を超えれば使わず、メアドの「@」より前にする。それも 64 文字を超えれば、作らずに理由の画面で断る。** **以前は 256 文字まで（列の幅）の名前で作っていた**ので、**メアドの「@」より前が 65 文字以上の利用者は、新しくは連携で作れなくなった**（既に作った利用者は、そのまま使える）
- **ID 連携（OIDC・SAML2）と外部ログインで、上流から受けた連携の鍵（OIDC の `sub`・SAML2 の `NameID`・外部ログインの鍵）が 256 文字（外部ログインの行の `ProviderKey` の列の幅。`Const.MaxLengthOfProviderKey`）を超えたら、理由の画面で断る**（#518。両版）。**仕様に従う上流の鍵は収まる**（`sub` は 255 文字以内、persistent な `NameID` は 256 文字以内）ので、**仕様に従わない上流だけが当たる。** 以前は、DB のストアでは外部ログインを登録するところで失敗する見込みだった（動かしては確かめていない）。**理由の画面の文言を「受け取った値（メール アドレス・利用者名・識別子）が長すぎる」に広げた。** **サインイン済みの利用者が外部ログインを足す口（ログインの管理。`ManageController` の LinkLogin のコールバック）でも、長い鍵は足さずに、ログインの管理の画面にエラーを出す**
- **fapi2 の登録で、id_token を暗号化する RSA の鍵（`jwk_rsa_publickey`）が 2048 ビットより短ければ、その登録の要求を `unauthorized_client` で断り、トークンを出さない**（#482。RFC 7518 §4.2・§4.3。両版）。**`error_description` は「The RSA key registered for encrypting the ID token is shorter than 2048 bits.」。** **以前は、短い鍵のまま id_token を暗号化していた。** **暗号化せずに返すことはしない**（人の決め）。**id_token を出さない要求も断る**（登録の誤りに早く気付かせるため。人の決め）。**判定は `CheckClientMode` の 1 か所なので、その登録は、認可コードの引き換え・refresh_token の更新・client_credentials・JWT Bearer・Implicit・Hybrid のどれでも、トークンを受けられなくなる**（`openid` を含まない要求も同じ）。**鍵が無い・壊れているときは以前どおり**（暗号化せずに署名だけで返す）。**短い RSA の鍵は認証にも使えない**（#477）ので、**当たるのは、認証を EC の鍵か mTLS で行い、RSA の鍵を暗号化のためだけに登録した fapi2 の登録**である
- **PAR を必須にすると、`/ros`（独自の口）で預けた `request_uri` も断られる**（PAR ではないため）。
  経路は、預けた中身にサーバが付ける印で見分ける（クライアントが同じ名前を入れても上書きする）
- **この実装は `request` パラメタを受けない**（`request_parameter_supported` は false）。
  **署名付きの Request Object は、`/ros` か PAR の `request` に入れて預け、`request_uri` で送る**
- **クライアント証明書を必須にした登録は、秘密・`private_key_jwt` で認証していても、提示された証明書でトークンを縛る**
  （RFC 8705 §3 は、縛ることを認証の方法と切り離している）。**サイトがクライアント証明書を求めていないと、全て断られる**
- **client_credentials・ROPC・device_code のトークンも、`tls_client_auth` で認証した証明書に縛るようにした**（#346）。
  **以前は縛られず（bearer）**、認可コード・refresh_token・CIBA だけが縛られていた。
  **mTLS で認証している client_credentials などのトークンを、証明書なしで保護されたリソースへ出している RP は、
  証明書を添える必要がある**
- **JWT Bearer（RFC 7523）は、クライアント認証を通らない**（assertion が資格）ので、
  **`tls_client_auth` の登録でも縛らない。** **縛るのは、証明書を必須にした登録だけ**（提示された証明書で縛る）
- **device の登録は、`private_key_jwt` で認可コードを引き換えられなくなった**（#346。`ClientModePolicy` の表）。
  **該当する登録が在れば、`client_mode` を `normal` にする**（device の登録の認可コードは、PKCE だけの経路が残っている）

**サーバ全体の設定**（PAR・署名付きの Request Object の 2 つ。**登録とは OR で効く**。`RequirePkce` と同じ形）:

| キー | 既定 | Discovery |
|---|---|---|
| `RequirePushedAuthorizationRequests` | `false` | `require_pushed_authorization_requests`（RFC 9126 §5） |
| `RequireSignedRequestObject` | `false` | `require_signed_request_object`（RFC 9101 §10.5） |

**送信者の拘束の 2 つには、サーバ全体の設定を置いていない**（DPoP には標準の AS のメタデータが無く、
MTLS を全体で求めると、配備の TLS の設定次第で全クライアントが止まるため）。**登録ごとに立てる。**

| どこで登録するか | |
|---|---|
| **設定ファイル**（`OAuth2ClientsInformation`） | **文字列で `"true"`**（`require_pkce` と同じ。**読めない値は `false`**） |
| **クライアント登録の画面** | チェック ボックス |
| **動的登録（RFC 7591）** | **JSON の真偽値。** **文字列（`"true"`）は `400` ＋ `invalid_client_metadata`**（黙って `false` にすると、締めたつもりで締まっていない登録ができる）。**立っているものだけを応答に返す**（省略は `false`） |
| **動的登録の更新（`PUT`）** | **立てられるが、下げられない**（**現行と要求の OR**）。**締める向きの項目**なので、`registration_access_token` を持つ者が、管理画面で締めた登録を緩められないようにした。**下げるのは管理画面から** |

```json
"<client_id>": {
  "client_secret": "...",
  "client_name": "...",
  "client_mode": "fapi2",
  "require_pushed_authorization_requests": "true",
  "require_signed_request_object": "true"
}
```

**列名は標準の名前より短い**（標準の名前は 30 文字を超えるものが在り、古い Oracle の識別子の上限に当たる）。

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。
**既定値を付けてあるので、既存の行は `false`（0）になる。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD
    [RequirePar] [bit] NOT NULL DEFAULT 0,
    [RequireSignedRequestObject] [bit] NOT NULL DEFAULT 0,
    [DPoPBoundAccessTokens] [bit] NOT NULL DEFAULT 0,
    [TlsCertBoundAccessTokens] [bit] NOT NULL DEFAULT 0
-- Oracle（真は -1。RequirePkce と同じ）
ALTER TABLE "Saml2OAuth2Data" ADD (
    "RequirePar" NUMBER(3) DEFAULT 0 NOT NULL,
    "RequireSignedRequestObject" NUMBER(3) DEFAULT 0 NOT NULL,
    "DPoPBoundAccessTokens" NUMBER(3) DEFAULT 0 NOT NULL,
    "TlsCertBoundAccessTokens" NUMBER(3) DEFAULT 0 NOT NULL);
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data
    ADD COLUMN RequirePar boolean NOT NULL DEFAULT false,
    ADD COLUMN RequireSignedRequestObject boolean NOT NULL DEFAULT false,
    ADD COLUMN DPoPBoundAccessTokens boolean NOT NULL DEFAULT false,
    ADD COLUMN TlsCertBoundAccessTokens boolean NOT NULL DEFAULT false;
```

### TLS の暗号スイートを絞る（FAPI。#369）

**FAPI 2.0 で使うなら、TLS 1.2 の暗号スイートを、BCP 195 が勧めるものだけにする**
（FAPI 2.0 Security Profile §5.2.2 の 1「servers shall only permit the cipher suites recommended in [BCP195]」・§5.2.3 の 2）。
**MPAS のコードと設定（`appsettings.json`・`app.config`）では決まらない。配備の TLS の設定で絞る。**
OS・TLS の終端の既定のままだと、CBC のスイート（`TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384` など）も受け付ける
（適合性テストの `RequireOnlyBCP195RecommendedCiphersForTLS12` が FAILED になる。#369）。

| 許すもの（TLS 1.2。RFC 9325 §4.2） | OpenSSL の名前 |
|---|---|
| `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` | `ECDHE-ECDSA-AES128-GCM-SHA256` |
| `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | `ECDHE-RSA-AES128-GCM-SHA256` |
| `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` | `ECDHE-ECDSA-AES256-GCM-SHA384` |
| `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` | `ECDHE-RSA-AES256-GCM-SHA384` |

- **TLS 1.3 のスイートは、絞らなくてよい**（どれも AEAD）。**TLS 1.1 以前は断る**
- **サーバ全体に効く**（FAPI でないクライアントにも効く）。いまのブラウザ・HTTP クライアントは、どれも上の組を話す
- サーバ証明書が RSA なら、使われるのは RSA の 2 つ（ECDSA の 2 つは、ECDSA の証明書のときに使われる）

| 配備 | 絞る所 |
|---|---|
| **net10.0 版（Linux・Kestrel が TLS を終端）** | **OpenSSL の設定**（下の例）。.NET は、`CipherSuitesPolicy` を指定しなければ、OpenSSL の設定に従う。**環境変数 `OPENSSL_CONF` で、その設定ファイルを指す** |
| **net10.0 版（Windows・Kestrel / IIS）・net48 版（IIS）** | **Windows（Schannel）の設定**（グループ ポリシーの「SSL 暗号の順位」、PowerShell の `Disable-TlsCipherSuite`・`Enable-TlsCipherSuite`）。**マシン全体に効き、OS の再起動が要る** |
| **リバース プロキシで TLS を終端** | **プロキシの設定**（nginx なら `ssl_protocols TLSv1.2 TLSv1.3;` と `ssl_ciphers` に上の OpenSSL の名前） |

```ini
# OpenSSL の設定の例（Linux。適合性テストの OP は container/CTS/tls/openssl.cnf でこれを使う）
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.2
CipherString = ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
```

- **OpenSSL の設定は、そのプロセスが外へ出す TLS**（Back-Channel Logout の POST、`jwks_uri`・`sector_identifier_uri` の取得、ID 連携）**にも効く。** 相手が上の組を話さないと繋がらない
- **確かめ方**：`openssl s_client -connect <ホスト>:<ポート> -tls1_2 -cipher ECDHE-RSA-AES256-SHA384` が `handshake failure` で断られ、
  `-cipher ECDHE-RSA-AES128-GCM-SHA256` が繋がること
- **アプリで絞る形（Kestrel の `CipherSuitesPolicy`）は入れていない**（#369 で見送った。Linux・macOS でしか効かず、Windows では例外になる。OpenSSL の設定と役割が重なる）

### pairwise の Sector を `sector_identifier_uri` で決める（#364）

**動的登録（RFC 7591）で `sector_identifier_uri` を付けると、pairwise の登録では、`sub` の Sector が、その URL のホストになる**（OIDC Core 1.0 §8.1）。**public の登録では使わない**（Sector は `client_id`。同じホストの public と pairwise が混ざると、先に記録された `sub` が他方に返るため）。
**同じホストの `sector_identifier_uri` で登録したクライアント同士は、同じ利用者に同じ `sub` を返す**（同じ RP の複数のクライアント）。
**付けなければ、Sector は `client_id`**（以前どおり。クライアントごとに `sub` が変わる）。経緯は [`ANALYSIS-IdP.md`](programs/ANALYSIS-IdP.md) の D-14。

| | |
|---|---|
| **登録のときに確かめる** | **その URL を取りに行き、中身（`redirect_uri` を並べた JSON の配列）に、登録する `redirect_uris` がすべて在ることを確かめる**（OIDC Registration 1.0 §5）。**無い・読めない・`https` でないなら `400` ＋ `invalid_client_metadata`**（読めない・無いは同じ文言。**リダイレクトで別の URL から返った中身も「読めない」**）。**`redirect_uris` の無い登録（client_credentials・ROPC だけなど）では受けない**（突き合わせる値が無いため）。**ループバックだけ `http` を許すのは、§2・§5 の `https` の MUST からの逸脱**（`jwks_uri` と同じ扱い。開発と試験のため） |
| **取りに行く上限** | 10 秒・64KB（`SectorIdentifierProvider`） |
| **`PUT`（RFC 7592）** | **全置換**（省いたら消える）。**ホストを変えたり省いたりすると Sector が変わり、そのクライアントの `sub` が変わる。** **以前に発行した `sub`（その `sub` のトークン・`id_token_hint`）は、新しい Sector では利用者に引けなくなる**（RP から見ると別人になる。`subject_type` を変えたときも同じ）。**読んで直して返せば（`GET` の応答をそのまま戻せば）、値は残る** |
| **クライアント登録の画面** | **欄を出さない**（画面の保存では取りに行って確かめられないため）。**保存しても、動的登録で入れた値を持ち越す** |
| **設定ファイル**（`OAuth2ClientsInformation`） | **`sector_identifier_uri` を書ける**（配備の管理者が書くので、**取りに行かない**） |
| **Sector の値** | **`host:` ＋ ホスト名**（`client_id` の Sector と名前を分ける）。**ホスト名は 251 文字まで**（Sector の列が 256 文字）。**クライアント登録の画面では、`host:` で始まる `client_id` を作れない**（作れると、別の RP の Sector と同じになる） |
| **`redirect_uris` のホストが複数のとき** | **`sector_identifier_uri` を求めない**（Sector が `client_id` なので、§8.1 の前提に当たらない） |

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。**既存の行は NULL（＝ 以前どおり `client_id` が Sector）になる。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [SectorIdentifierUri] [nvarchar](512) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("SectorIdentifierUri" NVARCHAR2(512) NULL);
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN SectorIdentifierUri varchar(512) NULL;
```

### 外部の `request_uri` を取りに行ってよい先 — `request_uris`（#374）

**動的登録（RFC 7591）と構成ファイル（`OAuth2ClientsInformation` の `request_uris`。空白区切り）で、認可要求の `request_uri` に使ってよい外部の URL を登録できる**（OIDC Registration 1.0 §2）。

| | |
|---|---|
| **登録のときに確かめる** | **絶対 URI で、`https` と行き先のアドレス（`OutboundUrlPolicy`。#376）**。**5 件まで**（`Const.MaxCountOfRequestUris`）。**登録のときは取りに行かない** |
| **`PUT`（RFC 7592）** | **全置換**（省いたら消える） |
| **クライアント登録の画面** | **欄を出さない。保存しても、持ち越す**（`sector_identifier_uri` と同じ） |
| **`/authorize` で取りに行く** | **登録した URL だけ**（`#` から後ろを除いて完全一致。無ければ `request_uri_not_supported`）。**`#` から後ろ（RP が中身の変わり目に付ける印。OIDC Registration 1.0 §2）は照合にも検証にも使わない**（取りに行くのは毎回で、控えないため）。**専用の HttpClient**（`sector_identifier_uri` と同じ。リダイレクトを追わない・**10 秒・64KB**）。**`/ros` と同じ検証**（署名したものだけ）をして `urn:` に預け、**その `urn:` の認可の URL へ送り直す**（サインイン・再認証の往復で取りに行き直さない） |
| **行き先の判定** | 下の `OutboundUrlPolicy` と同じ。**net48 版は、名前解決した結果の判定（1 分控える）に留まる**（接続の時点の判定は net10.0 版だけ） |
| **取りに行く回数** | **登録した URL を知っていれば、匿名の `/authorize` のたびに取りに行き、`urn:` を 1 件預ける**（`/ros` が匿名で預かるのと同じ。預かりは寿命で消える）。**絞るなら、送信元ごとのレート制限**（`RateLimitPerIpPermits`。#305） |

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。**既存の行は NULL（＝ 外部の `request_uri` は使えない。以前どおり）。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [RequestUris] [nvarchar](2000) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("RequestUris" NVARCHAR2(2000) NULL);
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN RequestUris varchar(2000) NULL;
```

### クライアントが登録した URL へ取りに行く先 — `OutboundUrlAllowLoopbackHttp`・`OutboundUrlAllowedHosts`（#376）

**動的登録で OP が取りに行く URL（`jwks_uri`・`sector_identifier_uri`）は、行き先のアドレスでも絞る。**
**以前はスキーム（`https` か、ループバックの `http`）しか見ておらず、登録できる相手が、OP の内側のアドレスへ要求を出させられた。**

| キー | 既定 | |
|---|---|---|
| `OutboundUrlAllowLoopbackHttp` | **`false`** | **`true` で、ループバック（`http` を含む）へも取りに行く。** **開発と試験の配備だけで使う**（OIDC Registration 1.0 §2・§5 の `https` の MUST からの逸脱）。**E2E は `test.ps1` が環境変数で開ける**（静的配信の足場は `http://localhost:44305`） |
| `OutboundUrlAllowedHosts` | **空** | **内部のアドレスに解決されても取りに行ってよいホスト名**（カンマ区切り。大文字小文字を問わない）。**スキームの判定（`https`）は外さない。** **適合性テストは `container/CTS` が `localhost.emobix.co.uk` を渡す**（Conformance Suite はコンテナ網の内部のアドレスに居る） |

- **内部のアドレス**：ループバック・プライベート（`10/8`・`172.16/12`・`192.168/16`）・CGNAT（`100.64/10`）・リンクローカル（`169.254/16`。クラウドのメタデータの口）・文書化用・未指定・マルチキャストなど、IPv6 の同じ種類（`fc00::/7`・`fe80::/10` など）、IPv4 を写した・持つ IPv6（中の IPv4 で判定する NAT64・6to4 など）。一覧は `OutboundUrlPolicy.IsInternalAddress`
- **名前解決の時間の上限は 5 秒**（過ぎたら、名前解決できないとして断る）
- **判定の結果は、URL ごとに 1 分控える**（断った結果も。`RemoteJwkSetStore` の取り直しの下限と同じ）。**設定を変えても、控えが切れるまでは前の判定が効く**
- **名前解決した結果が 1 つでも内部のアドレスなら断る。** **名前解決できなければ断る**
- **掛ける所**：登録の検査（`invalid_client_metadata`）、登録のときに温める前、起動のときに温める前、クライアント認証で `jwks_uri` を取り直す前（**登録の後で名前解決の結果が変わっていれば、鍵が無いのと同じ扱い**）
- **`sector_identifier_uri` は専用の HttpClient で取りに行く**：**リダイレクトを追わない**。**net10.0 版は接続の時点のアドレスでも判定する**（判定の後に名前解決をやり直して、行き先を変えられないように）。**net48 版は名前解決した結果の判定に留まる**（`HttpClientHandler` に接続の時点の口が無い）。**プロキシ（`UseIntranetProxy`）を通すときも、取りに行く前の判定に留まる**
- **`jwks_uri` も専用の HttpClient で取りに行く**（#405。Open棟梁 の `RemoteJwkSetStore` に、呼び出しごとに渡す。OpenTouryo#718）。**`sector_identifier_uri` と同じく、リダイレクトを追わず、net10.0 版は接続の時点のアドレスでも判定する**。**取りに行く所**：登録のときに温める、起動のときに温める、クライアント認証などで知らない `kid` の鍵を取り直す・背景で補充する。**ID 連携の上流の `jwks_uri`（運用者が設定する）は、共有の HttpClient のまま**（下の表）
- **ID 連携の上流の URL は対象外**（運用者が設定するもの）
- **Back-Channel Logout の URL は、動的登録したクライアント（`registration_access_token` を持つ登録）のものだけが対象**（#426。登録の検査と、送る前。**送るときは、この判定の HttpClient**（プロキシの組は `ProxyForClientRegisteredUrls`）。**管理画面・設定ファイルだけで登録したクライアントは対象外**で、今までどおりイントラネットの RP へも送る）

> **既定が閉じたので、内部のアドレスの `jwks_uri`・`sector_identifier_uri` を使っている配備は、`OutboundUrlAllowedHosts` に足すこと。**
> **`jwks_uri` は、リダイレクトを追わなくなった**（#405）。**リダイレクトを返す `jwks_uri` を登録している RP は、最終の URL を登録し直すこと**（登録・`PUT` は `invalid_client_metadata` で断られ、登録済みのものは鍵を読めなくなる）。**プロキシは `ProxyForClientRegisteredUrls` の組になり、組のプロキシが無ければ OS の既定のプロキシも使わない**（以前は `ProxyForIdFederation`。既定はどちらも `Intranet`）
> **ループバックの `jwks_uri` で試していた開発の手元は、`OutboundUrlAllowLoopbackHttp=true` にすること。**
> **net10.0 版は、設定ファイルに無いキーを環境変数だけでは足せない**（2 節）。**キーをファイルに書いてから、環境変数で上書きする**（`container/CTS` は手元の `appsettings.json` をマウントする）

### OP が外へ出す要求の上限 — `OutboundHttpTimeoutSeconds`・`OutboundHttpMaxResponseBytes`（#375）

**共有の HttpClient（`OAuth2AndOIDCClient.HttpClient`）に、時間と応答の大きさの上限を掛ける。**
**Open棟梁 の部品（`jwks_uri` の `RemoteJwkSetStore`・ID 連携の `OAuth2AndOIDCClient`・`SAML2Metadata`）は、要求ごとの上限を持たず、この HttpClient の設定に任せる。**
**以前は何も設定しておらず、.NET の既定（100 秒・大きさの上限なし）だった**ので、応答の遅い・大きな `jwks_uri` を登録されると、登録の要求や起動のときの温めが長く待たされ、メモリも使われた。

| キー | 既定 | |
|---|---|---|
| `OutboundHttpTimeoutSeconds` | **30** | 時間（秒）。**遅い上流（ID 連携の相手）を使う配備は延ばす** |
| `OutboundHttpMaxResponseBytes` | **1048576**（1MB） | 応答の本文の大きさ（バイト）。**超えた応答は、取得の失敗になる。** 大きな SAML のメタデータを読む配備は広げる |

- **掛ける所**：共有の HttpClient（`Helper` が作る。設定の値）、起動のときの HttpClient（`Program.Main`・`Global.asax`。**設定を読む前なので既定の値**。`Helper` が作り直すまで）、クライアントが登録した URL を取りに行く専用の HttpClient（#376）
- **要求ごとに短い上限を持つ口は、そちらが先に効く**：Back-Channel Logout の POST（10 秒）、`sector_identifier_uri`（10 秒・64KB）
- **Session Management・Front-Channel Logout は、ブラウザが出す要求**で、OP のサーバは要求を出さない
- **メール・SMS・FCM は、それぞれの部品の上限による**（この設定は効かない）
- **`WebAPIHelper`（外部ログインの WebAPI。いまは呼ばれていない）の HttpClient には掛けていない**

### OP が外へ出す要求の分類と、分類ごとのプロキシ — `ProxyFor*`（#406）

**OP が外へ出す要求を分類し、分類ごとに、プロキシの組（`Internet`・`Intranet`・`Debug`）のどれを使うかを選べる。**
**以前は、1 つの共有の HttpClient（`Intranet`）が、インターネットの宛先（RP が登録した URL・Back-Channel Logout）と、内部の宛先（ID 連携の上流・自己テスト）を兼ねていた。**

#### 要求先の分類（マトリックス）

| 分類 | 例 | HttpClient | プロキシの組（設定。既定） | クライアント証明書 | リダイレクト | 時間・大きさ（#375） | 行き先の制限（#376） |
|---|---|---|---|---|---|---|---|
| **ID 連携の上流・自己テスト** | 上流のトークン・UserInfo・Discovery・`jwks_uri`・SAML のメタデータ、自分自身（`localhost`）の口 | 共有（`Helper`） | `ProxyForIdFederation`（`Intranet`） | **持つ**（OP がクライアントとして使う） | **追わない**（#653。以前は追った） | 30 秒・1MB | なし（運用者が設定する宛先） |
| **RP が登録した URL**（動的登録） | `sector_identifier_uri`・`jwks_uri`（#405。以前は上の共有の HttpClient で、組も `ProxyForIdFederation`）・外部の `request_uri` | 専用（`OutboundUrlPolicy`） | `ProxyForClientRegisteredUrls`（`Intranet`） | 持たない | **追わない** | 30 秒・1MB（`sector_identifier_uri` は 10 秒・64KB） | **あり**（内部のアドレスを断る） |
| **Back-Channel Logout** | RP の `backchannel_logout_uri` への POST | 専用（`BackChannelLogout`） | `ProxyForBackChannelLogout`（`Intranet`） | **持たない**（RP は `logout_token` の署名で OP を確かめる。以前は持っていた） | **追わない**（以前は追った） | 10 秒・1MB | なし（運用者が登録する宛先。動的登録では変えられない。#310） |
| **外部ログイン** | Google・Microsoft のトークン・ユーザー情報 | 認証の部品の handler | `ProxyForExternalLogin`（`Internet`） | 持たない | 部品の既定 | 部品の既定 | なし |
| 通知 | FCM・SMS（Twilio） | 各 SDK | **設定は効かない**（OS の既定のプロキシ） | — | — | 部品の既定 | — |
| メール | SMTP | `SmtpClient` | HTTP のプロキシは関係しない | — | — | — | — |
| （使われていない） | `WebAPIHelper`（外部の WebAPI） | 専用 | `Internet` に固定 | — | — | 掛けていない | — |

- **Session Management・Front-Channel Logout は、ブラウザが出す要求**で、OP のサーバは要求を出さない
- **値**：`Internet`・`Intranet`・`Debug`・**`None`**（大文字小文字を問わない）。**空・読めない値は既定**（以前の振る舞い）
- **組のプロキシが無いとき**（その組の `Use*Proxy` が `false`）は **OS の既定のプロキシ**を使う（net10.0 は環境変数 `HTTPS_PROXY` など、net48 は IE の設定）。**`None` は OS の既定のプロキシも使わない**（直接つなぐ）
  - **例外**：RP が登録した URL の専用の HttpClient は、組のプロキシが無いとき、**OS の既定のプロキシも使わない**（接続の時点のアドレスを判定するため。#376）
- **手元のテスト（E2E）では、何も書かなくてよい。** 手元の設定で `Use*Proxy` が `false` なら、以前と同じく OS の既定のプロキシになる。**`None` が要るのは、組のプロキシを使う配備で、ある分類だけプロキシを通したくないとき**（例：社内のプロキシの配備で、自己テストの `localhost` だけ直接つなぐ。`WebProxy` は既定ではローカルの宛先も迂回しない）
- **起動の直後**：両版とも、設定を読み込んだ直後に共有の HttpClient を作る（`Helper` の初期化）。**以前は、起動のときに裏で `Helper` が初期化されるまで、ID 連携が OS の既定のプロキシ・クライアント証明書なしの HttpClient で送りえた**

> **既定は以前の振る舞い**だが、次の 3 つは変わった。
> - **Back-Channel Logout は、OP のクライアント証明書を出さず、リダイレクトを追わない**
> - **外部ログイン（net48 版）は、`UseInternetProxy=false` のとき、直接ではなく OS の既定のプロキシを使う**（直接つなぐなら `ProxyForExternalLogin=None`）
> - **外部ログイン（net10.0 版）は、`UseInternetProxy=true` のとき、設定のプロキシを使う**（以前は設定を見ず OS の既定）

> **ID 連携の上流・自己テストの共有の HttpClient も、リダイレクトを追わない**（#653。OWASP ASVS 5.0.0 15.3.2）。
> **以前は追い、307・308 なら要求の本文（`client_secret`・認可コード）ごと転送の先へ送り直した。** OP のクライアント証明書も、その先で出しえた。
> Open棟梁 の部品は、OpenTouryo#889 から、追った応答を使わずに断るが、送り直しそのものは、HttpClient を作る側でしか止められない。
> - **上流の URL を移したときは、登録（設定・管理画面）の URL を、転送の後のものに直す**
> - 上流が 3xx を返すと：Token・UserInfo の口は、エラーの画面になる（操作ログに `... response of the ID federation could not be read [upstream: <鍵>].`）。Discovery は「分からない」になり、`iss` の無い認可応答も受ける（上流が止まっているときと同じ。#549）。**上流の Discovery の URL が転送する配備（http から https への転送など）では、以前は追って取れた `authorization_response_iss_parameter_supported` が取れなくなり、RFC 9207 §2.4 の `iss` の強制が黙って効かなくなる。** 上流が `iss` を返すなら、上流の登録の `require_authorization_response_iss`（単数キーは `IdFederationRequireAuthorizationResponseIss`）を `true` にして、Discovery に頼らずに求める。`jwks_uri`・SAML のメタデータは、取れない扱いになる（OpenTouryo#888 と同じ）
> - 自己テストの口（`localhost`）も追わない

### OP が外へ出す要求で、相手の証明書の失効を確かめるか — `CheckCertificateRevocationFor*`（#618）

**要求先の分類ごとに（上の表と同じ分類）、相手の TLS の証明書の失効（CRL・OCSP）を確かめるかを選べる。**
**以前は、どの HttpClient も確かめていなかった**（.NET の既定）。失効した証明書を持つ相手（鍵が漏れた RP・上流）にも、つないで送った。

| 分類 | 設定（既定は空＝確かめない） |
|---|---|
| ID 連携の上流・自己テスト（共有の HttpClient） | `CheckCertificateRevocationForIdFederation` |
| RP が登録した URL（`jwks_uri`・`sector_identifier_uri`・外部の `request_uri`） | `CheckCertificateRevocationForClientRegisteredUrls` |
| Back-Channel Logout | `CheckCertificateRevocationForBackChannelLogout` |
| 外部ログイン（Google・Microsoft。使われていない `WebAPIHelper` も） | `CheckCertificateRevocationForExternalLogin` |

- **値は `true` だけが確かめる**（大文字小文字・前後の空白を問わない）。**空・`false`・読めない値は確かめない**（既定。以前の振る舞い）
- **確かめると、次の相手には繋がらない**
  - **失効した証明書の相手**（`AuthenticationException`。net10.0 は理由に `Revoked` が出る。両版で確かめた）
  - **失効の状態が分からない相手**（CRL・OCSP に届かない網、失効の情報を出さない社内の CA の証明書）。**入れる前に、相手の証明書の CRL・OCSP に、OP のサーバから届くかを確かめる**（推測。.NET の既定の振る舞い）
- **自己署名の証明書（localhost の開発用の証明書など、それ自体がルートの証明書）は、確かめても繋がる**（ルートは失効を確かめない。E2E の上流で確かめた）
- **インターネットの宛先（RP が登録した URL・Back-Channel Logout・外部ログイン）には、入れることを勧める**。社内の CA の上流・自己テストは、CRL・OCSP に届くなら入れる
- **失効の問い合わせの分の時間は、要求の上限（`OutboundHttpTimeoutSeconds`。#375）の中で使う**
- **メール・SMS・FCM には効かない**（それぞれの部品の既定）。**起動の直後に一時的に使う HttpClient にも掛けない**（設定を読む前。すぐに共有の HttpClient に置き換わる）

### `redirect_uri` の記号

`test_self_code` / `test_self_token` は URL ではなく**記号**である。
サーバが `CmnEndpoints.GetRedirectUriFromConstr` で実 URL に解決する。

```
test_self_code        → OAuth2ClientEndpointsRootURI + OAuth2AuthorizationCodeGrantClient_Account
test_self_token       → OAuth2ClientEndpointsRootURI + OAuth2ImplicitGrantClient_Account
test_self_logout      → OAuth2ClientEndpointsRootURI + /Home/Index（post_logout_redirect_uri 用。#232）
```

| | |
|---|---|
| **新規登録** | `redirect_uri_code` の**既定が `test_self_code`** になっている。そのまま動作確認できる |
| **動作確認の後** | **自分の RP の折り返し先に書き換える**（**空白区切りで n 件書ける**。#306。4 節） |

> **`test_self_code_manage` という記号も在った**（C-10）。
> **管理画面の「トークンを取る」の折り返し先**で、**新規登録の既定**でもあった。
> **その画面は廃止された**ので、**記号ごと落とし、既定を `test_self_code` に戻した。**
>
> **その前には、この URL だけ「登録を確かめずに通す」分岐が `CheckRedirectUri` に在った**（C-10）。
> **`IsLockedDownTestEndpoints` の対象外で、本番で閉じられなかった**ので、分岐を消した。
> **分岐が無いことは、いまも `RT-C10.1` が測っている。** **例外は無い。**

**`OAuth2AuthorizationServerEndpointsRootURI` ではなく `OAuth2ClientEndpointsRootURI` を使う。**
既定では同じ値だが、変えるときは両方見ること。

### `redirect_uri` は、登録値と 1 文字も違っていてはならない（#263）

**照合は単純文字列比較である**（RFC 6749 §3.1.2.3 が指す RFC 3986 §6.2.1 /
OIDC Core §3.1.2.1 の exact match）。**大文字小文字も、末尾の `/` の有無も区別する。**

```
登録 : https://rp.example.com/Callback
要求 : https://rp.example.com/callback   → 通らない（invalid_request）
要求 : https://rp.example.com/Callback/  → 通らない（invalid_request）
```

**#263 より前は、大文字小文字を無視していた**（`ToLower()` 同士で比べていた）。
**登録と大文字小文字が違う `redirect_uri` を送っている RP は、認可に失敗するようになる。**
**登録どおりに送っている RP には影響しない。**

> **`post_logout_redirect_uri` は、#232 の時点から同じ比較である**（`StringComparison.Ordinal`）。
> **`redirect_uri` だけが揃っていなかったので、揃えた。**

### CORS — ブラウザから叩ける口を絞る（#265）

**口の性質ごとに CORS を分けている。** **両系統で同じ振る舞い**である
（仕組みは違う。net10.0 版はポリシー、net48 版は Web API の属性）。

| 口 | 方針 |
|---|---|
| `.well-known/openid-configuration` / `jwkcerts` / `samlmetadata` | **常に全開**（公開情報。RP の検出に使う） |
| `/userinfo` / `/token` / `/SetDeviceToken` / `/ciba_result` / `/2fa_result` | **許すオリジンだけ** |
| `/revoke` / `/introspect` / `/device_authz` / `/ciba_authz` / `/par` / `/ros` | **CORS を付けない**（ブラウザから叩く口ではない） |

**`Access-Control-Allow-Credentials` は付けない**（Cookie は飛ばない）。

#### クライアント単位で書ける — `web_origins`（#266）

**クライアント登録に `web_origins` を書くと、そのオリジンだけが許される。**
**構成ファイルと画面（`/Manage/AddSaml2OAuth2Data`）の両方**で使える。

```json
"web_origins": "https://spa.example https://spa2.example:8443"
```

| | |
|---|---|
| **書いたとき** | **その値だけ**（`redirect_uri_*` からは導出しない） |
| **空のとき** | **`redirect_uri_*` から導出**（下記） |
| **効く範囲** | **public クライアントのみ**（`client_secret` を持たないもの） |

> **Keycloak の Web origins、Auth0 の `web_origins`、
> Duende IdentityServer の `AllowedCorsOrigins` に相当する。**

#### 空なら、`redirect_uri` から導く

**設定を書かなくてよい。**
**public クライアント（`client_secret` を持たないもの）の `redirect_uri_*`**
から、オリジンを取る。**構成ファイルと画面登録の両方を見る**（#266）。

```json
"AuthenticationDevice_Web": { "redirect_uri_code": "http://localhost:5610/" }
```

→ **`http://localhost:5610` が許される。**
**`http` / `https` 以外の `redirect_uri`**（Android / iOS 版の `AuthenticationDevice` の `com.opentouryo:/oauthredirect` など）**は、オリジンにならない。**

**SPA の `redirect_uri` は、必ずその SPA のオリジン上にある**ので、
**クライアントを登録すれば、CORS のための作業は要らない。**

> **Keycloak の Web origins の既定値 `+`（Valid Redirect URIs のオリジンを使う）と、
> Entra ID の SPA プラットフォームと同じ考え方**である。

**記号（`test_self_code` など）は解決してから取る。**
**カスタム スキーム**（`com.opentouryo:/oauthredirect`）**は落とす** — ブラウザの話ではないため。

#### `CorsAllowedOrigins` — 導出で拾えないものを足す（任意）

```json
"CorsAllowedOrigins": "https://spa.example https://spa2.example:8443"
```

- **区切りは空白かカンマ。** **末尾の `/` は付けない**（CORS の比較はオリジン同士）
- **`*` は書かない。** 落とすので許可されず、`ProductionCheck` が警告する
- **画面から登録した SPA も、導出に含まれる**（#266）。**ここに足す必要は無い。**
  `CorsAllowedOrigins` は、**どちらの登録にも書けないものを足すための口**である

#### 影響しないもの

| | 理由 |
|---|---|
| **サーバサイドの Web RP**（confidential） | `/token` は**サーバ間**で呼ぶ。ブラウザがするのは `/authorize` への遷移と戻りだけ |
| **ネイティブ / デスクトップ / モバイル** | **CORS を課すのはブラウザ**で、HTTP スタック直叩きは `Origin` を送らない |
| **同一オリジンの呼び出し** | **CORS は、別オリジンのときだけ働く。** 自己テスト画面からの呼び出しは、既定では同一オリジン |

> **WebView / Electron / Cordova / Flutter Web は、ブラウザ実行なので対象**である。
> 同梱の認証デバイスの web ビルドがこれに当たる（`AuthenticationDevice_Web` の登録から導出される）。

> **許可オリジンはキャッシュしない**（#271）。**毎回作るので、登録の変更が即座に効く。**
>
> 以前は 60 秒のキャッシュを持ち、保存時に捨てていた（#266）。
> **捨てられない経路が 2 つあった** — **複数インスタンスの他のインスタンス**と、
> **利用者の削除（`UsersAdmin`）で登録が FK で消える場合**である。
> **後者は、消した登録のオリジンが最長 60 秒許され続けるということである。**
>
> **引くのは `Origin` 付きの要求のときだけ**で、**読むのは URI 関連の 6 列だけ**（#270）。
> **公開情報の口は全開なので、この一覧を引かない。**

### 認証デバイスのクライアント — `AuthenticationDeviceClientIds`（#294）

**認証デバイス用の口（`/SetDeviceToken`・`/ciba_result`・`/2fa_result`）は、ここに挙げたクライアントに発行した
アクセス トークンだけを受ける。** client_id をカンマ（または空白）で区切って書く。

```
"AuthenticationDeviceClientIds": "3e8a76afc7ff4924bb4e83582f8304a1,aad529f7f9b6428a84c59ac15aef0cdb",          appsettings.json
<add key="AuthenticationDeviceClientIds" value="3e8a76afc7ff4924bb4e83582f8304a1,aad529f7f9b6428a84c59ac15aef0cdb" />   app.config
```

- **未設定・空なら、同梱の認証デバイス（Android / iOS 版の `AuthenticationDevice` と、web 版の `AuthenticationDevice_Web`）の client_id に倒す**（既存の配備にはこのキーが無い）
- **`Native_Application` は認証デバイスではない**（FrontendTemplates の Flutter の登録）ので、ここには挙げない
- **認証デバイスを別の client_id で登録したなら、その client_id を書く**（書かないと、端末の登録も承認も 401 になる）
- **以前は発行先を見ておらず、利用者が同意したどの RP のトークンでも通った**（`ANALYSIS-IdP.md` の C-55）

### 動的クライアント登録（RFC 7591 / 7592）— `EnableDynamicClientRegistration`（#307 の段階 1〜5-a）

**クライアント登録を WebAPI で行う。** **既定は無効**で、**開けると `/register` が出来る。**

```jsonc
// net10.0（appsettings.json）
"EnableDynamicClientRegistration": "false",   // **既定は false**（口そのものを張らない）
"DcrRegistrationEndpoint": "/register",       // 未設定・空なら /register
"DcrAccessTokenExpireTimeSpanFromSeconds": "300"  // 未設定・0 以下なら 300 秒
```

```xml
<!-- net48（app.config） -->
<add key="EnableDynamicClientRegistration" value="false" />
<add key="DcrRegistrationEndpoint" value="/register" />
<add key="DcrAccessTokenExpireTimeSpanFromSeconds" value="300" />
```

| | |
|---|---|
| **無効のとき** | **経路を張らない**（`404`）。**Discovery に `registration_endpoint` を出さない**。**専用 scope も広告しない** |
| **有効のとき** | `POST <DcrRegistrationEndpoint>` が開き、**Discovery に `registration_endpoint` が載る** |

**`IsLockedDownTestEndpoints` の対象ではない** — **これは本番で使う口**である。
**テスト用の口（`/TestHybridFlowWebAPI` ほか）とは別に、このキーで開閉する。**

#### 叩くには、専用 scope のアクセス トークンが要る

**この口は Bearer で守られている**（`/userinfo` と同じ形）。
**`client_registration` という専用の scope を持つトークンだけが通る**（無ければ `403`）。

**取り方は 2 つある**（#307 の段階 5-b で `client_credentials` を足した）。

```
# (1) client_credentials — **利用者のパスワードが要らない**（CI / IaC 向き）
POST /token
grant_type=client_credentials&client_id=<管理 API 用>&client_secret=<秘密>
&scope=client_registration

# (2) ROPC — **登録の所有者として入る**（段階 1 からの経路）
POST /token
grant_type=password&client_id=<管理 API 用>&client_secret=<秘密>
&username=<登録の所有者>&password=<パスワード>&scope=client_registration
```

| | |
|---|---|
| **`client_credentials` を推す** | **利用者のパスワードを CI に置かない。** **`EnableResourceOwnerPasswordCredentialsGrantType` を開けなくてよい**（OAuth 2.1 で外れたグラント） |
| **`client_credentials` は細い道で通る** | **`EnableDynamicClientRegistration` が true なら、`EnableClientCredentialsGrantType` が false でも、この scope のときだけ通る** — **「CI から登録を作る」ために、グラント全体を開けさせない**ためである（**専用 scope が出ない要求は `unsupported_grant_type`**） |
| **ROPC も残す** | **既存の配備を壊さない。** **ROPC で取るなら `EnableResourceOwnerPasswordCredentialsGrantType` も開ける** |
| **トークンは絞られる** | **どちらの経路でも、scope は `client_registration` 1 本だけ**になり（他を一緒に要求しても外す）、**有効期限は `DcrAccessTokenExpireTimeSpanFromSeconds`**（配備ぜんたいの 360 分ではない） |
| **Discovery** | **動的登録が有効なら `grant_types_supported` に `client_credentials` が載る**（**口が受け付ける事実**）。**「その scope しか出ない」ことは Discovery では表せない** |

##### 所有者は、どう決まるか（#307 の段階 5-b）

**作られる登録の所有者は、トークンから決まる。**

| トークン | 所有者 |
|---|---|
| **ROPC**（利用者が居る） | **`sub` の利用者**（**`aud` と組で引く** — `sub` は PPID になり得る） |
| **`client_credentials`**（利用者が居ない） | **認証したクライアントの所有者**（下の表） |

| 認証したクライアントの出どころ | 所有者 |
|---|---|
| **構成ファイル**（`OAuth2ClientsInformation`） | **`owner` 属性**（**利用者名**）の利用者 |
| **登録の表**（`Saml2OAuth2Data`） | **`OwnerUserId`**（`Users.Id`） |

**どちらも決まらなければ `403` ＋ `access_denied`** である。

| 決まらない場合 | |
|---|---|
| **`owner` を書いていない構成ファイルのクライアント** | **配備全体のもの**で、1 人の持ち物ではない |
| **`owner` の利用者が居ない** | **設定の誤り**（**利用者名を変えた後に直し忘れた**ときも、ここ） |
| **所有者の無い登録**（E2E の種データ） | **`OwnerUserId` が空** |

> **`401` ではなく `403` である。** **トークンは正しい**ので、
> **`401`（取り直せ）では誤誘導になる。**
>
> **見分けは `sub` でしている** — **`client_credentials` のトークンは `sub` にクライアント名が入る。**
> **同じ名前の利用者が居ても、その利用者の `sub` にはならない**（#294。以前はなっていた）。
> **そこまで確かめるのは、「利用者が消えたトークン」を
> クライアントの所有者に付け替えないため**である（**別人の持ち物として登録が増えてしまう**）。

> **構成ファイルが「名前」なのは、人が書く物だから**である（`Users.Id` は書けない）。
> **利用者名を変えたら、設定も直すこと。**
> **登録の表の側は id なので切れない**（段階 5-a-1 でそう移した）。

> **専用 scope は、登録に明記したクライアントにしか出さない。**
> **他の scope の「登録が無ければ制限しない」とは、逆の倒し方である** —
> **登録を作れる強い権限なので、既定で持たせてはならない。**
>
> **配るのは、構成ファイル（`OAuth2ClientsInformation` の `scope`）か**
> **管理画面（`/Manage/AddSaml2OAuth2Data` の `scope`）からだけ。**
> **動的登録で `client_registration` を登録しようとすると `invalid_client_metadata` で断る**
> （**自分と同じ強さの権限を、自分で配らせない**）。
> **`auth`（同意画面を出さない）も同じく断る**（#294。**同意を求めるかを、自分で決めさせない**）。

#### 1 利用者 n クライアント（#307 の段階 5-a）

**1 人が、いくつでも登録できる。** **上限は設けていない。**

```
POST /register   →  201（1 件目）
POST /register   →  201（2 件目。**別の client_id / client_secret / registration_access_token**）
```

**段階 1 では 2 件目を `403` ＋ `access_denied` で断っていた。**
**絞っていたのは仕様の要求ではなく、器の都合である。**

| | 段階 1 〜 4 | 段階 5-a |
|---|---|---|
| **所有者の置き場所** | **`Users.ClientID`**（**利用者の行に 1 枠**。NOT NULL ＋ 一意索引） | **`Saml2OAuth2Data.OwnerUserId`**（**登録の行ごと**。`Users.Id` を指す） |
| **外部キー** | `Saml2OAuth2Data.ClientID` → `Users.ClientID` | **`Saml2OAuth2Data.OwnerUserId` → `Users.Id`**（`ON DELETE CASCADE`） |
| 1 人が持てる件数 | **1 件**（2 件目は `403`） | **n 件** |
| 上限 | — | **無い**（**洪水はレート制限で受ける**。#305 の段階 3。口の名前 `register`） |

**1 対 n にするには、結び付きを「n の側」に持たせる**（**1 の側には n 個置けない**）。
**それが「所有者の置き場所を移す」ということ**である。

> **`Users.ClientID` は、列ごと落とした。**
> **残して未使用にすると、DDL と食い違う**（**列が無いのに `INSERT` が書く**）。
> **`ApplicationUser.ClientID` のプロパティも落とした。**

##### 落としたことで、2 つの歪みが消えた

| | |
|---|---|
| **「宙に浮いた `client_id`」** | **`ApplicationUser.ClientID` の既定値が毎回 `Guid.NewGuid()`** だったので、**登録の無い利用者にも値が入っていた**。**`Register` がそれを掃除していた** |
| **「`DELETE` で空にできない」** | **NOT NULL ＋ 一意索引 ＋ 外部キー**に当たり、**空にすると `sql` で `DELETE` が `500`** になった（**`mem` では出なかった**。#307 の段階 2 で踏んだ） |

##### 所有者は `Users.Id` で持つ（名前ではない）

| 列 | 中身 | 役 |
|---|---|---|
| **`OwnerUserId`** | **`Users.Id`** | **所有者の鍵。** **利用者名を変えても切れない** |
| `ClientName` | **所有者の利用者名** | **ラベル。** `Helper.GetClientName` が「登録が在るか」の判定と、`client_credentials` の `sub` に使う |

**`OwnerUserId` は空のことがある。**

| | |
|---|---|
| **E2E の種データ**（#264） | **所有者を持たない**（**構成ファイルのクライアントと同じ立場** ＝ 配備全体のもの） |
| 移行中の行 | **`UPDATE` で埋め損ねた行**（下の移行手順） |

> **以前は、種データのクライアント 1 件につき利用者 1 人を作っていた** —
> **外部キーを満たすためだけ**である。**張り替えたので、その利用者はもう作らない。**

##### 管理画面は、n 件を並べる（段階 5-a-2）

**`/Manage/Saml2OAuth2DataList` が、自分の登録を並べる**（`Saml2OAuth2DataProvider.GetByOwner`）。

| 画面 | 役 |
|---|---|
| **`/Manage/Index`** | **件数 ＋ 一覧への導線 1 本**（**ここでは追加も削除もしない**） |
| **`/Manage/Saml2OAuth2DataList`** | **一覧。** **行ごとに「編集」と「削除」** ＋ **「新しいクライアントを登録する」** |
| **`/Manage/AddSaml2OAuth2Data`** | **`?clientId=…` で編集、引数なしで新規**（**従来の 3 回押しは、新規の経路**） |

**一覧に出すのは 4 列**（`client_id` / モード / `redirect_uri`（認可コード）/ **登録の経路**）。

> **`client_secret` は一覧に出さない**（**編集の画面で見せる**）。
> **行の VM は、その値を持っていない** — **出し忘れでは防げない**ので、器ごと分けてある
> （`registration_access_token` も同じ）。
>
> **「登録の経路」は `registration_access_token` の有無で見ている** —
> **動的登録で作られた行は、RP が管理 API（RFC 7592）でも直せる**ことが分かる。

###### 他人の登録に触れないこと

**`clientId` は URL とフォームから来る**ので、**所有者の照合はサーバ側で行う**
（`Saml2OAuth2DataProvider.GetByOwnerAndClientID`）。

| 送られたもの | 画面 |
|---|---|
| **自分の登録の `client_id`** | **編集できる / 消せる** |
| **他人の `client_id`** | **`Error` 画面**（**新規としても開かない** — **他人の行を上書きさせない**） |
| **所有者の無い登録**（構成ファイル発・種データ） | **同じく `Error`**（**配備全体のものなので、1 人の持ち物にしない**） |
| **在りもしない `client_id`** | **同じく `Error`**（**「在るが自分の物でない」と撃ち分けない**） |
| **空の `clientId`**（削除） | **何も消さない**（**先頭 1 件を黙って消さない**） |

**編集では `client_id` を作り直せない。**
**作り直すと別のクライアントになり、更新ではなく新規の登録になる** —
**`registration_access_token` も引き継げないので、管理 API から触れなくなる。**

###### 「その人のクライアント 1 つ」で足りる所

| | |
|---|---|
| **自己テストの「ログイン・ユーザの Client」** | `Helper.GetClientIdByName(利用者名)` |
| **認可ログの `User Account`** | 同上（**ログの 1 行**） |

> **`client_id` の昇順で先頭**を使う（**段階 5-a-2 で並びを決めた**）。
> **`mem` も方言 3 つも同じ順**にしてある（`Saml2OAuth2DataProvider.GetByOwner` の `ORDER BY`）。
> **決めていないと、一覧の行が毎回入れ替わる。**

##### DDL — 既存の配備は、4 つの文を流す（#307 の段階 5-a）

**順番が大事である。** **`2` を先にやらないと、所有者が分からなくなる。**

```sql
-- SQL Server
-- 1. 足す
ALTER TABLE [Saml2OAuth2Data] ADD [OwnerUserId] [nvarchar](38) NULL;
-- 2. **退避**（Users.ClientID を落とす前に、所有者を写す）
UPDATE [Saml2OAuth2Data] SET [OwnerUserId] =
    (SELECT [Id] FROM [Users] WHERE [Users].[ClientID] = [Saml2OAuth2Data].[ClientID]);
-- 3. 外部キーを張り替える
ALTER TABLE [Saml2OAuth2Data] DROP CONSTRAINT [FK.Saml2OAuth2Data.Users_ClientID];
ALTER TABLE [Saml2OAuth2Data] WITH CHECK ADD CONSTRAINT [FK.Saml2OAuth2Data.Users_OwnerUserId]
    FOREIGN KEY([OwnerUserId]) REFERENCES [Users] ([Id]) ON DELETE CASCADE;
-- 4. 最後に、一意索引 → 列
DROP INDEX [ClientIDIndex] ON [Users];
ALTER TABLE [Users] DROP COLUMN [ClientID];
```

```sql
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("OwnerUserId" NVARCHAR2(38) NULL);
UPDATE "Saml2OAuth2Data" SET "OwnerUserId" =
    (SELECT "Id" FROM "Users" WHERE "Users"."ClientID" = "Saml2OAuth2Data"."ClientID");
ALTER TABLE "Saml2OAuth2Data" DROP CONSTRAINT "FK.Saml2OAuth2Data.Users_ClientID";
ALTER TABLE "Saml2OAuth2Data" ADD CONSTRAINT "FK.Saml2OAuth2Data.Users_OwnerUserId"
    FOREIGN KEY("OwnerUserId") REFERENCES "Users" ("Id") ON DELETE CASCADE;
ALTER TABLE "Users" DROP CONSTRAINT "ClientIDIndex";
ALTER TABLE "Users" DROP COLUMN "ClientID";
```

```sql
-- PostgreSQL（引用符なしなので、識別子は小文字に畳まれる）
ALTER TABLE Saml2OAuth2Data ADD COLUMN OwnerUserId varchar(38) NULL;
UPDATE Saml2OAuth2Data SET OwnerUserId =
    (SELECT Id FROM Users WHERE Users.ClientID = Saml2OAuth2Data.ClientID);
ALTER TABLE Saml2OAuth2Data DROP CONSTRAINT FK_Saml2OAuth2Data_Users_ClientID;
ALTER TABLE Saml2OAuth2Data ADD CONSTRAINT FK_Saml2OAuth2Data_Users_OwnerUserId
    FOREIGN KEY(OwnerUserId) REFERENCES Users (Id) ON DELETE CASCADE;
DROP INDEX ClientIDIndex;
ALTER TABLE Users DROP COLUMN ClientID;
```

> :warning: **これは、振る舞いが変わる変更である。**
> **これまで `403` で断っていた 2 件目の登録が、通るようになる。**
> **管理画面から作った登録も、所有者の持ち方が変わる**（**画面の見え方は、まだ同じ**）。

##### 利用者を消したら、その人の登録は全部消える

**新しい外部キーも `ON DELETE CASCADE`** である（**従来と同じ**）。
**`OwnerUserId` が空の登録は残る**（**持ち主が居ないため**。種データがそれ）。

#### 受け付けるメタデータ（RFC 7591 §2）

```
POST /register
Authorization: Bearer <client_registration の AT>
Content-Type: application/json

{ "redirect_uris": ["https://rp.example.com/cb"], "scope": "openid email" }
```

| メタデータ | 扱い |
|---|---|
| **`redirect_uris`**（必須） | **絶対 URI で、フラグメント禁止**（RFC 6749 §3.1.2）。**ワイルドカードは受けない。** **`file` は断り、ネイティブ アプリのカスタム スキーム（RFC 8252）は通す**（#437。読み方は Open棟梁 の `UriOperator.TryCreateAbsoluteUri`。#459）。 **`code` を使う登録は `redirect_uri_code`、`token` / `id_token` を使う登録は `redirect_uri_token` の列に入る**（両方使うなら両方に） |
| **`grant_types`** | **既定は `authorization_code`**（§2）。**この配備が広告しているものだけ** |
| **`response_types`** | **既定は `code`**。**`code` を使うなら `authorization_code`、`token` / `id_token` を使うなら `implicit` が要る**（§2 の対応） |
| `scope` | **`scopes_supported` の範囲内**。**`client_registration` と `auth` は断る** |
| `client_uri` / `contacts` / `software_id` / `software_version` | **保存して返すだけ** |
| `logo_uri` / `tos_uri` / `policy_uri` | **保存して返し、承認の画面（同意・認可の要求から来たサインイン）に出す**（OIDC Registration 1.0 §2。#427。**`client_name` は、識別の名前 `ClientName` ではなく、画面に出す名前の列に入れて出す**。下の「画面に出す名前」。#430）。**動的登録では http・https の絶対 URI に限る**（下の注。#459）。**管理画面・構成ファイルの登録は絶対 URI であることしか見ない**が、**画面には https の絶対 URI だけを出す**（それ以外は出さない） |
| `subject_type` / `id_token_signed_response_alg` | 既にある列に入る（扱えない値は断る） |
| **`token_endpoint_auth_method`** | **4 つとも登録できる**（段階 3）。**`none`（パブリック）も登録できる**（#294）。**`private_key_jwt` は `jwks`、`tls_client_auth` は `tls_client_auth_subject_dn` が要る**（無ければ断る）。**下の「クライアント認証の方法」** |
| **`jwks`** | **受け付ける**（段階 3）。**RSA 1 本 ＋ EC 1 本まで**（列が 1 本ずつ）。**同じ種類が 2 本来たら断る** |
| **`tls_client_auth_subject_dn`** | **受け付ける**（段階 3。RFC 8705 §2.1.2）。**照合は完全一致** |
| **`token_endpoint_auth_signing_alg`** | **受け付ける**（段階 3）。**`RS256` / `ES256`**。**空なら絞らない**（#262） |
| **`jwks_uri`** | **受け付ける**（#309。以前は断っていた）。**`jwks` との併記は断る**（RFC 7591 §2）。**`https` に限り（ループバックだけ `http`）、行き先が内部のアドレスなら断る**（#376）。下の「クライアントの鍵を `jwks_uri` から引く」 |
| **`software_statement`** | **受け付ける**（段階 4）。**信頼する発行者が署名した JWT**で、**主張した値は本文（plain JSON）に勝つ**。**信頼する発行者を 1 件も設定していなければ断る**（`unapproved_software_statement`。従来どおり）。**下の「`software_statement`」** |
| **`post_logout_redirect_uris`** | **ログアウト後の戻り先**（RP-Initiated Logout 1.0 §3.1。配列）。**`redirect_uris` と同じく、絶対 URI でフラグメント禁止**。**さらに `https` に限る（ループバックの `http` だけ許す。空白も断る）**（#426。**Front-Channel Logout の画面が、リンクと `meta refresh` に出す**ため）。**ネイティブ アプリの独自スキーム（`com.example.app:/…`）も断る**（`redirect_uris` は受ける。ネイティブ アプリをログアウトの後に戻したいなら、管理画面で登録する。画面は http・https か同じサイトの相対パスにしか進まないので、独自スキームへは戻らず Home へ進む）。**列 `PostLogoutRedirectUri` に空白区切りで入る**（#426。下の「`post_logout_redirect_uri`」）。**`PUT` で省けば消える** |
| **`frontchannel_logout_uri`** | **ブラウザ経由でログアウトを伝える先**（Front-Channel Logout 1.0 §2）。**`https` のみ（ループバックの `http` だけ許す）**（#426。#310 では受けなかった）。**フラグメント禁止**（§2 の MUST NOT）。**スキーム・ホスト・ポートは、登録した `redirect_uris` のどれかと同じ**（§2 の MUST。**関係の無いサイトを、OP の画面の `iframe` に開かせない**）。**`PUT` で省けば消える** |
| **`backchannel_logout_uri`** | **OP が `logout_token` を POST する先**（Back-Channel Logout 1.0 §2.2）。**`https` で、行き先が内部のアドレスでないこと**（`OutboundUrlPolicy`。`jwks_uri` と同じ判定）。**フラグメント禁止**（§2.2 の MUST NOT）。**送るときも、動的登録したクライアントへは行き先のアドレスを確かめる**（#426。#310 では受けなかった）。**`PUT` で省けば消える** |
| `frontchannel_logout_session_required` / `backchannel_logout_session_required` | **真偽値なら受けるが、保存しない**（**この実装は必ず `iss` と `sid` を付ける**）。**応答では、URL が在るときだけ `true` を返す**（#426） |
| **`client_name`** | **画面に出す名前の列（`ClientDisplayName`）に入れ、応答の `client_name` で返す**（#430。OIDC Registration 1.0 §2。**256 文字まで**）。**承認の画面（同意・認可の要求から来たサインイン）に出す**（#427 のロゴ・リンクと並べて）。**`ClientName` の列（識別の名前）には入れない** — **そちらは利用者名**で、**`Helper.GetClientName` が「登録が在るか」の判定に使っている**（#430 までは、`client_name` を受け取っても無視していた）。**`PUT` で省けば消える** |
| 上記以外 | **無視する**（§3.2.1） |

- **URI の項目は、`redirect_uris` を除いて、http・https の絶対 URI だけを受ける**（`jwks_uri`・`sector_identifier_uri`・`frontchannel_logout_uri`・`backchannel_logout_uri`・`client_uri`・`logo_uri`・`tos_uri`・`policy_uri`・`request_uris`。RFC 7591 §2。#459）。
  **項目ごとの、より厳しい確かめ**（`https`・行き先のアドレスなど）は、上の表のとおり。
  **ASCII の印字できる文字だけを受ける**ので、**日本語などは `%E6%97%A5` のように符号化し、IDN のホストは Punycode で登録する**（2026/12 まで、符号化していない非 ASCII を、net48 版は断り net10.0 版は受けていた。#459）。
  **断るときの `error_description` は「The {項目} must be an absolute http or https URI.」**（`request_uris` は「Each request_uri must be an absolute http or https URI.」。以前は「…absolute URI.」。`error` は `invalid_client_metadata` のまま）
- **保存済みの値も、使う箇所で同じ読み方をする**（#459）。**符号化していない非 ASCII・空白を含む URL**（以前の net10.0 版の動的登録と、管理画面・構成ファイルで入りうる）は、
  **`jwks_uri`・`request_uri` を取りに行かない**（`private_key_jwt` の認証・Request Object が断られる）、**ロゴ・リンク・ログアウトの戻り先を画面に出さない**、**`form_post` にしない・CORS のオリジンにしない**。
  **符号化して登録し直せば直る。** **`sector_identifier_uri` だけは以前の読み方のまま**で、pairwise の Sector（利用者の `sub`）は変わらない

**応答は `201 Created`**（§3.2.1）。`client_id` / `client_secret` /
`client_id_issued_at` / `client_secret_expires_at`（**`0` ＝ 期限なし**）と、
**登録された内容**を返す。

| 誤り | 状態 |
|---|---|
| メタデータの不備 | **`400`** ＋ `invalid_redirect_uri` / `invalid_client_metadata` / **`invalid_software_statement`** / `unapproved_software_statement`（§3.2.2） |
| トークンが無い・無効 | **`401`** ＋ `WWW-Authenticate: Bearer`（RFC 6750 §3.1） |
| scope が足りない | **`403`** ＋ `insufficient_scope` |
| 無効の配備 | **`404`**（口が無い） |

**レート制限の対象**である（#305 の段階 3。口の名前は `register`）。
**誰がいつ登録したかはオペレーション ログに残る**（`client_secret` は書かない）。

#### 画面に出す名前（`client_name`。#430）

**クライアントの識別の名前（構成ファイルの `client_name`、DB の `ClientName` ＝ 所有者の利用者名）とは別に、画面に出す名前を持つ。** **空なら名前を出さない**（識別の名前には倒さない。内部の名前や利用者名を利用者に見せないため）。

| 登録の経路 | 書く場所 |
|---|---|
| 構成ファイル | クライアントごとのキー `client_display_name`（任意） |
| 管理画面 | 「表示名（client_name）」の欄 |
| 動的登録 | 要求の `client_name`（応答の `client_name` で返る） |

- **動的登録の `client_name` は、人が読む文字列だけを受ける**：文字列でない値、制御文字・双方向の制御文字（改行・RLO など）を含む名前、256 文字を超える名前は `invalid_client_metadata`。空白だけは「無い」にする。**管理画面・構成ファイルの値は確かめないが、見えない文字（制御文字・書式文字・行と段落の区切り）を含む名前は、画面に出さない**（`ClientDisplay`）
- **登録者が決めた名前を、そのまま出す**（確かめず、「未確認」とも添えない。#430 で決めた）。**動的登録を開けた配備では、他社の名前を名乗る登録で、利用者を信用させる画面を作れる**（#427 のロゴと同じ事情）。**動的登録を開けるなら、登録を管理すること**。**見えない文字の判定は Unicode の分類（Cc・Cf・Zl・Zp）だけで、何も描かない文字（U+3164 など）や似た字形の文字（ホモグリフ）は通る**

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。**既存の行は NULL（＝ 名前を出さない。以前どおり）。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD [ClientDisplayName] [nvarchar](256) NULL
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("ClientDisplayName" NVARCHAR2(256) NULL);
-- PostgreSQL
ALTER TABLE Saml2OAuth2Data ADD COLUMN ClientDisplayName varchar(256) NULL;
```

#### 登録した `scope` / `grant_types` / `response_types` は、実際に効く（#307 の段階 1）

**保存して返すだけにはしていない。**
**登録が「`code` だけ」と言っているのに認可サーバが他も通すのでは、登録の意味が無い。**

| 登録 | どこで効くか |
|---|---|
| **`scope`** | **トークンを出すとき**（`Helper.FilterSupportedScopes`）。**範囲外は外して発行する**（断らない。RFC 6749 §3.3） |
| **`response_types`** | **認可エンドポイント**（`CmnEndpoints.CheckAuthZEndpoint`）。**利用者を操作させる前に `unauthorized_client` で断る** |
| **`grant_types`** | **トークン エンドポイント**（`CmnEndpoints.CheckClientMode` の手前）。`unauthorized_client` |

> **`ClientModePolicy`（`client_mode`）とは役割が違う。**
>
> | | 何を見るか |
> |---|---|
> | **`grant_types` / `response_types`** | **そのクライアントが、その経路を登録したか**（RP の申告） |
> | `ClientModePolicy` | **その登録種別（normal / fapi1 / fapi2…）に、その経路と証明を許すか**（AS の方針） |

**列が空なら絞らない。** **既存の登録はこの列を持たない**ので、
**RFC 7591 §2 の既定（`authorization_code` / `code`）を当てはめてはならない** —
**当てはめると「`code` 以外が通らなくなる」破壊になる。**
**既定を書き込むのは、動的登録で作るときだけ**である。

> **`scope` の絞りは、これまで構成ファイルのクライアントにしか効いていなかった。**
> **`Helper.GetClientScopes` が構成ファイル（`OAuth2ClientsInformation`）だけを見ていた**ため、
> **DB に登録したクライアント（管理画面・動的登録）は「登録が無い」扱いになり、**
> **#198 の後半（クライアントごとの絞り）が一切効いていなかった**
> （`scopes_supported` の絞りだけが効いていた）。**#307 の段階 1 で、DB も見るようにした。**

##### :warning: 登録種別の項目名を `client_mode` に改めた（#294）

- **以前の名前は `oauth2_oidc_mode`。旧い名前は読まない**（下位互換は取らない）。
- **旧い名前のまま残すと、`normal` として扱われる**（`fapi1` / `fapi2` などの制約が外れる）。
  **構成ファイル（`OAuth2ClientsInformation`）の項目名を書き換えること。**
- **管理画面から登録したクライアント**（`Saml2OAuth2Data`）は、DB の `ClientMode` 列に入っているので**影響しない。**

#### クライアント認証の方法 — `token_endpoint_auth_method`（#307 の段階 3）

**このクライアントが自分を証明する方法**である（RFC 7591 §2。**値は 1 つ**）。
**登録された方法でなければ、認証を通さない。**

| 登録 | 通る証明 |
|---|---|
| **空**（未登録） | **`client_secret_basic` と `client_secret_post`**（**暗黙に許す**） |
| `client_secret_basic` / `client_secret_post` | 同じ（**明示しても変わらない**） |
| **`private_key_jwt`** | **`client_assertion` だけ**（**秘密では通らない**）。**`aud` はトークン エンドポイントの URL か issuer。`fapi2` の登録は issuer の文字列だけ**（#323） |
| **`tls_client_auth`** | **クライアント証明書だけ**（同じ） |
| **`none`**（#294） | **認証しない**（**パブリック クライアント**。**秘密を持っていても、それでは通らない**） |
| **既知でない値** | **通さない**（登録の誤り。#224 の段階 2 と同じ方針） |

> **つまり「強い方法は明示が要る」。**
> **鍵や DN を登録しただけでは、その方法では通らない。**
> **以前は「登録されている資格のどれかで通る」**作りだったので、
> **鍵を登録しても秘密でも入れた** ＝ **登録で求めた強さが効かなかった。**

**効く口**は、`/token`（認可コード・`refresh_token`・`client_credentials` ほか）・
`/par`・`/revoke`・`/introspect`・`/ciba_authz` である
（**クライアント認証を行う所すべて**）。

| 効かない所 | なぜ |
|---|---|
| **SAML2 の `AuthnRequest` の署名検証** | **クライアント認証ではない**（登録された鍵を、別の用途で使っている） |
| **Request Object（JAR）の署名検証** | 同じ（`request_object_signing_alg` の側） |
| **JWT Bearer の認可グラント**（RFC 7523 §2.1） | **自前で署名を検証する経路**で、クライアント認証を通らない |
| **秘密を持たないクライアント**（public ＋ PKCE） | **認証しない**（RFC 6749 §3.2.1）。**PKCE だけで引き換えられるのは、方法が空か `none` の登録だけ**（下。#294） |

##### PKCE だけで認可コードを引き換えられる登録（C-40。#294）

**`code_verifier` だけ（資格情報なし）で認可コードを引き換えられるのは、方法が空か `none` の登録だけ**である。
**方法を明示した登録（`client_secret_basic` / `client_secret_post` / `private_key_jwt` / `tls_client_auth`）は、
PKCE だけでは引き換えられない**（`invalid_client`）。**PKCE と資格情報を一緒に送る。**

| 登録 | `code_verifier` だけ | 資格情報 ＋ `code_verifier` |
|---|---|---|
| **空** | **通る**（**従来どおり**） | 通る |
| **`none`** | **通る** | **秘密では通らない**（パブリック） |
| **それ以外** | **通らない** | **通る**（**`private_key_jwt` / mTLS と PKCE の併用も通る**。FAPI 2.0） |

> **空を通すのは、既定の挙動を変えないためである。** 雛形の SPA / ネイティブ アプリのクライアントは、
> **秘密を持ったまま PKCE だけで引き換えている。**
> **コンフィデンシャル クライアントを PKCE だけで引き換えさせたくなければ、方法を明示する**
> （RFC 6749 §4.1.3 : コンフィデンシャル クライアントは認証する）。
> **パブリック クライアントには `none` を登録する**のが仕様どおりである（RFC 7591 §2）。
>
> **以前は `code_verifier` を送ると、`client_assertion` と証明書が無視された**（PKCE だけで認証していた）。
> **fapi2 の登録は PKCE と鍵（または証明書）の併用で通らなかった**が、いまは通る。

##### :warning: 既存の配備は、設定に 1 行足す必要がある

**`private_key_jwt` や mTLS を使っているクライアントは、方法を明記しないと認証できなくなる。**
**構成ファイル（`OAuth2ClientsInformation`）にも、項目を足した。**

```jsonc
"6336f8ff137044c4a30bbbdcd6c2cf5b": {
  "client_name": "FAPI2_Client",
  "client_mode": "fapi2",
  "token_endpoint_auth_method": "private_key_jwt",   // ← 足す（段階 3）
  "jwk_rsa_publickey": "..."
}
```

**管理画面から登録したクライアント**（`Saml2OAuth2Data`）は、
**`/Manage/AddSaml2OAuth2Data` の「クライアント認証の方法」で選ぶ。**

> **雛形（`_appsettings.json` / `_app.config`）は直してある**ので、
> **新しく作る配備では、そのまま動く。**

##### 気をつける所

| | |
|---|---|
| **`client_secret_basic` と `client_secret_post` は区別しない** | **どちらで来たかを、認証の層は知らない**（口が同じ形に正規化して渡す）。**どちらを登録しても、両方が通る** |
| **`client_secret` は、方法に関わらず発行する** | **秘密しか使えない口が在る**ため（**デバイス フローは `client_assertion` を読まない**）。**登録した方法以外では通らない**ので、**秘密が在っても弱くならない** |
| **`device_code` ＋ `private_key_jwt` は登録できない** | **RFC 8628 の口が `client_assertion` を読まない**ので、**永久に認証できない登録になる。** **`tls_client_auth` は通る**（証明書は口に渡っている） |
| **`PUT` で方法を省くと、秘密ベースに戻る** | **§2.2 のとおり**（省略は削除要求）。**ただし鍵と DN は持ち越す** — **管理画面から入れた鍵を消してはならない。** **方法を明記するなら、材料も毎回送ること** |
| **`jwks` は RSA 1 本 ＋ EC 1 本まで** | **列が 1 本ずつ**だから。**同じ種類が 2 本来たら断る** — **先頭を採ると、もう一方の鍵で署名したときに失敗する** |

#### DDL — `Saml2OAuth2Data` に 11 列足す（#307 の段階 1）

**既存の列は変えていない**ので、**既存のデータベースは `ALTER` で足りる**（流し直しも可）。
**末尾に足してある**ので、**`ALTER … ADD` と作り直した `CREATE` で、物理的な並びも揃う。**

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD
    [Scopes] [nvarchar](2000) NULL,
    [GrantTypes] [nvarchar](256) NULL,
    [ResponseTypes] [nvarchar](256) NULL,
    [JwksUri] [nvarchar](512) NULL,
    [ClientUri] [nvarchar](512) NULL,
    [LogoUri] [nvarchar](512) NULL,
    [TosUri] [nvarchar](512) NULL,
    [PolicyUri] [nvarchar](512) NULL,
    [Contacts] [nvarchar](2000) NULL,
    [SoftwareId] [nvarchar](256) NULL,
    [SoftwareVersion] [nvarchar](64) NULL
```

```sql
-- Oracle（1 文で複数列を足せる）
ALTER TABLE "Saml2OAuth2Data" ADD (
    "Scopes" NVARCHAR2(2000) NULL,
    "GrantTypes" NVARCHAR2(256) NULL,
    "ResponseTypes" NVARCHAR2(256) NULL,
    "JwksUri" NVARCHAR2(512) NULL,
    "ClientUri" NVARCHAR2(512) NULL,
    "LogoUri" NVARCHAR2(512) NULL,
    "TosUri" NVARCHAR2(512) NULL,
    "PolicyUri" NVARCHAR2(512) NULL,
    "Contacts" NVARCHAR2(2000) NULL,
    "SoftwareId" NVARCHAR2(256) NULL,
    "SoftwareVersion" NVARCHAR2(64) NULL
);
```

```sql
-- PostgreSQL（引用符なしなので、識別子は小文字に畳まれる）
ALTER TABLE Saml2OAuth2Data
    ADD COLUMN Scopes varchar(2000) NULL,
    ADD COLUMN GrantTypes varchar(256) NULL,
    ADD COLUMN ResponseTypes varchar(256) NULL,
    ADD COLUMN JwksUri varchar(512) NULL,
    ADD COLUMN ClientUri varchar(512) NULL,
    ADD COLUMN LogoUri varchar(512) NULL,
    ADD COLUMN TosUri varchar(512) NULL,
    ADD COLUMN PolicyUri varchar(512) NULL,
    ADD COLUMN Contacts varchar(2000) NULL,
    ADD COLUMN SoftwareId varchar(256) NULL,
    ADD COLUMN SoftwareVersion varchar(64) NULL;
```

**幅は既存の流儀に合わせてある** — URI は **512**（`Const.MaxLengthOfUri`）、
空白区切りの列挙は **2000**（Oracle の `NVARCHAR2` の上限。#306 と同じ理由）、
`grant_types` / `response_types` は **256**（既知の値しか入らない）。

**`response_types` は、要素の中の空白を `+` にして入れる**
（`code id_token` → `code+id_token`）。**空白は区切りだから**である。
**比較のときに空白へ戻す。**

**画面（`/Manage/AddSaml2OAuth2Data`）にも、この 11 項目が出る** —
**登録の内容であり、画面と WebAPI で持てる項目をずらさない**ため。

#### 管理 API（RFC 7592）— `GET` / `PUT` / `DELETE`（#307 の段階 2）

**登録の応答に、管理の口とその鍵が入る**（RFC 7592 §3 で、**どちらも REQUIRED**）。

| | |
|---|---|
| **`registration_client_uri`** | **`…/register/{client_id}`**（絶対 URI）。**サーバが渡す** — **クライアントに組み立てさせない**（Appendix B） |
| **`registration_access_token`** | **その 1 件だけに効く Bearer トークン。** **返るのは、この 1 回だけ**（**保管しているのはハッシュ**なので、**再表示できない**） |

**3 つの口**（どれも `Authorization: Bearer <registration_access_token>`）。

| | |
|---|---|
| **`GET`** | **登録の全体を返す**（`200`）。**`client_secret` は返さない** |
| **`PUT`** | **全置換**（`200`）。**`client_id` は必須・一致必須。** **`client_secret` を入れるなら一致必須**（**自分で決めさせない**） |
| **`DELETE`** | **`204`（本体なし）。** **同意も落とす**（**所有者の行は触らない。下の節**）。**同じ利用者が登録し直せる** |

**専用 scope（`client_registration`）のアクセス トークンでは叩けない** —
**作る権限と、直す権限は別物**である（§2 : クライアントは `registration_access_token` を使うこと）。

```bash
# 読む
curl -X GET  "https://localhost:44300/MultiPurposeAuthSite/register/<client_id>" \
     -H "Authorization: Bearer <registration_access_token>"

# 直す（全置換。client_id を入れること）
curl -X PUT  "https://localhost:44300/MultiPurposeAuthSite/register/<client_id>" \
     -H "Authorization: Bearer <registration_access_token>" \
     -H "Content-Type: application/json" \
     -d '{"client_id":"<client_id>","redirect_uris":["https://rp.example/cb"],"scope":"openid"}'

# 消す
curl -X DELETE "https://localhost:44300/MultiPurposeAuthSite/register/<client_id>" \
     -H "Authorization: Bearer <registration_access_token>"
```

##### 誤りの形

| 何が起きたか | 返すもの |
|---|---|
| **トークンが無い・偽・他の登録のもの・知らない `client_id`** | **`401` ＋ `invalid_token`**（§2.1 〜 §2.3 の MUST）。**`404` にしない** — **「在るが触れない」と「無い」を、外から区別させない** |
| `client_id` が無い / 一致しない、`client_secret` が一致しない、**専用 scope の自己付与**、`scope` が未対応 | **`400` ＋ `invalid_client_metadata`** |
| `redirect_uris` が無い・形が不正 | **`400` ＋ `invalid_redirect_uri`** |
| 本体が JSON でない | **`400` ＋ `invalid_request`** |
| **この配備で動的登録を開けていない** | **`404`**（**口そのものを張らない**） |

##### `PUT` は全置換である（いちばん間違えやすい所）

**§2.2 : クライアントは、返された全てのメタデータを入れること。省いた項目は「消す要求」として扱われる。**
**差分更新（`PATCH`）は仕様に無い** ので、**`GET` で読んで、直して返す**のが前提である。

| | 列 |
|---|---|
| **要求から作り直す**（**省いたら消える**） | `redirect_uris` / `scope` / `grant_types` / `response_types` / `client_uri` / `logo_uri` / `tos_uri` / `policy_uri` / `contacts` / `software_id` / `software_version` / `subject_type` / `id_token_signed_response_alg` / **`post_logout_redirect_uris` / `frontchannel_logout_uri` / `backchannel_logout_uri`**（#426。**管理画面から入れた値も、省いた `PUT` で消える**） |
| **持ち越す**（**要求では変えられない**） | `client_id` / `client_secret` / `ClientName`（所有者の利用者名）/ `ClientMode` / `RequirePkce` / `registration_access_token` のハッシュ ＋ **動的登録では設定できない列**（`RedirectUriSaml` / `WebOrigins` / `Jwk*` / `TlsClientAuthSubjectDn` / `TokenEndpointAuthSigningAlg` / `RequestObjectSigningAlg`） |

> **動的登録で設定できない列を持ち越すのは、全置換の例外ではない** —
> **それらは「このクライアントが動的登録で登録したメタデータ」ではない。**
> **管理画面から入れた値を、`PUT` で消してはならない。**

**気をつける所が 3 つある。**

| | |
|---|---|
| **`scope` を省くと、絞りが消える** | **列が空 ＝ 絞らない**（段階 1 の決め）。**省略は「狭める」ではなく「広がる」**（この配備が支える `scope` 全部になる）。**`client_registration` と `auth` だけは、明記しても断る**（#294） |
| **`redirect_uris` は省けない** | **OIDC DCR 1.0 §2 で REQUIRED**。省いたら `400` なので、**うっかり全消しは起こらない** |
| **`grant_types` / `response_types` を省くと、狭まる** | **RFC 7591 §2 の既定**（`authorization_code` / `code`）**が書かれる。** `refresh_token` や `implicit` は、**書かなければ消える** |

**読み取り専用の 4 つ**（`registration_access_token` / `registration_client_uri` /
`client_id_issued_at` / `client_secret_expires_at`）**は、入っていても無視する。**
**§2.2 は「入れるな」と書くが、断ると「`GET` して直して返す」が成り立たない。**

##### トークンは回さない

**§5 / A.1 は「読み出し・更新のときに新しいトークンを出してよい」（MAY）としているが、回さない。**
**回すと、どちらが有効か取り違えた RP が、管理できなくなる。**
**`GET` / `PUT` の応答では、提示されたトークンをそのまま返す**
（**こちらはハッシュしか持たない**ので、**こうでなければ §3 の REQUIRED を満たせない**）。

**`client_id_issued_at` は `GET` / `PUT` では返さない** — **保管していない**
（RFC 7591 §3.2.1 で任意）。**発行時の `201` だけが返す。**

##### 管理画面との噛み合い

| | |
|---|---|
| **画面の保存では、トークンを持ち越す** | **画面の保存は行を丸ごと上書きする**ので、**持ち越さないと消える**（RP が管理 API を使えなくなる）。**画面には出さない** |
| **画面で `client_id` を作り直すと、管理 API では触れなくなる** | **別のクライアントになる**ので、**そのトークンは、もう効いてはならない** |
| **画面で作った登録・段階 1 で作った登録には、トークンが無い** | **この口では触れない**（`401`）。**所有者は、画面で自分の 1 件を編集・削除できる**（`/Manage/AddSaml2OAuth2Data`） |

##### 削除したクライアントのトークン（✅ 修正済み。#307 の段階 2）

**`DELETE` で登録を消すと、そのクライアントのアクセス トークンも、その場で通らなくなる**
（RFC 7592 §2.3 : 削除したら、そのクライアントのトークンを無効にすべき）。

> **以前は通っていた** — **アクセス トークンの検証にある「クライアントがまだ在るか」の確認が、
> 効いていなかった**（`Helper.GetClientSecret` は**未登録でも空文字を返す**ので、
> `!= null` の判定が常に真だった）。**`Helper.HasClient` で「行が在るか」を見るようにした。**
> **画面の `RemoveSaml2OAuth2Data` でも、設定からの撤去でも、同じように止まる。**

**限界** : **外部のリソース サーバが、自前で JWT を検証する場合は止まらない**
（**鍵と `exp` だけで通る**ため。**`/revoke` と同じ限界**である）。
**この IdP の検証を通る口（`/userinfo` ほか）では止まる。**

##### `DELETE` は、所有者の行を触らない

**消すのは登録の行だけ**である（**同意も落とす**）。**利用者（`Users`）の行は触らない。**

| | |
|---|---|
| **所有者の持ち方** | **`Saml2OAuth2Data.OwnerUserId`**（**登録の行ごと**。#307 の段階 5-a-1）。**行が消えれば、結び付きも一緒に消える** |
| **登録し直せる** | **同じ利用者が、何件でも作れる**（**上限は無い**） |
| 管理画面 | **`RemoveSaml2OAuth2Data` も、登録の行だけを消す** |

> **段階 1 〜 4 は `Users.ClientID`（利用者の行の 1 枠）で所有者を持っていた**ので、
> **「`DELETE` でそこを空にするか」が論点だった** — **空にできなかった。**
> **NOT NULL ＋ 一意索引（`ClientIDIndex`）＋ `Saml2OAuth2Data` からの外部キー**に当たり、
> **`sql` で `DELETE` が `500`** になった（**`mem` には制約が無いので出なかった**。
> 段階 2 の実測。**`RT-307.11` と `RT-307.12` が捕まえた**）。
>
> **段階 5-a-1 で `Users.ClientID` を列ごと落としたので、この論点そのものが消えた。**

##### DDL — `Saml2OAuth2Data` に 1 列足す（#307 の段階 2）

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD
    [RegistrationAccessToken] [nvarchar](128) NULL
```

```sql
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("RegistrationAccessToken" NVARCHAR2(128) NULL);
```

```sql
-- PostgreSQL（引用符なしなので、識別子は小文字に畳まれる）
ALTER TABLE Saml2OAuth2Data ADD COLUMN RegistrationAccessToken varchar(128) NULL;
```

**入るのはハッシュ**（SHA-256 を base64 にすると 44 文字。**替えても入るように 128**）。
**暗号化（`SecretProtector`。#297）はしない** — **照合しかしない**ので、**元に戻す必要が無い。**
**画面には出さない。**

##### DDL — `Saml2OAuth2Data` に 1 列足す（#307 の段階 3）

```sql
-- SQL Server
ALTER TABLE [Saml2OAuth2Data] ADD
    [TokenEndpointAuthMethod] [nvarchar](32) NULL
```

```sql
-- Oracle
ALTER TABLE "Saml2OAuth2Data" ADD ("TokenEndpointAuthMethod" NVARCHAR2(32) NULL);
```

```sql
-- PostgreSQL（引用符なしなので、識別子は小文字に畳まれる）
ALTER TABLE Saml2OAuth2Data ADD COLUMN TokenEndpointAuthMethod varchar(32) NULL;
```

**空は「明示なし」**＝ **`client_secret_basic` / `client_secret_post` を暗黙に許す**
（上の「クライアント認証の方法」）。**既存の行は空のまま**でよい —
**秘密で認証しているクライアントは、そのまま動く。**
**`private_key_jwt` / mTLS のクライアントだけ、値を入れること。**

##### レート制限（#305 の段階 3）

**管理 API は、登録そのものとは別のバケツで数える**（口の名前 `register_mgmt`）。
**パスに `client_id` が入る**ので、**前方一致で見る。**
**管理の洪水で、登録そのものを止めないため**である。

#### クライアントの鍵を `jwks_uri` から引く（#309 の段階 1）

**`jwks`（鍵そのもの）だけを受けていた**（段階 3）。**`jwks_uri` は断っていた** —
**受け取って無視すると、`private_key_jwt` や Request Object（JAR）の検証が
黙って通らなくなる**ためである。

| | |
|---|---|
| **何が変わるか** | **RP は鍵を入れ替えても、登録を直さなくてよい**（**URL の先を替えるだけ**） |
| **列** | **`Saml2OAuth2Data.JwksUri`**（**#307 の段階 1 から在る**。**DDL は変わらない**） |
| **`jwks` との関係** | **排他**（RFC 7591 §2 の MUST NOT）。**併記は `400`**。**`PUT` で片方を送れば、もう片方は消える**（**入れ替えられる**） |
| **画面でも書ける** | **`/Manage/AddSaml2OAuth2Data` の `JwksUri`** — **欄は前から在った**が、**今まで誰も読んでいなかった**（**保存するだけ**だった） |
| **設定ファイルでも書ける** | `OAuth2ClientsInformation` の `jwks_uri`（`Helper.GetJwksUri`） |
| **`private_key_jwt` の材料になる** | **`jwks` が無くても、`jwks_uri` が在れば登録できる**（**材料の無い登録は断る**という段階 3 の決めは、そのまま） |
| **`software_statement` が主張した分も受ける** | **#309 の段階 2。** **署名を検証する前に温める**が、**行き先の範囲は本文と同じ**（**同じ呼び出し元が、本文に任意の URL を書ける**）であり、**信頼は検証済みの `Validate` が決める** |

##### `https` を要求する（ループバックだけは `http`）

**鍵の出どころなので、平文では受けない** — **差し替えられれば、クライアント認証が破れる。**
**ループバックだけは許す**（`localhost` / `127.0.0.0/8` / `[::1]`）。
**RFC 8252 §7.3 が折り返し先で同じ扱いをしている**のと同じ理由で、
**開発と試験では証明書を用意できないことがある。**

##### 取りに行くのは、要求の外である

**ここが設計の要点である。** **クライアント認証は同期の鎖**で、
**`/token` / `/par` / `/ciba_authz` / `/revoke` / `/introspect` の全部から
`static bool` で呼ばれる**（`CmnEndpoints.ClientAuthentication`）。
**そこで取得を待つと net48 で止まる** — **継続が `AspNetSynchronizationContext` へ
Post され、その順番を握っているのは、待っている自分**だからである。

| いつ | 何をする |
|---|---|
| **登録**（`POST` / `PUT`） | **取りに行って待つ**（**口が `async`**）。**読めなければ `400` ＋ `invalid_client_metadata`** |
| **要求**（`/token` など） | **キャッシュを読むだけ。** **引けなければ `invalid_client` で断り、背景で取り直す** |
| **背景** | **取り直しの下限は 1 分**（`RemoteJwkSetStore.MinRefetchInterval`。Open棟梁）。**取得中は 1 本だけ**（**`kid` を偽った要求を並べれば、外から起こせる**） |

> **プロセスを起こし直した直後・画面から登録した直後は、1 回断られる**（**次の試行で通る**）。
> **キャッシュはプロセスの中に在る**ためである。
> **起動時に登録済みの `jwks_uri` を温める形は段階 2** —
> **温めが間に合わない窓は、どちらにしても残る**ので、**先にこの振る舞いを決めてある。**

> **登録の口は、取り直しの下限を見ない**（**毎回取りに行く**）。
> **認可が要り**（専用 scope のトークン）、**レート制限も掛かっている**（#305 の段階 3）ので、
> **外から叩く経路にならない。** **鍵を入れ替えた相手は、`PUT` でその場で反映できる。**
> **何もしなくても、最大で下限ぶん（1 分）で追随する。**

##### `kid` が無い JWS は、在る鍵を順に試す（上限 4 本）

**RFC 7515 §4.1.4 の `kid` は任意**である。**無ければ JWK Set に在る鍵を順に試す。**
**上限を置いてあるのは、鍵を何十本も並べた相手に、検証を何十回もさせられないため**である。

> **`kty` では絞らない** — **RSA でも EC でも通る**（`JwtAssertion.Verify` が `kty` を見る）。
> **`token_endpoint_auth_signing_alg` を登録すれば、そこで絞れる**（#262）。

##### 起動のときに、登録済みの `jwks_uri` を温める（#309 の段階 2）

**キャッシュはプロセスの中に在る**ので、**起こし直した直後は空**である。
**先に読んでおけば、「1 回断られる」窓が小さくなる。**

| | |
|---|---|
| **何を集めるか** | **設定ファイルの `jwks_uri`**（`OAuth2ClientsInformation`）＋ **user store の `JwksUri` が空でない行**（`Saml2OAuth2DataProvider.GetAllJwksUris`） |
| **絞らない** | **`private_key_jwt` の登録だけに絞らない**（**Request Object（JAR）の検証にも使い得る**） |
| **順と上限** | **設定を先に、次に user store。** **重複は除き、直列に読み、100 本で打ち切る**（**起動と同時に、外へ何十本も出さない**。**設定キーは増やしていない**） |
| **読めないとき** | **ログに残して進む**（**起動は止めない** — **DB が落ちている配備でも立ち上がる**） |
| **待たない** | **背景の 1 本として投げるだけ**（`Task.Run`）。**起動の経路を遅らせない** |

###### 窓は消えない

| | |
|---|---|
| **net10.0** | **`Startup.Configure` から呼ぶ** — **要求を受ける前**なので、ほぼ間に合う |
| **net48** | **`Application_Start` は、最初の要求が来るまで走らない**（IIS Express / アプリ プール）。**その要求自身は、温めを待たない** |

**だから段階 1 の「1 回断って、背景で取り直す」は残してある。**
**これは「速くする」ための仕掛けで、「必ず通す」ための仕掛けではない。**

###### 動いていることは、ログ 1 行で分かる

**起動のたびに、OPERATION ログに 1 行出る**（**0 件でも出す**）。

```
The jwks_uri warm-up read 1 of 1 JWK Sets.
```

> **URL は出さない**（**どこを読んだかは配備の情報**である）。**数だけ残す。**

##### まだ閉じていないもの

| | |
|---|---|
| **「必ず 1 回目から通る」とは言えない** | **net48 の `Application_Start` は、最初の要求が来てから走る**（上）。**段階 1 の「1 回断って、背景で取り直す」が、そこを受ける** |
| **温める上限**（100 本） | **超えた分は、従来どおり要求のときに背景で読む**（**断られるのは、その 1 本だけ**）。**設定キーにはしていない** |

#### `software_statement` — 署名付きの主張を受ける（#307 の段階 4）

**クライアントの登録内容を、信頼する発行者が署名した JWT で保証させる**（RFC 7591 §2.3）。

```jsonc
// net10.0（appsettings.json）
"SoftwareStatementIssuers": {
  "vendor1": {
    "display_name": "Vendor 1",            // ログに出す名前（空なら鍵）
    "enabled": "true",                      // 空・未設定は true
    "issuer": "https://vendor.opentouryo.com",  // **期待する iss**（完全一致）
    // **空白かカンマ区切りで n 本**（#307 の段階 6。**鍵の入れ替えのため**）
    "cer_file_path": "C:/root/files/resource/X509/SHA256RSA_Client.cer",
    "alg": "RS256",                         // **ヘッダの alg と照合する**（空なら RS256）
    // **この発行者に許す上限**（#307 の段階 6。**空なら絞らない**）
    "allowed_scope": "openid email",
    "allowed_grant_types": "authorization_code refresh_token"
  }
},
"RequireSoftwareStatement": "false"          // **既定は false**
```

```xml
<!-- net48（app.config。OAuth2ClientsInformation と同じく 1 本の JSON 文字列） -->
<add key="SoftwareStatementIssuers" value='{"vendor1":{"issuer":"https://vendor.opentouryo.com","cer_file_path":"C:/root/files/resource/X509/SHA256RSA_Client.cer","alg":"RS256"}}' />
<add key="RequireSoftwareStatement" value="false" />
```

##### 発行者ごとに、許す範囲を決められる（#307 の段階 6）

**`allowed_scope` / `allowed_grant_types`**（**空白区切り。空なら絞らない**）。

| | |
|---|---|
| **何のためか** | **提携の範囲を、技術的な上限として持つ** — **人が審査しない道**（無人の自動登録）**に歯止めが要る** |
| **範囲外を主張されたら** | **`unapproved_software_statement` で断る**（§3.2.2）。**黙って狭めない** — **主張が通ったのか削られたのかが、要求した側に分からなくなる** |
| **本文（plain JSON）の値も対象** | **statement に書かれていなければ、本文の値が登録の値になる**ので、**上限は「その発行者の保証で作られる登録」全体に効く** |
| **`POST` も `PUT` も同じ判定** | **検査は `Validate` の 1 か所**である（段階 4 と同じ作り） |
| **statement を添えない要求には効かない** | **発行者が決まらない**ため。**閉じたい配備は `RequireSoftwareStatement` を true**にする |

**絞るのは「受け入れる側」の決め**である。

```
ベンダが statement に書いた scope      openid email
受け入れる側が発行者に許した範囲      openid email phone
   → 登録に入る                       openid email      （積）

ベンダが statement に書いた scope      openid email address
受け入れる側が発行者に許した範囲      openid email
   → unapproved_software_statement    （断る）
```

> **ベンダが自分で絞る分は、statement の中身に書けば済む**
> （**署名されているので、配置側が広げられない**。段階 4）。
> **この上限は、それとは別の層**である。

> **`client_registration` は、ここに書いても意味を持たない** —
> **動的登録では配れない**（段階 1 の決め）。

##### 発行者の鍵は、入れ替えられる（#307 の段階 6）

**`cer_file_path` は、空白かカンマ区切りで n 本**書ける。

| | |
|---|---|
| **入れ替えの間** | **新旧を並べて書く**（**どちらで署名された statement も通る**） |
| **試す順** | **書いた順。** **最初に検証できた鍵で通す** |
| **1 本目以外で通ったら** | **ログに残る** — **「古い鍵をいつ消せるか」の判断材料**になる |
| **読めない行が在っても** | **他の鍵を試す**（**1 本の誤りで全部を止めない**）。**1 本も読めなければ `unapproved_software_statement`** |
| **`alg` は行で 1 つ** | **鍵の種類（RSA / EC）や alg まで変える入れ替えは、この形では扱えない** — **行を分け、`iss` を別にする**しかない |

> **これが無いと、発行者が鍵を替えた瞬間に、出荷済みのソフトが一斉に登録できなくなる。**

##### 発行者は、DB ＋ 画面でも持てる（#308）

**設定ファイルだけだった**（段階 4 の決め）。**提携先が増えるたびに配備のファイルを触り、
再起動していた。** **段階 6 で「許す範囲」が増えて台帳としての性格が強くなった**ので、
**DB ＋ 画面でも持てるようにした。**

| | |
|---|---|
| **表** | **`SoftwareStatementIssuers`**（**3 方言 ＋ `mem`**）。**列は設定と同じ項目** ＋ **`CerBody`** |
| **画面** | **`/SoftwareStatementAdmin`**（**`SystemAdmin`**。`UsersAdmin` / `IdFederationAdmin` と同じ位置） |
| **読む順** | **設定 → DB。** **同じ鍵なら設定が勝つ**（`IdFederationUpstreams` と同じ流儀） |
| **画面が編むのは DB の行だけ** | **設定ファイルの行は、画面に出ないし編めない**（**設定に在る鍵は、追加の時点で断る**） |
| **DB が読めないとき** | **設定の分は、そのまま効く**（**理由はログに残す** — **動的登録ごと止めない**） |

###### `.cer` は、パスでも本文でも持てる

| 列 | 書き方 | |
|---|---|---|
| **`CerFilePath`** | **`.cer` のパス**（**空白かカンマ区切りで n 本**） | **ファイルを配備側に置く**（従来どおり） |
| **`CerBody`** | **PEM を貼る**（**並べて n 本**）**／ Base64（DER）を区切って n 本** | **ファイルを置かない。** **台帳を配備間で複製しやすい** |

**両方書いてよい** — **本文を先に、次にパスを試す**（**入れ替えの途中で、片方だけ本文に移せる**）。

> **公開鍵なので平文で持つ**（**暗号化しない**。#297 の対象外）。
> **`client_secret` や `.pfx` のパスワードとは、扱いが違う。**

> **アップロードの口は作っていない** — **サーバにファイルを書く口を増やさない**ためである。
> **画面に貼る**か、**ファイルを配備側に置いてパスを書く**かの 2 択にしてある。

> **`SigningKeys` は証明書を読まない。**
> **あのファイルは `CreateJwkSetJson`（net48 の exe）からソース参照**されており、
> **`X509CertificateLoader` は net48 に無く、`new X509Certificate2(byte[])` は
> net10.0 で旧形式**（SYSLIB0057）である。
> **読むのは `SoftwareStatementProvider`**（CommonLibrary 側）で、
> **`SigningKeys` が持つのは「パラメタ → JWS」の対応だけ**にしてある。

###### DDL を流す必要がある

**表を 1 つ新設した**ので、**既存の配備は `CREATE TABLE` を流すこと**
（**流さないと、画面を開いた時点で落ちる**。`IdFederationUpstreams` を足したときと同じ性質）。

```sql
-- 3 方言すべてに在る（root/files/resource/MultiPurposeAuthSite/Sql/{sqlserver,oracle,pstgrs}）
CREATE TABLE [SoftwareStatementIssuers](
    [IssuerKey] [nvarchar](128) NOT NULL,      -- PK
    [DisplayName] [nvarchar](256) NULL,
    [Enabled] [bit] NOT NULL,
    [Issuer] [nvarchar](256) NULL,
    [CerFilePath] [nvarchar](512) NULL,
    [CerBody] [nvarchar](max) NULL,
    [Alg] [nvarchar](16) NULL,
    [AllowedScope] [nvarchar](2000) NULL,
    [AllowedGrantTypes] [nvarchar](2000) NULL,
    CONSTRAINT [PK.SoftwareStatementIssuers] PRIMARY KEY NONCLUSTERED ([IssuerKey] ASC)
) ON [PRIMARY]
```

##### 鍵は「発行者ごと」である。クライアントごとではない

**ここで一番取り違えやすい所**である。

| | 誰の鍵か | 件数 | どこに登録するか |
|---|---|---|---|
| **`jwks`** / **`tls_client_auth_subject_dn`**（段階 3） | **そのクライアント自身** | **クライアントごとに 1 件** | **`Saml2OAuth2Data` の列**（動的登録 / 管理画面） |
| **`cer_file_path`**（段階 4） | **主張を書いた側** — **ソフトウェアの発行元、またはエコシステムの名簿** | **発行者ごとに 1 件**（配備全体で数件） | **設定ファイル** |

**`software_statement` は 1 つのソフトウェアに 1 枚配られ、その全ての配置が同じものを提示する**
（RFC 7591 §2 の `software_id` は「全インスタンスで同じ値」）。
**だから、登録されるクライアントが 100 件になっても、検証鍵は発行者 1 件につき 1 つで足りる。**

```
ベンダー（または名簿）が 1 回署名  →  ソフトウェアに同梱される
                                        → A 社の配置が POST /register に添えて出す
                                        → B 社の配置も、同じ statement を出す
```

**設定ファイルに置いているのは、件数が数件で、増減が稀だから**である
（**提携先が増えたときだけ**）。**管理画面は用意していない** —
**`.cer` をファイルとして受け取る仕掛けが別途要り**、
**配備全体の信頼の決めなので、1 利用者の持ち物でもない。**
**ID 連携の上流が設定 →（#292 の段階 2 で）DB ＋ 管理画面へ移ったのと同じ道**は通せるが、
**それは DDL ＋ 両アプリの画面**である（別段階）。

##### 主張は、本文（plain JSON）に勝つ

**`software_statement` は、要求の本文の中に入れる「署名済みの JWT 1 本」**である。
**同じ項目が 2 か所に現れ得る。**

```jsonc
POST /register
{
  "redirect_uris": ["https://attacker.example.com/cb"],  // plain JSON（誰でも書ける）
  "scope":         "openid email",                        // plain JSON
  "software_statement": "eyJhbGciOi..."                   // 署名済み。中に redirect_uris が在る
}
```

| 項目 | どこに在るか | 入る値 |
|---|---|---|
| **`redirect_uris`** | **両方** | **statement の値**（**statement が勝つ**。§2.3 は **MUST**） |
| `scope` | 本文だけ | **そのまま使う** |
| `software_id` / `software_version` | statement だけ | **そのまま使う** |
| `iss` / `aud` / `exp` / `nbf` / `iat` / `jti` | statement の **JWT のクレーム** | **メタデータとして扱わない**（検証に使うだけ） |

**これが機能の要点**である — **ベンダは security に効く項目（折り返し先・`grant_types`・
認証方法）を statement で固定し**、**配置ごとに変わる項目は本文に書かせる。**
**配置側が折り返し先を勝手な所に書き換えても、statement が上書きして効かない。**

**食い違っても断らない。** **statement を採り、オペレーション ログに残す**
（**上書きした項目の名前だけ。値は書かない**）。**優先順位を仕様が MUST で定めている**ためである。

**`software_statement` 自身は、保管しない。** **応答にも返さない**（§3.2.1 で任意）。
**＝ この段階で列は増えていない**（**既存の配備に `ALTER` が要らない**）。

##### 断り方（RFC 7591 §3.2.2）

**順に見る。** **1 番目が先なのは、既存の配備の振る舞いを変えないため**である。

| 順 | 見るもの | 誤り |
|---|---|---|
| 1 | **信頼する発行者が 0 件**（段階 4 の設定を書いていない） | **`unapproved_software_statement`**（**従来どおり**） |
| 2 | JWT として読めない・署名の部分が無い | `invalid_software_statement` |
| 3 | **`iss` が無い**（§2.3 は必須） | `invalid_software_statement` |
| 4 | **`iss` が信頼一覧に無い** | **`unapproved_software_statement`** |
| 5 | ヘッダの `alg` が、登録された `alg` と違う | `invalid_software_statement` |
| 6 | **署名が合わない** | `invalid_software_statement` |
| 7 | **`exp` が切れている**（**在るときだけ**見る） | `invalid_software_statement` |
| 8 | **`aud` が `IssuerId` でない**（**在るときだけ**見る） | `invalid_software_statement` |

> **`aud` の扱いは、仕様が定めていない。** **在るときだけ照合する。**
> **在るのに見ないと、他の認可サーバへ出した保証が、そのまま通る。**
> **`iat` / `nbf` は見ない**（`exp` が在れば足りる）。

**主張されたメタデータも、重ねた後に同じ検査を通る** —
**署名が付いていても、この配備が扱えない値は通らない**（`invalid_client_metadata`）。
**`client_registration` scope の自己付与も、statement 経由では通らない。**

##### 2 つの専用トークンとは、役が違う

**statement は、どちらのトークンも置き換えない。**

| 問い | 答えるもの |
|---|---|
| **登録を作ってよいか** | **`client_registration` scope のアクセス トークン**（段階 1） |
| **その登録を直してよいか** | **`registration_access_token`**（段階 2） |
| **書かれている内容を信じてよいか** | **`software_statement`**（段階 4） |
| **認証のときに本人か** | **`token_endpoint_auth_method`**（段階 3） |

**statement はソフトウェアに同梱されて配布される ＝ 秘密ではない。**
**認可の代わりに使うと、そのソフトを持っている人は誰でも登録できる口になる。**
**RFC 7591 §1.2 の「アクセス トークンを要らない開いた登録口」は、この配備では採らない。**

**判定の順は「認可が先、内容は後」**である。

```
404 → 401（AT）→ 403（scope / 2 件目）→ 400（メタデータ。ここで statement を見る）→ 201
```

**認可されていない相手に、自分の statement が信頼されているかを教えない** —
**信頼一覧の中身を、外から探らせないため**である。

##### `RequireSoftwareStatement` — 審査を通したソフトウェアだけ登録させる

**`true` にすると、statement の無い登録を断る**（`400` ＋ `invalid_client_metadata`）。
**`POST /register` と `PUT`（RFC 7592）の両方に効く。**

> **`PUT` に効かせるのが要点である。**
> **statement を保管していない**ので、**`PUT` で省かれたら「主張されていた値」を思い出せない。**
> **効かせないと、`PUT` の本文で自分の値に書き換えられる**（§2.2 は全置換）。

| 値 | |
|---|---|
| **`false`（既定）** | **従来どおり。** 添えれば効き、添えなくても登録できる |
| **`true`** | **毎回添えること。** **`PUT` でも毎回**（省くと `400`） |

**信頼する発行者を 1 件も書かずに `true` にすると、動的登録は通らなくなる**
（**必須なのに、どの statement も approved にならない**）。

##### 気をつける所

| | |
|---|---|
| **`.cer` が読めないとき** | **`unapproved_software_statement`** に倒す（**statement が壊れている訳ではない**）。**理由はオペレーション ログに残る** |
| **`alg` を間違えて書くと、全部断られる** | **ヘッダと照合する**ので、**発行者が `ES256` で署名しているのに `RS256` と書けば通らない。** **`alg` を外から選ばせない**ための形である |
| **`iss` は完全一致** | 前方一致・部分一致は見ない。**末尾の `/` の有無でも違う値**である |
| **鍵の入れ替え（ロールオーバー）は、この段階では出来ない** | **引くのは `iss` が一致する最初の行だけ**なので、**同じ `iss` の行を 2 つ書いても、新旧を並べて試すことはしない。** **入れ替えるときは、発行者に新しい鍵で署名し直してもらい、行を差し替える**（**その間、古い statement は通らない**）。**新旧を並べたいなら、`Find` を「一致する全ての行で試す」に変える必要がある** — **段階 5 以降の話**である |
| **`jwks_uri` のように URL から引く形は無い** | **登録の口は同期**で、取得を差し込めない（`jwks_uri` を断っているのと同じ理由。**別 Issue**） |
#### まだ出来ないこと（段階 5 以降）

| | いつ |
|---|---|
| ~~**管理画面の一覧化**~~ | **✅ 段階 5-a-2 で実装済み** |
| ~~**`client_credentials` 経路**~~ | **✅ 段階 5-b で実装済み**（**所有者は「認証したクライアントの所有者」から引く** ＋ 構成ファイルの `owner`） |
| ~~**発行者ごとに許す範囲を絞る**~~ | **✅ 段階 6 で実装済み**（`allowed_scope` / `allowed_grant_types`） |
| ~~**発行者の鍵の入れ替え**~~ | **✅ 段階 6 で実装済み**（`cer_file_path` を n 本） |
| ~~**発行者の登録を DB ＋ 管理画面へ**~~ | **✅ #308 で実装済み**（下の「発行者は、DB ＋ 画面でも持てる」） |
| ~~**`jwks_uri`**（鍵を URL から引く）~~ | **✅ #309 で実装済み**（上の「クライアントの鍵を `jwks_uri` から引く」） |
| **管理画面からの編集に、発行者の上限を効かせる** | **やらない**（**画面の登録は statement を持たず、どの発行者の上限を当てるかが決まらない**）。**動的登録の行を画面から書き替えたら、監査ログに残す**（段階 6） |
| OIDC DCR §2 の残り（`application_type` など） | **ログアウトの URI は ✅ #426 で受けるようにした**（上の「受け付けるメタデータ」）。`application_type` は受けない（無視する） |

## 5. ルート URI と、自己テストの折り返し（重要）

```
OAuth2AuthorizationServerEndpointsRootURI   認可サーバ側のエンドポイントの根
OAuth2ClientEndpointsRootURI                クライアント側（自己テストの受け口）の根
```

既定はどちらも `https://localhost:44300/MultiPurposeAuthSite`。
これは **IIS Express の仮想ディレクトリ**を前提とした値である。

**アプリ同梱の自己テスト（FAPI2 / CIBA / Device AuthZ）は、
サーバ自身がこの URL へ HTTP で折り返す。**

**`OAuth2AuthorizationServerEndpointsRootURI` は、利用者と RP に見せる公開の URL である**（Discovery が広告する口の URL・メールのリンク。下の「メールのリンクも、この値から作る」）。**前段でホスト名を変える配備でも、内部の待ち受け URL を入れない**（コンテナの中から自分を呼ぶ宛先は `OAuth2ContainerizatedAuthSvrEPRootURI` で分ける）。

```
POST /Home/Saml2OAuth2Starters
  → サーバが OAuth2AuthorizationServerEndpointsRootURI + /ros へ POST（Request Object の登録）
  → 返ってきた request_uri で /authorize へリダイレクト
```

**待ち受け URL と食い違うと、この折り返しが接続不能になり HTTP 500 になる。**

### メールのリンクも、この値から作る（#624）

**パスワードのリセット・メアドの確認（登録）・メアドの変更の確認のメールのリンクは、`OAuth2AuthorizationServerEndpointsRootURI` ＋ アプリの中のパスで作る**（`Util/IdP/MailLink`）。
**以前は要求の `Host` から作っていた**ので、`Host` を偽った「パスワードの失念」の要求で、**本人に届くリセットのリンクが、偽ったホストを指した**（リセットのトークンが、そのホストへ渡る）。

| | |
|---|---|
| リンクのホスト | **この値のホスト**（要求の `Host`・`X-Forwarded-Host` によらない） |
| 仮想ディレクトリ | この値が含むので、アプリのパス（`PathBase`・`ApplicationPath`）は重ねない |
| この値が空・使えないとき | **メールを送らず、操作ログに残す**（`… mail to … was not sent. (OAuth2AuthorizationServerEndpointsRootURI is not usable)`）。**要求の `Host` へは戻さない**。使えないのは、http・https の絶対 URI でない、利用者情報・クエリ・フラグメントを持つ値 |

**利用者に見せる名前（公開の URL）を、この値にする。** 要求のホストと違う名前で公開している配備では、リンクのホストがこの値に変わる（Discovery が広告する口の URL と同じになる）。

### Kestrel（`dotnet run`）で動かす場合

`launchSettings.json` の `applicationUrl` はパスを含むが、
**Kestrel は仮想ディレクトリを持たない**（`UsePathBase` も呼んでいない）ので、
`/MultiPurposeAuthSite/...` は 404 になる。

環境変数で構成側を合わせる。

```
set ASPNETCORE_ENVIRONMENT=Development
set appSettings__OAuth2AuthorizationServerEndpointsRootURI=https://localhost:44300
set appSettings__OAuth2ClientEndpointsRootURI=https://localhost:44300
dotnet run --urls https://localhost:44300
```

`FxContainerization` が `ON` なら、**接頭辞なし**の `OAuth2...` でも上書きできる（2 節）。
net48 版と書き方が揃うので、両方を扱うスクリプトはそちらを使っている。

### https で動かすこと

**#566 から、雛形は すべての Cookie に `Secure` を付け、名前の先頭に `__Host-` を付ける**（OWASP ASVS 5.0.0 3.3.1・3.3.3）。
**http では、どの Cookie も保持されず、サインインできない。**
平文の http で動かすなら、net10.0 版は `CookieSecurePolicy` を `sameasrequest` に、net48 版は `Web.config` の `<httpCookies requireSSL="false">` にし、`sessionState` の `cookieName` から `__Host-` を外す（11 節の `CookieSecurePolicy`）。
**Open棟梁 の Cookie（`SessionTimeOut`）の名前は、Open棟梁 の設定 `FxCookieNamePrefix` で決まる**（雛形は `__Host-`。部品は `__Host-` で始まるときだけ `Path=/`・`Secure` で書く。OpenTouryo#831・#577）。http で動かすなら、これも空にする。
**強制は要求のスキームを見ない**ので、前段で TLS を終端する配備でも、ブラウザには `Secure` 付きで届く（下の「リバース プロキシや TLS 終端の背後に置く」）。

**認証まわりの Cookie は `SameSite=None` で発行される。**
`Secure` が伴わないため、**http では保持されない。**

`max_age` を使うフロー（FAPI2）は `auth_time` Cookie を見るので、
http で動かすと認可エンドポイントがエラー画面になる。

**ID 連携（この配備が RP・SP の役）の途中の状態も、`SameSite=None; Secure` の Cookie に置く**（`id_federation_state`。接頭辞が掛かる。#449）。
**上流からの戻り（OIDC の `form_post`・SAML2 の POST）は、上流のサイトから始まる POST** なので、
**セッションの Cookie（net10.0 は `SameSite=Strict`、net48 は `Lax`）は送られない。** 以前はセッションに置いていたので、**上流が別のサイトにあると、戻りで連携が失敗した。**

| | |
|---|---|
| 中身 | `state`・`nonce`・`code_verifier`・要求の ID・上流・戻り先（**改ざんできない形で包む**。net10.0 は DataProtection、net48 は `MachineKey`） |
| 期限 | **20 分**（上流でサインインし、同意するまで）。**戻りで 1 回だけ読んで消す** |
| 無いとき | **戻りを断る**（期限切れ・連携を始めていないブラウザ・http で保持されなかった）。エラー画面になり、OPERATION のログに `has no state of its start` が残る |
| 複数インスタンス | **net10.0 は DataProtection の鍵を共有する**（`DataProtectionKeyPath`。#251）。**net48 は `machineKey` をそろえる** |

**http では保持されないので、ID 連携も通らない**（上の Cookie と同じ）。**同時に進められる連携は 1 つ**（後から始めた連携が、前の状態を上書きする。セッションのときと同じ）。**戻り先（`ReturnUrl`）も Cookie に入る**ので、**ブラウザの Cookie の上限（おおむね 4KB）を超えるほど長い戻り先では、状態が保存されず、戻りで断られる**（以前はセッションに入れていたので上限が無かった）。

### リバース プロキシや TLS 終端の背後に置く（#279）

**プロキシが https で受けて、アプリへは http で渡す配備**
（ALB / nginx / Front Door、コンテナの前段）では、
**アプリは「自分は http で呼ばれた」と思っている。**

| 見るもの | 何が起きるか |
|---|---|
| `Request.Scheme` | `http`。**`issuer` やリダイレクト先の URI が http で組まれる** |
| `Request.IsHttps` | `false`。**`Secure` を伴う Cookie の判定が狂う** |
| `UseHttpsRedirection` | **転送先のポートが判らないので、黙って素通りする** |

**転送ヘッダの取り込みを、設定で切り替えられる**（上流 Open棟梁 #549）。

```json
// appsettings.json
"UseForwardedHeaders": "on",
"ForwardedHeadersKnownProxies": "10.0.0.4, 10.0.0.5",
"UseHttpsRedirection": "on",
"CookieSecurePolicy": "always",
```

- **`UseForwardedHeaders` はパイプラインの先頭で呼んでいる**（`Startup.Configure`）。
  後ろに置くと、**それより前に動いたものが古いスキームを見る**
- **`KnownProxies` / `KnownIPNetworks` は空にしてから詰めている。**
  既定は `127.0.0.1` / `::1` だけで、**コンテナ間のプロキシは別のアドレスから来るため弾かれる**
- **`ForwardedHeadersKnownProxies` を書かないと、転送ヘッダを送った相手を問わない。**
  **プロキシを経由せずアプリに直接届く経路があるなら、列挙すること**
- **`UseHttpsRedirection` には転送先のポートが要る。**
  `ASPNETCORE_HTTPS_PORT`（**単数形**。`ASPNETCORE_HTTPS_PORTS` ではない）か、上の転送ヘッダ経由。
  **判らないときは例外にならず、リダイレクトしないだけ**なので気付きにくい

> **Cookie ポリシーは DI 側に一本化した**（#279。`services.Configure<CookiePolicyOptions>`）。
> **`app.UseCookiePolicy()` に引数を渡す overload は、DI の設定を読まない。**
> **`SameSite=None` の明示は外していない** — **外すと `samesite` 属性ごと出なくなり**（実測）、
> **ブラウザ側の既定（Chrome は `Lax`）になる**ため。**ID 連携の戻りで Cookie が送られなくなる。**

**ここに挙げたのはすべて net10.0 版だけである**（net48 版は IIS 側の設定）。

## 6. 秘密の扱い

**`app.config` / `appsettings.json` の内容を、報告・コミット メッセージ・Issue 本文に転記しない。**

含まれるもの。

- `TestUserPWD`
- `OAuth2ClientsInformation` の各 `client_secret`
- `connectionStrings` のパスワード
- `RsaPfxPassword` / `EcdsaPfxPassword` / `SpRp_*PfxPassword`

設定の変更を共有するときは、**雛形（`_app.config` / `_appsettings.json`）側に書く。**
雛形の値はプレースホルダ（`[password of TestUser]` など）である。

E2E テストは、**実行時にアプリ自身の構成ファイルから読み出す。**
テスト コードにもテスト設定にも、秘密は書かない（[`14_TESTING.md`](14_TESTING.md) 9 節）。

### user store に入る秘密を暗号化する — `UserStoreSecretPassword`（#297）

**DB に入る `client_secret` を、暗号化して保管できる。**

| 設定キー | |
|---|---|
| **`UserStoreSecretPassword`** | **暗号化する鍵（パスワード）。** **空なら暗号化しない**（平文のまま ＝ 従来どおり） |

**対象は 3 列**である（**どれも「元に戻せる形」でなければならない**）。

| 表 | 列 | なぜ戻せる形が要るか |
|---|---|---|
| `Saml2OAuth2Data` | `ClientSecret` | **クライアント認証で照合し、管理画面で再表示する** |
| `IdFederationUpstreams` | `ClientSecret` | **上流へ送る**（`/token` のクライアント認証） |
| `IdFederationUpstreams` | **`SigningPfxPassword`** | **`.pfx` を開くために使う**（#292 の段階 4-b） |

**だからハッシュは取れない。** **対称鍵で暗号化する。**

| | 書く形（`enc:v2:`。#646） | 読むだけの形（`enc:v1:`。#297） |
|---|---|---|
| 暗号 | **AES-256-GCM**（タグ 128 ビット。Open棟梁 の `AeadA256Gcm`。**改ざんを確かめる**） | AES-CBC（PKCS7）。**改ざんを確かめない** |
| 鍵の導出 | **PBKDF2(SHA-256, 60 万回)**。単位は列ごとに決めてある（下の表） | PBKDF2(SHA-256, 10 万回)。1 件ごと |
| 形 | **`enc:v2:` ＋ base64(導き方 1 ＋ salt 16 ＋ nonce 12 ＋ 暗号文 ＋ タグ 16)** | `enc:v1:` ＋ base64(salt 16 ＋ IV 16 ＋ 暗号文) |
| salt / nonce（IV） | **1 件ごとに作る**（**同じ秘密でも、毎回違う暗号文になる**） | 同じ |
| 印 | **先頭の `enc:v2:`・`enc:v1:`**（**暗号文か平文か、どの形かを、見れば分かる**） | |
| 実装 | `Util/Sts/SecretProtector`。**保存と読み出しの境目は Provider の 2 か所だけ** | |

**`enc:v1:` の行は読めるまま残し、次に保存したときに `enc:v2:` で書き直す**（#646。一括で書き直す道具は無い）。
**書き直すまでの行は、改ざんを確かめられない**（OWASP ASVS 5.0.0 11.3.3。MAC の無い CBC だったため）。

**鍵の導き方は、列ごとに決めてある**（#646。設定では選ばない。`SecretProtector.Protect` のオーバーロード）：

| 列 | 導き方 | PBKDF2 が走るとき | 理由 |
|---|---|---|---|
| `Saml2OAuth2Data.ClientSecret` | **プロセスで 1 回**（`PerProcess`。既定）。1 件ごとの鍵は、その結果と 1 件ごとの salt から **HKDF-SHA256**（RFC 5869） | **起動後に初めて秘密を扱うとき 1 回** | 登録が多く、**クライアント認証のたびに読む** |
| `IdFederationUpstreams.ClientSecret`・`SigningPfxPassword` | **1 件ごと**（`PerSecret`。1 件ごとの salt） | **保存のたび**と、**起こし直した後にその上流を初めて使うとき** | 上流は数件で、保存も稀 |

- **PBKDF2 の 60 万回は、net48 版で 1 回 4 秒、net10.0 版で 0.6 秒かかる**（実測 2027/01/01）。1 件ごとでは、この時間が件数だけ掛かる
- **プロセスで 1 回の PBKDF2 の salt は固定**（用途の名前）なので、**同じパスワードを使う配備どうしを、まとめて総当たりされうる**（1 件ごとの salt なら、されない）。**パスワードは、暗号論的な乱数で作った 128 ビット以上の値にする**（下の「サーバの秘密の値の作り方」。#649）
- **読むときは、暗号文の中の印（導き方の 1 バイト。AAD にも入れる）に従う**ので、導き方の違う行が混ざっても読める

**実測（2026/10/14。SQL Server。#646 の前）** : `Saml2OAuth2Data.ClientSecret` は
**`enc:v1:…`（115 文字）**で入っている（**平文に見える 4 行は空文字** ＝ public クライアント）。
**#646 の後に保存した行は `enc:v2:…`** で入る（平文 43 文字の `client_secret` なら 127 文字。512 の列に入る平文は 333 バイトまで）。

> **列は 512 に広げた**（3 方言とも）。**暗号文は平文より長くなる。**

> **Open棟梁 の `SymmetricCryptography` は使っていない。**
>
> **最初は使おうとして、`EncryptString` がスタック オーバーフローでプロセスを落とした**
> （Open棟梁 [#608](https://github.com/OpenTouryoProject/OpenTouryo/issues/608)。
> **複製の更新で直っている**ことは実測で確かめた）。
>
> **直った後も、こちらで組んだ形を残している。** **理由は暗号の形である。**
>
> | | `SymmetricCryptography`（実測 2026/10/14） | **この実装** |
> |---|---|---|
> | salt / IV | **持たない**（**同じ平文が毎回同じ暗号文**になる） | **1 件ごとに作る** |
> | 同じ秘密を使う登録 | **暗号文が一致するので、外から分かる** | **分からない** |
>
> **標準 API（`Aes` ＋ `Rfc2898DeriveBytes`）で組んでいる**（net48 / net10.0 とも同じ形。
> **鍵の導出だけ `#if NETFX` で分ける** — net48 に `Rfc2898DeriveBytes.Pbkdf2`（静的）が無い）。

> **導いた鍵はキャッシュする**（`salt` ごと）。
> **`client_secret` はクライアント認証のたびに読む**ので、
> **キャッシュが無いと 1 回ごとに 10 万回の導出が走る** —
> **実測で E2E の通しが 137 秒 → 922 秒**になった。

**この設定で守れるのは「DB を見られたとき」である。**

| | |
|---|---|
| 守れる | **DB だけを見られたとき**（行をそのまま読んでも、秘密は読めない） |
| **守れない** | **設定ファイルを見られたとき**（**この鍵も、そこに在る**）。**ファイルの権限で守る** |

**本番では、この鍵を設定ファイルに直接書かないこと**（環境変数・秘密の管理機構から渡す）。

> **既存の平文の行の移行は、この Issue では扱っていない**（#297 の決め事）。
> **印が無い値は、そのまま返す**ので、**鍵を後から設定した配備では、
> 書き直した行から順に暗号文になる。**
> **まとめて変換する道具は、別途である。**

### pairwise の `sub` と persistent の NameID を作る鍵 — `SaltParameter`

| 設定キー | |
|---|---|
| **`SaltParameter`** | **pairwise の `sub`・SAML2 の persistent の NameID の HMAC-SHA256 の鍵の元**（`PPIDExtension`。#646）。ほかに、net48 版の外部ログインの追加で、偽造防止の値を置く名前に使う（こちらは名前で、秘密ではない） |

- **推測されると、ほかのサイトが同じ pairwise の `sub` を作れる**（利用者とクライアントの組から作る値なので、Sector ごとに分ける目的が崩れる）
- **値を替えても、出した `sub`・NameID は変わらない**（表 `SubjectIdentifier` に記録した値を返す。#646）。変わるのは、記録の無い組に新しく出す値である
- 雛形の値は `[Please set a random string for each site.]` である。**そのまま使わない**

### サーバの秘密の値の作り方（`UserStoreSecretPassword`・`SaltParameter`。#649）

**どちらも、暗号論的な乱数で作った 128 ビット以上の値にし、配備ごとに別の値にする。** 文書・雛形・サンプルの値を使わない。

- **128 ビットは、base64 で 22 文字**（パディングを除く）。下の 1 行は 256 ビット（base64 で 44 文字）を作る
- **`UserStoreSecretPassword` は、鍵を PBKDF2（60 万回）で導くが、守りの強さはこの値の推測されにくさで決まる。** クライアントの秘密の列は導出の salt が固定（上の表）なので、**同じ値を使う配備どうしは、まとめて総当たりされうる**。乱数で 128 ビット以上なら、salt の有無によらず総当たりは成り立たない（配備ごとの salt を持たせる設定は、この理由で作っていない。#649）
- **`UserStoreSecretPassword` を替えると、それまでに暗号化した行を読めなくなる**（読み替える道具は無い）。替えるなら、秘密を登録し直す
- **本番では、設定ファイルに直接書かない**（環境変数・秘密の管理機構から渡す。上の節）

```powershell
# Windows PowerShell 5.1・PowerShell 7 の両方で動く（暗号論的な乱数の 32 バイトを base64 にする）
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

**起動時に確かめる**（`ProductionCheck.ServerSecretWarnings`。`UserStoreType` が `mem` でないときだけ。**起動は止めない**。11 節「起動時の自動確認」）。

| 警告 | いつ |
|---|---|
| `UserStoreSecretPassword` が空（**秘密を平文で保管する**） | 空のとき（暗号化しない従来の振る舞いで、誤りではないが知らせる） |
| 短いか雛形の値（**推測されうる**） | `UserStoreSecretPassword`（空でないとき）・`SaltParameter`（空を含む）が 22 文字より短いか、雛形の穴埋めの値のまま |

**長さだけでは、乱数で作ったかは分からない**（22 文字の単語の並びも通る）。確かめは、短い値と雛形の値を拾うためのものである。

## 7. `UserStoreType`

```json
"UserStoreType": "mem",   // mem / sql / ora / npg
```

| 値 | 意味 |
|---|---|
| `mem` | メモリ。**再起動で消える。** テスト ユーザは初回アクセスで作られる |
| `sql` | SQL Server |
| `ora` | Oracle |
| `npg` | PostgreSQL |

E2E テストは既定で `mem` を使う。**前後で状態を掃除する必要が無い**のが理由。
`sql` / `ora` / `npg` に切り替えても回せる（[`14_TESTING.md`](14_TESTING.md) 1 節「ストアを切り替える」、#207）。

> **`sql` / `npg` を使っている既存環境は、`CibaData` に `UserId` 列の追加が要る。**
> CIBA の返答（`/ciba_result`）は、**要求が誰宛てだったか**を照合してから結果を書き込む。
> その宛先を持つ列で、`Create_UserStore.sql` には入れてあるが、
> **作成済みのデータベースには自動では増えない。**
>
> ```sql
> ALTER TABLE [CibaData] ADD [UserId] [nvarchar](128) NULL;   -- SQL Server
> ALTER TABLE CibaData ADD UserId varchar(128) NULL;          -- PostgreSQL
> ```
>
> 列が無いと、CIBA の要求の登録（`INSERT`）が失敗する。
> なお**列を足す前の保留中の要求は、承認できない**（宛先が記録されていないため）。
> `ora` にも `DeviceAuthZData` / `CibaData` を追加した（#206）。
> **`ora` の既存環境は、列ではなく表ごと足す**（元々この 2 表が無かったため）。
> 実機（`gvenzl/oracle-free:23-slim`）で E2E を通してある（#208）。
> `NVARCHAR2(800)` の列への一意制約も、`db_block_size` 8192・`max_string_size` STANDARD の
> 既定のままで作成された。

> **クライアント登録（`Saml2OAuth2Data`）は、JSON 1 列から専用列になった**（#270）。
>
> **`UnstructuredData` 列は無くなり、`ClientID` 以下 17 列になった**
> （`ClientSecret` / `RedirectUri*` / `WebOrigins` / `Jwk*` / `*Alg` / `ClientMode` /
> `RequirePkce` / `ClientName` など。列名は属性名と同じ）。
>
> **移行用のスクリプトは置いていない。** 既存のデータベースは次のどちらか。
>
> - **`Create_UserStore.sql` を流し直す**（E2E 用の `container/Store/` は使い捨てなのでこれ）
> - **`ALTER` で 16 列を足し、画面から再登録する**
>
> **列を足しただけでは、登録済みのクライアントは読めない**
> （古い JSON は読まないため。**値を残したい場合は、落とす前に JSON 関数で列へ写せる**
> — SQL Server `JSON_VALUE`、PostgreSQL `::json ->>`、Oracle `JSON_VALUE`）。
>
> **`RequirePkce` だけは `NOT NULL`** なので、`ALTER` で足すときは既定値が要る。

> **同意（consent）を記録する表を足した**（#272 の段階 2）。
>
> ```sql
> CREATE TABLE [ConsentGrant](
>     [UserId] [nvarchar](38) NOT NULL,        -- *PK
>     [ClientID] [nvarchar](256) NOT NULL,     -- *PK
>     [Scopes] [nvarchar](1024) NOT NULL,      -- 許可した scope（空白区切り。辞書順）
>     [CreatedDate] [smalldatetime] NOT NULL,
>     [UpdatedDate] [smalldatetime] NOT NULL
> )
> ```
>
> **これが無いと `prompt=none` の判定ができない。**
> 以前は**記録を持たず、`prompt=none` で無条件に同意画面を飛ばしていた**
> （`ANALYSIS-IdP.md` の C-3）。
>
> **既存のデータベースにはこの表が要る。**
> **`Create_UserStore.sql` を流し直す**か、**表を 1 つ足す**
> （`Users.Id` への FK（`ON DELETE CASCADE`）も張る。おかないと利用者を消しても同意が残る）。
> **表が無いと、認可が通らなくなる**（同意の読み書きで落ちる）。
>
> **設定キーは置いていない。** **常に仕様どおり**である。
> **記録が無いクライアントの `prompt=none` は `consent_required`** になるので、
> **初回は必ず同意画面を通る**（一度通せば、その後は飛ぶ）。
>
> **利用者は `/Manage/ConsentGrants` から取り消せる。**
> **発行済みのトークンは失効しない**（そちらは `/revoke`。RFC 7009）。

> **ID 連携の連携キーの幅を広げた**（#292）。
>
> | 列 | 以前 | いま | 入る値 |
> |---|---|---|---|
> | `UserLogins.LoginProvider` | 128 | **512** | **相手の `iss` / entityID**（URI なので `Const.MaxLengthOfUri` と同じ） |
> | `UserLogins.ProviderKey` | 128 | **256** | **相手の `sub` / `NameID`**（`sub` は 255 文字以内、persistent な `NameID` は 256 文字以内と決まっている） |
>
> **上流が n 件になると、長い値を踏む確率が上がる**（#292）。
> **溢れたときに切り詰めはしない** — **連携のサインインが `INSERT` で落ちる。**
>
> **既存のデータベースは、`Create_UserStore.sql` を流し直すか、列を広げる。**
> **SQL Server は PK を落としてから広げ、張り直す**（他の 2 つは `MODIFY` / `TYPE` だけでよい）。
>
> ```sql
> -- SQL Server
> ALTER TABLE [UserLogins] DROP CONSTRAINT [PK.UserLogins];
> ALTER TABLE [UserLogins] ALTER COLUMN [LoginProvider] [nvarchar](512) NOT NULL;
> ALTER TABLE [UserLogins] ALTER COLUMN [ProviderKey] [nvarchar](256) NOT NULL;
> ALTER TABLE [UserLogins] ADD CONSTRAINT [PK.UserLogins] PRIMARY KEY NONCLUSTERED
>     ([UserId] ASC, [LoginProvider] ASC, [ProviderKey] ASC);
>
> -- Oracle
> ALTER TABLE "UserLogins" MODIFY ("LoginProvider" NVARCHAR2(512), "ProviderKey" NVARCHAR2(256));
>
> -- PostgreSQL
> ALTER TABLE userlogins ALTER COLUMN loginprovider TYPE varchar(512);
> ALTER TABLE userlogins ALTER COLUMN providerkey   TYPE varchar(256);
> ```
>
> **PK は 3 列で (38 + 512 + 256) × 2 = 1612 バイト**になる。
> **SQL Server 2016 以降が前提**である（索引キーの上限が 1700 バイト）。
> **2014 以前の上限は 900 バイト**なので、**この定義は上限を超える**
> （可変長の列なので、作成は警告で通り、**長い値を入れたときに失敗する**）。
> **2014 以前では未検証**である。**実機で測ったのは 2022**（`container/Store/` のコンテナ）。
>
> **Oracle・PostgreSQL は、既定の設定のまま収まる**
> （Oracle は `db_block_size` 8192 で索引キーが約 6398 バイトまで、
> PostgreSQL の btree は約 2704 バイトまで）。

**3 つの DDL がミラーかどうかは、機械的に確かめられる。**

```powershell
cd root
.\CompareDdl.ps1           # 差があれば赤く出て、終了コードが 1 になる
.\CompareDdl.ps1 -Detail   # 差の無いテーブルも並べる
```

`Create_UserStore.sql`（テーブルと列）と `Select_UserStore.sql`（SELECT 対象）の**両方**を見る。
**型は比べない**（`nvarchar(max)` と `NVARCHAR2(2000)` のように、対応はするが同一ではない）。
**SQL が実行できるかは分からない。** それは、ストアを切り替えて E2E を回して確かめる
（[`14_TESTING.md`](14_TESTING.md) 1 節「ストアを切り替える」、#207）。

### 外部キーの子の列のインデックス（#329）

`Saml2OAuth2Data.OwnerUserId`・`FIDO2Data.UserName`・`SubjectIdentifier.UserId` にインデックスが無かった。
利用者を消すと連鎖削除が子の表を全件走査し、**同時の削除とデッドロックして HTTP 500 になることがあった**
（SQL Server の `1205`）。**配備済みの DB には、次の文を流す。**
インデックスの作成中は、その表への書き込みが待たされる。

```sql
-- SQL Server
CREATE NONCLUSTERED INDEX [IX_Saml2OAuth2Data.OwnerUserId] ON [Saml2OAuth2Data] ([OwnerUserId] ASC);
CREATE NONCLUSTERED INDEX [IX_FIDO2Data.UserName] ON [FIDO2Data] ([UserName] ASC);
CREATE NONCLUSTERED INDEX [IX_SubjectIdentifier.UserId] ON [SubjectIdentifier] ([UserId] ASC);
```

```sql
-- Oracle
CREATE INDEX "IX_Saml2OAuth2Data.OwnerUserId" ON "Saml2OAuth2Data" ("OwnerUserId" ASC);
CREATE INDEX "IX_FIDO2Data.UserName" ON "FIDO2Data" ("UserName" ASC);
CREATE INDEX "IX_SubjectIdentifier.UserId" ON "SubjectIdentifier" ("UserId" ASC);
```

```sql
-- PostgreSQL
CREATE INDEX IX_Saml2OAuth2Data_OwnerUserId ON Saml2OAuth2Data (OwnerUserId);
CREATE INDEX IX_FIDO2Data_UserName ON FIDO2Data (UserName);
CREATE INDEX IX_SubjectIdentifier_UserId ON SubjectIdentifier (UserId);
```

### 利用者の更新の楽観排他 — `Users.ConcurrencyStamp`（#316）

`Users` の更新は、**読んだ時点から行が変わっていたら失敗する**。以前は後勝ちで、並行した要求の書き込みが消えていた。
失敗の数えとセキュリティ スタンプは読み直してやり直すが、**画面の編集は、競合するとエラーを出して再表示する。**

**配備済みの DB には、新しい版を動かす前に、次の文を流す**（**列が無いと、利用者の作成と更新が失敗する**）。
**既存の行は NULL のままでよい**（最初の更新で値が入る）。

```sql
-- SQL Server
ALTER TABLE [Users] ADD [ConcurrencyStamp] [nvarchar](38) NULL;
```

```sql
-- Oracle
ALTER TABLE "Users" ADD ("ConcurrencyStamp" NVARCHAR2(38) NULL);
```

```sql
-- PostgreSQL
ALTER TABLE Users ADD COLUMN ConcurrencyStamp varchar(38) NULL;
```

### セッションの置き場 — `SessionStoreType`（#256）

**`UserStoreType` とは別のストアである。** 利用者やトークンではなく、
**画面のセッション**（`HttpContext.Session`）の置き場を決める。

```json
"SessionStoreType": "mem",   // mem / sql / redis
"SessionStoreConnectionString": "",
```

| 値 | 置き場 | 複数インスタンス |
|---|---|---|
| `mem` | プロセス内（`AddDistributedMemoryCache`） | **共有されない** |
| `sql` | SQL Server のテーブル（`AddDistributedSqlServerCache`） | 共有される |
| `redis` | Redis（`AddStackExchangeRedisCache`） | 共有される |

**雛形の既定は `mem`で、キーを書かなければも `mem`。**
**単一インスタンスなら、これで正しい**（既存の配備も従来どおり動く）。
**インスタンスを増やすなら `redis` または `sql` にする**（次項）。

**net10.0 版だけが読む。** net48 版は `Web.config` の `sessionState` で選ぶ
（`InProc` / `StateServer` / `SQLServer` / Oracle は `Custom`）。雛形は `StateServer` で、
**ASP.NET 状態サービス（`aspnet_state`）が止まっていると画面が 500 になる**
（[`14_TESTING.md`](14_TESTING.md) 8 節）。

#### `mem` のままスケールアウトすると、途中で失敗する

**セッションに置いているのは、途中の状態である。** 要求が別のインスタンスへ回ると読めない。

| 置いているもの | 壊れるとどうなるか |
|---|---|
| ID 連携の `state` / `nonce` / `code_verifier` | 上流から戻った先が別のインスタンスだと、照合できずサインインが失敗する |
| 管理画面の `access_token` / `get_oauth2_token_state` | 「OAuth2 のトークンを取得」以降の操作ができない |
| FIDO2 の challenge | 登録・認証が成立しない |
| 自己テスト画面の値 | 画面の往復が途切れる |

**実測では 14 キー・46 か所がセッションを使っている**（net10.0 版）。
**Cookie へ寄せる案は採らなかった**（量と、`access_token` を Cookie に置きたくないため）。

#### `sql` はテーブルが要る

```powershell
sqlcmd -S localhost,1433 -U sa -P '...' -i root\files\resource\MultiPurposeAuthSite\Sql\sqlserver\Create_SessionCache.sql
```

**`dotnet sql-cache create` が作るものと同じスキーマ**である（列名・型・索引を変えると動かない）。
スキーマ名・テーブル名は `Const.SessionCacheSchemaName` / `Const.SessionCacheTableName` に
置いてあり、**設定キーにはしていない**（DDL とコードを食い違わせないため）。

> **`Create_UserStore.sql` は DATABASE を作り直す。**
> 後から流すと `SessionCache` は消える。**UserStore を作り直したら、これも流し直す。**

#### `redis` は方言に依らない

**Oracle / PostgreSQL 用の `IDistributedCache` は標準に無い。**
`UserStoreType` が `ora` / `npg` の配備でセッションを共有するなら、**`redis` を選ぶ。**
（3 方言が揃わない唯一の設定である。）

#### 接続文字列が無ければ、起動時に落とす

**`mem` 以外で `SessionStoreConnectionString` が空なら、`ConfigureServices` で例外を投げる。**
`IDistributedCache` は**最初にセッションを触った時に**落ちるので、
そのままだと**起動は通り、画面が 500 を返すだけで理由が分からない。**

```
Unhandled exception. System.InvalidOperationException:
SessionStoreType が SqlServer なので、SessionStoreConnectionString が必要です。
```

### SAML2（#276）

**実装しているのは SP-initiated Web Browser SSO Profile** である（最も初歩的なもの）。
**SLO・アサーションの暗号化・Artifact バインディング・IdP-initiated（未承諾応答）は持っていない。**

| 設定キー | 既定 | |
|---|---|---|
| `Saml2RequestEndpoint` | `/saml2request` | **IdP の口**（SSO）。メタデータの `SingleSignOnService` にこの値が出る |
| `Saml2ResponseEndpoint` | `/Account/AssertionConsumerService` | **自己テストの SP の口**（`redirect_uri_saml` を `test_self_saml` で登録したときの展開先） |
| `Saml2AssertionExpireTimeSpanFromMinutes` | `30`（**分**） | **アサーションの有効期限**（#276）。**書かなければ `OidcIdTokenExpireTimeSpanFromMinutes` を使う**（従来の振る舞い） |
| `RsaPfxFilePath` | — | **応答の署名鍵**。メタデータの `KeyDescriptor` に、対応する証明書（`RsaCerFilePath`。空なら `SpRp_RsaCerFilePath`。#339）が出る |

クライアントの登録（`OAuth2ClientsInformation` または管理画面）側は次の 2 つ。

| 登録項目 | |
|---|---|
| `redirect_uri_saml` | **ACS URL**（`AssertionConsumerServiceURL`）。**n 件を空白で区切って書ける**（`redirect_uri_*` と同じ形。#463。**以前は 1 本だった**）。**先頭が既定の値**（要求に ACS URL が無いときに返す先。自己テストも先頭を使う） |
| `jwk_rsa_publickey` | **`AuthnRequest` の署名を検証する鍵**（OAuth2 側と共用） |

**応答の `Audience` は、SP の entityID（要求の `Issuer` そのもの）**（SAML Profiles §4.1.4.2。#389）。**`Recipient` は ACS URL**（従来どおり）。

- **以前は `Audience` に ACS URL を入れていた。** **`Audience` を ACS URL と照合する SP は、`AudienceMismatch` で断る**ようになる
- **移行：SP の側で、`Audience` を自分の entityID（要求に入れる `Issuer`）と照合する。** Open棟梁 の SP は、**`SpRp_Saml2SpEntityId` に、要求の `Issuer` と同じ値を設定する**（OpenTouryo#693。無ければ `Audience` を ACS URL と照合する）。**Open棟梁 のサンプル（Samples4SpRp）は、既定で設定済み**（`http://` ＋ client_id。OpenTouryo#708）
- **設定で以前の値（ACS URL）に戻すことはできない**（#389 で決めた）
- **この配備の SP の役（自己テスト・ID 連携）は、`Audience` を自分の entityID（"http://" ＋ client_id）と照合する**
- **SAML2 の ID 連携の上流 IdP も、`Audience` に entityID（この配備が要求に入れる `Issuer`）を入れなければならない。** **#389 より前の版の汎用認証サイトなど、`Audience` に ACS URL を入れる上流とは、`AudienceMismatch` で通らない**（上流を先に更新する。この配備の側で ACS URL に戻す設定は無い）

**応答は HTTP-POST Binding だけで返す**（#445。SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect を使うことを禁じる）。
- **要求の `ProtocolBinding` が HTTP-Redirect でも、断らずに POST で返す**（Open棟梁 の部品に `UnsupportedBinding` が無く、断ると Redirect を求める SP が SSO できなくなるため）
- **以前は要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた。** **ACS が GET（Redirect Binding）しか受けない SP は、SSO できなくなる**（その SP は仕様に反する）。移行：SP の ACS で POST を受ける
- 署名は XML の中に入る（Redirect の応答の `SigAlg`・`Signature` のクエリは付かない）

**未サインインの利用者に HTTP-POST Binding で届いた要求は、Cookie に預けて、サインインの後に続ける**（#448）。
**以前は、サインインの画面へ送ると要求が消え（本文の `SAMLRequest` は戻り先に残らない）、SSO が続かなかった。** HTTP-Redirect Binding の要求は、クエリに在るので従来どおり続く。

| | |
|---|---|
| 預けるもの | **署名と `Destination` を確かめた**要求（`SAMLRequest`・`RelayState`）。**改ざんできない形で包んだ Cookie**（`saml2_pending_request`。接頭辞が掛かる。`SameSite=None; Secure`。net10.0 は DataProtection、net48 は `MachineKey`） |
| 戻り先 | 続きの口（`<Saml2RequestEndpoint>?saml2_resume=1`）。**サインインの後に 1 回だけ引き出し、署名から確かめ直して応答する** |
| 期限 | **20 分**（サインインを終えるまで） |
| 預けられないとき | **要求が大きく、Cookie の上限（おおむね 4KB）を超える**と、エラー画面になり、OPERATION のログに `could not be kept until sign-in` が残る（要求の XML は Deflate で縮めて預けるので、署名した普通の要求は収まる） |
| 確かめに通らない要求 | **サインインを求めずに、エラーの応答（`Requester` など）を返す**（以前は、サインインの後に返していた） |

**預けられる要求は 1 つ**（同じブラウザで、サインインの前に別の POST の要求が届くと、後の要求で上書きされる）。**http では Cookie が保持されないので、未サインインの POST の要求は続かない**（5 節「https で動かすこと」）。**net10.0 を複数台で動かすなら、DataProtection の鍵を共有する**（#251。net48 は `machineKey` をそろえる）。

> `saml_name_id_format` という登録項目が雛形に書かれているが、**実装は読んでいない。**
> **`NameID` の形は、要求の `NameIDPolicy` だけで決まる。** **`NameIDPolicy` の無い要求は `unspecified` として扱う**（SAML Core 3.4.1 の任意の要素。**以前は、Open棟梁 の部品が必須にしており、断っていた**。OpenTouryo#763。#510）。
> **IdP の役の SAML2 の応答・アサーションの署名は、Exclusive C14N で正規化する**（OpenTouryo#763 から。以前は Inclusive C14N）。SP の検証は署名に書かれた方式に従うので、ふつうは影響しない。

#### ID 連携の 4 つの脚（#286 / #289 / #290 / #291）

> **雛形（`_appsettings.json` / `_app.config`）では、ID 連携のキーはすべてコメントにしてある**（既定では ID 連携を使わない）。
> **値はコメントの中に残してある**（上流は `container\E2E\` の 44301）。以下の表の「値」は、そのコメントの値である。
> **使うなら、折り返し口と、上流の登録（複数キー `IdFederationUpstreams` か、単数キーの一方）のコメントを外す。**
> **E2E では `test.ps1` が単数キーを環境変数で渡す**（`Set-IdFederationEnv`）。**複数キーの経路は、下流コンテナで測る**（`CN-5.*`）。

**ID 連携では、この IdP が真ん中に立つ。** **下流 IdP（＝この配備）と呼ぶ。**

```
SPRP→(1)→下流IdP→(2)→上流IdP
SPRP←(4)←下流IdP←(3)←上流IdP
```

| 脚 | 何が流れるか | 署名する側 | 検証する側 | 検証鍵（設定） |
|---|---|---|---|---|
| **(1)** | **SPRP の要求**（`AuthnRequest` / 認可要求） | SPRP | **下流 IdP** | **クライアント登録の `jwk_rsa_publickey`**（**相手ごと**） |
| **(2)** | **下流 IdP の要求**（`AuthnRequest` / 認可要求） | **下流 IdP** | 上流 IdP | **上流に登録した自分の公開鍵**（上流側の設定） |
| **(3)** | **上流 IdP の応答**（アサーション / `id_token`） | 上流 IdP | **下流 IdP** | **`IdFederation*`**（下の 2 節） |
| **(4)** | **下流 IdP の応答**（アサーション / `id_token`） | **下流 IdP** | SPRP | **この配備の証明書**（`/samlmetadata` / `/jwkcerts` で広告する） |

**protocol で、署名する脚が違う。**

| | (1) 要求 | (2) 要求 | (3) 応答 | (4) 応答 |
|---|---|---|---|---|
| **SAML2** | **署名する**（SP が署名し、**下流は登録値で検証**） | **署名する**（`SpRp_RsaPfxFilePath` ＝ `*_Client.pfx`） | **署名する** | **署名する**（`RsaPfxFilePath` ＝ `*_Server.pfx`） |
| **OIDC** | **しない**（`client_secret` ＋ PKCE。**`client_assertion` / Request Object を使う登録だけ、同じ `jwk_rsa_publickey` で検証**） | **しない**（`client_secret_post` ＋ PKCE） | **署名する**（`id_token`） | **署名する**（`id_token` / JARM） |

> **SAML2 は要求にも応答にも署名が在り、OIDC は応答だけ**である。

> **E2E では、上流だけ別の RSA 鍵を使う**（#293 の段階 1）。
> **`container/E2E/docker-compose.yml` の upstream が `RsaPfxFilePath` / `RsaCerFilePath` / `SpRp_RsaCerFilePath` /
> `JwkSetFilePath` を `*_Upstream` に向けている。**（`SpRp_RsaCerFilePath` は、自己テストの相手（自分）の証明書。#339）
>
> | | 公開している RSA の `kid`（実測 2026/10/13） |
> |---|---|
> | 上流（44301） | `ZB2dUcdK9F7wPQ38…`（`SHA256RSA_Upstream.cer`） |
> | 下流（44303） | `W8YPrSZDTP6XB0VT…`（`SHA256RSA_Server.cer`） |
>
> **以前は同じ鍵だった**ので、**(3) の検証鍵を (4) の鍵と取り違えても通ってしまっていた。**
> **分けたので、取り違えると落ちる**（`14_TESTING.md` の歯抜け）。
> **EC の 3 本は共有のまま**（RSA だけを分けた）。

> **(2) の署名も、上流が検証する**（#293 の段階 2）。
> **雛形の `IdFederation` クライアントと、`container/E2E/` の E2E のクライアント 3 件に
> `jwk_rsa_publickey` を登録した**（値は **`*_Client.cer` の JWK** ＝ 下流が (2) の署名に使う鍵の対）。
>
> **以前は登録していなかったので、上流は「鍵がない場合は、通す」経路に入り、
> 署名が検証されていなかった**（`CmnEndpoints.VerifySamlRequest`）。**#400 で、鍵が無ければ断るようにした**（上流の登録に鍵が無いと、ID 連携は通らない）。
>
> **相互運用では、上流に自分の公開鍵を登録してもらうこと。**
> **OIDC の (2) には署名が無い**ので、この登録は SAML2 のためである。

**問題だったのは (3) である。**

**(3) の検証鍵を、Open棟梁 は設定から 1 本だけ選んでいた**
（`SAML2Client.VerifyResponse` / `CmnJwtToken.Verify`）。
**その 1 本（`SpRp_*CerFilePath`）は、この配備では (4) で広告する自分の証明書**でもある。

| | |
|---|---|
| **分けられなかった理由** | **上流の証明書に差し替えると、(4) が壊れる**（**他人の証明書を広告することになる**） |
| **どう解いたか** | **(3) の鍵を、呼び出し側から渡せるようにした**（Open棟梁 [#600](https://github.com/OpenTouryoProject/OpenTouryo/issues/600) / [#601](https://github.com/OpenTouryoProject/OpenTouryo/issues/601)） |
| **渡す値の置き場** | **`IdFederation*` のキー**（#286 / #289 / #291）。**共通設定（`SpRp_*` / `JwkSetUri`）は触らない**（#290。8 節） |

#### 上流 IdP を n 件登録する — `IdFederationUpstreams`（#292 の段階 1）

**上流は n 件登録できる。** **1 件につき、画面の導線（ボタン）が 1 つ出る。**

| 設定キー | |
|---|---|
| **`IdFederationUpstreams`** | **鍵 → 属性の辞書**（`OAuth2ClientsInformation` と同じ流儀。net48 は JSON 文字列 1 本、net10.0 は節） |

**鍵は短い識別子**である。**導線が送る値・Session に控える値・ログに出る値**になる。

| 属性 | | OIDC | SAML2 |
|---|---|---|---|
| `display_name` | 画面に出す名前（空なら鍵） | ○ | ○ |
| `protocol` | **`oidc` / `saml2`**（空なら `oidc`） | ○ | ○ |
| `enabled` | **空なら有効**（`false` で無効） | ○ | ○ |
| **`issuer`** | **期待する `iss`（OIDC）/ `entityID`（SAML2）** — **メタデータ・discovery の照合に使う** | ○ | ○ |
| **`client_id`** | **上流に登録された、自分の `client_id`**（**SAML2 でも要る** — SP の `Issuer` は `http://<client_id>`） | ○ | ○ |
| `client_secret` | 同上 | ○ | － |
| `discovery_url` | 上流の discovery（空なら `authorize_endpoint` の基底から組み立て） | ○ | － |
| `jwk_set_uri` | 上流の JWK Set（**書けば discovery を読まない**。#290） | ○ | － |
| `metadata_url` | 上流のメタデータ（#291） | － | ○ |
| `cer_file_path` | 上流の署名証明書（**倒れ先**） | ○ | ○ |
| `authorize_endpoint` / `token_endpoint` / `userinfo_endpoint` | 上流の口 | ○ | － |
| `sso_endpoint` | 上流の SSO の口（**倒れ先**。メタデータが先） | － | ○ |
| **`signing_pfx_file_path`** | **この上流へ送る `AuthnRequest` に署名する鍵**（#292 の段階 4-a。**空なら共通設定**） | － | ○ |
| `signing_pfx_password` | 上記 `.pfx` のパスワード（**空なら共通設定**。**DB では暗号化して保管する**。#297） | － | ○ |
| `require_authorization_response_iss` | **認可応答に `iss` を求めるか**（RFC 9207 §2.4。#549）。**`true` なら `iss` の無い応答を断り、`false` なら求めない。空なら上流の discovery の `authorization_response_iss_parameter_supported` で決める**（true なら求める。discovery を読めない・`issuer` が違えば求めない）。読めない値は `true`。**user store の登録（表）には列が無い**ので、表の行は空と同じ | ○ | － |
| `create_users` | **この上流から初めて来た利用者を作るか**（#633）。**空なら作る**（以前と同じ。`Role_User`・`Role_Admin` も付く）。**`false` なら作らず、理由の画面で断る** — **その上流の利用者は、事前に登録（ID の同期）しておく**。事前に登録した利用者には、初めての ID 連携で、**上流が検証済みと言ったメアド**で結び付く（`RequireVerifiedEmailForAccountLinking`。#140）。一度結び付いた利用者は、印によらずサインインできる。読めない値は `false`（作らない側に倒す）。**`EnableSignupProcess` は効かない**（#628）。**user store の登録（表）には列が無い**ので、表の行は常に作る | ○ | ○ |
| `email_domains` | **この上流からの ID 連携でだけサインインさせる、メアドのドメイン**（#639）。**空白かカンマで区切って列挙する**（例：`corp.example sub.corp.example`）。**比べ方は完全一致で、大文字小文字は区別しない**（サブドメインは、その名前を書き足す。先頭の `@` は除く）。**そのドメインのメアドの利用者は、パスワードのサインイン・パスキー（net10.0 版）・ROPC・外部ログイン（ソーシャル）でサインインできず、ほかの上流からの ID 連携も断る** — **上流の側の認証（2FA・退職による無効化など）を、下流のパスワードや別の上流で越えさせないため**。パスワードのサインインは、パスワードが合ったときだけ理由を出す（合わなければ今と同じ応答）。ROPC は `invalid_grant`。**管理者も例外にしない**（上流が止まったときに備えるなら、一覧に入らないメアドの管理者を置く）。**無効にした行（`enabled=false`）のドメインも数える**（上流を止めても、パスワードで入れるようにならない）。**そのドメインの利用者は、利用者の管理画面で、メアドをドメインの外へ変えられない**（ほかのドメインの利用者も、そのドメインへは変えられない。管理者の編集画面は除く）。**断るのはサインインとメアドの変更のときだけ**で、**設定を足す前のサインインのセッション・発行したトークンは、期限まで使える**（すぐに止めるなら、その利用者のセッションを終える）。**空なら何も変わらない**（以前と同じ）。読めない値（`@`・空白・ワイルドカードの `*`・空のラベル `..`・全角の英数記号などを含む）は使わず、操作ログに出す（**ワイルドカードは使えない**。サブドメインは名前を書き足す）。**user store の登録（表）には列が無い**ので、表の行には書けない | ○ | ○ |

```jsonc
"IdFederationUpstreams": {
  "upstream1": {
    "display_name": "Upstream IdP (OIDC)", "protocol": "oidc", "enabled": "true",
    "issuer": "https://ssoauth.opentouryo.com",
    "client_id": "...", "client_secret": "...",
    "discovery_url": "https://localhost:44301/.well-known/openid-configuration",
    "jwk_set_uri": "", "cer_file_path": "C:/root/files/resource/X509/SHA256RSA_Server.cer",
    "authorize_endpoint": "https://localhost:44301/authorize",
    "token_endpoint": "https://localhost:44301/token",
    "userinfo_endpoint": "https://localhost:44301/userinfo"
  },
  "upstream1_saml2": {
    "display_name": "Upstream IdP (SAML2)", "protocol": "saml2",
    "issuer": "https://ssoauth.opentouryo.com", "client_id": "...",
    "metadata_url": "https://localhost:44301/samlmetadata",
    "sso_endpoint": "https://localhost:44301/saml2request",
    "cer_file_path": "C:/root/files/resource/X509/SHA256RSA_Server.cer"
  }
}
```

**折り返し口は、共通設定のまま**である（#290 の規則）。

| | 置き場 | なぜ |
|---|---|---|
| **相手ごとの値** | **`IdFederationUpstreams` の各行** | 相手が n 件になれば n 件要る |
| **折り返し口**（`IdFederationRedirectEndpoint` / `IdFederationSaml2ResponseEndpoint`） | **共通設定** | **自分の URL なので、相手ごとに変わらない。** **全ての上流に、同じ 1 本を登録する**（#263。1 文字も違ってはならない） |
| 自分の署名鍵 | **(1) の署名は共通設定**（`SpRp_RsaPfxFilePath` ほか）。**(2) は上流ごとに替えられる**（`signing_pfx_file_path`。#292 の段階 4-a・4-b。**設定でも DB でもよい**） | **Open棟梁 [#606](https://github.com/OpenTouryoProject/OpenTouryo/issues/606) で鍵を渡せるようになった**ので、相手ごとに持てる |

> **どの上流から戻ってきたかは、Session で引く**（開始処理が鍵を控える）。
> **口を相手ごとに分ける案は採らなかった** — **登録値が増え、`redirect_uri` の取り違えが起きやすい。**

**従来の単数キーは、そのまま動く。**

| | |
|---|---|
| **`IdFederationUpstreams` が空** | **従来のキーから 1〜2 件を組み立てる**（鍵は `default` / `default_saml2`） |
| 組み立てに使う値 | OIDC : `SpRp_Issuer` / `OAuth2AndOidcClientID` / `OAuth2AndOidcSecret` / `IdFederationOidcDiscoveryUrl` / `IdFederationJwkSetUri` / `IdFederationOidcCerFilePath` / `IdFederation{Authorize,Token,UserInfo}Endpoint`<br>SAML2 : `IdFederationSaml2IssuerId` / `OAuth2AndOidcClientID` / `IdFederationSaml2MetadataUrl` / `IdFederationSaml2RequestEndpoint` / `IdFederationSaml2CerFilePath` |
| **書いたときの優先** | **`IdFederationUpstreams` が勝つ**（従来のキーは読まれない） |

> **1 件の配備は、見た目も POST も変わらない。**
> **1 件目のボタンの `id` は従来どおり**（`id_federation_signin` / `id_federation_saml2_signin`）、
> **押したときに送る `submitButtonName` も同じ**である。
> **どの上流かは、別の欄（`IdpKey`）で送る** — **空なら先頭の 1 件。**

##### user store にも置ける（#292 の段階 2）

**同じ項目を、DB の `IdFederationUpstreams` 表にも置ける。**
**管理画面（`/IdFederationAdmin`）から足せる**ので、**設定ファイルを書き換えずに増やせる。**

| | |
|---|---|
| **読む順** | **設定 → user store。** **同じ鍵なら設定が勝つ**（設定で固定した配備が、行で黙って変わらない） |
| **画面が編む範囲** | **user store の行だけ**（設定ファイルの行は、画面に出ない） |
| 認可 | **`UsersAdmin` / `RolesAdmin` と同じ**（`EnableAdministrationOfUsersAndRoles` ＋ `SystemAdmin`） |
| 置き場 | **`UsersAdmin` の隣**（**上流の登録は配備全体のもの**で、`Manage/AddSaml2OAuth2Data`（自分のクライアント登録）とは所有者が違う） |
| DDL | **3 方言 ＋ `mem`**（`root/files/resource/MultiPurposeAuthSite/Sql/*/Create_UserStore.sql`） |

**列は設定の属性と同じ**で、**`UpstreamKey` が設定の「鍵」に当たる**
（`Key` は方言の予約語なので避けた）。

**秘密の列は、暗号化して保管する**（#297。`UserStoreSecretPassword`。上の 6 節）。
**`ClientSecret` と `SigningPfxPassword` が対象**で、**どちらも読むときに平文へ戻す**
（**上流へ送る値・`.pfx` を開く値なので、ハッシュは取れない**）。

> **`SigningPfxFilePath` / `SigningPfxPassword` は、段階 4-b で足した列**である
> （**設定の行の `signing_pfx_file_path` / `signing_pfx_password` と同じもの**）。
> **列を足したので、古い DB では落ちる** — **作り直すこと**（`14_TESTING.md`）。

**上流が n 件になると、「2 つの IdP から来た同じ人」が現れる。**
**この製品は、検証済みのメアドで既存アカウントに結ぶ**（アカウント リンク）。

| 順 | 引き方 | |
|---|---|---|
| 1 | **連携キー `(iss, sub)`** | **上流ごとに別の行**（`UserLogins`） |
| 2 | **メアド** | **引けたら、その利用者に `(iss, sub)` を足す** |

**守りは「メアドが検証済みであること」**である（#140 の段階 1。`AccountLink`）。
**RP が再認証を求めていれば（`prompt=login`・`max_age`・SAML の `ForceAuthn`）、上流にも求める**（#563。OIDC は `prompt=login`・`max_age=0`、SAML2 は `ForceAuthn="true"`）。**サインインの `auth_time` は上流の認証時刻**（OIDC の `auth_time`（`claims` パラメタで求める）・SAML2 の `AuthnInstant`）で、**返さない上流は戻った時刻のまま**、**再認証を求めたのに認証し直していない上流は断る**（設定で変えられない）。
**2FA を有効にした利用者には、メアドで自動に結び付けない**（#562。理由の画面を出し、パスワードと 2FA でサインインしてから [ログインの管理] で足してもらう）。**結び付いた後の ID 連携・外部ログインのサインインでも、2FA を求める**（上流の `amr`・`acr` では省かない。設定で変えられない）。
**測定は `CN-5.6`**（#292 の段階 1）。

#### 利用者を事前に登録する（一括取り込み。#640）

**`create_users=false` の上流**（#633）**は、事前に登録した利用者にだけ結び付く。** 登録は、管理画面の **[一括取り込み]（`/UsersAdmin/Import`）** で行う。

| | |
|---|---|
| 認可 | **`UsersAdmin` と同じ**（`EnableAdministrationOfUsersAndRoles` ＋ `SystemAdmin`） |
| 一覧の形 | **1 行に 1 人ずつ `利用者名,メアド[,ロール]`** を貼る。ロールが複数なら `;` で区切る（**空なら `User`**）。**最初の行の 1 列目が `UserName` なら、見出しとして飛ばす**。引用符は使えない |
| 作る利用者 | **メアドを確認済みにし、パスワードを持たせずに作る**（上流からの ID 連携で入る）。**`SystemAdmin`・`Admin` は付けられない**（その行は作らない） |
| 行ごとの確かめ | **通った行だけを作る。** 利用者名（`@` を含まない・64 文字まで）・メアド（形・256 文字まで）・ロール（在るもの）を見る。**同じ利用者名かメアドが一覧の中で重なる行は、どれも作らない** |
| 既に在る利用者 | **同じ利用者名か同じメアドの利用者が在れば、飛ばして変えない**（もう一度取り込んでも同じ結果になる）。**一覧に無い利用者には触れない**（無効化・削除はしない） |
| 上限 | **`UsersImportMaxRows`**（既定 1000 行）。**超えたら、何も作らない** |
| 結果 | **行ごとに、作った・既に在る・作らなかった理由を画面に出し、操作ログに書く** |

> **結び付くには、上流が検証済みと言ったメアドが要る**（`RequireVerifiedEmailForAccountLinking`。#140）。下流のメアドを確認済みにしても、上流の `email_verified` は省けない。
> **逆に、下流の利用者のメアドが未確認なら結び付かない**（#642）。**取り込んだ利用者は確認済みで作る**ので、結び付く。
>
> **取り込んだ利用者はパスワードを持たないが、メアドの持ち主は「パスワードの失念」でパスワードを決められる**（管理画面で 1 人ずつ作った利用者と同じ）。**上流を通らせたいなら、そのドメインを上流の行の `email_domains` に書く**（#639。ID 連携を伴わないサインインを断る）。

#### 上流の口は https に置く（#577）

**Open棟梁 の部品は、上流の Token・UserInfo の口へ、https（かループバックの http）でなければ送らない。上流の鍵（`jwks_uri`・discovery）と SAML2 のメタデータも、https でなければ取らない**（OpenTouryo#806・#811。資格情報・トークンを暗号化しない接続で送らない）。

| 設定キー（Open棟梁） | 雛形の値 | |
|---|---|---|
| `OAuth2AndOidcRequireHttps` | （無し＝`true`） | **`false` にすると、この確かめを外す。** 上流をコンテナの中など内部のネットワークに置き、http で呼ぶ配備だけ（`container/E2E` の下流はそうしている）。**`true`・`false` 以外の値は、Open棟梁 が例外にする** |

- **Token・UserInfo の要求が断られたら、エラーの画面を出し、理由を OPERATION のログに残す**（#577。以前は 500 になった。`RT-577.1`）
- 鍵・メタデータが取れなければ、上流の鍵が決まらないときと同じく断る（測っていない）
- 自己テストの `http://localhost:8080`（`OAuth2ContainerizatedAuthSvrEPRootURI`）は、ループバックなので確かめに当たらない

#### (3) の検証鍵 — OIDC（#289 / #290）

**上流の `id_token`（＝ (3)）の署名を検証する鍵である。**
**OIDC は応答にだけ署名が在る**ので、**OIDC の ID 連携で要る鍵は、これだけ**である
（**(2) は署名しない** — `client_secret_post` ＋ PKCE）。

| 設定キー | 雛形の値 | |
|---|---|---|
| `IdFederationJwkSetUri` | （空） | **上流の JWK Set の URL**。**書けば discovery を読まない**（#290） |
| `IdFederationOidcDiscoveryUrl` | `https://localhost:44301/.well-known/openid-configuration` | **上流の discovery**。**空なら `IdFederationAuthorizeEndpoint` の基底から組み立てる** |
| `IdFederationOidcCerFilePath` | `…/X509/SHA256RSA_Server.cer` | **上流の `id_token` の署名を検証する証明書**（`.cer` のパス）。**空なら従来どおり** |
| `IdFederationRequireAuthorizationResponseIss` | （空） | **上流の認可応答に `iss` を求めるか**（RFC 9207 §2.4。#549）。**空なら上流の discovery の `authorization_response_iss_parameter_supported` で決める**（行の `require_authorization_response_iss` と同じ） |
| `IdFederationCreateUsers` | （空） | **単数キーの上流（OIDC・SAML2 の両方）から初めて来た利用者を作るか**（#633）。**空なら作る。`false` なら作らない**（行の `create_users` と同じ） |
| `IdFederationEmailDomains` | （空） | **単数キーの上流（OIDC・SAML2 の両方）からの ID 連携でだけサインインさせる、メアドのドメイン**（#639。空白かカンマで区切って列挙）。行の `email_domains` と同じ |

**どれかを書けば、上流の鍵で検証する**（Open棟梁 [#601](https://github.com/OpenTouryoProject/OpenTouryo/issues/601) の版へ、
**鍵・`iss`・`aud` を渡す**）。

| 渡すもの | 値 |
|---|---|
| 鍵 | **上の 3 本から決める**（下の「鍵の出どころは 4 段」） |
| `iss` | **`SpRp_Issuer`**（Open棟梁 のクライアント役の設定。**相手の Issuer** である。改名前は `SpRp_Isser`） |
| `aud` | **`OAuth2AndOidcClientID`**（上流に登録した自分の `client_id`） |

**空なら、Open棟梁 が設定から鍵を選ぶ**（従来どおり）。
**ただし、この配備はそこで「自分の JWK Set を `kid` で引く」枝に入る**
（`CmnJwtToken.Verify` が「自分は認可サーバか」で分岐するため。Open棟梁 #601）。

> **開発用の上流は同じ雛形の鍵**なので、**`kid` が一致して検証できてしまう。**
> **鍵の違う OP が相手なら、`kid` が引けず、設定の `.cer` に落ちて失敗する**
> （**失敗側に倒れる**ので安全性の問題ではないが、**連携できない**）。
> **このキーを書くのが、その対処である。**

**導線を出す判定（`IdFederationUpstream.IsUsable`）には入れていない** — **空でも ID 連携は成立する**ためである
（SAML2 側の 4 本とは扱いが違う）。

**鍵の出どころは 4 段**である。

| 順 | 出どころ | ロールオーバー |
|---|---|---|
| 1 | **設定の `IdFederationJwkSetUri`**（上流の JWK Set を直に指す。#290） | **追随する**（`kid` が引けなければ取り直す）。**`issuer` の照合は無い** |
| 2 | **上流の discovery → `jwks_uri` → `kid`**（#289 の段階 2） | **追随する**。**`issuer` を照合する** |
| 3 | **設定の `.cer`**（`IdFederationOidcCerFilePath`） | **追随しない**（上流が鍵を替えたら置き直す） |
| 4 | **渡さない**（従来どおり） | － |

**取得は、1 と 2 のどちらも 1 分に 1 回まで**（`kid` が引けないときだけ取り直す）。

**discovery の在り処は、設定 → 口の基底から組み立て**の順で決まる。

| 順 | |
|---|---|
| 1 | **`IdFederationOidcDiscoveryUrl`**（**SAML2 側の `IdFederationSaml2MetadataUrl` と対称**） |
| 2 | **`IdFederationAuthorizeEndpoint` の基底**（`https://host/authorize` → `https://host/.well-known/openid-configuration`） |

> **組み立てだけでは足りない配備がある。**
> **パスの下に discovery を置く OP**（`https://host/tenant/v2.0/.well-known/openid-configuration`）
> **には、基底だけでは当たらない。** **そのため、設定でも与えられるようにしてある。**

> **`iss` そのものから引かない。** **この製品の `IssuerId` は論理名**であり
> （雛形は `https://ssoauth.opentouryo.com`）、**待ち受けている URL とは別**である
> （実測 : 開発・E2E の上流は `https://localhost:44301`）。

**discovery の `issuer` が `SpRp_Issuer` と一致しなければ、その鍵は使わない**
（**設定の URL を差し替えられた配備で、別の発行者の鍵を信じないため**）。
**引けなければ 2 段目に倒れる**ので、**discovery が落ちていても ID 連携は止まらない。**

#### (2) の宛先と (3) の検証鍵 — SAML2（#286 の段階 1 / 段階 2）

**この IdP が、上流の IdP に対して SP になるときの設定である。**
**OIDC の `IdFederation*Endpoint`（4 本）とは別に持つ。**

**SAML2 は要求にも署名が在る**ので、**(2) の宛先（上流の SSO）と、自分の署名鍵**も要る。

| 脚 | 使う値 |
|---|---|
| **(2)** 送る要求 | 宛先は `IdFederationSaml2RequestEndpoint`（またはメタデータの `SingleSignOnService`）。**署名鍵は `SpRp_RsaPfxFilePath`**（Open棟梁 の `SAML2Client.CreateRedirectRequest` が読む） |
| **(3)** 受ける応答 | 検証鍵は `IdFederationSaml2CerFilePath`（またはメタデータの `KeyDescriptor`）。**期待する Issuer は `IdFederationSaml2IssuerId`** |

**(3) の応答は HTTP-POST Binding で求める**（要求の `ProtocolBinding`。#445）。**SAML Profiles §4.1.2 の手順 5 は、応答に HTTP-Redirect を使うことを禁じる。** **以前は HTTP-Redirect を求めていた。**
受け口（`IdFederationSaml2ResponseEndpoint`）は GET と POST の両方を受けるので、Redirect で返す上流とも連携できる。
**この IdP の側も、#445 から、応答を POST だけで返す**（要求の `ProtocolBinding` によらない）。

**(3) の応答の署名は、`Response` か `Assertion` のどちらかに在ればよい**（SAML Profiles §4.1.4.5。POST の応答は、アサーションごとの署名か `Response` の署名で守る）。
**`Response` の `Issuer` は無くてもよい**（SAML Core 3.2.2 の任意の要素。`Assertion` の `Issuer` で照合する）。
**`Assertion` だけを署名した応答では、`Issuer`・`InResponseTo` を署名した `Assertion` から採り、`Response` の側の値と食い違えば断る。**
**DTD（`<!DOCTYPE …>`）を含む応答は、署名が正しくても断る**（XML 爆弾・XXE。理由は「応答を読めなかった」）。
**以前は、`Assertion` だけを署名した応答・`Response` の `Issuer` が無い応答を断り、DTD を処理して読んでいた**
（判定は Open棟梁 の `SAML2Client.VerifyResponseWithReason`。OpenTouryo#769・#777・#770 で変わった。#529。`RT-529.1`・`.3`）。
**IdP の役の口（`/saml2request`）も、DTD を含む要求を断る**（`RT-529.2`）。

| 設定キー | 雛形の値 | |
|---|---|---|
| `IdFederationSaml2RequestEndpoint` | `https://localhost:44301/saml2request` | **`AuthnRequest` を送る先**（上流の SSO の口） |
| `IdFederationSaml2ResponseEndpoint` | `…/Account/IDFederationAssertionConsumerService` | **応答を受け取る自分の口**（**上流の `redirect_uri_saml` に登録する値**） |
| `IdFederationSaml2IssuerId` | `https://ssoauth.opentouryo.com` | **期待する上流の Issuer**（EntityID） |
| `IdFederationSaml2CerFilePath` | `…/X509/SHA256RSA_Server.cer` | **上流の署名を検証する証明書**（`.cer` のパス） |

**雛形の既定は、OIDC の `IdFederation*Endpoint` と同じ**
（**上流は `container/E2E/` のコンテナ**。`https://localhost:44301`。**E2E は環境変数で上書きする**）。

**1 本でも空なら、SAML2 の ID 連携は無効**である（`IdFederationUpstream.IsUsable`。#292 の段階 1 までは `Config.CanIdFederationBySaml2`）。
**押しても成立しない導線を出さない**ため、**サインイン画面のボタンも出さない。**

> **証明書は、開発用の上流が同じ雛形の鍵を使っているので、結果として
> `SpRp_RsaCerFilePath` と同じファイルを指す**（実測で modulus が一致する）。
> **値が同じでも、キーは分ける** — **役が違う**ためである（次の節）。

**値の出どころは、上流の `/samlmetadata` である**（実測）。
**メタデータの URL を書けば、`SingleSignOnService` と署名証明書は、そこから引く**（#291。下記）。
**書かなければ、人が見て書き写す。**

| 設定キー | 上流のメタデータの、どこ |
|---|---|
| `IdFederationSaml2RequestEndpoint` | `IDPSSODescriptor` ＞ `SingleSignOnService`（HTTP-Redirect）の `Location` |
| `IdFederationSaml2IssuerId` | `EntityDescriptor` の `entityID` |
| `IdFederationSaml2CerFilePath` | `KeyDescriptor use="signing"` ＞ `X509Certificate`（**取り出して `.cer` として置く**） |

> **メタデータから引く仕組みは、#291 で入った**（下記）。
> **以下は、メタデータを使わない（URL を書かない）配備の手順**である。
>
> **以前ここには「メタデータから自動で引く仕組みは、まだ無い」と書いてあった。**
> **Open棟梁 の `SAML2Bindings` には `CreateMetadata`（作る側）しか無い。**
> **また、同梱のメタデータは署名されていない**（実測）ので、**信頼の根拠は TLS だけ**になる。
> **いまは、配備時に手で置く。**

**導線と口**（段階 2）。

| | |
|---|---|
| **サインイン画面のボタン** | **設定が揃っているときだけ出す**（`IdFederationUpstream.IsUsable`）。**OIDC 側も同じにした**（#292 の段階 1 までは `CanIdFederationBySaml2` / `CanIdFederationByOidc`） |
| **口** | `/Account/IDFederationAssertionConsumerService`（**`IsLockedDownTestEndpoints` で閉じない**。本番の導線） |
| 自己テストの口 | `/Account/AssertionConsumerService`（**閉じる**。結果を画面に出すだけ） |
| `AuthnRequest` | `NameIDFormat=emailAddress`、`Issuer` ＝ **`http://` ＋ 上流に登録された `client_id`**、**ACS URL は入れない**（上流が登録値から解決する） |
| `IsPassive` | **送らない**（#287 で OIDC の `prompt=none` を外したのと同じ理由） |
| サインイン画面の入力値 | **使わない**（SAML に `login_hint` 相当が無い。#286 の決め事） |

> **上流には、下流の ACS を `redirect_uri_saml` として登録する**こと。
> **1 文字も違ってはならない**（#263 と同じ照合）。
> 雛形は `IdFederation` クライアントに登録済みで、`container/E2E/docker-compose.yml` は
> E2E の 3 つの下流（ホスト core / netfx / 下流コンテナ）の分を持っている。

#### アサーションの属性（`AttributeStatement`）で、メアドと利用者名を運ぶ（#286 の段階 4）

**`NameID` だけでは、メアドと利用者名を運べない。**
**段階 4 で、OIDC 側のクレームに 1 対 1 で対応する属性を出すようにした**
（**出す側は `CommonLibrary/SamlProviders/CmnEndpoints.cs` が属性を決め、名前と読み取りは Open棟梁 の `SAML2Const` / `SAML2Attributes`**。#294）。

| OIDC | SAML2 の `Name` | `FriendlyName` | `NameFormat` |
|---|---|---|---|
| `email` | `urn:oid:0.9.2342.19200300.100.1.3` | `mail` | uri |
| `preferred_username` | `urn:oid:0.9.2342.19200300.100.1.1` | `uid` | uri |
| `email_verified` | **`email_verified`** | － | **basic** |

**`urn:oid:…` は X.500/LDAP Attribute Profile**（SAML V2.0 の prof-attr-x500）であり、
**他の IdP（Shibboleth / ADFS など）とも合う。**
**`email_verified` に相当する標準の属性は無い**ので、**OIDC の名前をそのまま basic で出す。**

**出す側（IdP）は、この 3 つだけを出す。**
**読む側（SP）は緩い** — **`Name` と `FriendlyName` の両方を鍵にし、別名も見る**
（`email` / `emailAddress` / ADFS の `http://schemas.xmlsoap.org/…/emailaddress` など）。

**読む側の決め方**（`/Account/IDFederationAssertionConsumerService`）。

| | 順序 |
|---|---|
| メアド | **属性（`mail`）** → `emailAddress` の `NameID` |
| 新規作成時の名前 | **属性（`uid`）** → メアドの `@` より前 |
| 検証済みのメアドか | **属性（`email_verified`）** → `emailAddress` の `NameID` は検証済みとして扱う（下記） |
| 連携キー | **`NameID`**（**`Transient` は受けない**。毎回変わる値を鍵にできない。SAML Core 8.3.8） |

> **これで `Persistent`（PPID）の `NameID` を返す上流とも連携できる**（`SA-7.2`）。
> **段階 3 までは、`NameID` がメアドでなければ繋げなかった。**

> **属性を出さない上流とも、従来どおり繋がる**（`emailAddress` の `NameID` に倒れる）。
> **既定の挙動は変わらない。**

#### `NameIDFormat=emailAddress` の `NameID` は、検証済みのメアドとして扱う（#286 の段階 2）

**上流が `email_verified` を言わないときの倒し方**である
（**段階 4 で属性が入ったので、言ってくる上流ではそちらに従う**）。

| | |
|---|---|
| OIDC の `email` | **属性の 1 つ**である。**検証済みかどうかを別に言う必要がある**（`email_verified`） |
| **SAML2 の `NameID`（`emailAddress`）** | **主体そのものの識別子**である（SAML Core 8.3.2）。**上流が署名して「この主体である」と主張している** |

**だから、検証済みとして扱う。**
**そうしないと、既にメアドで登録のある利用者には永久に結び付けられない**
（**実測** : `super_tanaka` が下流にも居るため、`null` で扱った版では
`Rejected linking a SAML2 ID federation login to …` で止まった）。

**緩めたくない配備は `RequireVerifiedEmailForAccountLinking` を `false` にする**
（この判断に関わらず、その設定が優先される）。

> **段階 3 までは、`NameIDFormat` が `emailAddress` でなければ受け付けなかった。**
> **段階 4 では、属性でメアドが分かるなら受け付ける**（上の表）。
> **属性も無く、`NameID` もメアドでなければ、受け付けない**
> （**メアドでない値をメアドとして扱わないため**）。

#### Redirect Binding の `SigAlg` は、実際のアルゴリズム（Open棟梁 #604 の追随）

**Open棟梁 [#604](https://github.com/OpenTouryoProject/OpenTouryo/issues/604) で、
`SigAlg` が実際の署名アルゴリズムになった**（既定の SHA256 なら `rsa-sha256`）。
**受け手も `SigAlg` を見る**ようになったので、この repo も合わせてある。

| | 変更前 | 変更後 |
|---|---|---|
| 出す `SigAlg`（要求・応答とも） | **`rsa-sha1` 固定**（実際の署名は SHA256） | **`rsa-sha256`** |
| **SP の要求を受けるとき**（`CmnEndpoints.VerifySamlRequest`） | `Rsa_SHA256` 固定で検証 | **`SigAlg` でハッシュを選ぶ**（`RSA` を受ける版。SHA256 / 384 / 512） |
| **上流の応答を受けるとき**（`CmnSaml2Response`） | **`SigAlg` が `rsa-sha1` のときだけ検証** | **`SigAlg` でハッシュを選ぶ**（同上） |

> **利用者への影響がある。**
>
> | | |
> |---|---|
> | **旧版の Open棟梁 で署名する SP** | **Redirect Binding の `AuthnRequest` が通らなくなる**（`rsa-sha1` と名乗る SHA256 の署名）。**SP 側で Open棟梁 を更新すること** |
> | **ID 連携の上流** | **上流も #604 以降であること**（Redirect Binding の場合） |
> | POST Binding | **影響なし**（ハッシュは XML の `SignatureMethod` が持つ） |
> | **SHA1 の署名** | **受けない**（`VerifyRedirect` の既定の許可リストは SHA256 / 384 / 512） |

**この repo は `OpenTouryoAssemblies/` の複製を参照している**ので、
**複製を更新した時点で効く**（`1_BuildAll.ps1 -Libs Force`）。

#### 自己テストの `aud` は、その回の `client_id` で確認する（Open棟梁 #603 の追随）

**Open棟梁 [#603](https://github.com/OpenTouryoProject/OpenTouryo/issues/603) で、
設定で判定する `IdToken.Verify` / `ResponseObject.Verify` が、
`JwkSetFilePath` が在る配備（＝この配備）でも `aud` を確認するようになった。**

**自己テストは `OAuth2AndOidcClientID` 以外のクライアントでも回す**ので、
**設定で判定する版では落ちる。**
**そこで、[#601](https://github.com/OpenTouryoProject/OpenTouryo/issues/601) の版
（鍵・`iss`・`aud` を渡す）に移した。**

| 渡すもの | 値 |
|---|---|
| 鍵（`jws`） | **null**（自分が出したトークンなので、設定の選び方で引ける） |
| `iss` | **`IssuerId`（自分）** — **`SpRp_Issuer` は「相手の Issuer」**であり、下流コンテナでは別の値である |
| `aud` | **その回の `client_id`**（セッション／Cookie に預けてある値） |

> **設定に `OAuth2AndOidcClientIDs` を列挙する案は採らなかった。**
> **クライアントを足すたびに設定も直すことになる**うえ、
> **「どれかのテスト用クライアント宛か」までしか確かめられない。**

#### メタデータ（`/samlmetadata`）から、上流の口と鍵を引く（#291）

| 設定キー | 雛形の値 | |
|---|---|---|
| `IdFederationSaml2MetadataUrl` | `https://localhost:44301/samlmetadata` | **上流のメタデータ**（`EntityDescriptor`）。**空なら従来どおり** |

**引くもの**（引けなければ、従来の設定に倒れる）。

| メタデータ | 倒れ先（設定） |
|---|---|
| `IDPSSODescriptor` ＞ `SingleSignOnService`（HTTP-Redirect）の `Location` | `IdFederationSaml2RequestEndpoint` |
| `KeyDescriptor use="signing"` ＞ `X509Certificate` | `IdFederationSaml2CerFilePath` |

**`entityID` は引かない。** **`IdFederationSaml2IssuerId` と照合する**ために使う。
**一致しなければ、メタデータの値は使わない**
（**設定の URL を差し替えられた配備で、別の相手の口と鍵を信じないため**）。
**自分の ACS（`IdFederationSaml2ResponseEndpoint`）も、設定のまま**である。

> **SAML2 には、メタデータの既知のパスが無い**（OIDC の `/.well-known/…` に当たるものが無い）。
> **だから、OIDC 側（#289）のように口の URL から組み立てる形にはしていない** — **URL を設定で与える。**

> **メタデータは署名されていない**（実測）。**信頼の根拠は TLS と `entityID` の照合だけ**である。
> **署名されたメタデータを検証する形は、まだ無い**（その鍵をどこから得るかを決める必要がある）。

**導線（サインイン画面のボタン）の出し方も変わった**（いまは `IdFederationUpstream.IsUsable`）。

| | |
|---|---|
| **必ず要る** | 自分の ACS（`…ResponseEndpoint`）と、期待する上流の EntityID（`…IssuerId`） |
| **どちらかで揃っていればよい** | **メタデータの URL** ／ **口（`…RequestEndpoint`）と鍵（`…CerFilePath`）の両方** |

**鍵のロールオーバー中は、`KeyDescriptor` が 2 本以上並ぶことがある。**
**全部試す**（#292 の段階 3。**`SAML2` の署名には `kid` に当たるものが無い**ので、選べない）。
**取り直しの下限は 1 分**（OIDC 側の discovery と同じ）。

##### 鍵を引く宛先は「サーバが呼ぶ先」である（#293 の段階 3）

**メタデータ（`IdFederationSaml2MetadataUrl`）と JWK Set（`IdFederationJwkSetUri`）を引くのは、
サーバである。** **ブラウザが行く先（SSO / ACS / `authorize`）とは、分けて考えること。**

| | 誰が呼ぶか | 宛先 |
|---|---|---|
| SSO（`…Saml2RequestEndpoint`）／ ACS ／ `authorize` | **ブラウザ** | **ブラウザから届く URL** |
| **メタデータ ／ JWK Set ／ discovery** | **サーバ** | **サーバから届く宛先**（`token` / `userinfo` と同じ） |

**コンテナに入れた配備で、ここを取り違えていた**（実測 2026/10/13）。
**下流コンテナから `https://localhost:44301/samlmetadata` には届かない**
（公開ポートはホスト側のもので、コンテナの中の待ち受けは 8080 / 8081）。
**ログは `The SAML2 metadata could not be read. (empty response)`** で、
**一巡は通っていた** — **通っていたのは倒れ先（設定の `.cer`）である。**

> **倒れ先が在ると、引けていないことは落ちて教えてくれない。**
> **引けたかどうかはログで確かめる**
> （`The SAML2 metadata was read.` / `The JWK Set was read from the configured URL.`）。

**メタデータが書く SSO の口は、上流の公開 URL である**
（`OAuth2AuthorizationServerEndpointsRootURI` から作る。要求の `Host` では作らない）。
**だから、サーバから届く宛先でメタデータを引いても、ブラウザが行く先は正しい。**

> **discovery の `jwks_uri` も同じ理屈で、上流の公開 URL になる。**
> **discovery は読めても、その先の `jwks_uri` に届かない**ことがある。
> **その配備では `IdFederationJwkSetUri` を直接与える**（#290 の順番で、これが最も先に見られる）。

**例**（`container/E2E/docker-compose.yml` の下流コンテナ）。

```
appSettings__IdFederationJwkSetUri=http://upstream:8080/jwkcerts
appSettings__IdFederationSaml2MetadataUrl=http://upstream:8080/samlmetadata
```

#### 鍵の入れ替え（ロールオーバー。#292 の段階 3）

**署名鍵は、いつか替える。** **替えている途中は、新旧 2 本が世の中に在る。**
**出す側は 2 本広告し、受け取る側は 2 本試す** — **どちらも要る。**

##### 出す側（この配備の鍵）

| | 広告する所 | 新旧 2 本を並べる方法 |
|---|---|---|
| **OIDC** | `/jwkcerts`（`JwkSetFilePath`） | **`JwkSet.json` に並べる。** `CommandLineTools/CreateJwkSetJson` は**追記しかしない**ので、**新しい `.cer` で 1 回回せば 2 本になる**（**退役した鍵は手で消す**） |
| **SAML2** | `/samlmetadata` の `KeyDescriptor` | **`PreviousSigningCerFilePaths`**（空白かカンマ区切り）。**`SAML2Bindings.CreateMetadata` は 1 本しか受けない**ので、**出来上がった XML に足している** |

**順番**（どちらの方式でも同じ）。

| 順 | すること | なぜ |
|---|---|---|
| 1 | **新しい証明書を広告に足す**（署名はまだ古い鍵） | **相手のキャッシュに、新しい鍵を先に配る** |
| 2 | 相手のキャッシュが切れるのを待つ | **SAML2 のメタデータも OIDC の JWK Set も、相手がキャッシュする** |
| 3 | **署名鍵を入れ替える**（`RsaPfxFilePath` / `RsaCerFilePath`） | ここで初めて、新しい鍵の署名が出る |
| 4 | **古い証明書を広告から外す** | 退役。**`JwkSet.json` は手で消す。** SAML2 は設定から外す |

> **OIDC は `kid` で選べる**（`id_token` のヘッダに入る）。
> **SAML2 は選べない** — **署名に `kid` に当たるものが無い**（`KeyInfo` は任意）。
> **だから SAML2 の受け取り側は、広告されている鍵を順に試す。**

##### (2) の署名鍵は、上流ごとに替えられる（#292 の段階 4-a）

**上流が「この SP の公開鍵はこれ」と指定してくる配備**のために在る。

| | 鍵 |
|---|---|
| 行に **`signing_pfx_file_path`** が在る | **その `.pfx`**（パスワードは `signing_pfx_password`。**空なら共通設定のパスワード**） |
| 空 | **共通設定**（`SpRp_RsaPfxFilePath`）。**従来どおり** |

**「行」は、設定でも user store でもよい**（#292 の段階 4-b）。
**`IdFederationUpstreams` 表に `SigningPfxFilePath` / `SigningPfxPassword` の列が在り、
管理画面（`/IdFederationAdmin`）から入れられる。**
**パスワードは暗号化して保管する**（#297 の対象。`ClientSecret` と同じ）。

**組み立ては `SamlProviders.IdFederationSaml2Request` の 1 か所**である
（**両アプリの `AccountController` に同文で置かない**）。
**鍵が読めなければ、共通設定に倒れる**（**設定の誤りで連携の口を死なせない**。理由はログに残す）。

> **(1)（SPRP → この IdP）の署名鍵は共通設定のまま**である。
> **あちらは「この配備がクライアントとして名乗る鍵」**で、**相手ごとに替える話は出ていない。**

##### 受け取る側（相手の鍵）

| | 引き方 |
|---|---|
| **OIDC** | **`kid` で引く**（`IdFederationJwkSetUri` / discovery の `jwks_uri`）。**JWK Set に 2 本在っても、合う 1 本を選ぶ** |
| **SAML2** | **メタデータの `KeyDescriptor` を順に全部試す** → **引けなければ設定の `.cer`**（最後の受け皿） |

**実測**（2026/10/14）。

| 測ったこと | 結果 |
|---|---|
| 上流の `/jwkcerts` に **RSA 2 本**（新旧） | **OIDC の ID 連携は通る**（`kid` で選べている。`RT-140.*` / `CN-5.*` の 31 件） |
| 上流の `/samlmetadata` に **2 本** | **SAML2 の ID 連携は通る**（`SA-6.6`） |
| **1 本目を「署名に使っていない証明書」にした** | **2 本目で検証して通る**（ログに `The SAML2 response was verified with key #2.`） |

#### なぜ (3) の鍵を `SpRp_RsaCerFilePath` にできないか

**(3)（上流 → 下流の応答）の検証鍵として、`SpRp_RsaCerFilePath` は使えない。**
**#339 までは、このキーが、この配備では「自分の証明書」として読まれていた**（**(4) の側**）。

| | `SpRp_RsaCerFilePath` の役（#339 まで） | どの脚か |
|---|---|---|
| SAML2 | **`/samlmetadata` の `KeyDescriptor`**（**自分の証明書を広告する**） | **(4)** |
| OIDC | **`JwkSet.json`（`/jwkcerts`）の素**（`CreateJwkSetJson` が読む） | **(4)** |
| 共通 | **署名検証の控え**（`kid` が引けないとき。8 節） | (3) / (4) |
| クライアント役 | **相手の公開鍵**（Open棟梁 の `SAML2Client.VerifyResponse` が読む先） | **(3)** |

**1 つのキーが、(3) の検証鍵と (4) の広告鍵を兼ねていた。**
**上流のものに差し替えると、(4) が壊れる**（**他人の証明書を広告することになる**）。

> **#339 で、(4) の側はサーバ側のキー（`RsaCerFilePath`）に分けた**（8 節）。
> **それでも差し替えない。** **`RsaCerFilePath` が空の配備では、今もこのキーが (4) に読まれる**うえ、
> **自己テスト（相手が自分）の証明書でもある**ため。**上流の鍵は、上流ごとのキーで持つ**（下記）。

**だから (3) の鍵は、別のキーで持つ** — `IdFederationSaml2CerFilePath`（SAML2）／
`IdFederationJwkSetUri` ・ `IdFederationOidcDiscoveryUrl` ・ `IdFederationOidcCerFilePath`（OIDC）。

> **検証の本体は `CommonLibrary/SamlProviders/CmnSaml2Response.cs` にある。**
> **`SAML2Client.VerifyResponse` を使わず、`SAML2Bindings` を直に呼ぶ。**
> **以前は「あちらが検証鍵を引数に取らない」ためだったが、
> Open棟梁 #600 で鍵を渡せるようになった。**
> **いまも写しを使っているのは、`Reason`（落ちた理由）を画面と E2E が見ている**ためである。
> **署名検証そのものは `SAML2Bindings.VerifyRedirect` / `VerifyPost`** であり、
> **`AuthnRequest` の検証と同じもの**である。**実装が 2 本になるわけではない。**
>
> **自己テストの SP 役（`SelfTestClient.VerifySaml2Response`）も、同じ本体を使う。**
> **渡す引数が違うだけ**である（**自分の証明書と、自分の `IssuerId`**）。

#### 署名を確かめられない `AuthnRequest` は断る（#400）

**署名の無い要求・署名を確かめられない要求（`jwk_rsa_publickey` を登録していない SP の要求を含む）は、登録済みの ACS URL へ `Requester` のエラー応答を返す**
（`SamlProviders/CmnEndpoints.VerifySamlRequest`）。**メタデータの `WantAuthnRequestsSigned="true"`（Open棟梁 の雛形が固定で出す）と振る舞いを揃えた。**

- **以前は、`jwk_rsa_publickey` を登録していないクライアントの `AuthnRequest` を、署名が無くても通していた**（「鍵がない場合は、通す」）
- **移行：SAML2 の SP は、`jwk_rsa_publickey`（`AuthnRequest` の署名を検証する鍵）を登録し、要求に署名する。** 鍵を登録していない SP は通らない
- **設定で以前の受け方に戻すことはできない**（#400 で決めた）
- **`Destination` の照合は、署名の確かめより前に行う**（違えば、応答を返さずに捨てる。#392）

**返す先の守りは、以前から別のところで効いている**（署名が無くても「他人の ACS へアサーションを飛ばす」ことはできない）。

| | |
|---|---|
| **返す先は、常に事前登録の `redirect_uri_saml`** | **要求に書かれた `AssertionConsumerServiceURL` は、登録値との照合にしか使わない**（#276）。**登録値のどれかと完全一致すればその値へ**（大文字小文字も区別する。SAML Core 2.0 §3.4.1）、**省略されていれば先頭の値へ**返す（#463） |
| **どれとも合わなければ、先頭の登録値へ `Requester`** | **要求の URL へは返さない** |
| **登録が無ければ、応答しない** | **返す先が決まらない**ので、エラー画面を返す（SAML Core 3.2.1） |

> 測定は `SA-2.1`（広告）、`SA-5.4`（鍵を登録した SP の署名の無い要求を断る）、`RT-400.1`（鍵を登録していない SP の署名の無い要求を断る）。

> **「登録すれば検証される」ことは `SA-6.5` が測っている**（#293 の段階 4）。
> **製品が署名した本物の `AuthnRequest` の、署名だけを 1 バイト変えて送り**、
> **`Requester` で返ることを見る。**
>
> **以前は、登録を外すと、このケースは `Success` になって落ちた**（「鍵がない場合は、通す」）。**#400 の後は、登録を外すと鍵が無いので断られ、ID 連携そのものが通らない**（`SA-6.*` の正常系が落ちて気付ける）。

---

### WebAuthn の有効・無効 — `FIDOServerMode`（#137）

**net10.0 版だけの設定である。**

| 値 | |
|---|---|
| `webauthn` | **有効**（雛形の既定）。登録は `/Manage/AddWebAuthnData`、認証はサインイン画面の [WebAuthn] |
| `none`（またはキーが無い） | **無効**。画面の導線も出ない |

**net48 版にこのキーは無い。**
**現行版の WebAuthn ライブラリが `netstandard2.0` を支えていない**ためである。
`Fido2` は **2.0.2 を最後に `netstandard2.0` を落としている**（3.0 以降は `net6.0` 以降）。
`WebAuthn.Net` / `Shark.Fido2` / `Rsk.AspNetCore.Fido` も net8.0 以降だけである。

#### 配備したときに注意すること

| | |
|---|---|
| **RPID はホスト名から決まる** | `OAuth2AuthorizationServerEndpointsRootURI` のホストをそのまま使う（`WebAuthnHelper` の constructor）。**資格情報はこの値に紐づく**ので、**ホスト名を変えると登録済みの認証器が使えなくなる** |
| **https が必要** | WebAuthn は安全なコンテキストしか走らない（`localhost` は例外） |
| **セッションに challenge を置く** | 複数インスタンスなら `SessionStoreType` を `mem` 以外にする（#256。置くのは `fido2.CredentialCreateOptions` / `fido2.AssertionOptions`） |
| **保存先は `FIDO2Data` 表** | `UserStoreType` が `mem` ならプロセス内の辞書に入るので、**再起動で消える** |
| **利用者を消すと、資格情報も消す** | `FIDO2Data` は `UserName` で持っている。**DB ストアでは外部キー**（`FK.FIDO2Data.Users_UserName`。`ON DELETE CASCADE`）**が落とす**。**`mem` には外部キーが無い**ので、**GDPR の削除（`/Manage/DeleteGdprPersonalData`）が明示的に消す**（#299） |

---

### 失効の記録（`OAuth2Revocation`。#322）

**失効させた access_token の `exp` を `ExpiresAt`（UNIX 秒）に記録し、過ぎた行を消す。**
**期限を過ぎた access_token は検証で落ちる**ので、**記録はもう要らない。**

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。
**足さないと、`/revoke` で access_token を失効させられなくなる**（記録の `INSERT` が失敗する）。
**列を足す前の行は `ExpiresAt` が空で、消されない**（不要なら、access_token の期限を過ぎた後に手で消してよい）。

```sql
-- SQL Server
ALTER TABLE [OAuth2Revocation] ADD [ExpiresAt] [bigint] NULL
-- Oracle
ALTER TABLE "OAuth2Revocation" ADD "ExpiresAt" NUMBER(19) NULL;
-- PostgreSQL
ALTER TABLE OAuth2Revocation ADD COLUMN ExpiresAt bigint NULL;
```

### CIBA の要求を出したクライアント（`CibaData.ClientID`。#387）

**`auth_req_id` を出したクライアントを `ClientID` に記録し、トークン要求で認証したクライアントと照合する**（CIBA Core 1.0 §11）。
**違えば、記録に触れずに `invalid_grant` を返す。** 以前は照合する前に状態を返し、承認済みなら記録を消していた。
（Device Authorization Grant は、記録の `TempData` に `client_id` を持っているので、列は増えない。）

**既に配備された DB には、列を足すこと**（`Create_UserStore.sql` には入っている）。
**足さないと、CIBA の認証要求（`/ciba_authz`）が失敗する**（記録の `INSERT` が失敗する）。
**列を足す前に作られた要求は `ClientID` が空で、照合できないので `invalid_grant` になる**（CIBA の要求の寿命は短いので、配備の後に始め直してもらう）。

```sql
-- SQL Server
ALTER TABLE [CibaData] ADD [ClientID] [nvarchar](256) NULL
-- Oracle
ALTER TABLE "CibaData" ADD ("ClientID" NVARCHAR2(256) NULL);
-- PostgreSQL
ALTER TABLE CibaData ADD COLUMN ClientID varchar(256) NULL;
```

## 8. 証明書

```json
"RsaPfxFilePath":      "C:/root/files/resource/X509/SHA256RSA_Server.pfx",
"EcdsaPfxFilePath":    "C:/root/files/resource/X509/SHA256ECDSA_Server.pfx",
"RsaCerFilePath":      "C:/root/files/resource/X509/SHA256RSA_Server.cer",
"SpRp_RsaCerFilePath": "C:/root/files/resource/X509/SHA256RSA_Server.cer",
"SpRp_RsaPfxFilePath": "C:/root/files/resource/X509/SHA256RSA_Client.pfx",
"SpRp_ClientCertPfxFilePath": "C:/root/files/resource/X509/SHA256RSAClientCert.pfx"
```

| キー | 誰の鍵か | 誰が読むか |
|---|---|---|
| `RsaPfx*` / `EcdsaPfx*` / `Ecdsa384Pfx*` / `Ecdsa512Pfx*` | **サーバの秘密鍵**（`*_Server.pfx`） | **サーバだけ。** SAML2 と JWT の署名 |
| `Rs384Pfx*` / `Rs512Pfx*` / `Ps256Pfx*` / `Ps384Pfx*` / `Ps512Pfx*` | **サーバの秘密鍵**（`RS384_Server.pfx` ほか。#571） | **サーバだけ。** その alg の JWT の署名（**RSA の鍵は alg ごとに別**。4 節の「この認可サーバの署名の鍵も、1 つの alg でだけ使う」） |
| `RsaCerFilePath` / `EcdsaCerFilePath` / `Ecdsa384CerFilePath` / `Ecdsa512CerFilePath` | **サーバの公開鍵**（`*_Server.cer`。上の `.pfx` と対） | **サーバだけ**（`SigningKeys`）。JWK Set の素・SAML2 のメタデータ・検証の控え・自己テストの検証（#339） |
| `Rs384CerFilePath` / `Rs512CerFilePath` / `Ps256CerFilePath` / `Ps384CerFilePath` / `Ps512CerFilePath` | **サーバの公開鍵**（`RS384_Server.cer` ほか。#571） | **サーバだけ**（`SigningKeys`）。JWK Set の素・検証の控え。**以前のキー（`SpRp_*`）は無い** |
| `SpRp_RsaCerFilePath` / `SpRp_EcdsaCerFilePath` | **相手（OP / IdP）の公開鍵** | **クライアントだけ**（Open棟梁 の `CmnClientParams`）。**自己テストでは相手が自分なので、`*_Server.cer` を指す** |
| `SpRp_RsaPfx*` / `SpRp_EcdsaPfx*` | **クライアントの秘密鍵**（`*_Client.pfx`） | クライアントだけ。`client_assertion` と Request Object の署名 |
| `SpRp_ClientCertPfx*` | **クライアント証明書** | クライアントだけ。mTLS |

> **`SpRp_` は「クライアント側」という意味ではない。**
> Open棟梁 のクライアント用パラメタの接頭辞（`CmnClientParams.Isser` は `SpRp_Issuer` を読む。改名前は `SpRp_Isser`。OpenTouryo#666）であり、
> **意味は「相手（OP / IdP）の値」**である
> （[OpenTouryo#602](https://github.com/OpenTouryoProject/OpenTouryo/issues/602) で読み手を確かめた）。

> **`RsaCerFilePath` などが空なら、以前のキー（`SpRp_*CerFilePath`）を読む**（#339）。
> **配備済みの設定ファイルには、サーバ側のキーが無い**ためで、**直さなくても動く。**
> 読んでいるときは、起動時に `ProductionCheck` が警告する（`UserStoreType` が `mem` 以外のとき）。

#### 「この配備の値」と「相手の値」の分け方（#290・#339）

**1 つの規則で揃えてある。**

| | 置き場 | 例 |
|---|---|---|
| **この配備の値**（**サーバ役の自分の値**） | **サーバ側のキー**（`Config`・`SigningKeys`） | `JwkSetUri`（**自分の `/jwkcerts` のパス**。「STS（口）」の節）／`RsaCerFilePath` ほか（**この配備の証明書**。「STS（鍵）」の節） |
| **相手の値**（**クライアント役**。Open棟梁 の `CmnClientParams`・`OAuth2AndOIDCParams`） | **`Client側設定` の節**（`SpRp_*` / `OAuth2AndOidc*`） | `SpRp_Issuer`／`SpRp_RsaCerFilePath`（**自己テストでは自分を指す**） |
| **相手（上流 IdP）の値**（**ID 連携**） | **`IdFederation*` のキー**（**相手ごとの値**） | `IdFederationJwkSetUri` / `IdFederationOidcDiscoveryUrl` / `IdFederationOidcCerFilePath` / `IdFederationSaml2*` |

> **#290 では、サーバ役の自分の値を別のキーに分ける案（`JwkSetEndpoint` / `RsaCerFilePath` など）を、いったんやめていた。**
> `JwkSetUri` も `SpRp_*CerFilePath` も雛形の `Client-Server共通設定` の節に在り、
> 「この配備の JWK Set の口」「この配備の証明書」として、サーバ役が読んでよいとしていた。
>
> **#339 で分けた。** **Open棟梁 では、どちらもクライアント役の値（相手の OP の口・証明書）**であり、
> 自分の値として使い回すと、**認可サーバ兼クライアントの配備で、相手の値を置けなくなる**（Open棟梁 の Framework/ANALYSIS.md 8.1）。
>
> | キー | #339 の後 |
> |---|---|
> | `JwkSetUri` / `RequestObjectRegUri` / `AuthRequestPushUri` | **キー名と値は変えていない。** 読む場所が `Config` になった。**Open棟梁 は相手の口を `SpRp_JwkSetUri` などで読み、このキーを読まなくなった**（OpenTouryo#666） |
> | `RsaCerFilePath` / `EcdsaCerFilePath` / `Ecdsa384CerFilePath` / `Ecdsa512CerFilePath` | **足した**（空なら `SpRp_*CerFilePath`） |
> | `SpRp_RsaCerFilePath` / `SpRp_EcdsaCerFilePath` | **クライアント役の値として残る**（SAML2 の応答の検証など。**ID 連携の上流の id_token の検証には使わない**：上流の鍵が決まらなければ断る。#358） |
> | `SpRp_Ecdsa384CerFilePath` / `SpRp_Ecdsa512CerFilePath` | **雛形から外した**（読むのは、サーバ側のキーが空のときだけ） |
>
> **本当に足りなかった「上流（相手）の値」は、`IdFederation*` のキーが持つ**（#286 / #289 / #291 で揃えた）。

**この規則で、相乗りは解けている。**

| 以前の困りごと | いまの形 |
|---|---|
| **上流の証明書に差し替えられない**（`SpRp_RsaCerFilePath` は自分の証明書として読まれる） | **差し替えない。** 上流の証明書は `IdFederationOidcCerFilePath` / `IdFederationSaml2CerFilePath` |
| **上流の JWK Set を取りに行けない**（`JwkSetUri` は相対パスで、`new Uri(...)` に渡せない） | **`IdFederationJwkSetUri`**（または discovery の `jwks_uri`）から引く。**`JwkSetStore` の経路は通らない** |
| **期待する上流の Issuer が 1 つしか無い**（`SpRp_Issuer`） | **上流ごとに持てる**（#292 の段階 1。`IdFederationUpstreams` の `issuer`）。**登録が無ければ、従来どおり SAML2 は `IdFederationSaml2IssuerId`、OIDC は `SpRp_Issuer`** |

**サーバ側での読み方は 2 つある。**

| | |
|---|---|
| `/jwkcerts` の元 | `CommandLineTools/CreateJwkSetJson` が `.cer` から `JwkSet.json` を作る |
| 署名検証の控え | `CmnAccessToken.VerifyAccessToken` から `SelectJws`。**`kid` が無い / `JwkSet.json` が無い / その `kid` が載っていない**ときに `.cer` へ落ちる |

**alg と鍵の対応は `CommonLibrary/TokenProviders/SigningKeys.cs` の表が 1 か所で持つ**
（`alg` に対して `pfx`（署名）と `cer`（検証・JWK Set）を組で持たせてある。#129 の段階 3 / D-9）。

> **実測（2026/10/15）** : 発行されるトークンは **`kid` を持ち**（**`jku` は持たない**。#302）、
> `JwkSet.json`（RSA 1 本 ＋ EC 3 本。**#571 の後は RSA 6 本 ＋ EC 3 本**）に載っているので、**通常は JWK の経路を通る。**
> **`.cer` は、鍵リングが欠けたときに落ちる先**として在る。
>
> **`jku`（ヘッダに書く JWK Set の URL）は、入れない**（#302 の段階 1。`ANALYSIS-IdP.md` の D-10）。
> **ヘッダに鍵の在り処を書くと、検証する側はその URL を取りに行く** —
> **出どころを発行者が自由に指し示せる**ので、**検証側の SSRF を誘発しうる。**
> **鍵は `kid` ＋ discovery の `jwks_uri` で引く**のが標準の経路である
> （**この製品も Open棟梁 も、検証では `jku` を読んでいない**）。
> **測定は `RT-302.1`**（access_token / id_token / JARM の 3 つを見る）。

> **`typ` は、トークンの種類で違う**（#302 の段階 2。RFC 9068 §2.1）。
>
> | トークン | `typ` |
> |---|---|
> | **access_token** | **`at+jwt`** |
> | id_token / JARM の応答 / Request Object | `JWT` |
>
> **受ける側も期待値を見る** — **`/userinfo` やリソース サーバは `at+jwt` 以外を拒否する**
> （RFC 9068 §4）。**`id_token_hint` は `JWT` を期待する**ので、
> **access_token を渡しても通らない**（取り違えの防止）。
>
> **配備したとき、発行済みの access_token は検証に通らなくなる**（`typ` が `JWT` のため）。
> **有効期限が切れるまでの間だけ**で、**`refresh_token` で取り直せば新しい `typ` になる。**

> **アクセス トークンの `client_id`・`scope`**（#584。RFC 9068 §2.2・§2.2.3）。
>
> | クレーム | 値 | 備考 |
> |---|---|---|
> | `client_id` | トークンを要求したクライアント | **`aud` と同じ値**（#288。MPAS は `aud` に `client_id` を入れる） |
> | `scope` | 許された scope を空白でつないだ文字列 | **値が無ければ入れない** |
>
> **以前は `client_id` が無く、範囲は `scopes` だけだった**ので、RFC 9068 に沿った資源サーバ（Open棟梁 の `AccessToken.VerifyForResource` など）は、クライアントを特定できなかった。
> **照会（`/introspect`）の応答も、`scope`（空白区切り）と `client_id` を返す**（RFC 7662 §2.2）。
> **照会の応答に写すトークンのクレームは、RFC 7662 §2.2 の名前（`iss`・`aud`・`exp`・`nbf`・`iat`・`jti`）だけ**（#590。以前は OIDC の `nonce` も返していた。RFC 7662 §2.2 は独自の項目を認めるが、`nonce` は OIDC の認可要求・ID トークンに結び付く値で、照会の応答の項目ではないので返さない。`sub` は今も返していない）。
> **id_token には `client_id`・`scope` を写さない**（id_token は変えていない）。
> **`client_id` は、認可コード・`refresh_token` から作り直したときに、署名する直前に付く**（預けた値には書かない）。
>
> **独自の `scopes`（範囲の配列）は消した**（#589。**破壊的な変更**）。**範囲は `scope`（空白区切り）だけで持つ**（アクセス トークン・照会の応答・預ける値）。
> Discovery の `claims_supported` からも外した。
>
> | 利用者 | すること |
> |---|---|
> | アクセス トークンの `scopes` を読む資源サーバ・Web API | **`scope` を空白で分けて読む**ように直す |
> | 照会の応答の `scopes` を読む資源サーバ | **`scope` を読む**ように直す |
> | Open棟梁 の従来の `AccessToken.Verify`・`MyBaseAsyncApiController` で範囲を読むもの | **OpenTouryo#838 の入った版の Open棟梁 に上げる**（`scope` も読む。それより前の版は `scopes` しか読まず、範囲が空になる） |
>
> **配備の前に出したトークン・預けた値（`scopes` しか無いもの）は考えない**（人の判断）。
> **配備の前に出したアクセス トークン**は、寿命が尽きるまで、MPAS の資源の口（`/userinfo`・照会など）で範囲が空として扱われる（`/userinfo` は `openid` が無いとして断る）。
> **配備の前に出した `refresh_token`** で更新すると、範囲の無いアクセス トークンが出て、id_token も出ない（利用者はサインインし直す）。
> **配備の前に出した認可コード**は寿命が短い（既定 600 秒）。

> **利用者の関わらないトークン（M2M）の見分け方**（#544・#586。RFC 9700 §4.15.1）。
>
> **client_credentials と JWT Bearer（RFC 7523 §2.1）のトークンは、利用者の関わらないトークン**である（MPAS の JWT Bearer は、assertion の `sub` に `client_id` だけを受ける。#553）。
> **このトークンの `sub` はクライアントの識別の名前**（管理画面・動的登録では所有者の利用者名）で、**ほかの利用者の `Users.Id` と同じ文字列になりうる**（利用者名は利用者が決める）。
> **`sub` を利用者として引いてはならない。** 印のクレーム **`urn:mpas:client_token`（値は `true`）** で見分ける（利用者のトークンには付かない）。
>
> | 資源サーバ | 見分け方 |
> |---|---|
> | **MPAS の中の口**（`/userinfo`・CIBA・Push・動的登録の管理の口） | `CmnAccessToken.VerifyAccessToken` で確かめ、利用者は **`CmnAccessToken.UserOf`** で引く（印があれば null。失効の記録も引く） |
> | **Open棟梁 で作る資源サーバ** | **`AccessToken.VerifyForResource(at, jws, iss, auds, AccessToken.KindByBooleanClaim("urn:mpas:client_token"))`**（OpenTouryo#825）。**結果の `Kind` が `User` のときだけ、`sub` を利用者として扱う**（`Client` なら利用者を引かない） |
> | **ほかの資源サーバ** | 署名・`iss`・`exp`・`aud`・`typ`（`at+jwt`）を確かめた後に、ペイロードの `urn:mpas:client_token` が `true` なら利用者を引かない |
>
> - `VerifyForResource` の `jws` は、MPAS の `jwks_uri` の鍵のうち、トークンのヘッダの `kid` の鍵。`auds` は、受け付けるクライアントの `client_id` の一覧（MPAS は `aud` に `client_id` を入れる。#288）
> - **`VerifyForResource` は失効を確かめない。** 失効も見るなら、`isRevoked` を受ける版を使うか、照会（`/introspect`）で確かめる
> - **MPAS の中の口は、`VerifyForResource` に寄せていない**（利用者を DB から引き、失効の記録も引くため。人の判断。#586）
> - **`/userinfo` は、利用者の関わらないトークンに、200 で `sub` だけを返す**（誰の値も引かない）
> - 測定は `RT-544.1`（client_credentials）・`RT-544.3`（JWT Bearer）

**絶対パスで書かれている。** リポジトリの `root/files/resource/X509` を、
そのパスへ配置するか、値を書き換える。生成用のバッチが同じフォルダにある。

#### 口ごとのレート制限 — `RateLimitPerClientPermits` / `RateLimitPerIpPermits` / `RateLimitWindowSeconds`（#305 の段階 3）

**段階 2 は「失敗の回数」、ここは「要求の回数」**である（**成否を問わない**）。
**成功する要求を浴びせる形の負荷は、段階 2 では止まらない。**

| 設定 | |
|---|---|
| **`RateLimitPerClientPermits`** | **`client_id` 1 つあたりの上限**（雛形は **120**。**0（未設定）なら制限しない**） |
| **`RateLimitPerIpPermits`** | **送信元アドレス 1 つあたりの上限**（雛形は **600**。同上） |
| **`RateLimitWindowSeconds`** | **数える窓の長さ**（雛形は **60** 秒。未設定も 60） |

**数える単位は「口 × 鍵」**である。

| | |
|---|---|
| **口ごと** | **`/token` の洪水で `/revoke` は止まらない** |
| **鍵は 2 つ** | **`client_id` ごと**（洪水を起こしたクライアントだけを止める）と、**送信元ごと** |
| **両方を数える** | **`client_id` が分かる要求は、送信元の方でも数える** — **`client_id` を毎回変えて上限を避ける**攻撃に、これが効く |
| 断るとき | **`429` ＋ `Retry-After`**（RFC 6585 §4。**本体は返さない**） |

**制限する口**（**ここに無い口は制限しない**）。

| 口 | 設定キー |
|---|---|
| `/token` | `OAuth2TokenEndpoint` |
| `/revoke` | `OAuth2RevokeTokenEndpoint` |
| `/introspect` | `OAuth2IntrospectTokenEndpoint` |
| `/device_authz` | `DeviceAuthZAuthorizeEndpoint` |
| `/device_verify` | `DeviceAuthZVerifyEndpoint` |
| `/ciba_authz` | `CibaAuthorizeEndpoint` |
| `/par` | `AuthRequestPushUri` |
| `/ros` | `RequestObjectRegUri`（#511。**本文が JWT なので `client_id` は読まず、送信元ごとだけで数える**） |
| `/jwkcerts` | `JwkSetUri` |

> **`client_id` は、まず `Authorization: Basic` から読む**（RFC 6749 §2.3.1）。
> **無ければ本体**（`client_secret_post`）**か、クエリから拾う。**
> **どこにも無ければ、送信元アドレスだけで数える。**

> **`429` は OAuth のエラー応答にしていない。**
> **段階 1 の `slow_down` はプロトコルの層の話**（RFC 8628 §3.5）で、
> **こちらは HTTP の層の話**である（`/token` のエラー符号は RFC 6749 §5.2 で閉じている）。

**作りは、両アプリで同じ判断にしてある**（`Util/Sts/RateLimitProvider`）。

| | |
|---|---|
| net10.0 | `Startup.Configure` の `app.Use(...)`（**静的ファイルやセッションより前**） |
| net48 | `Global.asax` の `Application_OnBeginRequest` |

> **net10.0 には組み込みのレート制限ミドルウェアが在る**（`Microsoft.AspNetCore.RateLimiting`）**が、使っていない。**
> **net48 には組み込みが無く、別々に作ると振る舞いが分かれる** —
> **E2E は両方に同じテストを流す**ので、**判定は 1 か所に置いた。**

**限界**（**知っておく必要がある**）。

| | |
|---|---|
| **プロセスの中に覚える** | **インスタンスを増やすと、その数だけ緩くなる**（段階 2 は表に持たせたが、**ここは要求ごとに触るので表には置かない**） |
| **固定窓** | **窓の境目では、瞬間的に上限の 2 倍まで通り得る**（滑る窓にはしていない） |
| **プロキシの後ろ** | **見える送信元はプロキシのものになる。** net10.0 版は **`UseForwardedHeaders`**（＋ `ForwardedHeadersKnownProxies`）で元に戻せるが、**net48 版は戻さない。** **プロキシの後ろに置く配備では、プロキシ側で制限する方が確かである** |
| **鍵の粒度は、利用者の数に追随しない** | **同じ `client_id` の下に利用者が多数いる配備では、`RateLimitPerClientPermits` を「その全員分の正常な流量」に合わせる**ことになる — **すると、その `client_id` を騙る相手に対しては、それだけ緩くなる。** **送信元ごとの上限で補う形だが、これも万能ではない** : **public クライアント**（SPA・モバイル）**なら送信元は利用者ごとに分かれる**が、**NAT やキャリア・企業プロキシの背後は束**になる。**confidential クライアント**（サーバサイドの Web アプリ）**は、`/token` を自分のサーバ数本から呼ぶ**ので、**送信元も束になる** — **この場合、どちらの鍵も「利用者ごと」にはならない。** **利用者ごとの総当たりは、段階 2・段階 4 の「失敗の回数」で止める**（次の節） |

> **閾値の決め方は運用の判断である。**
> **ポーリングは `interval` を守っても 1 分に 12 回**（`interval` が 5 秒のとき）なので、
> **雛形の 120 回 / 60 秒は、正しいクライアント 10 本分に当たる。**
> **足りなければ上げる。** **0 にすれば、従来どおり無制限である。**

#### メールの送り過ぎ — `MailResendIntervalSeconds`（#294）

**サインアップとパスワードの失念は、利用者名かメアドが分かれば、誰でも何度でも押せる。**
**押すたびにメールが飛ぶので、他人の受信箱をメールで埋められた。**
**上の口ごとのレート制限は送信元ごとに数える**ので、**宛先が 1 つでも、送信元を変えれば止まらない。**

| 設定 | |
|---|---|
| **`MailResendIntervalSeconds`** | **同じ利用者・同じ用途のメールを送る間隔**（秒。雛形は **60**。**0（未設定）なら絞らない**） |

| | |
|---|---|
| 対象のメール | **メアド検証**（サインアップ・確認待ちの登録し直し・確認待ちのサインイン）と、**パスワード リセット** |
| 数える単位 | **用途 × 利用者**（**メアド検証とリセットは別に数える**） |
| 断るとき | **送らないだけで、画面は変えない**（**送ったかどうかを画面から分からせない**）。**ログには最初の 1 回だけ残す** |
| 覚える場所 | **プロセスの中**（`Util/IdP/MailThrottle`。**インスタンスを増やすと、その数だけ緩くなる**） |

#### 認証の失敗を数える — `AuthFailureMaxAttempts` / `AuthFailureLockoutSeconds` / `AuthFailureWindowSeconds`（#305 の段階 2・段階 4）

**総当たりを「回数」で止める。**

| 設定 | |
|---|---|
| **`AuthFailureMaxAttempts`** | **連続してこの回数失敗したら断る**（雛形は **5**。**0（未設定）なら数えない** ＝ 従来どおり） |
| **`AuthFailureLockoutSeconds`** | **断る長さ**（雛形は **300** 秒。未設定も 300） |
| **`AuthFailureWindowSeconds`** | **数えた分を覚えている長さ**（雛形は **300** 秒。**未設定は `AuthFailureLockoutSeconds` と同じ**。段階 4） |

| 鍵 | 何の失敗か |
|---|---|
| **`client:<client_id>` ＋ `ip:<送信元>`** | **クライアント認証**（`client_secret` / mTLS） |
| **`device_verify:<利用者>`** | **`user_code` の投入**（RFC 8628 §5.2） |
| **`Users` 表の `AccessFailedCount`** | **利用者のパスワード**（**画面のサインイン**と、**`/token` の `grant_type=password`**。段階 4） |

**置き場は `AuthFailure` 表**（`Util/Sts/AuthFailureProvider`。`mem` では辞書）。
**表に持つので、インスタンスを増やしても効く。**
**利用者のパスワードだけは `Users` 表**（ASP.NET Identity の数え）。

| | |
|---|---|
| **成功したら消す** | **連続した失敗だけを数える**（ASP.NET Identity のロックアウトと同じ考え） |
| **断っている間** | **正しい資格情報でも通さない** — それがロックアウトである |
| 応答 | **従来どおり `invalid_client`**（**断っていることは教えない**） |
| 期限が切れたら | **また同じ回数だけ試せる**（回数は 0 に戻す） |
| **間隔を空けた失敗は積まれない** | **最後の失敗から `AuthFailureWindowSeconds` 経つと、数えた分は忘れる**（段階 4） |

##### 数えるのは「クライアント ＋ 送信元」である（段階 4）

**段階 2 は `client_id` だけで数えていた。**
**これは、ロックアウトそのものが妨害の手段になる形だった。**

| | |
|---|---|
| **`client_id` は外から見える** | **authorize の URL に載る**（秘密ではない） |
| **失敗は誰でも起こせる** | **間違った `client_secret` を上限まで送るだけ**でよい |
| **止まるのは全員** | **同じ `client_id` の利用者が多数いる配備では、被害がその人数分になる。** **`/token` だけでなく `/revoke` `/introspect` `/device_authz` も同じクライアント認証を通る**ので、**そのクライアントの口が全部止まる** |

**段階 4 で、送信元を鍵に混ぜた。**
**断るのは失敗を重ねた送信元だけで、正しい秘密を持つ他の送信元は通ったままである**
（`RT-305.7` が、それを測っている）。

> **多数の送信元から分散して試す経路は、ここでは止まらない**（各送信元が上限まで試せる）。
> **その頭を打つのは、口ごとのレート制限である**（段階 3。前の節）。
> **「回数」と「流量」は、別々に要る** — **これが両方を入れた理由である。**

> **プロキシの後ろでは、送信元がプロキシのものになる**ので、**鍵が分かれない**
> （段階 3 の限界と同じ）。**net10.0 版は `UseForwardedHeaders` で元に戻せる。**
>
> **そのときは `ForwardedHeadersKnownProxies` を必ず指定すること。**
> **指定しないと、クライアントが `X-Forwarded-For` を詐称して鍵を変えられる** —
> **送信元ごとの数えも、送信元ごとのレート制限も、意味を失う。**

> **`private_key_jwt` の失敗は数えていない。**
> **署名を当てることはできない**ので、回数で止める意味が無い
> （**数えると、アサーションの `iss` を騙るだけで、そのクライアントの枠を汚せる**）。

##### 行は、期限が切れたら消える（段階 4）

**鍵に送信元が入るので、行の数は「クライアント × 送信元」になる。**
**放っておくと増えるだけなので、2 つ手当てがある。**

| | |
|---|---|
| **登録の無い `client_id` では数えない** | **要求の `client_id` をそのまま鍵にして行を作ると、誰でも表を好きなだけ太らせられる**（登録の有無は `GetClientName` で見る） |
| **期限の切れた行を消す** | **どの行も期限を持つ**ようにした（**断る期限**か、**数えた分の寿命**）。**期限が過ぎた行は意味を持たない**ので、**書き込み 100 回に 1 回、まとめて `DELETE` する**（要求ごとには撃たない） |

##### `/token` の `grant_type=password` も数える（段階 4）

**この口だけ、パスワードの失敗を数えていなかった。**
**`SignInManager` を通らず `VerifyHashedPassword` を直に呼んでいた**ため、
**画面のサインインのロックアウトが効かなかった**（`CmnEndpoints.GrantResourceOwnerCredentials`）。

**段階 4 で、画面と同じ数えに合流させた。**

| | |
|---|---|
| 設定 | **`MaxFailedAccessAttemptsBeforeLockout` / `DefaultAccountLockoutTimeSpanFromSeconds` / `UserLockoutEnabledByDefault`**（**画面と同じ**。新しい設定を増やしていない） |
| 置き場 | **`Users` 表**（`AccessFailedCount` / `LockoutEndDateUtc`） |
| 応答 | **どの場合も `access_denied`** — **「利用者が居ない」「パスワードが違う」「断っている」を区別させない** |

> **別の数えを作らなかったのは、口を変えれば回数が戻る、という抜けを作らないため**である。
> **画面で 3 回間違えて `/token` で 3 回間違えたら、合わせて 6 回**になる。

> **ROPC は雛形の既定で無効**（`EnableResourceOwnerPasswordCredentialsGrantType`）。
> **有効にしている配備にだけ効く話である。**

> **利用者名が見つからないときは数えられない**（鍵が無い）。
> **利用者名を変えながら試す経路は、口ごとのレート制限で頭を打つ**（段階 3）。

> **利用者のロックアウトも、ASP.NET Identity の形のまま「利用者ごと」である** —
> **利用者名を知っていれば、その人を一定時間止められる。**
> **これは画面のサインインが元から持っている性質**で、段階 4 で変えていない
> （`UserLockoutEnabledByDefault` を `false` にすれば、どちらも数えなくなる）。

> **`user_code` は「投入した人」で数える。**
> **間違えた `user_code` では、どの要求を狙ったか分からない**ためである
> （RFC 8628 §5.2 が求めるのは、**投入の制限**である）。

> **既存のデータベースには表が要る**（#305 の段階 2）。
> **`Create_UserStore.sql` を流し直す**か、**表を 1 つ足す。**
>
> ```sql
> -- SQL Server
> CREATE TABLE [AuthFailure](
>     [FailureKey] [nvarchar](256) NOT NULL,
>     [FailedCount] [int] NOT NULL,
>     [LockoutEndAt] [bigint] NULL,
>     CONSTRAINT [PK.AuthFailure] PRIMARY KEY NONCLUSTERED ([FailureKey] ASC)
> )
>
> -- Oracle
> CREATE TABLE "AuthFailure"(
>     "FailureKey" NVARCHAR2(256) NOT NULL,
>     "FailedCount" NUMBER(10) NOT NULL,
>     "LockoutEndAt" NUMBER(19) NULL,
>     CONSTRAINT "PK.AuthFailure" PRIMARY KEY ("FailureKey")
> );
>
> -- PostgreSQL
> CREATE TABLE AuthFailure(
>     FailureKey varchar(256) NOT NULL,
>     FailedCount int NOT NULL,
>     LockoutEndAt bigint NULL,
>     CONSTRAINT PK_AuthFailure PRIMARY KEY (FailureKey)
> );
> ```
>
> **表が無いと、クライアント認証で落ちる**（数える設定のときだけ）。
> **`AuthFailureMaxAttempts` を 0 にすれば、表を読まない。**
>
> **段階 4 で列は変えていない**（鍵が長くなるだけで、`nvarchar(256)` に収まる）。
> **段階 2 の表をそのまま使える。**

> **数える設定では、`/token` 1 回につき表を 2 回触る**
> （**断っているかの `SELECT`** ＋ **成功したときの `DELETE`**）。
> **`AuthFailureMaxAttempts` が 0 のときは、どちらも走らない。**
>
> **失敗したときは、さらに書き込みが 1 回**（`UPDATE`。無ければ `INSERT`）、
> **その 100 回に 1 回だけ、掃除の `DELETE` が 1 回**（段階 4）。
> **掃除は失敗しても認証を落とさない**（次の機会に消せばよい）。

#### ポーリングの間隔 — `EnablePollingSlowDown`（#305 の段階 1）

**Device Authorization Grant と CIBA は、クライアントが `/token` を繰り返し叩く。**
**間隔は `interval` で伝えてある**（`DeviceAuthZPollingIntervalSeconds` /
`CibaPollingIntervalSeconds`。どちらも雛形は **5 秒**）**が、守らなくても何も起きなかった。**

| 値 | 振る舞い |
|---|---|
| **`true`（未設定も同じ）** | **前回から `interval` 未満で来た要求に `slow_down`**（RFC 8628 §3.5 / CIBA §11） |
| `false` | **従来どおり**（`authorization_pending` を返し続ける） |

**判定に使うのは「最後にポーリングされた時刻」だけ**である
（`DeviceAuthZData` / `CibaData` の **`LastPolledAt`**。UNIX 時刻）。

| | |
|---|---|
| **初回** | **`slow_down` にしない**（`LastPolledAt` が無い） |
| **`interval` ちょうど** | **許す**（**ちょうどで断ると、正しいクライアントが詰まる**） |
| **`slow_down` のとき** | **要求は消さない**（まだ承認待ち）。**待ってから叩けば `authorization_pending` に戻る** |
| 置き場 | **表に持つ**ので、**インスタンスを増やしても効く**（プロセス内に覚えると、別のインスタンスへ投げれば抜けられる） |

> **既存のデータベースには列が要る**（#305 の段階 1）。
> **`Create_UserStore.sql` を流し直す**か、**`ALTER` で足す。**
>
> ```sql
> -- SQL Server
> ALTER TABLE [DeviceAuthZData] ADD [LastPolledAt] [bigint] NULL;
> ALTER TABLE [CibaData]        ADD [LastPolledAt] [bigint] NULL;
>
> -- Oracle
> ALTER TABLE "DeviceAuthZData" ADD ("LastPolledAt" NUMBER(19) NULL);
> ALTER TABLE "CibaData"        ADD ("LastPolledAt" NUMBER(19) NULL);
>
> -- PostgreSQL
> ALTER TABLE deviceauthzdata ADD COLUMN lastpolledat bigint NULL;
> ALTER TABLE cibadata        ADD COLUMN lastpolledat bigint NULL;
> ```
>
> **列が無いと、ポーリングの SELECT が落ちる。**

#### `/jwkcerts` のキャッシュ — `JwkSetCacheMaxAgeSeconds`（#303）

**この口は、トークンを検証する相手が必ず読む。**
**内容は鍵を入れ替えるまで変わらない**ので、**持ち回らせてよい。**

| 値 | 応答 |
|---|---|
| **0（または未設定）** | **`Cache-Control: no-store`**（**従来どおり**。毎回取りに来る） |
| 正の秒数（雛形は **300**） | **`Cache-Control: public, max-age=<秒>`** |

**`ETag` は、値に関係なく常に付く**（中身の SHA-256。**同じ中身なら同じ値**）。
**`If-None-Match` が一致すれば `304`** を返し、**本文を送らない。**

**サーバ側でも覚える**（Open棟梁 の `JwkSetDocument`）。
**ファイルの最終更新時刻と長さだけを見て**、変わっていなければ覚えている分を返す
（**`stat` だけで済ませ、中身は読まない**）。

> **鍵を入れ替えた直後は、`max-age` の間だけ古い鍵を見る相手が居る。**
> **出す側は新旧 2 本を広告する**（#291 / #292 の段階 3）ので、**入れ替えの最中も検証は通る。**
> **`max-age` は、鍵を入れ替える周期より短くすること。**

> **起動時に 1 度だけ読む形にはしていない。** **ロールオーバーに追随できなくなる**ためである。
> **`JwkSet.json` を作り直せば、次の要求で新しい内容が返る**（測定は `RT-303.2`）。

**同梱の証明書は、テスト用の自己署名である。** 本番では使わないこと（パスワードも雛形に書いてある）。

- `SpRp_ClientCertPfxFilePath`（`SHA256RSAClientCert.pfx`）は、**アプリが外向きに呼ぶときの
  HttpClient に必ず載る**（`Util/Sts/Helper.cs`）。サーバが要求すれば、これを提示する
- **Subject は、クライアント登録の `tls_client_auth_subject_dn` と一致させること。**
  雛形では `FAPI1_Client` / `FAPI2_Client` の値（`CN=MPAS Test Client`）
- 作り直すバッチは `GenClientCertByOpenSSL.bat`（先頭に `_` の付いたファイルができる。
  確かめてから名前を変えて置き換える）
- **期限切れにしないこと。** 期限切れの証明書を提示すると、要求した相手との TLS がそこで失敗する

### クライアント証明書（mTLS）を受け付ける

**`fapi2` の登録は、mTLS（RFC 8705 の `tls_client_auth`）でしか通らない**（`ANALYSIS-IdP.md` C-7）。
使うには、**サーバ側で、クライアント証明書を要求させる設定が要る。雛形のままでは要求しない**（#226 で実測）。

**アプリは、証明書の Subject と、登録の `tls_client_auth_subject_dn` の一致だけを見る。**
**発行元（チェーン）と失効の検証は、TLS の層（Kestrel / IIS）に任せている。**
したがって、TLS の層で**信頼できる発行元だけを受け付ける**ように設定すること。

| | 設定 | 検証 |
|---|---|---|
| net10.0（Kestrel） | `Kestrel:EndpointDefaults:ClientCertificateMode` を `AllowCertificate`（証明書の無いクライアントも通す）または `RequireCertificate`。`appsettings.json` でも環境変数（`Kestrel__EndpointDefaults__ClientCertificateMode`）でもよい | 既定でチェーンと失効を検証する。自己署名など信頼できない証明書は、TLS の段階で切れる |
| net48（IIS） | サイトの `<access sslFlags="Ssl, SslNegotiateCert" />`（証明書を要求するが、無くても通す） | 信頼できない証明書は、アプリより前で **HTTP 403.16** になる |

- **証明書を要求させる口は、`/token` だけでは足りない。**
  **`tls_client_auth` のクライアントを認証する口は、すべてに要る：`/token`・`/par`・`/ciba_authz`・`/device_authz`・`/introspect`・`/revoke`**
  （RFC 8705 §2。どの口も、トークン エンドポイントと同じクライアント認証を行う）。
  **掛けていない口には証明書が渡らず、`tls_client_auth` のクライアントは `invalid_client` で断られる**（`/device_authz` で実測。#460）。**掛ければ、4 つの口とも証明書で認証できる**（IIS Express。#461）。
  使う口だけでよい（`tls_client_auth` のクライアントが PAR を使わないなら、`/par` は要らない）。
  mTLS で発行したトークンは証明書に紐づく（`cnf`）ので、**そのトークンを受ける口でも照合する**（RFC 8705 §3。`ANALYSIS-IdP.md` C-19）。
  照合には証明書の提示が要るため、**`/userinfo` にも同じ設定が要る。**
  紐づいたトークンを `/ciba_result` `/SetDeviceToken` `/2fa_result` にも出すなら、それらにも要る
  （認証デバイスは証明書を使わないので、通常は不要）。
  net48（IIS）は、サイト全体ではなく**口ごとに**掛けること。サイト全体に掛けると、
  サーバが自分自身を呼ぶ経路（FAPI2 の自己テスト）が証明書を求められて止まる（実測）
- **リバース プロキシで TLS を終端する場合、アプリには証明書が届かない。** 今の実装は、プロキシが転送するヘッダ
  （`X-ARR-ClientCert` など）を読まない
- `tls_client_auth_subject_dn` は **JSON の文字列**なので、`\\` は 1 文字の `\` になる。
  照合するのは、.NET が返す `X509Certificate2.Subject` の文字列
- **テスト専用のフック（`Tests/MtlsTestHook`）は、発行元を問わずに受け付ける。本番の構成で読ませないこと**
  （`test.ps1 -Launch` が、起動したサイトにだけ `DOTNET_STARTUP_HOOKS` で渡す。
  **スタブ（`container/Stub/`）は、`.env` の `STUB_MTLS_HOOK` を書いたときだけ読む**（#351）。
  `ASPNETCORE_ENVIRONMENT` が `Development`・`Stub` 以外では何もしない）

## 9. 機械で読むときの落とし穴

E2E テストの `AppConfig.cs` が実際に踏んだもの。同じことをするときは注意する。

### XML の属性値は、改行が空白に潰れる

XML 1.0 §3.3.3 のとおり、パーサは属性値の改行を空白へ正規化する。
`OAuth2ClientsInformation` は **`//` コメント付きの JSON** なので、
`XDocument` から取ると 1 行になり、**最初の `//` が以降を全部飲む。**

生のファイル テキストから取り直すこと。

### `//` を含む URL

雛形のコメントを正規表現で落とそうとすると、`https://...` の `//` まで消える。
**JSON パーサのコメント処理（`JsonCommentHandling.Skip`）を使うこと。**

## 10. net48 / net10.0 の対応表

| | net48 | net10.0 |
|---|---|---|
| 設定ファイル | `app.config`（`Web.config` から `file=` で取り込み） | `appsettings.json` |
| ルート要素 / セクション | `<appSettings>` | `appSettings` |
| コメント | XML コメント ＋ JSON 文字列内の `//` | JSONC の `//` |
| 環境変数で上書き | `FxContainerization=ON`（キー名そのまま） | `appSettings__<キー>` ／ `FxContainerization=ON` |
| クライアント登録 | JSON **文字列** | JSON **オブジェクト** |
| 既定の起動 | IIS Express | IIS Express / Kestrel |
| パッケージ | `packages.config` ＋ `PackageReference` | `PackageReference` |
| 認証クッキーの設定 | `App_Start/StartupAuth.cs` | `Startup.cs` の `ConfigureApplicationCookie`（#223） |
| セッションの置き場 | `Web.config` の `sessionState`（既定 `StateServer`） | `SessionStoreType`（`mem` / `sql` / `redis`。#256） |
| WebAuthn | **無し**（設定キーも無い。#137） | `FIDOServerMode`（`none` / `webauthn`。既定 `webauthn`） |
| 転送ヘッダの取り込み | IIS 側（ARR の `<proxy>` など） | `UseForwardedHeaders` / `ForwardedHeadersKnownProxies`（#279） |
| HTTPS へのリダイレクト | IIS 側（URL Rewrite） | `UseHttpsRedirection`（#279） |
| Cookie の `Secure` を全部に付ける | `Web.config` の `<httpCookies requireSSL>`（**#566 で雛形を `true` にした**。`httpOnlyCookies` も `true`） | `CookieSecurePolicy`（#279。`CookiePolicyOptions` は DI 側に一本化。**#566 で空を強制にした**） |
| Cookie の名前の `__Host-`（#566） | `requireSSL="true"` なら付く。**セッションの Cookie は `sessionState` の `cookieName` に書いてある**（`__Host-mas_session`） | `CookieSecurePolicy` で強制する（空・`always`）なら付く |
| ブラウザ向けのセキュリティ ヘッダ（#565） | HTTP モジュール `SecurityHeadersModule`（`Web.config` の `system.webServer/modules`。**静的ファイルにも効く**） | `Startup.cs` のミドルウェア（**`UseHsts()` はやめた**） |

**両者は共通ライブラリを使う別アプリである。** 片方にしか無い問題があり得る。

> **実例**: `AuthCookieExpiresFromHours` / `AuthCookieSlidingExpiration` は、
> **net10.0 では長らく読まれていなかった**（#223）。
> 設定は書かれていたが、**誰も使っていないスキームに対する指定**だったため。
> **雛形の値（`336` 時間）が Identity の既定（14 日）と偶然一致していて、表面化しなかった。**
> **「設定ファイルに在る」ことと「効いている」ことは別である。**

---

## 11. 本番へ切り替えるときに見るもの

**雛形の既定は「開発・テストで動く」状態である。** 本番へ出す前に、次を確認する。

> **一覧の目的は、読み落としを減らすこと。** 各キーの意味は雛形のコメントが一次情報。

### 設定

| キー | 雛形の既定 | 本番 | なぜ |
|---|---|---|---|
| `UserStoreType` | `mem` | `sql` / `ora` / `npg` | `mem` は**再起動で消える**。**`mem` のままだと `IsDebug` が常に true になる**（下の注意 1） |
| `IsDebug` | `true` | `false` | テスト利用者の生成、メール / SMS の送信の代替、ログの扱いが変わる |
| `SessionStoreType` | `mem`（#256） | **複数インスタンスなら `redis` / `sql`** | **画面のセッションの置き場**（7 節「セッションの置き場」）。**`mem` は複数インスタンスで共有されない** — 管理画面の `access_token`、FIDO2 の challenge が読めず、**途中で失敗する**（ID 連携の途中の状態は、#449 で Cookie に移した。5 節「https で動かすこと」）。**書かなければ `mem`**（既存の配備は従来どおり）。`sql` は `Create_SessionCache.sql` が要る。**`ora` / `npg` 用の実装は標準に無いので `redis`。** **net10.0 版だけ**（net48 版は `Web.config` の `sessionState`） |
| `DataProtectionKeyPath` | `""`（空） | **コンテナでは必須**（#251） | **DataProtection の鍵の置き場。** 空なら `%LOCALAPPDATA%` 配下（**コンテナでは揮発 → 再起動で全員サインアウト**）。**net48 の `machineKey` と同じ役割**だが、**鍵そのものは書かない**（置き場を共有する。鍵は自動生成・自動ローテーション）。**効くのは画面のセッション**（認証 Cookie / AntiForgery / メール確認のリンク）で、**access_token・PPID・refresh_token には影響しない**。**鍵リングは平文の XML**。**#279 で、アプリケーション名を固定した**（`SetApplicationName`） — 既定は**コンテンツ ルートのパスから導かれる**ため、**同じ置き場を見ていても、配備先のパスが違うと復号できない**（コンテナの入れ替えやスケール アウトで全員サインアウト）。**裏返しとして、別の配備と同じ置き場を共有すると Cookie を相互に復号できる**ので、**配備ごとに別の置き場を与えること**（`CookieNamePrefix` / `AuthCookieName` と同じ話）。**net10.0 版だけ** |
| `UseHttpsRedirection` | `""`（空＝呼ばない） | **TLS 終端を前段に置くなら `on`** | **http で来た要求を https へリダイレクトする**（#279。上流 Open棟梁 #549）。**空なら呼ばない**（従来どおり）。**効かせるには転送先のポートが判る必要がある** — `ASPNETCORE_HTTPS_PORT`（**単数形**）か `UseForwardedHeaders` 経由。**判らないと、例外にならずリダイレクトしない**（気付きにくい）。5 節「リバース プロキシや TLS 終端の背後に置く」。**net10.0 版だけ** |
| `CookieSecurePolicy` | `""`（空＝強制） | **空のまま**（`always` と同じ） | **すべての Cookie に `Secure` を付け、名前の先頭に `__Host-` を付ける**（#279・#566。OWASP ASVS 5.0.0 3.3.1・3.3.3）。**#566 で、空を強制にした**（以前は空なら各 Cookie 自身の宣言に従い、強制は `always` のときだけだった）。**外すのは `sameasrequest` だけ**（要求に合わせる。名前に `__Host-` も付かない）。**平文 HTTP で動かす環境（前段で TLS を終端し、`UseForwardedHeaders` を使わない構成を含む）では、`sameasrequest` にしないとサインインできない**（`Secure` の Cookie が送られない）。**`__Host-` の Cookie は `Path=/` で書く**（枠組みの既定のアプリのパスから変えた。同じホストのほかのアプリにも送られるので、名前は `CookieNamePrefix` で分ける）。**名前が変わるので、#566 の前にサインインしたブラウザは、一度サインインし直しになる。** **net10.0 版だけ**（net48 版は `Web.config` の `<httpCookies requireSSL>`。平文 HTTP なら `false` にし、`sessionState` の `cookieName` からも `__Host-` を外す） |
| `UseForwardedHeaders` | `""`（空＝取り込まない） | **リバース プロキシの背後なら `on`** | **`X-Forwarded-Proto` / `X-Forwarded-For` を取り込む**（#279。上流 Open棟梁 #549）。**取り込まないと、プロキシが https で受けていてもアプリは http だと思う** → `issuer`・リダイレクト先の URI・`Secure` の判定がずれる。**パイプラインの先頭で呼んでいる。** **net10.0 版だけ** |
| `ForwardedHeadersKnownProxies` | `""`（空） | **プロキシの IP を列挙する** | **転送ヘッダを信じるプロキシの IP**（#279。カンマ区切り）。**`UseForwardedHeaders` が `on` のときだけ読む。** 空なら、**送った相手を問わない**（`KnownProxies` / `KnownIPNetworks` を空にしてあるため）。**プロキシを経由せずアプリに直接届く経路があるなら、必ず列挙する。** **net10.0 版だけ** |
| `HstsMaxAge` | `""`（空＝31536000 秒・1 年） | **空のまま**（配備の側（IIS・リバース プロキシ）で付けるなら `0`） | **HSTS（`Strict-Transport-Security`）の max-age**（#565。両版。OWASP ASVS 5.0.0 3.4.1 は 1 年以上を求める）。**https の応答だけに付け、ループバックのホスト（`localhost`・`127.0.0.0/8`・`::1`）には付けない**（開発機のほかの http のアプリを壊さないため）。**ブラウザは max-age の間、そのホスト名を https だけで開く**（設定を戻しても、ブラウザに残る）。**以前は net10.0 が開発環境でないときだけ 30 日（`UseHsts()`）、net48 は付けなかった**。**前段（IIS ARR・ロード バランサ）で TLS を終端する配備では、net48 はサイトへの要求が http に見えるので付かない**（net10.0 は `UseForwardedHeaders` を `on` にすれば付く）。そのときは前段で付ける。**IIS の `customHeaders` など、サイトの後で足すヘッダはサイトから見えないので、そこでも付けると 2 つになる**（そのときは `0` にする）。**ほかのヘッダ（CSP の `object-src 'none'; base-uri 'none'; script-src 'self'; frame-ancestors 'self'`（`script-src` は #576）・`X-Content-Type-Options: nosniff`・`Referrer-Policy: strict-origin-when-cross-origin`・`X-Frame-Options: SAMEORIGIN`）は、設定なしで、すべての応答に付ける。既に在る値は残す**（CSP は無い指令だけを足す。`SecurityHeaders`） |
| `RequireTwoFactorFor` | `none` | **`admin` 以上を推奨**（2FA を有効にする画面を使う配備） | **2FA を求める利用者**（#569。OWASP ASVS 5.0.0 6.3.3）。求められた利用者は、2FA を有効にするまで先へ進めない（「認証の経路と強さ（#569）」）。**`none` のままなら、管理者もパスワードだけで入れる**。**`none` のまま 2FA を求めないなら、`RequiredLength` を 15 にする**（「パスワードの規則（#567）」） |
| `ExternalUserDirectoryType` | `""`（空＝設定の管理者だけを返す既定の実装） | **STS 専用モードで LDAP などを引くなら、その実装の型**（通常のモードでは使わない） | **STS 専用モードで利用者を引く外のストアの実装**（#595。上の「STS 専用モード」）。**空のままの STS 専用モードでは、管理者しかサインインできない** |
| `RateLimitSignInPerIpPermits` | `30` | **配備の利用者の数と、前段のアドレスの扱いで決める** | **サインインの画面の、送信元ごとの上限**（#569。OWASP ASVS 5.0.0 6.3.1）。**多くの利用者が同じアドレス（社内のプロキシ・NAT）から入る配備では、上げる**か、前段で送信元のアドレスを渡す。0 で外れる |
| `HstsIncludeSubDomains` | `""`（空＝付ける） | **http でしか動かないサブドメインが在るなら `off`** | **HSTS に `includeSubDomains` を付ける**（#565。両版。ASVS 5.0.0 3.4.1 の L2）。**付けると、配備したホスト名のすべてのサブドメインも https だけで開かれる** |
| `ContentSecurityPolicyScriptSrc` | `""`（空＝`'self'` だけ） | **空のまま**（画面にほかのオリジンのスクリプトを足したときだけ、その元を書く） | **CSP の `script-src 'self'` の後ろに足す元**（#576。両版。空白で区切る。例：`https://cdn.example.com`）。**画面はインラインのスクリプト・`on*` 属性を使わない**（外のファイルに出した）ので、**画面を変えた配備で、独自のインラインのスクリプト・`onclick` などを足していれば、それは動かない**（外のファイルに出すか、ハッシュ `'sha256-…'` を書く。`on*` 属性はハッシュでも動かない）。**`script-src` を外す設定は無い**（OWASP ASVS 5.0.0 3.4.3）。**書けるのは https のホストの元（`https://cdn.example.com`・`https://*.example.com/js/`）とハッシュの元（`'sha256-…'` など）だけで、`'unsafe-inline'`・`'unsafe-eval'`・`'strict-dynamic'`・`'nonce-…'`・`*`・`data:`・http のホストなどは捨てる**（足すことで弱めさせない）。**前段（IIS の customHeaders・リバース プロキシ）で既に `script-src` を付けた応答には足さない**（前段の値が使われる。ほかの指令と同じ） |
| `OAuth2ContainerizatedAuthSvrFqdnAndPort` / `OAuth2ContainerizatedAuthSvrEPRootURI` | `""`（空） | **コンテナ配備で自己テストを使うときだけ** | **サーバが自分自身を呼ぶときの宛先**（#250）。宛先は `OAuth2AuthorizationServerEndpointsRootURI` から組み立てられるが、**コンテナの中からは外向けのホスト名・ポートに届かない**（実測 : コンテナ内から `localhost:44301` は CLOSED、待ち受けは 8080 / 8081）。`Helper.GetContainerizatedAuthZServerUri` が差し替える（**Windows でないときだけ働く**）。`FqdnAndPort` はホスト名とポートだけ、`EPRootURI` はスキームごと差し替える。**HTTPS のままにすると、コンテナの中で証明書を検証できない**ので、`container/E2E/` の上流は `EPRootURI` に **HTTP のループバック**を与えている |
| `CookieNamePrefix` | `""`（空） | **同じホストに 2 つ立てるときだけ** | **Cookie の名前に付ける接頭辞**（#255）。**先頭が `.` なら、その後ろに入る**（`.MultiPurposeAuthSite` → `.upstream_MultiPurposeAuthSite`）。**名前を決められるものすべてに掛かる** — 認証・外部ログイン・2FA（Identity の 4 スキーム）、セッション、`auth_time` / `re_auth_at` / `op_session`（#310 の段階 1）、TempData。**`max_age` の判定に使う**ので、混ざると**再認証の要否を誤る**（サインインは妨げない）。**名前そのものは `AuthCookieName` と `sessionState:SessionCookieName` で決め、この設定は「どの配備か」を表す**（役割が違う）。**`AuthCookieName` が空でも、枠組みの既定名に接頭辞が付く**（`.probe_AspNetCore.Identity.Application` など。#283。**以前はこの組み合わせだけで 500 になっていた**）。**この接頭辞で分けられないのは `SessionTimeOut`（Open棟梁 の部品が名前を決める）だけ**で、分けるなら Open棟梁 の設定 `FxCookieNamePrefix` を使う（`__Host-upstream_` のように、`__Host-` の後ろに入れる。`container/E2E` はそうしている。#577）。雛形は `FxSessionTimeOutCheck` を `off` にしているため読まれない。**自己テストの途中の値（`test_*`）とプッシュの 2FA の試み（`mpas_2fa_push_attempt`）にも掛かる**（#566）。**`Secure` を強制する配備（`CookieSecurePolicy`・`<httpCookies requireSSL>`）では、この接頭辞のさらに前に `__Host-` が付く**（`__Host-upstream_auth_time`・`__Host-.upstream_AspNetCore.Identity.Application`。#566）。**AntiForgery にも掛かる**（#282）。名前は net10.0 版では **DataProtection の識別子から導かれ**、**#279 でそれを固定したので、`DataProtectionKeyPath` を設定した配備同士はパスが違っても同名になる**（**実測 2026/10/08**。[`14_TESTING.md`](14_TESTING.md) 1 節）。net48 版は `AntiForgeryConfig.CookieName`。**net48 版のセッション Cookie は ASP.NET のもの**（`system.web/sessionState`）で、これも対象外 |
| `AuthCookieName` | `""`（空） | **同じホストに 2 つ立てるときだけ** | **認証 Cookie の名前**（#250 の段階 4）。空なら既定（net10.0 : `.AspNetCore.Identity.Application` / net48 : `.AspNet.ApplicationCookie`）。**Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、`localhost:44300`（下流）と `localhost:44301`（上流）は **Cookie を共有し、後にサインインした側が相手を蹴り出す。** **パスが違っても解決しない**（仮想ディレクトリ配下と root で同名・別パスの Cookie が 2 つ並ぶ）。**ID フェデレーションは毎回この経路を通る**ので、上流には別名を与えること |
| `UserClaimsMapping` | `{}`（空） | **任意** | **`profile` / `address` で返すクレームの対応付け**（#230）。**空なら何も返らない。** 値の在り処は `UnstructuredData` の中のパスか、`user:UserName` / `user:Email` / `user:PhoneNumber`。**利用者名を RP に渡したいなら `{"preferred_username": "user:UserName"}`**（#151 の段階 1）。**`sub` は利用者を指す識別子なので、そこに載せてはならない**。**ID 連携の下流は、新規に作る利用者名にこれを使う**（#151 の段階 4）。**サンプルは下の「標準クレームを返す」**（#261） |
| `EnableDebugTraceLog` | `true` | `false` | 冗長なトレースを止める（**改名した**。旧 `EnabeDebugTraceLog`。下の 12 節） |
| `TestUserPWD` | `[password of TestUser]` | **空にする** | 空なら、テスト利用者（`super_tanaka@example.com` / `tanaka@example.com`）を**作らない** |
| `TestUserSuffix` | `""`（空） | **E2E が渡す。手で設定しない** | **テスト利用者の名前に付ける接尾辞**（#260）。空なら `super_tanaka` / `tanaka`。**E2E は 2 つのサイトを同時に立てる**ので、**DB ストアでは同じ利用者の行を書き換え合う。**`test.ps1` がサイトごとに `_core` / `_netfx` を渡して分ける。**初期化済みの DB でも、居なければ作る**ので、接尾辞を変えても DB を作り直さなくてよい |
| `UserStoreSecretPassword` / `SaltParameter` | `""`（空） / `[Please set a random string for each site.]` | **暗号論的な乱数で作った 128 ビット以上の値を、配備ごとに**（#649） | **利用者ストアの秘密を暗号化する鍵の元と、pairwise の `sub` の HMAC の鍵の元**（6 節「サーバの秘密の値の作り方」）。空・短い・雛形の値なら起動時に警告する |
| `AdministratorUID` / `AdministratorPWD` | `[Please fill in this input item.]` | 実運用の値 | **`IsDebug` に関係なく作られる**（下の注意 2）。既定のまま出さない |
| `IsLockedDownTestEndpoints` | `false` | `true` | **テスト用の口をまとめて閉じる。** 自己テスト画面（`/Home/Saml2OAuth2Starters`）、テスト用のリダイレクト先、`/TestHybridFlow`、**テスト用の資源 `/TestResource`**（**`IsDebug` でなければ、このキーによらず閉じる**。キー `TestResourceWebAPI`。`openid` を求めない、アクセス トークンで守った口。適合性テストの FAPI 2.0 の `openid` の無いプランが呼ぶ。#425）、`api/Values`（net10.0）、**Back-Channel Logout の受け口と受信箱**（`/Account/BackChannelLogoutClient` / `/Account/BackChannelLogoutBox`。#310 の段階 2）、**Front-Channel Logout の受け口と受信箱**（`/Account/FrontChannelLogoutClient` / `/Account/FrontChannelLogoutBox`。#310 の段階 3）。**`/Ping` は閉じない**（下の注意 3） |
| `EnableImplicitGrantType` / `EnableResourceOwnerPasswordCredentialsGrantType` | **`false`**（#220 で変更） | `false` のまま | **OAuth 2.1 で廃止されたフロー。** コードは残してあるので、必要なら `true` に戻せる。**`EnableImplicitGrantType` が `false` なら、access_token をフロント チャネルで返す Hybrid / OIDC の Implicit（`code token` / `code id_token token` / `id_token token`）も断り、広告しない**（#314。`code id_token` は通る） |
| `RequirePushedAuthorizationRequests` / `RequireSignedRequestObject` | `false` | **任意**（FAPI の配備なら `true`） | **FAPI の要件を、全クライアントに強制する**（#346）。登録の同名の項目とは OR。**`true` にすると、PAR・署名付きの Request Object を使わない既存のクライアントが止まる** |
| `RequirePkce` / `RequirePkceS256` | `false` | **任意**（下の注意 5） | **OAuth 2.1 に寄せるための締め金**（#220）。既定は従来どおり緩い。`RequirePkceS256` は Discovery の `code_challenge_methods_supported` にも効く（#228） |
| `RequireVerifiedEmailForAccountLinking` | **`true`**（#140 の段階 1 で追加） | `true` のまま | **外部 ID を既存アカウントに結び付けるとき、上流が `email_verified: true` と言ったメアドだけを鍵にする。** **未設定でも `true`**（他の `Require*` と既定の向きが違う）。`false` にすると従来どおり（上流の言い値で結び付ける）。**結び付ける先の既存の利用者のメアドが未確認なら、この設定によらず結び付けない**（#642。サインアップで作った未確認の利用者は、メアドの持ち主が作ったとは限らない。理由の画面を出す）。**Google は `email_verified` を写すようにしたので自動リンクできる。Microsoft Account は示せないので、`/Manage/ManageLogins` での明示的な追加になる** |
| `FacebookAuthentication` / `TwitterAuthentication` | `false` | **触らない** | **サポートを取り下げた**（#249）。**`true` にしても有効にならない**（アプリ側の登録をコメント アウトしてある）。**動かないからではなく、維持コストが便益に見合わないため。** キーを残してあるのは戻せるようにするため（`CommonLibrary/ANALYSIS.md` 12 節） |
| `ServiceDocumentation` | `""`（空） | **任意** | Discovery の `service_documentation`。**空なら出さない**（#228）。文書を公開しているなら、その URL |
| `AuthRequestPushUri` | `/par` | 既定のまま | PAR（RFC 9126）の口（#229）。独自の `/ros`（`RequestObjectRegUri`）とは別。**改名した**（旧 `PushedAuthorizationRequestEndpoint`。下の 12 節） |
| `Rs384PfxFilePath` / `Rs512PfxFilePath` / `Ps256PfxFilePath` / `Ps384PfxFilePath` / `Ps512PfxFilePath`（と `*PfxPassword`・`*CerFilePath`） | 同梱のテスト用の鍵（#571 で追加） | **本番の鍵を alg ごとに作る**（同じ鍵を 2 つの alg に書かない） | **RSA の alg ごとの署名の鍵**（4 節）。**空なら、その alg を広告・登録・発行しない**。同じ鍵を 2 つの alg に書くと起動時に警告する |
| `RsaCerFilePath` / `EcdsaCerFilePath` / `Ecdsa384CerFilePath` / `Ecdsa512CerFilePath` | `*_Server.cer`（#339 で追加） | **署名鍵（`*PfxFilePath`）と対の証明書** | **この認可サーバの証明書**（JWK Set の素・SAML2 のメタデータ・検証の控え）。**空なら `SpRp_*CerFilePath` を読む**（配備済みの設定は直さなくても動く。起動時に警告する。8 節） |
| `OAuth2AuthorizationCodeExpireTimeSpanFromSeconds` | `600` | 既定のまま（または短く） | 認可コードの寿命（#188）。RFC 6749 §4.1.2 は 10 分以内を推奨。**fapi2 の登録に認可エンドポイントで出すコードは、この値と 60 秒の短い方**（FAPI 2.0 Security Profile §5.3.2.1 の 11。CIBA・デバイスの認可のコードには当てない。#471） |
| `RequestObjectExpireTimeSpanFromSeconds` | `300` | 既定のまま（または短く） | `/ros` に預けた Request Object の寿命（#188）。応答の `exp` にも出る |
| `RequestObjectMaxCount` | `10000`（#511 で追加。未設定・数でない値も 10000） | 既定のまま（メモリ・DB に合わせて） | **預ける口（`/par`・`/ros`・外部の `request_uri`）で、期限の内に預かる要求の数の上限**（全体）。超えたら `503` ＋ `Retry-After`（`/authorize` は `temporarily_unavailable`）。**0 で上限なし**（#511 より前と同じ） |
| `RequestObjectMaxLength` | `65536`（#513 で追加。未設定・数でない値も 65536） | 既定のまま | **預ける要求 1 件の大きさの上限（文字数）。** 超えたら預けずに断る（`/par` は 413、`/ros` は 400）。**0 以下は上限なし**（HTTP の要求の上限まで受ける） |
| `OAuth2RefreshTokenExpireTimeSpanFromDays` | `14` | 運用に合わせる | **#188 で、実際に検証するようになった**（以前は事実上の無期限）。短くすると、既存のトークンが失効する。**#556 で、一族の最初の発行から数える絶対の期限にもなった**（入れ替えても延びない。使われ続けていても、最初の発行からこの日数で再認証が要る。ASVS 5.0.0 10.4.8） |
| `FcmOutboxDirectory` | `""`（空） | **空のまま** | 設定すると、プッシュ通知を FCM に送らずファイルに書く（テスト用。2 節） |
| `AuthenticationDeviceClientIds` | 同梱の `AuthenticationDevice` / `AuthenticationDevice_Web` | **実運用の認証デバイスの client_id** | 認証デバイス用の口は、ここに挙げたクライアントのトークンだけを受ける（#294。4 節） |
| `MailOutboxDirectory` | `""`（空） | **空のまま** | `IsDebug` のとき設定すると、メールをファイルに書く（テスト用。2 節） |
| `OAuth2ClientsInformation` | **テスト用が 15 件** | 実運用のものだけ残す | `TestClient` `FAPI1_Client` `FAPI1_PrivateKeyJwt_Client` `FAPI2_Client` `FAPI2_MTLS_Client` `Device_Client` `FAPI_CIBA_Client` `RequirePKCE_Client` `MVC_Sample` `WebForms_Sample` `SPA_Application` `Native_Application` `AuthenticationDevice` `AuthenticationDevice_Web` `IdFederation` が**登録済みクライアントとして使える**まま |

> **#188 で `RefreshTokenDictionary` に 2 列を足した**（`FamilyId` / `UsedDate`。3 方言とも）。
> **既存のデータベースには `ALTER` が要る**（移行用のスクリプトは用意していない）。
> 新規に作る場合は `Create_UserStore.sql` のままでよい。詳細は `ANALYSIS-IdP.md` C-5。
>
> **#421 で `AuthenticationCodeDictionary` に 1 列を足した**（`UsedDate`。3 方言とも）。**引き換えた認可コードを消さずに使用済みの印を立て、再利用されたら、そのコードから出したトークンを失効させる**（RFC 6749 §4.1.2）。
> **既存のデータベースには `ALTER` が要る**（無いと、認可コードの引き換えが列の無いエラーで失敗する）。残っている行は未使用として扱われる。
>
> ```sql
> -- SQL Server
> ALTER TABLE [AuthenticationCodeDictionary] ADD [UsedDate] [smalldatetime] NULL
> -- Oracle
> ALTER TABLE "AuthenticationCodeDictionary" ADD ("UsedDate" DATE NULL);
> -- PostgreSQL
> ALTER TABLE AuthenticationCodeDictionary ADD COLUMN UsedDate timestamp NULL;
> ```

**net48 / net10.0 で、キー名と既定値は同じ。** 書き方だけ違う（10 節）。

```xml
<!-- app.config -->
<add key="IsDebug" value="false" />
<add key="TestUserPWD" value="" />
```

```json
// appsettings.json
"IsDebug": "false",
"TestUserPWD": "",
```

### 起動したあとの確かめ方

| 見るもの | 期待 |
|---|---|
| `/Home/Saml2OAuth2Starters` | 自己テスト画面ではなく **Index が出る**（`IsLockedDownTestEndpoints`） |
| `/Account/BackChannelLogoutBox` | **404 が返る**（`IsLockedDownTestEndpoints`。#310 の段階 2。**開いていれば、他人のログアウトの通知を読まれる**） |
| `/Account/FrontChannelLogoutBox` | **404 が返る**（同上。#310 の段階 3） |
| `/TestResource` | **404 が返る**（同上。#425。**開いていれば、`openid` の無いトークンで呼べる口が残る**） |
| `/OAuth2ResourceServer/TestHybridFlow`（net10.0）・`/api/OAuth2ResourceServer/TestHybridFlow`（net48） | **404 が返る**（同上。#431。**既定の経路（`{controller}/{action}`）からも届くので、決めた経路（`/TestHybridFlowWebAPI`・`/TestHybridFlow`）と併せて見る**） |
| 雛形のテスト利用者でサインイン | **できない**（`TestUserPWD` が空なら作られていない） |
| `.well-known/openid-configuration` | HTTP 200 で、`issuer` が本番の URL（5 節） |
| `ACCESS` / `OPERATION` ログ | 冗長なトレースが出ていない（`EnableDebugTraceLog`） |

### 配備で決めるもの — 通信・秘密・公開するもの（OWASP ASVS 5.0.0 V4・V12・V13。#600）

**アプリのコードと設定では決まらず、配備（OS・TLS の終端・前段・DB・ネットワーク）で決める要件**を、ここにまとめる。脅威の一覧（`ANALYSIS-IdP.threat.md` 13 節）の「測らない（配備）」の行が、ここを指す。

#### TLS（V12）

| 要件 | 配備ですること | MPAS の側 |
|---|---|---|
| TLS の版（12.1.1） | **TLS 1.2 と 1.3 だけを有効にし、1.3 を優先する**（OS・Kestrel・IIS・前段の TLS の終端） | 決めない（OS の既定による） |
| 暗号スイート（12.1.2） | **BCP 195 が勧めるものだけ**（上の「TLS の暗号スイートを絞る」。#369） | 決めない |
| 外に向けた口（12.2.1・12.2.2） | **すべての口を TLS で受け、公に信頼される証明書を使う**。HTTP で受けるなら、画面の口だけを HTTPS へリダイレクトする（API の口は #652） | HSTS を付ける（#565）。RP の `redirect_uri` の暗号化しないスキームを断る（#478・#546） |
| mTLS のクライアント証明書（12.1.3） | **信頼できる発行元だけを受け付ける**（8 節「クライアント証明書（mTLS）を受け付ける」。発行元と失効の検証は TLS の層） | 証明書の Subject と登録の `tls_client_auth_subject_dn` を照らす |
| 後ろの接続（12.3.1・12.3.3・12.3.4） | **DB・セッションのストア・SMTP・LDAP も、暗号化した接続にする**（下の表）。内部の CA・自己署名の証明書を使うなら、その CA・証明書だけを信頼させる | RP が登録した URL（`jwks_uri` など）と Back-Channel Logout には https を求める（#376） |
| TLS の相手の確かめ（12.3.2） | — | **相手の証明書を確かめる**（.NET の既定。確かめを外す処理を置かない）。失効の確かめは設定で選ぶ（`CheckCertificateRevocationFor*`。#618） |

**アプリが受ける・出す接続**（13.1.1。HTTP で外へ出す要求の詳しい分類は、「OP が外へ出す要求の分類と、分類ごとのプロキシ」（#406））。

| 相手 | 向き | 設定 | 暗号化の仕方（配備） |
|---|---|---|---|
| 利用者のブラウザ・RP・資源サーバ | 受ける | サイトのバインド | TLS（上の表） |
| 利用者ストアの DB（SQL Server・Oracle・PostgreSQL） | 出す | `connectionStrings` の `ConnectionString_SQL`・`_ODP`・`_NPS`（`UserStoreType` で選ぶ） | 接続文字列で暗号化を求める（SQL Server の `Encrypt=True`・PostgreSQL の `SSL Mode=Require`・Oracle の TCPS） |
| セッションのストア（net10.0。SQL Server・Redis） | 出す | `SessionStoreConnectionString`（`SessionStoreType`） | 同上（Redis は `ssl=true`） |
| ASP.NET State Service（net48） | 出す | Web.config の `sessionState` | 同じ機械に置く（暗号化の仕組みが無い） |
| SMTP | 出す | `SmtpHostName`・`SmtpPortNo`・`SmtpSSL` | **`SmtpSSL=true`** |
| LDAP（STS 専用モードのサンプル） | 出す | `Samples/LdapUserDirectory` の設定 | LDAPS か StartTLS |
| ID 連携の上流・外部ログイン・RP の URL・FCM・SMS | 出す | 「OP が外へ出す要求の分類と、分類ごとのプロキシ」（#406）の表 | https |

#### 後ろの接続の認証と権限（13.2.1〜13.2.3）

- **DB のアカウントは、このアプリ専用にし、データの読み書き（DML）の権限だけを渡す。** アプリは実行の間に DDL を流さない（表は配備のときに、別のアカウントで作る）
- **雛形・既定の資格情報（`sa`・`postgres` とその既定のパスワードなど）を使わない**
- 使える DB なら、パスワードの代わりに、統合認証・マネージド ID・証明書で認証する

#### 外への要求の許可の一覧（13.2.4・13.2.5）

- **アプリの側**：RP が登録した URL へは、https と行き先のアドレス（内部のアドレスを断る）を確かめる（#376）。ID 連携の上流は、運用者が設定したものだけ
- **配備の側**：出ていく要求を、前段のファイアウォール・プロキシ（`ProxyFor*`。#406）で、要る宛先だけに絞る。RP が登録した URL は宛先を決められないので、インターネットの宛先だけに出す組にする

#### 秘密の管理（13.3.1・13.3.2）

- **秘密（接続文字列・`UserStoreSecretPassword`・`SaltParameter`・鍵の pfx とそのパスワード・上流の秘密・SMTP の資格情報）を、設定ファイルに書かずに、秘密の管理の仕組み（キーの保管庫・環境変数）から渡す**（6 節）
- 秘密を読めるのは、サイトを動かすアカウントだけにする（ファイル・保管庫の権限）
- 雛形・ソース・ビルドの成果物には、秘密を入れていない（雛形は穴埋めの値か空）

#### 公開しないもの（13.4.1〜13.4.5）

| 要件 | 配備ですること | 確かめた結果（2027-01-02。両版の E2E のサイト。#600） |
|---|---|---|
| ソースの管理の情報（13.4.1） | **`.git` などを配備に含めない**（発行の成果物だけを置く） | `/.git/config`・`/.git/` は 404 |
| デバッグ（13.4.2） | **`IsDebug=false`**（起動時の自動確認が警告する）。net48 は本番の変換（`Web.Release.config`）で `compilation debug` を外し、net10.0 は `ASPNETCORE_ENVIRONMENT` を `Development` にしない（開発者向けの例外の画面を出さない） | — |
| ディレクトリの一覧（13.4.3） | 一覧を出さない（IIS の `directoryBrowse` を有効にしない） | net10.0 は 404、net48 は 403 |
| TRACE（13.4.4） | 受けない | net10.0 は 405、net48 は 404（Web.config で `TRACEVerbHandler` を外している） |
| 文書・監視の口（13.4.5） | テスト用の口を閉じる（`IsLockedDownTestEndpoints`。上の「起動したあとの確かめ方」） | Swagger・health・metrics の口は無い（404） |

### ログの目録（OWASP ASVS 5.0.0 V16。#600）

**アプリが書くログは、log4net の 3 つのロガーだけである**（16.1.1・16.2.3）。設定のファイルは `FxLog4NetConfFile`（net48 版は `app.config`、net10.0 版は `appsettings.json`。雛形は `root/files/resource/MultiPurposeAuthSite/Log` の `SampleLogConf.xml`・`SampleLogConf.Core.xml`）。
出し先・形式・ファイルの分け方は、このファイルの appender で決まる。**配備で出し先を足す（収集の仕組みへ送る）なら、この表に書き足す。**

| ロガー | 書く層 | 書く事象 | 行の形 | 雛形のファイル |
|---|---|---|---|---|
| `ACCESS` | Open棟梁 の net10.0 版のフィルタ（`MyMVCCoreFilterAttribute`）・net48 版の基底のコントローラ | 画面・API のアクションの入りと出（処理の時間）と例外（`OnException`。レベルは ERROR）。利用者の名前と送信元を列に書く（列の値は `LogSanitizer.EncodeField` で符号化する）。資源サーバの口は、利用者をトークンから決める（#613） | `[時刻],[レベル],[スレッド],` に続けて `,` で区切った列 | `ACCESS`（net48）・`ACCESS_Core`（net10.0） |
| `OPERATION` | MPAS（`Logging.MyOperationTrace`） | セキュリティの事象：サインイン・サインアップ・サインアウト・利用者の変更の成功、**認証の失敗とロックアウト・認可の失敗**（#654。下の「認証と認可の失敗の行」）、OAuth の口のエラー応答、レート制限と送信元ごとの上限で断ったこと、読めない要求、設定の確認（起動のとき。#649）など | `[時刻],[レベル],[スレッド],` に続けて本文（**本文の改行・制御文字・U+2028・U+2029 は `%XX` にする**。`%` はそのまま残すので、元の値へは戻せない。`Logging.ToOperationLine`。#657） | `OPERATION`・`OPERATION_Core` |
| `SQLTRACE` | MPAS のストア（`Logging.MySQLLogForEx`・`MyDebugSQLTrace`） | DB の例外（いつも）と、呼んだ処理の名前と引数の名前（`EnableDebugTraceLog` のときだけ。値は書かない） | 同上 | `SQLTRACE`・`SQLTRACE_Core` |

- **書かないもの**：パスワード・秘密・トークン・コードの値（トークン・`state`・`nonce` は `LogSanitizer.Describe` で長さだけ。脅威の一覧の `THR-ASVS-16.2.5`）
- **時刻**：雛形は時差の無いローカル時刻（**UTC か時差付きにするのは #655**）。機械の時刻を NTP で合わせるのは配備
- **ファイルの分け方と保持**：雛形は日ごとにファイルを分け（`RollingStyle=date`）、**古いファイルを消さない**。保持の期間と消し方は配備で決める
- **権限と送り先**（16.4.2・16.4.3）：ログのフォルダは、サイトを動かすアカウントだけが書け、読むのは運用者だけにする。アプリが破られてもログを残すには、配備の道具で別の機械へ送る（appender を差し替えるか、ファイルを収集する）
- **認証と認可の失敗の行**（#654。OWASP ASVS 5.0.0 16.3.1・16.3.2）：**以前は、サインイン・2FA の成功だけを書き、失敗・ロックアウト・認可の失敗を残さなかった。** 行は次の 2 つの形で、**画面の応答は変えない**（居ない利用者と居る利用者を、画面では見分けさせない）
  - `Authentication failed [method: …, reason: …, user: {Id}({利用者名}), client: {client_id}, from: {送信元}]`：`method` は `password`・`passkey`・`ropc`・`2fa_code`・`2fa_push`・`2fa_authenticator`・`2fa_recovery_code`。`reason` は `unknown_user`・`wrong_password`・`wrong_code`・`lockout_started`（この失敗でロックアウトが掛かった）・`locked_out`（掛かっている間の試み）・`email_not_confirmed`・`invalid_assertion`・`unknown_credential`。`client` は ROPC だけ。**居ない利用者は `user: (unknown), entered: "…"` で、入れた値を 64 文字で切って書く**（吹き付けで狙われた名前を見分けるため。**利用者がパスワードを利用者名の欄に入れ誤ると、その値が残る**ので、ログの読み手を絞る）
  - `Authorization failed [resource: {パス}, reason: …, user: …, from: {送信元}]`：`reason` は `not_authenticated`・`forbidden`（ロールが足りない）・`locked_down`（設定で閉じた管理画面）。管理画面とロールで閉じた画面（`[Authorize(Roles = …)]`）で書く（`not_authenticated` は、クラスに `[Authorize]` の無い利用者とロールの管理画面だけが書く）。**サインインしていない要求を、保護した画面がサインインの画面へ送るだけのときは書かない**
  - 送信元は、レート制限・失敗の数えと同じ値（`AuthFailureProvider.SourceIp`）。**パスワードとコードの値は書かない**
- **本文の符号化**（#657）：**以前は、操作ログの行が利用者名をそのまま書き、改行を含む利用者名で偽の行を足せた。** 書き出しの口で行の全体を符号化する（制御文字を含まない行は変わらない）。**複数行の値（例外の `ToString()`）は書かず、`Logging.ExceptionSummary` で 1 行に縮める**

### キーを改名した（`IsLockedDownRedirectEndpoint` → `IsLockedDownTestEndpoints`）

閉じる対象がリダイレクト先だけではなくなったため、名前を実態に合わせた（#219）。

- **旧いキー名も読む。** 新しいキー名が無ければ、旧いキー名を使う
- **旧いキー名だけのときは、起動時に警告する**（下の「起動時の自動確認」）
- **未設定のときは `false`（＝開く）。** だから「改名しただけ」だと、
  既存の設定ファイル（旧キーしか無い）で**本番が黙って開いてしまう。** 互換を残したのはこのため

### 起動時の自動確認

**このチェックリストの読み落としを拾うため、起動時にも確かめている**（`Co/ProductionCheck`。両アプリ）。

- 該当すると、`OPERATION` ログに `[設定の確認] …（13_CONFIGURATION.md 11 節）` が出る
  （**文言は resx**（`Resources/Diagnostics`）。**日本語以外のカルチャでは** `[Configuration check] … (13_CONFIGURATION.md section 11)`）
- **起動は止めない。** 設定を直せない状況で復旧できなくなるため
- **`UserStoreType` が `mem` のときは何も言わない**（開発・テスト専用の構成なので、雑音にしかならない）。
  ただし `AdministratorUID` / `AdministratorPWD` が雛形の値のままのときだけは、ストアによらず言う
- **`RequirePkce` / `RequirePkceS256` の 1 件だけは、性質が違う**（#220）。
  `false` は「開発向けの設定が残っている」ではなく、**従来の OAuth 2.0 のまま**というだけで、
  それ自体は誤りではない。**本番では意図して選ぶべき**なので、選ばれていないことだけを知らせる

**ログに出ていないこと＝設定が正しいこと、ではない。** 確かめているのは上の表のうち、
機械で判る範囲だけ（クライアント登録の中身などは見ていない）。

### 注意（仕様上の落とし穴）

1. **`IsDebug` は `UserStoreType = mem` のとき、設定を無視して常に `true`** を返す
   （`CommonLibrary/Co/Config.cs`）。**`IsDebug=false` と書いても効かない。** 本番は DBMS 前提。
2. **管理者ユーザ（`AdministratorUID`）は、`IsDebug` に関係なく無条件で作られる。**
   テスト利用者だけが `IsDebug` と `TestUserPWD` で閉じられる。
3. **`/Ping` は閉じない。** セッションのタイムアウト防止に使われているため（#219）。
   本番で塞ぐなら、前段（リバース プロキシなど）で行う。
   `/TestHybridFlow`・`/TestResource`（#425）と `api/Values`（net10.0 のみ）は、`IsLockedDownTestEndpoints` で閉じる。
   **既定の経路（`{controller}/{action}`）から来ても、動作の中で閉じる**（#431。`RT-431`）。
4. **STS 専用モード**（`EnableSignupProcess` / `EnableEditingOfUserAttribute` /
   `EnableAdministrationOfUsersAndRoles` を**全部 false**）にすると、サインアップ・属性の編集・
   ユーザ管理が無効になる。**利用者は、外のストア（LDAP など）で引く**（#595）。
   - **`EnableSignupProcess=false` が閉じるのは、サインアップの画面と、外部ログイン（Google・Microsoft・Facebook・Twitter）で初めての利用者を作ること**である（#628。以前は画面だけで、外部ログインは利用者を作っていた）。
     外部ログインの既存の利用者は、今のままサインインできる。**メアドが一致する既存の利用者には、今のまま外部ログインを足して結び付け、サインインする**（上流が確かめたメアドのとき。`RequireVerifiedEmailForAccountLinking`。#140）。**ID 連携（管理者が登録した上流の OP・IdP）は閉じない** — 上流から初めて来た利用者は、この設定によらず作る。**上流ごとに作らないなら、上流の登録の `create_users`（単数キーは `IdFederationCreateUsers`）を `false` にし、その上流の利用者は事前に登録（ID の同期）しておく**（#633）
   - **外のストアの実装は、`ExternalUserDirectoryType`** に、`MultiPurposeAuthSite.Data.IExternalUserDirectory` を実装した型の
     アセンブリ修飾名を書く（例：`Contoso.MpasLdap.LdapUserDirectory, Contoso.MpasLdap`。DLL はサイトの bin に置く）。**読めない型なら、起動で止める。**
     **net10.0 版では、実装を `dotnet publish` した出力（実装の DLL・その `deps.json`・依存の DLL・`runtimes` のフォルダ）を、そのままサイトの bin に写す**（#643）。
     **サイトの `deps.json` に載らない DLL は、MPAS が bin から読む**（以前は読めず、差し替えた net10.0 版は起動で止まっていた）。**依存は、サイトが持たないものだけを、実装の `deps.json` か bin から引く**（サイトが持つ DLL の版は差し替えない）。
     **アセンブリ名は英数字と `.`・`_`・`-` だけ**（`../` などで bin の外を読ませない）。net48 版は、.NET Framework が bin から読む。
     **サイトが持つ DLL は、サイトの版が使われる**ので、**実装はサイトと同じか古い版で組む**（新しい版で組むと読めない）。
     **LDAP の部品（`System.DirectoryServices.Protocols`）は、net10.0 版のサイトが 10.0.x を持つ**（#644。以前は Oracle のデータ プロバイダの推移的依存の 8.0.2 で、Linux では libldap 2.5 を探し、libldap 2.6 だけを持つ Ubuntu 24.04 などでは、LDAP を引く実装が利用者を引くところで落ちていた）。**Linux では、OS に libldap を入れておく**（Ubuntu・Debian なら `libldap2`）
     **空（雛形）なら、設定の管理者（`AdministratorUID`）だけを返す既定の実装**なので、**サインインできるのは管理者だけ**である（メアドでも利用者名でも。#594）
   - **LDAP で引く実装のサンプルは `root/programs/Samples/LdapUserDirectory`**（net10.0。#641。E2E の `stsldap` が使う。`14_TESTING.md`）。設定は `LdapUserDirectoryServer`（`host:port`）・`LdapUserDirectoryUseSsl`（既定 `true`。**配備では LDAPS にする**）・`LdapUserDirectoryBindDn`・`LdapUserDirectoryBindPassword`（検索に使う DN。**秘密なので環境変数で渡す**）・`LdapUserDirectorySearchBase`。
     **識別子は `entryUUID`、利用者名は `uid`、メアドは `mail`**（OpenLDAP の `inetOrgPerson`。**AD は `objectGUID`・`sAMAccountName` なので、そのままでは合わない**）。
     **実装を書くときの決まり**：**フィルタに入れる値は RFC 4515 §3 でエスケープする**、**1 人に決まらなければ居ないとする**（同じメアドの利用者が 2 人いれば、どちらでもない）、**空のパスワードは bind せずに断る**（RFC 4513 §5.1.2 の認証なしの bind を許すサーバでは、空のパスワードの bind が通る）。
     **MPAS も、空のパスワードを実装へ渡さない**（#641。以前は null だけを断り、ROPC は空のパスワードを渡していた）
   - **外のストアの利用者は、変わらない識別子（LDAP の `entryUUID` など。38 文字以内）・利用者名・メアドを持つこと**（識別子が `Users.Id` になり、`sub` のもとになる。利用者名とメアドは `Users` で一意）
   - **MPAS の状態（失敗の数え・ロックアウト・SecurityStamp・2FA・同意など）は、MPAS の `Users` の行（影の行）と子の表に書く**（初めてのサインインで行を作る。**利用者ストアの DB は、通常のモードと同じく要る**）。
     **パスワードは MPAS に保管しない**（外のストアで確かめる）
   - **#595 より前の版の STS 専用モードは、利用者の状態を保管しなかった**（サインインのたびに `sub` が変わり、ロックアウトが効かず、サインアウトでセッションが終わらなかった）。
     **#595 の版にすると、RP から見た管理者の `sub` が一度だけ変わる**（以後は変わらない）
   - **既定の実装の識別子は、`AdministratorUID` から決まる**ので、**`AdministratorUID` を変えると、別の利用者になる**
     （`sub` が変わり、前の影の行と、その同意・2FA・外部ログインは使われなくなる。残った行の掃除は扱っていない）
   - **GDPR の個人データの削除は、MPAS が持つ分（影の行と子の表）を消し、外のストアの利用者は消さない**（#596。以前は 500 になった）。
     **外のストアに利用者が居る限り、次に引けば同じ Id で影の行が作り直される**（`sub` は変わらない）。外のストアの利用者を消すのは、外のストアの管理者
5. **PKCE の 2 つのキーは、別のものを締める**（#220。どちらも既定 `false`）。

   | キー | 何を求めるか | どこで弾くか | 有効にすると通らなくなるもの |
   |---|---|---|---|
   | `RequirePkce` | PKCE 自体（`code_challenge`） | 認可エンドポイント（`invalid_request`） | **PKCE を使っていない既存クライアント** |
   | `RequirePkceS256` | 使うなら `S256` に限る（**`code_challenge_method` の省略も plain の扱いで断る**） | **認可要求（PAR・認可エンドポイント。`invalid_request`。#366）**とトークン エンドポイント | `plain` を使っているクライアント |

   **両方 `true` が OAuth 2.1 相当。** ただし**クライアントが揃っていないと繋がらなくなる**ので、
   既存の登録を確かめてから切り替える。**Device AuthZ / CIBA は `RequirePkce` の対象外**
   （認可エンドポイントを通らないため）。

   **`client_mode=fapi2` の登録には、この 2 つを常に掛ける**（FAPI 2.0 Security Profile §5.3.2.2 の 5。#366）。
   **Discovery の `code_challenge_methods_supported` は、サーバ全体の `RequirePkceS256` だけで決まる**ので、
   既定では `plain` を載せたままである（登録ごとの違いは出せない）。fapi2 の登録の RP は `S256` を使う。

   **`RequirePkce` は、クライアント単位でも指定できる**（#221）。
   クライアント登録に `require_pkce` を書くと、**そのクライアントにだけ**必須になる。

   ```json
   "c4309326f39b1e0975fddb4bc93b56a0": {
     "client_secret": "...",
     "redirect_uri_code": "http://localhost:12347/",
     "client_name": "RequirePKCE_Client",
     "require_pkce": "true"
   }
   ```

   **判定は `RequirePkce`（サーバ全体）との OR。**
   サーバ側が「全クライアント共通の床」、クライアント側は「個別の引き上げ」で、
   **クライアント側から床を下げることはできない。**
   **移行では、締められるクライアントから順に `require_pkce` を立て、
   全部揃ったらサーバの `RequirePkce` を `true` にする**、という順序が取れる。

   > **`client_mode` を `fapi1` にしても PKCE は必須になるが、そちらは重い。**
   > **ROPC / `client_credentials` / `refresh_token` も巻き添えで塞がる**（実測。#222）。
   > 「PKCE だけ必須にしたい」なら `require_pkce` を使う。

> **設定を変えたら、雛形（`_app.config` / `_appsettings.json`）にも反映する**（1 節）。
> 本番の値そのものは書かない。

---

## 標準クレームを返す（#261）

**`profile` / `address` のクレームは、設定の対応付けで返す**（#230）。
**この実装は氏名・住所の項目を持たない。** 入れ物は `ApplicationUser.UnstructuredData`（JSON）で、
**中身は導入する側が決める**という方針である（`Util/Sts/UserClaims.cs`）。

### 入れ物（`UnstructuredData`）

**OIDC Core 5.1 の標準クレームを、そのままのキー名で入れた例。**

```json
{
  "given_name": "Taro",
  "family_name": "Tanaka",
  "nickname": "taro",
  "profile": "https://example.com/taro",
  "picture": "https://example.com/taro.png",
  "website": "https://example.com/",
  "gender": "male",
  "birthdate": "1990-01-23",
  "zoneinfo": "Asia/Tokyo",
  "locale": "ja-JP",
  "updated_at": 1759449600,
  "address": {
    "formatted": "100-0001 1-1 Chiyoda, Chiyoda-ku, Tokyo, JP",
    "street_address": "1-1 Chiyoda, Chiyoda-ku",
    "region": "Tokyo",
    "postal_code": "100-0001",
    "country": "JP"
  }
}
```

**`IsDebug` のときは、2 人目のテスト利用者（`tanaka`）にこれが入る**
（`AccountController.SampleUnstructuredData`）。**E2E が `RT-261.1` で測っている。**

### 対応付け（`UserClaimsMapping`）

**キー名をクレーム名に合わせておけば、対応付けは 1 対 1 になる。**

```json
"UserClaimsMapping": {
  "name":                   "name",
  "family_name":            "family_name",
  "given_name":             "given_name",
  "birthdate":              "birthdate",
  "updated_at":             "updated_at",
  "address.postal_code":    "address.postal_code",
  "address.country":        "address.country",
  "preferred_username":     "user:UserName"
}
```

| 値の書き方 | 意味 |
|---|---|
| `name` | `UnstructuredData` の `name` |
| `address.postal_code` | `UnstructuredData` の `address` の中の `postal_code`（`.` で辿る） |
| `user:UserName` | `ApplicationUser` から直に取る（白名簿は `UserName` / `Email` / `PhoneNumber`） |

**`address.<副フィールド>` は、まとめて 1 つの `address` オブジェクトに組み立てて返す**（OIDC Core 5.1.1）。

### 型は、入れた側の JSON が決める

**`UserClaimsMapping` はクレーム名と在り処だけを持ち、型は持たない。**
**`UnstructuredData` に入れた JSON の型が、そのまま返る**（#261）。

| JSON | 返る型 |
|---|---|
| `"updated_at": 1759449600` | **数値**（OIDC Core 5.1 の NumericDate。これが正しい） |
| `"updated_at": "1759449600"` | 文字列（**引用符付きで返るので、RP が落ちうる**） |

> **以前は、すべて文字列にして返していた**（#261 で直した）。
> **#184 と同じ種類の誤り**である（あちらは JWT のクレーム、こちらは `UnstructuredData` 由来）。

### 管理画面で入れられるのは `usd1` / `usd2` だけ

**`Manage/AddUnstructuredData` の画面は 2 欄しか持たない。**

> **画面で保存すると、それ以外のキーは消える。**
> 画面の ViewModel（`ManageAddUnstructuredDataViewModel`）は `usd1` / `usd2` しか持たないので、
> **読み込みで他のキーが捨てられ、保存で JSON ごと置き換わる**
> （`user.UnstructuredData = JsonConvert.SerializeObject(model)`）。

**標準クレームを運用で入れるなら、画面を足すか、別の経路で `UnstructuredData` を書くことになる。**
**#261 では画面を変えていない**（入れ物の中身は導入する側が決める、という方針を保つため）。

## 12. 改名した設定キー（#236）

**改名しても、旧いキー名を読み続ける。** 配備済みの設定ファイルがあり、
**改名だけで黙って既定値に戻ると危ない**ため（`IsLockedDownTestEndpoints` は、
既定が「開く」なので特に）。

一覧は **`Config.RenamedKeys`** が一次情報で、**起動時に `ProductionCheck` が
「旧いキー名が使われています」と警告する**（`UserStoreType` が `mem` 以外のとき）。

| 旧いキー名 | 新しいキー名 | なぜ | 旧キーも読む |
|---|---|---|---|
| `IsLockedDownRedirectEndpoint` | `IsLockedDownTestEndpoints` | 閉じる対象がリダイレクト先だけではなくなった（#219） | **読む** |
| `EnabeDebugTraceLog` | `EnableDebugTraceLog` | **綴りの誤り**（`Enabe`） | **読む** |
| `IdFederationAuthorizeEndPoint` | `IdFederationAuthorizeEndpoint` | `EndPoint` の `P` を、他のキーに揃えた | **読む** |
| `IdFederationRedirectEndPoint` | `IdFederationRedirectEndpoint` | 同上 | **読む** |
| `IdFederationTokenEndPoint` | `IdFederationTokenEndpoint` | 同上 | **読む** |
| `IdFederationUserInfoEndPoint` | `IdFederationUserInfoEndpoint` | 同上 | **読む** |
| `PushedAuthorizationRequestEndpoint` | `AuthRequestPushUri` | **クライアント側も読む設定**なので、`RequestObjectRegUri` / `JwkSetUri` と同じ形に寄せた。**Open棟梁 側へ移す予定** | **読まない**（#229 で入れたばかりで、配備実績が無い） |

**Open棟梁 で改名したキー**（OpenTouryo#666）は、一覧が Open棟梁 の **`CmnClientParams.RenamedKeys`** に在る。
**起動時に `ProductionCheck` が、改名前の名前だけが使われているもの・新旧で値が違うものを警告する**（#339）。

| 旧いキー名 | 新しいキー名 | なぜ | 旧キーも読む |
|---|---|---|---|
| `SpRp_Isser` | `SpRp_Issuer` | **綴りの誤り**（`Isser`） | **読む**（Open棟梁） |

> **`JwkSetUri` / `RequestObjectRegUri` / `AuthRequestPushUri` は、この実装では改名していない**（この認可サーバの口のパス。`Config` が読む）。
> **Open棟梁 のクライアント役の値（相手の OP の口）が、`SpRp_JwkSetUri` などに改名された**（OpenTouryo#666。改名前の名前は読まない）。

**`IdFederationRedirectEndpoint` の値に含まれる `Account/IDFederationRedirectEndPoint` は、
画面の口（アクション名）なので変えていない。** 変えると、委譲先に登録した `redirect_uri` と
食い違う。

### 揃えていないもの

| 接尾辞 | 例 | 理由 |
|---|---|---|
| `...RootURI` | `OAuth2AuthorizationServerEndpointsRootURI` | **エンドポイントではなく、その根っこ**（種別が違う） |
| `...Uri` | `JwkSetUri` / `RequestObjectRegUri` / `AuthRequestPushUri` | **配備済みの設定ファイルに在る名前**で、値も変えていない。**以前はクライアント側（Open棟梁 の `OAuth2AndOIDCParams`）も読む設定**だったが、#339 で `Config` だけが読むようになった（OpenTouryo#666） |
| `...Endpoint` | それ以外 | こちらに揃えた |

---

## 13. 使うポート

**ポートは、値の一覧（索引）をここに置く**（本書は値を扱わないのが原則だが、その例外）。
ポートは、プロジェクト（`IISUrl`）・`launchSettings.json`・設定ファイル（ルート URI・戻り先）・スクリプト（`test.ps1` の引数）・`docker-compose.yml`・**IdP の登録**（コンテナの環境変数・Keycloak の realm）に散らばる。
**値の隣だけを見て 1 か所を変えると、ほかが食い違う**（戻り先が登録と合わない、別の対象とぶつかる）。それを避けるための索引である。

- **値の一次情報は「定義する場所」の列**（ここは写し）。**ポートを足す・変えるときは、ここも直す**
- 用途ごとの詳しい事情は「詳しくは」の列の文書にある

### 13-1. 変える・足すときに踏むところ

| 踏むところ | すること |
|---|---|
| **戻り先は IdP に登録してある** | 下流（44300・44302・44306・44307）の戻り先は、E2E の上流のコンテナ（`container/E2E/docker-compose.yml` の `redirect_uri_*`）と Keycloak（`container/E2E/keycloak/mpas-realm.json`）に登録してある。**変えるなら、登録も揃える** |
| **構成のルート URI と待ち受け URL を揃える** | `OAuth2AuthorizationServerEndpointsRootURI` などのルート URI を、待ち受けのポートに合わせる（5 節） |
| **IIS Express の HTTPS は、開発用の証明書が登録された 44300〜44399 で動かす** | net48 版を HTTPS で動かすポートは、この範囲に置く（[`14_TESTING.md`](14_TESTING.md) 5 節「net48 版も同時に測る」） |
| **ポートを分けても Cookie は分かれない** | Cookie のスコープにポートは入らない（RFC 6265 §8.5）。**同じ機械で複数のサイトを動かすなら、Cookie の名前で分ける**（[`14_TESTING.md`](14_TESTING.md) 1 節「上流の IdP は `container/E2E/` で立てる」） |
| **コンテナの中の `localhost` は、コンテナ自身を指す** | ホストの公開ポート（44301 など）は、コンテナの中からは届かない。自己テストは `OAuth2ContainerizatedAuthSvrEPRootURI`（中の 8080）で自分を呼ぶ。**Conformance Suite の OP は、ポートを中と外で同じにする**（44311） |
| **Windows の除外ポート範囲**（Hyper-V・WSL2 が予約する） | 当たると、待ち受けが 10013（アクセス許可が無い）で失敗する。`netsh interface ipv4 show excludedportrange protocol=tcp` で確かめる（範囲は機械と起動のたびに変わる） |
| **VS の既定と E2E のポートは違う** | VS では両版とも 44300（net48 は `IISUrl` の `/MultiPurposeAuthSite/`、net10.0 は `launchSettings.json`）なので、**VS で両版を同時に起動できない**。E2E は `test.ps1` が net48 版を 44302 で起動する（構成のファイルを作って IIS Express に渡す） |
| **同じ機械で Open棟梁 を動かす** | Open棟梁 の外部ログインのサンプルは、MPAS のスタブ（44310）を IdP に使い、雛形のクライアント（44333・44334・12345・5173）の戻り先は Open棟梁 のサンプルのもの。**Open棟梁 の疎通テスト（51081〜51093）は、IIS Express を名前で止める**ので、**MPAS の E2E の通しと同時に回さない**（net48 版のサイトが止まり、数百件が一斉に落ちる。OpenTouryo#778。直るまで）。**MPAS の `test.ps1` は、起動したプロセスを ID で止める**。Open棟梁 のポートは、Open棟梁 の `13_CONFIGURATION.md` 13 節 |

### 13-2. サイト（下流）

| ポート | 使うもの | 定義する場所 | 同時に動かさない | 詳しくは |
|---|---|---|---|---|
| 44300 | **net10.0 版**（Kestrel。VS・`test.ps1 -Launch`）。**net48 版の VS の IIS Express も**（`https://localhost:44300/MultiPurposeAuthSite/`） | `Properties/launchSettings.json`、net48 版は `MultiPurposeAuthSite.csproj` の `IISUrl`。E2E は `test.ps1`・`2_RunAllTests.ps1` の `-Url` | VS の net48 版と net10.0 版 | [`10_CHEATSHEET.md`](10_CHEATSHEET.md) 4 節 |
| 44302 | **net48 版**（IIS Express。E2E） | `test.ps1`・`2_RunAllTests.ps1`・`0_RunAll.ps1` の `-NetFxUrl` | — | [`14_TESTING.md`](14_TESTING.md) 5 節「net48 版も同時に測る」 |
| 44306 | **上流と別のサイトにした net10.0 版**（`127.0.0.1` で待ち受ける。#465） | `test.ps1` の `-CrossSiteUrl` | — | 同上 |
| 44307 | **上流と別のサイトにした net48 版**（IIS Express を `127.0.0.1` で待ち受けさせる。#465） | `test.ps1` の `-NetFxCrossSiteUrl` | — | 同上 |
| 42424 | **ASP.NET 状態サービス**（`aspnet_state`。net48 版のセッション） | `Web.config` の `sessionState` の `stateConnectionString`（Windows の既定のポート） | — | [`14_TESTING.md`](14_TESTING.md) 8 節 |

- CI（`.github/workflows/build-and-test.yml`）は、IIS Express の 44302・44307 に自己署名の証明書を登録し直す（[`12_BUILDING.md`](12_BUILDING.md)）

### 13-3. E2E のコンテナ（`container/E2E`）

**ホストのポート → 中のポート。** 中はどれも Kestrel の HTTPS の 8081（Keycloak は 8443、`jwks` は nginx の 80）。

| ポート | 使うもの | 定義する場所 | 詳しくは |
|---|---|---|---|
| 44301 | **上流**（ID 連携の IdP。雛形が上流として書いている番号） | `docker-compose.yml` の `upstream` | [`14_TESTING.md`](14_TESTING.md) 1 節「上流の IdP は `container/E2E/` で立てる」 |
| 44303 | **下流のコンテナ**（#281） | `docker-compose.yml` の `downstream` | 同上 |
| 44304 | **2 つ目の上流**（#292。上流が n 件になったことを測る） | `docker-compose.yml` の `upstream2` | 同上 |
| 44305 | **相手（RP）の `jwks_uri` を配るだけのコンテナ**（平文の http。#309） | `docker-compose.yml` の `jwks`・`jwks-nginx.conf`、テストは `Infrastructure/JwksUri.cs` の `BaseUrl` | `container/E2E/jwks/README.md` |
| 44308 | **相互運用の相手の Keycloak**（#470。他の実装の IdP を、ID 連携の上流・下流に入れる） | `docker-compose.yml` の `keycloak`・`keycloak/mpas-realm.json` | [`14_TESTING.md`](14_TESTING.md) 1 節「相互運用の相手の Keycloak も `container/E2E/` で立てる」 |
| （中の）8080 | **コンテナの中で自分を呼ぶ口**（自己テスト。平文。外へは出さない） | `docker-compose.yml` の `OAuth2ContainerizatedAuthSvrEPRootURI` | `docker-compose.yml` のコメント |

### 13-4. ほかのコンテナ

| ポート | 使うもの | 定義する場所 | 同時に動かさない | 詳しくは |
|---|---|---|---|---|
| 44310 | **MPAS のスタブ**（RP の開発の相手。`container/Stub`） | `docker-compose.yml` の `STUB_PORT`（`.env`）。変えたら `STUB_PUBLIC_URL`・`STUB_ISSUER` も | — | [`10_CHEATSHEET.md`](10_CHEATSHEET.md) 10 節、`container/Stub/README.md` |
| 44311 | **適合性テストの相手の OP**（`https://mpas-cts.localhost:44311`。中と外で同じ。**44310 にしない**：スタブと同時に起動できなくなる。#351） | `container/CTS/docker-compose.yml` の `op` | 適合性テストはメモリを使うので、ほかのコンテナを止めてから回す | [`container/CTS/README.md`](../container/CTS/README.md) |
| 8443・8444 | **Conformance Suite**（nginx。`https://localhost.emobix.co.uk:8443`、mTLS は 8444） | `container/CTS/docker-compose.yml` の `nginx` | 同上 | 同上 |
| 1434 | SQL Server（E2E の `sql`。中は 1433） | `container/Store/docker-compose.yml`、接続文字列は `MPAS_CONNSTR_SQL` | **3 つの DB は 1 つずつ起動する**（メモリ） | [`container/Store/README.md`](../container/Store/README.md) |
| 1522 | Oracle（E2E の `ora`。中は 1521） | 同上、`MPAS_CONNSTR_ODP` | 同上 | 同上 |
| 5433 | PostgreSQL（E2E の `npg`。中は 5432） | 同上、`MPAS_CONNSTR_NPS` | 同上 | 同上 |

- **E2E の DB は、手動確認の DB（下の 13-6 の 1433・1521・5432）とずらしてある**。同じ機械で両方を起動できる

### 13-5. 雛形のクライアントの戻り先（MPAS は待ち受けない）

**雛形（`_appsettings.json`・`_app.config`）の `OAuth2ClientsInformation` に登録してある戻り先。** 待ち受けるのは RP の側で、**RP のポートを変えたら、登録も変える**（4 節）。

| ポート | RP | 登録 |
|---|---|---|
| 44333 | Open棟梁 の `WebForms_Sample` | `redirect_uri_code`・`redirect_uri_saml` |
| 44334 | Open棟梁 の `MVC_Sample` | 同上 |
| 12345 | CLI のループバックの戻り先（RFC 8252 §7.3。Open棟梁 の `SpRp_CLI` など） | `redirect_uri_code` |
| 5173（net10.0 版）・3000（net48 版） | SPA のサンプル | `redirect_uri_code` |
| 5610 | **認証デバイスの web 版**（`flutter run -d chrome --web-port 5610`。`AuthenticationDevice_Web`） | `redirect_uri_code`。アプリ側は [`authentication_device/ANALYSIS.md`](programs/authentication_device/ANALYSIS.md) |
| 12346・12347 | **E2E のテスト用のクライアントの戻り先**（`TestClients.cs`。待ち受けるものは無く、テストは戻り先の URL を読むだけ） | `Util/Test/TestClients.cs`・`Tests/E2ETests/Infrastructure/Flows.cs` |

### 13-6. 開発の道具・手動確認

| ポート | 使うもの | 定義する場所 |
|---|---|---|
| 1433・1521・5432 | **手動確認の DB**（LocalServicesOnDocker。Open棟梁 と共用） | 雛形の接続文字列（`ConnectionString_SQL`・`_ODP`・`_NPS`。既定のポート） |
| 8888 | **デバッグ用のプロキシ**（Fiddler など） | `DebugProxyURL` |
| 2375 | CI（Windows）から WSL2 の Docker を呼ぶ口 | `.github/workflows/build-and-test.yml` |
