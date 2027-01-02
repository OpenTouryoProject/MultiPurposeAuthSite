# Tests

MultiPurposeAuthSite の**ビルド確認**と **E2E テスト**。

このリポジトリには CI が無く、動作確認は手作業だった。
そのため「コードを読んだ結論」と「実際の動作」がずれても気づけない。
ここは、**仕様への適合を実測で確かめる**ための場所。

| | |
|---|---|
| `TESTCASES.md` | **テストケースの原本。** 何を・何を根拠に確かめるのか（生成物） |
| `COVERAGE.md` | **E2E のカバレッジ。** 品質マップの単位の値と、届いていない箇所（#315） |
| `test.ps1` | サイトを起動して E2E テストを実行する |
| `E2ETests/` | xUnit のテスト プロジェクト（net10.0） |
| `UnitTests/` | **単体テスト**（xUnit・net10.0）。`dotnet test root/programs/Tests/UnitTests`。E2E が届かない部品を、`NetCoreLibrary` に直接当てる（例：`Saml/AppendQueryTests.cs`。Redirect Binding の送り先のクエリ。#393）。**`#if NETFX` の分岐は確かめられない**（#324） |

**通しで回すときは `root` のスクリプトを使う。**
OpenTouryo が `root/programs/*.ps1` から `CS/*.bat` を呼ぶのと同じ構造で、
`root/*.ps1` が `programs/` のビルド bat と、この `test.ps1` を呼ぶ。

| | |
|---|---|
| `..\..\..\0_RunAll.ps1` | ビルド → テストの通し |
| `..\..\..\1_BuildAll.ps1` | ビルド bat を呼び、エラー・警告を集約する |
| `..\..\..\2_RunAllTests.ps1` | この `test.ps1` を呼び、TRX を読んで集約する |

## 方針

### ブラックボックスで測る

テストは、アプリを **HTTP で外から叩く**。
`CmnEndpoints` や `Helper` といった実装側のクラスは参照しない。

JWT のデコードも Request Object の署名も、テスト側で独立に実装している
（`Infrastructure/Jwt.cs` / `Infrastructure/RequestObject.cs`）。
**同じコードで作って同じコードで読むと、型や値の誤りを検出できない**ため。

### net10.0 版と net48 版に、同じテストを流す

このリポジトリはクロスコンパイルで下位互換版を維持している。
**「片方だけ直っている」状態を検出できること**を最優先にしているので、
テストは `[SkippableTheory]` ＋ `AllTargets` で両方に流す。

起動していない対象は **Skip** する（失敗にしない）。
net48 版は IIS Express での手動起動が前提で、常に動いているとは限らないため。

### 秘密情報をリポジトリに置かない

`TestUserPWD` / `client_secret` / pfx のパスワードは、
テスト実行時に**アプリ自身の構成ファイルから読み出す**
（`appsettings.json` / `app.config` は `.gitignore` 済み）。

`client_id` も直書きしない。環境ごとに違う（`CreateClientsIdentity.exe` で生成する）ので、
`client_name`（`TestClient` / `MVC_Sample` など）から引く。

**雛形にクライアントを足したときは、実設定にも足す。** 実設定は各自のものなので、
雛形（`_appsettings.json` / `_app.config`）を当て直すまでは登録されていない。
その間、そのクライアントを使うテストは **Skip** する（`Flows.SkipIfClientNotRegistered`）。

| client_name | 何のために登録してあるか |
|---|---|
| `RequirePKCE_Client` | **クライアント単位で PKCE を必須**（`require_pkce`。#221。旧 `TestClient6`） |

**構成ファイルに無いクライアントもある**（#224 / #264）。
雛形にも実設定にも足さずに済むので、**特定の組み合わせを試すためだけのクライアント**に使う。

**種データが、テスト利用者の登録（`saml2OAuth2Data`）として作る**（#264）。
表は **`CommonLibrary/Util/Test/TestClients.cs`** にあり、
**`IsDebug` ＋ `TestUserPWD` のときだけ**作られる。

| client_name | 何か | 引き方 |
|---|---|---|
| `TestClient4_2` | `FAPI_CIBA_Client`（fapi_ciba。旧 `TestClient4`）の写しで、**登録種別だけ normal**。公開鍵ごと写すので、CIBA の要求の署名検証を通る | `Flows.InjectedRegistration` |
| `TestClient4_3` | 同じく写しで、**登録種別を既知でない値（`fapi_1`）**にしたもの。不正な登録値の扱いを測る | 同上 |
| `TestClient4_8` | 同じく写しで、**`token_endpoint_auth_method` を `client_secret_basic`** にしたもの（fapi_ciba のまま）。**fapi_ciba の秘密の認証を断ることを測る**（`RT-501.*`・`FA-4.1`。#501。写し元の `FAPI_CIBA_Client` は `private_key_jwt`） | 同上 |
| `TestClient2_2` | `FAPI2_Client`（fapi2。旧 `TestClient2`）の写しで、**`tls_client_auth_subject_dn` をテスト専用の値**（`KnownClients.MtlsSubjectDn`）にしたもの。mTLS を測る（#226） | 同上 |
| `TestClient2_3` | `TestClient2_2` と同じ Subject で、**登録種別を既知でない値（`fapi_1`）**にしたもの | 同上 |
| `TestClient_2` | `TestClient`（normal）の写しで、**`client_secret` を記号を含む値**（`KnownClients.SymbolSecret`）にしたもの。Basic の符号化を測る（#237） | 同上 |
| `TestClient_3` | 同じく写しで、**`client_secret` に `:` と `+` を含む**（`KnownClients.ColonSecret`）。符号化しないと**復号前の値での照合**で通る（#237。`RT-237.4`。Open棟梁 4.0 でやめる。OpenTouryo#645） | 同上 |
| `TestClient_35` | 同じく写しで、**`client_secret` に `:` だけを含む**（`KnownClients.ColonOnlySecret`）。**最初の `:` で分ける**ことだけを測る（`RT-237.3`。#294） | 同上 |
| `TestClient_4` | 同じく写しで、**`post_logout_redirect_uri` を登録**（`test_self_logout`）。ログアウト後に RP へ戻せるかを測る（#232） | 同上 |
| `TestClient_5` | 同じく写しで、**`subject_types = pairwise`**（#140 の段階 2） | 同上 |
| `TestClient_6` / `_7` | **写しただけ**（`subject_types` を書かない）。**既定が public になった**ことを 2 つの client_id で測る（#151 の段階 4） | 同上 |
| `TestClient_8`〜`_13` | 同じく写しで、**`id_token_signed_response_alg`** を `RS512` / `ES384` / `ES512` / `PS256` / `PS384` / `PS512` に（#129 の段階 2〜4）。`_8` は **`token_endpoint_auth_signing_alg = RS256`** も登録（#262） | 同上 |
| `TestClient_15` | 同じく写しで、**`redirect_uri_code` を `test_self_code_manage`** に（C-10）。**管理画面の自己テストの折り返し先が、登録値として通る**ことを測る | 同上 |
| `TestClient_16` | 同じく写しで、**`client_secret` を空（public）**にし、**`web_origins`** と**別オリジンの `redirect_uri_code`** を登録（#266）。**`web_origins` が勝つ**ことを測る | 同上 |
| `TestClient_17` | 同じく public で、**`web_origins` 24 件 ＋ 長い `redirect_uri` 2 つ**を登録（#269）。**登録全体が 2000 文字を超えても保存できる**ことを測る（#270 で列に切り出した後も、列ごとの幅に入ることの確かめになっている） | 同上 |
| `TestClient_18` | 同じく写しで、**`require_pkce = true`** を登録（#270）。**登録項目で唯一の `bool`** で、**方言ごとに形が違う**（`bit` / `boolean` / `NUMBER(3)` の -1）。`RT-221.1` の `RequirePKCE_Client` は**構成ファイル側**なので、**こちらが画面登録側を測る**（`RT-270.1`） | 同上 |
| `TestClient_19` | 同じく写し。**どのテストも「許可」を押さない**（#272 の段階 2）。**「同意の記録が無い」状態を測るためだけに在る**（`RT-272.3` / `RT-272.4`）。**押すと記録が残り、DB ストアでは 2 回目から測れなくなる** | 同上 |
| `TestClient_20` | 同じく写し。**同意の取り消しを測るためだけに在る**（#272 の段階 2。`RT-272.7`）。**「許可 → 取り消し → prompt=none」**を回すので、**終わった時点で記録を残さない** | 同上 |
| `TestClient_21` | **写す元が `TestClient`**（`jwk_rsa_publickey` を持つ。#400。以前は `Device_Client` で鍵が無く、署名の無い `AuthnRequest` を通していた）。**要求は `Saml2.SignedRequestQuery` で署名して送る**。`redirect_uri_saml` に**存在しない URL**（`https://saml.e2e.example/acs`）を登録する（#275） | 同上 |
| `TestClient_23` | **写す元が `Device_Client`**（`jwk_rsa_publickey` が無い。#400）。**鍵の無い SP の署名の無い要求を、IdP が断ることを測る**（`RT-400.1`。`https://saml.e2e.example/acs3`） | 同上 |
| `TestClient_22` | 同じく（`https://saml.e2e.example/acs2`）。**`NameIDPolicy=persistent` の PPID が RP ごとに違うこと**を測るための 2 つ目（`SA-3.3`） | 同上 |
| `TestClient_36` | `TestClient` の写しで、**登録の `scope` を `openid profile email` に制限**し、`redirect_uri_code` を `http://localhost:12346/` にしたもの（#198。`RT-198.3` / `.4`、`EX-2.7`）。**旧 `TestClient5`**（雛形に在ったが、E2E だけが使うので移した）。**scope は `ScopeTests.RestrictedScope` と同じ値にしておくこと** | 同上 |

- **`client_name` は利用者名そのもの**である（`GetClientIdByName` が `CmnUserStore.FindByName` を引く）。
  **したがって 1 利用者 ＝ 1 クライアント登録**で、**この表のぶんだけテスト利用者が居る**
- **`client_id` は固定値。** E2E は構成ファイルを読む作りなので user store は読めない。
  **`Flows.KnownClients.SeededClientIds` と `TestClients.Entries` を同じ値にしておくこと**
- **`client_secret` を差し替えたものは、写す元の秘密では認証できない。**
  **`KnownClients.SymbolSecret` / `ColonSecret` / `ColonOnlySecret` も、表と同じ値にしておくこと**
- **`-Launch` は要らない。** **手で起動したサイトに対しても測れる**（種データはサイト側が作る）
- **サイトは `GET /Account/Login` でしか種データを作らない**（`CreateData`。#210 で踏んだ）。
  **`TargetTestBase.Client` が 1 度だけ呼んで揃えている**（`TargetInfo.EnsureSeedData`）。
  **これが無いと、サインインしないテストが 401 になる**（`RT-237.*` で踏んだ。
  **先に走る他のクラスがサインインしているかどうかに依存して、間欠で落ちる**）
- **`isResourceOwner` はどこでも分岐に使われていない**ので、**構成ファイルの登録と同じに振る舞う**

> **以前は `test.ps1 -Launch` が環境変数で差し込んでいた**（#224）。
> **net48 版だけ `OAuth2ClientsInformation` を一覧ごと差し替える**ため、
> **件数に上限があった**（#262 で踏んだ。`14_TESTING.md` 1 節）。**#264 で寄せた。**


**クレームの対応付け（`UserClaimsMapping`）も、同じやり方で差し込む**（#230）。

この実装は氏名・住所の項目を持たず、入れ物（`UnstructuredData`）の中身は導入する側が決めるので、
**「どのキーをどのクレームとして返すか」だけが設定**になっている。
テストは、画面（`/Manage/AddUnstructuredData`）から入れられる `usd1` / `usd2` を値の在り処にする。

| クレーム | 値の在り処 |
|---|---|
| `name` | `usd1` |
| `address.locality` | `usd2`（`address` オブジェクトの副フィールドとして組み立てられる） |
| `preferred_username` | `user:UserName`（`ApplicationUser` の項目。白名簿） |

差し込みが無いときは `RT-230` が Skip する（`claims_supported` を見て判定）。
値を入れたテストは、**最後に空へ戻す**（既定の利用者に入るので、他のテストへ持ち越さない）。

**テストの出力にトークンや秘密情報を書かないこと。**
`JsonResponse.ToString()` はキー名とエラーだけを出す。

## 実行

### いちばん簡単な方法

```powershell
cd root\programs\Tests
.\test.ps1 -Launch
```

**net10.0 版と net48 版の両方**を起動し、テストを流して、停止する。

| 対象 | 待ち受け | 立て方 |
|---|---|---|
| net10.0 | `https://localhost:44300` | Kestrel（`-Url` で変えられる） |
| net48 | `https://localhost:44302` | IIS Express（`-NetFxUrl` で変えられる） |

net48 版を測らないときは `-NoNetFx`。その分は Skip される。

### すでにサイトが動いている場合

```powershell
.\test.ps1
```

叩き先は、既定では**構成ファイルの `OAuth2AuthorizationServerEndpointsRootURI`**。
つまり、Visual Studio（IIS Express）で起動していれば、そのまま繋がる。

### 通しで回す

```powershell
cd root
.\0_RunAll.ps1           # ビルド → テスト
.\1_BuildAll.ps1         # ビルドだけ
.\1_BuildAll.ps1 -List   # ビルドの対象一覧
.\2_RunAllTests.ps1 -Launch
```

## 起動する URL について（重要）

**サイトは、構成ファイルに書かれた URL で待ち受けている必要がある。**

アプリ同梱の自己テスト（FAPI2 / CIBA / Device AuthZ）は、
サーバ自身が `OAuth2AuthorizationServerEndpointsRootURI` へ HTTP で折り返す。
叩き先と構成が食い違うと、その折り返しが接続不能になり **HTTP 500** になる。

**https で動かすこと。**
認証まわりの Cookie は `SameSite=None` で発行されるため、http では保持されない。
`max_age` を使うフロー（FAPI2）は `auth_time` Cookie を見るので、http だとエラー画面になる。

`test.ps1 -Launch` は、この 2 つを環境変数で揃えてから起動する。

```
OAuth2AuthorizationServerEndpointsRootURI
OAuth2ClientEndpointsRootURI
```

あわせて、プッシュ通知の送信箱 `FcmOutboxDirectory` を設定する（`Result/fcm/core`・`Result/fcm/netfx`）。
サイトは FCM に送らずここへファイルを書き、テストが認証デバイスの代わりに読む（`EX-8`）。
同じく、メールの送信箱 `MailOutboxDirectory` を設定する（`Result/mail/core`・`Result/mail/netfx`。#294）。
テストは、確認・リセットのリンクや 2FA のコードをここから読む（`RT-294.26`〜`.29`・`.34`）。
SMS も、宛先を電話番号にしてここへ書く（#479。`RT-479.1`）。

`-Coverage` を付けると、2 つのサイトを `dotnet-coverage` の下で起動し、
終わったら ReportGenerator で報告を作る（`Result/coverage/report`。[`14_TESTING.md`](../../14_TESTING.md) 1 節）。

`appSettings` の `FxContainerization` が `ON` のとき、Open棟梁 は
**設定ファイルより環境変数を優先する**（net48 / net10.0 の両方）。
**キー名がそのまま環境変数名になる。** 接頭辞は付かない。

このため 2 つのサイトを別々の URL で同時に立てられる。

| 対象 | 既定 |
|---|---|
| net10.0（Kestrel） | `https://localhost:44300` |
| net48（IIS Express） | `https://localhost:44302` |

## 設定

`E2ETests/_testsettings.json` が雛形。
変えたいときは `testsettings.json` にコピーして編集する（`.gitignore` 済み）。

環境変数でも上書きできる。

| 環境変数 | 意味 |
|---|---|
| `MPAS_CORE_BASEURL` / `MPAS_NETFX_BASEURL` | 叩き先の URL |
| `MPAS_CORE_CONFIG` / `MPAS_NETFX_CONFIG` | 構成ファイルのパス（`root/programs` からの相対） |
| `MPAS_TESTUSER` | テスト ユーザ名（**両対象に効く**。接尾辞より強い） |
| `MPAS_CORE_TESTUSER_SUFFIX` | net10.0 版のテスト利用者の接尾辞（#260。`test.ps1` が `_core` を渡す） |
| `MPAS_NETFX_TESTUSER_SUFFIX` | net48 版のテスト利用者の接尾辞（同上。`_netfx`） |
| `MPAS_CORE_FCM_OUTBOX` / `MPAS_NETFX_FCM_OUTBOX` | プッシュ通知の送信箱（`-Launch` が設定する。無ければ CIBA の `EX-8` は Skip） |
| `MPAS_CONNSTR_SQL` / `MPAS_CONNSTR_ODP` / `MPAS_CONNSTR_NPS` | `-UserStoreType` で `sql` / `ora` / `npg` に切り替えるときの接続文字列（#207） |

`UserStoreType` の既定は `mem`。テスト ユーザは初回アクセスで作られ、
再起動で消えるので、テストの前後で状態を掃除する必要が無い。

### 利用者は 3 人いる

認証サイトは `IsDebug` のとき、**同じ `TestUserPWD` で作る**（`AccountController` の `CreateData`）。

| 利用者 | 使い道 |
|---|---|
| `super_tanaka@example.com`（`TestEnv.TestUserName`） | 既定。`SignedInClientAsync` が何も指定しなければこちら |
| `tanaka@example.com`（`TestEnv.SecondUserName`） | 「別の利用者」が要るとき（`EX-8.4`）と、「端末が無い利用者」が要るとき（`RT-210.1`） |
| `webauthn_tanaka@example.com`（`TestEnv.WebAuthnUserName`） | **WebAuthn の資格情報を 3 件持つ**（`FIDO.TestCredentials`。#277 の段階 7）。**net10.0 版だけ**作られる |

> **WebAuthn の資格情報は、種データが用意している。**
> **作れるのは認証器だけ**で、**`navigator.credentials` を呼ぶのはブラウザ**だから、
> **E2E では 1 件も作れない。** **削除（`RT-277.9`）を測るための前提**である。
>
> **消した分は、次のサインインで作り直される**（`CredentialId` を利用者名から決めてある）ので、
> **繰り返し流せる。** **実測** : 3 件 → 2 件消して 1 件 → サインインし直して 3 件。
>
> **テスト利用者（`super_tanaka` / `tanaka`）には付けない。**
> **`RT-137.1` / `RT-137.2` が「この利用者は認証器を登録していない」ことを前提に書かれている**ため。

別の利用者でサインインするには、利用者名を渡す。

```csharp
using (IdPClient other = await this.SignedInClientAsync(targetKey, TestEnv.SecondUserName))
```

> **2 人目には、端末（`device_token`）を登録しないこと。**
> `RT-210.1`（#210）が「端末が登録されていない利用者」として使っているため、
> 登録すると、実行順によってそのテストが失敗するようになる。

**`sql` / `ora` / `npg` に切り替えられる**（`test.ps1 -UserStoreType`、#207）。
設定ファイルは書き換えず、環境変数で上書きする（`FxContainerization=ON` のため、
`GetConfigValue` と `GetConnectionString` のどちらも環境変数が優先される）。
切り替えると**状態が残る**ので、作り直したいときはデータベースを作り直す。
手順と前提は [`../../14_TESTING.md`](../../14_TESTING.md) 1 節「ストアを切り替える」。

## テストの構成

**`Tests/SmokeTests.cs` が土台。** サイトに届いているか、サインインできるか、
認可コード フローが通るか。**ここが倒れていたら、他の合否は読む意味がない。**

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/SmokeTests.cs` | `SM-n` | Discovery / JWK Set / サインイン / 認可コード フロー |

**次が `Tests/Basic/`。** OAuth 2.0 / OIDC の基本的な検証項目を、
仕様の根拠つきで並べたもの（TC-1 〜 TC-6）。

| ファイル | 対象 |
|---|---|
| `Tests/Basic/CommonSecurityTests.cs` | TC-1 state / redirect_uri / スコープ / 有効期限 |
| `Tests/Basic/AuthorizationCodeFlowTests.cs` | TC-2 正常系 / code 使い捨て / クライアント認証 / PKCE |
| `Tests/Basic/TokenResponseTests.cs` | TC-3.2 トークン応答の約束（キャッシュ制御。フローに依らない） |
| `Tests/Basic/ClientCredentialsTests.cs` | TC-5 クライアント資格情報（**OAuth 2.1 でも有効**） |
| `Tests/Basic/OidcTests.cs` | TC-6 id_token の中身と署名 / alg:none の拒否 / UserInfo |

**その次が `Tests/Extended/`。** 基本テストケースに含まれない、追加の仕様・拡張仕様（EX-1 〜 EX-8）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Extended/RefreshTokenTests.cs` | `EX-1` | refresh_token の更新・ローテーション・**再利用の検知と一族ごとの失効**（#188）・発行先との結び付け（RFC 6749 §6 / RFC 9700 / RFC 7009） |
| `Tests/Extended/RevocationTests.cs` | `EX-2` | トークンの失効（RFC 7009）。**失効の記録の掃除が走っても、期限内の access_token は使えないまま**（`EX-2.7`。#322。**100 回失効させる**） |
| `Tests/Extended/IntrospectionTests.cs` | `EX-3` | トークンの問い合わせ（RFC 7662） |
| `Tests/Extended/DeviceAuthorizationTests.cs` | `EX-4` / `RT-246` | Device Authorization Grant（RFC 8628）。**自己テストのボタンから、承認して判定が画面に出るまで**（`RT-246.3`） |
| `Tests/Extended/HybridFlowTests.cs` | `EX-5` | OIDC Hybrid フロー（c_hash / at_hash） |
| `Tests/Extended/ResponseModeTests.cs` | `EX-6` | response_mode（fragment / form_post / JARM） |
| `Tests/Extended/JwtBearerTests.cs` | `EX-7` | JWT Bearer グラント（RFC 7523） |
| `Tests/Extended/CibaTests.cs` | `EX-8` | CIBA（認証デバイスとプッシュ通知は、テストで置き換える） |

PAR / JAR は、拡張仕様としては扱っていない（`request_uri` の経路は RT-197 で測っている）。

CIBA（`EX-8`）は、**認証デバイス（`authentication_device`）とプッシュ通知を、テストで置き換える。**
サイトは FCM に送らず送信箱（`FcmOutboxDirectory`）にファイルを書き、テストはそれを読んで、
認証デバイスと同じ要求（`/SetDeviceToken`・`/ciba_result`）を送る。送信箱は `-Launch` のときだけ設定されるので、
それ以外では `EX-8` は Skip する。認証リクエストのエラーの返し方は RT-196 で測っている（ES256 で署名した要求を `/ros` に登録する）。

**`Tests/Obsolete/` は、OAuth 2.1 で廃止されたフロー**（#220）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Obsolete/ImplicitFlowTests.cs` | `TC-3.1` | Implicit（フラグメント返却） |
| `Tests/Obsolete/PasswordTests.cs` | `TC-4` | ROPC |

**消さずに残す。** `-Launch` では有効にして起動するので、これまでどおり測る（後述）。
**一覧（報告書・`TESTCASES.md`）では最後尾に置く。**

**最後が `Tests/Issues/`。** 個別の Issue に対応する回帰テスト（RT）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Issues/TokenClaimTests.cs` | `RT-182` `RT-184` | `expires_in`、JWT のクレーム型。**`RT-184.2` は access_token を ROPC で取る**（認可コードの access_token には email / phone のクレームが載らない。**以前は毎回観測に落ちて、何も判定していなかった**。#356）。**`email_verified` は必ず在ることまで見る** |
| `Tests/Issues/NonceTests.cs` | `RT-183` `RT-190` `RT-191` `RT-361` | nonce の要否と扱い。**Hybrid の `code token` は nonce が無くても通り、`code id_token`・`code id_token token` は断る**（`RT-361.1`〜`.3`。OIDC Core 1.0 §3.3.2.1。#361） |
| `Tests/Issues/ErrorResponseTests.cs` | `RT-185` `RT-187` | エラー応答 |
| `Tests/Issues/RedirectUriBindingTests.cs` | `RT-186` | `redirect_uri` の照合 |
| `Tests/Issues/HttpStatusTests.cs` | `RT-196` | エラー応答の HTTP ステータス（OAuth2 / OIDC の各エンドポイントと、認証デバイスの口） |
| `Tests/Issues/RefreshTokenScopeTests.cs`・`ClientRegistrationTests.cs` | `RT-632` | **refresh_token での更新で、要求の `scope` を読む**（RFC 6749 §6。#632）。元の範囲の中に狭めると、アクセス トークンと応答の `scope` だけが狭まり、新しい refresh_token は元の範囲を持つ（`RT-632.1`。入れ替えない fapi2 の登録は `RT-632.3`）。元の範囲の外（大文字小文字だけ違うものを含む）は `invalid_scope` で、消費しない（`RT-632.2`）。今の登録の範囲（#627）でも絞り、何も残らなければ `invalid_scope`（`RT-632.4`。`ClientRegistrationTests`） |
| `Tests/Issues/RefreshTokenRotationTests.cs` | `RT-367` | **FAPI 2.0 の登録では refresh_token を入れ替えない**（#367。FAPI 2.0 Security Profile §5.3.2.1）。**fapi2 の登録は、新しい refresh_token を返さず、同じものを（DPoP の鍵を作り直しても）何度でも使える**こと（`RT-367.1`）、**ほかの登録は従来どおり入れ替える**こと（`RT-367.2`） |
| `Tests/Issues/RequestObjectTests.cs` | `RT-197` | `request_uri`（JAR）経路の `redirect_uri` / PKCE の紐付け。`RT-188.4`（使い切り）もここ |
| `Tests/Issues/RequestUriTests.cs` | `RT-362` | **引けない `request_uri` を、黙って続けずに断る**（#362。OIDC Core 1.0 §3.1.2.6）。**登録の `request_uris` に無い外部の URL は `request_uri_not_supported`**（`RT-362.1`。登録したものは #374 で取りに行く。`RT-374.2`）、**存在しない・使用済みの `urn:` は `invalid_request_uri`**（`RT-362.2`・`.3`）。どちらもエラー画面で、RP へ返さない。**`RT-446.1`** : **`request`（値で渡す Request Object）は、GET でも POST でも `request_not_supported` のエラー画面**（#446。OIDC Core 1.0 §6.1） |
| `Tests/Issues/ScopeTests.cs` | `RT-198` | 宣言外のスコープ、登録の `scope` に無いスコープを発行しない |
| `Tests/Issues/CacheControlTests.cs` | `RT-218` | トークンを返す口の `Cache-Control: no-store` / `Pragma: no-cache` |
| `Tests/Issues/PkceS256Tests.cs` | `RT-366` | **FAPI 2.0 の登録では、S256 の PKCE を必須にする**（#366。FAPI 2.0 Security Profile §5.3.2.2）。**fapi2 の登録の PAR は、plain・`code_challenge_method` の省略・PKCE 無しを `invalid_request` で断り**、**S256 で預けた `request_uri` は認可の口でも通る**こと（`RT-366.1`）、**fapi2 でない登録は従来どおり**（`RT-366.2`）、**PAR を使わない `/authorize` でも同じ**（`RT-366.3`） |
| `Tests/Issues/DiscoveryJarmModeTests.cs` | `RT-379` | **Discovery の `response_modes_supported` に `jwt` を広告する**（#379。JARM §2.3.4）。広告した `jwt` で要求すると JARM で返る（`RT-379.1`） |
| `Tests/Issues/JarmNoStateTests.cs` | `RT-378` | **`state` を送らない要求の JARM には、`state` を入れない**（#378。RFC 6749 §4.1.2・JARM §2.1.1）。成功・エラーの応答とも `"state": null` を出さない。`state` を送ればその値が入る（`RT-378.1`） |
| `Tests/Issues/ParRequestObjectRequestUriTests.cs` | `RT-380` | **PAR の Request Object の中の `request_uri` を断る**（#380。RFC 9126 §2.1）。中に在れば `invalid_request_object`、無ければ `201`、フォームの `request_uri` は従来どおり `invalid_request`（`RT-380.1`） |
| `Tests/Issues/CibaRequestExpiryTests.cs` | `RT-388` | **CIBA の署名した要求の寿命は 60 分まで**（#388。FAPI-CIBA ID1 §5.2.2 の 9）。`exp` が 70 分先・`nbf` が 70 分前は `invalid_request`（`RT-388.1`）、60 分ちょうどは寿命では断らず 60 分 1 秒は断る（`RT-388.2`）。**クラス名に `LifetimeTests` を含めない**（既定の通しの除外に当たる。`14_TESTING.md`） |
| `Tests/Issues/CibaNbfClockSkewTests.cs` | `RT-412` | **CIBA の署名した要求の `nbf` は、時計のずれの許容幅（既定 10 秒）まで未来でも受ける**（#412。OpenTouryo#689 の取り込み。FAPI 2.0 Security Profile §5.3.2.1 の 13）。5 秒先は要求の確かめを通り、90 秒先（仕様が断ることを求める 60 秒より先）は `invalid_request`（`RT-412.1`） |
| `Tests/Issues/Fapi1JarmTests.cs` | `RT-381` | **fapi1 の登録は、JARM の認可要求だけを受ける**（#381。FAPI 1.0 Advanced §5.2.2 の 2）。`response_mode` 無し・`query` は `invalid_request`（クエリ・PAR とも）、JARM（`jwt`・`query.jwt`）は `response` の中で code を返す。fapi1 でない登録は従来どおり（`RT-381.1`）。**fapi1 を使うほかのテストは `Flows.WithJarm` と `AuthZResponse.Unwrap()` を使う** |
| `Tests/Issues/Fapi1NonceTests.cs` | `RT-382` | **fapi1 の登録の `openid` の認可要求では、`nonce` を必須にする**（#382。FAPI 1.0 Baseline §5.2.2.2 の 1）。クエリ・PAR とも `invalid_request`。`openid` を含まない要求・fapi1 でない登録は従来どおり（`RT-382.1`） |
| `Tests/Issues/Fapi1ParPkceTests.cs` | `RT-383` | **fapi1 の登録の PAR では、S256 の PKCE を必須にする**（#383。FAPI 1.0 Advanced §5.2.2 の 18）。**fapi1 の登録の `/par` は、plain・`code_challenge_method` の省略・PKCE 無しを `invalid_request` で断る**（`RT-383.1`）、**PAR を使わない fapi1 の要求は従来どおり**（`RT-383.2`） |
| `Tests/Issues/FapiRedirectUriRequiredTests.cs` | `RT-422` | **FAPI の登録では、`redirect_uri` を省けない**（#422）。**fapi2 の `/par` は `openid` の有無によらず `invalid_request`**（FAPI 2.0 Security Profile §5.3.2.2 の 6。`RT-422.1`）、**fapi1 はクエリ・PAR とも**（FAPI 1.0 Baseline §5.2.2 の 9。`RT-422.2`）、**fapi2 の PAR を使わない要求・normal は従来どおり**（`RT-422.3`） |
| `Tests/Issues/MtlsAuthDPoPBindingTests.cs` | `RT-423` | **mTLS（`tls_client_auth`）で認証して DPoP で縛るトークンは、証明書に縛らない**（#423。RFC 8705 §4・§3.4・RFC 9449 §1）。**認可コードは DPoP だけで `/userinfo` を使える**（`RT-423.1`）、**client_credentials も同じ**（`RT-423.2`）、**証明書を必須にした登録は従来どおり両方に縛る**（`RT-423.3`）。net10.0 版だけ（`-NetFxMtls` で net48 版も） |
| `Tests/Issues/MtlsClientAuthEndpointsTests.cs` | `RT-461` | **`/token` 以外のクライアント認証の口も、`tls_client_auth`（証明書）で認証できる**（#461。RFC 8705 §2）。**`/par`**（`RT-461.1`。`TestClient2_2`）、**`/ciba_authz`**（`RT-461.2`。種データの `TestClient4_7`。居ない利用者なので `unknown_user_id`）、**`/introspect`**（`RT-461.3`）、**`/revoke`**（`RT-461.4`。どちらも `TestClient_42`）。どれも Subject の違う証明書では `invalid_client`。net10.0 版だけ（`-NetFxMtls` で net48 版も） |
| `Tests/Issues/Saml2MultipleAcsUrlTests.cs` | `RT-463` | **SAML2 の SP は、ACS URL（`redirect_uri_saml`）を空白区切りで複数登録できる**（#463。SAML Core 2.0 §3.4.1・SAML Metadata 2.0 §2.2.3）。**2 件を登録した `TestClient_51` で、要求の ACS URL が 2 件目と一致すれば 2 件目へ**（`RT-463.1`）、**無ければ 1 件目（512 文字を超える）へ**（`RT-463.2`）、**どれとも違えば・大文字小文字だけ違えば 1 件目へ `Requester`**（`RT-463.3`・`.4`） |
| `Tests/Issues/TestResourceTests.cs` | `RT-425` | **テスト用の資源 `/TestResource`**（#425。`openid` を求めない、アクセス トークンで守った口。適合性テストの FAPI 2.0 の `openid` の無いプランが呼ぶ）。**`openid` の無いトークンで 200、`/userinfo` は 403、トークン無し・壊れたトークンは 401**（`RT-425.1`）、**DPoP に縛ったトークンは正しい証明でだけ使える**（`RT-425.2`） |
| `Tests/Issues/PostLogoutRedirectUrisTests.cs`・`ClientRegistrationTests.cs` | `RT-426` | **ログアウト後の戻り先を n 件持ち、動的登録でログアウトの登録項目を受ける**（#426。RP-Initiated Logout 1.0 §3.1・Front-Channel Logout 1.0 §2・Back-Channel Logout 1.0 §2.2）。**2 件を登録したクライアントで、どちらにも戻り、どれとも完全一致しない値には戻さない**（`RT-426.1`。クライアントは `TestClient_50`）、**動的登録で `post_logout_redirect_uris`（2 件）・`frontchannel_logout_uri`・`backchannel_logout_uri` を登録でき、応答と `GET` で返り、`/end_session` と `logout_token` に効き、`PUT` で省けば消える**（`RT-426.2`）、**フラグメント・https でない値・内部のアドレス・`frontchannel_logout_uri` と `redirect_uris` のオリジンの違い・真偽値でない `*_session_required` は `invalid_client_metadata`**（`RT-426.3`）。`.2`・`.3` は `ClientRegistrationTests`。**Front-Channel Logout の画面が進む先の絞り込みは、単体テスト `Sts/FrontChannelLogoutTests`** |
| `Tests/Issues/ClientRegistrationTests.cs` | `RT-433` | **`response_mode=form_post` の応答は、`redirect_uri` が http・https のときだけ返す**（#433。OAuth 2.0 Form Post Response Mode。form_post の画面は `<form action>` を `onload` で自動 submit するので、`javascript:` を登録したクライアントで OP のオリジンのスクリプトが動いた。#426 の横展開）。**`javascript:` の `redirect_uri` は動的登録で受けるが（ネイティブ アプリのカスタム スキームのため登録では一律に絞らない）、form_post ではエラー画面にし、http・https では従来どおり自動 submit の画面を出す**（両版） |
| `Tests/Issues/ClientDisplayTests.cs`・`ClientRegistrationTests.cs` | `RT-430` | **画面に出す名前（`client_name`）を、識別の名前とは別に持って出す**（#430。OIDC Registration 1.0 §2）。**登録したクライアントは、同意とサインインの画面に名前が出る（エスケープして）**（`RT-430.1`）、**書いていない構成ファイルの登録は名前を出さない（識別の名前に倒さない）**（`RT-430.2`）、**動的登録の `client_name` は応答で返り、同意の画面に出る。登録者の利用者名は出ない**（`RT-430.3`）、**`GET` で返り `PUT` で省けば消え、人が読めない値は断る**（`RT-430.4`）、**管理画面で保存した名前は出て、見えない文字を含む名前は出さない**（`RT-430.5`）。`.3`・`.4` は `ClientRegistrationTests` |
| `Tests/Issues/Fapi2SenderConstraintTests.cs` | `RT-429` | **fapi2 の登録は、送信者に縛れない（DPoP の証明も証明書も無い）トークン要求を断る**（#429。FAPI 2.0 Security Profile §5.3.2.1 の 4）。**認可コード**（`RT-429.1`。断られた code は使っておらず、DPoP を添えれば引き換えられる）、**refresh_token**（`RT-429.2`）、**client_credentials**（`RT-429.3`）。fapi2 でトークンを取る既存のテストは `IdPClient.TokenWithDPoPAsync` で DPoP を添える |
| `Tests/Issues/Fapi1SenderConstraintTests.cs`・`CibaSenderConstraintTests.cs` | `RT-499`・`RT-502` | **fapi1・fapi_ciba の登録も、送信者に縛れない（DPoP の証明も証明書も無い）トークン要求を断る**（#499・#502。FAPI 1.0 Advanced §5.2.2 の 5。FAPI-CIBA §5.2.2 が取り込む）。**fapi1 の認可コード**（`RT-499.1`。断られた code は使っておらず、DPoP を添えれば引き換えられる）、**fapi1 の refresh_token**（`RT-499.2`）、**fapi_ciba の CIBA**（`RT-502.1`。`CibaSenderConstraintTests`。認証デバイスを使うので `CibaTests.DeviceCollection` で順に流す）。fapi1・fapi_ciba でトークンを取る既存のテストも DPoP を添え、`/userinfo` は `IdPClient.UserInfoWithDPoPAsync` で呼ぶ |
| `Tests/Issues/Fapi1PublicClientTests.cs`・`CibaClientAuthMethodTests.cs` | `RT-500`・`RT-501` | **fapi1・fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る**（#500・#501。FAPI 1.0 Advanced §5.2.2 の 14・16。FAPI-CIBA §5.2.2 が取り込む）。**fapi1 の PKCE だけの引き換え**（`RT-500.1`。対照は normal）、**fapi_ciba の `/ciba_authz`・CIBA のトークン要求の `client_secret`**（`RT-501.1`・`.2`。秘密で認証する種データの `TestClient4_8` で測り、対照は `private_key_jwt` の `FAPI_CIBA_Client`。利用者に通知を送らない）。**CIBA の E2E は `client_assertion` で認証する**（`IdPClient.CibaAuthorizeWithClientAssertionAsync`）。**mTLS の fapi_ciba のトークン要求**（`RT-501.3`）は `MtlsClientAuthEndpointsTests` にある |
| `Tests/Issues/TokenManagementClientAuthMethodTests.cs` | `RT-504` | **`/revoke`・`/introspect` も、クライアント認証の証明を、登録種別と突き合わせる**（#504。FAPI 1.0 Advanced §5.2.2 の 14・RFC 7009 §2.1）。**fapi1（`FAPI1_Client`）・fapi2（`TestClient_47`）・fapi_ciba（`TestClient4_8`）の `client_secret` を断り**、対照の `private_key_jwt` の fapi2（`FAPI2_Client`）・fapi_ciba（`FAPI_CIBA_Client`）と `client_secret` の normal（`TestClient`）は通る（発行していない値を送る） |
| `Tests/Issues/Fapi2ParRequiredTests.cs` | `RT-497` | **fapi2 の登録は、登録の項目（`require_pushed_authorization_requests`）によらず、PAR を使わない認可要求（平文のクエリ・`/ros` に預けた `request_uri`）を `invalid_request` で断る**（#497。FAPI 2.0 Security Profile §5.3.2.2 の 2・3）。対照は、同じ登録の PAR（自己テストのボタン）と、normal の平文のクエリ。**fapi2 で code を取る既存のテストは `Flows.AuthorizeCodeViaParAsync`（PAR に預けてから認可する）を使う** |
| `Tests/Issues/Fapi1SignedRequestObjectTests.cs` | `RT-498` | **fapi1 の登録は、登録の項目（`require_signed_request_object`）によらず、署名した Request Object を伴わない認可要求（平文のクエリ・フォームだけの PAR）を `invalid_request` で断る**（#498。FAPI 1.0 Advanced §5.2.2 の 1）。対照は、同じ中身の `/ros` の `request_uri`（code が出る）・PAR の `request`（預かる）と、normal の登録の平文のクエリ |
| `Tests/Issues/PublicClientRefreshTokenTests.cs` | `RT-506` | **秘密も鍵も持たないクライアント（方法が空か `none`）は、`client_id` だけで `refresh_token` を使って更新できる**（#506。RFC 6749 §6）。入れ替えと再利用での一族の失効（#188）、DPoP の鍵の縛り（RFC 9449 §5）も測る。対照は、秘密を持つクライアントの秘密なしの更新（`invalid_client`）と、ほかのクライアントの `refresh_token`（`invalid_grant`） |
| `Tests/Issues/DeviceRefreshTokenTests.cs` | `RT-634` | **device の登録（RFC 8628）にも `refresh_token` を出し、秘密を持たない登録は `client_id` だけで更新でき、入れ替わる。device_code の引き換えに DPoP の証明を添えれば、refresh_token は鍵に縛られる**（#634。RFC 8628 §3.5・RFC 9449 §5。`RT-634.2`）。**以前は refresh_token の経路が normal だけで、device の登録には出さなかった** |
| `Tests/Issues/PublicClientRevocationTests.cs` | `RT-508` | **秘密も鍵も持たないクライアントは、`client_id` だけで、自分に出したトークンを `/revoke` で失効できる**（#508。RFC 7009 §5）。対照は、ほかのクライアントのトークン（`invalid_grant`）、`/introspect`（`invalid_client`）、秘密を持つクライアントの秘密なしの失効（`invalid_client`）。Discovery の広告は `RT-294.49` |
| `Tests/Issues/AccountFlowTests.cs` | `RT-560` | **プッシュの 2FA の承認は、その通知を出したサインインの試み（ブラウザ）だけが受け取れる**（#560。OWASP ASVS 5.0.0 6.6.2）。同じ利用者の 2FA の途中にあるほかのブラウザは受け取れず、試みの値（`attempt`）を送り返さない承認は 400 |
| `Tests/Issues/PublicClientConsentTests.cs` | `RT-555` | **秘密を持たないクライアントは、記録した同意で同意の画面を飛ばさず、`prompt=none` には `consent_required` を返す**（#555。ASVS 5.0.0 10.7.1・RFC 6749 §10.2）。秘密を持つクライアントは今までどおり |
| `Tests/Issues/PublicClientParTests.cs` | `RT-507` | **秘密も鍵も持たないクライアント（normal の `AuthenticationDevice_Web`・device の `Device_Client`）は、`client_id` だけで PKCE 付きの要求を PAR に預け、認可コードを引き換えられる**（#507。RFC 9126 §2）。対照は、PKCE の無い要求（`unauthorized_client`）と、秘密を持つクライアントの秘密なし（`invalid_client`） |
| `Tests/Issues/RequestObjectDepositLimitTests.cs` | `RT-511` | **預ける要求の数が上限（`RequestObjectMaxCount`）に当たると、`/par`・`/ros` は `503` ＋ `Retry-After` で断り、外部の `request_uri` は取りに行かずに `temporarily_unavailable` で断る**（#511）。**上限は全体に効くので、既定の通しでは Skip する**（小さい上限で単独で回す。`14_TESTING.md`） |
| `Tests/Issues/RequestObjectSizeTests.cs` | `RT-513` | **預ける値が 4000 文字を超える要求も、PAR と `/ros` が預かる。上限（`RequestObjectMaxLength`）を超える要求は 400 で断る**（#513）。**方言の差は `-UserStoreType` を替えて測る** |
| `Tests/Issues/AuthorizationCodeSizeTests.cs` | `RT-514` | **`nonce` が長い要求（PAR に預ける）にも、認可コードを出し、引き換えと更新ができる**（#514）。**方言の差は `-UserStoreType` を替えて測る** |
| `Tests/Issues/LongEmailTests.cs` | `RT-515` | **列の幅（256 文字）を超えるメアドを、メアドの変更・サインアップ・管理者の作成と編集の画面で断る**（#515） |
| `Tests/Issues/UsersAdminEditValidationTests.cs` | `RT-517` | **管理者の利用者の編集で、検証に失敗したら、リダイレクトせずに、入力した値とエラーを付けて出し直す**（#517） |
| `Tests/Issues/ParClientAuthMethodTests.cs` | `RT-503` | **`/par` の口も、クライアント認証の証明を、登録種別と経路（`ClientModePolicy`）に突き合わせる**（#503。FAPI 1.0 Advanced §5.2.2 の 14・RFC 9126 §2）。**方法を明示していない fapi1（`FAPI1_Client`）と `client_secret_post` の fapi2（`TestClient_47`）の `client_secret` を断り**、対照の `private_key_jwt` の fapi1（`FAPI1_PrivateKeyJwt_Client`）と `client_secret` の normal（`TestClient`）は預けられる |
| `Tests/Issues/ClientDisplayTests.cs` | `RT-427` | **承認の画面に、クライアントのロゴ・ポリシー・利用規約を出す**（#427。OIDC Registration 1.0 §2）。**同意の画面に出る**（`RT-427.1`）、**認可の要求から来たサインインの画面にも出て、`ReturnUrl` の無いサインインの画面には出ない**（`RT-427.2`）、**https でない値は出さない**（`RT-427.3`）。クライアントは `TestClient_48`・`_49` |
| `Tests/Issues/Fapi2ClientCredentialsTests.cs` | `RT-424` | **fapi2 の登録も、非対称の証明なら client_credentials を使える**（#424。FAPI 2.0 Security Profile §5.3.2.1 の NOTE 2）。**`private_key_jwt` と DPoP で通り、DPoP の鍵に縛られる**（`RT-424.1`。対照の `aud` の確かめは `RT-398.1` と同じ規則）、**mTLS でも通り、証明書に縛られる**（`RT-424.2`。net10.0 版だけ。`-NetFxMtls` で net48 版も）、**`client_secret` では `unauthorized_client`**（`RT-424.3`。§5.3.2.1 の 6）、**fapi1 には開けていない**（`RT-424.4`） |
| `Tests/Issues/AuthorizationCodeReuseTests.cs` | `RT-421` | **認可コードが再利用されたら、そのコードから出したトークンを失効させる**（#421。RFC 6749 §4.1.2 の SHOULD）。**1 回目の access_token・refresh_token**（`RT-421.1`）、**更新で出したもの**（`RT-421.2`）が使えなくなる。**別のクライアントが出しても失効させない**（`RT-421.3`）。**refresh_token を `/revoke` で失効させたとき**（`RT-421.4`）、**使用済みの refresh_token が出されたとき**（`RT-421.5`）も、同じ認可の access_token が使えなくなる（RFC 7009 §2.1。`ANALYSIS-IdP.md` の E-13）。**誤った `code_verifier` での再利用では失効させない**（`RT-421.6`） |
| `Tests/Issues/PkceTests.cs` | `RT-220` | PKCE : `client_secret` との併用、`plain`、`code_challenge` の要否 |
| `Tests/Issues/DiscoveryTests.cs` | `RT-189` | Discovery の項目と型（Device AuthZ の広告、boolean / 配列、mTLS の名前、暗号化と JARM の対） |
| `Tests/Issues/PushedAuthorizationTests.cs` | `RT-229` / `RT-246` | PAR（`/par`）: フォームと JAR の両方で預けられる／クライアント認証が要る／`request_uri` は渡せない。**自己テストの PAR ボタン**（Open棟梁 のクライアントで預けて認可する。`RT-246.1`） |
| `Tests/Issues/ProfileEnforcementTests.cs` | `RT-346` | **FAPI の要件を、登録ごとに強制する**（#346）。**PAR を必須にした登録はクエリ・`/ros` の要求を断り、PAR だけ通す**（`RT-346.2`）、**署名付きの Request Object を必須にした登録は、クエリ・フォームだけの PAR を断る**（`RT-346.3`）、**DPoP を必須にした登録は、証明の無いトークン要求を断り、断られた code はまだ使える**（`RT-346.4`）、**証明書を必須にした登録は、証明書の無いトークン要求を断り、在れば秘密の認証でも縛る**（`RT-346.5`。core だけ）、**Discovery の 2 つの設定**（`RT-346.6`）、**`tls_client_auth` の client_credentials も縛られる**（`RT-346.7`。core だけ）、**証明書を必須にした device の登録は、device_code でも縛られる**（`RT-346.8`。core だけ）、**拘束を必須にした登録は Implicit・Hybrid の `token` を断られる**（`RT-346.9`）、**refresh_token でも DPoP の証明を求める**（`RT-346.10`）、**JWT Bearer は必須にした登録だけ縛る**（`RT-346.11`。core だけ）、**`tls_client_auth` の device 登録の device_code も縛られる**（`RT-346.12`。core だけ）。`RT-346.9`〜`.12` は別モデルのレビュー（#347）の指摘で足した。`RT-346.1`（動的登録）は `ClientRegistrationTests` に在る |
| `Tests/Issues/IssuerParameterTests.cs` | `RT-231` | 認可応答の `iss`（RFC 9207）。成功・失敗・JARM・Discovery の広告 |
| `Tests/Issues/MalformedJwtTests.cs` | `RT-241` | JWT でない値・`iss` の無い JWT・未登録のクライアントで **500 にしない**（`/ros` と `client_assertion`） |
| `Tests/Issues/EmptyClaimTests.cs` | `RT-354` | **値の無いクレームを、空文字列で返さない**（#354。OIDC Core §5.3.2）。種データの利用者（電話番号なし）で、**`phone_number` と `phone_number_verified` が userinfo にも access_token（ROPC で取る。認可コードの access_token には email / phone が載らない）にも出ない**こと、対照として `email`・`email_verified` は返ること（`RT-354.1`）。**電話番号を持つ利用者で返ることは `RT-479.1` が測る**（使い捨ての利用者で登録する） |
| `Tests/Issues/PhoneNumberClaimTests.cs` | `RT-479` | **確かめ済みの `phone_number` は E.164 の形**（#479。OIDC Core 1.0 §5.1）。使い捨ての利用者で、区切りを含む番号を画面で登録し、送信箱の SMS のコードで確かめて、userinfo の `phone_number` が E.164 の形・`phone_number_verified` が true であること（`RT-479.1`）。国番号の無い番号は画面で断り、SMS を送らず保存しないこと（`RT-479.2`）。**メールの送信箱を使う**ので、`-Launch` でなければ Skip する |
| `Tests/Issues/NumericResponseTests.cs` | `RT-353` | **トークン応答と PAR の応答の `expires_in` は JSON の数値**（#353。以前は文字列）。**`JsonResponse.String` は数値も文字列にして返すので、JSON の型（`KindOf`）で見る**。トークン応答は認可コード・refresh_token・client_credentials で見る（`RT-353.1`）、PAR は `RT-353.2` |
| `Tests/Issues/PostAuthorizeTests.cs` | `RT-359` | **POST の認可要求を受ける**（#359。OIDC Core 1.0 §3.1.2.1）。**フォームのパラメタをクエリに詰め替えて、GET の認可要求へ 303 で送り返す。** 未サインインでも、サインインの戻り先にパラメタが残り、サインインの後に認可コードが返る（`RT-359.1`）、サインイン済みなら認可コードまで進む（`RT-359.2`）、**クエリとフォームの両方に同じパラメタがあれば、送り返さずエラー画面**（`RT-359.3`）、**同意画面の送信は `<認可の口>/consent` に移り、「別のアカウント」は認可の口へ戻る**（`RT-359.4`）。**`/consent` は偽造防止のトークンの無い送信を受けない**（`RT-359.5`）。**フォームの形でない要求**（`RT-359.6`）・**クエリの中だけの重複**（`RT-359.7`）・**フォームの中だけの重複**（`RT-359.11`）・**送り返すクエリが、転送の先の GET で受けられる長さを超える要求**（`RT-359.8`・`.9`。net48 は `maxQueryStringLength`、net10.0 は Kestrel の要求行の上限。#372）は、**送り返さずエラー画面**。**`/consent` を GET で開くと、認可の口へ戻す**（`RT-359.10`。サインインが切れた後の戻り先）。**同意画面の許可・拒否は、フォームの action へ送る**（`IdPClient.ConsentFormUrl`） |
| `Tests/Issues/IdTokenOnlyTests.cs` | `RT-360` | **access token を返さない応答の id_token**（#360）。**`id_token`・`code id_token` の id_token に at_hash を付けない**（`RT-360.1`・`.3`。OIDC Core 1.0 §3.2.2.10・§3.3.2.11）、**`id_token token` には付けて一致する**（`RT-360.4`）、**`response_type=id_token` では scope のクレームを id_token に入れる**（`RT-360.2`。§5.4。値の無いものは入れない）、**Discovery の `response_types_supported` に `id_token` を載せる**（`RT-360.5`。Implicit を閉じた配備では載せない。`RT-314.1`）。**要求していない scope のクレームは入れない**（`RT-360.6`） |
| `Tests/Issues/IdTokenHashAlgTests.cs` | `RT-453` | **id_token の at_hash・c_hash・s_hash を、署名の alg のハッシュで作る**（#453。OIDC Core 1.0 §3.1.3.6・§3.3.2.11、s_hash は FAPI 1.0 Advanced §5.1.1。384 は SHA-384、512 は SHA-512）。**RS256（`TestClient`）を対照に、RS512・PS384・PS512・ES384・ES512（`TestClient_8`・`_12`・`_13`・`_9`・`_10`）の Hybrid（`code id_token token`）の id_token で、3 つのハッシュを確かめる**（`RT-453.1`）。**ハッシュは実装の `IdToken.CreateHash` を使わずに計算する**（`Jwt.HalfHash(value, alg)`） |
| `Tests/Issues/IdTokenEncryptionTests.cs` | `RT-352`・`RT-355` | **fapi2 の id_token（JWE の中に JWS を入れた Nested JWT）を、RP として復号して確かめる**（#352・#355）。**中の JWS の `kid` が `jwks_uri` の鍵を指し、その鍵で署名を検証できること**を、引き換えと refresh_token の更新の両方で見る（`RT-352.1`。alg の登録が無いので `ES256`）。**`id_token_signed_response_alg=PS256` を登録したクライアント（`TestClient_45`）では、中の JWS が `PS256` で、access_token と同じ alg になること**（`RT-355.1`）。**復号は実装側のクラスを使わない**（`Infrastructure/Jwe.cs`。クライアントの秘密鍵は `SpRp_RsaPfxFilePath`） |
| `Tests/Issues/AsymmetricAuthTests.cs` | `RT-239` | 認可コード以外でも `private_key_jwt` で認証する（`refresh_token` / `/revoke` / `/introspect`）。壊れたアサーションを断ること。**fapi2 が `refresh_token` を使えること**（`RT-239.5`） |
| `Tests/Issues/RequestObjectSigningAlgTests.cs` | `RT-370` | **Request Object を、登録の鍵とヘッダの alg（RS256・PS256・ES256）で検証し、FAPI の登録は PS256・ES256 に限る**（#370。`RT-370.1`〜`.4`） |
| `Tests/Issues/JarmSigningAlgTests.cs` | `RT-370` | **JARM の署名 alg を登録（`authorization_signed_response_alg`）で選べ、登録が無ければ RS256**（#370。`RT-370.5`） |
| `Tests/Issues/FapiInteractionIdTests.cs` | `RT-384` | **FAPI の登録のトークンの `/userinfo` は `x-fapi-interaction-id` を返す**（#384。FAPI 1.0 Baseline §6.2.1 の 11）。要求の UUID をそのまま、無い・形が違えば新しい UUID。FAPI でない登録・検証できないトークンには付けない（`RT-384.1`） |
| `Tests/Issues/Ps256VerificationTests.cs` | `RT-395` | **`client_assertion` と CIBA の署名した要求で PS256 を受け、FAPI の登録・CIBA は RS256 を断る**（#395。FAPI 1.0 Advanced §8.6）。`client_assertion` は fapi2 の PS256 が通り、fapi2 の RS256 と、JWK の alg が RS256 の鍵（FAPI でない登録）の PS256 は `invalid_client`（`RT-395.1`。#552）。CIBA は PS256 で受け付け、RS256 は断る（`RT-395.2`。`TestClient4_5`） |
| `Tests/Issues/FapiDefaultSigningAlgTests.cs` | `RT-394` | **FAPI の登録は、署名の alg を登録していなければ ES256 で署名する**（#394。FAPI 1.0 Advanced §8.6・FAPI 2.0 Security Profile §5.4.1）。fapi1 の access_token・id_token・JARM が ES256 で JWKS で検証でき、**FAPI でない登録は RS256 のまま**（`RT-394.1`） |
| `Tests/Issues/PollingClientBindingTests.cs` | `RT-387` | **CIBA・Device のトークン要求は、`auth_req_id`・`device_code` を出したクライアントと照合する**（#387。CIBA Core 1.0 §11・RFC 6749 §5.2）。**別のクライアントは承認の前も後も `invalid_grant`**、**正規のクライアントは影響を受けない**（`slow_down` にならず、承認の後にトークンを受け取れる）こと（`RT-387.1`・`.2`） |
| `Tests/Issues/ClientAssertionAudienceTests.cs` | `RT-371` | **`client_assertion` の `aud` に、CIBA の口では CIBA の URL を受ける**（#371。CIBA Core 1.0 §7.1）。**`/par` は issuer だけ**（RFC 10070 §5。#398）、**ほかの口の URL は受けない**こと、**fapi2 は `/par` でも issuer だけ**であること（`RT-371.1`〜`.3`） |
| `Tests/Issues/ClientAssertionIssuerOnlyTests.cs` | `RT-398` | **クライアント認証の `client_assertion` の `aud` は issuer だけ**（#398。RFC 10070 §4）。`/token` の client_credentials はトークン エンドポイントの URL を断る（`RT-398.1`）。**CIBA のトークン要求は以前のまま**、issuer とトークン エンドポイントの URL を受ける（`RT-398.2`） |
| `Tests/Issues/ClientAssertionTypeTests.cs` | `RT-368` | **`client_assertion_type` の無い `client_assertion` を受けない**（#368。RFC 7521 §4.2）。**PAR でも `/revoke` でも `invalid_client`**、**型を付ければ通る**こと（`RT-368.1`） |
| `Tests/Issues/ClientAssertionTests.cs` | `RT-238` | `private_key_jwt` のクライアント認証（RFC 7523 §2.2 の `client_assertion`）。従来の `assertion` も通ること、`client_assertion_type` の検証、fapi2 がトークンを取れること |
| `Tests/Issues/UserClaimsTests.cs` | `RT-230` | `profile` / `address` のクレームを設定で対応付ける。スコープで括られること、空は返さないこと、`claims_supported` が対応付けから作られること |
| `Tests/Issues/MaxAgeTests.cs` | `RT-247` | **`max_age` を超えたときの応答**（再認証へ送る／`prompt=none` なら `login_required`／数値でなければ `invalid_request`）。**繰り返しにならないこと**も見る |
| `Tests/Issues/ConsentScreenTests.cs` | `RT-246` | **認可画面（同意）が「何を確かめる画面か」を出す**（`prompt` / `max_age` の効き方）／**結果画面がクライアント認証の方式を出す**（`RT-246.6`） |
| `Tests/Issues/Saml2AssertionTests.cs` | `RT-246` | **自己テストが SAML2 のアサーションを画面に出す**（POST の経路。判定・署名の検証・Issuer の一致・XML・属性。`RT-246.5`。**応答を Redirect で受ける `RT-246.4`・`.7` は #445 で外した**） |
| `Tests/Issues/CibaRequestTests.cs` | `RT-233` / `RT-234` / `RT-243` / `RT-246` | CIBA の認証要求を `request`（署名付き JWT）で直接受け取る（CIBA Core §7.1.1）。`request_uri` との優先順位、署名の検証。**`aud` の検証・`jti` の使い切り・クライアント認証**（`RT-234`）。**自己テストの CIBA ボタン**（判定と理由が画面に出る。`RT-246.2`） |
| `Tests/Issues/CibaJtiLedgerTests.cs`・`UnitTests/Sts/CibaJtiLedgerTests.cs` | `RT-587` | **CIBA の署名した要求の使い切りを、一度の書き込みで決め（同時に送った同じ要求は 1 つだけ通る。`RT-587.1`）、クライアントごとに記録し（ほかのクライアントの同じ `jti` では塞がれない。`.2`）、要求の `exp` まで持つ（単体テスト）**（#587。CIBA Core §7.1.1） |
| `Tests/Issues/EndSessionTests.cs` | `RT-232` | **RP からのログアウト**（`/end_session`）。Discovery の広告、GET と POST の両方、`post_logout_redirect_uri` の完全一致、`id_token_hint` が無いときの確認画面、`client_id` の食い違い、サインインしていないときもエラーにしないこと。**自己テストの口**（Starters のボタン ＝ `RT-232.8`、認可コードの結果画面のボタン ＝ `RT-232.9`） |
| `Tests/Issues/BasicCredentialsTests.cs` | `RT-237` | `client_secret_basic` の資格情報を **RFC 6749 §2.3.1 のとおり復号して照合する**。符号化した Basic で通ること、**符号化しない Basic でも通ること**（互換）、`:` だけを含む秘密は符号化してもしなくても通ること（最初の `:` で分ける。OpenTouryo#643）、`:` と `+` を含む秘密は符号化しなくても復号前の値の照合で通ること（Open棟梁 4.0 でやめる。OpenTouryo#645） |
| `Tests/Issues/LifetimeTests.cs` | `RT-188` | 認可コード / refresh_token / `request_uri` の**有効期限**。**`-ShortLifetimes` のときだけ回る**（下記） |
| `Tests/Issues/RefreshTokenAbsoluteExpiryTests.cs`（単体テストは `UnitTests/Sts/RefreshTokenAbsoluteExpiryTests.cs`） | `RT-556` | **入れ替える登録の refresh_token は、一族の最初の発行から数える絶対の期限を持つ**（ASVS 5.0.0 10.4.8。#556）。照会の `exp` が、入れ替えても変わらないことを測る（既定の通しで回る。期限を過ぎて断ることは単体テスト） |
| `Tests/Issues/IdFederationTests.cs`（`RT-549` の単体テストは `UnitTests/IdP/IdFederationIssRequirementTests.cs`） | `RT-140`・`RT-549` | **ID フェデレーション**（上流の IdP へ委譲するサインイン。#250 の段階 5）。**上流は `container/E2E/` のコンテナ**で、**建っていなければ Skip する。** **上流には「同意の記録」という前提があり、作り直すと消える**ので、**テスト側で整える**（#280。[`14_TESTING.md`](../../14_TESTING.md) 5 節） |
| `Tests/Saml/AcsRedirectResponseTests.cs` | `RT-450`・`RT-453.2`・`RT-539.1`・`RT-573.1`・`RT-635.2`・`RT-635.3` | **SP の役の ACS が、HTTP-Redirect Binding の応答（GET）を確かめる**（#450。自己テストの ACS は `RT-450.1`、ID 連携の ACS は `RT-450.2`）。**#445 から IdP は応答を POST だけで返す**ので、**本物の POST の応答から、XML の中の署名を外し、その IdP の鍵（自己テストは `RsaPfxFilePath`、ID 連携は上流のコンテナの `SHA256RSA_Upstream.pfx`）でクエリを署名した Redirect の応答を作り直して渡す**（`Saml2.ToSignedRedirectResponseQuery`）。正しい応答を受け、署名の後の書き換え（`RelayState`・`SAMLResponse`・`Signature`）は署名で、別の開始の応答は `InResponseTo` で断ることを見る。`RT-450.2` は上流のコンテナが建っていなければ Skip する。**`RT-453.2`**（#453）は、同じ足場で `NotBefore` だけを 1 時間先にした応答を自己テストの ACS に渡し、断ることと、理由に `NotBefore` の値を出す（「署名が不正」ではない）ことを見る（OpenTouryo#733 の `NotYetValid`。SAML Core 2.5.1.2）。**`RT-539.1`**（#539）は、同じ足場で `Destination` を替えた・外した応答を渡し、断ることと、理由に `Destination` を出すことを見る（OpenTouryo#792 の `DestinationMismatch`。SAML Bindings §3.4.5.2）。**`RT-573.1`**（#573）は、同じ足場で、照合する `SubjectConfirmation` を holder-of-key にした応答・`Conditions` に `saml:Condition` を足した応答を渡し、断ることと、それぞれの理由を出すことを見る（OpenTouryo#798 の `NotBearer`・`ConditionIndeterminate`。SAML Profiles §4.1.4.3・SAML Core 2.5.1.1）。**`RT-635.2`・`RT-635.3`**（#635）は、同じ足場で、根の閉じタグの前のコメント（`Saml2.WithPaddingComment`）で展開した後の大きさを決め、上限（256 KB。OpenTouryo#863）の外の応答を断ることと、理由が読めないこと（ID 連携は操作ログの `Unreadable`）を見る。**net48 版（IIS Express）は、クエリ文字列の長さの上限（既定 2048 バイト）で前段が先に断る**（HTTP 404.15）ので、そのときは理由を観測にする |
| `Tests/Issues/Saml2PendingPostRequestTests.cs` | `RT-448` | **未サインインの利用者に HTTP-POST Binding で届いた `AuthnRequest` で、サインインの後に SSO が続く**（#448。`RT-448.1`）。**要求は自己テストの「POST & POST」で作り**（SP の鍵で署名した本物）、**別の未サインインのブラウザで送る。** 続きの口へ送られ（#456）、そこからサインインの画面へ送られて戻り先が続きの口になること、サインインの後に、その要求への応答（`InResponseTo`・`Success`・`RelayState`）が返ること、2 回目は応答しないことを見る |
| `Tests/Issues/IdFederationStateTests.cs` | `RT-449` | **ID 連携の戻りは、そのブラウザで始めた連携のものだけを受ける**（#449）。**連携を始めていないブラウザに、上流の正しい応答を渡してもサインインしない**（OIDC は `state`・`nonce`・PKCE の無い要求で得た `code`。`RT-449.2`。SAML2 は `RT-449.3`）。SAML2 は、**別の開始の応答（`InResponseTo` が違う）と、書き換えた `RelayState` も断る**こと、**始めたブラウザでは受ける**ことも見る。上流のコンテナが建っていなければ Skip する |
| `Tests/Issues/ManageGdprTests.cs` | `RT-277` | **GDPR 対応**（`/Manage/ManageGdprData`）。**参照**は自分のデータを `user.json`（`application/json`）で返し、**パスワードの控えは入っていない**こと。**消去**は、**利用者の行ごと消える**こと（#299。子の行は外部キーの cascade が落とす）と、**その利用者ではサインインできなくなる**こと。**属性データ・クライアント登録・ロールを持たせてから消す**（**登録が在ると、以前の実装では消去が外部キーで弾かれた**）。**使い捨ての利用者を使う**（消去は元に戻せない）。**4 ストアで測る** |
| `Tests/Issues/TokenHeaderTests.cs` | `RT-302` | **発行するトークンの JWS ヘッダ**（#302 の段階 1。D-10 / RFC 9068）。**`jku` を入れず、`kid` で引けること**を access_token / id_token / JARM の 3 つで見る。**`typ` は種類どおりであること**（access_token は `at+jwt`、id_token と JARM は `JWT`。#302 の段階 2）。**`jku` は、検証が `kid` で引くので他のケースでは代わりにならない。****`typ` は逆で、噛み合っていないと通し全体が落ちる**（歯抜けで 75 件） |
| `Tests/Issues/JwkSetCacheTests.cs` | `RT-303` | **`/jwkcerts` のキャッシュ**（#303。E-7）。**`ETag` / `Cache-Control` / `If-None-Match` の `304`**（`RT-303.1`）と、**鍵の入れ替えに追随すること**（`RT-303.2`。`JwkSet.json` の末尾に空白を足して戻す。**鍵は変えない**ので他のテストを壊さない） |
| `Tests/Issues/PollingSlowDownTests.cs` | `RT-305` | **ポーリングの間隔**（#305 の段階 1）。**`interval` より速く叩くと `slow_down`**、**待てば `authorization_pending` に戻る**ことを Device（`RT-305.1`）と CIBA（`RT-305.2`）で見る。**CIBA 系と同じ collection**（`Users.DeviceToken` を並行して書かないため） |
| `Tests/Issues/RedirectUriTests.cs` | `RT-306` | **クライアントあたり複数 `redirect_uri`**（#306）。**2 件登録してどちらでも通ること**（`RT-306.1`）、**登録に無い値と接頭辞を断ること**（`RT-306.2`）、**2 件登録のとき省略を断ること**（`RT-306.3`）。**使い捨ての利用者で登録する**（**管理画面が扱うのは所有者の 1 件**なので、**共用だとどれを引くか決まらない**） |
| `Tests/Issues/ClientRegistrationTests.cs` | `RT-307` | **動的クライアント登録**（RFC 7591 / 7592。#307 の段階 1〜5-a）。**登録でき、返った資格情報で認可コードが取れること**（`RT-307.1`）、**トークンと scope の守り**（`RT-307.2`。`401` / `insufficient_scope`）、**2 件目以降も登録でき、別々に使え、別々に消せる**（`RT-307.3`。**1 利用者 n クライアント**。#307 の段階 5-a）、**メタデータの誤りは `400`**（`RT-307.4`。`jwks_uri` / `software_statement` / 専用 scope の自己付与も断る）、**専用トークンは scope も期限も絞られること**（`RT-307.5`）、**登録した `response_types` / `grant_types` / `scope` が実際に効くこと**（`RT-307.6` / `.7` / `.8`）。**使い捨ての利用者を 2 人使う** — **段階 5-a で分ける必要は無くなった**が、**「管理 API を叩く権限」と「登録の所有者」は別物**なので、その形で測り続ける。**動的登録が無効な配備では Skip**（Discovery の `registration_endpoint` で判定）。**管理 API**（RFC 7592。段階 2）: **`GET` で読める**（`RT-307.9`。`client_secret` は返さない）、**`PUT` の全置換が実際に効く**（`RT-307.10`。古い `redirect_uri` が通らなくなる）、**`DELETE` で消え、既存のアクセス トークンも通らなくなり、登録し直せる**（`RT-307.11`）、**`registration_access_token` 以外では叩けない**（`RT-307.12`。専用 scope の AT も `401`）、**`PUT` の誤りは `400` で登録は変わらない**（`RT-307.13`）。**クライアント認証の方法**（段階 3）: **`private_key_jwt` ＋ `jwks` で登録でき、その鍵で認証でき、秘密では通らない**（`RT-307.14`）、**`tls_client_auth` ＋ DN で登録でき、その証明書で認証できる**（`RT-307.15`。**既定は core だけ**。`-NetFxMtls` のときだけ netfx も）、**材料の無い登録・知らない方法・`jwks` に同じ種類 2 本・`jwks_uri`・`device_code` × `private_key_jwt` は `400`**（`RT-307.16`）、**`PUT` で方法を省くと秘密ベースに戻るが鍵は残る**（`RT-307.17`）。**`software_statement`**（段階 4）: **署名付きの主張で登録でき、主張した値が本文（plain JSON）に勝つ**（`RT-307.18`。**主張された折り返し先で実際に認可コードが取れ、本文に書いた方では取れない**）、**壊れた statement は `400` ＋ `invalid_software_statement`**（`RT-307.19`。JWT でない / 署名が合わない / `iss` 無し / `exp` 切れ / `aud` が別の AS）、**知らない発行者は `400` ＋ `unapproved_software_statement`**（`RT-307.20`）、**`PUT` でも効き、省くと本文が通る**（`RT-307.21`）。**署名鍵は配備の `SpRp_RsaPfxFilePath`** で、**サイトにはその対の `.cer` を発行者の鍵として `test.ps1` が渡す** — **渡っていない配備では Skip**（しるしは `MPAS_SOFTWARE_STATEMENT_ISS`）。**`client_credentials` 経路**（段階 5-b）: **利用者のパスワードを使わずに登録でき、所有者は認証したクライアントの所有者になる**（`RT-307.22`。**所有者の利用者名を変えても切れないことまで見る** — **`ClientName` は古い名前のまま残るので、`sub` では引けなくなる**）、**構成ファイルの `owner`（利用者名）から所有者が決まる**（`RT-307.23`）、**所有者の決まらないクライアントは `403` ＋ `access_denied`**（`RT-307.24`）。**`.23` / `.24` は net48 では Skip** — **net48 の設定は 1 本の JSON 文字列**で、**クライアントを 1 件だけ足せない**（しるしは `MPAS_CORE_DCR_CC_*`）。**発行者ごとの上限と鍵の入れ替え**（段階 6）: **発行者に許した範囲の外を主張すると `unapproved_software_statement`**（`RT-307.25`。**本文（plain JSON）に書いても同じ**／**`PUT` でも効く**）、**発行者の鍵を入れ替える間、新旧のどちらで署名した statement でも通る**（`RT-307.26`。**どちらでもない鍵は `invalid_software_statement`**）。**`test.ps1` が上限と 2 本目の証明書を渡す** — **渡っていない配備では Skip**（しるしは `MPAS_SOFTWARE_STATEMENT_ALLOWED_SCOPE` / `MPAS_SOFTWARE_STATEMENT_ROLLOVER`） |
| `Tests/Issues/AuthFailureLockoutTests.cs` | `RT-305` | **認証の失敗を数えて断る**（#305 の段階 2・段階 4）。**`user_code` の投入**（`RT-305.3`）と**クライアント認証**（`RT-305.4`）、**断りが送信元ごとに分かれること**（`RT-305.7`。**`X-Forwarded-For` で測るので core のみ・通しでは Skip**）、**`/token` の `grant_type=password`**（`RT-305.8`）。**使い捨ての利用者で測る**（共用のものを断ると、並行する他のテストが落ちる）。**数えない配備（0）では Skip** |
| `Tests/Issues/RateLimitTests.cs` | `RT-305` | **口ごとのレート制限**（#305 の段階 3）。**`client_id` ごと**（`RT-305.5`。使い捨ての利用者のクライアント登録で、窓の中で叩き切る）と**送信元ごと**（`RT-305.6`）。**`RT-305.6` は既定の通しでは Skip** — **通しの全ケースが同じ送信元**なので、`test.ps1` が 0（制限しない）を渡している（**単独で回して測る**。`14_TESTING.md`） |
| `Tests/Issues/ManageUserAttributeTests.cs` | `RT-277` | **管理画面での属性変更**（利用者名・パスワード・メアド）。**変えたら、その値で使えること**まで見る（**新しい値で入れて、古い値では入れない**／**元に戻せる**）。**メアドは確認メールを挟む**ので、**押しただけでは変わらない**ことを押さえる。**使い捨ての利用者を `/UsersAdmin` で作り、後片付けで消す**（テスト利用者は使わない） |
| `Tests/Issues/UserNameControlCharacterTests.cs` | `RT-657` | **制御文字を含む利用者名**（#657）。サインアップ・利用者名の変更・管理者の作成と編集で断り、**操作ログに偽の行が入らない**こと（`SiteLog.ForgedLineAsync`）。書き出しの口の符号化は単体テスト `OperationLogLineTests` |
| `Tests/Issues/AuthenticationFailureLogTests.cs`・`Tests/Issues/TwoFactorTests.cs` | `RT-654` | **認証と認可の失敗を、操作ログに残す**（#654。OWASP ASVS 5.0.0 16.3.1・16.3.2）。サインインの画面のパスワード・ROPC・2FA（コード・認証アプリ・回復コード）の失敗とロックアウト（`RT-654.1`〜`.6`。2FA は `TwoFactorTests`）と、ロールの無い利用者の管理画面の拒否（`RT-654.7`）の行を、この回だけの利用者名で引いて確かめる |
| `Tests/Issues/ManageWebAuthnTests.cs` | `RT-277` | **WebAuthn の資格情報の削除**（`/Manage/RemoveWebAuthnData`。#277 の段階 6）。**選んだものだけが、選んだ数だけ消える**こと。**種データの資格情報を使う**（上記）。**描画は `UI-1.1` で測る**（`class="form-control"` でチェックの印が消えていた件は、**ブラウザでなければ見えない**）。**net48 版は Skip**（口が無い） |
| `Tests/WebUI/WebAuthnProgressTests.cs` | `RT-548` | **WebAuthn の登録とサインインを、ブラウザの仮想の認証器で通し、キーに触れるまでの待ちと登録の成功が画面の中に出る**（#548。`RT-548.2`。以前は第三者の CDN の SweetAlert のダイアログ）。第三者のオリジンへ要求しないことと、画面のスクリプトの例外が無いことも見る。利用者は使い捨て。net10.0 版だけ |
| `Tests/WebUI/CrossSiteFederationReturnTests.cs` | `RT-449` | **上流が別のサイトでも、ID 連携の戻りでサインインできる**（#449。`RT-449.1`）。**E2E の上流は `localhost` の下流と同じサイトなので、別のサイトのケースは `127.0.0.1` で開いた下流（`test.ps1 -Launch` が起動する。#465）で回す。** 上流の本物の自動送信のページが戻りを送ること（`Origin` が上流）と、下流と上流のホストが違うことを前提として確かめる。対照として、`localhost` の下流（同じサイト）の戻りも回す（両版 × OIDC・SAML2）。**HttpClient は `SameSite` を見ないので、ブラウザでしか測れない。** ブラウザか上流のコンテナが無ければ Skip する |
| `Tests/WebUI/CrossSiteSaml2PostRequestTests.cs` | `RT-456` | **SP のサイトから HTTP-POST Binding で届いた `AuthnRequest` でも、サインイン済みならパスワードを求めずに応答する**（#456）。**自己テストで作った署名した要求を、別のサイトのページ（Playwright の経路で返す）から、サインイン済みのブラウザで送り、最初の POST に認証 Cookie が付かないこと・サインインの画面に送られないこと・要求への応答（`InResponseTo`・`Success`）を ACS へ送ることを確かめる**（`RT-456.1`。対照として同じサイトからも送る。ACS には進ませない）。net48 は `RT-455` と同じく、送る前に Cookie を `SameSite=Lax` の明示に置き換える。ブラウザが無ければ Skip する |
| `Tests/WebUI/CrossSiteEndSessionTests.cs` | `RT-455` | **RP のサイトから POST した `/end_session` でも、ログアウトして RP へ戻る**（#455。RP-Initiated Logout 1.0 §2）。**別のサイトのページ（Playwright の経路で返す）から POST し、最初の POST に認証 Cookie が付かないこと・同じサイトから送り直すこと・ログアウトしたことを確かめる**（`RT-455.1`。対照として同じサイトからも送る）。**net48 の認証 Cookie は `SameSite` の属性が無く、Chrome は作られてから 2 分だけ別のサイトからの POST にも付けるので、送る前に `SameSite=Lax` の明示に置き換える。** 送り直しのページの中身は HttpClient で見る（`RT-455.2`）。ブラウザが無ければ Skip する |
| `Tests/WebUI/CrossSiteHybridIdPTests.cs` | `RT-457` | **下流 IdP（Hybrid-IdP）の一巡が、別のサイトを挟んでも通る**（#457。`RT-457.1`）。**RP・SP のページ（別のサイト）から下流へ要求を送り**（OIDC は `/authorize`、SAML2 は自己テストで作った署名した要求の POST）、**下流のサインインの画面から ID 連携を始め、上流から戻す。別のサイトのケースは、`127.0.0.1` で開いた下流で回す**（`RT-449.1` と同じ手。#465）。RP の `redirect_uri` へ `code` と `state` が返ること、SP の ACS へ要求への応答（`InResponseTo`・`Success`）が届くことを見る（RP・SP の受け口は経路で止める）。別のサイト 8 件と、同じサイトの対照（両版で 1 件ずつ）。上流のコンテナが無ければ Skip する |
| `Tests/WebUI/CrossSiteSilentAuthTests.cs` | `RT-457` | **RP のページの iframe の中の `prompt=none` を観測する**（#457。`RT-457.3`。判定しない）。ブラウザでサインインし、トップレベルで一度認可して同意を記録してから、RP のページ（別のサイト・同じサイト）の iframe の中で `prompt=none`（`form_post`）を送り、iframe の中の要求に付いた Cookie と、RP へ返った応答（`code` か `error`）を残す |
| `Tests/WebUI/KeycloakInteropTests.cs` | `RT-470` | **他の実装（Keycloak）を、ID 連携の上流・下流に入れて一巡を回す**（#470。`container/E2E` の `keycloak`。14_TESTING.md「相互運用の相手の Keycloak」）。**MPAS（下流。両版）が Keycloak（上流）の OIDC・SAML2 の応答を受けてサインインする**こと（`RT-470.1`。別のサイトの `127.0.0.1` の下流からも）、**Keycloak（下流）が上流コンテナの応答を受けて RP へ返す**こと（`RT-470.2`。RP の `redirect_uri` を経路で止めて `code` を引き換え、`nonce` と、Keycloak が上流の主体から作った利用者名・メアドを見る）、**Keycloak が署名の鍵を入れ替えた後も、MPAS が新しい `kid` の id_token を受ける**こと（`RT-470.3`。管理の API で鍵を足し、終わったら消す）。Keycloak の登録は、テストの中で管理画面から足して消す。Keycloak が無ければ Skip する |
| `Tests/WebUI/SelfTestImplicitFragmentTests.cs` | `RT-558` | **自己テストの Implicit の画面は、URL のフラグメントに入れたタグを、要素にせず文字のまま出す**（#558。`RT-558.1`）。**以前は `innerHTML` に書いており、OP のオリジンでスクリプトが動いた。** フラグメントは送られずスクリプトも動かないので、HttpClient では測れない。**ブラウザで開き、`onerror` のハンドラが動かないこと・`#debug` に要素ができないことを見る** |
| `Tests/WebUI/RemoveWebAuthnRenderingTests.cs` | `UI-1` | **ブラウザでしか測れないもの**（#277 の段階 7）。WebAuthn の削除画面で、**チェックを入れたか外したかが見て分かる**こと（入れる前と後の見た目を比べる）。**ブラウザが無ければ Skip する**（下記）。**net48 版は対象外**（口が無い） |
| `Tests/Issues/DPoPBindingTests.cs` | `RT-311` | **`code` と `refresh_token` も DPoP の鍵に縛る**（#311 の段階 4）。**認可要求の `dpop_jkt` で `code` が縛られる**こと（`RT-311.10`。**別の鍵・証明なしは `invalid_grant`**。**断られた `code` はまだ使える**）、**秘密を持つクライアントの `refresh_token` は鍵に縛られない**こと（`RT-311.11`。RFC 9449 §5。**#367 で期待値を変えた**。以前は同じ鍵でしか使えなかった） |
| `Tests/Issues/DPoPChallengeTests.cs` | `RT-311` | **チャレンジのスキームが `DPoP` になる**（#311 の段階 4）。**`DPoP` スキームで来た要求には `WWW-Authenticate: DPoP` ＋ `algs`**、**`Bearer` で来た要求には従来どおり `Bearer`**（`RT-311.12`） |
| `Tests/Issues/DPoPNonceTests.cs` | `RT-311` | **DPoP の `nonce` を要求する**（#311 の段階 4）。**`/token` は `use_dpop_nonce` ＋ 400**（`RT-311.13`。**`DPoP-Nonce` で値を渡す**。**`code` は消費されていない**）、**保護されたリソースは 401 ＋ チャレンジ**（`RT-311.14`）。**`/token` と保護されたリソースの nonce は別物**。**`test.ps1 -DPoPNonce` のときだけ走る**（既定では除外） |
| `Tests/Issues/ImplicitDisabledTests.cs` | `RT-314` | **Implicit を閉じた配備では、Hybrid / OIDC の Implicit も閉じる**（#314）。**Discovery が `token` を含む response_type を広告しない**（`RT-314.1`）、**`token` を含む response_type を `unsupported_response_type` で断る**（`RT-314.2`）、**`code id_token` は通る**（`RT-314.3`）。**`id_token` 単独も断る**（`RT-314.4`。#294）。**`test.ps1 -NoImplicit` のときだけ走る**（既定では除外） |
| `Tests/Issues/LockedDownTests.cs` | `RT-431` | **テスト用の口を閉じた配備（`IsLockedDownTestEndpoints=true`）では、どの経路から来ても開かない**（#431）。**`TestHybridFlow` は決めた経路からも既定の経路（`{controller}/{action}`）からも 404**（`RT-431.1`。**以前は既定の経路から動作に届いた**）、**`TestResource` も同じ**（`RT-431.2`）、**Logout の受け口と受信箱・`api/Values`（net10.0）も 404**（`RT-431.3`）。**`test.ps1 -LockedDown` のときだけ走る**（既定では除外） |
| `Tests/Issues/AccessTokenReviewTests.cs` | `RT-294` | **`CmnAccessToken.*.cs` のレビューで見つけた不具合**（#294。`RT-294.87`〜`.92`）。**pairwise でも消された利用者の access_token は通らない**（`.87`。C-57。**使い捨ての利用者を作って消す**ので、管理画面のテストと同じコレクション）、**`auth_time` は JSON の数値**（`.88`）、**Implicit でも `claims` が access_token に載る**（`.89`。PAR で渡す）、**`/par` は JSON のオブジェクトでない `claims` を断る**（`.90`）、**`claims` の `id_token` がオブジェクトでなくても 500 にしない**（`.91`）、**`/ros` も `claims` がオブジェクトでなければ預からない**（`.92`） |
| `Tests/Issues/HomeReviewTests.cs` | `RT-294` | **`HomeController.*.cs`（自己テスト）のレビューで見つけた不具合**（#294。`RT-294.81`〜`.86`）。**自己テストの POST は AntiForgery トークンを確かめる**（`.81`）、**Device AuthZ のポーリングの間隔を画面から短くできない**（`.82`。C-56）、**自己テストの ROPC はテスト利用者で取る**（`.83`。C-56）、**SPA 向けの PKCE で `response_mode` が 2 つ載らない**（`.84`）、**画面から来る値を URL 符号化する**（`.85`）、**ポーリングは待ち時間の上限を越えて待たない**（`.86`。C-56。**約 60 秒かかる**。**クライアント証明書を要求させている対象（通しの net10.0）では Skip**）。**`IsLockedDownTestEndpoints` で閉じたこと（C-56）は通しでは測れない** |
| `Tests/Issues/HelperReviewTests.cs` | `RT-294` | **`Util/Sts/Helper.*.cs` のレビューで見つけた不具合**（#294。`RT-294.93`〜`.94`）。**クライアント名と大文字小文字だけ違う利用者（`testclient`）は、自己テストの「ログイン・ユーザの Client」で自分の登録を使う**（`.93`。以前は構成ファイルの `TestClient` で動いた）、**名前が完全に同じ利用者（`WebForms_Sample`）も同じ**（`.94`。利用者名で引く口を分けた。**使い捨ての利用者を作って消す**ので、管理画面のテストと同じコレクション） |
| `Tests/Issues/CmnEndpointsReviewTests.cs` | `RT-294`・`RT-542` | **`CmnEndpoints.*.cs` のレビュー（3 回）で見つけた不具合**（#294。`RT-294.41`〜`.59`）。**Device の refresh_token**・**照会の `cnf.jkt`**（照会の `token_type` を DPoP で縛ったトークンでは `DPoP` にすることは `RT-542.1`。#542）・**CIBA を private_key_jwt で**・**壊れた入力で 500 にしない**（JWT Bearer・scope の省略・CIBA の `request`）・**他のクライアントの refresh_token を消費しない**・**Discovery の一覧**（`.41`〜`.49`）、**client_credentials の `sub`**・**PKCE と private_key_jwt の併用**・**PKCE だけの引き換えを登録で絞る**・**`client_assertion` の `aud` に issuer**・**Hybrid の grant_types**・**poll の CIBA**・**PAR の Request Object の `client_id`**（`.50`〜`.57`）、**合わない `code_verifier` は `invalid_grant`**・**`/ros` の Request Object の `client_id`**（`.58` / `.59`）。**種データの `TestClient4_4` / `TestClient_30`〜`_34` を使う** |
| `Tests/Issues/CibaBindingMessageTests.cs` | `RT-523`・`RT-543` | **制御文字を含む `binding_message` の CIBA の要求（`/ciba_authz`）は、ストアによらず `invalid_binding_message`（400）で断る**（#523）。**fapi_ciba の登録の要求は、`binding_message` が無い・空白だけなら `invalid_request`（400）で断る**（#543。FAPI-CIBA ID1 §5.2.2） |
| `Tests/Issues/AuthenticationDeviceLongValueTests.cs`（単体テストは `UnitTests/Data/DeviceTokenLengthTests.cs`） | `RT-522` | **認証デバイスの受け口（`/SetDeviceToken`・`/ciba_result`）に長い値を送っても、ストアによらず 500 にしない**（#522）。`device_token` は列の幅（2000 文字）を超えたら 400、`auth_req_id` は列の幅（800 文字）を超えたら無い要求として 400 |
| `Tests/Issues/DeviceAuthZLongScopeTests.cs`（単体テストは `UnitTests/Sts/DeviceAuthZTempDataTests.cs`） | `RT-521` | **長い scope のデバイス認可の要求（`/device_authz`）でも、500 にしない**（#521）。**保管するのは発行する scope だけ**で、承認すれば発行できる scope のトークンが出る |
| `Tests/Issues/ConsentLongScopeTests.cs` | `RT-524` | **長い scope の認可要求に同意しても、500 にしない**（#524）。**同意の判定と記録は、発行する scope だけで行う**ので、知らない scope は記録に入らず、足しても同意を取り直さない |
| `Tests/Issues/ClientRegistrationTests.cs`（単体テストは `UnitTests/Sts/IdTokenAudienceTests.cs`） | `RT-526` | **`software_statement` の `aud` が文字列でなければ、500 にせず `invalid_software_statement` で断る**（#526。RFC 7519 §4.1.3）。**配列の中の文字列でない要素は飛ばす**。ID 連携の上流の ID トークンの `aud` も同じ部品で照合する（E2E では測れないので、単体テスト） |
| `Tests/Issues/SignInMissingIdentifierTests.cs` | `RT-525` | **利用者名・メアドの無いサインインの送信は、500 にせず、サインインの画面でエラーにする**（#525）。**欄の無い送信・空・空白だけ**の `Email` を、正しいパスワードで送る |
| `Tests/Issues/ParConcurrentRequestUriTests.cs` | `RT-520` | **PAR に預けた同じ `request_uri` の認可要求を同時に送っても、認可コード・トークンは 1 回しか出ない**（#520。RFC 9126 §4・§7.3。Code・Hybrid・Implicit）。**ほかは `invalid_request_uri` のエラー画面**。3 方言の DB でも回す |
| `Tests/Issues/UnreadableInputTests.cs`・`UnreadableInputScreenTests.cs`・`UnreadableInputJwtTests.cs`・`UnreadableInputFormTests.cs`（ほかに `ClientRegistrationTests`・`TwoFactorTests`・`WebAuthnTests` の中） | `RT-488` | **読めない入力**（#488）。**口 × 値の種類の表（`ANALYSIS-IdP.testcase.md` 2.4 節）を測る**：型の違う値・形の崩れ・NUL と制御文字・列の幅ちょうどと 1 つ超える長さ・70000 文字・同じ引数の 2 回。**500 にならない・断るならエラー応答の形（画面は例外のエラー画面へのリダイレクトにならない）**だけを見る（`Infrastructure/UnreadableInput`）。**受けてよいかは見ない。** 500 になったものは起票してテストから外した（#521〜#526）。`RT-551.1` は、`client_assertion` の `iss` がオブジェクト・配列のとき、`/token`・`/par`・`/revoke`・`/introspect` が `invalid_client` で断ること（#551） |
| `Tests/Issues/StateTransitionTests.cs`・`StateTransitionBackChannelTests.cs`・`StateTransitionLifetimeTests.cs` | `RT-483` | **状態遷移・並行**（#483）。**「状態 × 出来事」の表（`ANALYSIS-IdP.testcase.md` 2.3 節）の空きを測る**：同時に 2 回（`client_assertion`・DPoP の `jti`）、使った後・拒否した後のポーリング、別のクライアントの `refresh_token`、ログアウトの後の `prompt=none`、Back-Channel の一部の RP の失敗、`device_code`・`auth_req_id` の期限切れ（`-ShortLifetimes` の回だけ） |
| `Tests/Issues/EncryptionKeyLengthTests.cs` | `RT-482` | **id_token を暗号化する RSA の鍵は 2048 ビット以上**（#482。RFC 7518 §4.2・§4.3）。**暗号化の鍵が 1024 ビットの fapi2 の登録は、引き換えで `unauthorized_client` になる**（`RT-482.1`。登録は管理画面で作り、認証は EC の鍵） |
| `Tests/Issues/DPoPKeyLengthTests.cs` | `RT-490` | **DPoP の証明の RSA の鍵は 2048 ビット以上**（#490。RFC 7518 §3.3・FAPI 2.0 Security Profile §5.4.1）。**1024 ビットの RSA の鍵の証明は `/token` が `invalid_dpop_proof` で断り（説明で理由が鍵の長さであることまで）、`refresh_token` を消費せず、2048 ビットの鍵なら `cnf.jkt` に縛れる**こと（`RT-490.1`）。**判定は Open棟梁 の `DPoPProof.Verify`**（OpenTouryo#749。PAR も同じ判定を通るが、測るのは `/token` だけ）。鍵はテストの中で作る |
| `Tests/Issues/DPoPParTests.cs` | `RT-365` | **PAR の `DPoP` ヘッダの鍵に、認可コードを縛る**（#365。RFC 9449 §10.1）。**ヘッダを付けて預けた `code` は、その鍵の証明でしか引き換えられない**こと（`RT-365.1`。**別の鍵・証明なしは `invalid_grant`**。**ヘッダの無い PAR は従来どおり**）、**`dpop_jkt` とヘッダの鍵が違えば PAR で `invalid_request`**（`RT-365.2`）、**通らない証明は `invalid_dpop_proof`**で、**ほかの理由で断った PAR では証明を使い済みにしない**こと（`RT-365.3`） |
| `Tests/Issues/DPoPReplayTests.cs` | `RT-311` | **DPoP の証明の使い回しを断る**（#311 の段階 3）。**一度使った証明は二度と通らない**こと（`RT-311.8`。**`/userinfo` と `/token` の両方**。**新しい `jti` なら通る**。**検証に通らなかった証明の `jti` は焼かれない**）、**台帳は鍵ごとである**こと（`RT-311.9`。**別の鍵が同じ `jti` を使っても、互いを塞がない**） |
| `Tests/Issues/DPoPResourceTests.cs` | `RT-311` | **DPoP を保護されたリソースで照合する**（#311 の段階 2）。**縛ったトークンは `Authorization: DPoP …` ＋ 証明（`ath` 付き）なら `/userinfo` で使える**こと（`RT-311.5`）、**出し方を変えると断られる**こと（`RT-311.6`。**6 通り** — `Bearer` で出す／`Bearer` ＋ 正しい証明／証明なし／`ath` が違う／別の鍵／`htu` が別の口。**最後に正しい出し方で通ることまで見る**）、**縛っていないトークンは従来どおり `Bearer` で通る**こと（`RT-311.7`） |
| `Tests/Issues/DPoPTests.cs` | `RT-311` | **DPoP（RFC 9449）で鍵の持ち主に縛る**（#311 の段階 1）。**Discovery が `dpop_signing_alg_values_supported` を広告する**こと（`RT-311.1`。**`none` は無い**）、**`/token` に証明を添えると `token_type` が `DPoP` になり `cnf.jkt` が鍵の指紋と一致する**こと（`RT-311.2`）、**証明が無ければ `bearer` のまま**で、**`refresh_token` の経路でも縛れる**こと（`RT-311.3`）、**壊した証明は `invalid_dpop_proof` で断り、`refresh_token` を消費しない**こと（`RT-311.4`。**6 通り**）。**証明はテスト側で組む**（`JwsSigner.SignDPoP`。既定は ES256） |
| `Tests/Issues/FrontChannelLogoutTests.cs` | `RT-310` | **ブラウザ経由でログアウトを伝える**（#310 の段階 3）。**Discovery が `frontchannel_logout_supported` を広告する**こと（`RT-310.7`。**`check_session_iframe` は出さない**）、**`/end_session` が `iframe` の画面を返し、URL に `iss` と `sid` が付く**こと（`RT-310.8`。**その URL を叩くと RP に届く**。**登録が無い RP の `iframe` は無い**。**画面の後は登録された戻り先へ進む**）、**`/Account/Logout` でも画面が出る**こと（`RT-310.9`。**登録が在る RP が 1 つも無ければ、画面は出ない**）。**E2E は `iframe` を開けない**ので、**画面から URL を取り出して自分で叩く**（受信箱は `/Account/FrontChannelLogoutBox`。**`IsLockedDownTestEndpoints` で閉じる**）。**ブラウザが実際に `iframe` を開き、戻り先へ進むことは `RT-457.2`（ブラウザ）が測る**（#457。受信箱を使うので、このクラスで直列に回す。認可コードは `form_post` で受け、RP への POST を経路で止めて拾う） |
| `Tests/Issues/BackChannelLogoutTests.cs` | `RT-310` | **ログアウトを RP へ伝える**（#310 の段階 2）。**Discovery が `backchannel_logout_supported` を広告する**こと（`RT-310.4`。**`frontchannel_logout_supported` はまだ出さない**）、**`/end_session` で `backchannel_logout_uri` を登録した RP に `logout_token` が届く**こと（`RT-310.5`。**`aud` / `sid` / `events` / `nonce` 無し / `typ` まで見る**。**登録が無い RP には届かない**）、**同意画面を出しただけ・拒否された RP には伝えない**こと（`RT-310.6`）。**受け口はサイト自身**（`/Account/BackChannelLogoutClient`。**`IsLockedDownTestEndpoints` で閉じる**ので、閉じていれば Skip）。**通知は背景で送られる**ので**届くまで待つ** |
| `Tests/Issues/IdFederationReAuthenticationTests.cs` | `RT-563` | **ID 連携で、RP が求めた再認証（`prompt=login`・`max_age`）を上流へ伝え（OIDC の `prompt=login`・SAML2 の `ForceAuthn`）、`auth_time` を上流の認証時刻にする**（#563。OIDC Core 1.0 §2・OWASP ASVS 5.0.0 6.8.4）。**上流は Keycloak**で、**Keycloak のセッションの Cookie を同じ IdPClient に持つ**ので、下流でサインアウトしても上流のセッションは残る（上流で認証し直したかを、Keycloak のサインインの画面が出たかで見る）。**`RT-563.2`・`.3` は OIDC だけ**（Keycloak の SAML2 の `AuthnInstant` は応答を作った時刻。読み方は単体テスト `IdFederationAuthTimeTests`） |
| `Tests/Issues/IdFederationTwoFactorTests.cs` | `RT-562` | **ID 連携（OIDC・SAML2）でも、2FA を有効にした利用者は MPAS の 2FA を通り、メアドで自動に結び付かない**（#562。OWASP ASVS 5.0.0 6.3.4）。**上流は Keycloak**で、**テストごとに、管理の API で Keycloak の利用者と、同じメアドの使い捨ての利用者（下流）を作って消す**（`KeycloakIdP.CreateUserAsync`・`FederateAsync`）。**net48 版が ID 連携のサインインで 2FA の印（ブラウザ記憶）を出さないこと**も測る（`RT-562.3`）。**外部ログイン（Google など）は回せない** |
| `Tests/Issues/LegacyPasswordTests.cs`・`UnitTests/Password/PasswordHashTests.cs` | `RT-575` | **パスワードは PBKDF2（`GetPasswordHashV3`。OpenTouryo#830）でハッシュにし、古い形（`$2$`）は照合に通ったら置き換える**（ASVS 5.0.0 11.4.2。#575）。**E2E は、サイトがサインインの度にハッシュを `$2$` に戻す専用の利用者（`legacy_tanaka`。`TestLegacyPassword`）で、画面（`RT-575.1`）と ROPC（`RT-575.2`）を測る。** 置き換わったことは単体テストで測る（net10.0 だけ） |
| `Tests/Issues/PasswordDenyListTests.cs`・`UnitTests/Password/PasswordDenyListTests.cs` | `RT-567` | **よく使われるパスワード（同梱の NCSC の上位 10 万件）と文脈に固有の語（利用者名・メアド・設定 `PasswordContextWords`）を、登録・変更・リセットで、理由つきで断る**（OWASP ASVS 5.0.0 6.2.4・6.2.11。`RT-567.1`〜`.3`）。**雛形の既定では文字の組み合わせを課さず、小文字だけのパスフレーズで登録できる**（6.2.5。`RT-567.4`）。**利用者は使い捨て**（14_TESTING.md） |
| `UnitTests/Data/RecoveryCodeHashTests.cs`（単体テストだけ。E2E は既存の `RT-294.9`・`RT-316.3` が、ハッシュにした回復コードの経路を通る） | （#564） | **2FA の回復コードは、PBKDF2 のハッシュ（`SecretHasher`。OpenTouryo#830）にして保管し、ハッシュで照合する**（ASVS 5.0.0 6.5.2。#564）。保管の中身は外から見えないので、mem の保管で測る。平文で保管したコード（#564 の前の形）は使えない |
| `Tests/Issues/SignOutMethodTests.cs` | `RT-568` | **サインアウト（`/Account/Logout`）は、偽造防止のトークン付きの POST だけで受ける**（OWASP ASVS 5.0.0 3.5.3。#568）。**GET は確認の画面を出し、トークンの無い POST でもサインアウトしない。** E2E でサインアウトするときは `IdPClient.SignOutAsync` |
| `Tests/Issues/AuthFactorChangeTests.cs` | `RT-568` | **2FA の有効化とパスキーの削除は今のパスワードを確かめ、パスキーの削除はほかのセッションを終える**（OWASP ASVS 5.0.0 7.5.1・7.4.3。#568）。**`RT-568.3` は種データの WebAuthn の利用者で回し、`WebAuthnUserCollection` に入れる** |
| `Tests/Issues/AdminEndSessionsTests.cs`・`Tests/Issues/SessionAbsoluteLifetimeTests.cs`・`UnitTests/IdP/SessionLifetimeTests.cs` | `RT-568` | **管理者が利用者のすべてのセッションを終える**（OWASP ASVS 5.0.0 7.4.5）。**サインインのセッションは、使い続けても、管理画面でサインインし直しても、絶対の上限で終わる**（7.3.2。`RT-568.5` は `-ShortLifetimes` の回だけ。#568） |
| `Tests/Issues/TwoFactorTests.cs`・`UnitTests/IdP/TwoFactorCodeLedgerTests.cs`・`UnitTests/IdP/NarrowAuthenticatorTokenProviderTests.cs` | `RT-585` | **認証アプリのコードは、今の刻みの前後 1 刻みだけで受ける（`RT-585.1`）。使った 2FA のコードの記録の鍵と、TOTP の計算**（#585。OWASP ASVS 5.0.0 6.5.1・6.5.5。使ったコードを断ることは `RT-569.6`・`.7`） |
| `Tests/Issues/SignInRateLimitTests.cs`・`Tests/WebUI/PasskeyDuringLockoutTests.cs`・`Tests/Issues/TwoFactorRequirementTests.cs`・`Tests/WebUI/PasskeyTwoFactorRequirementTests.cs`・`UnitTests/IdP/TwoFactorRequirementTests.cs`（`RT-569.6` は `AccountFlowTests.cs`、`.7` は `TwoFactorTests.cs`） | `RT-569` | **サインインの画面の送信元ごとの上限（`RT-569.1`）、ロックアウトの間もパスキーで入れること（`.2`）、ROPC は 2FA の利用者を断ること（`.3`）、2FA を求める設定 `RequireTwoFactorFor`（`.4`・`.5`）、OTP の再利用を断ること（`.6`・`.7`。#585 で観測から検証に上げた）**（#569。OWASP ASVS 5.0.0 6.3.1・6.3.3・6.3.4・6.5.1）。**`RT-569.1` は `RateLimitSignInPerIpPermits`、`.4`・`.5` は `RequireTwoFactorFor=all` を入れて単独で回す**（下記。通しでは Skip） |
| `Tests/Issues/SignOutEndsSessionTests.cs` | `RT-559` | **サインアウト（`/Account/Logout`・`/end_session`）は、サーバの側でもその端末のセッションを終える**（#559・#579。OWASP ASVS 5.0.0 7.4.1）。**サインアウトの前に写した認証 Cookie は断られ、同じ利用者の別にサインインしたセッションは、SecurityStamp の確かめの間隔を過ぎてもサインインしたまま**（`RT-559.1`・`.2`。#559 から #579 までは、ほかのセッションも終えていた）。**以前は Cookie を消すだけで、写した Cookie が通ったまま**だった。**使い捨ての利用者（`Infrastructure/ThrowawayUser.cs`）で回す** |
| `Tests/Issues/UserSessionsTests.cs`・`UnitTests/IdP/UserSessionProviderTests.cs` | `RT-579` | **サインインしているセッションを、利用者（`/Manage/Sessions`）と管理者（`/UsersAdmin/Details`）が一覧し、個々に終える**（#579。OWASP ASVS 5.0.0 7.5.2・7.4.5）。**一覧から、ほかの端末のセッションを 1 つ終える**（`RT-579.1`）、**ほかのすべてを終えても、いまのセッションは残る**（`.2`）、**管理者が 1 つを終える**（`.3`）、**ほかの利用者の手がかりでは終えられない**（`.4`）、**誤ったパスワードでは終えない**（`.5`）、**サインアウトせずにサインインし直すと、前の記録は消える**（`.7`）。STS 専用モードは `StsOnlySignInTests` の `RT-579.6`。単体テストは、同時に持てる数の設定の読み方・超えたときに終える記録の選び方と、画面に出す手がかり。**同時に持てる数の上限で古いセッションを終えることは、通しの既定（上限なし）では測れない** |
| `Tests/Issues/SessionIdTests.cs` | `RT-310` | **`sid`（OP のセッションの識別子）を `id_token` に出す**（#310 の段階 1）。**同じセッション・同じ RP なら 2 回目も同じ値で、`refresh_token` で取り直しても同じ**こと（`RT-310.1`。**台帳から引けている**）、**RP ごとに別の値**であること（`RT-310.2`。**`pairwise` の `sub` を分けた意味を消さない**）、**サインアウトして入り直すと変わる**こと（`RT-310.3`）。**値そのものは見ない**（guid。**同じか違うかだけ**） |
| `Tests/Issues/JwksUriTests.cs` | `RT-309` | **クライアントの鍵を `jwks_uri` から引く**（#309 の段階 1）。**動的登録で `jwks_uri` を登録でき、その URL の鍵で `private_key_jwt` が通る**こと（`RT-309.1`。**`jwks` との併記と、読めない URL は `400`**）、**画面から登録した `jwks_uri` は 1 回目に断られ、背景で補充された後は通る**こと（`RT-309.2`。**要求の経路では取りに行かない**）、**同じ URL の中身を入れ替えると `PUT` で読み直す**こと（`RT-309.3`）、**`software_statement` の中だけで主張された `jwks_uri`** でも登録でき**1 回目から通る**こと（`RT-309.4`。**段階 2**）、**登録を直さずに鍵を入れ替えても、新しい鍵（ヘッダに知らない `kid`）が 1 回目から通る**こと（`RT-363.1`。OIDC Core 1.0 §10.1.1 の準用。#363）。**相手の `jwks_uri` は静的配信のコンテナ**（`container/E2E/` の `jwks`。**44305**）**で用意する** — **上がっていなければ Skip** |
| `Tests/Issues/SectorIdentifierTests.cs` | `RT-364` | **動的登録の `sector_identifier_uri`**（#364）。**中身（JSON の配列）に `redirect_uris` がすべて在れば登録でき**（`RT-364.1`）、**無ければ・読めなければ `400` ＋ `invalid_client_metadata`**（`RT-364.2`・`.3`。OIDC Registration 1.0 §5）。**同じ `sector_identifier_uri` の pairwise のクライアント同士は同じ `sub` になり（public のクライアントとは混ざらない）、管理画面で保存しても残る**（`RT-364.4`。OIDC Core 1.0 §8.1）。**相手の `sector_identifier_uri` は `jwks_uri` と同じ静的配信のコンテナ**（44305）**で用意する** — **上がっていなければ Skip** |
| `Tests/Issues/SoftwareStatementAdminTests.cs`（単体テストは `UnitTests/IdP/IdFederationKeyTests.cs`） | `RT-308`・`RT-573.2` | **発行者（ベンダ）の台帳を DB ＋ 画面で持つ**（#308）。**画面から足して・直して・消せる**こと（`RT-308.1`）、**DB に PEM を貼った発行者の `software_statement` で登録が通り、消すとその場で通らなくなる**こと（`RT-308.2`。**`CerFilePath` は空 ＝ 本文だけで検証**）、**設定ファイルに在る鍵は画面から足せない**こと（`RT-308.3`。**同じ鍵なら設定が勝つ**）。**鍵は対象ごとに分ける**（DB ストアでは 1 つの DB を共有するため）。**署名は `RsaPfxFilePath`、貼る証明書は `RsaCerFilePath`**（空なら `SpRp_RsaCerFilePath`。#339）（**対になっている方**）。**`RT-573.2`**（#573・#554）は、テストの中で作った 1024 ビットの RSA の鍵の証明書の本文で発行者を足すと、その鍵の statement では登録できない（400 `unapproved_software_statement`）こと、2048 ビットなら登録できることを見る（OpenTouryo#816 で部品が短い鍵を断る）。**ID 連携の上流の鍵**（`IdFederationJwks.KeyFromJwk`・`KeyFromCertificate`）は、E2E の上流が短い鍵で署名できないので、単体テストで測る |
| `Tests/Issues/ManageSaml2OAuth2DataTests.cs` | `RT-277` | **管理画面のクライアント登録**（`/Manage/AddSaml2OAuth2Data`。#277 の段階 1・3）。**3 回押さないと登録できない**こと（`client_id` → `client_secret` → 登録。**1 回目で「登録」を押しても黙って何も起きない**）、**折り返し先の候補が `datalist` に出る**こと、**新規登録の `redirect_uri_code` の既定が `test_self_code`** であること。**サインイン中の利用者自身の登録を使い、測り終えたら消す**。**`RT-297.1` は、クライアント登録の `client_secret` が暗号化しても往復すること**（#297。**発行 → 登録 → 読み直し**）。**`RT-277.9` 〜 `.11` は、管理画面の一覧**（#307 の段階 5-a-2）— **2 件登録して一覧に並ぶこと・`client_id` の昇順であること・2 件目だけを編集できること**（`RT-277.9`）、**自分の物でない `client_id` では編集も削除もできないこと**（`RT-277.10`。**種データのクライアント ＝ 所有者の無い行で測る**）、**一覧から 1 件だけ消せること**（`RT-277.11`） |
| `Tests/Issues/UnconfirmedAccountLinkTests.cs`（単体テストは `UnitTests/IdP/AccountLinkConfirmedEmailTests.cs`） | `RT-642.1`・`.2` | **メアドが未確認の利用者（サインアップした利用者）には、ID 連携（OIDC・SAML2）で結び付けず（`RT-642.1`）、ROPC でもトークンを出さない（`RT-642.2`）**（#642）。利用者は上流と両版のサイトでテストのたびに作って消す |
| `Tests/Issues/IdFederationOnlyDomainTests.cs`・`Tests/WebUI/PasskeyIdFederationOnlyTests.cs`（単体テストは `UnitTests/IdP/IdFederationEmailDomainsTests.cs`） | `RT-639.1`〜`.3`・`.6` | **ID 連携だけでサインインさせるドメイン（テスト専用の `e2e639.example`。`test.ps1` の `IdFederationEmailDomains`）の利用者は、パスワード・ROPC（`RT-639.1`）・パスキー（`RT-639.3`。net10.0 版のブラウザ）で入れず、ドメインを書いた上流からの ID 連携（OIDC・SAML2）では入れる（`RT-639.2`）。利用者の管理画面で、メアドをそのドメインの外へも中へも変えられない（`RT-639.6`）**（#639）。利用者は管理画面で作って消す（`ThrowawayUser` のドメインを指定する版） |
| `Tests/Issues/UsersImportTests.cs`（単体テストは `UnitTests/IdP/UserImportTests.cs`） | `RT-640.1`〜`.4` | **管理画面の一括取り込み（`/UsersAdmin/Import`）は、通った行だけを（パスワード無しで）作り、管理のロール・読めない行・一覧の中の重なりは作らず、既に在る利用者は変えない（`RT-640.1`）。SystemAdmin でなければ使えない（`RT-640.2`）。上限を超えたら何も作らない（`RT-640.3`）。取り込んだ利用者に、上流からの ID 連携で結び付く（`RT-640.4`）**（#640） |
| `Tests/Issues/IdFederationManagedAccountTests.cs`（単体テストは `UnitTests/IdP/IdFederationEmailDomainsTests.cs`） | `RT-641.1`〜`.3` | **上流の登録の `email_domains` に入るドメインの利用者は、下流でアカウントを作る・変える操作（サインアップ・パスワードの失念とリセット・パスワードの設定と変更・利用者名の変更・パスキーの登録・外部ログインの追加・アカウントの削除）を断られる**（#641。同意・セッション・2FA の電話の画面は使える）。両版（テスト専用のドメイン `e2e639.example`） |
| `Tests/Issues/LdapUpstreamTests.cs`（単体テストは `UnitTests/Data/ExternalUserDirectoryTests.cs`） | `RT-641.4`〜`.6` | **STS 専用モードの上流コンテナ（`stsldap`）が、LDAP（`ldap`）の利用者を LDAP のサンプルで引く**（#641）。利用者名でもメアドでも同じ `sub` で入れ（`.4`）、ROPC でもトークンが出（`.5`）、誤ったパスワード・居ない利用者・フィルタの挿し込み・2 人・3 人が持つメアドと uid・空のパスワードでは入れない（`.6`）。LDAP の利用者のパスワードは `ldap` のコンテナの環境変数から読む |
| `Tests/Issues/CaseInsensitiveUserLookupTests.cs`（単体テストは `UnitTests/Data/NormalizeKeyTests.cs`） | `RT-645.1`・`.2` | **利用者名とメアドは、大文字小文字を区別せずに引く**（#645）。大文字小文字の違う利用者名・メアドでサインインでき（`.1`）、大文字小文字だけ違う利用者名・メアドではサインアップできない（`.2`）。**`mem`・SQL Server では直す前も通る。Oracle のストアの net48 版で測る** |
| `Tests/Issues/SubjectSectorReservedTests.cs`（単体テストは `UnitTests/Sts/SecretProtectorTests.cs`・`PairwiseSubjectTests.cs`） | `RT-646.1` | **管理画面で、`saml:`（SAML2 の persistent の NameID の Sector の接頭辞）で始まる `client_id` の登録は作られない**（#646。pairwise の `sub` と persistent の NameID は、HMAC で作って表に記録し、表でだけ引く。利用者ストアの秘密は AES-256-GCM の `enc:v2:`） |
| `Tests/Issues/UnguessableValueShapeTests.cs` | `RT-647.1`・`.2` | **推測できないはずの値を、暗号論的な乱数の 160 ビット（`RandomToken`）で作る**（#647。OWASP ASVS 5.0.0 11.5.1）。OP のセッションの値と認可コード（`.1`）、ID 連携で上流へ送る `nonce`（`.2`。上流が止まっていれば Skip）が、小文字の base32 の 32 文字。両版 |
| `Tests/Issues/AuthorizationCoverageTests.cs` | `RT-648.1`〜`.5` | **画面と登録の認可を測る**（#648。OWASP ASVS 5.0.0 8.2.1・8.2.3・11.3.1）。発行者の管理画面は `SystemAdmin` だけが開けて作れ（`.1`）、クライアントの登録の画面は `User` のロールだけでは開けず登録も削除もできず（`.2`）、動的登録に `client_mode` を足しても `normal` のまま（`.3`）、登録の画面の POST に欄の無い項目（所有者・管理のトークンのハッシュ・EC の鍵）を足しても受けず（`.4`）、JWE の鍵の暗号化に `RSA1_5` を広告しない（`.5`）。両版 |
| `Tests/Issues/IdFederationUpstreamKeyTests.cs` | `RT-358` | **OIDC の ID 連携で、上流の鍵が決まらなければサインインさせない**（#358。管理画面で鍵を決められない上流の行を足して流す。`RT-358.1`） |
| `Tests/Issues/IdFederationHttpsTests.cs` | `RT-577` | **ID 連携の上流の Token の口がループバックでない http なら、Open棟梁 の部品が送らずに断り、下流は 500 にせずエラーの画面を出す**（#577。OpenTouryo#806） |
| `Tests/Issues/JwsCritHeaderTests.cs` | `RT-577` | **ヘッダの `crit` に理解しない拡張を挙げた JWS（`client_assertion`）は、署名が合っていても断る**（RFC 7515 §4.1.11。判定は Open棟梁 の部品。OpenTouryo#813・#577） |
| `Tests/Issues/IdFederationAdminTests.cs` | `RT-292` | **上流 IdP の登録を、user store と管理画面で扱う**（`/IdFederationAdmin`。#292 の段階 2）。**足して・直して・消せること**／**足した上流がサインイン画面の導線に出ること**（**設定 → user store の順に読む**）／**`SystemAdmin` でなければ開かないこと**。**4 つのストアで測った**（`mem` / `sql` / `ora` / `npg`）。**`RT-297.2` は、上流の登録の `client_secret` が暗号化しても往復すること**（#297）。**`RT-292.4` は、上流ごとの署名鍵（`.pfx` のパスとパスワード）が往復すること**（#292 の段階 4-b。**パスワードは暗号化して保管する**） |
| `Tests/Issues/WebAuthnUserVerificationTests.cs` | `RT-561` | **WebAuthn のサインイン・登録の options の `userVerification` は、要求の値によらず required**（#561。OWASP ASVS 5.0.0 6.3.4）。**net10.0 版だけ**（net48 版は退役。RT-137.1）。**required の options で UV の無い assertion を断ることは、単体テスト `WebAuthnAssertionTests` で測る**（HttpClient では認証器を動かせない） |
| `Tests/Issues/AccessTokenClaimsTests.cs` | `RT-584` | **アクセス トークン（認可コード・更新・client_credentials・Implicit）に `client_id`・`scope` が入り（独自の `scopes` は入らない。id_token には入らない。`RT-584.1`）、照会の応答にも `scope`・`client_id` が返り、`scopes` は返らない（`.2`）**（#584・#589。RFC 9068 §2.2・§2.2.3・RFC 7662 §2.2） |
| `Tests/Issues/JwtAccessTokenProfileTests.cs` | `RT-588` | **JWT のアクセス トークンの形と、資源の側の確かめ**（RFC 9068 §2.1・§2.2・§4。#588）。`RT-588.1` は、4 つの経路のアクセス トークンのヘッダ（`none` でない alg・`typ` が `at+jwt`）と必須のクレーム（`iss`・`exp`・`aud`・`sub`・`iat`・`jti`）。`RT-588.2` は、この認可サーバの鍵で署名し直した `iss` の違うもの・期限の過ぎたもの・ほかの鍵で署名したものを `/userinfo` が 401 と `invalid_token` で断ること。両版 |
| `UnitTests/Data/ExternalUserDirectoryTests.cs`（単体テストだけ） | — | **STS 専用モードの外のストアの差し込み口**（#595）。**型の名前から実装を作り、読めない型なら止める。既定の実装の識別子は変わらず、設定のパスワードだけを通す。`Users` の列に入らない利用者は使わない** |
| `Tests/Issues/StsOnlySignInTests.cs` | `RT-594`・`RT-595`・`RT-582`・`RT-596`・`RT-579.6` | **STS 専用モードの配備で、管理者のメアドでも利用者名でもサインインできる**（#594。#151 の後、メアドでは 500・利用者名では失敗だった）。**サインインし直しても `sub` が変わらず、ロックアウトが効き、サインアウトで写した Cookie と refresh_token が断られる**（#595。以前は利用者の状態を保管しなかった）。**相手は `container/E2E` の `stsonly`（net10.0 版だけ）。`stsonly` を使うテストは、このクラスに置く**（`RT-595.2` が管理者をロックアウトさせるので、順に動かす）。**ホストの両版の下流が、`stsonly` と OIDC・SAML2 で連携でき、`stsonly` では登録・属性の編集・管理の画面が開かず、トークンと UserInfo の値は外のストアの値**（#582。`RT-582.1`・`.2` は両版の下流）。**GDPR の個人データの削除は、MPAS が持つ分を消し、外のストアの利用者は残る**（#596） |
| `Tests/Issues/IntrospectionShapeTests.cs` | `RT-473`・`RT-590` | **照会（`/introspect`）の応答の形**（RFC 7662 §2.2）。`RT-473.1` は、`exp`・`iat`・`nbf` が JSON の数値であること（#473）。`RT-590.1` は、access_token・refresh_token の照会の応答に、RFC 7662 に無い `nonce` を返さず、今まで返していた項目は残ること（#590）。両版 |
| `Tests/Issues/ClientTokenSubjectTests.cs` | `RT-544` | **利用者名をほかの利用者の `Users.Id` にした利用者のクライアントの client_credentials のトークンで、`/userinfo` からその利用者の値を受け取れない**（#544。RFC 9700 §4.15.1）。`RT-544.2` は、同じトークンで動的登録しても、その利用者の登録として増えないこと。`RT-544.3` は、JWT Bearer（RFC 7523 §2.1）のトークンでも同じく受け取れないこと（#586）。利用者の関わらないトークンの印（`urn:mpas:client_token`）を、資源の側が見る。両版 |
| `Tests/Issues/JwtBearerSubjectTests.cs` | `RT-553` | **JWT Bearer のグラントの `assertion` の `sub` が `client_id`（= `iss`）でなければ、`invalid_grant` で断る**（#553。RFC 8725 §3.8・RFC 7523 §3）。`RT-553.2` は、`sub` の無い `assertion` でトークンを出さないこと。両版 |
| `Tests/Issues/ClientRegistrationTests.cs`・`RequestObjectSigningAlgTests.cs` | `RT-552` | **1 つの RSA の鍵で受ける `client_assertion` の alg は 1 つだけ**（#552。RFC 8725 §3.1）。動的登録で、JWK に alg の無い鍵（RS256 だけ）・JWK の alg が PS256 の鍵（PS256 だけ）・`token_endpoint_auth_signing_alg` が PS256 の鍵（PS256 だけ）を作り、ほかの alg は `invalid_client`（`RT-552.1`）。JWT Bearer のグラントも同じ（`RT-552.2`）。`/ros` は JWK の alg と違う alg の Request Object を断る（`RT-552.3`）。FAPI でない登録の PS256 の Request Object・JWT Bearer のグラントは、JWK の alg が PS256 の鍵（`TestClient_55`・`jwks_uri`）で測る（`RT-370.1`・`RT-410.*`）。両版 |
| `Tests/Issues/SigningKeyPerAlgTests.cs`（単体テストは `UnitTests/Sts/SigningKeysTests.cs`） | `RT-571` | **この認可サーバの署名の鍵を、1 つの alg でだけ使う**（#571。RFC 8725 §3.1）。jwks_uri に、広告する alg ごとに `alg` を書いた JWK が 1 本ずつ載り、RSA の JWK の `kid` が互いに違い、RS256・RS512・PS256・PS384・PS512・ES384・ES512 の id_token の `kid` が `alg` の一致する JWK を指して検証でき、その alg の access_token を `/userinfo` が受ける（`RT-571.1`）。RS256 で出した access_token・id_token を、同じ RS256 の鍵で PS256 として署名し直し `kid` を RS256 の鍵のままにしたものは、`/userinfo` が 401、`id_token_hint` が `invalid_request` で断る（`RT-571.2`。`JwsFactory.MatchJwkAlg`）。`SigningAlgRegistrationTests` の `RT-129.3`・`RT-129.7` も、RS512・PS* の `kid` が RS256 と違うことを見る。両版 |
| `Tests/Issues/AuthenticateBeforeErrorRedirectTests.cs` | `RT-547` | **サインインしていない利用者の誤った認可要求は、`redirect_uri` へエラーを返す前にサインインの画面へ送り、サインインの後にエラーを返す**（#547。RFC 9700 §4.11.2）。`prompt=none` はすぐにエラーを返す |
| `Tests/Issues/HttpRedirectUriTests.cs` | `RT-478`・`RT-545`・`RT-546` | **ループバックの IP（`127.0.0.1`・`[::1]`）の http の `redirect_uri` は、ポートを問わずに受ける**（#545。RFC 8252 §7.3。`localhost` は完全一致のまま）。**http の `redirect_uri` に、認可応答を返さない**。fapi2 と、すべての登録の Implicit・認可コード・Hybrid は、ループバックでない http を断る（#478・#546。RFC 9700 §2.6）。fapi1 はループバックの http も断る。断るときは RP へ返さずにエラー画面にする |
| `Tests/Issues/ThirdPartyResourceTests.cs` | `RT-548` | **サインインの画面（両版）と WebAuthn の登録の画面（net10.0 版）に、ほかのオリジンを指す `script`・`link` が無い**（#548。`RT-548.1`。RFC 9700 §4.2.4） |
| `Tests/Issues/RandomValueShapeTests.cs`（単体テストは `UnitTests/Sts/RandomTokenTests.cs`） | `RT-541` | **`request_uri`・`refresh_token`・`device_code` を、160 ビットの暗号論的な乱数から作る**（#541。RFC 6749 §10.10・RFC 9126 §2.2）。PAR・`/ros` の `request_uri` の最後の `:` の後ろ、`device_code`、`refresh_token`（更新で出し直したものも）が、小文字の base32 の 32 文字である。**値そのものは報告に書かない** |
| `Tests/Issues/JwtBearerAssertionReuseTests.cs` | `RT-550` | **クライアント認証に使った `client_assertion` を、JWT Bearer のグラントの `assertion` として送ると `invalid_grant` で断る。逆の順でも、同じ `assertion` の 2 回目も断る**（#550。RFC 8725 §2.8）。`jti` の無い `assertion` は従来どおり受ける。`RT-550.2` は、`jti` が文字列でない・空の `assertion` を断ること。両版 |
| `Tests/Issues/WebAuthnUserEnumerationTests.cs` | `RT-570` | **WebAuthn のサインインの手順 1 は、居ない利用者名にも、資格情報を持たない利用者と同じ形の options を返す**（#570。OWASP ASVS 5.0.0 6.3.8）。比べる相手は使い捨ての利用者（`ThrowawayUser`）。**net10.0 版だけ** |
| `Tests/Issues/WebAuthnTests.cs` | `RT-137` | **WebAuthn**（`Fido2` 4.2.0）。登録・認証の**要求を組み立てる段**（`CredentialCreateOptions` / `AssertionOptions`）、**壊れた入力を封筒に入れて 200 で返すこと**、**challenge を使い回していないこと**。**net48 版には口が無いこと**も測る |

> **WebAuthn（`RT-137`）は、登録と認証そのものを測っていない。**
> **`navigator.credentials` を呼ぶのはブラウザ**なので、
> **attestation / assertion を作るには仮想認証器（CDP の WebAuthn ドメイン）が要る。**
> **この基盤は、ほぼ HttpClient だけ**なので、**そこは測らないと決めてある。**
> **描画は `Tests/WebUI`（`UI-n.n`）で測る**（#277 の段階 7）。
> 測っているのは**サーバ側が要求を組み立てる段と、壊れた入力の扱い**である。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Issues/CookiePolicyTests.cs` | `RT-279` | **Cookie ポリシー**（`CookiePolicyOptions`）。**`SameSite=None` を宣言した Cookie が、属性ごと消えたり格上げされたりしないこと**と `HttpOnly`。**net10.0 版だけ**（net48 版は `Web.config` の `<httpCookies>`） |
| `Tests/Issues/CookieAttributeTests.cs` | `RT-566` | **Cookie に `Secure`・`HttpOnly`・`__Host-` の接頭辞（`Path=/`・`Domain` なし）を付け、認証 Cookie を `SameSite=Lax` にする**（#566。OWASP ASVS 5.0.0 3.3.1〜3.3.4）。**両版のサインインと自己テストの開始で受けたすべての `Set-Cookie` を見る**（`IdPClient.SetCookiesSeen`。値は控えない）。**Open棟梁 の `SessionTimeOut` も、雛形の `FxCookieNamePrefix`（`__Host-`）で `__Host-SessionTimeOut` になることを測る**（OpenTouryo#831・#577。#566 では外していた）。**2FA の途中とプッシュの 2FA の試みの Cookie は `RT-566.2`（`AccountFlowTests.cs`）で測る**（[`14_TESTING.md`](../../14_TESTING.md) の `RT-566.1`・`RT-566.2`） |
| `Tests/Issues/SecurityHeaderTests.cs`（単体テストは `UnitTests/Sts/SecurityHeadersTests.cs`） | `RT-565` | **すべての応答（画面・API・静的ファイル・404）に、ブラウザ向けのセキュリティ ヘッダ（CSP の `object-src 'none'`・`base-uri 'none'`・`frame-ancestors 'self'`・`nosniff`・`Referrer-Policy`・`X-Frame-Options`）を付け、form_post の画面には枠のヘッダを付けない**（#565。OWASP ASVS 5.0.0 3.4）。**HSTS は localhost に付けないので、付ける値と判定は単体テストで測る**（[`14_TESTING.md`](../../14_TESTING.md) の `RT-565.*`） |
| `Tests/Issues/ScriptSourceTests.cs`・`Tests/WebUI/ScriptSourceBrowserTests.cs`（単体テストは `UnitTests/IdP/ViewScriptPolicyTests.cs`・`UnitTests/Sts/SecurityHeadersTests.cs`） | `RT-576` | **CSP の `script-src 'self'` を、すべての応答に付け（`RT-576.1`）、その下でブラウザが画面のスクリプト（サインイン・共通の初期化・メニュー・form_post の自動の送信・Implicit の自己テスト）を動かし、CSP の違反を出さない（`RT-576.2`）**（#576。OWASP ASVS 5.0.0 3.4.3）。**画面にインラインのスクリプト・`on*` 属性（HTML ヘルパの属性を含む）・`javascript:` の URL を足すと、単体テストが落ちる**（[`14_TESTING.md`](../../14_TESTING.md) の `RT-576.*`） |

> **`RT-279` は、E2E がこれまで測っていなかったところを測る。**
> **Cookie の属性を見ているテストは、まだこれだけである。**
> `app.UseCookiePolicy()` に**引数を渡す overload は DI の設定を読まない**ため、
> **一本化を損なうと `MinimumSameSitePolicy` の明示が失われ、`samesite` 属性ごと出なくなる**
> （実測。「`Lax` に格上げ」ではない）。**ブラウザを使わないと気付けない類の退行**なので固定している。

**`Tests/Container/` は、コンテナ配備を測る**（#284）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Container/ContainerTargets.cs` | （基盤） | コンテナをテスト対象にする。**`docker inspect` で実効の環境変数を読み、`publish/appsettings.json` に重ねる**（compose と同じ優先順位）。**建っていなければ Skip** |
| `Tests/Container/ContainerSmokeTests.cs` | `CN-1` | **疎通**。Discovery の `issuer` が構成と一致すること、**上流と下流で `issuer` が違うこと**（#281）、`jwkcerts` が鍵を返すこと（**マウントが効いている**）、`/Ping`、**上流と下流の署名鍵が違うこと**（`CN-1.5`。#293 の段階 1 の回帰。**2 つ目の上流が建っていれば、3 つとも違うことを見る**。#292 の段階 1） |
| `Tests/Container/ContainerSignInTests.cs` | `CN-2` | **種データの利用者でサインインできる**（`mem` なので、作り直すたびに作られる） |
| `Tests/Container/SelfTestLoopbackTests.cs` | `CN-3` | **自己テストの折り返し**（`OAuth2ContainerizatedAuthSvrEPRootURI`。#250）。**下流コンテナで測る** — 上流は `OAuth2ClientEndpointsRootURI` を与えていない |
| `Tests/Container/CookieIsolationTests.cs` | `CN-4` | **上流と下流の Cookie の名前が 1 つも衝突しないこと**（#255 / #279 / #282 の回帰）。**`CookieContainer` を見る**（`Set-Cookie` を拾うと認証 Cookie が漏れる） |
| `Tests/Container/HybridFlowTests.cs` | `CN-5` | **コンテナ 2 つでの ID 連携**（下流コンテナ → 上流コンテナ。#281 の目視を機械化）。**2 回目も同じ利用者**になること。**`CN-5.3` は SAML2 の連携**（#293 の段階 3。**上流が (2) を検証し、下流が (3) を上流の鍵で検証していなければ通らない**）。**`CN-5.4` 〜 `CN-5.6` は上流 2 件**（#292 の段階 1。**鍵も `issuer` も違う OP と連携できること**／アカウント リンク） |
| `Tests/Container/IdFederationProvisioningTests.cs` | `RT-633` | **初めての利用者を作らない上流**（上流の登録の `create_users=false`。#633）。下流コンテナの、上流 2 を指す作らない行で、下流に居ない利用者は作らずに理由の画面にし、下流に事前に登録した利用者はメアドで結び付いてサインインする（`RT-633.1` は OIDC、`.2` は SAML2。対照に、同じ上流 2 の作る行では作る）。**net10.0 版だけ**（14_TESTING.md「初めての利用者を作らない上流」） |
| `Tests/Container/IdFederationOtherUpstreamTests.cs` | `RT-639.4`・`.5` | **ID 連携だけでサインインさせるドメインの利用者を、ほかの上流の行からの ID 連携で断る**（上流の登録の `email_domains`。#639）。下流コンテナの、上流 2 を指す 2 つの行（ドメインを書いた行と書いていない行）で比べる（`.4` は OIDC、`.5` は SAML2）。**net10.0 版だけ**（14_TESTING.md「ID 連携だけでサインインさせるドメイン」） |
| `Tests/Container/HybridIdpLdapTests.cs` | `RT-641.7`・`.8` | **ハイブリッド IdP の通し：LDAP（`ldap`）→ STS 専用モードの上流（`stsldap`）→ 下流コンテナ**（#641）。下流の一括取り込み（#640）で事前に登録した LDAP の利用者だけが、作らない行（#633）からの ID 連携で入り、同じドメインの登録していない利用者は断られ、入った利用者は管理画面のパスワードの設定を断られる（`.7` は OIDC、`.8` は SAML2） |
| `Tests/Container/ContainerErrorTests.cs` | `CN-6` | **配備だから起きる異常系**。`/MultiPurposeAuthSite/...` が 404（**root 配信であること**）、**同意の記録が無いときの `consent_required`**（#280 の裏返し）、未登録の `client_id` |

> **プロトコルとして間違った要求は、ここで測らない。**
> **ホストの core / netfx で測っている**（`EX-*` / `RT-185` / `RT-186` など）。
> **コンテナは「同じコードの別の配備」**なので、
> **測る値打ちがあるのは配備の差だけである。**

> **`CN-6.2` は専用のクライアントを使う**（`IdFederationNoConsent`）。
> **`CN-5` が同意を記録する**ので、**同じクライアントでは 2 回目から測れない。**
> **`TestClient_19`（#272 の段階 2）と同じ考え方である。**

> **ID 連携の手順は `Infrastructure/IdFederation` に 1 つだけある**（#284）。
> **`RT-140.*`（下流 = ホスト）と `CN-5.*`（下流 = コンテナ）が同じ実装を使う。**

**`Tests/Fapi/` は、クライアント登録（`client_mode`）ごとに通る経路**（#222）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Fapi/ClientModeTests.cs` | `FA-1` | `fapi1`（PKCE の経路だけが通る／`refresh_token` を発行しない／`client_secret` と PKCE の併用も、Hybrid も通らない） |
| 〃 | `FA-2` | `fapi2`（`client_secret` も PKCE も通らない。x509 が要る） |
| 〃 | `FA-3` | `device`（PKCE で通る。表の「PKCE の S256」の行。**`private_key_jwt` では通らない**。#346） |
| 〃 | `FA-4` | Device AuthZ グラントは `normal` / `device` の登録にだけ許す（#224） |
| `Tests/Fapi/CibaClientModeTests.cs` | `FA-5` | CIBA を `fapi_ciba` 以外の登録（`TestClient4_2`）や、既知でない登録値（`TestClient4_3`）で使うと、**開始（`/ciba_authz`）で**断る |
| `Tests/Fapi/MtlsTests.cs` | `FA-6` | **mTLS**（#226）: `fapi2` は Subject が一致する証明書の認可コードで通る／証明書なし・不一致は `invalid_client`／既知でない登録値は証明書が一致しても通さない／**トークンの `cnf` は RFC 8705 の形式で、その証明書の要求でしか使えない**。**net48 版は `-NetFxMtls` のときだけ**（下記） |

判定は `ClientModePolicy` の表（経路 × 何を証明したか → 通す登録種別）による（#224）。
**登録種別で断るときのエラーは `unauthorized_client`**（RFC 6749 §5.2。#224 の段階 2 で揃えた）。
**全 18 行に、通ることを測るケースを当てた**（#245 の段階 1。#424 で client_credentials を 3 行に分けた。下の「経路 × 証明の網羅」）。
**mTLS の 2 行は net10.0 版だけ**で、net48 版は `-NetFxMtls` のときだけ測る（`FA-6`）。

> 以前ここには「**E2E で守られていない行がある** : 認可コードの private_key_jwt」と書いてあった。
> **`RT-238.4`（#238）と `RT-239.5`（#239）で埋まっており、記述が古かった。**

**最後が `Tests/Saml/`。** SAML2 の Web Browser SSO（#275）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/Saml/WebSsoBindingTests.cs` | `SA-1` | **要求の 2 通りのバインディング**（Redirect / POST。応答は POST。**`SA-1.1`・`.3`（応答 Redirect）は #445 で外した**）。**SP 側の照合**（`Audience` / `Recipient` / `InResponseTo` / `RelayState`）と、**アサーションの有効期限の幅**（#276） |
| `Tests/Saml/MetadataTests.cs` | `SA-2` | `/samlmetadata`（`entityID` が Discovery の `issuer` と一致・署名用の証明書・`NameIDFormat` 3 種・SSO の口 2 件・CORS） **`SA-2.2` は、退役前の署名証明書も並べて広告すること**（#292 の段階 3。鍵の入れ替えに要る） |
| `Tests/Saml/NameIdFormatTests.cs` | `SA-3`・`RT-510` | `NameIDPolicy` の値ごとの `NameID`（`unspecified` / `emailAddress` / **`persistent` は RP ごとに違う PPID**）。**`NameIDPolicy` の無い要求は `unspecified` で応答する**（`RT-510.1`。OpenTouryo#763 で、部品が任意にした。#510） |
| `Tests/Saml/SignInFlowTests.cs` | `SA-4` | **未サインイン → サインイン画面 → アサーション**（SP-initiated SSO の本来の形） |
| `Tests/Saml/ErrorResponseTests.cs` | `SA-5`・`RT-539.2` | 異常系（**ACS URL の不一致**／未登録の `Issuer`／壊れた `SAMLRequest`／**署名の無い要求**）。**`RT-539.2`**（#539）は、IdP の役のエラーの応答の 2 段目の状態コード（`NoPassive`）と、それを自己テストの ACS が理由に出すこと（OpenTouryo#794） |
| `Tests/Saml/IdFederationSaml2Tests.cs` | `SA-6` | **SAML2 の ID 連携**（#286）。**この IdP が上流の IdP に対して SP になる。** 一巡してサインインできること／**二度目も同じ利用者**（連携キーは `(上流の EntityID, NameID)`）／**上流が未サインインなら成立しない**（`IsPassive` を送らないので、上流がサインイン画面を出す）／**属性（`mail` / `uid` / `email_verified`）を使うこと**（段階 4）。**上流は `container/E2E/` のコンテナ**。**建っていなければ Skip**。**`SA-6.5` は、署名を壊した `AuthnRequest` を上流が弾くこと**（#293 の段階 4。(2) の検証が効いていること）。**`SA-6.6` は、上流が証明書を 2 本広告していても連携できること**（#292 の段階 3。**受け取る側は全部試す**） |
| `Tests/Saml/RequestDestinationTests.cs` | `RT-391` | **SP の役で作る SAML2 の要求に、送った先と同じ `Destination` を入れる**（#391。SAML Bindings §3.4.5.2・§3.5.5.2）。自己テストの 4 通り（`RT-391.1`）。**ID 連携の要求は `SA-6.1` が測る** |
| `Tests/Saml/RequestDestinationCheckTests.cs` | `RT-392` | **SAML2 の IdP は、要求の `Destination` を受けた口の URL と照合し、合わなければ捨てる**（#392。SAML Core 3.2.1・SAML Bindings §3.4.5.2）。署名の無い要求の違う `Destination`（`RT-392.1`）、署名した要求の無い・違う `Destination`（`RT-392.2`。テストの側で SP の鍵で署名する） |
| `Tests/Issues/Saml2AudienceEntityIdTests.cs` | `RT-389` | **SAML2 の応答の `Audience` は、SP の entityID（要求の `Issuer`）**（#389。SAML Profiles §4.1.4.2）。ACS URL ではない。`Recipient` は ACS URL（`RT-389.1`。Redirect Binding は `RT-389.2`） |
| `Tests/Saml/AssertionSignatureTests.cs` | `RT-529.1` | **ID 連携の ACS は、`Assertion` だけを署名した応答・`Response` の `Issuer` が無い応答を受ける**（OpenTouryo#769・#777。#529）。上流の応答を、上流の鍵で署名し直して渡す（`Saml2XmlSigner`）。署名の外の値の食い違い・署名の無い `Assertion` の挿し込み（XML Signature Wrapping）・書き換え・署名なしでは、サインインしない |
| `Tests/Saml/SpRoleResponseTests.cs` | `RT-485`・`RT-533`・`RT-577`・`RT-597` | **ID 連携の ACS（SP の役）は、書き換えた上流の SAML の応答で、別の利用者でサインインせず、宛先・期限・発行者の違う応答を受けない**（#485。14_TESTING.md「ID 連携の ACS（SP の役）は、書き換えた…」）。NameID の中のコメント・署名の無い Assertion・Advice・包み（XML Signature Wrapping）、検証済みでないメアド（`RT-485.1`）、`Audience`・`Recipient`・期限・`Issuer`・`InResponseTo`・`Destination`・bearer でない確認・評価できない条件（`RT-485.2`。`Destination` は OpenTouryo#792 で部品が照らすようになり、#539 で検証に上げた。bearer でない確認・評価できない条件は OpenTouryo#798 で部品が断るようになり、#573 で (10)・(11) を足した）。**上流を MPAS と Keycloak の両方にして**、上流の鍵で署名し直す（`Saml2XmlSigner`）。**使った応答を、開始の状態の Cookie ごと別のブラウザから送り直しても受けない**（`RT-533.1`。#533）。上流・Keycloak が無ければ Skip する。**RSA-SHA1 で署名し直した応答を受けない**（`RT-577.3`。OpenTouryo#822・#577）。**ほかの SAML の実装で署名の検証を越えた型の応答を受けない**（`RT-597.1`。#597）。**`RT-485.2`・`RT-577.3`・`RT-597.1` は、断った理由（`SAML2VerifyResult.Reasons` の名前）も、サイトの操作ログから要求の ID で引いて確かめる**（測りたい理由より先に、別の理由で断られて「通って」いないか。`Infrastructure/SiteLog`。#631）。**操作ログを読めない配備では、理由の確かめだけを観測に落とす** |
| `Tests/Saml/IdpRequestRulesTests.cs` | `RT-484.1`〜`.7`・`RT-537.1`・`RT-535.1`〜`.5`・`RT-536.1`〜`.3`・`RT-538.1`・`RT-635.1`・`RT-636.1` | **SAML2 の IdP の役（`/saml2request`）は、確かめられない要求・攻撃する要求を断り、署名した値で応答する**（#484。14_TESTING.md「SAML2 の IdP の役（`/saml2request`）は…」）。署名の組・`Issuer` の無い要求・符号化の違う要求・応答の `Destination`・`InResponseTo`・`Issuer`、署名の付け替え・`Issuer` のコメント（`RT-484.6`）、DTD を使う攻撃（`RT-484.7`。実体の URL を取りに行かないことを `LocalHttpProbe` で数える）。**メタデータの根の要素の有効期間（OpenTouryo#793）は `RT-484.5` で測る**（#539 で観測から検証に上げた）。**エラーの応答の 2 段目の状態コード（`NoPassive`・`UnknownPrincipal`・`InvalidNameIDPolicy`）も確かめる**（OpenTouryo#794。#539）。**受けられない `NameIDPolicy` の形式（知らない形式・`encrypted`・`transient`）には、Requester のエラーの応答を返す**（`RT-538.1`。#538。14_TESTING.md「SAML2 の IdP の役は、受けられない `NameIDPolicy`…」）。**`IsPassive="true"` の要求は、画面を出さずに認証できなければ、サインインへ送らずにエラーの応答を返す**（`RT-536.*`。#536。14_TESTING.md「SAML2 の IdP の役は、`IsPassive`…」）。**`ForceAuthn="true"` の要求は、サインイン済みでも再認証を求め、再認証の後に応答する**（`RT-535.*`。#535。14_TESTING.md「SAML2 の IdP の役は、`ForceAuthn`…」）。**要求の `Subject` が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない**（`RT-537.1`。#537。14_TESTING.md「SAML2 の IdP の役は、要求の `Subject` が…」）。**縮めると小さく、展開すると上限（256 KB）を超える Redirect の要求を、500 にせず断る。上限の内なら同じ形の要求が通る**（`RT-635.1`。OpenTouryo#863。#635）。**読めない要求（展開できない Redirect・XML でない POST）は、SP へ応答を返さずにエラー画面にし、操作ログに、受けた値の指紋の付いた読めない要求の行を書く**（`RT-636.1`・`RT-635.1` の (2)。#636。画面は直す前と同じなので、行で測る） |
| `Tests/Saml/FederationMetadataXmlTests.cs` | `RT-484.8` | **ID 連携の上流のメタデータが DTD を使う攻撃を含むと、メタデータを使わずに登録の倒れ先へ送り、実体の URL を取りに行かない**（#484）。メタデータはテストが配り、上流の行は管理画面で足して消す。管理画面を閉じた配備では Skip する |
| `Tests/Saml/XmlDtdTests.cs` | `RT-529.2`・`.3` | **DTD を含む SAML の XML を、500 にせず断る**（OpenTouryo#770。#529）。IdP の役の `/saml2request`（Redirect・POST）と自己テストの ACS（理由は「応答を読めなかった」）が `RT-529.2`、ID 連携の ACS が `RT-529.3`（上流が無ければ Skip） |
| `Tests/Saml/ResponseBindingTests.cs` | `RT-445` | **SAML2 の IdP は、`<Response>` を HTTP-POST だけで返す**（#445。SAML Profiles §4.1.2 の手順 5 の MUST NOT）。**`ProtocolBinding` が HTTP-Redirect でも、無くても、自動送信フォームで返し、署名は XML の中**（`RT-445.1`） |
| `Tests/Issues/JwksUriTests.cs` | `RT-374` | **動的登録の `request_uris`**（`RT-374.1`）と、**登録した外部の `request_uri` を取りに行って使う**（`RT-374.2`。登録していない・署名の無い・取れないものは断る）（#374。OIDC Core 1.0 §6.2） |
| `Tests/Issues/JwksUriTests.cs` | `RT-410` | **JWT Bearer のグラントの `assertion` を、`jwks_uri` の鍵**（`RT-410.1`）**と、PS256・ES256**（`RT-410.2`）**でも検証する。** `jwks_uri` に無い鍵・署名の合わないものは `invalid_client`（#410。RFC 7523 §3） |
| `Tests/Issues/JwksUriTests.cs` | `RT-408` | **鍵を `jwks_uri` だけで登録したクライアントの、Request Object**（外部の `request_uri`・PAR の `request`。`RT-408.1`）**と CIBA の署名した要求**（`RT-408.2`。種データの `TestClient4_6`）**を、`jwks_uri` の鍵で検証する**（#408。OIDC Registration 1.0 §2） |
| `Tests/Issues/JwksUriTests.cs` | `RT-375` | **1MB を超える `jwks_uri` の応答は読まない**（#375。HttpClient の大きさの上限。#405 からは、クライアントが登録した URL の専用の HttpClient の上限。`RT-375.1`。設定の読み方は単体テスト `Sts/OutboundHttpLimitsTests`） |
| `Tests/Issues/JwksUriTests.cs` | `RT-405` | **リダイレクト（302）を返す `jwks_uri` は、追わずに読めないとして登録を断る**（#405。専用の HttpClient で取りに行く。先の URL で登録すれば通る。`RT-405.1`。足場は jwks のコンテナの `/redirect/`） |
| `Tests/Issues/JwksUriTests.cs`・`SectorIdentifierTests.cs` | `RT-376` | **内部のアドレスの `jwks_uri`・`sector_identifier_uri` は、取りに行かずに断る**（#376。`RT-376.1`・`.2`。組み合わせは単体テスト `Sts/OutboundUrlPolicyTests`） |
| `Tests/Issues/RequestObjectRawUtf8Tests.cs` | `RT-404` | **生の UTF-8 で書いた Request Object の日本語の `state` を、PAR が書き換えない**（#404。以前は「?」に変わった。`RT-404.1`。生の UTF-8 で書く部品 `RequestObjectBuilder.CreateRawUtf8Async`） |
| `Tests/Issues/RequestObjectDateLikeValueTests.cs` | `RT-403` | **PAR・`/ros` に預けた Request Object の中の日付の形の `state` が、`/authorize` の応答で書き換わらない**（#403。以前は `11/18/2026 10:00:00` などに変わった。`RT-403.1`） |
| `Tests/Issues/RequestObjectParamTypeTests.cs` | `RT-377` | **Request Object の中の認可要求の値（`redirect_uri`・`state`・`nonce`・`dpop_jkt` など）が文字列でなければ、PAR・`/ros` は預からない**（`max_age` は整数も受ける。#377。以前は PAR か `/authorize` が 500。`RT-377.1`・`.2`） |
| `Tests/Saml/UnsignedRequestTests.cs` | `RT-400` | **SAML2 の IdP は、署名を確かめられない要求を断る**（#400。鍵を登録していない SP の要求を含む。`RT-400.1`） |
| `Tests/Saml/Saml2RequestIdTests.cs` | `RT-390` | **SAML2 の応答に、形の合わない要求の `ID`・NameID を入れない**（#390。SAML Core 1.3.4）。NCName でない `ID` は `Requester` で `InResponseTo` を空に（鍵の無い SP `RT-390.1`・鍵を登録した SP のエラー応答 `RT-390.2`）。NameID（EmailAddress の形式のメアド）に `<`・`&` を含むならアサーションを作らない（`RT-390.3`。使い捨ての利用者を作って消す） |
| `Tests/Saml/AttributeStatementTests.cs` | `SA-7` | **アサーションの `AttributeStatement`**（#286 の段階 4）。**メアド・利用者名・`email_verified` を属性で返すこと**（`urn:oid:…` ＋ `FriendlyName` ＋ `NameFormat`）／**`persistent` の `NameID` でも属性でメアドが分かること**（段階 4 の目的）。**自己テストの口で測る**ので、上流コンテナは要らない |

> **`RT-246.5` は `Tests/Issues/` に残してある**（`.4`・`.7` は #445 で外した）。
> あちらは**自己テストの画面が目視できる形になっていること**（#246 の項目 3）で、**観点が違う。**
> **消すと、画面の退行を拾えなくなる。**

> **要求は自前で組み立てられる**（`Infrastructure/Saml2`）。
> **自己テストのボタンは、どれも正しい値しか送らない**ので、
> **`NameIDPolicy` の差・ACS URL の不一致・壊れた要求は、それでしか測れない。**
>
> **要求は署名して送る**（`Saml2.SignedRequestQuery`。`SpRp_RsaPfxFilePath` の鍵。`Destination` を補う）。**IdP は署名を確かめられない要求を断る**（#400）。
> **`TestClient_21` / `TestClient_22` は、`TestClient` と同じ `jwk_rsa_publickey` を持つ**（写す元を `TestClient` にしてある）。
> **署名の無い要求が断られることは `SA-5.4`（鍵を登録した SP）と `RT-400.1`（鍵の無い `TestClient_23`）が測る。**
>
> **`client_id` の接頭辞は `sa`**（`e2e0sa21…`）。
> **`tcNN` は `TestClient_NN` という意味ではない** — `TestClient2_2` が `e2e0tc22`、
> `TestClient4_2` が `e2e0tc42` を使っている。**`e2e0tc22` を取ろうとして衝突した**
> （先に在る方が登録され、こちらは「登録されていない」ことになり、**応答が返らなかった**）。
> 残っていた空きは `refresh_token × mTLS` の 1 行だけで、#245 で `FA-6.5` を足した。

**有効期限（`RT-188`）は、`-ShortLifetimes` で起動したときだけ回る**（#188）。
既定の寿命（認可コード 600 秒・Request Object 300 秒・refresh_token 14 日）を待てないため、
寿命をごく短くして起動する。**既定の通しでは除外している**ので、`TESTCASES.md`（原本）にも載らない
（[`../../14_TESTING.md`](../../14_TESTING.md) 5 節）。

```powershell
.\2_RunAllTests.ps1 -Launch -ShortLifetimes -Filter "FullyQualifiedName~LifetimeTests"
```

**サインインの画面の送信元ごとの上限（`RT-569.1`）と、2FA を求める配備（`RT-569.4`・`.5`）は、設定を入れて単独で回す**（#569）。
`test.ps1` は、通しでは `RateLimitSignInPerIpPermits` を 0、`RequireTwoFactorFor` を `none` にするが、**呼ぶ側が先に入れていたら尊重する。**

```powershell
$env:RateLimitSignInPerIpPermits = '5'
.\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~SignInRateLimitTests"
Remove-Item Env:\RateLimitSignInPerIpPermits

$env:RequireTwoFactorFor = 'all'
.\2_RunAllTests.ps1 -Launch -Filter "FullyQualifiedName~TwoFactorRequirementTests"
Remove-Item Env:\RequireTwoFactorFor
```

**ブラウザで測るもの（`UI-n.n`。`Tests/WebUI/`）は、既定で回る**（#277 の段階 7）。
**ブラウザが無ければ Skip する**（`bin\Debug\net10.0\playwright.ps1 install chromium`、または Chrome / Edge）。
**動かしたくなければ `-NoWebUI`。**

**ブラウザには、クライアント証明書を渡している**（`Infrastructure/WebUi.cs`）。
**`-Launch` は mTLS のために `ClientCertificateMode.AllowCertificate` で起動する**ので、
**サーバが証明書を要求する。** **HttpClient は空で答えて先に進むが、
ブラウザは「どれを出すか」を人に選ばせる**ため、**画面の無い Chromium はそこで止まる**
（**実測** : `goto` が 30 秒で時間切れ。**失敗した要求は 0 件**。
[`../../14_TESTING.md`](../../14_TESTING.md) 5 節）。

**mTLS（`FA-6`）は、net10.0 版だけを測る**（#226）。
Kestrel は既定でクライアント証明書を要求せず、要求させても自己署名の証明書はチェーンの検証で落ちる。
そこで `test.ps1 -Launch` が、**テスト専用のフック `Tests/MtlsTestHook`** を `DOTNET_STARTUP_HOOKS` で
net10.0 版にだけ読ませ、発行元を問わずに受け付けさせる（**アプリのコードは変えない**。Development 以外では何もしない）。
証明書は、テストがその場で作る自己署名のもので、**証明書ストアには入れない**（`Infrastructure/TestCertificate.cs`）。
net48 版（IIS Express）は、IIS が自己署名の証明書をアプリより前で 403.16 として断るため、既定では測らない。
**準備（テスト用 CA をコンピューターの信頼されたルートに入れる。管理者権限）だけを手動で行い、
`-NetFxMtls` を付けて回す**（[`../../14_TESTING.md`](../../14_TESTING.md) 5 節）。付けなければ net48 版のケースは作らない。
**実測済み**（2026/09/23。net48 版でも `FA-6` の 4 件が通る）。

**`Tests/OAuth21/` は、OAuth 2.1 が許さない経路の抑止**（#222）。

| ファイル | 識別子 | 対象 |
|---|---|---|
| `Tests/OAuth21/ProfileTests.cs` | `21-1` | 締めた登録では Implicit / ROPC / PKCE 無しが塞がる |
| 〃 | `21-2` | アクセス トークンは Authorization ヘッダでのみ受け付ける |

**サーバ全体の設定は変えない。** `-Launch` は Implicit / ROPC を有効にして起動し、
`RequirePkce` も `false` のまま。**締めるのはクライアント単位の登録**
（`client_mode` / `require_pkce`）なので、
**「サーバは開いているのに、このクライアントでは塞がる」**という対照が効く。

> **サーバ全体の `RequirePkce` / `RequirePkceS256` を `true` にしたときの挙動は測れない。**
> 設定ファイルを変えて起動し直す必要があるため（`13_CONFIGURATION.md` 11 節）。

**フォルダは、識別子の群に合わせている**（`Basic` = TC、`Extended` = EX、`Issues` = RT、
`Fapi` = FA、`OAuth21` = 21、`Obsolete` = 廃止されたフロー）。
ただし**厳密な一対一ではない。** 回帰テストが既存のケースを対照として使うことがあり、
`Tests/Issues/HttpStatusTests.cs` には EX が、`Tests/Extended/IntrospectionTests.cs` には
RT が混ざっている。**対照は近くに置いたほうが読めるので、そこは揃えていない。**

**すべてのテストが `TestReport` で記録を残す。**
識別子の体系は [`../../14_TESTING.md`](../../14_TESTING.md) を参照。

`Infrastructure/` は、テストから使う道具。

| ファイル | 役割 |
|---|---|
| `TestEnv.cs` | テスト対象（net10.0 版 / net48 版）と、その到達性 |
| `AppConfig.cs` | `appsettings.json` / `app.config` の読み取り |
| `IdPClient.cs` | サインイン、認可、トークン、UserInfo、失効・問い合わせ、デバイス認可、CIBA、認証デバイスの代わりの要求、自己テストの起動 |
| `FcmOutbox.cs` | プッシュ通知の送信箱（テスト用）の読み取り。認証デバイスの代わりに受け取る |
| `MailOutbox.cs` | メールの送信箱（テスト用）の読み取り（#294）。**ほかのプロセスが開いていて読めないファイルは、待つ口では次の周回で読み直し、数える口（`Count`）では読み直してから落とす**（#373。`FcmOutbox` の待つ口も同じ） |
| `Flows.cs` | 認可コード フローの組み立て、トークンの更新・失効・問い合わせ、クライアントの解決 |
| `TestCertificate.cs` | mTLS 用のクライアント証明書。net10.0 版は自己署名をその場で作る（ストアに入れない）、net48 版は `CurrentUser\My` に用意したもの（#226） |
| `RequestObject.cs` | Request Object（CIBA の認証リクエストを含む）の組み立てと PAR への登録 |
| `JwtBearerAssertion.cs` | JWT Bearer グラント（RFC 7523）の assertion の組み立て |
| `JwsSigner.cs` | RS256 / ES256 の署名（Request Object・assertion・CIBA の要求で共用） |
| `Saml2XmlSigner.cs` | **SAML2 の XML 署名**（enveloped・Exclusive C14N・RSA-SHA256。.NET の `System.Security.Cryptography.Xml`）と、応答の書き換え（`Response` の `Issuer` を外す・`InResponseTo`・NameID・`Assertion` の挿し込み・DTD。#529。NameID の中のコメント・属性・`Audience`・`Recipient`・`Destination`・`Issuer`・期限・Advice・`Response` の包み。#485。要求の包み・`Issuer` のコメント。#484） |
| `SiteLog.cs` | **テスト対象のサイトの操作ログ（log4net の `OPERATION`）から、サイトが断った理由を読む**（#631）。場所は、サイトの構成ファイルの `FxLog4NetConfFile` が指す log4net の構成から作り、行はサイトが作った要求の ID で引く（書式は `CmnSaml2Response.IdFederationNotAcceptedTrace`）。**読めなければ `Readable` が false**（呼ぶ側は観測に落とす）。**読んだ行は出さない**（理由の名前だけを返す）。**IdP の役が読めない要求を断った行は、受けた `SAMLRequest` の値の指紋（SHA-256 の先頭 16 文字）で引く**（`UnreadableSaml2RequestAsync`。#636）。**認証・認可の失敗の行は、利用者名（居ない利用者は入れた値）と理由・資源で引く**（`AuthenticationFailureAsync`・`AuthorizationFailureAsync`。#654） |
| `Saml2ResponseShape.cs` | **IdP が出すすべての SAML2 の応答の形の規則**（`SH-SAML-1`〜`7`。要求を知らなくても決まる形だけ。#484）。`IdPClient` の中継が、テスト対象の HTML の応答の自動送信フォームに当て、外れたらそのテストを落とす（`ResponseShape.CheckSaml2Form`） |
| `XmlDtdAttacks.cs` | **XML に DTD を使う攻撃を足す**（外部の一般実体・外部の DTD・パラメタ実体・XML 爆弾。#484） |
| `LocalHttpProbe.cs` | **テスト自身が `http://127.0.0.1:<空いたポート>` で HTTP を受け、中身を配り、来た数を数える**（XXE で取りに行かないこと・差し替えたメタデータを読ませること。#484） |
| `Jwt.cs` | JWT のデコード（検証はしない）と、c_hash / at_hash の計算 |
| `Base64Url.cs` | BASE64URL の変換 |
| `Jwks.cs` | JWK Set での署名検証（**JWK の `alg` がヘッダの alg と違えば検証しない**。#571）、alg:none 化・改竄（テスト用） |
| `TestReport.cs` | **テストの内容と結果を、それ自体で読める形に書き出す** |
| `Html.cs` | リダイレクトしなかったときの画面の要約、form_post のフォームの解析 |
| `Responses.cs` | 各エンドポイントの応答 |
| `TargetTestBase.cs` | 両ターゲットに同じテストを流す基底クラス |
| `WebUi.cs` | **ブラウザ（Playwright）でサイトを触る**。入っているブラウザを探し、無ければ Skip する（#277 の段階 7） |
| `Saml2Federation.cs` | **SAML2 の ID 連携の手順**（#286 の段階 3）。下流を駆動する（OIDC 側の `IdFederation.cs` と同じ流儀）。**上流の応答が「ACS へ」か「上流の画面へ」かを、口の名前で見分ける** |

**テストを足したり変えたりしたら、原本を作り直すこと。**

```powershell
cd root
.\2_RunAllTests.ps1 -Launch -UpdateTestCases
```

## 壊したときに通らないことの網羅（#245 の段階 2）

**「パラメタを 1 つ壊したら、認証・認可されない」を経路ごとに揃えた。**
異常系は Issue ごとに足してきたため、**同じ形の確認が、あるものと無いものに分かれていた。**
**既にあるものは数え、無いものだけを足した。**

| 壊すもの | 既にあったもの | 足したもの |
|---|---|---|
| `client_id` / `client_secret` | `TC-2.3`（誤り・存在しない）／`FA-6.2`（証明書）／`EX-4.6` | — |
| `redirect_uri` | `TC-1.3`（未登録）／`RT-186.2` `.3`（認可時と違う・省略） | `RT-245.4`（**パスの大文字小文字違い。#263 で直したので、いまは回帰**） |
| `code` | `TC-2.2` `RT-186.4`（使用済み）／`RT-188.1`（期限切れ） | **`RT-245.2`**（改竄・他クライアントでの交換） |
| `refresh_token` | `EX-1.2` `.3` `.4`／`RT-188.2` | — |
| `device_code` | `EX-4.5` `.7` | — |
| `code_verifier` | `TC-2.4`（不一致）／`RT-197.6` | **`RT-245.3`**（**欠落。C-22 として修正した**） |
| `client_assertion` | `RT-239.4`（署名）／`RT-241.2` `.3`（JWT でない・`iss`） | **`RT-245.5`**（`aud` 違い・`exp` 切れ） |
| Request Object / CIBA の `request` | `RT-233` `RT-234`（`aud`・`jti`）／`RT-241.1` | — |
| `scope` | `RT-198.1`〜`.4`／`TC-1.4` | — |
| `request_uri` を口をまたいで渡す | **無かった** | **`RT-245.1`**（`/par` ⇄ `/ciba_authz`） |

**この作業で、製品側の弱点が 2 件出た。**

| 出たもの | 扱い |
|---|---|
| **`code_challenge` を送ったコードが `code_verifier` 無しで交換できた** | **C-22 として修正**（#245。`RT-245.3` が守る） |
| `redirect_uri` の比較が大文字小文字を無視 | **C-10 として記録し、#263 で修正した**（`StringComparison.Ordinal`）。`RT-245.4` は**その挙動のときだけ Skip** する形で置いてあったので、**Skip を外すだけで回帰になった** |

**自己テスト側の取り違えも 1 件出た**（`RT-245.6`）。
「FAPI1 PC, PKCE」のボタンが、**S256 で計算した `code_challenge` を `plain` と宣言**していたため、
**このボタンは必ず失敗していた。** E2E が押していなかったので、押して固定した。

> **「壊したら通らない」だけでは足りない。**
> どのケースにも**対照（正しい値なら通る）**を入れている。
> **壊し方に関係なく全部落ちている**状態と区別できないため。

## 経路 × 証明の網羅（`ClientModePolicy` の表。#245 の段階 1）

**`CommonLibrary/TokenProviders/ClientModePolicy.cs` の表がそのまま仕様である**
（経路 × 何を証明したか → 通す登録種別。表に無い組み合わせは拒否）。
**その 18 行すべてに、通ることを測るケースを当てた**（#424 で client_credentials を 3 行に分けた）。

| 経路 | 証明 | 通す登録種別 | 測っているケース |
|---|---|---|---|
| Implicit | 問わない | normal | `21-1.1` |
| Hybrid | 問わない | normal | `FA-1.4` |
| 認可コード | `client_secret` | normal | `FA-1.1` |
| 認可コード | `client_secret` ＋ PKCE | normal | `FA-1.3` |
| 認可コード | PKCE plain | normal | `RT-220.2` |
| 認可コード | PKCE S256 | normal / fapi1 / device | `FA-1.1` / `FA-3.1` |
| 認可コード | `private_key_jwt` | normal / fapi1 / fapi2（**device は外した**。#346） | `RT-238.4` / `FA-3.2`（device は断られる） |
| 認可コード | mTLS | normal / fapi1 / fapi2 | `FA-6.1`（net10.0。net48 は `-NetFxMtls`） |
| `refresh_token` | `private_key_jwt` | normal / fapi1 / fapi2 | `RT-239.5` |
| `refresh_token` | mTLS | normal / fapi1 / fapi2 | **`FA-6.5`**（#245 で追加） |
| `refresh_token` | 問わない | normal / **device**（#634） | `FA-1.2` / `RT-634.1`（device） |
| ROPC | 問わない | normal | `FA-1.1` / `21-1.1` |
| `client_credentials` | `private_key_jwt` | normal / **fapi2**（#424） | `RT-424.1`（fapi2） |
| `client_credentials` | mTLS | normal / **fapi2**（#424） | `RT-424.2`（fapi2。net10.0。net48 は `-NetFxMtls`） |
| `client_credentials` | 問わない | normal | `FA-1.1`（fapi2 × `client_secret` は `RT-424.3`、fapi1 × `private_key_jwt` は `RT-424.4` で断られる） |
| JWT Bearer | 問わない | normal | `EX-7` |
| CIBA | 問わない | fapi_ciba | `EX-8` / `FA-5.1` |
| Device AuthZ | 問わない | normal / device | `FA-4.1` |

**拒否される側**（表に無い組み合わせ）は `FA-2.1`（fapi2 × client_secret / PKCE）、
`FA-1.4`（fapi1 × Hybrid）、`FA-4.1` / `FA-5.1`（登録種別の違い）、
`FA-6.2` / `FA-6.3`（証明書の不一致・既知でない登録値）が守っている。

> **`refresh_token` の行は #239 の段階 3 で fapi1 / fapi2 に開いた。**
> その際、**更新後のトークンから登録種別のクレーム（`fapi`）が消えていた**
> （`ProtectFromPayload` に `normal` を固定で渡していた）。
> **#245 の段階 1 で `FA-6.5` を書いたときに実測して直した**（`FA-6.5` / `RT-239.5` が検証する）。

## 既定で無効な機能のテスト（`Tests/Obsolete/`）

**OAuth 2.1 で廃止されたフロー**（Implicit / ROPC）のテストは `Tests/Obsolete/` に置く（#220）。

- **消さない。** 設定で有効にしている環境のために残す
- **`-Launch` では、必ず測る。** `test.ps1` がサイトを起動する直前に、
  `EnableImplicitGrantType` / `EnableResourceOwnerPasswordCredentialsGrantType` を
  環境変数で `true` にする（`FxContainerization = ON` なので、キー名がそのまま環境変数名になる。
  RootURI の渡し方と同じ）。**設定ファイルは書き換えない。**
  無効のまま Skip にすると、**廃止したフローの回帰が効かなくなる**ため
- **テスト自身も discovery を見て Skip する**（`Flows.SkipIfGrantTypeNotSupportedAsync`）。
  `-Launch` を付けず、無効な環境へ向けて回したときのための保険
- **`Tests/Issues/` にも、同じ理由で Skip するテストがある**（`RT-190.1` / `RT-190.2` / `RT-198.2`）。
  置き場所ではなく、**依存する機能で決まる**
- **一覧では最後尾に出る。** `2_RunAllTests.ps1` が、報告書と `TESTCASES.md` の並びで
  `*.Tests.Obsolete.*` を後ろへ回す。**実行順は変えていない**（xUnit の既定のまま）。
  識別子は `TC-3.1` / `TC-4` のままなので、位置だけが動く

## 未修正の項目

**未修正だと分かっている項目は、期待する動作を書いたうえで `Skip` にしている。**
消さずに残すのは、直したときに `Skip` を外すだけで検証できるようにするため。
`Skip` の理由に、実測した日付と結果を書く。

**現在、未修正を理由に `Skip` にしているものは無い**（2026-10-03 時点）。

最後まで残っていた `RT-245.4`（`BrokenParameterTests`。`redirect_uri` の比較が大文字小文字を
無視していた。C-10）は、**#263 で直して Skip を外した。両ターゲットで通ることを確かめてある。**

> **それ以前に残っていたのは `RT-187.4`**（`ErrorResponseTests`。未知の `response_type` が、
> リダイレクトではなくエラー画面になる）で、これも解消済み。

> 対象ごとの `Skip`（「そのサイトが起動していない」）は、これとは別。
> `-Launch` を付けずに片方だけで回せば出る。

## 分かっていること（実測）

`request_uri` 経路について測った結果（#197）。

| | 修正前（2026/09/09, net10.0） | 修正後（2026/09/11, net10.0 / net48） |
|---|---|---|
| 認可コードの発行 | できる | できる |
| `redirect_uri` の照合 | **効いていない。** 誤った値でもトークンが出る | 誤った値は `invalid_grant` |
| PKCE（`code_challenge`） | 記録されないため、`code_verifier` を送ると `invalid_client`（**素通りではなく拒否**） | 正しい検証子で通り、誤った検証子は `invalid_client` |

修正前は、`AuthorizationCodeProvider.Create` がこれらの値を
**Request Object ではなくクエリ文字列から**読んでいたことによる。
#197 で、`request_uri` 経路では Request Object の値を使うように直した。

## 制約

- **FAPI2 のクライアントは、`client_secret` だけのトークン要求を受け付けない**
  （`unauthorized_client`。#224 の段階 2 までは `unsupported_grant_type`）。mTLS / private_key_jwt が要る。
  このため `redirect_uri` の照合は、`normal` モードのクライアントに
  自前の Request Object を渡して測っている。
- net48 版の起動には **IIS Express が要る**（`%ProgramFiles%\IIS Express`）。
  無い場合・ビルドされていない場合は、理由を出して**その分を Skip する**（失敗にしない）。
- 構成ファイルの既定では、net10.0 版と net48 版は同じ URL を指している。
  `-Launch` は環境変数で別のポートへ寄せるので**同時に測れる**が、
  手で立てるときは片方を別の URL にすること。
- CIBA のテスト（`RT-196.16` 〜 `196.18`、`EX-8`）は、構成ファイルの `SpRp_EcdsaPfxFilePath`（ES256 の秘密鍵）で要求に署名する。
  CIBA のクライアント（`FAPI_CIBA_Client`）が登録している `jwk_ecdsa_publickey` と対になっていること。
  取り違えは検出して Skip する（[`../../14_TESTING.md`](../../14_TESTING.md) 5 節）。
