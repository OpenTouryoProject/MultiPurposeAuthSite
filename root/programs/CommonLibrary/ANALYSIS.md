# ANALYSIS.md — 汎用認証サイト ライブラリ部（CommonLibrary）コード分析

対象: `root/programs/CommonLibrary`（**net10.0 / net48 の 2 系統**） / ブランチ: `develop`
最終更新: 2026-10-10

本書は **コーディング・エージェントが本ディレクトリで作業する際の Context** を目的とした分析結果である。
「どこに何があるか」「どの規約に従うべきか」「何を壊しやすいか」を記す。

関連: `../MultiPurposeAuthSiteCore/ANALYSIS.md`（net10.0 の主要部）、
`../MultiPurposeAuthSite/ANALYSIS.md`（net48 の下位互換版）、
`../CommandLineTools/ANALYSIS.md`、`../authentication_device/ANALYSIS.md`。

---

## 1. これは何か

**汎用認証サイト（MultiPurposeAuthSite）の実装の実体は、ほぼ全てここに在る。**
`MultiPurposeAuthSiteCore`（net10.0）と `MultiPurposeAuthSite`（net48）の 2 つの Web アプリは
Controller / View / 起動処理だけを持ち、**ASP.NET Identity のストア、OAuth2/OIDC/SAML2 の
プロトコル実装、設定、通知、ロギングはすべて本ライブラリが持つ**。

- 立ち位置: Open棟梁（`OpenTouryo.*`）の上に乗るアプリケーション側のライブラリ。
  フレームワークではなく **アプリの一部**である。
- ライセンス: Apache-2.0（全 `.cs` の先頭に `#region Apache License` ヘッダ）。
- プロジェクト・ポリシーは **リポジトリ ルートの `AGENTS.md`（`CLAUDE.md` はそれへのポインタ）** に定義済み。
  → **エージェントは git 操作（add/commit/push/checkout/branch/reset/restore/stash）を行わない。**
  作業結果はワーキング ツリーに残し、変更内容を報告するに留める。

規模の目安: `.cs` 101 ファイル（`obj/` `bin/` 除く、`*.Designer.cs` 10 を含む）／
実装コード約 23,000 行（`*.Designer.cs` を除く）。

---

## 2. 1 つのソースから 2 つのアセンブリ（**最も事故りやすい箇所**）

**同じディレクトリのソースを、2 つの csproj が別々にビルドする。**
ディレクトリを分けず、`#if NETFX` と csproj のファイル選択で書き分ける方式である。

| | `NetFxLibrary.csproj` | `NetCoreLibrary.csproj` |
|---|---|---|
| csproj 形式 | **旧形式**（`ToolsVersion="15.0"` / `Microsoft.CSharp.targets`） | **SDK 形式**（`Microsoft.NET.Sdk`） |
| TFM | `v4.8` | `net10.0` |
| アセンブリ名 | `MultiPurposeAuthSite.NetFxLibrary` | `MultiPurposeAuthSite.NetCoreLibrary` |
| ルート名前空間 | `MultiPurposeAuthSite` | `MultiPurposeAuthSite` |
| 出力先 | `bin\netfx\{Debug,Release}\` | `bin\netcore\{Debug,Release}\net10.0\` |
| ファイルの選び方 | **`<Compile Include>` の明示列挙** | **ワイルドカード＋`<Compile Remove>`** |
| Identity | `Microsoft.AspNet.Identity.*` 2.2.4（OWIN） | `Microsoft.AspNetCore.App`（FrameworkReference） |
| 条件シンボル | `NETFX` | `NETCORE` |

### 2.1 プリプロセッサ シンボル

`#if NETFX` / `#else` の 2 分岐だけで書かれている（`NETCORE` は定義はされるが
`#if NETCORE` として使われる箇所はごく僅か）。該当は **27 ファイル / 71 箇所**。

> **不具合: `NetFxLibrary.csproj` の Release 構成で `NETFX` が定義されていない。**
>
> ```xml
> <!-- Debug|AnyCPU  -->  <DefineConstants>TRACE;DEBUG;NETFX</DefineConstants>
> <!-- Release|AnyCPU -->  <DefineConstants>TRACE</DefineConstants>   <!-- ★ NETFX が無い -->
> ```
>
> `NetCoreLibrary.csproj` は Debug / Release の**両方**で `NETCORE` を定義しており、非対称。
> Release でビルドすると全ての `#if NETFX` が `#else`（.NET Core 側）に落ちる。
> **net48 側は実質 Debug 構成でしかビルドできない**（`z_Common.bat` の既定も `Debug`）。
> 直すなら Release 側にも `NETFX` を足す。**影響が広いので、直したら必ず両構成をビルドして確かめること。**

### 2.2 名前空間が系統で違う（見落としやすい）

`Entity/ApplicationUser.cs` と `Entity/ApplicationRole.cs` は、**名前空間そのものを切り替えている。**

```csharp
#if NETFX
namespace MultiPurposeAuthSite.Entity
#else
namespace MultiPurposeAuthSite // ルートでないとダメ？
#endif
```

- net48 側は `IUser<string>` / `IRole<string>` を実装、.NET 側は素の POCO。
- 他ファイルの `using` も `#if NETFX` で振り分けてある。
  **エンティティに触るときは、両系統の `using` を確認すること。**

### 2.3 どちらでもビルドされないファイルがある

| ファイル | net48 | net10.0 |
|---|---|---|
| `Extensions/FIDO/{DataProvider,EnumFidoType,StoredCredential,WebAuthnHelper}.cs` | **✗ 列挙されていない**（#137） | ✓ |
| `Data/UserStore.cs` | ✓ | ✗ `Compile Remove` |
| `Data/{UserStoreCore,RoleStoreCore}.cs` | ✗ | ✓ |
| `Manager/**`（`Application{User,Role,SignIn}Manager`） | ✓ | ✗ `Compile Remove` |
| `Notifications/{EmailService,SmsService}.cs` | ✓ | ✗ `Compile Remove` |
| `Notifications/{IEmailSender,EmailSender,ISmsSender,SmsSender}.cs` | ✗ | ✓ |
| `Util/IdP/ExternalLoginStarter.cs` | ✓ | ✗ `Compile Remove` |
| `Properties/AssemblyInfo.cs` | ✓ | ✗ `Compile Remove` |
| `ViewModels/*TwoFactorAuthenticator*.cs`（TOTP 系 5 件） | ✗ | ✓ |

**→ `Extensions/FIDO/**` は net10.0 版だけがビルドする**（#137、12 節）。
**`Fido2` は 2.0.2 を最後に `netstandard2.0` を落としている**ので、
**net48 版では現行版を支えられない。**

**新規ファイルを足すときの注意:**
- .NET 側は SDK 形式なので**黙って含まれる**。net48 専用 API を使うなら `Compile Remove` が要る。
- net48 側は明示列挙なので**書かないと含まれない**。追加を忘れると「.NET では通るが net48 で
  型が見つからない」という形で出る。

---

## 3. ディレクトリと責務

| ディレクトリ | 中身 | 主なクラス |
|---|---|---|
| `Co/` | 設定と定数 | `Config`(1740 行) `Const` |
| `Data/` | ASP.NET Identity のストア実装とデータ アクセス | `CmnUserStore`(3089) `CmnRoleStore` `CmnStore` `UserStore`(net48) `UserStoreCore`/`RoleStoreCore`(.NET) `DataAccess` `EnumUserStoreType` `TraceDbProfiler` `CompositeDbProfiler` `StopUserStoreException` |
| `Entity/` | エンティティ | `ApplicationUser` `ApplicationRole` |
| `Extensions/Sts/` | **STS の拡張仕様**の実装と、その状態を持つもの | `DeviceAuthZProvider` `CibaProvider` `ClientRegistrationProvider` `RequestObjectProvider` `CmnDPoP` `CmnResponseObject`（JARM） `CmnLogoutToken`（Back-Channel Logout） `CmnDiscoveryEndpoint` `CmnRequestObjectEndpoint`（JAR・PAR） `CmnCibaEndpoint` `CmnLogoutEndpoint`（RP-Initiated Logout） `Saml2OAuth2DataProvider` |
| `Extensions/FIDO/` | WebAuthn（**net10.0 版だけ**。#137） | `WebAuthnHelper` `DataProvider` `StoredCredential` `EnumFidoType` |
| `Log/` | ロギングの façade | `Logging`（`ACCESS` / `SQLTRACE` ロガー） |
| `Manager/` | ASP.NET Identity の Manager（**net48 のみ**） | `ApplicationUserManager` `ApplicationRoleManager` `ApplicationSignInManager` |
| `Network/` | HTTP まわり | `WebAPIHelper` `CreateProxy` |
| `Notifications/` | メール / SMS / プッシュ通知 | `CmnEmail` `CmnSms` `FcmService`、net48 は `*Service`、.NET は `*Sender` |
| `Password/` | パスワード ハッシュ | `CustomPasswordHasher`（両系統の型を 1 ファイルに同居） |
| `Resources/` | 多言語リソース | `*.resx` / `*.ja.resx` の 10 組 |
| `SamlProviders/` | **STS（SAML2 仕様）**。ID 連携（SAML2）の SP 側も | `CmnEndpoints` `CmnSaml2Response` `CmnSamlMetadata` `IdFederationSaml2*` |
| `TokenProviders/` | **STS（OAuth2・OIDC 仕様）**。ID 連携（OIDC）の RP 側も | `CmnEndpoints` `CmnAccessToken` `CmnIdToken` `AuthorizationCodeProvider` `RefreshTokenProvider` `RevocationProvider` `IdFederationJwks` |
| `Util/Sts/` | **STS 関連の部品** | `Helper` `PPIDExtension` `UserClaims` `RateLimitProvider` `AuthFailureProvider` `SecretProtector` `IdTokenAudience` `OnlySts` |
| `Util/IdP/` | **IdP 関連の部品**（アカウント・サインイン・ID 連携の上流の登録） | `AccountLink` `UserCreationLock` `MailThrottle` `TwoFactorPushProvider` `AuthTimeCookie` `IdFederationStateCookie` `Saml2PendingRequestCookie` `IdFederationUpstreamProvider` `CheckRole` `CustomizedConfirmationProvider` `GetContentOfLetter` `UserIdentifier` |
| `Util/Test/` | **自己テスト・E2E のための部品**（本番の処理からは呼ばない） | `SelfTestClient` `TestClients` `TestFrontChannelLogoutBox` `TestLogoutTokenBox` |
| `ViewModels/` | 画面のモデル 32 件 | `BaseViewModel` ほか |

---

## 4. ASP.NET Identity のストア（Entity Framework を使わない）

**EF は使わず、Dapper による自前ストアを実装している。** 構造は 3 層。

```
[net48]                                  [.NET 10]
UserStore : IUserStore<...> ほか          UserStoreCore : IUserStore<ApplicationUser> ほか
        \                                /
         \                              /
          → CmnUserStore（3090 行）←──┘      … 実処理はここに集約
                    ↓
             CmnStore（Memory の実体 ＋ 子テーブル読み込み）
                    ↓
             DataAccess.CreateConnection() → Dapper
```

- `UserStore` / `UserStoreCore` は **インターフェイス実装のアダプタ**であり、
  中身は `CmnUserStore` の static メソッドを呼ぶだけ。**ロジックを足すなら `CmnUserStore` 側。**
- 実装済みインターフェイス（ファイル冒頭のコメントが一次情報）:
  `IUserStore` `IQueryableUserStore` `IUserPasswordStore` `IUserEmailStore` `IUserPhoneNumberStore`
  `IUserRoleStore` `IUserSecurityStampStore` `IUserLockoutStore` `IUserTwoFactorStore`
  `IUserAuthenticatorKeyStore` `IUserAuthenticationTokenStore` `IUserTwoFactorRecoveryCodeStore`
  `IUserLoginStore` `IUserClaimStore`
- ロール側も同じ形（`CmnRoleStore` ← `RoleStoreCore` / net48 は `UserStore` と同居）。
- **ロール名は「正規化した名前」で突き合わせる**（#257 で判明）。
  **Identity Core はストアに大文字化した名前を渡す**ので、`Roles.Name` と比べると
  **大文字小文字を区別するストア（`ora` / `npg`）で一致しない**
  （`CmnUserStore` の `RoleNameCol_*`。`root/14_TESTING.md`「4 つのストアの実測」）。
  **返す側（`GetRoles`）は生の名前**である。アプリは `Const.Role_*` と比べるため。
  **`RoleStoreCore` は `IRoleStore` と `IQueryableRoleStore`**（後者は #258 で追加）。
  **`RoleManager.Roles` は `IQueryableRoleStore` が無いと例外になる**ので、
  **ロールの管理画面と、利用者へのロール割り当てはこれが前提**である。

### 4.0 user store の例外 — 書き込みは握らない（#300）

**`CmnUserStore` / `CmnRoleStore` は、`catch` して `SQLTRACE` に書き、正常に戻っていた。**

| | いま |
|---|---|
| **書き込み**（`Create` / `Update` / `Delete` / `Add*` / `Remove*`。**16 か所**） | **投げ直す**（ログに書いた後で `throw;`） |
| 読み取り（`Find*` / `Get*`。**12 か所**） | **握って既定値を返す**（従来どおり） |

**書き込みを握ると、`IdentityResult` が成功になる。**
**画面はリダイレクトし、データは変わらない** — **「静かに失敗する」。**

**実例が 2 件出た。**

| | |
|---|---|
| **GDPR の消去が Oracle で効かない**（#299） | `LockoutEndDateUtc` に `DateTime.MaxValue` を入れて `ORA-01841`。**画面は成功に見えていた** |
| **PostgreSQL でクレームが 1 件も保存されない**（#300 で判明） | `AddClaim` の `INSERT` が**列 5 つに値 4 つ**（`42601`）。**構文の誤りなので 1 度も成功し得ない** |

**後者は、握るのを止めた途端に 6 件のテストが落ちて見つかった**
（`RT-140.*` / `SA-6.*`。**ID 連携がクレームを保存する経路**）。
**握っていた間は、通しが緑のまま「保存されていなかった」。**

> **`INSERT` の列数と値の数は、機械的に見られる。**
> **全コードを走査して、食い違っていたのはこの 1 か所だけだった**（実測）。

### 4.1 `ApplicationUser` の直列化は allow-list（OptIn）

**`ApplicationUser` を JSON にするのは 1 か所だけ**である
（GDPR の持ち出し : `ManageController.ReferGdprPersonalData` が返す `user.json`）。
**復元する経路は無い。**

**この型は `[JsonObject(MemberSerialization.OptIn)]` にしてある。**
**`[JsonProperty]` を付けたプロパティだけが出る。**

| | |
|---|---|
| 出す | `Id` `UserName` `Email` `EmailConfirmed` `PhoneNumber` `PhoneNumberConfirmed` `LockoutEnabled` `AccessFailedCount` `LockoutEndDateUtc` `TwoFactorEnabled` `Roles` `Logins` `Claims` `ClientID` `UnstructuredData` `CreatedDate` `PasswordChangeDate` |
| 出さない | **`PasswordHash`**（`[JsonIgnore]`）／**`SecurityStamp`**／**`TotpAuthenticatorKey`**（認証器の鍵）／**`TotpTokens`**（リカバリ コード）／**`DeviceToken`**（端末への宛先）／`NormalizedUserName` `NormalizedEmail`（派生値） |

> **消去（`DeleteGdprPersonalData`）は、行ごと消す**（#299）。
> **以前は属性を潰す実装**で、**`TotpAuthenticatorKey` / `TotpTokens` / `DeviceToken`**
> **（= ここで「出さない」と決めた値）は、潰す対象にも入っていなかった。**
> **行ごと消せば、この手の抜けは起こらない。**
> **外部キーが `ON DELETE CASCADE` なので、子の行も落ちる。**

> **既定で出す形（OptOut）にしないこと。**
> **プロパティを足すたびに、持ち出せる物が黙って増える**からである。
> **足すときは、それを利用者に渡してよいかを決めてから `[JsonProperty]` を付ける。**
>
> **E2E** : `RT-277.7` が、**資格情報の材料が入っていないこと**を名指しで測っている。

### 4.2 UserStore の 4 プロバイダ

`Config.UserStoreType`（`appSettings:UserStoreType`）で切り替わる。

| 設定値 | `EnumUserStoreType` | 接続文字列キー | 備考 |
|---|---|---|---|
| `mem` | `Memory` | — | `CmnStore` の `static List<>` 3 本。**プロセス内のみ。既定** |
| `sql` | `SqlServer` | `ConnectionString_SQL` | `Microsoft.Data.SqlClient`(.NET) / `System.Data.SqlClient`(net48) |
| `ora` | `ODPManagedDriver` | `ConnectionString_ODP` | `Oracle.ManagedDataAccess` |
| `npg` | `PostgreSQL` | `ConnectionString_NPS` | `Npgsql`。**`#if NETCORE` で囲まれており net48 では選べない** |

- 接続は必ず `DataAccess.CreateConnection()` を通す。`ProfiledDbConnection`（MiniProfiler）で
  `TraceDbProfiler` を挟み、SQL を `SQLTRACE` ロガーへ落としている。
- **DBMS ごとに識別子の引用規則が違う**（SQL Server は `[Roles]`、Oracle は `"Roles"`、
  PostgreSQL は `"roles"` と**小文字**）。SQL を足すときは 3 通り書くことになる。
  `DataAccess.IsDBMSInitialized()` がその最小例。
- DDL は `root/files/resource/MultiPurposeAuthSite/Sql/{sqlserver,oracle,pstgrs}/Create_UserStore.sql`。
  テーブルは 16 本（`Users` `Roles` `UserRoles` `UserLogins` `UserClaims` `TotpTokens`
  `AuthenticationCodeDictionary` `RefreshTokenDictionary` `CustomizedConfirmation`
  `Saml2OAuth2Data` `FIDO2Data` `DeviceAuthZData` `CibaData` `OAuth2Revocation`
  `RequestObject`）。**3 方言すべてを直すこと。**
  **`IssuedToken` は #321 で落とした**（発行した access_token を保存するだけで、どこからも読まれていなかった）。
  **既に配備された DB に残っている表は使われない**（消してよい）。
- Docker で DBMS を立てる一式は `container/Store/`（`docker-compose.yml` ＋ `0_CopyInitSql.ps1`）。
  `0_CopyInitSql.ps1` が上記 DDL を `container/Store/*/init/` へコピーし、**CRLF を LF に変換**する
  （Linux コンテナの初期化スクリプトが読むため）。

### 4.3 STS 専用モード（機能ロックダウン）

`Util/Sts/OnlySts` が、次の 3 つが**すべて false のとき**「STS 専用モード」と判定する。

```
Config.EnableSignupProcess / EnableEditingOfUserAttribute / EnableAdministrationOfUsersAndRoles
```

- `OnlySts.STSOnly_P`（bool）と `OnlySts.STSOnly_M()`（`StopUserStoreException` を投げる）の 2 形態。
- **呼び出しの多くはコメント アウトされている**（`//OnlySts.STSOnly_M();`）。
  「効いているつもり」で読まないこと。実際に効いている箇所を grep で確かめてから触る。
- **STS 専用モードは、利用者の情報のストアを、LDAP などの外のストアに切り替えて運用するためのモード**である（#595）。
  - **外のストアが受け持つのは、利用者が居るか・属性（利用者名・メアド）・パスワードの確かめだけ**（読むだけ）。差し込み口は `Data/IExternalUserDirectory`、
    **実装は設定 `ExternalUserDirectoryType` に型のアセンブリ修飾名を書いて差し替える**（レイトバインド。`Data/ExternalUserDirectory`。読めない型なら、両版の起動で止める）。**net10.0 は、サイトの `deps.json` に載らない bin の DLL（実装と、その依存）を、パスで読む**（`Type.GetType` だけでは引けず、差し替えた net10.0 版が起動で止まっていた。#643）。
    **空なら、既定の実装 `Data/AdministratorUserDirectory`**（設定の管理者だけを返す。識別子は `AdministratorUID` から決める固定の値。雛形のテスト用）
  - **MPAS の状態**（失敗の数え・ロックアウト・SecurityStamp・2FA・外部ログイン・ロール・クレーム・同意）は、**外のストアの識別子を Id にした MPAS の `Users` の行（影の行）と子の表に持つ**。
    **`FindById`・`FindByName`・`FindByEmail`・外部ログインの `Find` は、外のストアで引いてから影の行を返す**（`CmnUserStore.Shadow`。無ければその場で作り、属性は引くたびに外のストアの値で上書きする）。
    **外のストアに居なくなった利用者は引けない**（残った影の行を消すのは扱っていない）
  - **パスワードは外のストアで確かめる**（影の行はハッシュを持たない）。**照合する口は、両版の `UserManager` の `VerifyPasswordAsync` と ROPC**（`ExternalUserDirectory.CheckPassword`）。**照合する口を足したら、STS 専用モードの分岐も足す**
  - **止めたままのもの**：利用者の作成（公開の `Create`）・一覧と、ロールの作成・更新・削除・一覧（管理の機能）
  - **利用者の削除は止めない**（#596。GDPR の個人データの削除が 500 になっていた）。**消えるのは MPAS が持つ分**（影の行と子の表）で、外のストアの利用者は消さない。次に引けば、同じ Id で影の行が作り直される
  - **#595 までは、引くたびに新しい Id の利用者を作り、何も保管しなかった**ので、`sub` が毎回変わり、ロックアウトが効かず、サインアウトでセッションが終わらなかった。
    **#594 までは、`FindByEmail` だけがこの分岐を持たずに例外を投げ、`FindByName` は利用者名と比べなかったので、#151 の後は誰もサインインできなかった。**
    **引き方を足すときは、STS 専用モードの分岐もそろえる。** 測るのは `RT-594.1`・`RT-595.*`（`container/E2E` の `stsonly`）

---

## 5. 設定（`Co/Config.cs`）

**設定値の入口は 1 つ。全て `Config` の static プロパティで、`GetConfigParameter`（Open棟梁）を呼ぶ。**

```csharp
public static bool RequireUniqueEmail
    => Convert.ToBoolean(GetConfigParameter.GetConfigValue("RequireUniqueEmail"));
```

- net48 は `app.config` / `Web.config` の `<appSettings>`、.NET は `appsettings.json` の
  `"appSettings"` セクション。**キー名は両者で共通**なので、設定を足すときは**両方**に足す。
- `#if NETFX` で `Newtonsoft.Json` / `Microsoft.Extensions.Configuration` を切り替えている。
- 主な区分（`#region` の並び）: Proxy / IsDebug / UserStore / 事前登録ユーザ / Notification Provider /
  ログイン（ユーザ名・パスワード検証、ロックアウト、Cookie、2FA、外部ログイン）/ SecurityStamp /
  属性編集の可否 / FIDO / STS（証明書・SAML2・OAuth2）/
  機能ロックダウン / IDフェデレーション。

> **`Config` にプロパティを足したら、`_app.config` と `_appsettings.json`（テンプレート）にも
> 既定値を足すこと。** テンプレートを更新しないと、他の開発者の環境では `null` になる（6 節）。

---

## 6. 設定ファイルは 2 系統ある（**秘密情報の扱い**）

| 実ファイル | テンプレート | git |
|---|---|---|
| `../MultiPurposeAuthSite/MultiPurposeAuthSite/app.config` | `_app.config` | **実ファイルは `.gitignore`** |
| `../MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore/appsettings.json` | `_appsettings.json` | **実ファイルは `.gitignore`** |

- テンプレート側は `"[Please fill in this input item.]"` などのプレースホルダで、
  外部サービスの有効化フラグはすべて `false`。
- **実ファイル側には、実在する認証情報が入っている**（管理者アカウント、SMTP、Twilio、
  外部ログインの ClientSecret、`SaltParameter` など）。

> **エージェントの禁止事項:**
> - `app.config` / `appsettings.json` の**中身を報告やコミット メッセージに転記しない**。
> - これらを git 管理下へ戻さない（`.gitignore` を緩めない）。
> - 設定項目を増やすときは **`_app.config` / `_appsettings.json` を直し**、
>   実ファイルへの反映は人に依頼する。

---

## 7. OAuth2 / OIDC / SAML2 の実装

Open棟梁の `Touryo.Infrastructure.Framework.Authentication`（`OAuth2AndOIDCConst` /
`OAuth2AndOIDCParams` / `CmnClientParams` / `JwtAssertion` / `SAML2Client` ほか）の上に、
**認可サーバ側（AuthZ Server / STS）をスクラッチで実装**している。

### 7.1 中核

| ファイル | 役割 |
|---|---|
| `TokenProviders/CmnEndpoints.cs` ＋ `CmnEndpoints.*.cs`（partial。#294 で 11 ファイルに分割） | **本体。** 下の表のとおり、口ごとにファイルを分けてある。本体の `CmnEndpoints.cs` には、どの口からも使う公開の部品（redirect_uri の定数・CORS・エラー応答）と、分割の索引を置く |
| `TokenProviders/CmnAccessToken.cs` | アクセス トークンの生成（Claim 集合の組み立て → JWS 化）と検証 |
| `TokenProviders/CmnIdToken.cs` | id_token |
| `Extensions/Sts/CmnResponseObject.cs` | JARM（Response Object） |
| `TokenProviders/AuthorizationCodeProvider.cs` / `RefreshTokenProvider.cs` | code / refresh_token の保管（Memory or DBMS） |
| `TokenProviders/RevocationProvider.cs` | 失効させた access_token の jti（RFC 7009 の状態。`CmnAccessToken.VerifyAccessToken` が引く）。#321 で `Extensions/Sts` から移した。**access_token の `exp`（列 `ExpiresAt`）に 5 分の余裕を足した時刻を過ぎた記録を、100 回の記録ごとに消す**（#322） |
| `Util/Sts/Helper.cs`（1380 行） | **クライアント情報のレジストリ**。`OAuth2ClientsInformation` から client_secret / redirect_uri / JWK 公開鍵 / `tls_client_auth_subject_dn` / subject_types / client mode を引く。加えて各フローの WebAPI 呼び出しヘルパ（シングルトン、`GetInstance`） |
| `Util/Test/SelfTestClient.cs`（800 行） | **自己テスト（この実装が兼ねているクライアント）側の組み立て**（#246）。鍵を読み、JWT（Request Object / CIBA の要求 / `client_assertion`）を作る。`/ros`・`/par` は「組み立て → 預ける → 応答を解く」まで、CIBA と Device Authorization Grant は**ポーリングの通し**まで受け持つ。**IdP の処理からは呼ばない**（役割は `../MultiPurposeAuthSiteCore/ANALYSIS.md` 7 節） |
| `Extensions/Sts/DeviceAuthZProvider.cs` | Device Authorization Grant |
| `Extensions/Sts/CibaProvider.cs` | CIBA（FAPI）。FCM プッシュと連携 |
| `Extensions/Sts/SubjectIdProvider.cs` | **発行した `sub` の対応表**（#151 の段階 2）。`(Sector, UserId) → Sub` と、その逆引き。**`sub` を「導出」から「データ」に変える**ので、`subject_types` の既定や PPID の作り方を変えても**発行済みの `sub` が動かない** |
| `Extensions/Sts/RequestObjectProvider.cs` | Request Object の登録（`/ros`） |
| `Extensions/Sts/CmnDiscoveryEndpoint.cs` | `.well-known/openid-configuration` の生成（`OpenIDConfig`）。#321 で `CmnEndpoints` から移した |
| `Extensions/Sts/CmnRequestObjectEndpoint.cs` | Request Object（`RegisterRequestObject`。`/ros`）と PAR（`PushedAuthorizationRequest`）。#321 で `CmnEndpoints` から移した |
| `Extensions/Sts/CmnCibaEndpoint.cs` | CIBA の受付（`ReceiveCibaRequest` / `ValidateCibaAuthZReqParam`、jti の使い切り）。#321 で `CmnEndpoints` から移した |
| `Extensions/Sts/CmnLogoutEndpoint.cs` | RP-Initiated Logout（`ReceiveEndSessionRequest`）。#321 で `CmnEndpoints` から移した |
| `Util/Sts/JwtUtil.cs` | 登録された公開鍵（JWK）の読み書き（`EncodeRegisteredJwk` / `DecodeRegisteredJwk`）と、JWT の文字列クレームの読み出し（`StringClaimOf`）。#321 で `CmnEndpoints` から出した |
| `SamlProviders/CmnEndpoints.cs` | SAML2 の Request / Response |
| `Util/Sts/PPIDExtension.cs` | `subject_types`（`public` / `pairwise`）に応じた sub の生成。**既定は `public`**（#151 の段階 4。独自値は段階 5 で廃止） |

`CmnEndpoints` の分割（IDE では `CmnEndpoints.cs` の下に畳んで見える。`NetCoreLibrary.csproj` / `NetFxLibrary.csproj` の `DependentUpon`）:

| ファイル | 中身 |
|---|---|
| `CmnEndpoints.Authorize.cs` | 認可要求の検証（`ValidateAuthZReqParam` / `CheckRedirectUri` / `ResolveErrorRedirectUri`）、`max_age`、受け付ける grant / response_type、登録の grant_types / response_types、PKCE |
| `CmnEndpoints.AuthorizeResponse.cs` | 応答の生成（`CreateCodeInAuthZNRes` / `CreateAuthZRes4ImplicitFlow` / `CreateAuthNRes4HybridFlow`） |
| `CmnEndpoints.Token.cs` | Token エンドポイントの各グラント（`GrantAuthorizationCodeCredentials` / `GrantRefreshTokenCredentials` / `GrantResourceOwnerCredentials` / `GrantClientCredentials` / `GrantJwtBearerTokenCredentials` / `GrantDeviceAuthZ` / `GrantCiba`） |
| `CmnEndpoints.Revocation.cs` | 取り消し・照会（`RevokeToken` / `IntrospectToken`） |
| `CmnEndpoints.ClientAuthentication.cs` | クライアント認証（`ClientAuthentication`。secret・x509・device・assertion）、Basic の資格情報、登録された認証の方法、検証する側の alg |
| `CmnEndpoints.TokenIssuance.cs` | 発行の共通部品（利用者のロックアウト・`CheckClientMode`・DPoP・`CreateAccessTokenResponse`） |

**拡張仕様の分（JAR・PAR、CIBA、RP-Initiated Logout）と Discovery は、`Extensions/Sts` の別のクラスに移した**（#321。上の表）。
**partial のままフォルダだけを移さなかった**のは、partial は全ファイルが同じ名前空間でなければならず、フォルダ＝名前空間の決まりが崩れるため。
**本体の部品は `CmnEndpoints.` を付けて呼ぶ**（`ClientAuthentication` など）。**移した側だけが使う本体の部品は `internal` にした**（`CheckClientGrantType` / `AllowsVerifyingAlg`）。
**失効・照会（RFC 7009 / 7662）は OAuth 2.0 の仕様として本体に残した。**

### 7.2 対応しているグラント / 拡張

`Config` の `Enable*GrantType` で個別に有効・無効を切り替える。

- Authorization Code（PKCE 含む）／ Implicit ／ Hybrid
- Resource Owner Password Credentials ／ Client Credentials
- JWT Bearer Token Flow ／ Refresh Token
- Device Authorization Grant ／ CIBA
- Revocation ／ Introspection ／ UserInfo ／ JWK Set ／ Request Object ／ JARM
- FAPI1 / FAPI2（クライアント個別に `client_mode` で指定）
- SAML2（IdP 側）
- ID フェデレーション（`IdFederation*Endpoint` で別の汎用認証サイトへ委譲）

### 7.3 クライアント定義

`appSettings:OAuth2ClientsInformation` に **client_id をキーとした JSON 辞書**で持つ。

```json
"67d328bf...": {
  "client_secret": "...", "client_name": "TestClient",
  "redirect_uri_code": "test_self_code", "redirect_uri_token": "test_self_token",
  // "subject_types" を書かなければ public（既定。他は pairwise のみ）
  "client_mode": "fapi1",       // normal / fapi1 / fapi2 / device / fapi_ciba（省略時は normal。既知でない値は不正として拒否。#224）
  "jwk_rsa_publickey": "...", "jwk_ecdsa_publickey": "...",
  "tls_client_auth_subject_dn": "..."
}
```

- `test_self_code` / `test_self_token` は**自己テスト用の予約値**（`Const.TestSelfCode` ほか）。
  `IsLockedDownTestEndpoints` で本番時に閉じられる。
- この節は `../CommandLineTools/CreateClientsIdentity` で雛形を生成できる。

### 7.4 署名鍵

`root/files/resource/X509/` の `.pfx` / `.cer` を `CmnServerParams.RsaPfxFilePath` などで参照する。
JWK Set（`/jwkcerts` が返す `JwkSet.json`）は
`../CommandLineTools/CreateJwkSetJson` が `.cer` から生成する。
**証明書を差し替えたら JwkSet.json を作り直すこと。**

---

## 8. 通知（メール / SMS / プッシュ）

| | net48 | .NET 10 |
|---|---|---|
| メール | `Notifications/EmailService`（`IIdentityMessageService`） | `Notifications/EmailSender`（`IEmailSender`、DI 登録） |
| SMS | `Notifications/SmsService` | `Notifications/SmsSender`（`ISmsSender`、DI 登録） |
| 実体 | **`CmnEmail` / `CmnSms` は共通**（SMTP / Twilio） | 同左 |
| プッシュ | `Notifications/FcmService`（Firebase Admin SDK） | 同左（共通） |

- FCM は 2FA のプッシュ承認と CIBA の同意要求に使う。宛先は `Users.DeviceToken`
  （`../authentication_device` が `/SetDeviceToken` で登録する）。
- メール文面は `root/files/resource/MultiPurposeAuthSite/Txt/*.txt`（`.ja` 付きで日英）。
  読み出しは `Util/IdP/GetContentOfLetter`。

---

## 9. ロギング

`Log/Logging` が Open棟梁の `LogIF` を包む。**ロガー名は `"ACCESS"` と `"SQLTRACE"` の 2 つ。**

| メソッド | 出力先 | 制御 |
|---|---|---|
| `MyDebugTrace` / `MyDebugLogForEx` | `ACCESS` | `Config.IsDebug` で `Debug.WriteLine`、`Config.EnableDebugTraceLog` で `LogIF.DebugLog` |
| `MyDebugSQLTrace` / `MySQLLogForEx` | `SQLTRACE` | 同上 |

- log4net の構成は `appSettings:FxLog4NetConfFile`
  （既定は、net48 版が `C:/root/files/resource/MultiPurposeAuthSite/Log/SampleLogConf.xml`、net10.0 版が同じフォルダの `SampleLogConf.Core.xml`。
  **ファイル名だけが違い**、ログはどちらも `resource/MultiPurposeAuthSite/Log` に、net48 版は `ACCESS` など、net10.0 版は後ろに `_Core` を付けた `ACCESS_Core` などで出る（Open棟梁 の `_WS` と同じ流儀）。
  **同じファイルに書くと、後に開いた方が `<名前>.<日付>.log.<日付>.log` に書くので分けている**。#434）。
- **設定キー名は `EnableDebugTraceLog` に改名した**（以前は `Enabe` という綴りだった。#236）。
  **旧いキー名も読む**（`Config.RenamedKeys`）ので、配備済みの設定ファイルはそのままでも動く。
  直すなら `Config.cs` と `_app.config` / `_appsettings.json` を同時に。

---

## 10. 多言語リソース

`Resources/` に 10 組の `.resx`（既定＝英語）＋ `.ja.resx`。
`PublicResXFileCodeGenerator` で `*.Designer.cs` を生成している（`public` 可視性）。

`AccountController` `AccountViews` `AdminController` `AdminViews`
`ApplicationOAuthBearerTokenProvider` `ApplicationUserManager` `CommonViewModels`
`ManageController` `ManageViews` `SharedViews`

- **文言は必ずリソースへ。** Controller / View に直書きしない。
- net48 側は `.resx` / `.ja.resx` を `<EmbeddedResource Include>` で明示列挙している。
  **新しい resx を足したら `NetFxLibrary.csproj` に 2 行足すこと**（.NET 側は自動）。

---

## 11. 依存パッケージ

| | net48（`NetFxLibrary.csproj`、`PackageReference` 形式） | net10.0（`NetCoreLibrary.csproj`） |
|---|---|---|
| ORM | `Dapper` 2.1.66 | `Dapper` 2.1.66 |
| DB | `Oracle.ManagedDataAccess` 23.26.0 | `Microsoft.Data.SqlClient` 6.1.4 / `System.Data.SqlClient` 4.9.0 / `Npgsql` 10.0.1 / `Oracle.ManagedDataAccess.Core` 23.26.0 |
| 計測 | `MiniProfiler` 4.5.4 | `MiniProfiler.AspNetCore.Mvc` 4.5.4 |
| JSON | `Newtonsoft.Json` 13.0.4 | `Newtonsoft.Json` 13.0.4 |
| Identity | `Microsoft.AspNet.Identity.{Core,Owin}.ja` 2.2.4 / `Microsoft.Owin.Security.{Cookies,OAuth}` 4.2.3 | `Microsoft.AspNetCore.App`（FrameworkReference） |
| 暗号 | `System.IdentityModel.Tokens.Jwt` 8.15.0 | `BouncyCastle.NetCore` 2.2.1 |
| 通知 | `FirebaseAdmin` 3.4.0 / `Twilio` 7.14.0 | `FirebaseAdmin` 3.4.0 / `Twilio` 7.14.1 |
| FIDO | —（**落とした**。#137） | **`Fido2` 4.2.0** |
| Open棟梁 | `../OpenTouryoAssemblies/Build_net48/*.dll` を `HintPath` | `../OpenTouryoAssemblies/Build_netcore100/net10.0/*.dll` を `HintPath` |

**版が微妙にズレている**（`Twilio` 7.14.0 / 7.14.1 など）。揃えるかどうかは別途判断。
正確な値は csproj を直接見ること。

### 11.1 Open棟梁アセンブリは `ProjectReference` ではない

`OpenTouryo.{Public,Public.Security,Framework,Business}` は
`../OpenTouryoAssemblies/` を **`HintPath` で直接参照**する。
`OpenTouryoAssemblies/` は `.gitignore` 対象で、次のいずれかで用意する。

- `../3_BuildLibsAtOtherRepos.bat` … 指定タグ（`03-20`）の zip を取得してビルド＆コピー
- `../3_BuildLibsAtOtherReposInTimeOfDev.bat` … `develop` の zip で同上
- `mpas_dev.bat`（リポジトリ ルート）… 隣に clone 済みの OpenTouryo からビルド出力を xcopy

**`1_BuildAll.ps1` は、無ければ 2 番目（`develop`）を自動で呼ぶ。**

**Open棟梁を更新したら、必ずコピーし直してからビルドすること**（`-Libs Force`）。

---

## 12. 落とし穴 / 既知の不整合（作業前に把握しておく）

1. **`NetFxLibrary.csproj` の Release 構成に `NETFX` が無い**（2.1 節）。
   Release でビルドすると全ての条件コンパイルが .NET 側に落ちる。
2. **`ApplicationUser` / `ApplicationRole` は名前空間が系統で違う**（2.2 節）。
3. **`Extensions/FIDO/**` は net10.0 版だけがビルドする**（#137 で復活させた）。

   | | |
   |---|---|
   | **net10.0 版** | **`Fido2` 4.2.0 で WebAuthn が動く**。`FIDOServerMode` の既定は `webauthn` |
   | **net48 版** | **退役**。csproj に列挙していない。`_app.config` から設定キーも落とした |
   | **MsPass** | **退役**。`MsPassHelper.cs` / `msWebauthn.js` / `AddMsPassData.cshtml` / `Users.FIDO2PublicKey` 列を落とした |

   **net48 を落としたのは、動かないからでなく、現行版で支える手段が無いためである。**
   `Fido2` は **2.0.2 を最後に `netstandard2.0` を落としている**（3.0 以降は
   `net6.0` / `net8.0` / `net10.0`）。`WebAuthn.Net` / `Shark.Fido2` / `Rsk.AspNetCore.Fido` も
   **net8.0 以降だけ**なので、**代わりが居ない**（測定は #137 のコメント）。

   **`Config.FIDOServerMode` は `#if NETCORE` で囲んである。**
   net48 版から参照するとビルドで落ちる（それが正しい）。

   **以前のコードは「コメント アウトして保持」されていたが、そのままは動かない。**
   `uri.GetDomain()` / `uri.GetHost()` / `.ToEnum<T>()` といった**存在しない拡張メソッド**を
   呼んでいた（ビルド対象外だったため、誤りが表に出ていなかった）。

3-2. **外部ログインの Facebook / Twitter も、同じ「設定は在るが動かない」状態にした**（#249）。
   **動かないからではなく、維持コストが便益に見合わないため取り下げた。**
   - `../MultiPurposeAuthSiteCore` の `Startup.cs`、`../MultiPurposeAuthSite` の
     `App_Start/StartupAuth.cs` の**登録ブロックをコメント アウト**（＝スキームが登録されない）
   - net48 の `AccountController` / `ManageController` にあった
     **メアド取得の専用処理もコメント アウト**（Facebook は Graph の `/me`、
     Twitter は `api.twitter.com/1.1`）
   - `Network/WebAPIHelper.cs` の **`GetTwitterAccountInfo` もコメント アウト**
     （この 1 本のために OAuth 1.0a の署名を自前で組んでいた）
   - **設定キーとパッケージ参照は残してある**（戻せるように）。
     `true` にしても**登録がコメント アウトなので有効にならない**
   - **ログイン画面のボタンは自動的に消える**
     （`_ExternalLoginsListPartial.cshtml` が**登録済みスキームから生成**しているため）

   **残るのは Google と Microsoft Account。** この 2 つは
   **ClientId / ClientSecret を渡すだけで済み、専用処理を持たない。**
3-3. **Open棟梁 の `SymmetricCryptography.EncryptBytes` / `DecryptBytes` は使えない**（#140 の段階 2 で踏んだ）。
   `Public/Security/SymmetricCryptography.cs` の `GenerateKeyFromPassword`（**7 引数**）が、
   **「overloadへ」と書きながら自分自身を呼んでいる**（8 引数版＝`HashAlgorithmName` 付きではなく）。
   **無限再帰し、スタック オーバーフローでプロセスが落ちる。**

   ```
   Stack overflow.
   Repeated 16019 times:
      at Touryo.Infrastructure.Public.Security.SymmetricCryptography.GenerateKeyFromPassword(...)
      at Touryo.Infrastructure.Public.Security.SymmetricCryptography.EncryptBytes(Byte[], System.String)
   ```

   **`EncryptString` / `DecryptString` も同じ経路を通るので、対称鍵の API は丸ごと使えない。**
   **上流（OpenTouryo）の不具合。** こちらでは `Util/Sts/PPIDExtension` が
   **.NET の `Aes` を直接使う**ことで回避していた（#646 から、PPID は HMAC で作り、対称鍵の暗号を使わない。
   利用者ストアの秘密は、Open棟梁 の `AeadA256Gcm` を使う）。
   **例外ではなくプロセスが落ちる**ので、**ログにも 500 にも残らない**（`MpasSite.err.log` にだけ出る）。

4. **`Data/UserStore.cs` と `Data/UserStoreCore.cs` は薄いアダプタ。**
   実装を足すなら `CmnUserStore`。片方だけ直すと系統間で挙動がズレる。
5. **TOTP（Authenticator アプリによる 2FA）は .NET 側にしか無い。**
   `ViewModels/*TwoFactorAuthenticator*.cs` 5 件は net48 の csproj に載っていない
   （`../MultiPurposeAuthSite/ANALYSIS.md` 参照）。
6. **DBMS 3 方言の識別子引用が違う**（4.1 節）。SQL を足したら 3 つとも直す。
7. **`OnlySts.STSOnly_M()` の呼び出しは多くがコメント アウト済み。**
   STS 専用モードの効き方を前提にした変更をする前に、実際の呼び出しを grep すること。
8. **設定ファイルは実ファイルとテンプレートの 2 本立て**（6 節）。実ファイルは秘密情報を含む。
9. ~~**`EnabeDebugTraceLog` の綴り**~~ → **改名した**（`EnableDebugTraceLog`。#236。9 節）。
10. **`Password/CustomPasswordHasher.cs` は 1 ファイルに 2 つの型を持つ**
    （net48 用 `CustomPasswordHasher : IPasswordHasher` と
    .NET 用 `CustomPasswordHasher<TUser> : PasswordHasher<TUser>`）。
11. **`Notifications/` の命名が系統で違う**（`*Service` / `*Sender`）。共通処理は `Cmn*` 側。
12. ~~**`ViewModels/ErrorViewModel.cs` だけ Shift_JIS。**~~
    **✅ 直した（#304）。** **UTF-8 ＋ BOM にした**（中身は 1 文字も変えていない）。
    **`../MultiPurposeAuthSiteCore` 側の 2 件も同時に直した。**
    **新規ファイルは BOM 付き UTF-8 で作ること**（**走査で確かめられる** — `14_TESTING.md`）。
13. **`bin/` `obj/` が作業ツリーに残る。** `.gitignore` 済みだが、
    `bin\netfx\` と `bin\netcore\` の 2 系統が並ぶ点に注意。
14. **`Util/Sts/Helper.HttpClientBuilder` はクライアント証明書を `X509KeyStorageFlags.MachineKeySet` で読む**（両版。#294 のレビューで記録だけした）。
    **秘密鍵がマシンの鍵ストアに書かれ、プロセスが終わっても残ることがある**（読むたびに増える）。
    **net10.0 版は `EphemeralKeySet`（メモリだけに置く）に替えられる**か、検討の余地がある。
    **net48 版の `WebRequestHandler`（SChannel）は、ephemeral な鍵では TLS のクライアント認証ができない**ことがあるので、**同じには替えられない。**
    **替えるなら mTLS の E2E（`MPAS_CORE_MTLS`）で、両版の通しを回して確かめる。**
15. **`Util/Sts/Helper` のシングルトンは、型の初期化（`static` のフィールド）で作られる**（両版。#294 のレビューで記録だけした）。
    **コンストラクタがクライアント証明書（`ClientCertPfxFilePath` / `ClientCertPfxPassword`）を読む**ので、
    **パスやパスワードが誤っていると `TypeInitializationException` になり、以後 `Helper` を使う所がすべて落ちる**
    （**STS のほぼ全体が 500 になり、原因が内側の例外にしか出ない**）。
    **直すなら**、証明書を読むところだけを遅らせる（`Lazy<HttpClient>`）か、**読めなければ証明書なしで続けてログに残す**か、を決めてから。
    **黙って証明書なしにすると、mTLS の相手で失敗の理由が見えにくくなる**ので、どちらにするかは配備の都合で決める。

---

## 13. オンライン決済サービスの取り下げ（2026/10/09）

**もともとは SaaS 基盤にしたかった**ので、オンライン決済（Stripe / PAY.JP）を実装していた。
**現時点では認証基盤に注力する**ことにし、**維持の手間に見合わない**ため取り下げた。

**管理画面の「トークンを取る」（`GetOAuth2Token`）も、同時に落とした。**
**あれは、管理画面から決済の WebAPI（`/ChageToUser`）を呼ぶためのもの**で、
**決済が無くなれば、要らない。**

**管理画面の「SAML2 アサーションを取る」（`GetSaml2Assertion`）も、同時に落とした。**
**これは決済とは別のもの**である（#277 の段階 5 で足した）。
**落としたのは、自己テスト画面と重複する**ためである。
**SAML2 の代表プロファイルは、自己テスト画面に在る**（要求は Redirect と POST の 2 通り、応答は POST だけ。#445 で応答を Redirect で受ける 2 つを外した）。
**管理画面のボタンは「利用者自身のクライアント登録で流す」点だけが違っていた**が、
**その差に、画面を 2 つ持つだけの値は無いと判断した。**

> **`redirect_uri_saml` の管理画面用（`redirect_uri_saml_manage`）は、これで要らなくなった。**
> **受け口を自己テストと共用していた**ので、**もともと足していない。**

| 落としたもの | |
|---|---|
| 設定 | `EnableStripe` / `Stripe_PK` / `Stripe_SK` / `EnablePAYJP` / `PAYJP_PK` / `PAYJP_SK` / `CanEditPayment` / `ChageToUserWebAPI` / `OAuth2AuthorizationCodeGrantClient_Manage` |
| 口 | `/ChageToUser`（経路登録ごと）／`Manage` の `AddPaymentInformation` `ChargeByPaymentInformation` `RemovePaymentInformation` `GetOAuth2Token` `GetSaml2Assertion` `OAuth2AuthorizationCodeGrantClient` |
| 呼び出し | `WebAPIHelper` の決済 WebAPI、`Helper.CallOAuth2ChageToUserWebAPIAsync` |
| 画面 | `AddPaymentInformationStripe` / `AddPaymentInformationPAYJP` / `Manage/OAuth2AuthorizationCodeGrantClient`、`Manage/Index` の該当ブロック |
| 利用者属性 | **`Users.PaymentInformation`（列ごと）**。`ApplicationUser` / `CmnUserStore` の INSERT・UPDATE / DDL 3 本 |
| 記号 | `test_self_code_manage`（`redirect_uri_code` の既定は `test_self_code` に戻した） |

> **既存の DB には列が残る。** **`Create_UserStore.sql` は作り直す前提**なので、
> **使っている DB からは、手で落とすこと**（`ALTER TABLE ... DROP COLUMN`）。
> **残っていても動く**（`SELECT *` で読み、INSERT・UPDATE では触らない）。

## 14. エージェント向け作業チェックリスト

- [ ] `AGENTS.md` のポリシー遵守（**git 操作をしない**）
- [ ] 変更対象が net48 / net10.0 / 両方のどれか判定する
      （**net48 は `<Compile Include>` への追記、.NET は `<Compile Remove>` の要否**）
- [ ] 条件コンパイルは `#if NETFX` / `#else` の 2 分岐で書く。
      **Release で `NETFX` が定義されない問題を踏まないよう、net48 は Debug でビルドして確かめる**
- [ ] 実装は `Cmn*`（`CmnUserStore` / `CmnRoleStore` / `CmnEmail` / `CmnEndpoints`）に置く。
      `UserStore` / `UserStoreCore` はアダプタに留める
- [ ] 設定を足したら `Co/Config.cs` ＋ `_app.config` ＋ `_appsettings.json` の 3 点セット
- [ ] 文言はリソース（`Resources/*.resx` ＋ `*.ja.resx`）へ。
      **新規 resx は `NetFxLibrary.csproj` にも 2 行足す**
- [ ] SQL を足したら `sqlserver` / `oracle` / `pstgrs` の 3 方言すべて
- [ ] 新規 `.cs` にはヘッダ コメント（Apache License ＋ クラス名・日本語名・更新履歴）を付与。
      既存 `.cs` の変更時は更新履歴に 1 行追記
- [ ] public / protected メンバに日本語 `<summary>` を付与
- [ ] 新規 `.cs` は **BOM 付き UTF-8** で保存する
- [ ] ビルド確認:
      `dotnet build root/programs/MultiPurposeAuthSiteCore/MultiPurposeAuthSiteCore.sln`
      （net48 は MSBuild ＋ `../10_MultiPurposeAuthSite.bat`）
- [ ] **`app.config` / `appsettings.json` の中身を報告に転記しない**
