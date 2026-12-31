# ANALYSIS-IdP.configuration.md — 設定と登録の在りか、独自仕様

対象: `root/programs` の IdP / STS 実装（`CommonLibrary` ＋ 両版のサイト） / 最終更新: 2026-11-30（#399 で作成）

**どの値を、どこで持ち、どこから変えられるか**を、項目の側から引けるように書く。
設定の手順・既定値・経緯は [`../../13_CONFIGURATION.md`](../../13_CONFIGURATION.md)（一次情報。Issue ごとの経緯の順に並ぶ）にあり、本書はその地図である。
入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。標準からのズレは [`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md)。

- **本書は公開ファイルである。** 秘密の値・配備ごとの値は書かない（[`../../11_CODING.md`](../../11_CODING.md) 7 節）
- 本書の表は、2026-11-30 のコード（`Co/Const.cs`・`Util/Sts/Helper.Client*.cs`・`Extensions/Sts/ClientRegistrationProvider.*.cs`・両版の `Views/Manage/AddSaml2OAuth2Data.cshtml`・`Create_UserStore.sql`）を読んで作った

---

## 1. 全体の地図

| 何の値か | どこで持つか | 何で変えるか | 形 |
|---|---|---|---|
| **サーバ全体の設定（option）** | net10.0 は `appsettings.json`、net48 は `app.config`（環境変数で上書きできる。`13_CONFIGURATION.md` 2・3 節） | 設定ファイル | キーと値。**一部のキーは JSON の文字列**（3 節） |
| **クライアントの登録（metadata）** | **2 か所**：構成ファイルの `OAuth2ClientsInformation`（JSON）と、DB の `Saml2OAuth2Data` の行 | 構成ファイル／管理画面（`/Manage/AddSaml2OAuth2Data`）／動的登録（`/register`） | 2 節 |
| ID 連携の上流 IdP | **2 か所**：構成ファイルの `IdFederationUpstreams`（JSON）と、DB の `IdFederationUpstreams` | 構成ファイル／管理画面（`/IdFederationAdmin`） | `13_CONFIGURATION.md`「上流 IdP を n 件登録する」 |
| `software_statement` の発行者 | **2 か所**：構成ファイルの `SoftwareStatementIssuers`（JSON）と、DB の `SoftwareStatementIssuers` | 構成ファイル／管理画面 | `13_CONFIGURATION.md`「発行者は、DB ＋ 画面でも持てる」 |
| 利用者・ロール・外部ログイン・2FA | DB（`UserStoreType` が `mem` ならプロセスのメモリ） | サインアップ・管理画面・ID 連携 | 4 節 |
| STS の状態（認可コード・refresh_token・同意・`sub` の対応表・失効・DPoP の台帳など） | DB（同上） | 要求の処理だけ（人は変えない） | 4 節 |
| この配備の署名鍵 | ファイル（`JwkSet.json`・`.pfx`・`.cer`） | ファイルの置き換え | `13_CONFIGURATION.md`「署名鍵の入れ替え」・8 節 |

- **サーバ全体の設定は、MPAS が約 146 のキーを読む**（`Co/Config*.cs` の `GetConfigValue`。2026-11-30 に数えた）。**ほかに Open棟梁 の側が読むキーがある**（`CmnServerParams`：`IssuerId`・`RsaPfxPassword`・`RsaPfxFilePath`・`RequirePkceS256`・`PreviousSigningCerFilePaths`。`Co/Config.cs` の注記）。**MPAS のコードを grep しても見つからないキーがある**ことに注意する
- **改名したキーは、古い名前も読む**（`13_CONFIGURATION.md` 12 節。例 `IsLockedDownRedirectEndpoint` → `IsLockedDownTestEndpoints`）

---

## 2. クライアントの登録

### 2.1 2 か所の引き方

**構成ファイルの `OAuth2ClientsInformation` を先に引き、`client_id` が無ければ DB の `Saml2OAuth2Data` を引く**（`Helper.GetRegisteredValue` など。項目ごとに同じ順）。

| | 構成ファイル（`OAuth2ClientsInformation`） | DB（`Saml2OAuth2Data`） |
|---|---|---|
| 作り方 | 設定ファイルに書く（`client_id` は `CommandLineTools` の `CreateClientsIdentity.exe` で作る） | 管理画面・動的登録 |
| 変え方 | 設定ファイルを直して再起動 | 管理画面・動的登録の `PUT`（RFC 7592） |
| 形 | **クライアントごとに、文字列だけの辞書**（`Dictionary<string, string>`。真偽値・配列も文字列で書く。**net48 は JSON をまるごと 1 つの文字列で書く**） | 列（DDL で型と幅が決まる） |
| 所有者 | `owner`（**利用者名**） | `OwnerUserId`（**`Users.Id`**。利用者名を変えても切れない） |
| 識別の名前 `ClientName` | `client_name`（自己テスト・E2E が引く内部の名前。client_credentials の `sub` にもなる） | 所有者の利用者名 |
| 画面に出す名前 | `client_display_name` | `ClientDisplayName`（動的登録の `client_name`） |

- **同じ `client_id` が両方にあれば、構成ファイルが勝つ。DB の行は読まれない**（管理画面で直しても効かない）
- **管理画面・動的登録は、DB の行だけを扱う**（`ClientRegistrationProvider.*.cs` は `OAuth2ClientsInformation` を読まない）。構成ファイルのクライアントは、そこからは直せない
- **構成ファイルの値には、保存の前に確かめる段が無い**（起動時の確認 `ProductionCheck` も見ない）。形の誤りは、要求のときに初めて分かる。管理画面・動的登録の値は、保存の前に確かめる（動的登録のほうが厳しい。2.3）
- **構成ファイルの真偽値（`require_*`・`*_bound_access_tokens`）は `bool.TryParse` で読み、読めなければ false（強制しない）になる**（`Helper.GetRegisteredFlag`・`GetClientRequirePkce`）。`"yes"` のような書き間違いは、黙って緩い側に倒れる

### 2.2 項目の対応表

**標準の名前**は、RFC 7591 §2・OIDC Registration 1.0 §2 などのメタデータの名前。**構成ファイルのキーと DB の列は、標準の名前と違うことがある**（太字）。
「画面」は管理画面、「DCR」は動的登録。○ = 変えられる、— = 変えられない。

| 項目 | 標準の名前 | 構成ファイルのキー | DB の列 | 画面 | DCR | 備考 |
|---|---|---|---|---|---|---|
| 秘密 | `client_secret` | `client_secret` | `ClientSecret` | ○ | 発行するだけ | DB は暗号文（`UserStoreSecretPassword`。#297） |
| 戻り先（認可コード） | `redirect_uris` | **`redirect_uri_code`** | `RedirectUriCode` | ○ | ○ | **標準は 1 つの配列。MPAS は応答の種類で 2 列に分ける**（DCR は `response_types` で振り分ける）。空白区切りの n 件（#306） |
| 戻り先（token・id_token） | `redirect_uris` | **`redirect_uri_token`** | `RedirectUriToken` | ○ | ○ | 同上 |
| SAML2 の ACS URL | — | **`redirect_uri_saml`** | `RedirectUriSaml` | ○ | — | 独自。空白区切りの n 件（#463）。**先頭が既定**（要求に ACS URL が無いときに返す先） |
| ログアウトの戻り先 | `post_logout_redirect_uris` | **`post_logout_redirect_uri`**（単数・空白区切り） | `PostLogoutRedirectUri` | ○ | ○ | DCR は https に限る（#426） |
| Front-Channel Logout | `frontchannel_logout_uri` | 同じ | `FrontChannelLogoutUri` | ○ | ○ | `*_session_required` は受けるが持たない（常に `sid` を付ける） |
| Back-Channel Logout | `backchannel_logout_uri` | 同じ | `BackChannelLogoutUri` | ○ | ○ | |
| CORS のオリジン | — | **`web_origins`** | `WebOrigins` | ○ | — | 独自（#266） |
| 公開鍵（RSA） | `jwks` | **`jwk_rsa_publickey`** | `JwkRsaPublickey` | ○ | ○（`jwks` から） | **標準は JWK Set。MPAS は RSA 1 本・EC 1 本の 2 列** |
| 公開鍵（EC） | `jwks` | **`jwk_ecdsa_publickey`** | `JwkECDsaPublickey` | **—** | ○（`jwks` から） | **管理画面に欄が無い** |
| 鍵の URL | `jwks_uri` | `jwks_uri` | `JwksUri` | ○ | ○ | `jwks` と排他（#309） |
| mTLS の Subject DN | `tls_client_auth_subject_dn` | 同じ | `TlsClientAuthSubjectDn` | ○ | ○ | 完全一致 |
| 認証の方法 | `token_endpoint_auth_method` | 同じ | `TokenEndpointAuthMethod` | ○ | ○ | 空なら秘密の 2 つ |
| `client_assertion` の alg | `token_endpoint_auth_signing_alg` | 同じ | `TokenEndpointAuthSigningAlg` | ○ | ○ | 空なら絞らない（#262） |
| Request Object の alg | `request_object_signing_alg` | 同じ | `RequestObjectSigningAlg` | ○ | **—** | **DCR では受けない**（無視） |
| id_token の alg | `id_token_signed_response_alg` | 同じ | `IdTokenSignedResponseAlg` | ○ | ○ | 既定は RS256（FAPI の登録は ES256。#394） |
| JARM の alg | `authorization_signed_response_alg` | 同じ | `AuthorizationSignedResponseAlg` | ○ | ○ | #370 |
| `sub` の種別 | `subject_type` | **`subject_types`**（複数形） | `SubjectTypes` | ○ | ○ | 既定は `public` |
| pairwise の Sector | `sector_identifier_uri` | 同じ | `SectorIdentifierUri` | **—** | ○ | **管理画面に欄が無い**（#364） |
| 外部の `request_uri` | `request_uris` | 同じ | `RequestUris` | **—** | ○ | **管理画面に欄が無い**（#374） |
| scope | `scope` | 同じ | `Scopes` | ○ | ○ | 空なら絞らない（#198） |
| グラント | `grant_types` | 同じ | `GrantTypes` | ○ | ○ | 空なら絞らない。**既定の `authorization_code` は DCR で作るときだけ書き込む** |
| 応答の種類 | `response_types` | 同じ | `ResponseTypes` | ○ | ○ | 要素の中の空白は `+` |
| クライアント モード | — | **`client_mode`** | `ClientMode` | ○ | **—**（常に `normal`） | 独自。**FAPI の登録（`fapi1`・`fapi2`・`fapi_ciba`）は、管理画面か構成ファイルでしか作れない**。DCR の `PUT` は下げない |
| PKCE を必須に | — | **`require_pkce`** | `RequirePkce` | ○ | — | 独自（#221） |
| PAR を必須に | `require_pushed_authorization_requests` | 同じ | `RequirePar` | ○ | ○ | DCR の `PUT` は緩めない（現行と要求の OR。#346） |
| 署名した Request Object を必須に | `require_signed_request_object` | 同じ | `RequireSignedRequestObject` | ○ | ○ | 同上 |
| DPoP で縛る | `dpop_bound_access_tokens` | 同じ | `DPoPBoundAccessTokens` | ○ | ○ | 同上 |
| MTLS で縛る | `tls_client_certificate_bound_access_tokens` | 同じ | `TlsCertBoundAccessTokens` | ○ | ○ | 同上 |
| 画面に出す名前 | `client_name` | **`client_display_name`** | `ClientDisplayName` | ○ | ○ | **構成ファイルの `client_name` は識別の名前で、別物**（#430） |
| `logo_uri`・`policy_uri`・`tos_uri` | 同じ | 同じ | `LogoUri`・`PolicyUri`・`TosUri` | ○ | ○ | 承認の画面に出す（https だけ。#427） |
| `client_uri`・`contacts`・`software_id`・`software_version` | 同じ | — | 同じ名前の列 | ○ | ○ | 保存して返すだけ |
| 管理用トークン | `registration_access_token` | — | `RegistrationAccessToken`（ハッシュ） | — | 発行するだけ | RFC 7592 |
| 所有者 | — | `owner`（利用者名） | `OwnerUserId` | — | 決まる | #307 の段階 5 |

**横に読むと分かること**

- **管理画面と DCR で変えられる項目が違う。** 管理画面だけ：`client_mode`・`require_pkce`・`web_origins`・SAML2 の ACS URL・Request Object の alg。DCR だけ：EC の公開鍵・`sector_identifier_uri`・`request_uris`・`software_statement`
- **DCR で作った登録の「DCR だけ」の項目は、管理画面で開いて保存しても消えないか**は、まだ確かめていない（`ANALYSIS-IdP.implementation.md` で見る）
- **標準の名前と保存の名前が違う項目**（太字）は、構成ファイルを手で書く人が間違えやすい。**DCR の応答は標準の名前で返す**（`ClientRegistrationProvider.Response.cs`）

### 2.3 確かめ方の差

| | 構成ファイル | 管理画面 | 動的登録 |
|---|---|---|---|
| URL の形 | 確かめない | 絶対 URI など | 絶対 URI・フラグメント禁止・スキーム（`post_logout_redirect_uris` は https、`redirect_uris` は問わない（RFC 8252 のカスタム スキーム）、ほかの URI の項目は http・https。#459）・行き先のアドレス（`jwks_uri`・`sector_identifier_uri`・`backchannel_logout_uri`）。OS によらない形（#437） |
| 画面に出す名前 | 確かめない（出す側で、見えない文字を含む名前を出さない） | 同左 | 文字列・見えない文字・256 文字（#430） |
| alg・方法の値 | 確かめない | 選択肢から選ぶ | 一覧にない値は断る（`invalid_client_metadata`） |

**確かめていない値は、出す側（画面・応答）で絞る**（`ClientDisplay`・`FrontChannelLogout.ToContinueUrl`・form_post の画面。function.md の C-74・C-77 の行）。

---

## 3. JSON で持つ値（スキーマの定義が無いもの）

**DDL は列の型と幅を決めるが、JSON の中身には定義が無い。** 形はコードの型（`Dictionary<string, string>` など）と、`13_CONFIGURATION.md` の例だけが決める。

| 値 | 場所 | 中身の形を決めるもの | 気をつけること |
|---|---|---|---|
| `OAuth2ClientsInformation` | 設定 | `Dictionary<string, Dictionary<string, string>>`（`Config.Sts.Features.cs`） | **値は全部文字列**。net48 は JSON をまるごと文字列で書く。**キーの綴りを誤っても黙って既定値になる** |
| `IdFederationUpstreams` | 設定 | `Config.IdFederation.cs` の型 | 同じ項目を DB の列でも持つ |
| `SoftwareStatementIssuers` | 設定 | `Config.Sts.Features.cs` の型 | 同上 |
| `UserClaimsMapping` | 設定 | `Dictionary<string, string>`（クレーム名 → 入れ物のキー） | 広告（`claims_supported`）もここから作る（#230） |
| `Users.UnstructuredData` | DB | 標準クレームの入れ物（`13_CONFIGURATION.md`「標準クレームを返す」） | **型は入れた側の JSON が決める**。管理画面で入れられるのは一部だけ |
| `FIDO2Data` の資格情報 | DB | `StoredCredential`（`Extensions/FIDO/DataProvider.cs`） | |
| `DeviceAuthZData`・`CibaData` の要求 | DB | `Dictionary<string, string>`（`DeviceAuthZProvider`・`CibaProvider`） | |
| 預けた Request Object（PAR・`/ros`） | DB（`RequestObject`） | Request Object の payload | **日付に変えない読み方で読む**（#403） |
| `JwkSet.json` | ファイル | JWK Set（RFC 7517） | 置き換えの瞬間に読めないことがある（history の B-13） |

---

## 4. UserStore と STS の状態（DB）

**表の定義は `files/resource/MultiPurposeAuthSite/Sql/<方言>/Create_UserStore.sql`**（SQL Server・Oracle・PostgreSQL。`UserStoreType=mem` はメモリ）。3 方言の一致は `CompareDdl.ps1` で確かめる（`QUALITY.md` 1 節の `Data`）。

| 区分 | 表 | 中身 |
|---|---|---|
| IdP（利用者） | `Users`・`Roles`・`UserRoles`・`UserLogins`・`UserClaims`・`TotpTokens`・`FIDO2Data`・`CustomizedConfirmation`・`AuthFailure` | 利用者・ロール・外部ログイン・2FA・WebAuthn・確認のコード・失敗の数え |
| STS（登録） | `Saml2OAuth2Data`・`IdFederationUpstreams`・`SoftwareStatementIssuers` | 2 節・1 節 |
| STS（状態） | `AuthenticationCodeDictionary`・`RefreshTokenDictionary`・`ConsentGrant`・`SubjectIdentifier`・`SessionClient`・`DeviceAuthZData`・`CibaData`・`OAuth2Revocation`・`RequestObject`・`UsedOnce`（使い切りの記録の汎用の表。#585。#587 で `ClientAssertion`・`DPoPProof` の記録を移し、2 つの表を消した） | 要求の処理が書き、期限で消す |

- **`Users` は ASP.NET Identity の形に、MPAS の列（`UnstructuredData`・`DeviceToken`・`ConcurrencyStamp` など）を足したもの**。**クライアントの所有者は `Users` ではなく `Saml2OAuth2Data.OwnerUserId` が持つ**（#307 の段階 5-a で `Users.ClientID` を落とした）
- **DDL を変えたら、配備済みの DB への手順を `13_CONFIGURATION.md` に書く**（`QUALITY.md` 4 節「DB」）

### 4.1 STS 専用モード（利用者の属性を外のストアに置く配備。#594・#595・#582）

**`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` を 3 つとも false にすると、STS 専用モードになる**（`Util/Sts/OnlySts`）。
**既存の利用者のストア（LDAP など）を連携するだけの上流**（ハイブリッド IdP の上流）として使う配備で、**利用者の属性とパスワードは外のストアが持ち、MPAS の状態は MPAS の表に持つ。**

| 区分 | どこで持つか | STS 専用モードでの扱い |
|---|---|---|
| 利用者の属性（利用者名・メアド・確かめ済み）・パスワード | **外のストア**（差し込み口 `IExternalUserDirectory`。設定 `ExternalUserDirectoryType` に型のアセンブリ修飾名を書く。空なら設定の管理者だけを返す既定の実装 `AdministratorUserDirectory`） | **MPAS からは書かない。** 引くたびに、影の行へ写す（外のストアの値が正）。パスワードは外のストアで確かめる（画面・ROPC） |
| 利用者の状態（失敗の数え・ロックアウト・SecurityStamp・2FA の設定） | **`Users` の行（影の行）**。Id は外のストアの識別子（38 文字まで） | **書く**（無ければ、引いたときに作る）。**利用者の作成（公開の口）・一覧は止める。** **削除（GDPR の個人データの削除）は、影の行と子の表を消す**（外のストアは消さない。次に引けば作り直す。#596） |
| 同意・外部ログイン・クレーム・ロール・2FA のトークン | `ConsentGrant`・`UserLogins`・`UserClaims`・`UserRoles`・`TotpTokens` | **読み書きする**（影の行の子の表）。**ロールの作成・更新・削除と一覧は止める**（管理の機能） |
| STS の状態（認可コード・refresh_token・`sub` の対応表など） | 4 節の表 | 通常のモードと同じ。**refresh_token は利用者の SecurityStamp に結び付ける**（#595） |
| 閉じる画面 | — | **利用者の登録・属性の編集（`Manage`）・管理の画面（利用者・ロール・ID 連携の上流・`software_statement` の発行者）**。同意の記録・GDPR の画面は開く（`RT-582.3`） |

- **#595 までは、利用者を引くたびに新しい Id で作り直し、何も保管しなかった**（`sub` が変わる・ロックアウトが効かない・サインアウトでセッションが終わらない）
- **外のストアの実装（LDAP など）は、製品には持たない**（配備で書く）。**LDAP のサンプル（`root/programs/Samples/LdapUserDirectory`。#641）を置き、E2E の `stsldap` で使う。** **引数は外から来た値**なので、実装はフィルタ・DN に入れるならエスケープし（サンプルは RFC 4515 §3）、1 人に決まらなければ居ないとする（`IExternalUserDirectory` の XML コメント）。**MPAS は、空のパスワードを実装へ渡さない**（#641。認証なしの bind を許す LDAP サーバ（RFC 4513 §5.1.2）に対して、空のパスワードが通らないように）
- **既定の実装の識別子は `AdministratorUID` から決まる**ので、`AdministratorUID` を変えると別の利用者になる（`13_CONFIGURATION.md`）
- 測るテスト：`RT-594.1`・`RT-595.*`・`RT-582.*`（`container/E2E` の `stsonly`。`14_TESTING.md`）、`RT-641.4`〜`.8`（LDAP の利用者を引く `stsldap`。#641）

---

## 5. サーバ全体の設定（option）と、登録（metadata）の重なり

**同じ強制を、サーバ全体と登録の両方で掛けられる項目がある。** どちらかが立っていれば効く（OR。**登録はサーバが締めたものを緩められない**。`GetClientRequirePkce` の注記）。

| 強制 | サーバ全体（option） | 登録（metadata） |
|---|---|---|
| PKCE を必須に | `RequirePkce` | `require_pkce`（独自） |
| PKCE は S256 だけ | `RequirePkceS256`（**Open棟梁 の側が読む**） | — |
| PAR を必須に | `RequirePushedAuthorizationRequests`（Discovery にも出る） | `require_pushed_authorization_requests` |
| 署名した Request Object を必須に | `RequireSignedRequestObject`（同上） | `require_signed_request_object` |
| DPoP・MTLS で縛る | — | `dpop_bound_access_tokens`・`tls_client_certificate_bound_access_tokens`（**fapi1・fapi2・fapi_ciba の登録は項目によらず必須**。#429・#499・#502） |
| 審査した `software_statement` だけ登録させる | `RequireSoftwareStatement` | — |

- **グラントを開ける設定（`Enable*GrantType`）で閉じたグラントは、Discovery に出ず、動的登録の `grant_types` でも受けない**（`CmnEndpoints.SupportedGrantTypes`）。構成ファイル・管理画面の登録との組み合わせは `ANALYSIS-IdP.testcase.md` で確かめる
- **テスト用の口は `IsDebug` と `IsLockedDownTestEndpoints` の 2 つで閉じる**（`QUALITY.md` 1 節の `Util.Test`。history の C-75）。本番の確かめ方は `13_CONFIGURATION.md` 11 節

---

## 6. 本書の直し方

- **登録の項目・列・設定のキーを足したら、2.2 の表に行を足す**（構成ファイル・DB・画面・DCR のどこで変えられるか）
- 手順・既定値・経緯は `13_CONFIGURATION.md` に書き、本書には書かない（二重に持たない）
