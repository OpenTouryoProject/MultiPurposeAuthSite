# ANALYSIS-IdP.configuration.md — 設定と登録の在りか、独自仕様

対象: `root/programs` の IdP / STS 実装（`CommonLibrary` ＋ 両版のサイト） / 最終更新: 2027-01-02（#657 で 2.4 節の利用者名の行と 8 節のログの行を直した。#600 で 2.4 節（利用者の項目の確かめ）と 8 節（データの分類と保護）を足した。2027-01-01：#599 で 6 節（認可の規則）・7 節（暗号の目録）を足した。2026-11-30：#399 で作成）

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

### 2.4 利用者の項目の確かめ（#600）

**利用者の項目は、受けるすべての口で、同じ確かめを掛ける**（OWASP ASVS 5.0.0 2.1.1・2.2.1。`QUALITY.md` 4 節）。口ごとの表は #629 の横展開で作り、#629・#640 の後の状態に直した。

| 項目 | 確かめ | サインアップ | 利用者の管理画面 | 管理者の作成・編集・一括取り込み | 外部ログイン・ID 連携（上流の値） |
|---|---|---|---|---|---|
| 利用者名 | `@` を禁じる（`UserIdentifier.IsValidUserName`。サインインは `@` を含めばメアドで引く。#151） | ○ | ○（`ChangeUserName`。#629） | ○（取り込みは行ごとに `UserImport`。#640） | ○（`NewUserNameFromExternal`） |
| 利用者名 | 制御文字（C0・DEL・C1・U+2028・U+2029）を禁じる（`UserIdentifier.IsValidUserName`。操作ログの偽造を防ぐ。#657） | ○ | ○ | ○ | ○（メアドの「@」より前も。通らなければ作らない） |
| 利用者名 | 長さ（`Const.MaxLengthOfUserName` の 64 文字。#516） | ○ | ○ | ○ | ○ |
| メアド | 形（`[EmailAddress]`）・長さ（`Const.MaxLengthOfEmail` の 256 文字。#515） | ○ | ○（`ChangeEmail`） | ○ | 長さ ○（`IsWithinMaxLengthOfEmail`）。形は上流を信頼する |
| メアド | 一意・空を断る（`RequireUniqueEmail = true`。利用者の管理の部品が見る） | ○ | ○ | ○ | ○ |
| メアド | ID 連携の上流で管理するドメイン（`email_domains`）を断る（#639・#641） | ○ | ○（`AccountLink.MayChangeEmail`） | — | —（上流の戻りは `MaySignInByIdFederation`） |
| 電話番号 | E.164 にそろえる（`PhoneNumberFormat`。#479） | — | ○（`AddPhoneNumber`・`VerifyPhoneNumber`） | —（項目が無い） | — |
| パスワード | 長さ（`Const.MaxLengthOfPassword` の 100 文字）・よく使われる語と文脈の語（`PasswordDenyList`。#567。利用者の管理の部品の口を通す） | ○ | ○（`ChangePassword`・`SetPassword`） | ○ | — |

- 失念・リセットの画面のメアドは、引くためだけに使い（保存しない）、引く口の幅の確かめ（#515）で守る
- 利用者の管理の部品の、利用者名の文字の制限（net10.0 の `AllowedUserNameCharacters`、net48 の `AllowOnlyAlphanumericUserNames`）は、雛形の既定では絞らない。`@` と制御文字を断るのは `IsValidUserName` だけである
- **項目を受ける口を足したら、この表に行か列を足し、同じ確かめを掛ける**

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

## 6. 認可の規則（誰が、どの口で、どの物・項目を扱えるか）

**OWASP ASVS 5.0.0 の 8.1.1・8.1.2 が求める、機能・データ・項目の単位の認可の規則**（#599。脅威の一覧の `THR-ASVS-8.*`）。2027-01-01 に両版のコントローラを読んで書いた。
**判定はすべてサーバの側で行う。** 画面のメニューの出し分け（`canShowAdminScreen`）は表示だけである。

**ロール**は `SystemAdmin`・`Admin`・`User` の 3 つ（種データ。`13_CONFIGURATION.md` の `admin` の行）。

### 6.1 機能とデータの単位

| 口 | 扱える者（機能の単位） | 閉じる設定 | 扱える物（データの単位） |
|---|---|---|---|
| 管理画面 `/UsersAdmin`・`/RolesAdmin`・`/IdFederationAdmin`・`/SoftwareStatementAdmin` | `SystemAdmin` のロールを持つ利用者（全アクションの門番。net10.0 は `AuthorizeAsync`、net48 は `Authorize()`） | `EnableAdministrationOfUsersAndRoles` | 配備全体の物（利用者・ロール・ID 連携の上流・`software_statement` の発行者）。一括取り込みは、管理のロールを付けない（#640） |
| クライアントの登録の画面 `/Manage/Saml2OAuth2DataList`・`AddSaml2OAuth2Data`・`RemoveSaml2OAuth2Data` | `SystemAdmin` か `Admin` のロールを持つ利用者 | `CanEditSaml2OAuth2Data`・`EnableEditingOfUserAttribute` | **自分が所有者の登録だけ**（所有者で照合する。在るが他人の物と、無い物を撃ち分けない。`RT-277.10`） |
| 利用者の管理画面 `/Manage/*`（上の行のほか） | サインインした利用者 | 項目ごとの `CanEdit*`・`EnableEditingOfUserAttribute` | **サインインしている利用者の物だけ**（利用者の識別子を受けない。メアドの確認の口 `EmailConfirmation` は受けるが、サインインしている利用者と一致しなければ断る。セッションの終了は、その利用者の記録の中で指紋で引く。`RT-579.4`）。認証の要素とセッションを変える操作は、今のパスワードを確かめる（#568・#579）。ID 連携の上流の `email_domains` の利用者は、パスワードの設定・メアドの変更などを断る（#639・#641） |
| 動的登録 `/register` | `client_registration` の scope のアクセス トークン | 動的登録の設定（`13_CONFIGURATION.md`） | 作る登録の所有者は、トークンの利用者（client_credentials のトークンなら、そのクライアントの所有者。`RT-307.22`） |
| 登録の管理 `/register/{client_id}`（RFC 7592） | その登録の `registration_access_token` | 同上 | **その登録だけ**（ほかの登録のトークン・動的登録の scope のトークンでは触れない。`RT-307.12`） |
| トークンの口 `/token`・`/par`・`/ros`・`/ciba_authz`・`/device_authz`・`/revoke`・`/introspect` | 認証したクライアント（登録種別と経路ごとに許す証明は `ClientModePolicy`。公開クライアントは #506〜#508） | — | **そのクライアントに出した物だけ**（認可コード・`auth_req_id`・`device_code`・失効と照会のトークン。`RT-245.2`・`RT-387.1`・`EX-2.3`） |
| 資源の口 `/userinfo` | `openid` の scope を持つ、利用者のアクセス トークン（縛りも確かめる） | — | トークンの利用者だけ（クライアントのトークンは利用者に結び付けない。`CmnAccessToken.UserOf`。#544） |
| 認証デバイスの口 `/SetDeviceToken`・`/ciba_result`・`/2fa_result` | `AuthenticationDeviceClientIds` のクライアントに出した、利用者のアクセス トークン | `AuthenticationDeviceClientIds` | トークンの利用者宛ての要求だけ（`EX-8.4`）。プッシュの 2FA は、通知を出したサインインの試みに結び付ける（#560） |
| 認可の口 `/authorize`・SAML2 の IdP の口 | サインインした利用者（と同意） | — | サインインしている利用者の Assertion・認可だけ（`id_token_hint`・SAML2 の `Subject` で名指しされた利用者と照らす。#476・#537） |
| テスト用の口（`TestResource`・`api/values`・種データの口） | — | `IsDebug`・`IsLockedDownTestEndpoints`（両方で閉じる。#425） | — |

### 6.2 項目の単位

| 物 | 項目 | 変えられる者 |
|---|---|---|
| 利用者 | 利用者名・メアド | 本人（利用者の管理画面。確認のメールを経る）、`SystemAdmin`（`UsersAdmin`。`[Bind]` で受けるのは `Id`・`Name`・`Email` とロールだけ） |
| 利用者 | ロール | `SystemAdmin` だけ（`UsersAdmin`・`RolesAdmin`）。一括取り込みは `SystemAdmin`・`Admin` を付けない（#640） |
| 利用者 | パスワード・2FA・パスキー・電話・外部ログイン | 本人だけ（今のパスワードを確かめる操作がある。#568） |
| 利用者 | `Id`・SecurityStamp・パスワードのハッシュ・ロックアウトの数え | サーバだけ |
| クライアントの登録 | 所有者（`OwnerUserId`） | サーバだけ（画面はサインインしている利用者、動的登録はトークンの利用者） |
| クライアントの登録 | 登録種別（`client_mode`） | 画面（`SystemAdmin`・`Admin`）だけ。**動的登録は `normal` に決める**（FAPI の登録は鍵・証明書の登録を要する） |
| クライアントの登録 | `client_id`・`client_secret`・`registration_access_token` | サーバが作る（画面は作り直しのボタン。`client_secret` は 256 ビットの乱数。**`registration_access_token` は動的登録だけが作り、画面の POST に足しても受けない**。#648） |
| クライアントの登録 | EC の公開鍵・`sector_identifier_uri`・`request_uris` | 動的登録か構成ファイルだけ（**画面に欄が無く、画面の POST に足しても受けない**。更新は現行の行から持ち越す。#364・#374・#648） |
| `/userinfo` の応答 | クレーム | トークンの scope の分だけ出す（`profile`・`email`・`phone`・`address`・`roles`。`TC-6.5`） |

- **口・ロール・登録の項目を足したら、この節の表を直す**（9 節）

---

## 7. 暗号の目録（鍵・alg・証明書と、使う所）

**OWASP ASVS 5.0.0 の 11.1.2 が求める暗号の目録**（#599。脅威の一覧の `THR-ASVS-11.*`）。**鍵の値・パスワードは書かない**（設定のキーの名前だけ）。
判定の基準は ASVS の付録 C（承認 A・Legacy L・禁止 D）。

### 7.1 この配備が持つ鍵と秘密

| 鍵・秘密 | 設定のキー | 方式 | 使う所 | 使わない所 |
|---|---|---|---|---|
| 署名の鍵（RSA。alg ごとに 1 本） | `RsaPfxFilePath`（RS256）・`Rs384PfxFilePath`・`Rs512PfxFilePath`・`Ps256PfxFilePath`・`Ps384PfxFilePath`・`Ps512PfxFilePath`（と各 `*Password`・`*CerFilePath`） | RS256〜RS512（PKCS#1 v1.5。付録 C では D。OIDC Core 1.0 §15.1 が RS256 を求める）・PS256〜PS512（A） | 出す JWT（id_token・アクセス トークン・JARM・ログアウトのトークン）の署名。SAML2 の署名は RS256 の鍵 | **1 つの鍵を 2 つ以上の alg に使わない**（#571。`ProductionCheck` が警告する） |
| 署名の鍵（EC） | `EcdsaPfxFilePath`（ES256）・`Ecdsa384PfxFilePath`・`Ecdsa512PfxFilePath` | ES256・ES384・ES512（A） | 出す JWT の署名（FAPI の登録の既定は ES256。#394） | 同上 |
| 公開する鍵の集まり | `JwkSet.json` | JWK Set | `jwks_uri` で公開し、自分が出したトークンの検証にも使う（`kid` と `alg` で引く） | 要求のたびに読み直さない（#407） |
| ID 連携の SP・RP の役の署名の鍵 | `SpRp_RsaPfxFilePath`（上流の行の `signing_pfx_file_path` で上流ごとに替えられる） | RSA | 上流へ送る SAML2 の要求・OIDC の `client_assertion` の署名 | — |
| 利用者ストアの秘密を暗号化する鍵の元 | `UserStoreSecretPassword` | PBKDF2-HMAC-SHA256・60 万回で鍵を導き（クライアントの秘密はプロセスで 1 回導いて HKDF、上流の秘密は 1 件ごと）、AES-256-GCM（`enc:v2:`。#646。以前の AES-CBC・10 万回の `enc:v1:` は読むだけ） | `Saml2OAuth2Data.ClientSecret`・`IdFederationUpstreams.ClientSecret`・`IdFederationUpstreams.SigningPfxPassword`（`SecretProtector`。#297） | ほかの値の暗号化 |
| pairwise の `sub` の鍵の元 | `SaltParameter` | SHA-256 で鍵を導き、HMAC-SHA256（Sector ＋ 利用者 ID。戻せない。#646。以前は AES-CBC） | pairwise の `sub` と SAML2 の persistent の NameID（`PPIDExtension`。#140・#646。発行のときに表に記録し、表で引く） | ほかの値の暗号化。**外部ログインの開始の状態（保護した状態の中）で、項目の名前にも使っている**（`ExternalLoginStarter`） |
| Cookie・状態の保護の鍵 | net10.0 は `DataProtectionKeyPath`（ASP.NET Core の Data Protection）、net48 は machine key（`Web.config`） | 部品の既定（MAC を付けた AES-CBC） | 認証 Cookie・ID 連携と外部ログインの状態・偽造防止のトークン | — |
| DPoP の nonce の鍵 | `DPoPNonceSecret`（空なら、起動のたびに作る） | HMAC-SHA256 | DPoP の `nonce`（`CmnDPoP`） | — |
| 外部ログインのクライアントの秘密 | `MicrosoftAccountAuthenticationClientSecret`・`GoogleAuthenticationClientSecret`・`FacebookAuthenticationClientSecret`・`TwitterAuthenticationClientSecret` | 設定ファイルの値（雛形は無効） | 外部ログインの相手へのクライアント認証 | — |
| TLS の証明書・鍵、mTLS のクライアント証明書を確かめる CA | 配備（IIS・Kestrel・前段） | 配備が決める（FAPI の暗号スイートは `13_CONFIGURATION.md`「TLS の暗号スイートを絞る」） | 受ける接続 | — |

### 7.2 保管する値のハッシュと、作る乱数

| 値 | 方式 |
|---|---|
| パスワード | PBKDF2-HMAC-SHA512・210,000 回・ソルト 16 バイト（`$pbkdf2-`。#575。`IsDebug` だけ 1,000 回）。古い形（`$2$`・net48 の `$1$`）は照合して置き換える（次のサインインまで残る）。照合は試験用の平文の形（`$0$`）も受ける |
| 2FA の回復コード | パスワードと同じ PBKDF2（`SecretHasher`。#564） |
| `registration_access_token` | ハッシュで保管する（`ClientRegistrationProvider.Hash`） |
| 認証アプリ（TOTP）の鍵 | 部品（ASP.NET Identity）が作り、利用者の行（`TotpAuthenticatorKey`）に持つ。コードは HMAC-SHA-1（RFC 6238。付録 C では L。認証アプリの相互運用） |
| WebAuthn の資格情報の鍵 | 認証器が作り、公開鍵を保管する。受ける alg は部品（Fido2）の既定の一覧（MPAS は指定しない。一覧の中身は確かめていない） |
| 外へ渡す参照の値（`request_uri`・`refresh_token`・`device_code`・認可コード） | 160 ビットの暗号論的な乱数（`RandomToken`。#541。認可コードは #647 まで UUID 2 つ分） |
| `client_secret`・`registration_access_token` | 256 ビットの暗号論的な乱数（Open棟梁 の `GetPassword.Base64UrlSecret`） |
| CIBA の `auth_req_id` | 160 バイトの暗号論的な乱数 |
| デバイス認可の `user_code` | 英数字 8 文字（人が入れる値。RFC 8628 §6.1） |
| ID 連携（RP の役）の `state`・`nonce` | `state` は英数字 32 文字、`nonce` は 160 ビットの暗号論的な乱数（`RandomToken`。#647 まで英数字 20 文字で約 119 ビット） |
| SecurityStamp・OP のセッションの値・セッションの記録の識別子 | 160 ビットの暗号論的な乱数（`RandomToken`。#647 まで UUID 1 つ。net48 版の SecurityStamp は、部品が渡す UUID を使わずにストアで書く。net10.0 版の SecurityStamp は部品が 160 ビットの base32 で作る） |
| `sid`・`jti`・認可の ID（#421） | UUID 1 つ（識別子で、秘密ではない。認可の ID は、再利用の検知でまとめて失効させる鍵） |

### 7.3 受ける相手の鍵

| 鍵 | どこから | 確かめ |
|---|---|---|
| クライアントの鍵（`client_assertion`・Request Object・CIBA の要求・JWT Bearer） | 登録の `jwks`・`jwks_uri` | 1 つの鍵を 1 つの alg で受ける（#552）。RSA は 2048 ビット以上（#477） |
| クライアントの暗号化の鍵（id_token の JWE） | 登録の鍵 | RSA-OAEP・A256GCM だけを使う。RSA は 2048 ビット以上（#482） |
| DPoP の証明の鍵 | 証明のヘッダの `jwk` | 部品が長さを確かめる（OpenTouryo#749。#490） |
| ID 連携の上流の鍵 | 上流の Discovery・メタデータ・設定の証明書 | 長さは部品が確かめる（OpenTouryo#816。#573）。SAML2 は SHA-1 の署名を受けない（OpenTouryo#822） |
| `software_statement` の発行者の鍵 | 発行者の登録 | 同上（#554） |

- **鍵・alg・ハッシュを足したら、この節の表を直す**（9 節）

---

## 8. データの分類と保護（機微なデータ・重い処理）

**OWASP ASVS 5.0.0 の 14.1.1・14.1.2 が求める、機微なデータの分類と保護の求め、15.1.3 が求める重い処理と備え**（#600。脅威の一覧の `THR-ASVS-14.*`・`THR-ASVS-15.1.3`）。
**値は書かない**（種類と扱いだけ）。保管の暗号とハッシュの方式は 7 節にある。DB・ログのファイルの暗号化、保持の期間、バックアップは配備が決める（`13_CONFIGURATION.md` 11 節「配備で決めるもの」「ログの目録」）。

### 8.1 保護の水準

| 水準 | 何か | 求め |
|---|---|---|
| 秘（認証に使える） | 漏れると、そのまま利用者・クライアント・OP として振る舞える | 保管は、戻す必要が無ければハッシュ、あれば改ざんを確かめる暗号（7 節）。URL に載せない（仕様で載るものを除く）。ログに値を書かない（Open棟梁 の `LogSanitizer.Describe` で長さだけ）。キャッシュさせない（`no-store`） |
| 個人（利用者の属性） | 利用者を特定し、連絡できる | 出すのは、利用者が同意した scope の分だけ（UserInfo・id_token）。ログには利用者の Id と利用者名だけを書く。DB の暗号化は配備 |
| 識別子 | 推測されても困らないが、ほかの値と結び付く | 秘密として扱わない（7.2 節の最後の行） |
| 公開 | 誰に見られてもよい | Discovery・`jwks_uri`・SAML のメタデータ。キャッシュさせてよい（`/jwkcerts` は設定で `max-age`。#303） |

### 8.2 データごとの扱い

| データ | 水準 | 保管 | 送る | ログ |
|---|---|---|---|---|
| パスワード | 秘 | PBKDF2（7.2 節） | POST の本文だけ | 書かない |
| 2FA の回復コード | 秘 | PBKDF2（7.2 節。#564） | 作ったときの画面に 1 回だけ出す | 書かない |
| 認証アプリ（TOTP）の鍵 | 秘 | 利用者の行に値のまま（部品の既定。7.2 節） | 登録の画面に 1 回だけ出す | 書かない |
| 2FA のコード（Email・SMS・プッシュ） | 秘 | 保管しない（時刻から作る）。使ったコードだけ記録する（#585）。プッシュの 2FA は、通知ごとの試みの値を保管する（#560） | メール・SMS・認証デバイス | 書かない |
| クライアントの秘密・上流の秘密 | 秘 | AES-256-GCM（`enc:v2:`。7.1 節。#646） | 発行の応答（動的登録）か管理画面で 1 回 | 書かない |
| `registration_access_token` | 秘 | ハッシュ（7.2 節） | 動的登録の応答で 1 回 | 書かない |
| アクセス トークン・id_token | 秘 | **保管しない**（JWT で自己完結。トークンの表は無い） | トークン応答の本文。Implicit・Hybrid はフラグメント（仕様） | 書かない（`Describe`） |
| refresh_token・認可コード | 秘 | **STS のストア（`mem`・DB）に、値のまま行の鍵として保管する**（`RefreshTokenProvider.Create`・`AuthorizationCodeProvider` の `INSERT`）。DB を読める者は使える | トークン応答の本文。認可コードはリダイレクトのクエリ（仕様） | 書かない（`Describe`） |
| 預けた要求の `request_uri`・`device_code`・`auth_req_id` | 秘 | STS のストア（形は確かめていない） | 応答の本文 | 書かない（`Describe`） |
| メアドの確かめ・パスワードのリセットのコード | 秘 | 保管しない（部品が SecurityStamp から作る） | メールのリンクのクエリ（使い切り。#624 でリンクを設定のサイトの URL から作る） | 書かない |
| 認証 Cookie・連携と外部ログインの途中の状態 | 秘 | ブラウザ（部品が暗号化する。7.1 節）。セッションの記録はサーバ（#579） | Cookie（`Secure`・`HttpOnly`・`__Host-`。#566） | 書かない |
| 署名の鍵・利用者ストアの秘密の鍵の元 | 秘 | 配備のファイル・設定（7.1 節。`13_CONFIGURATION.md` 11 節「秘密の管理」） | 出さない（公開鍵だけ `jwks_uri`） | 書かない |
| 利用者名・利用者の Id | 個人 | 利用者の行 | サインインの画面・管理画面 | 書く（操作ログは、書き出しの口で行の全体の制御文字を符号化する。#657） |
| メアド・電話番号・名前などのクレーム | 個人 | 利用者の行に値のまま | UserInfo・id_token（scope の分だけ。値の無いものは出さない。#354・#590） | メアドを書く行がある（メアドの変更など） |
| 送信元の IP・User-Agent | 個人 | セッションの記録（#579）。レート制限の数えはメモリ | — | ACCESS ログに送信元を書く |
| ログ | 個人を含む | ファイル（`13_CONFIGURATION.md` 11 節「ログの目録」） | — | — |

- **保持**：利用者を消すと、利用者の行と子の行を 1 つのトランザクションで消す（`CmnUserStore.Delete`）。STS のストアの行の保持と、ログ・バックアップの保持の期間は、配備が決める
- **プライバシーの求め**（同意・データの持ち出し）は、同意の画面と記録（#524・#555）のほかに決めていない

### 8.3 重い処理と備え

| 処理 | 何を使うか | 備え |
|---|---|---|
| パスワードの照合（PBKDF2 210,000 回） | CPU | サインインの送信元ごとの上限（#569）、ロックアウト、OAuth の口（ROPC）のレート制限 |
| 利用者ストアの秘密の鍵の導出（PBKDF2 60 万回。net48 版で 1 回およそ 4 秒） | CPU | クライアントの秘密は、プロセスで 1 回導いて HKDF で分ける（#646） |
| 外への要求（`jwks_uri`・`sector_identifier_uri`・上流・Back-Channel Logout） | 待ち・帯域 | 時間と大きさの上限（`OutboundHttpLimits`。#375） |
| 預ける要求（PAR・`/ros`）・使い切りの記録 | 保管（`mem` はプロセスのメモリ） | 数の上限（#511）、レート制限 |
| メールの送信 | 外の SMTP | 目的と宛先ごとの間隔（`MailThrottle`） |
| OAuth の口・動的登録 | CPU・保管 | 口ごとのレート制限（`RateLimitProvider`） |
| サインアップ・2FA のコードの送信 | CPU・外の SMTP・SMS | **上限が無い**（#650） |

- **応答を作るのに、相手の待ち時間より長くかかる処理**は、外への要求（上限で打ち切る）と、net48 版の鍵の導出（#646 で 1 要求 1 回にした）だけと見ている。非同期の処理・待ち行列は使っていない

---

## 9. 本書の直し方

- **登録の項目・列・設定のキーを足したら、2.2 の表に行を足す**（構成ファイル・DB・画面・DCR のどこで変えられるか）
- **口・ロール・登録の項目を足したら 6 節の表を、鍵・alg・ハッシュを足したら 7 節の表を直す**（#599）
- 手順・既定値・経緯は `13_CONFIGURATION.md` に書き、本書には書かない（二重に持たない）
