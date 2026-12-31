# ANALYSIS-IdP.profile.md — プロファイルの要件が、どの登録種別 × どの口に掛かるか

対象: `root/programs/CommonLibrary`（`TokenProviders`・`Extensions.Sts`。両版で共通） / 最終更新: 2026-12-30（#634 で device の登録の refresh_token の行を直した。#543 で CIBA の `binding_message` の行を足した。#496 で作成）

**プロファイル（FAPI 1.0・FAPI 2.0・FAPI-CIBA など）の要件が、どの登録種別のどの口に掛かり、どこには掛からないかを、口ごとの表にする。**
要件は、コードの中では各所の分岐（`client_mode` を名指す `if`、登録の項目、サーバ全体の設定）に散っている。
新しい経路・プロファイルを足すときに、**既存の要件をすべての口に揃えたか**を、分岐を読まずに確かめられるようにするのが目的である（#496）。

- **新しい登録種別を足すなら、各表に列を 1 本足して、全行を埋める。新しい口を足すなら、表を 1 つ足す。** 空いたマスが、揃えていない要件である
- **「経路 × 何を証明したか → 通す登録種別」は [`ClientModePolicy`](../CommonLibrary/TokenProviders/ClientModePolicy.cs) の表が正**である（#224）。本書は写さず、2 節で要約して参照する
- **登録種別によらず同じに掛かる要件は、本書に書かない**（[`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP.requirement.md) の要求の一覧に任せる）
- 入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。登録の項目とサーバ全体の設定は [`ANALYSIS-IdP.configuration.md`](ANALYSIS-IdP.configuration.md)、標準からのズレは [`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md)
- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）。**起票して公開したものは、マスに Issue 番号を書く**

## 書き方

- **行**：登録種別で掛かり方が変わる要件。要件の ID は `requirement.md` の `REQ-…`。**一覧に無いもの（FAPI 1.0 など）は、仕様の節を直に書く**
- **列**：登録種別（`client_mode`）の 5 つ。`normal`・`fapi1`・`fapi2`・`device`・`fapi_ciba`
- **マス**

  | 印 | 意味 |
  |---|---|
  | ✅ | 掛かる。実装の場所（関数か、ファイルと領域）と、守るテストの識別子（[`../Tests/TESTCASES.md`](../Tests/TESTCASES.md)） |
  | 登録 | 登録の項目か、サーバ全体の設定を立てたときだけ掛かる（項目の名前）。**プロファイルが求めない種別では、これが正しい形** |
  | — | 掛からない。理由（仕様が求めない・その口を使えない・MPAS が選んだ形） |
  | ❌ | プロファイルが求めるのに掛からない（未対応）。起票した Issue |
  | ？ | 確かめていない |

- **実装の場所は、関数と領域（`#region` の名前）まで書く**（行番号は変わるので書かない）

---

## 1. 登録種別

| 種別 | 従う仕様（MPAS の扱い） | まとめて判定する部品 |
|---|---|---|
| `normal` | OAuth 2.0・OIDC Core（プロファイルなし） | — |
| `fapi1` | **FAPI 1.0 Advanced**（Final）。JARM の必須（#381）・PS256 と ES256 だけ（§8.6。#370）を掛けているので、Baseline ではなく Advanced として扱う | `Helper.IsFapiClient`（`fapi1`・`fapi2`）、`Helper.IsFapiProfileClient`（＋`fapi_ciba`） |
| `fapi2` | **FAPI 2.0 Security Profile**（Final）。Message Signing は、登録の項目で選ぶ | 同上 |
| `device` | RFC 8628（Device Authorization Grant）。入力の乏しい機器のための登録 | — |
| `fapi_ciba` | **FAPI-CIBA**（ID1）。FAPI 1.0 Advanced に従う（FAPI-CIBA ID1 §7.6・§7.10） | `Helper.IsFapiProfileClient` |

- **`IsFapiClient` と `IsFapiProfileClient` の選び方が、`fapi_ciba` に掛かるかどうかを決める。** 要件ごとに、どちらを使っているかを表に書く
- **既知でない種別**（`fapi_1` など）は、`ClientModePolicy.TryParse` が読めず、どの経路も使えない（種データの `TestClient2_3` は、わざと既知でない値にしてある）

## 2. 経路の可否（`ClientModePolicy` の要約）

**正は `ClientModePolicy.Rules`**（行ごとに、守るテストの識別子を書いてある）。ここでは、口ごとの表を読むための要約だけを置く。

| 経路 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| Implicit・Hybrid（認可エンドポイント） | 可 | — | — | — | — |
| 認可コード | 可 | 可（`private_key_jwt`・mTLS。**PKCE だけの引き換えは断る**。#500） | 可（`private_key_jwt`・mTLS） | 可（PKCE の S256 だけ） | — |
| refresh_token | 可 | 可（`private_key_jwt`・mTLS） | 可（同左） | 可（証明を問わない。**以前は使えなかった**。#634） | — |
| client_credentials | 可 | — | 可（`private_key_jwt`・mTLS。#424） | — | — |
| ROPC・JWT Bearer | 可 | — | — | — | — |
| CIBA | — | — | — | — | 可（`private_key_jwt`・mTLS。**`client_secret` の認証は断る**。#501） |
| Device | 可 | — | — | 可 | — |

- **認可エンドポイントでは、証明がまだ分からない**ので、「何かの証明で使えるか」（`ClientModePolicy.MayUse`）で見る。最終の判定は、トークンを出す時点（`ClientModePolicy.IsAllowed`）
- **`fapi1` の Hybrid（`code id_token`）は、FAPI 1.0 Advanced §5.2.2 の 2 が認める形だが、MPAS は許さない**（`code` ＋ JARM だけ。#381・`FA-1.4`）

---

## 3. 認可要求の口

**3 つの口は、要求の確かめ（`CmnEndpoints.ValidateAuthZReqParam`）を共有する。** 違うのは、確かめに渡す経路の印（`pushed`・`signedRequestObject`）と、Request Object を預かるときの確かめである。
**経路の印は、預けた中身にサーバが付けたもので見分ける**（`CmnRequestObjectEndpoint.ReadOrigin`）。

### 3.1 `/authorize`（クエリで送る要求）

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **経路（`response_type`）を種別で限る**（`REQ-FAPI2-SP-5.3.2.2-1`、FAPI 1.0 Advanced §5.2.2 の 2） | — | ✅ `code` だけ（`ValidateAuthZReqParam` の「登録種別」。`FA-1.4`） | ✅ `code` だけ（同。E2E は無く、適合性テストの ensure-response-type-code-idtoken-fails・ensure-response-type-token-fails） | ✅ `code` だけ（同。テストは無い） | ✅ 使えない（同。`unauthorized_client`。テストは無い） |
| **PAR を必須にする**（`REQ-FAPI2-SP-5.3.2.2-3`） | 登録（`require_pushed_authorization_requests`。`RT-346.2`） | — FAPI 1.0 Advanced §5.2.2 の 11 は PAR を任意とする。登録で選べる | ✅ 登録の項目によらず断る（`ValidateAuthZReqParam`。#497。`RT-497.1`） | 登録 | — 使えない |
| **署名した Request Object を必須にする**（FAPI 1.0 Advanced §5.2.2 の 1、`REQ-FAPI2-MS-5.3.1-1`） | 登録（`require_signed_request_object`。`RT-346.3`） | ✅ 登録の項目によらず断る（`ValidateAuthZReqParam`。#498。`RT-498.1` の (1)） | 登録（Security Profile は求めない。Message Signing を選ぶ登録が立てる） | 登録 | — 使えない |
| **`redirect_uri` を必須にする**（FAPI 1.0 Baseline §5.2.2 の 9、`REQ-FAPI2-SP-5.3.2.2-6`） | — OIDC Core の `openid` の要求だけ（種別によらない） | ✅ `openid` の有無によらず（`ValidateAuthZReqParam` の「FAPI の登録の redirect_uri」。`RT-422.2`） | — PAR の要求だけに掛かる（3.2。原典が PAR の要求を求める） | — | — |
| **`redirect_uri` のスキームを絞る**（FAPI 1.0 Baseline §5.2.2 の 20、`REQ-FAPI2-SP-5.3.2.2-8`、`REQ-OIDC-3.2.2.1-2`） | ✅ Implicit だけ、ループバックでない http を断る（`CheckRedirectUri`。`RT-478.3`） | ✅ https だけ（同。`RT-478.2`） | ✅ ループバックでない http を断る（同。`RT-478.1`） | — Implicit を使えない | — 使えない |
| **PKCE を必須にし、S256 に限る**（`REQ-FAPI2-SP-5.3.2.2-5`、FAPI 1.0 Advanced §5.2.2 の 18） | 登録（`require_pkce`・`RequirePkce`。`RT-221.1`・`21-1.1`） | — Advanced は PAR の要求だけに求める（3.2。Baseline §5.2.2 の 7 を外した） | ✅ 登録によらず S256（`ValidateAuthZReqParam` の「code_challenge（PKCE）」。`RT-366.3`） | ✅ トークンの時点（`ClientModePolicy` の行が PKCE の S256 だけ。`FA-3.1`） | — 使えない |
| **JARM を必須にする**（FAPI 1.0 Advanced §5.2.2 の 2） | — | ✅ `code` を出す要求（`ValidateAuthZReqParam` の「response_mode（FAPI 1.0 Advanced）」。`RT-381.1`） | — Security Profile は求めない（Message Signing の JARM は `REQ-FAPI2-MS-5.4.1-1`。要確認） | — | — |
| **`nonce` を必須にする**（FAPI 1.0 Baseline §5.2.2.2 の 1） | — OIDC Core の Implicit・Hybrid の `id_token` を出す形だけ（種別によらない。`RT-190.1`） | ✅ `openid` の要求すべて（`ValidateAuthZReqParam` の nonce の確かめ。`RT-382.1`） | — Security Profile は求めない（適合性テストの without-nonce-success） | — | — |
| **送信者の拘束：認可エンドポイントで access_token を出さない**（`REQ-FAPI2-SP-5.3.2.1-4`） | 登録（`dpop_bound_access_tokens`・`tls_client_certificate_bound_access_tokens` を立てた登録は、`token` を含む `response_type` を断る。`RT-346.9`） | ✅ Implicit・Hybrid を使えない（2 節） | ✅ 同左 | ✅ 同左 | — 使えない |
| **認可コードの寿命の上限（60 秒）**（`REQ-FAPI2-SP-5.3.2.1-11`） | — | — FAPI 1.0 は決めていない | ✅ 認可エンドポイントで出すコードだけ（`AuthorizationCodeProvider.IsCapped`。`RT-471.1`） | — | — CIBA の内部のコードには当てない（承認を待つ間に切れるため。#471） |
| **署名の alg の既定**（JARM の応答。FAPI 1.0 Advanced §8.6、`REQ-FAPI2-SP-5.4.1-1.2`） | RS256（JARM §3） | ✅ ES256（`Helper.DefaultSigningAlg`。`IsFapiClient`。`RT-394.1`） | ✅ ES256（同） | RS256 | — 使えない |

### 3.2 PAR（`/par` と、預けた `request_uri` を `/authorize` で読むとき）

**PAR の要求は、`/par` で預かるときと、`/authorize` で読むときの両方で、`pushed` の印を立てて確かめる。** 3.1 と違うマスだけでなく、全行を書く。

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **経路（`response_type`）を種別で限る** | — | ✅ `code` だけ（3.1 と同じ） | ✅ `code` だけ（同） | ✅ `code` だけ（同） | ✅ 使えない（同） |
| **`redirect_uri` を必須にする** | — `openid` の要求だけ（OIDC Core） | ✅（3.1 と同じ。`RT-422.2`） | ✅ `openid` の有無によらず（`ValidateAuthZReqParam` の「FAPI の登録の redirect_uri」。`RT-422.1`） | — | — |
| **`redirect_uri` のスキームを絞る** | ✅ Implicit だけ（3.1 と同じ） | ✅ https だけ（同） | ✅ ループバックでない http を断る（同） | — | — |
| **署名した Request Object を必須にする** | 登録（3.1 と同じ） | ✅ フォームだけの PAR を断る（`request`（JAR）なら預かる。#498。`RT-498.1` の (2)・(4)） | 登録 | 登録 | — |
| **PKCE を必須にし、S256 に限る** | 登録（3.1 と同じ） | ✅ 登録によらず S256（`ValidateAuthZReqParam` の「code_challenge（PKCE）」。`RT-383.1`） | ✅ 登録によらず S256（同。`RT-366.1`） | ✅ トークンの時点（3.1 と同じ） | — |
| **JARM を必須にする** | — | ✅（3.1 と同じ。経路によらない。#381） | — | — | — |
| **`nonce` を必須にする** | — | ✅（3.1 と同じ。Request Object の外の値は使わない。FAPI 1.0 Advanced §5.2.2 の 10） | — | — | — |
| **Request Object の alg を絞る**（FAPI 1.0 Advanced §8.6、`REQ-FAPI2-SP-5.4.1-1.2`） | RS256・PS256・ES256 | ✅ PS256・ES256 だけ（`CmnRequestObjectEndpoint` の検証鍵の選び方。`IsFapiClient`） | ✅ 同左（`RT-370.4`） | RS256・PS256・ES256 | — |
| **Request Object の寿命（`exp`・`nbf` が在り、60 分以内）**（FAPI 1.0 Advanced §5.2.2 の 13・17、`REQ-FAPI2-MS-5.3.1-3`・`-4`） | — RFC 9101 は求めない | ✅（`CmnRequestObjectEndpoint.VerifyFapiTimeClaims`。`IsFapiClient`。`RT-336.6`） | ✅ 同左 | — | — |
| **認可コードの寿命の上限（60 秒）** | — | — | ✅（3.1 と同じ） | — | — |
| **`/par` のクライアント認証は MTLS か `private_key_jwt`**（FAPI 1.0 Advanced §5.2.2 の 14、`REQ-FAPI2-SP-5.3.2.1-3`） | — `client_secret`・`private_key_jwt`・mTLS | ✅ `private_key_jwt`・mTLS（`/par` で、証明を `ClientModePolicy` の認可コードの行に突き合わせる。`RT-503.1`。**以前は証明を捨て、`client_secret` で預けられた**。#503） | ✅ 同左 | 秘密・`private_key_jwt`・mTLS の認証を断る（認可コードの行は PKCE の S256 だけ。**PAR はクライアント認証を求めるので、device の登録は PAR を使えない**。#503） | — |

### 3.3 `/ros`（預けた Request Object の `request_uri`）

**`/ros` は、PAR より前からある独自の口**である（#235。[`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md)）。預けた Request Object を `/authorize` で読むときは、`signedRequestObject` の印を立て、`pushed` の印は立てない。**PAR の要求だけに掛かる要件（fapi1 の S256、fapi2 の `redirect_uri`）は、ここには掛からない。**

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **経路（`response_type`）を種別で限る** | — | ✅ `code` だけ（3.1 と同じ） | ✅ `code` だけ（同） | ✅ `code` だけ（同） | ✅ 使えない（同） |
| **PAR を必須にする** | 登録（3.1 と同じ） | — | ✅ `/authorize` で断る（`/ros` の `request_uri` は PAR ではない。`/ros` は預かる。#497。`RT-497.1` の (2)） | 登録 | — |
| **署名した Request Object を必須にする** | 登録（満たす） | ✅ 満たす（`/ros` は署名した Request Object だけを預かる。fapi1 の満たし方の 1 つ。#498。`RT-498.1` の (3)） | 登録（満たす） | 登録（満たす） | — |
| **`redirect_uri` を必須にする** | — | ✅（3.1 と同じ） | — PAR の要求だけに掛かる | — | — |
| **`redirect_uri` のスキームを絞る** | ✅ Implicit だけ（3.1 と同じ） | ✅ https だけ（同） | ✅ ループバックでない http を断る（同） | — | — |
| **PKCE を必須にし、S256 に限る** | 登録 | — PAR の要求だけに掛かる | ✅ 登録によらず S256（3.1 と同じ） | ✅ トークンの時点 | — |
| **JARM を必須にする** | — | ✅（3.1 と同じ） | — | — | — |
| **`nonce` を必須にする** | — | ✅（3.1 と同じ） | — | — | — |
| **Request Object の alg を絞る** | RS256・PS256・ES256（`RT-370.1`） | ✅ PS256・ES256 だけ（3.2 と同じ。`RT-370.2`） | ✅ 同左（`RT-370.2`） | RS256・PS256・ES256 | — |
| **Request Object の寿命（`exp`・`nbf` が在り、60 分以内）** | — | ✅（3.2 と同じ。`RT-336.4`） | ✅ 同左 | — | — |
| **認可コードの寿命の上限（60 秒）** | — | — | ✅（3.1 と同じ） | — | — |

---

## 4. トークン エンドポイント

**グラントごとに表を分ける。** どのグラントも、最後に `CmnEndpoints.TokenIssuance` の 2 つの確かめを通る。

- **`CheckClientMode`**：経路と証明を、登録種別で許すか（`ClientModePolicy.IsAllowed`。許さなければ `unauthorized_client`）
- **`CheckSenderConstraint`**（「送信者の拘束を必須にした登録（#346）」）：縛りを求める登録・種別で、DPoP の鍵にも証明書にも縛れなければ `invalid_request`

**クライアント認証の JWT の `aud` は、トークン エンドポイントでは種別によらず issuer だけ**（RFC 10070 §4。fapi2 は口によらず issuer だけ。`IsClientAssertionAudience`）。種別で変わるのは CIBA の口だけなので、5 節に書く。
**device_code と CIBA のトークン要求は 5 節**に書く。

### 4.1 認可コード（`grant_type=authorization_code`）

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **引き換えを許す証明（クライアント認証）**（FAPI 1.0 Advanced §5.2.2 の 14・16、`REQ-FAPI2-SP-5.3.2.1-3`・`-6`） | — `client_secret`・`client_secret` と PKCE・PKCE だけ・`private_key_jwt`・mTLS（`FA-1.1`・`RT-220.1`） | `private_key_jwt`・mTLS ✅（`CheckClientMode`）。`client_secret` を断る ✅（`FA-1.1`）。PKCE だけの引き換えを断る ✅（`RT-500.1`。**以前は「認可コード × PKCE だけ」の行が fapi1 も通していた**。#500） | ✅ `private_key_jwt`・mTLS だけ（`CheckClientMode`。`RT-238.4`・`RT-294.51`・`FA-6.1`。`client_secret`・PKCE だけを断る `FA-2.1`） | — PKCE の S256 だけ（`FA-3.1`） | — 使えない |
| **`client_assertion` の alg を絞る**（FAPI 1.0 Advanced §8.6、`REQ-FAPI2-SP-5.4.1-1.2`） | RS256・PS256・ES256（`RT-395.1`） | ✅ PS256・ES256 だけ（`CmnEndpoints.AllowsClientAssertionAlg`。`IsFapiProfileClient`。fapi1 のテストは無い） | ✅ 同左（`RT-395.1`） | — `client_assertion` を使わない | — 使えない |
| **送信者に縛ったトークンだけを出す**（FAPI 1.0 Advanced §5.2.2 の 5、`REQ-FAPI2-SP-5.3.2.1-4`） | 登録（`dpop_bound_access_tokens`・`tls_client_certificate_bound_access_tokens`。`RT-346.4`・`RT-346.5`） | ✅ 登録によらず（`CheckSenderConstraint`。`RT-499.1`。**以前は登録の項目を立てたときだけ**。#499） | ✅ 登録によらず（`CheckSenderConstraint`。`RT-429.1`） | 登録 | — 使えない |
| **認可コードの寿命の上限（60 秒）**（`REQ-FAPI2-SP-5.3.2.1-11`） | — | — FAPI 1.0 は決めていない | ✅ コードの中身に持たせた期限で断る（`AuthorizationCodeProvider.IsPastOwnLifetime`。`RT-471.1`） | — | — |
| **署名の alg の既定**（access_token・id_token。FAPI 1.0 Advanced §8.6、`REQ-FAPI2-SP-5.4.1-1.2`） | RS256（OIDC Core 1.0 §2 の既定） | ✅ ES256（`Helper.DefaultSigningAlg`。`IsFapiClient`。`RT-394.1`） | ✅ ES256（同。暗号化した id_token の中の JWS も登録の alg か ES256。`CmnIdToken.SigningAlgForEncrypted`。`RT-355.1`） | RS256 | — 使えない |
| **id_token を暗号化する（Nested JWT）** | — | — | ✅ RSA の公開鍵を登録していれば（`CheckClientMode` が鍵を読み、`CreateAccessTokenResponse` が JWE にする。`RT-352.1`・`RT-355.1`）。**MPAS が選んだ形で、仕様は求めない** | — | — |
| **refresh_token を出す** | ✅ | ✅ 出す（引き換えの証明によらず出る。**更新に使えるのは 4.2 の証明だけ**。`FA-1.2`） | ✅ 出す（`RT-239.5`） | ✅ 出す（`FA-3.1`。**以前は出さなかった**（更新を使えなかった）。#634） | — |

### 4.2 refresh_token（`grant_type=refresh_token`）

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **更新を許す証明** | — 証明を問わない（`FA-1.2` の対照）。**秘密も鍵も持たない公開クライアント（方法が空か `none`）は、クライアント認証なしに `client_id` だけで受ける**（RFC 6749 §6。`IsPublicClientForRefresh`。#506。`RT-506.1`。秘密を持つクライアントは方法が空でも認証が要る。`RT-506.3`） | ✅ `private_key_jwt`・mTLS だけ（`CheckClientMode`。`FA-1.2`） | ✅ 同左（`RT-239.5`・`FA-6.5`） | — 証明を問わない（normal と同じ。**秘密を持たない登録は `client_id` だけで受ける**。`RT-634.1`。**以前は使えなかった**。#634） | — 使えない（CIBA は refresh_token を出さない） |
| **refresh_token を入れ替えない**（`REQ-FAPI2-SP-5.3.2.1-9`） | — 入れ替える（`RT-367.2`） | — 入れ替える（FAPI 1.0 は決めていない） | ✅ 入れ替えない（`CmnEndpoints.Token.cs` の refresh_token の「発行」。`RT-367.1`） | — 入れ替える（`RT-634.1`） | — |
| **送信者に縛ったトークンだけを出す** | 登録（4.1 と同じ） | ✅（`CheckSenderConstraint`。`RT-499.2`。#499） | ✅（`CheckSenderConstraint`。`RT-429.2`） | — | — |
| **署名の alg の既定** | RS256 | ✅ ES256（4.1 と同じ） | ✅ ES256（同） | — | — |

- **公開クライアントの refresh_token を DPoP の鍵に縛る**（RFC 9449 §5。公開クライアントは `RT-506.2`（device の流れは `RT-634.2`）、秘密を持つクライアントは縛らない `RT-311.11`）のは、種別ではなく、秘密を持つかどうかで決まる（本書の範囲の外）

### 4.3 client_credentials（`grant_type=client_credentials`）

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **使える証明** | — 証明を問わない | — 使えない（FAPI 1.0 Advanced は認可コードの流れを前提にする。`FA-1.1`） | ✅ `private_key_jwt`・mTLS だけ（`CheckClientMode`。`RT-424.1`・`RT-424.2`。`client_secret` を断る `RT-424.3`）。FAPI 2.0 Security Profile §5.3.2.1 の NOTE 2 | — 使えない | — 使えない |
| **送信者に縛ったトークンだけを出す** | 登録（`tls_client_auth` で認証すれば、その証明書に縛る。`RT-346.7`） | — | ✅（`CheckSenderConstraint`。`RT-429.3`） | — | — |
| **署名の alg の既定** | RS256 | — | ✅ ES256（4.1 と同じ） | — | — |

### 4.4 ROPC（`grant_type=password`）・JWT Bearer（RFC 7523 の認可グラント）

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **使える種別**（`REQ-FAPI2-SP-5.3.2.1-2`） | ✅ 使える（サーバ全体の設定で有効にしたとき。`21-1.1`・`EX-7.1`） | ✅ 使えない（`CheckClientMode`。ROPC は `FA-1.1`） | ✅ 使えない（同。ROPC を断るテストは無い。`requirement.md` で「一部」） | ✅ 使えない（同） | ✅ 使えない（同） |

## 5. CIBA・Device・資源

### 5.1 CIBA（`/ciba_authz` と、`grant_type=urn:openid:params:grant-type:ciba` のトークンの要求）

**CIBA を使えるのは `fapi_ciba` だけ**（`ClientModePolicy`。開始の `/ciba_authz` で `ClientModePolicy.MayUse` を見る）。
**FAPI-CIBA §5.2.2 は、FAPI 1.0 Part 1・Part 2 の §5.2.2 を取り込む**（除外を挙げていない。原典は https://openid.net/specs/openid-financial-api-ciba-ID1.html 。ページは Draft-02、2019-08-15 の版）。
**Part 2 の要件のうち、Request Object と認可エンドポイントのもの**（§5.2.2 の 1・2・10・13・15・17・18）**は CIBA に当たらない。** 当たるのは、クライアント認証（14）と送信者の拘束（5）である（§5.2.2 の注記：トークン エンドポイントには FAPI 1.0 と同じ要件が掛かる）。

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **CIBA を使える種別** | ✅ 使えない（`CmnCibaEndpoint.ValidateCibaAuthZReqParam`。`unauthorized_client`。`FA-5.1`） | ✅ 使えない（同） | ✅ 使えない（同） | ✅ 使えない（同） | ✅ 使える（`EX-8.1`。既知でない種別は断る `FA-5.2`） |
| **クライアント認証は MTLS か `private_key_jwt`**（FAPI 1.0 Advanced §5.2.2 の 14） | — | — | — | — | ✅ `/ciba_authz` とトークンの要求で（`ClientModePolicy` の CIBA の行。`/ciba_authz` は `CmnCibaEndpoint.ReceiveCibaRequest` が証明を突き合わせ、通知を送る前に断る。`RT-501.1`・`.2`。mTLS は `RT-461.2`・`RT-501.3`。**以前は `/ciba_authz` が `client_secret` も受け、トークンの要求も証明を問わなかった**。#501） |
| **`client_assertion` の `aud` に、CIBA の口の URL も受ける**（CIBA Core 1.0 §7.1） | — | — | — | — | ✅ `/ciba_authz` だけ（`CmnEndpoints.ClientAssertionAudiences`。`RT-371.1`）。**fapi2 なら口によらず issuer だけ**（`IsClientAssertionAudience`。`RT-371.3`）だが、fapi2 は CIBA を使えない |
| **`client_assertion` の alg を絞る**（FAPI-CIBA §7.10） | — | — | — | — | ✅ PS256・ES256 だけ（`CmnEndpoints.AllowsClientAssertionAlg`。`IsFapiProfileClient`。テストは無い） |
| **署名した要求の alg を絞る**（FAPI-CIBA §7.10） | — | — | — | — | ✅ PS256・ES256 だけ（`CmnEndpoints.CibaRequestSigningAlgs`。`RT-395.2`） |
| **署名した要求の寿命（60 分以内）**（FAPI-CIBA §5.2.2 の 9） | — | — | — | — | ✅（`CmnCibaEndpoint.IsWithinCibaRequestLifetime`。CIBA のすべての要求に掛ける。`RT-388.1`・`RT-388.2`） |
| **`binding_message` を求める**（FAPI-CIBA §5.2.2 の「一意の認可の文脈を確かめるか、`binding_message` を求める」） | — | — | — | — | ✅ 無い・空白だけなら `invalid_request`（`CmnCibaEndpoint.ValidateCibaAuthZReqParam`。`RT-543.1`。**以前は CIBA Core §7.1 の OPTIONAL のまま受けていた**。#543） |
| **送信者に縛ったトークンだけを出す**（FAPI 1.0 Advanced §5.2.2 の 5） | — | — | — | — | ✅ 登録によらず（`CheckSenderConstraint`。`RT-502.1`。**以前は強制が fapi2 だけで、DPoP の証明か証明書があれば縛るだけだった**。#502） |
| **署名の alg**（access_token・id_token。FAPI-CIBA §7.10） | — | — | — | — | ✅ ES256 の固定（CIBA の引き換えが ES256 で作る。id_token は access_token の alg にそろう。`CreateAccessTokenResponse`。テストは無い） |
| **refresh_token を出す** | — | — | — | — | — 出さない（CIBA の引き換えは refresh_token を作らない） |
| **認可コードの寿命の上限（60 秒）** | — | — | — | — | — CIBA の内部のコードには当てない（承認を待つ間に切れるため。`AuthorizationCodeProvider.IsCapped`。#471） |

- **`Helper.DefaultSigningAlg`（署名の alg の既定）は `IsFapiClient` で見るので、`fapi_ciba` を含まない。** CIBA は引き換えで ES256 を直に渡すので、今の経路では既定を使わない。**CIBA の経路で既定を使うように変えるときは、`IsFapiProfileClient` にそろえる**

### 5.2 Device（`/device_authz` と、`grant_type=urn:ietf:params:oauth:grant-type:device_code` のトークンの要求）

**RFC 8628 にプロファイルは無い。** 種別で変わるのは、使える種別だけである。

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **Device を使える種別** | ✅ 使える（`FA-4.1`） | ✅ 使えない（`ClientModePolicy`。`FA-4.1`） | ✅ 使えない（同） | ✅ 使える（同） | ✅ 使えない（同） |
| **送信者に縛ったトークンだけを出す** | 登録（4.1 と同じ） | — | — | 登録（`tls_client_certificate_bound_access_tokens`。`RT-346.8`） | — |
| **access_token の種別のクレーム** | ✅ 登録の種別で書く（`CmnEndpoints.Token.cs` の device_code の引き換え。#294） | — | — | ✅ 同左 | — |
| **refresh_token を出す**（RFC 8628 §3.5 は RFC 6749 §5.1 のとおりで、任意） | ✅ 出す（`RT-294.41`） | — | — | ✅ 出す（`RT-634.1`。**以前は出さなかった**。#634） | — |

### 5.3 資源（`/userinfo` と、テスト用の資源 `/TestResource`）

**資源は、トークンの `cnf`（DPoP の鍵・証明書）を、種別によらず確かめる**（本書の範囲の外）。種別で変わるのは、FAPI の応答のヘッダだけである。

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **`x-fapi-interaction-id` を返す**（FAPI 1.0 Baseline §6.2.1 の 11・12） | — | ✅（トークンの `aud` で引いた登録で決める。`IsFapiProfileClient`。`/userinfo` は `SetFapiInteractionId`、`/TestResource` は `TestResource.FapiInteractionIdOf`。`RT-384.1`） | ✅ 同左 | — | ✅ 同左（テストは fapi1 だけ） |


### 5.4 トークンの管理（`/revoke`・`/introspect`）

**経路（グラント）の無い口**なので、**2 節の表のどれかの経路で許す証明だけを通す**（`ClientModePolicy.IsAllowedOnAnyFlow`。表の許す範囲の和集合。#504）。

| 要件 | `normal` | `fapi1` | `fapi2` | `device` | `fapi_ciba` |
|---|---|---|---|---|---|
| **クライアント認証は MTLS か `private_key_jwt`**（FAPI 1.0 Advanced §5.2.2 の 14、`REQ-FAPI2-SP-5.3.2.1-3`。口を名指ししないので、すべての口に当てる。#504 の決め） | — `client_secret`・`private_key_jwt`・mTLS | ✅ `private_key_jwt`・mTLS（`CmnEndpoints.CheckProofOnTokenManagement`。`RT-504.1`・`.2`。**以前は証明を捨て、`client_secret` で取り消し・照会できた**。#504） | ✅ 同左 | — `client_secret` も通す（Device の行が証明を問わない） | ✅ 同左 |

---

## 6. 本書の直し方

- **要件を足す・変える Issue は、本書の該当の行も直す**（同じコミットで）。**未修正の弱点は書かない**（冒頭）
- **❌ のマスは、直したら ✅ にし、実装の場所と守るテストを書く**
- **登録種別か口を足す Issue は、すべての表に列か表を足し、全行を埋める**（空のマスを残さない。分からなければ ？）
