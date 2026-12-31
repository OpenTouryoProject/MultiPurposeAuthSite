# ANALYSIS-IdP.requirement.md — 仕様の要求の一覧と、測るテスト

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役。SAML 2.0 は IdP と、ID 連携の SP の役） / 最終更新: 2026-12-20（#588 で RFC 9068（JWT のアクセス トークン）の 11 節を足した。#587 で REQ-CIBA-7.1.1-3 の測るテストに `RT-587.*` を足した。#543 で REQ-FCIBA-5.2.2-3 を直した。#541 で REQ-PAR-2.2-2・REQ-PAR-7.1-1 を直した。#542 で REQ-DPOP-6.2-1 を直した。#573 で REQ-SAML-CORE-2.5.1.1-1 を測るにした。#544 で REQ-RFC9700-4.15.1-1 を直した。#469 で作成。#485 で SAML 2.0 の SP の役、#484 で IdP の役、#487 で PAR・DPoP・JARM・FAPI-CIBA・RFC 9700 を足した）

**仕様の MUST・MUST NOT・SHALL を 1 行 1 要求で抜き出し、それぞれを測るテストを対応させる。**
[`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md) は**標準からのズレ**の側から書くので、ズレていないと思っている所の漏れは見えない。本書は、仕様の文面の側から漏れを探す。
テストの役割分担は [`ANALYSIS-IdP.testcase.md`](ANALYSIS-IdP.testcase.md)（2.2 節・5 節）、入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。

- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）
- **要求の文面は、原典の要旨を日本語で書く。** 正は原典である（各節の冒頭に版と URL）
- **抜き出す役とレビューする役は、別のモデルにする**（#469）

## 書き方

- **ID**：`REQ-<仕様>-<節>-<番号>`。番号は、原典の番号付きの列挙ならその番号（入れ子なら `1.2` のように）、無ければ節の中の順番（例 `REQ-FAPI2-SP-5.3.2.2-6`・`REQ-FAPI2-SP-5.4.1-1.2`・`REQ-CIBA-7.1-3`）。
  **ID は変えない**（テストの根拠から引くため）。要求を足すときは、節の中で次の番号を使う
- **対象**：認可サーバ（AS）と資源サーバ（RS）が満たすもの。クライアントだけの要求は書かない。
  **ただし、クライアントが送る要求の形の要件（署名した要求の必須のクレームなど）は、OP が確かめる側の行として書く**（OP が確かめなければ、要件は守られない）。原典が OP に断ることまで求めていないものは、その旨を判定に書く。**SHOULD・MAY は書かない**（測る対象ではない）
- **適合性テスト**：`container/CTS/ResultBaseline.csv` のモジュール名（接頭辞 `fapi2-security-profile-final-`・`fapi-ciba-id1-`・`fapi1-advanced-final-` は省く。FAPI 1.0 Advanced のプランのモジュールには「（fapi1）」と添える）。**基準で SKIPPED のモジュールは、測っていない**として扱う
- **E2E・単体**：テストの識別子（[`../Tests/TESTCASES.md`](../Tests/TESTCASES.md)）
- **判定**

  | 判定 | 意味 |
  |---|---|
  | 測る | 適合性テストか E2E・単体テストが、要求に照らして確かめている |
  | 一部 | 要求の一部（経路・口・登録種別の一部）だけを確かめている。残りを括弧に書く |
  | 無い | 測るテストが無い。**今の振る舞いが仕様どおりなら否定のテストを足し、不適合なら起票する**（testcase.md 2.2 節） |
  | 要確認 | 測っているテストの範囲が、要求に届いているかを確かめていない |
  | 不適合 | 仕様と違う振る舞いを確かめた。起票した Issue を書く |
  | 測らない | 理由を書く（配備で決まる・対応しない機能・コードの設計で決まる） |

- **テストの根拠（`basis`）に、要求の ID を書いてよい**（仕様の節の書き方と並べる。`QUALITY.md` 7 節）

---

## 1. FAPI 2.0 Security Profile

原典：FAPI 2.0 Security Profile（Final。2025-02-22）<https://openid.net/specs/fapi-security-profile-2_0-final.html>。
MPAS では `client_mode=fapi2` の登録に当たる。

### 1.1 TLS（§5.2）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.2.1-1 | TLS で守った口だけを出し、ほかのサーバへも TLS でつなぐ | — | E2E は https で回す | 測らない（配備で決まる） |
| REQ-FAPI2-SP-5.2.1-2 | TLS 1.2 以上を使う | — | — | 測らない（配備で決まる。#369 の手引き） |
| REQ-FAPI2-SP-5.2.1-3 | BCP 195 の勧めに従う | happy-flow（TLS の確かめを含む） | — | 測らない（配備で決まる。#369） |
| REQ-FAPI2-SP-5.2.1-5 | サーバ証明書を RFC 9525 に従って確かめる（外へつなぐとき） | — | — | 測らない（.NET の既定の検証による） |
| REQ-FAPI2-SP-5.2.2-1 | TLS 1.2 では、BCP 195 の勧める暗号スイートだけを許す（ブラウザが使わない口） | happy-flow・ensure-holder-of-key-required | — | 測らない（配備で決まる。#369） |
| REQ-FAPI2-SP-5.2.3-1 | ブラウザが使う口で、TLS を外させる攻撃（stripping）を防ぐ | — | — | 測らない（配備で決まる。net10.0 は HSTS を使う） |
| REQ-FAPI2-SP-5.2.3-2 | ブラウザが使う口でも、TLS 1.2 では BCP 195 の暗号スイートだけを使う | — | — | 測らない（配備で決まる） |
| REQ-FAPI2-SP-5.2.3-3 | 認可エンドポイントで CORS を許さない | — | `RT-265.1`（口ごとの CORS）・`RT-469.1` | 測る |

### 1.2 認可サーバ（§5.3.2.1）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.2.1-1 | Discovery のメタデータ文書で、口などを配る | discovery-end-point-verification | `SM-1`・`RT-189.2` | 測る |
| REQ-FAPI2-SP-5.3.2.1-2 | ROPC（`grant_type=password`）の要求を断る | — | `FA-1.1`・`21-1.1`（ROPC は normal の登録だけ） | 一部（fapi2 の登録の ROPC を断ることは測っていない） |
| REQ-FAPI2-SP-5.3.2.1-3 | 機密クライアントだけを扱う | — | `FA-2.1` | 測る |
| REQ-FAPI2-SP-5.3.2.1-4 | 送信者に縛ったアクセス トークンだけを出す | ensure-holder-of-key-required | `RT-429.1`〜`.3`・`RT-346.4`・`RT-346.5`・`RT-346.9` | 測る |
| REQ-FAPI2-SP-5.3.2.1-5 | 縛り方は MTLS（RFC 8705）か DPoP（RFC 9449） | 各プランの mtls・dpop のバリアント | `RT-346.4`・`RT-346.5`・`RT-423.*` | 測る |
| REQ-FAPI2-SP-5.3.2.1-6 | クライアント認証は MTLS か `private_key_jwt` | ensure-client-assertion-in-token-endpoint・ensure-invalid-client-assertions-fail | `FA-2.1`・`RT-197.2`・`RT-424.3` | 測る |
| REQ-FAPI2-SP-5.3.2.1-7 | オープン リダイレクタを置かない | — | `RT-426.3`・`RT-427.3` | 一部（`post_logout_redirect_uri`・サインインの `ReturnUrl` の口は測る） |
| REQ-FAPI2-SP-5.3.2.1-8 | クライアント認証の JWT の `aud` に、issuer の文字列だけを受ける | ensure-client-assertion-with-wrong-aud-fails | `RT-323.1`・`RT-371.3` | 測る |
| REQ-FAPI2-SP-5.3.2.1-9 | refresh_token を入れ替えない（例外の場合を除く） | refresh-token | `RT-367.1` | 測る |
| REQ-FAPI2-SP-5.3.2.1-11 | 認可コードの寿命を最大 60 秒にする | — | `RT-471.1` | 測る（fapi2 の登録に認可エンドポイントで出すコードは、設定の値と 60 秒の短い方。#471） |
| REQ-FAPI2-SP-5.3.2.1-12 | DPoP を使うなら、認可コードを DPoP の鍵に縛る（RFC 9449 §10.1） | ensure-dpop-auth-code-binding-success・ensure-mismatched-dpop-jkt-fails・ensure-token-endpoint-fails-with-mismatched-dpop-proof-jkt | `RT-365.1`・`RT-365.2` | 測る |
| REQ-FAPI2-SP-5.3.2.1-13 | JWT の `iat`・`nbf` が 0〜10 秒先なら受け、60 秒より先なら断る | ensure-dpopproof-with-iat-10seconds-after-succeeds・ensure-request-object-with-nbf-8-seconds-in-the-future-is-accepted | `RT-412.1`（CIBA の署名した要求） | 一部（60 秒より先を断ることは CIBA の要求だけ。`client_assertion`・Request Object・DPoP の証明は無い） |

### 1.3 認可の要求（§5.3.2.2・§5.3.2.3）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.2.2-1 | `response_type` を `code` に限る | ensure-response-type-code-idtoken-fails・ensure-response-type-token-fails | — | 測る（適合性テスト。**`RT-346.9` は送信者の拘束の登録の項目を測るテストで、fapi2 の限定は測っていない**。#496） |
| REQ-FAPI2-SP-5.3.2.2-2 | クライアント認証付きの PAR（RFC 9126）を扱う | happy-flow | `RT-229.1`・`RT-246.1` | 測る |
| REQ-FAPI2-SP-5.3.2.2-3 | PAR を使わない認可要求を断る | ensure-unsigned-authorization-request-without-using-par-fails | `RT-497.1`・`RT-346.2` | 測る（fapi2 の登録は、登録の `require_pushed_authorization_requests` によらず断る。**以前は項目を立てたときだけ断っていた**。#497 で直した） |
| REQ-FAPI2-SP-5.3.2.2-4 | クライアント認証の無い PAR を断る | — | `RT-229.2` | 測る |
| REQ-FAPI2-SP-5.3.2.2-5 | PKCE を必須にし、方式は S256 に限る | par-plain-pkce-rejected・par-ensure-pkce-required・ensure-pkce-code-verifier-required | `RT-366.1` | 測る（PAR の口。**PAR を使わない fapi2 の要求は、PKCE の判定より前に PAR の必須で断る**ので、`RT-366.3` はクエリの PKCE を測らなくなった。#497） |
| REQ-FAPI2-SP-5.3.2.2-6 | PAR の要求に `redirect_uri` を求める | ensure-redirect-uri-in-authorization-request・ensure-request-object-without-redirect-uri-fails | `RT-422.1` | 測る |
| REQ-FAPI2-SP-5.3.2.2-7 | 認可応答に `iss`（RFC 9207）を返す | happy-flow | `RT-231.1`〜`.6` | 測る |
| REQ-FAPI2-SP-5.3.2.2-8 | 認可応答を暗号化しない接続で送らない。`http` の `redirect_uri` を許さない（ネイティブ クライアントを除く） | — | `RT-478.1`・`RT-478.2` | 測る（#478 で直した。登録はスキームを絞らず（ネイティブのため）、認可のときに、fapi2 はループバックでない http を、fapi1 は https でないものを断る。以前は完全一致だけを見ていた） |
| REQ-FAPI2-SP-5.3.2.2-9 | 使用済みの認可コードを断る | attempt-reuse-authorization-code-after-one-second | `TC-2.2`・`RT-421.*` | 測る |
| REQ-FAPI2-SP-5.3.2.2-10 | 利用者の資格情報を含む要求のリダイレクトに 307 を使わない | — | `ResponseShape`（`SH-RED-1`） | 測る（すべてのリダイレクトの応答で 307 を使わない） |
| REQ-FAPI2-SP-5.3.2.2-12 | PAR の `request_uri` の `expires_in` を 600 秒未満にする | — | `RT-469.7` | 測る（`RT-229.1`・`RT-353.2` は値の型） |
| REQ-FAPI2-SP-5.3.2.2-14 | OIDC を扱うなら、64 文字までの `nonce` を受ける | ensure-authorization-request-with-64-char-nonce-success | — | 測る |
| REQ-FAPI2-SP-5.3.2.3-1 | トークン応答で利用者の識別子を渡すなら、OIDC を扱う | — | — | 測らない（OIDC Core の行で測る） |

### 1.4 暗号と鍵（§5.4）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.4.1-1.1 | JWT を作る・受けるときに RFC 8725 に従う | — | — | 測らない（包括の要求。個々は下の行と、OIDC Core の行） |
| REQ-FAPI2-SP-5.4.1-1.2 | 署名の alg は PS256・ES256・EdDSA（Ed25519） | ensure-signed-request-object-with-RS256-fails・ensure-signed-client-assertion-with-RS256-fails（**どちらも SKIPPED**） | `RT-370.2`・`RT-370.4`・`RT-394.1`・`RT-395.1` | 測る（E2E。適合性テストでは測っていない） |
| REQ-FAPI2-SP-5.4.1-1.3 | `none` の alg を使わず、受けない | ensure-request-object-signature-algorithm-is-not-none | `TC-6`・`RT-374.2` | 測る |
| REQ-FAPI2-SP-5.4.1-2 | RSA の鍵は 2048 ビット以上 | — | `RT-477.1`・`RT-477.2`・`RT-490.1`・`RT-482.1` | 測る（クライアントの鍵で署名した JWT の検証で、2048 ビットより短い RSA の鍵を使わない。登録の種別によらない（RFC 7518 §3.3・§3.5）。#477。**DPoP の証明（ヘッダの `jwk`）も同じ**で、判定は Open棟梁 の `DPoPProof.Verify`（OpenTouryo#749）。**`/token`・PAR が同じ判定を通るが、E2E が測るのは `/token` だけ**。#490。**id_token を暗号化する鍵（fapi2 の登録の `jwk_rsa_publickey`）も同じ**で、短ければその登録の要求を断る（RFC 7518 §4.2・§4.3。`CheckClientMode`。#482） |
| REQ-FAPI2-SP-5.4.1-3 | 楕円曲線の鍵は 224 ビット以上 | — | — | 測る（構成で決まる：FAPI の登録が受ける EC の alg は ES256 だけ（`FapiTokenEndpointAuthSigningAlgs`・`FapiRequestObjectSigningAlgs`）で、部品が鍵の crv を P-256 に限る（Open棟梁 の `JwsFactory.IsSameKeyType`）。ES256 で受ける E2E は `RT-370.*`） |
| REQ-FAPI2-SP-5.4.1-4 | 利用者が扱わない資格情報（トークン・認可コードなど）は 128 ビット以上のエントロピーで作る | — | — | 測らない（コードの設計で決まる） |
| REQ-FAPI2-SP-5.4.2-1 | `jwks_uri` を TLS だけで配る | — | — | 測らない（配備で決まる） |
| REQ-FAPI2-SP-5.4.3-1 | 検証の鍵を選ぶとき、`kty`・`use`・`alg` なども見る | — | `RT-370.*`・`RT-408.*` | 一部（登録で `use=sig`（か `use` 無し）の鍵だけを受け、検証では alg と `kty`・曲線を合わせる。`ClientRegistrationProvider.Metadata.cs`・`CmnRequestObjectEndpoint.SelectVerifyingJws`） |

### 1.5 資源サーバ（§5.3.4）

MPAS の資源サーバの役は `/userinfo` などの保護された口。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.4-1 | アクセス トークンを HTTP ヘッダ（RFC 6750 §2.1・RFC 9449 §7.1）で受ける | happy-flow・access-token-type-header-case-sensitivity | `TC`（UserInfo）・`RT-346.4` | 測る |
| REQ-FAPI2-SP-5.3.4-2 | クエリのアクセス トークン（RFC 6750 §2.3）を受けない | — | `21-2.1` | 測る |
| REQ-FAPI2-SP-5.3.4-3 | アクセス トークンの正しさ・完全性・期限・失効を確かめる | — | `RT-196.6`（失効） | 一部（期限切れ・改ざんは要確認） |
| REQ-FAPI2-SP-5.3.4-4 | トークンの認可が資源に足りるかを確かめ、足りなければ RFC 6750 §3.1 のエラー | — | `RT-294.80`・`RT-307.2` | 測る |
| REQ-FAPI2-SP-5.3.4-5 | 送信者に縛ったトークンを、MTLS・DPoP で確かめる | ensure-holder-of-key-required・dpop-negative-tests | `RT-346.5`・`RT-423.1`・`RT-423.2` | 測る |

---

## 2. FAPI 2.0 Message Signing

原典：FAPI 2.0 Message Signing（Final。2025-09-25）<https://openid.net/specs/fapi-message-signing-2_0-final.html>。
資源サーバへの要求・応答の署名（HTTP Message Signatures）の要求は、原典に無い。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-MS-5.3.1-1 | PAR で、署名した Request Object（JAR。RFC 9101）を扱い、求め、確かめる | ensure-unsigned-request-at-par-endpoint-fails・ensure-request-object-with-invalid-signature-fails | `RT-336.6`・`RT-370.4`・`RT-346.3` | 測る（登録の `require_signed_request_object` を立てたとき。#346） |
| REQ-FAPI2-MS-5.3.1-2 | Request Object の `aud` は、AS の issuer（か、それを含む配列） | ensure-request-object-with-bad-aud-fails・ensure-request-object-with-multiple-aud-succeeds | `RT-336.1` | 測る |
| REQ-FAPI2-MS-5.3.1-3 | Request Object に、60 分より前でない `nbf` を求める | ensure-request-object-without-nbf-fails・ensure-request-object-with-nbf-over-60-fails | `RT-336.4`・`RT-336.6` | 測る |
| REQ-FAPI2-MS-5.3.1-4 | Request Object に、`nbf` から 60 分以内の `exp` を求める | ensure-request-object-without-exp-fails・ensure-request-object-with-exp-over-60-fails・ensure-expired-request-object-fails | `RT-336.4`・`RT-336.6` | 測る |
| REQ-FAPI2-MS-5.3.1-5 | ヘッダの `typ` が `oauth-authz-req+jwt` の Request Object を受ける | — | `RT-469.8` | 測る（fapi2 の PAR） |
| REQ-FAPI2-MS-5.4.1-1 | 署名した認可応答（JARM）を扱い、求め、出す | fapi2-ms-*-jarm のプランの happy-flow | `RT-370.5`・`RT-394.1`・`RT-378.1` | 一部（fapi2 の登録で JARM を求めること（JARM でない要求を断ること）は要確認） |
| REQ-FAPI2-MS-5.5.1-1 | JWT の形で出すイントロスペクションの応答を、RFC 9701 に従って署名する | — | — | 測らない（JWT の形のイントロスペクションの応答は出さない） |

---

## 3. CIBA Core 1.0

原典：OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0（Final。2021-09-01）<https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html>。
**MPAS は poll だけを扱う**（Discovery の `backchannel_token_delivery_modes_supported`）。ping・push だけの要求は「測らない（対応しない）」とした。
**FAPI-CIBA（ID1）の要求は 9 節**に置く。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-CIBA-4-1 | Discovery に `backchannel_token_delivery_modes_supported` を載せる | discovery-end-point-verification | `RT-189.2` | 測る |
| REQ-CIBA-4-2 | Discovery に `backchannel_authentication_endpoint` を載せる | discovery-end-point-verification | `RT-189.2` | 測る |
| REQ-CIBA-4-3 | 登録で `subject_type` が pairwise なら、正しい `jwks_uri` があるかを確かめる | — | — | 測らない（動的登録は CIBA の登録項目（`backchannel_token_delivery_mode`）を扱わない） |
| REQ-CIBA-7-1 | バックチャネル認証の口は TLS を使う | — | — | 測らない（配備で決まる） |
| REQ-CIBA-7.1-1 | クライアント認証の `aud` に、issuer・トークン エンドポイント・バックチャネル認証の口の URL を受ける | ensure-client-assertion-with-iss-aud-to-token-endpoint-succeeds | `RT-371.1`・`RT-398.2` | 測る（**RFC 10070 は CIBA を更新していないので、CIBA の流れだけ 3 つを受ける。** ほかの口は issuer だけ。#371・#398） |
| REQ-CIBA-7.1-2 | 認証要求は `openid` の scope を含む | — | `RT-196.17` | 測る |
| REQ-CIBA-7.1-3 | ping・push では `client_notification_token` を求め、長さと形を確かめる | — | — | 測らない（ping・push に対応しない） |
| REQ-CIBA-7.1.1-1 | 署名した要求の JWT は、認証要求のパラメタをすべて含む | 各 ensure-request-object-* | `RT-233.1`〜`.3` | 測る |
| REQ-CIBA-7.1.1-2 | 署名した要求は、非対称の署名で守る | ensure-request-object-signature-algorithm-is-none-fails・ensure-request-object-signature-algorithm-is-bad-fails | `RT-395.2` | 測る |
| REQ-CIBA-7.1.1-3 | 署名した要求は `aud`・`iss`・`exp`・`iat`・`nbf`・`jti` を含む | ensure-request-object-missing-*-fails（6 つ） | `RT-234.2`・`RT-234.3`・`RT-336.5`・`RT-587.1`・`RT-587.2` | 測る（`jti` は、`iss` と組で、要求の `exp` まで 1 回だけ使わせる（MPAS の方針。#587）） |
| REQ-CIBA-7.1.1-4 | `aud` は OP の issuer | ensure-request-object-bad-aud-fails | `RT-234.1` | 測る |
| REQ-CIBA-7.1.1-5 | `iss` はクライアントの `client_id` | ensure-request-object-bad-iss-fails・ensure-different-client-id-and-issuer-in-backchannel-authorization-request | `RT-234.5` | 測る |
| REQ-CIBA-7.1.1-6 | 署名した要求のとき、認証要求のパラメタを JWT の外（HTTP の要求のパラメタ）に置かない | — | `RT-233.2`（`request` と `request_uri` の両方なら `request` を使う） | 測らない（クライアントへの要求。OP が断ることは原典に無い） |
| REQ-CIBA-7.2-1 | ヒント（`login_hint_token`・`id_token_hint`・`login_hint`）が 1 つでなければ `invalid_request` を返す（§7.1 は、クライアントに 1 つだけを求める） | ensure-authorization-request-with-multiple-hints-fails | `RT-196.17` | 測る |
| REQ-CIBA-7.2-2 | ヒントが正しく、正しい利用者に当たるかを確かめる | — | `RT-196.18`・`RT-337.1` | 測る |
| REQ-CIBA-7.2-3 | 必須のパラメタが揃い、使い方が仕様どおりかを確かめる | — | `RT-196.17`・`RT-294.76`・`RT-337.2` | 測る |
| REQ-CIBA-7.2-4 | 知らないパラメタは無視する | — | `RT-469.6` | 測る（フォームと、署名した `request` の中の両方） |
| REQ-CIBA-7.2-5 | 誤りがあれば §13 のエラー応答を返す | — | `RT-196.16`〜`.18`・`RT-210.1` | 測る |
| REQ-CIBA-7.3-1 | 応答に `auth_req_id` を返す | fapi-ciba-id1 | `EX-8.1` | 測る |
| REQ-CIBA-7.3-2 | `auth_req_id` は 128 ビット以上のエントロピーを持つ | — | — | 測らない（コードの設計で決まる） |
| REQ-CIBA-7.3-3 | `auth_req_id` の文字を `A-Z`・`a-z`・`0-9`・`.`・`-`・`_` に限る | — | `ResponseShape`（`SH-CIBA-1`） | 測る（すべての応答の形の判定） |
| REQ-CIBA-7.3-4 | 応答に `expires_in`（正の整数の JSON の数値）を返す | fapi-ciba-id1 | `RT-294.76`・`ResponseShape`（`SH-CIBA-2`） | 測る（型は、すべての応答の形の判定で測る） |
| REQ-CIBA-8-1 | 利用者を認証したら、認可の判断を得る | fapi-ciba-id1 | `EX-8.1`・`EX-8.2`・`EX-8.4` | 測る |
| REQ-CIBA-9-1 | クライアントの通知の口は https | — | — | 測らない（ping・push に対応しない） |
| REQ-CIBA-10-1 | 結果は登録した方式でだけ渡す | — | — | 測らない（poll だけ） |
| REQ-CIBA-10.1-1 | トークン要求の `grant_type` は `urn:openid:params:grant-type:ciba` | fapi-ciba-id1 | `EX-8.1` | 測る |
| REQ-CIBA-10.1-2 | `auth_req_id` が、このクライアントへの応答で出したものかを確かめ、違えばエラー | ensure-wrong-client-id-in-token-endpoint-request・ensure-wrong-auth-req-id-in-token-endpoint-request | `RT-387.1`・`RT-294.44` | 測る |
| REQ-CIBA-10.2-1 | ping の通知でリダイレクトを追わない | — | — | 測らない（ping に対応しない） |
| REQ-CIBA-10.3.1-1 | push で ID トークンに `at_hash`・`urn:openid:params:jwt:claim:auth_req_id` を入れ、refresh_token も渡すなら `urn:openid:params:jwt:claim:rt_hash` も入れる | — | — | 測らない（push に対応しない） |
| REQ-CIBA-11-1 | `auth_req_id` が正しくないか別のクライアントに出したものなら `invalid_grant` | ensure-wrong-auth-req-id-in-token-endpoint-request | `RT-294.44`・`RT-387.1` | 測る |
| REQ-CIBA-11-2 | 速すぎるポーリングに `slow_down` を返し、間隔を 5 秒以上延ばす | — | `RT-305.2` | 測る |
| REQ-CIBA-11-3 | push の登録のトークン要求を断る | — | — | 測らない（push に対応しない） |
| REQ-CIBA-12-1 | push のエラーの通知 | — | — | 測らない（push に対応しない） |
| REQ-CIBA-13-1 | エラー応答の `error` は §13 の一覧のコード | — | `RT-196.16`〜`.18`・`RT-210.1` | 測る |
| REQ-CIBA-13-2 | `error_description` の文字を %x20-21 / %x23-5B / %x5D-7E に限る | — | `ResponseShape`（`SH-ERR-2`）・`RT-474.1` | 測る（すべての応答の形の判定。以前は、地域化したリソースを要求の言語で引いていたので、トークン エンドポイント・CIBA・認可エンドポイントの `error_description` が日本語になることがあった（#474 で直した）） |
| REQ-CIBA-13-3 | `error_uri` は URI-reference の形で、%x21 / %x23-5B / %x5D-7E に限る | — | `ResponseShape`（`SH-ERR-4`） | 測る（`error_uri` を返すときの文字。今は返していない） |

---

## 4. OpenID Connect Core 1.0

原典：OpenID Connect Core 1.0 incorporating errata set 2（2023-12-15）<https://openid.net/specs/openid-connect-core-1_0.html>。
適合性テストのモジュールは `oidcc-` の接頭辞を省く。**セルフ発行の OP（§7）は対象外。** 他の節を「同じ」とだけ言う節（§3.2.2.2〜§3.2.2.4・§3.3.2.2〜§3.3.2.4・§3.3.3.1〜§3.3.3.4）は、元の節の行で測る。

### 4.1 ID トークン（§2）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-2-1 | `iss` を入れる | server | `TC-6.2` | 測る |
| REQ-OIDC-2-2 | `sub` を入れ、255 文字の ASCII を超えない | server | `TC-6.2` | 一部（長さは測らない。利用者 ID・pairwise の値の作り方で決まる） |
| REQ-OIDC-2-3 | `aud` に RP の `client_id` を入れる | server | `TC-6.2` | 測る |
| REQ-OIDC-2-4 | `exp` を入れる | server | `TC-6.2` | 測る |
| REQ-OIDC-2-5 | `iat` を入れる | server | `TC-6.2` | 測る |
| REQ-OIDC-2-6 | `max_age` の要求か、`auth_time` を必須のクレームとして求められたら、`auth_time` を入れる | max-age-1・max-age-10000 | `RT-294.88` | 一部（必須のクレームとしての要求は、`claims` を反映しないので測らない） |
| REQ-OIDC-2-7 | 認可要求に `nonce` があれば、ID トークンに `nonce` を入れる | server | `RT-191.1`・`RT-191.2`・`TC-6.2` | 測る |
| REQ-OIDC-2-8 | `azp` を入れるなら、その値は RP の `client_id` | — | — | 測らない（`azp` を出さない。`aud` は 1 つだけ。`Util/Sts/IdTokenAudience.cs` の remarks） |
| REQ-OIDC-2-9 | JWS で署名する | idtoken-signature・idtoken-rs256 | `TC-6.3` | 測る |
| REQ-OIDC-2-10 | 暗号化するなら、署名してから暗号化する（Nested JWT） | — | `RT-352.1`・`RT-355.1` | 測る |
| REQ-OIDC-2-11 | ID トークンを返す応答の型では、`alg` に `none` を使わない | idtoken-unsigned（**SKIPPED**） | `TC-6.3` | 測る（E2E） |

### 4.2 認可エンドポイント（§3.1.2・§3.2.2・§3.3.2）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-3.1.2-1 | 認可エンドポイントは TLS を使う | — | — | 測らない（配備で決まる） |
| REQ-OIDC-3.1.2.1-1 | 認可要求に HTTP の GET と POST の両方を受ける | ensure-post-request-succeeds | `RT-359.1`・`RT-359.2` | 測る |
| REQ-OIDC-3.1.2.1-2 | `redirect_uri` は、事前に登録した値のどれかと完全に一致する | ensure-registered-redirect-uri（REVIEW）・redirect-uri-query-mismatch（REVIEW）・redirect-uri-query-added（REVIEW） | `TC-1.3`・`RT-306.1` | 測る |
| REQ-OIDC-3.1.2.1-3 | `prompt=none` では、認証・同意の画面を出さない | prompt-none-logged-in・prompt-none-not-logged-in | `RT-272.2`・`RT-247.4` | 測る |
| REQ-OIDC-3.1.2.1-4 | `prompt=login` で再認証できなければ、エラー（`login_required` など）を返す | prompt-login（REVIEW） | `RT-272.8`（再認証を求める） | 一部（再認証できない場合は測っていない） |
| REQ-OIDC-3.1.2.1-5 | `prompt=consent` で同意を得られなければ、エラー（`consent_required` など）を返す | — | `RT-272.5`（同意の画面を出す） | 一部（同意を得られない場合は測っていない） |
| REQ-OIDC-3.1.2.1-6 | `prompt=select_account` でアカウントを選ばせられなければ、エラー（`account_selection_required` など）を返す | — | `RT-272.9`（同意の画面を出す） | 不適合（#273。function.md に記録。アカウントを選ぶ画面は無く、エラーも返さない） |
| REQ-OIDC-3.1.2.1-7 | `max_age` を過ぎていれば、再認証を試みる | max-age-1（REVIEW） | `RT-247.1`・`RT-294.17`・`RT-294.63` | 測る |
| REQ-OIDC-3.1.2.1-8 | `max_age` を使ったら、ID トークンに `auth_time` を入れる | max-age-1・max-age-10000 | `RT-294.88` | 測る |
| REQ-OIDC-3.1.2.1-9 | `id_token_hint` の利用者がサインイン中の利用者と違えば、エラー（`login_required` など）を返す | id-token-hint | — | 一部（適合性テストは一致する場合だけ） |
| REQ-OIDC-3.1.2.2-1 | OAuth 2.0 のパラメタを、OAuth 2.0 の仕様に従ってすべて確かめる | — | TC・EX の群 | 測らない（包括の要求。個々は RFC 6749 の行で測る） |
| REQ-OIDC-3.1.2.2-2 | `scope` があり、`openid` を含むことを確かめる（§3.1.2.1 は、OIDC の要求に `openid` を求める） | — | `TC-6.1` | 測る（`openid` の無い要求は OAuth 2.0 の要求として扱い、`id_token` を出さない。OIDC の要求として断る場面は無い） |
| REQ-OIDC-3.1.2.2-3 | 必須のパラメタが揃い、使い方が仕様どおりかを確かめる | response-type-missing・ensure-request-without-nonce-fails | `RT-190.1`・`RT-247.3`・`RT-272.1` | 測る |
| REQ-OIDC-3.1.2.2-4 | `sub` に値を指定して求められたら、その利用者のときだけ成功を返し、違う利用者の ID トークン・アクセス トークンを返さない | — | `RT-476.2`〜`.4`・`RT-476.6` | 測る（#476 で直した。`id_token_hint` の経路。以前はヒントの利用者を見ずに、今の利用者で応答していた。`claims` の `sub` は、`claims` に対応しない（`claims_parameter_supported=false`）ので当たらない） |
| REQ-OIDC-3.1.2.2-5 | `id_token_hint` があれば、自分が出した ID トークンかを確かめる | id-token-hint | `RT-476.1`・`RT-476.5` | 測る（#476 で直した。以前は認可エンドポイントが `id_token_hint` を読まず、ほかの OP の ID トークンをヒントにした `prompt=none` にも認可コードを返した。適合性テストの id-token-hint は正しいヒントで成功することだけを測る） |
| REQ-OIDC-3.1.2.2-6 | 誤りがあれば、エラー応答を返す | — | `RT-247.3`・`RT-272.1`・`RT-362.*` | 測る |
| REQ-OIDC-3.1.2.3-1 | 未サインイン・`prompt=login`・`max_age` 超えなどのとき、利用者の認証を試みる | — | `SM-5`・`RT-272.8`・`RT-247.1` | 測る |
| REQ-OIDC-3.1.2.3-2 | `prompt=none` では利用者とやり取りせず、サインインしていなければエラーを返す | prompt-none-not-logged-in | `RT-247.4`・`RT-420.1` | 測る |
| REQ-OIDC-3.1.2.3-3 | 利用者とやり取りする画面で、CSRF とクリックジャッキングを防ぐ | — | `RT-469.2`（サインインの画面）・`RT-475.1`（同意の画面）・`RT-475.2`（管理画面・エラー画面） | 測る（#475 で直した。以前は net10.0 版の同意の画面に `X-Frame-Options`・`frame-ancestors` が付かなかった。両版とも、画面の応答すべてにグローバルなフィルタで付ける。form_post の応答の画面だけ付けない（`RT-475.3`）） |
| REQ-OIDC-3.1.2.4-1 | 認証の後、RP に情報を渡す前に、認可の判断（同意）を得る | — | `RT-294.1`・`RT-272.4`・`RT-272.7` | 測る |
| REQ-OIDC-3.1.2.5-1 | 認可コード フローの応答は、RFC 6749 §4.1.2 のパラメタ（`code`・`state`）を返す | server | `SM-5` | 測る |
| REQ-OIDC-3.1.2.6-1 | `redirect_uri` が正しくなければ、そこへリダイレクトしない | — | `TC-1.3`・`RT-362.1`〜`.3` | 測る |
| REQ-OIDC-3.1.2.6-2 | エラー応答に `error` を入れ、要求に `state` があれば `state` も返す | — | `RT-247.2`・`RT-272.4` | 一部（`state` は測っていない。形の判定（`ResponseShape`）は JSON の応答だけで、リダイレクトの応答は見ない） |
| REQ-OIDC-3.2.2.1-1 | Implicit でも、`redirect_uri` は登録した値と完全に一致する | implicit のプラン | `TC-1.3`（認可コード フロー） | 測る（適合性テスト） |
| REQ-OIDC-3.2.2.1-2 | Implicit では、ネイティブ アプリでなければ `http` の `redirect_uri` を使わせない | — | `RT-478.3` | 測る（#478 で直した。Implicit の要求だけ、ループバックでない http を断る。Hybrid は §3.1.2.1 を引くので断らない。以前は完全一致だけを見ていた） |
| REQ-OIDC-3.2.2.5-1 | Implicit の `token_type` は `Bearer`（か、取り決めた値） | implicit のプラン | `ResponseShape`（`SH-RED-2`） | 測る（すべてのリダイレクトの応答で `Bearer` か `DPoP`） |
| REQ-OIDC-3.2.2.5-2 | Implicit の応答に `id_token` を入れ、要求に `state` があれば返す | implicit のプラン | `TC-3.1` | 測る |
| REQ-OIDC-3.2.2.6-1 | Implicit のエラー応答は、`redirect_uri` のフラグメントで返す | implicit のプラン（prompt-none-not-logged-in など） | — | 測る（適合性テスト） |
| REQ-OIDC-3.2.2.10-1 | Implicit の ID トークンには `nonce` を入れる | implicit のプラン | `RT-190.1`・`RT-190.2` | 測る |
| REQ-OIDC-3.2.2.10-2 | `id_token token` の ID トークンには `at_hash` を入れる | implicit のプラン | `RT-360.4`・`RT-453.1` | 測る |
| REQ-OIDC-3.3.2.6-1 | Hybrid のエラー応答は、`redirect_uri` のフラグメントで返す | hybrid のプラン | — | 測る（適合性テスト） |
| REQ-OIDC-3.3.2.11-1 | Hybrid で認可要求に `nonce` があれば、ID トークンに入れる | hybrid のプラン | `RT-361.*` | 測る |
| REQ-OIDC-3.3.2.11-2 | `code id_token token` の ID トークンには `at_hash` を入れる | hybrid のプラン | `EX-5.3`・`RT-453.1` | 測る |
| REQ-OIDC-3.3.2.11-3 | `code id_token`・`code id_token token` の ID トークンには `c_hash` を入れる | hybrid のプラン | `EX-5.1`・`EX-5.3`・`RT-360.3` | 測る |

### 4.3 トークン エンドポイント（§3.1.3・§3.3.3）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-3.1.3-1 | トークン エンドポイントは TLS を使う | — | — | 測らない（配備で決まる） |
| REQ-OIDC-3.1.3.2-1 | トークン要求を確かめる（クライアント認証・コードの発行先・使用済み・`redirect_uri`） | codereuse・codereuse-30seconds | `TC-2.*`・`RT-186.*`・`RT-197.4`・`RT-197.5` | 測る |
| REQ-OIDC-3.1.3.3-1 | `token_type` は `Bearer`（RFC 6750） | server | `ResponseShape`（`SH-TOK-5`） | 測る（すべてのトークン応答で `Bearer` か `DPoP`） |
| REQ-OIDC-3.1.3.3-2 | トークン応答に `id_token` を入れる | server | `TC-6.1`・`RT-183.1` | 測る |
| REQ-OIDC-3.1.3.3-3 | トークンを含む応答に `Cache-Control: no-store` を付ける | — | `TC-3.2`・`RT-218.1` | 測る |
| REQ-OIDC-3.3.3.6-1 | Hybrid で 2 つの ID トークンを出すなら、`iss` と `sub` を同じにする | hybrid のプラン | `EX-5.4` | 測る |

### 4.4 クレームと UserInfo（§5）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-5.1-1 | `email` は RFC 5322 の addr-spec の形 | scope-email | — | 測らない（値は利用者の登録で決まる。登録の画面は `[EmailAddress]` で形を確かめる） |
| REQ-OIDC-5.1-2 | `picture` は画像ファイルを指す URL | scope-profile | — | 測らない（値は利用者の非構造データを写すだけで、形は運用者が入れる値で決まる） |
| REQ-OIDC-5.1-3 | `phone_number_verified` が真なら、`phone_number` は E.164 の形 | scope-phone | `RT-479.1`・`RT-479.2` | 測る（電話番号の画面で、区切りを取り除いて E.164 の形にそろえて保存し、SMS もクレームも保存した値をそのまま使う。国番号の無い入力は断る。#479） |
| REQ-OIDC-5.3-1 | UserInfo エンドポイントは TLS を使う | — | — | 測らない（配備で決まる） |
| REQ-OIDC-5.3-2 | UserInfo に GET と POST の両方を受ける | userinfo-get・userinfo-post-header・userinfo-post-body | `RT-294.80` | 測る |
| REQ-OIDC-5.3-3 | UserInfo に Bearer のアクセス トークンを受ける（§5.3 は、クライアントが Bearer で送ることを求める。OP の側はそれを受けること） | userinfo-get | `TC-6.5`・`RT-196.5`・`RT-196.6` | 測る |
| REQ-OIDC-5.3.2-1 | UserInfo のクレームを JSON のオブジェクトで返す | userinfo-get | `TC-6.5` | 測る |
| REQ-OIDC-5.3.2-2 | UserInfo の応答に、いつも `sub` を入れる | userinfo-get | `ResponseShape`（`SH-UI-1`） | 測る |
| REQ-OIDC-5.3.2-3 | UserInfo の応答に `Content-Type` を付け、JSON なら `application/json` | — | `ResponseShape`（`SH-1`） | 測る（JSON の本文のとき） |
| REQ-OIDC-5.3.2-4 | 署名・暗号化した UserInfo の応答の規則（`application/jwt`・署名してから暗号化） | userinfo-rs256（FAILED） | — | 測らない（署名した UserInfo は見送った。#414） |
| REQ-OIDC-5.5-1 | `claims` パラメタの知らないメンバーは無視する | — | `RT-294.90`〜`.92` | 測らない（`claims` を反映しない。function.md） |
| REQ-OIDC-5.5.1-1 | 求められたクレームを返さなくても、エラーにしない | claims-essential（WARNING） | `RT-294.91` | 測る |
| REQ-OIDC-5.5.1.1-1 | 必須の `acr` を値で求められたら、そのどれかの `acr` を返す | — | — | 測らない（`claims` を反映しない。function.md） |
| REQ-OIDC-5.6-1 | 通常のクレーム（Normal Claims）を扱う | scope-* | `TC-6.5`・`RT-261.1` | 測る |
| REQ-OIDC-5.6.2-1 | 集約・分散のクレームの形（`_claim_names`・`_claim_sources`） | — | — | 測らない（集約・分散のクレームを出さない） |
| REQ-OIDC-5.7-1 | `sub` は発行者の中で一意で、別の利用者に付け直さない | — | `RT-151.1`・`RT-151.2`・`RT-595.1`・`RT-582.1`・`RT-582.2` | 測らない（利用者 ID の作り方で決まる。**STS 専用モードで、サインインし直しても変わらないことは `RT-595.1` が測る**（#595 までは毎回変わった）） |

### 4.5 Request Object（§6）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-6-1 | `request` と `request_uri` を一緒に使わせない | — | `RT-233.2`（CIBA は `request` を使う） | 一部（原典はクライアントへの MUST で、OP に断ることは求めていない。CIBA で両方が来たら `request` を使う（`RT-233.2`）。認可エンドポイントは測っていない） |
| REQ-OIDC-6.1-1 | `request` パラメタに対応しないなら、`request_not_supported` を返す | unsigned-request-object-supported-correctly-or-rejected-as-unsupported（**SKIPPED**） | `RT-446.1` | 測る（E2E） |
| REQ-OIDC-6.1-2 | Request Object の中に `request`・`request_uri` を入れさせない | par-authorization-request-containing-request_uri（FAPI 2.0 MS のプラン） | `RT-380.1`（PAR） | 一部（PAR だけ。`/ros`・外部の `request_uri` は無い） |
| REQ-OIDC-6.2-1 | `request_uri` パラメタに対応しないなら、`request_uri_not_supported` を返す | — | `RT-362.1`（登録していない外部の `request_uri`） | 測る |
| REQ-OIDC-6.2-2 | `request_uri` のスキームは https（取りに行く Request Object が OP の確かめられる署名付きなら除く） | — | `RT-374.2`・`RT-376.*` | 測る（Request Object は署名したものだけを受ける（function.md の `alg=none`）ので、原典の例外（OP が確かめられる署名）に当たる。内部のアドレスは `RT-376.*`） |
| REQ-OIDC-6.2.3-1 | `request_uri` を GET で取りに行く | request-uri-signed-rs256 | `RT-374.2` | 測る |
| REQ-OIDC-6.3.1-1 | 暗号化した Request Object を JWE に従って復号する | — | — | 測らない（暗号化した Request Object を受けない。`request_object_encryption_*` を広告していない） |
| REQ-OIDC-6.3.1-2 | 復号したものが署名されていれば、§6.3.2 で署名を確かめる | — | — | 測らない（同上） |
| REQ-OIDC-6.3.1-3 | 復号に失敗したらエラーを返す | — | — | 測らない（同上） |
| REQ-OIDC-6.3.2-1 | 署名の `alg` は、登録の `request_object_signing_alg` と一致する | — | — | 一部（コードで確かめた：`CmnRequestObjectEndpoint.SelectVerifyingJws` が、登録の `request_object_signing_alg` と違う alg を断る。登録したクライアントが種データに無く、E2E は無い。受ける側の同じ形は `RT-262.1`（`token_endpoint_auth_signing_alg`）） |
| REQ-OIDC-6.3.2-2 | 署名を、その `client_id` と alg に合う鍵で確かめる | request-uri-signed-rs256 | `RT-197.3`・`RT-374.2`・`RT-408.1` | 測る |
| REQ-OIDC-6.3.2-3 | 署名の確かめに失敗したらエラーを返す | ensure-request-object-with-invalid-signature-fails（FAPI 2.0 MS のプラン） | `RT-233.3`（CIBA） | 測る |
| REQ-OIDC-6.3.3-1 | 認可要求のパラメタを、Request Object の値から組み立てる | ensure-different-state-inside-and-outside-request-object・state-only-outside-request-object-not-used（FAPI 2.0 のプラン） | `RT-374.2` | 測る |

### 4.6 Subject Identifier（§8）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-8-1 | Discovery に、扱う Subject Identifier の種類（`subject_types_supported`）を載せる | discovery-endpoint-verification | `SM-1` | 測る |
| REQ-OIDC-8.1-1 | pairwise では、Sector Identifier ごとに一意の `sub` を作る | registration-sector-uri | `RT-140.3`・`RT-364.4` | 測る |
| REQ-OIDC-8.1-2 | pairwise の `sub` は、OP のほかには元に戻せない | — | — | 測らない（作り方（ハッシュ）で決まる） |
| REQ-OIDC-8.1-3 | 違う Sector Identifier からは、違う `sub` になる | — | `RT-364.4` | 測る |
| REQ-OIDC-8.1-4 | `sub` の作り方は決定的（同じ入力なら同じ値） | — | `RT-140.3` | 測る |
| REQ-OIDC-8.1-5 | `sector_identifier_uri` は https の URL（登録で確かめる） | registration-sector-bad | `RT-364.3` | 測る |
| REQ-OIDC-8.1-6 | pairwise で `redirect_uris` が複数のホストにまたがるなら、`sector_identifier_uri` を求める（登録で確かめる） | — | — | 測らない（意図的な違い。`sector_identifier_uri` が無ければ Sector は `client_id` なので、ホストが複数でも決まる。`PPIDExtension.GetSector`。function.md） |

### 4.7 クライアント認証・署名と暗号化（§9・§10）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-9-1 | クライアント認証の JWT の `aud` に、自分が含まれるかを確かめる | ensure-client-assertion-with-iss-aud-succeeds | `RT-323.1`・`RT-398.1` | 測る |
| REQ-OIDC-9-2 | クライアント認証の JWT は 1 回だけ使わせる（取り決めが無い限り） | — | `RT-472.1`・`RT-472.2` | 測る（`iss` と `jti` の組を `exp` の後まで記録し、2 回目は口を問わず `invalid_client`。`jti` の無い JWT も断る。#472） |
| REQ-OIDC-9-3 | `exp` を過ぎた JWT を受けない | ensure-client-assertion-with-exp-is-5-minutes-in-past-fails（FAPI 2.0 のプラン） | — | 測る（適合性テスト） |
| REQ-OIDC-9-4 | クライアント認証の JWT の知らないクレームは無視する | — | `RT-469.4` | 測る |
| REQ-OIDC-9-6 | クライアント認証の JWT に、必須のクレーム（`iss`・`sub`・`aud`・`jti`・`exp`）があることを確かめる | ensure-client-assertion-with-no-sub-fails（FAPI 2.0 のプラン） | `RT-336.7`（`sub` が `client_id` でない）・`RT-472.2`（`jti` が無い・文字列でない） | 一部（`sub` と `jti` だけ。`iss`・`aud`・`exp` の無いものは測っていない） |
| REQ-OIDC-9-5 | `client_assertion_type` は `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` | ensure-invalid-client-assertions-fail（FAPI 2.0 のプラン） | — | 測る（適合性テスト。#368） |
| REQ-OIDC-10-1 | 署名と暗号化の両方なら、署名してから暗号化する | — | `RT-352.1`・`RT-355.1` | 測る |
| REQ-OIDC-10.1-1 | 署名の alg は、受け手の扱える alg から選ぶ | — | `RT-355.1`・`RT-394.1` | 測る |
| REQ-OIDC-10.1-2 | 署名の秘密鍵は、自分の JWK Set に載せた公開鍵と対 | idtoken-signature | `SM-3`・`TC-6.3` | 測る |
| REQ-OIDC-10.1-3 | JWK Set に鍵が複数あるなら、ヘッダに `kid` を入れる | — | `RT-352.1` | 測る |
| REQ-OIDC-10.1-4 | 署名の鍵の用途は署名を含む | — | — | 測らない（配備の鍵で決まる） |
| REQ-OIDC-10.1-5 | 対称の署名（MAC）は、公開クライアントには使わない | — | — | 測らない（対称の署名を使わない） |
| REQ-OIDC-10.2-1 | 暗号化の alg は、受け手の扱える alg から選ぶ | — | `RT-352.1` | 一部（暗号化は広告した `RSA-OAEP`・`A256GCM` だけで、FAPI 2.0 の登録の ID トークンに使う。登録の `id_token_encrypted_response_alg` は見ない） |
| REQ-OIDC-10.2-2 | 暗号化には、受け手が JWK Set に載せた暗号化の公開鍵を使い、`kid` を入れる | — | `RT-352.1` | 一部（クライアントの暗号化の鍵を使う。JWE のヘッダの `kid` は測っていない） |
| REQ-OIDC-10.2-3 | 対称の暗号化は、公開クライアントには使わない | — | — | 測らない（対称の暗号化を使わない） |

### 4.8 オフライン アクセス・リフレッシュ トークン（§11・§12）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-11-1 | オフライン アクセスのリフレッシュ トークンを返す前に、必ず同意を得る | — | — | 測らない（`offline_access` を扱わず、常に無視する。リフレッシュ トークンは OAuth 2.0 の規則で出す。function.md） |
| REQ-OIDC-11-2 | `offline_access` を求められたら `prompt` に `consent` を求め、無ければ `offline_access` を無視する | — | — | 測らない（同上。常に無視するので、`prompt=consent` の無い要求でも無視している） |
| REQ-OIDC-11-3 | 認可コードを返す `response_type` でなければ、`offline_access` を無視する | — | — | 測らない（同上） |
| REQ-OIDC-11-4 | `application_type` が web なら、オフライン アクセスの同意を明示的に得る | — | — | 測らない（同上） |
| REQ-OIDC-12.1-1 | リフレッシュ トークンを確かめる | refresh-token | `EX-1.*` | 測る |
| REQ-OIDC-12.1-2 | リフレッシュ トークンが、そのクライアントに出したものかを確かめる | — | `EX-1.3` | 測る |
| REQ-OIDC-12.2-1 | 更新で出す ID トークンの `iss`・`sub`・`aud` は、元の ID トークンと同じ | refresh-token | `RT-310.1`（`sid`） | 測る（適合性テスト） |
| REQ-OIDC-12.2-2 | 更新で出す ID トークンの `iat` は、新しく出した時刻 | refresh-token | — | 測る（適合性テスト） |
| REQ-OIDC-12.2-3 | 更新で出す ID トークンの `auth_time` は、元の認証の時刻 | — | `RT-469.5` | 測る |
| REQ-OIDC-12.2-4 | 更新で出す ID トークンに `nonce` を入れるなら、元の値と同じ | — | `RT-469.5` | 測る |
| REQ-OIDC-12.2-5 | 更新で出す ID トークンの `azp` は、元の ID トークンにあれば同じ値、無ければ入れない | — | — | 測らない（`azp` を出さない。REQ-OIDC-2-8） |

### 4.9 実装の必須（§15）とセキュリティ（§16）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-OIDC-15.1-1 | ID トークンの RS256 の署名を扱う | idtoken-rs256 | `TC-6.3` | 測る |
| REQ-OIDC-15.1-2 | `prompt`（`none`・`login`）を扱う | prompt-none-*・prompt-login | `RT-272.*` | 測る |
| REQ-OIDC-15.1-3 | `display` を扱う（使ってもエラーにしない） | display-page・display-popup | — | 測る（適合性テスト） |
| REQ-OIDC-15.1-4 | `ui_locales`・`claims_locales` を扱う | ui-locales・claims-locales | — | 測る（適合性テスト） |
| REQ-OIDC-15.1-5 | 求められたら `auth_time` を返す | max-age-1・max-age-10000 | `RT-294.88` | 測る |
| REQ-OIDC-15.1-6 | `max_age` を守らせる | max-age-1 | `RT-247.*` | 測る |
| REQ-OIDC-15.1-7 | `acr_values` を扱う（少なくともエラーにしない） | ensure-request-with-acr-values-succeeds（WARNING） | — | 測る（適合性テスト） |
| REQ-OIDC-15.2-1 | 動的な OP は `id_token` の応答の型を扱う | implicit のプラン | `RT-360.5` | 一部（既定では Implicit を閉じる。function.md） |
| REQ-OIDC-15.2-2 | 動的な OP は `code` と `id_token token` の応答の型を扱う | basic・implicit のプラン | `SM-5`・`RT-360.4` | 一部（`id_token token` は既定では閉じる。function.md） |
| REQ-OIDC-15.2-3 | 動的な OP は Discovery を扱う | discovery-endpoint-verification | `SM-1` | 測る |
| REQ-OIDC-15.2-4 | 動的な OP は動的登録を扱う | *-dynamic のプラン | `RT-307.*` | 測る（`EnableDynamicClientRegistration` を開いたとき） |
| REQ-OIDC-15.2-5 | アクセス トークンを出す動的な OP は UserInfo を扱う | userinfo-get | `TC-6.5` | 測る |
| REQ-OIDC-15.2-6 | 動的な OP は公開鍵を素の JWK で配る | idtoken-signature | `SM-3` | 測る |
| REQ-OIDC-15.2-7 | 動的な OP は `request_uri` で取りに行く Request Object を扱う | request-uri-signed-rs256 | `RT-374.2` | 測る（登録の `request_uris` にあるものだけ。#374） |
| REQ-OIDC-16.4-1 | アクセス トークンを、権限の無い者に漏らさない | — | `TC-3.1`（クエリに漏れない）・`TC-3.2` | 測らない（包括の要求） |
| REQ-OIDC-16.15-1 | Discovery の `issuer` は、ID トークンの `iss` と完全に一致する | server | `TC-6.2` | 測る |
| REQ-OIDC-16.17-1 | TLS を扱い、TLS のサーバ証明書を確かめる | — | — | 測らない（配備で決まる・.NET の既定の検証による） |
| REQ-OIDC-16.19-1 | `client_secret` は十分なエントロピーと、MAC の鍵に要る長さ（HS256 なら 32 オクテット以上）を持つ | — | — | 測らない（`client_secret_jwt` に対応しない。発行する値の長さはコードで決まる） |
| REQ-OIDC-16.22-1 | `redirect_uri` へのリダイレクトに 307 を使わない | — | `ResponseShape`（`SH-RED-1`） | 測る（すべてのリダイレクトの応答で 307 を使わない） |

---

## 5. SAML 2.0

原典：OASIS の SAML 2.0（2005-03-15）の Core <https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf>・Bindings <https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf>・Profiles <https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf>、
**Errata 05**（2012-05-01）<https://docs.oasis-open.org/security/saml/v2.0/sstc-saml-approved-errata-2.0.pdf> で直った文面で読む（Profiles §4.1.4.2・§4.1.4.3・§4.1.4.5 は、Errata 05 の E26 の「New」の文面）。
**適合性テストは無い**ので、列を「確かめる所」に替える（**MPAS のコードか、Open棟梁 の部品**（`SAML2Client.VerifyResponseWithReason` などか）。部品の判定そのものは OpenTouryo#753 が測り、E2E では重ねて測らない）。
ID の `<仕様>` は `SAML-CORE`・`SAML-BIND`・`SAML-PROF`。

### 5.1 SP の役（ID 連携の ACS。Hybrid-IdP の下流。#485）

**MPAS が SP の役で、上流の IdP の `<Response>` を受ける所**（`/Account/IDFederationAssertionConsumerService`）。
**上流を MPAS（E2E のコンテナ）と Keycloak（#470）の両方にして測る**（`RT-485.*`）。応答の書き換えは、テストの中で行い、上流の鍵で署名し直す（`Saml2XmlSigner`。署名が合わないから断った、にしない）。
**部品で確かめる行でも、期待値（上流の Issuer・SP の entityID・ACS の URL・送った要求の ID・`RelayState`）を渡すのは MPAS** なので、E2E で測る。

| ID | 要求 | 確かめる所 | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-SAML-PROF-4.1.4.3-1 | 応答・Assertion に在る署名を確かめる | 部品 | `SA-6.1`・`RT-529.1`（Assertion だけを署名した応答）・`RT-485.1`（署名の無い Assertion・包み）、OpenTouryo#753 | 測る |
| REQ-SAML-PROF-4.1.4.3-2 | bearer の `SubjectConfirmationData` の `Recipient` が、応答を受けた ACS の URL と一致することを確かめる | 部品（ACS の URL を渡すのは MPAS） | `RT-485.2`（(3)） | 測る |
| REQ-SAML-PROF-4.1.4.3-3 | bearer の `SubjectConfirmationData` の `NotOnOrAfter` が過ぎていないことを確かめる | 部品 | `RT-485.2`（(4)。`SubjectConfirmationData` の期限だけを替える） | 測る |
| REQ-SAML-PROF-4.1.4.3-4 | `InResponseTo` が、送った `AuthnRequest` の ID と一致することを確かめる（求めていない応答なら、在ってはならない） | 部品（送った要求の ID を控えて渡すのは MPAS） | `RT-449.3`（別の開始の応答）・`RT-485.2`（(7) `InResponseTo` の無い応答） | 測る（**求めていない応答（IdP から始まる応答。§4.1.5）は受けない**。§4.1.5 は IdP に送ってよいとするだけで、SP に受けることを求めない） |
| REQ-SAML-PROF-4.1.4.3-5 | 頼る Assertion が、ほかの点でも妥当であることを確かめる。Assertion が複数なら、1 つずつ評価する | 部品（利用者を、確かめた Assertion の値で決めるのは MPAS） | `RT-485.1`（NameID の中のコメント・後ろに置いた署名の無い Assertion・Advice へ移した署名した Assertion・包んだ Response）・`RT-529.1`・`RT-485.2`（(10) 照合する確認が bearer でない Assertion）・`RT-573.1`（理由の表示） | 測る（**bearer でない確認は、OpenTouryo#798 で部品が断るようになった**。#573） |
| REQ-SAML-PROF-4.1.4.2-1 | 応答の `Issuer` は（在れば）、各 Assertion の `Issuer` は、応答した IdP の識別子。すべての Assertion は同じ発行者（SP は、上流の識別子と照らす） | 部品（上流の Issuer を渡すのは MPAS） | `RT-485.2`（(6) 別の発行者）・`RT-529.1`（応答の `Issuer` が無い応答を受ける） | 測る |
| REQ-SAML-CORE-2.5.1.1-1 | 条件（`Conditions`）で Invalid・Indeterminate になった Assertion は捨てる（`AudienceRestriction` に SP の識別子が無い、`NotBefore`・`NotOnOrAfter` の外、知らない条件） | 部品（SP の entityID を渡すのは MPAS） | `RT-485.2`（(2) `Audience`・(5) `Conditions` の期限・(11) 知らない条件）・`RT-453.2`（`NotBefore`。自己テストの ACS）・`RT-573.1`（知らない条件の理由の表示） | 測る（**知らない条件で Indeterminate になる Assertion は、OpenTouryo#798 で部品が断るようになり、#573 で測った**。以前は部品が評価せず、測っていなかった） |
| REQ-SAML-PROF-4.1.4.5-1 | HTTP-POST Binding で受けた応答の Assertion は、署名で守られている（Assertion か Response の署名） | 部品 | `RT-529.1`・`RT-485.1`（(4)・(5) 署名の無い Assertion） | 測る |
| REQ-SAML-PROF-4.1.4.5-2 | bearer の Assertion の送り直しを防ぐ（使った ID を、`NotOnOrAfter` までの間、控える） | MPAS | `RT-533.1`（使った応答を、開始の状態の Cookie ごと別のブラウザから送り直す） | 測る（**送った要求の ID**（照合済みの `InResponseTo`）を、Assertion の期限と開始の状態の期限の遅い方まで記録する。IdP から始まる応答は受けないので、これで足りる。#533 で直した） |
| REQ-SAML-CORE-3.2.2-1 | 応答に `Destination` が在れば、受けた口の URL と照らし、違えば捨てる | 部品 | `RT-485.2`（(8)・(9)）・`RT-539.1`（理由の表示） | 測る（**OpenTouryo#792 で部品が照らすようになり、#539 で検証に上げた**。署名した応答の `Destination` は、無い・空も断る） |
| REQ-SAML-BIND-3.5.5.2-2 | 署名したメッセージ（HTTP-POST）の受け手は、`Destination` が受けた口の URL と一致することを確かめる | 部品 | `RT-485.2`（(8)・(9)）・`RT-539.1`（Redirect） | 測る（OpenTouryo#792・#539。REQ-SAML-CORE-3.2.2-1 と同じ） |
| REQ-SAML-CORE-5.4.2-1 | 署名は、署名する要素（Assertion・応答）の根の `ID` への同じ文書の参照を 1 つだけ持つ | 部品 | OpenTouryo#753・`RT-485.1`（(5)・(6) 署名した要素を別の場所へ移す） | 測る |
| REQ-SAML-BIND-3.5.5.2-3 | `RelayState` に、ほかの手立て（SAML のメッセージの値との突き合わせ）なしに、守るべき状態を結び付けない | MPAS | `RT-449.3`（`RelayState` の書き換え・別のブラウザ） | 測る（`RelayState` は、開始で控えた値と照らす。#449） |
| REQ-SAML-BIND-3.4.3-1 | 送る `RelayState` は 80 バイト以下 | MPAS | — | 測らない（コードの設計で決まる。連携の `state`（32 文字）を入れる） |
| REQ-SAML-PROF-4.1.4.1-1 | 送る `AuthnRequest` に、SP の識別子の `Issuer` を入れる | MPAS | `SA-6.1`・`RT-470.1`（他の実装（Keycloak）が受ける） | 測る |
| REQ-SAML-BIND-3.4.5.2-1 | 署名して送る要求（HTTP-Redirect）の `Destination` に、送り先の URL を入れる（HTTP-POST は §3.5.5.2） | MPAS | `RT-391.1`・`SA-6.1` | 測る |

- **MPAS のコードが、確かめた後の値で利用者を決める所**（属性の `mail`・`email_verified` で既存のアカウントに結ぶか）は、仕様の MUST ではない（#140 の設計）ので、本書には書かない。`RT-485.1` の (7)・(8) が測る（function.md の ID 連携の行）

### 5.2 IdP の役（`/saml2request`。MPAS 単体。#484）

**MPAS が IdP の役で、SP の `<AuthnRequest>` を受け、`<Response>` を返す所**（両版の `AccountController.Saml2Request`・`SamlProviders.CmnEndpoints`）。
**偽の要求は、E2E のテスト自身が SP の振りをして送る**（Hybrid-IdP の構成は要らない）。**要求の XML の検証そのもの（署名・構造）は Open棟梁 の部品**（`SAML2Client.VerifyRequest`）で、部品の判定は OpenTouryo#756 の単体テストが測る。**ここでは、MPAS が断るか・何を返すかを測る。**
**応答の形のうち、要求を知らなくても決まるもの**（Issuer・Assertion の必須の要素・bearer の `SubjectConfirmationData`）は、**IdP が出すすべての応答に当てる共通の規則**（E2E の `Saml2ResponseShape`。規則 `SH-SAML-1`〜`7`）で測る（#484）。要求・登録との照合（`InResponseTo`・`Destination`・`Audience`・`Recipient`）は、個別のテストで測る。

#### 要求を受ける

| ID | 要求 | 確かめる所 | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-SAML-CORE-3.2.1-1 | 要求に `Destination` が在れば、受けた口の URL と照らし、違えば捨てる | MPAS（`CmnEndpoints.VerifySamlRequest`） | `RT-392.1`（署名の無い要求）・`RT-392.2`（署名した要求） | 測る（**捨てる＝SP へ応答を返さず、エラー画面**） |
| REQ-SAML-BIND-3.4.5.2-2 | 署名した要求（HTTP-Redirect）の受け手は、`Destination` が受けた口の URL と一致することを確かめる | MPAS | `RT-392.2` | 測る |
| REQ-SAML-BIND-3.5.5.2-4 | 署名した要求（HTTP-POST。XML の中の署名）の受け手は、`Destination` が受けた口の URL と一致することを確かめる | MPAS | `RT-484.1`（(7) POST の署名した要求の `Destination` が違う） | 測る（**捨てる＝SP へ応答を返さず、エラー画面**） |
| REQ-SAML-CORE-3.2.1-2 | 要求の署名が在れば確かめ、合わなければ中身に頼らない（エラーで応える。SHOULD） | 部品（鍵を引いて渡すのは MPAS） | `SA-1.2`・`SA-1.4`（合う）・`RT-448.2`（POST・未サインインで合わない）・`RT-484.1`（POST の署名の無い要求（鍵あり・鍵なし）・サインイン済みの POST の書き換え・Redirect の壊れた署名・鍵の無い SP の署名した要求） | 測る（**Requester の応答で、Assertion を入れない**） |
| REQ-SAML-PROF-4.1.4.1-2 | 要求の `Issuer` は在り、SP の識別子である（`Format` は省くか `entity`） | 部品・MPAS（`Issuer` で登録を引く） | `SA-5.2`（未登録の `Issuer`）・`RT-484.2`（`Issuer` の無い要求。`Format` の違う要求は観測） | 測る（**`Issuer` の無い要求に Assertion を返さない**。`Format` が `entity` でない要求は受ける（IdP が断るかは決めていない）ので観測） |
| REQ-SAML-PROF-4.1.4.1-3 | 署名の有無によらず、要求の `AssertionConsumerServiceURL`・`AssertionConsumerServiceIndex` が、応答を送る SP のものであることを確かめる（認証・完全性の無い要求の中身は、助言としてしか扱わない） | MPAS（`CmnEndpoints.CreateSamlResponse`。返す先は常に事前登録の値） | `SA-5.1`・`RT-463.1`〜`.4` | 測る（`AssertionConsumerServiceIndex` は受けず、既定の ACS へ返す。function.md の 4 節） |
| REQ-SAML-PROF-4.1.3.5-1 | ACS の場所が SP の管理下にあることを確かめる手立てを持つ | MPAS | `RT-463.3`（登録に無い ACS URL へは返さない） | 測る（事前登録。SP のメタデータは読まない（#534）） |
| REQ-SAML-PROF-4.1.3.5-2 | SP が要求で示した Binding・ACS に、できるなら従う | MPAS | `RT-445.1`（Binding）・`RT-463.1`（ACS） | 測る（**応答の HTTP-Redirect は §4.1.2 の MUST NOT** なので、Redirect を求められても POST で返す。#445） |
| REQ-SAML-PROF-4.1.4.1-4 | 応じられない（応じない）要求には、エラーの `Status` の `<Response>` で応える | MPAS | `SA-5.1`・`SA-5.4`・`RT-400.1`・`RT-390.2` | 測る（**例外が 2 つある**：返す先が決まらない要求（未登録の `Issuer`。`SA-5.2`）と、Core 3.2.1 が捨てると決めた要求（`Destination` の違い。`RT-392.*`）は、`<Response>` を返さずエラー画面にする） |
| REQ-SAML-PROF-4.1.4.1-5 | 要求の `<Subject>` の利用者と、今の利用者が違えば、エラーで応え、Assertion を入れない（Core 3.4.1.4：在れば、Assertion の `Subject` は強く一致） | MPAS | `RT-537.1` | 測る（**#537 で直した**。今の利用者から名指しの形式の NameID を作り、値と Format で比べる。照らせない名指し（修飾子・`EncryptedID`・transient）も断る。2 段目は `UnknownPrincipal`（OpenTouryo#794 の後、#539 で足した）） |
| REQ-SAML-CORE-3.4.1-1 | `ForceAuthn="true"` なら、前のセッションに頼らず、利用者を直に認証する（Profiles §4.1.3.4） | MPAS | `RT-535.1`〜`.5`・単体テスト `ForceAuthnTests` | 測る（**#535 で直した**。`prompt=login` と同じく、この要求の印を残してサインアウトし、サインインし直させる。Redirect・POST・認証 Cookie の付かない POST。`IsPassive` も付いていれば、サインアウトさせない） |
| REQ-SAML-CORE-3.4.1-2 | `IsPassive="true"` なら、画面を出さない（利用者と目に見えるやり取りをしない） | MPAS | `RT-536.1`〜`.3`・`RT-535.5` | 測る（**#536 で直した**。画面を出さずに認証できない（未サインイン・`ForceAuthn` も true）なら、サインインへ送らずにエラーの応答（Responder。**2 段目は `NoPassive`**。OpenTouryo#794 の後、#539 で足した。`RT-539.2`）） |
| REQ-SAML-CORE-3.4.1.1-1 | `<NameIDPolicy>` の中身が分からない・受けられないなら、エラーの `Status` で応える（`InvalidNameIDPolicy`。MAY）。`encrypted` の形式なら `<EncryptedID>` を返す | MPAS | `SA-3.1`〜`.3`（受ける形式）・`RT-510.1`（無い要求）・`RT-538.1`（知らない形式・`encrypted`・`transient`） | 測る（**#538 で直した**。受けられない形式は Requester のエラーの応答。**`EncryptedID` は作れないので `encrypted` も断る。2 段目は `InvalidNameIDPolicy`**（OpenTouryo#794 の後、#539 で足した）） |
| REQ-SAML-BIND-3.4.4.1-1 | HTTP-Redirect の署名は、受けたままの URL 符号化の値で確かめる（並べ方は署名の規則の順） | MPAS（受けたクエリを渡す）・部品 | `SA-1.2`・`RT-484.3`（小文字の `%XX` で符号化して署名した要求） | 測る（**受けたままの値で確かめる**。#294） |
| REQ-SAML-BIND-3.4.6-1 | SAML の処理の失敗を、HTTP のエラーの状態コードで示さない（HTTP-POST は §3.5.6） | MPAS | `SA-5.3`（壊れた要求で 500 にしない）・`RT-484.1`（断るときも 400 未満） | 測る（**Requester の応答・エラー画面のどちらも、HTTP のエラーの状態コードで示さない**） |
| REQ-SAML-PROF-4.1.6-1 | メタデータの `WantAuthnRequestsSigned` を、振る舞いと揃える（広告は MAY。広告したなら署名の無い要求を受けない） | MPAS | `SA-2.1`・`RT-400.1`・`SA-5.4` | 測る（#400） |
| REQ-SAML-PROF-4.1.6-2 | SP のメタデータ（`<md:SPSSODescriptor>`）で、ACS・鍵を知る（MAY） | — | — | 測らない（**読み込む口が無い**。機能の追加は #534。XML を読む口ができたら、XML への攻撃を当てる。**それまでは、この配備が XML のメタデータを読む唯一の口（ID 連携の上流のメタデータ）に当てる**：`RT-484.8`） |

#### IdP のメタデータ（`/samlmetadata`）

原典：SAML Metadata 2.0（2005-03-15）<https://docs.oasis-open.org/security/saml/v2.0/saml-metadata-2.0-os.pdf>。ID の `<仕様>` は `SAML-META`。

| ID | 要求 | 確かめる所 | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-SAML-META-2.3.2-1 | `<EntityDescriptor>` は `entityID` を持つ | 部品（`SAML2Bindings.CreateMetadata`。値を渡すのは MPAS） | `SA-2.1` | 測る |
| REQ-SAML-META-2.3.2-2 | メタデータの根の要素は、`validUntil` か `cacheDuration` を持つ | 部品（`SAML2Bindings.CreateMetadata`） | `RT-484.5` | 測る（**OpenTouryo#793 で部品が `cacheDuration`（既定 `PT1H`）を入れるようになり、#539 で検証に上げた**） |
| REQ-SAML-META-2.4.1-1 | `<IDPSSODescriptor>` の `protocolSupportEnumeration` は、`urn:oasis:names:tc:SAML:2.0:protocol` を含む | 部品 | `SA-2.1`・`RT-484.4`（`urn:oasis:names:tc:SAML:2.0:protocol` を含む） | 測る |
| REQ-SAML-META-2.4.3-1 | `<IDPSSODescriptor>` は `<SingleSignOnService>` を 1 つ以上持つ | 部品（口の URL を渡すのは MPAS） | `SA-2.1` | 測る |

#### 応答を返す

| ID | 要求 | 確かめる所 | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-SAML-PROF-4.1.2-1 | `<Response>` を HTTP-Redirect で返さない | MPAS | `RT-445.1` | 測る（#445） |
| REQ-SAML-CORE-3.2.1-3 | 応答の `InResponseTo` は、要求の `ID` と一致する | 部品（要求の ID を渡すのは MPAS） | `SA-1.2`・`SA-1.4`（自己テストの ACS が照らす）・`RT-390.1`・`.2`（NCName でない ID を使わない） | 測る |
| REQ-SAML-PROF-4.1.4.2-2 | エラーを返すなら、Assertion を入れない | MPAS・部品 | `RT-400.1`・`RT-390.3` | 測る |
| REQ-SAML-PROF-4.1.4.2-3 | 応答の `Issuer` は（在れば）、各 Assertion の `Issuer` は、IdP の識別子（`Format` は省くか `entity`）。すべての Assertion は同じ発行者 | 部品（IdP の識別子を渡すのは MPAS） | `Saml2ResponseShape`（`SH-SAML-3`）・`RT-484.4`（応答の `Issuer` がメタデータの `entityID`） | 測る（**形はすべての応答の形の判定**、値は個別のテスト） |
| REQ-SAML-PROF-4.1.4.2-4 | Assertion を 1 つ以上入れ、各 Assertion の `<Subject>` に bearer の `<SubjectConfirmation>` を入れる。その `<SubjectConfirmationData>` は、`Recipient`（ACS の URL）と `NotOnOrAfter` を持ち、`NotBefore` を持たない。要求への応答なら、その `InResponseTo` は要求の `ID` と一致する | 部品（ACS の URL を渡すのは MPAS） | `RT-389.1`（`Recipient`）・`Saml2ResponseShape`（`SH-SAML-2`・`SH-SAML-4`）・`RT-484.4`（`InResponseTo` が要求の `ID`・`Recipient` が `Destination`） | 測る（**必須の要素と `NotBefore` が無いことは、すべての応答の形の判定**） |
| REQ-SAML-PROF-4.1.4.2-5 | bearer の Assertion の組に、`<AuthnStatement>` を 1 つ以上入れる | 部品 | `Saml2ResponseShape`（`SH-SAML-5`） | 測る（すべての応答の形の判定） |
| REQ-SAML-PROF-4.1.4.2-6 | bearer の Assertion に、SP の識別子を `<Audience>` に持つ `<AudienceRestriction>` を入れる（Core 3.4.1.4 も同じ） | MPAS（要求の `Issuer` を渡す） | `RT-389.1` | 測る（#389） |
| REQ-SAML-PROF-4.1.3.5-3 | HTTP-POST で返す Assertion は署名する | 部品 | `SA-1.2`・`SA-1.4`（自己テストの ACS が確かめる）・`Saml2ResponseShape`（`SH-SAML-6`） | 測る（**`Response` か各 `Assertion` のどちらかの署名**（Errata 05 の E93）を、すべての応答の形の判定で見る） |
| REQ-SAML-BIND-3.5.5.2-5 | 署名して HTTP-POST で返す応答の `Destination` に、送り先（ACS）の URL を入れる | 部品（ACS の URL を渡すのは MPAS） | `Saml2ResponseShape`（`SH-SAML-7`）・`RT-484.4`（送り先の URL と一致） | 測る |
| REQ-SAML-PROF-4.1.4.2-7 | Single Logout を持つなら、`AuthnStatement` に `SessionIndex` を入れる | — | — | 測らない（Single Logout を持たない。function.md の 4 節） |

- **Errata 05 の E26 の文面で読む**（§4.1.4.2。bearer の Assertion を 1 つ以上・すべて同じ発行者）。
- **IssueInstant の古さ・要求の `ID` の送り直しは、IdP の役の MUST に無い**ので行を作らない（`RT-484.2` で、受けるかを観測する）。
- **XML への攻撃**（署名の付け替え・XXE・XML 爆弾・コメントの挿入）は、MUST の一覧からは出ない。`/saml2request` に `RT-484.6`（署名の付け替え・`Issuer` のコメント）・`RT-484.7`（XXE・外部の DTD・パラメタ実体・XML 爆弾）、ID 連携の上流のメタデータに `RT-484.8` を当てる（当てた口と判定は testcase.md の 5 節）。

---

## 6. PAR（RFC 9126）

原典：OAuth 2.0 Pushed Authorization Requests（RFC 9126。2021-09）<https://www.rfc-editor.org/rfc/rfc9126>。
**RFC 10070**（2026-11）<https://www.rfc-editor.org/rfc/rfc10070> **§5 が、§2 の最後の段落（クライアント認証の JWT の `aud`）を置き換えた**ので、その行は置き換えた文面で読む（#398）。
MPAS の PAR の口は `/par`（`CmnRequestObjectEndpoint.PushedAuthorizationRequest`）。**PAR が必須かは登録種別で決まる**（fapi2 は必須。FAPI 2.0 Security Profile の行 `REQ-FAPI2-SP-5.3.2.2-*` と [`ANALYSIS-IdP.profile.md`](ANALYSIS-IdP.profile.md)）。
ID の `<仕様>` は `PAR`。**RFC 9126 §7（Security Considerations）の MUST も、この表に置く**（攻撃と対策の一覧は #486）。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-PAR-2-1 | PAR の口の URL は `https` | — | Discovery の `pushed_authorization_request_endpoint`（`SM-1`） | 測らない（配備で決まる。URL は設定 `OAuth2AuthorizationServerEndpointsRootURI` から作る） |
| REQ-PAR-2-2 | クライアント認証の JWT の `aud` は、issuer を唯一の値とし、そうでない JWT を断る（**RFC 10070 §5 で置き換えた文面**。元の文面は、issuer・トークン エンドポイントの URL・PAR の口の URL を受けることを求めていた） | par-ensure-client-assertion-with-wrong-aud-fails（fapi1）。par-test-pushed-authorization-url-as-audience-for-client-JWT-assertion・par-token-endpoint-url-as-audience-for-client-JWT-assertion（fapi1）は、元の文面で確かめるので FAILED（[`container/CTS/README.md`](../../../container/CTS/README.md)） | `RT-371.2`・`RT-371.3` | 測る |
| REQ-PAR-2.1-1 | クライアントを、トークン エンドポイントと同じ方法で認証する（RFC 6749 §2.3） | par-ensure-client-assertion-with-invalid-signature-fails・par-ensure-client-assertion-with-wrong-iss-fails・par-ensure-client-assertion-with-wrong-sub-fails（fapi1） | `RT-229.2`・`RT-238.1`・`RT-461.1`・`RT-503.1`・`RT-507.1`・`RT-507.2` | 測る |
| REQ-PAR-2.1-2 | `request_uri` を含む要求を断る | par-authorization-request-containing-request_uri・par-authorization-request-containing-request_uri-form-param | `RT-229.4`・`RT-380.1`（Request Object の中） | 測る |
| REQ-PAR-2.1-3 | 預ける要求を、認可エンドポイントへの要求と同じに確かめる（`redirect_uri` の登録・scope など）。PAR で確かめないものは、認可エンドポイントで確かめる | par-attempt-invalid-redirect_uri（fapi1）・par-ensure-pkce-required・par-plain-pkce-rejected | `RT-487.1`・`RT-366.1`・`RT-422.1`・`RT-488.6`・`RT-476.6` | 測る |
| REQ-PAR-2.2-1 | 確かめが通れば、`201` で `request_uri` を返す（`expires_in` は、定義の上で正の整数の JSON の数値） | happy-flow | `RT-229.1`・`RT-353.2`、形の判定 `SH-PAR-1`〜`3`（#487 で、`expires_in` が正の整数であることも見る） | 測る |
| REQ-PAR-2.2-2 | `request_uri` に暗号論的な乱数の部分を含め、推測できなくする（細目は RFC 6749 §10.10 を指す。その MUST は、推測できる確率を 2^-128 以下にする） | — | `RT-541.1`（値の形）・単体テスト `RandomTokenTests` | 測る（#541 で直した。160 ビットの乱数を base32 の 32 文字にする。以前は `Guid.NewGuid()` 1 つ分の 122 ビット） |
| REQ-PAR-2.2-3 | `request_uri` を、預けたクライアントに結び付ける | par-attempt-to-use-request_uri-for-different-client（REVIEW。合） | `RT-294.21`・`RT-420.2` | 測る |
| REQ-PAR-2.3-1 | クライアントの方針（登録）か AS の方針が署名した Request Object を求めるとき、§3 の形（`request`）の要求だけを受け、ほかを `400` ＋ `invalid_request` で断る | ensure-unsigned-request-at-par-endpoint-fails（`fapi2-ms-*`） | `RT-346.3`・`RT-498.1` | 測る |
| REQ-PAR-3-1 | `request` で預けるとき、認可要求のパラメタは JWT のクレームにある（§3 はクライアントへの MUST）。**OP は、Request Object の中のパラメタだけを使う**（同じパラメタが外にあっても。RFC 9101 §6.3 の MUST） | ensure-different-state-inside-and-outside-request-object・state-only-outside-request-object-not-used（`fapi2-ms-*`・fapi1） | — | 測る |
| REQ-PAR-3-2 | 暗号化した Request Object を復号する（RFC 9101 §6.1。該当すれば） | — | — | 測らない（対応しない機能。Request Object の暗号化を Discovery で広告していない） |
| REQ-PAR-3-3 | Request Object の署名を、RFC 9101 §6.2 のとおり確かめる | ensure-request-object-with-invalid-signature-fails・ensure-request-object-signature-algorithm-is-not-none | `RT-229.3`・`RT-370.4`・`RT-408.1`・`RT-477.2` | 測る |
| REQ-PAR-3-4 | 資格情報を持つクライアントで、認証した `client_id` と Request Object の `client_id` が違えば断る（§3 の手順 3）。**要求の `client_id` と Request Object の `client_id` は同じでなければならない**（RFC 9101 §6.3。クライアントの種類を限らない） | — | `RT-294.57` | 測る |
| REQ-PAR-4-1 | 期限の過ぎた `request_uri` を、無効として断る | par-attempt-to-use-expired-request_uri（REVIEW。合） | — | 測る（net10.0 版だけ。E2E は、既定の寿命（300 秒）を待たない） |
| REQ-PAR-4-2 | 預けた要求から来た認可要求を、ほかの認可要求と同じに確かめる | — | `RT-476.6`・`RT-197.5`・`RT-197.6`・`RT-413.2`・`RT-420.1` | 測る |
| REQ-PAR-7.1-1 | `request_uri` の推測に、RFC 9101 §10.2 (d) の考慮で備える（クライアントの認証と結び付け・短い寿命・十分なエントロピー） | — | `REQ-PAR-2.1-1`・`REQ-PAR-2.2-3` の行、`RT-469.7`（寿命）、`RT-541.1`（エントロピー） | 測る（エントロピーは #541 で直した） |
| REQ-PAR-7.2-1 | PAR で新しい redirect URI を受けるのは、認証したクライアントからだけ（MPAS は要求ごとの redirect URI を受けず、登録との一致だけを通す） | par-attempt-invalid-redirect_uri（fapi1） | `RT-487.1` | 測る |

---

## 7. DPoP（RFC 9449）

原典：OAuth 2.0 Demonstrating Proof of Possession (DPoP)（RFC 9449。2023-09）<https://www.rfc-editor.org/rfc/rfc9449>（2026-12-13 に、改訂する RFC が無いことを確かめた）。
**証明の確かめ（§4.3）は、Open棟梁 の部品**（`DPoPProof.Verify`・`VerifyForResource`。#642・#749）**と MPAS**（`CmnDPoP`。使い切り・`nonce`・口ごとの `htu`）**が分けて持つ。** 部品の判定は Open棟梁 の単体テスト（`DPoPProofTests`）が測り、E2E では口ごとに重ねて測る。
**資源サーバの役は `/userinfo`・`/TestResource`**（適合性テストの `dpop-negative-tests` は `/userinfo` に当てる）。
**`nonce` は、既定の配備では求めない**（`EnableDPoPNonce`）。求める構成のテストは `-DPoPNonce` で回し、通しの既定では回らない（[`14_TESTING.md`](../../14_TESTING.md)）。
ID の `<仕様>` は `DPOP`。**§6・§7.1・§11（Security Considerations）の MUST のうち、§4.3 と重なるものは、同じものを指す行として置く**（攻撃と対策の一覧は #486）。
**§1 の「DPoP は HTTPS と併せて使う」は、配備の約束なので行にしない**（PAR の REQ-PAR-2-1 と同じ扱い。TLS は FAPI 2.0 Security Profile の行が受け持つ）。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-DPOP-4.3-1 | `DPoP` ヘッダが 2 つ以上なら断る | dpop-negative-tests（資源。ヘッダが 2 つ） | `RT-488.14`（`/token`） | 測る |
| REQ-DPOP-4.3-2 | ヘッダの値が、1 つの形の正しい JWT | dpop-negative-tests（JWT でない） | `RT-311.4`・`RT-488.14` | 測る |
| REQ-DPOP-4.3-3 | §4.2 の必須の項目が在る（ヘッダの `typ`・`alg`・`jwk`、クレームの `jti`・`htm`・`htu`・`iat`、資源では `ath`） | dpop-negative-tests（それぞれの欠け） | `RT-488.14`・Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-4 | ヘッダの `typ` が `dpop+jwt` | dpop-negative-tests（違う `typ`） | Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-5 | `alg` は登録された非対称の署名の方式で、`none` でなく、受けると決めたもの | dpop-negative-tests（`none`） | Open棟梁 の `DPoPProofTests.Verify_Rejects`（受ける alg に無い）・`RT-490.1`（鍵の長さ） | 測る（共通鍵の方式は、部品の受ける alg（`JwsFactory.SupportedAlgs`）に入らない） |
| REQ-DPOP-4.3-6 | `jwk` の公開鍵で署名が合う | dpop-negative-tests（署名が不正） | `RT-311.4`・Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-7 | `jwk` に秘密鍵が無い | dpop-negative-tests（秘密鍵を含む `jwk`） | Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-8 | `htm` が要求の HTTP メソッド | dpop-negative-tests（違う `htm`） | Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-9 | `htu` が要求の URI（クエリと素片を除く） | dpop-negative-tests（`htu` のクエリ・素片、別の URL、スキームとホストの大文字小文字、既定のポート） | `RT-311.6`（資源）・`RT-365.3`（PAR）・Open棟梁 の `DPoPProofTests.Verify_Htu_Same`・`Verify_Htu_Different` | 測る |
| REQ-DPOP-4.3-10 | サーバが `nonce` を渡したなら、証明の `nonce` がそれと一致する | — | `RT-311.13`・`RT-311.14`（`-DPoPNonce`） | 測る（`nonce` を求める構成だけ） |
| REQ-DPOP-4.3-11 | 作られた時刻（`iat`）が、受ける窓の中 | dpop-negative-tests（`iat` が 1 時間先・1 時間前）・ensure-dpopproof-with-iat-10seconds-after-succeeds・ensure-dpopproof-with-iat-10seconds-before-succeeds | Open棟梁 の `DPoPProofTests.Verify_Rejects` | 測る |
| REQ-DPOP-4.3-12.1 | 資源で、`ath` がアクセス トークンのハッシュ | dpop-negative-tests（`ath` の欠け・違い） | `RT-311.6`・`RT-425.2` | 測る |
| REQ-DPOP-4.3-12.2 | 資源で、トークンを縛った鍵と証明の鍵が同じ | dpop-negative-tests（別の鍵で署名） | `RT-311.6`・`RT-425.2` | 測る |
| REQ-DPOP-5-1 | トークン要求の `DPoP` ヘッダは、正しい証明（正しくなければ `invalid_dpop_proof`） | — | `RT-311.4`・`RT-490.1`・`RT-488.14` | 測る |
| REQ-DPOP-5-2 | 証明の鍵に縛ったなら、トークン応答の `token_type` は `DPoP` | — | `RT-311.2`・`RT-311.3`（縛らなければ `bearer`） | 測る |
| REQ-DPOP-5-3 | 公開クライアントに、正しい証明を添えた要求で `refresh_token` を出すなら、その鍵に縛る | — | `RT-506.2` | 測る |
| REQ-DPOP-5-4 | その縛りを、`refresh_token` で更新するときに確かめる | — | `RT-506.2` | 測る |
| REQ-DPOP-5.2-1 | `dpop_bound_access_tokens` が true の登録は、`DPoP` ヘッダの無いトークン要求を断る | — | `RT-346.4`・`RT-346.10` | 測る |
| REQ-DPOP-6-0 | 資源は、アクセス トークンが DPoP に縛られているかを見分け、縛った公開鍵を確かめる情報を得られる | — | `RT-311.2`（JWT の `cnf.jkt`）・`RT-311.7`（縛らないトークン）・`RT-294.42`（照会の `cnf.jkt`） | 測る |
| REQ-DPOP-6-1 | 資源は、証明の鍵が、トークンを縛った鍵と同じことを確かめる | `REQ-DPOP-4.3-12.2` の行 | 同じ | 測る |
| REQ-DPOP-6.1-1 | JWT のトークンの `cnf.jkt` は、DPoP の公開鍵の JWK SHA-256 指紋（RFC 7638）の base64url | — | `RT-311.2`・`RT-294.42`（照会の `cnf.jkt`） | 測る |
| REQ-DPOP-6.2-1 | 照会の応答に `token_type` を載せるなら、DPoP に縛ったトークンでは `DPoP` | — | `RT-542.1`（縛らないトークンは `bearer` のまま） | 測る（#542 で直した。以前は縛りの有無を見ずに `bearer`） |
| REQ-DPOP-7.1-1 | 資源は、DPoP のスキームで来たトークンに、証明が在り、§4.3 で正しく、鍵が縛りと合うことを確かめる | dpop-negative-tests（証明なし） | `RT-311.5`・`RT-311.6`・`RT-425.2` | 測る |
| REQ-DPOP-7.1-2 | 資源は、すべての確かめが通らなければ、資源を渡さない | dpop-negative-tests（正しい証明は、断った後も通る） | `RT-311.6` | 測る |
| REQ-DPOP-7.1-3 | DPoP の認証スキームを、`Proxy-Authenticate`・`Proxy-Authorization` に使わない | — | — | 測らない（資源の口はプロキシの認証をしない。`Proxy-Authenticate` を返すコードが無い） |
| REQ-DPOP-7.2-1 | Bearer も受ける資源は、DPoP に縛ったトークンを Bearer で受けない | dpop-negative-tests（スキームを `Bearer` に替える） | `RT-311.6`・`RT-425.2` | 測る |
| REQ-DPOP-8-1 | 渡す `nonce` は予測できない | — | — | 測らない（コードの設計で決まる。秘密の鍵（`DPoPNonceSecret`。空ならプロセスごとの乱数）と時間帯の HMAC-SHA256。`CmnDPoP.NonceOfSlot`） |
| REQ-DPOP-8-2 | エラーの応答の `DPoP-Nonce` ヘッダは 1 つまで | — | `RT-311.13`・`RT-311.14`（`-DPoPNonce`。#487 で足した） | 測る（`nonce` を求める構成だけ） |
| REQ-DPOP-8-3 | 証明の `nonce` が、最近渡した `nonce` と合わなければ断る | — | `RT-311.13` の (3)・`RT-311.14` の (3)（ほかの口の `nonce`。`-DPoPNonce`） | 測る（`nonce` を求める構成だけ） |
| REQ-DPOP-10-1 | トークン要求の証明の鍵の指紋が、認可要求の `dpop_jkt` と違えば断る | ensure-token-endpoint-fails-with-mismatched-dpop-jkt | `RT-311.10` | 測る |
| REQ-DPOP-10.1-1 | PAR の `DPoP` ヘッダの証明を §4.3 で確かめ、その鍵の指紋を `dpop_jkt` として扱う | ensure-dpopproof-at-par-endpoint-binding-success・ensure-token-endpoint-fails-with-mismatched-dpop-proof-jkt | `RT-365.1`・`RT-365.3` | 測る |
| REQ-DPOP-10.1-2 | PAR と DPoP に対応するなら、PAR の `dpop_jkt` と `DPoP` ヘッダの両方に対応する | ensure-mismatched-dpop-jkt-fails | `RT-365.1`（ヘッダ）・`RT-365.2`（`dpop_jkt`） | 測る |
| REQ-DPOP-10.1-3 | PAR に両方が来て、指紋が違えば断る | — | `RT-365.2` | 測る |
| REQ-DPOP-11.1-1 | 証明は、作られてから限られた時間だけ受ける | `REQ-DPOP-4.3-11` の行 | 同じ。使い切り（§11.1 の SHOULD の外の対策）は `RT-311.8`・`RT-311.9`・`RT-483.3` | 測る |
| REQ-DPOP-11.3-1 | `nonce` を渡した後は、`nonce` の無い証明を受けない | — | `RT-311.13`・`RT-311.14` の (1)（`-DPoPNonce`） | 測る（`nonce` を求める構成だけ） |
| REQ-DPOP-11.5-1 | 証明のヘッダの `typ` が `dpop+jwt` であることを確かめる | `REQ-DPOP-4.3-4` の行 | 同じ | 測る |
| REQ-DPOP-11.6-1 | 安全な非対称の署名の方式だけを使わせ、`none` を受けない | `REQ-DPOP-4.3-5` の行 | 同じ | 測る |

---

## 8. JARM

原典：JWT Secured Authorization Response Mode for OAuth 2.0 (JARM)（Final。2022-11-08）<https://openid.net/specs/oauth-v2-jarm-final.html>。
**MPAS は JARM の応答を署名するだけで、暗号化しない**（`authorization_encrypted_response_alg`・`_enc` は、知らない登録の項目として無視する。RFC 7591 §3.2.1）。
**応答の組み立ては Open棟梁 の部品**（`ResponseObject.Create`）で、MPAS（`CmnResponseObject`）は署名の鍵・alg と値の無いパラメタの省き方を持つ。
§2.4（クライアントの処理）と §5.1 はクライアントの義務なので、行にしない（MPAS が RP・自己テストの役で確かめるのは、Open棟梁 の `ResponseObject.Verify`。OpenTouryo#644）。ID の `<仕様>` は `JARM`。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-JARM-2.1-1 | JWT は、成功でもエラーでも `iss`・`aud`（client_id）・`exp` を持つ | fapi2-ms-*-jarm のプランの happy-flow（fapi2-ms-signed-jarm 他） | `EX-6.3`・`EX-6.4`（`exp` は数値）・`RT-294.19`（エラー） | 測る |
| REQ-JARM-2.1-2 | JWT は、その response_type の認可応答のパラメタを、エラーの応答でも持つ | 同上 | `EX-6.3`・`RT-294.19`・`RT-378.1`（`state`）・`RT-487.2`（Hybrid の `code`・`id_token`・`access_token`） | 測る |
| REQ-JARM-2.1-3 | パラメタの名前と文字列の値は JSON の文字列、数値（`expires_in` など）は JSON の数値で入れる | — | `RT-487.2` の (3)（`expires_in` の型。観測） | 不適合（OpenTouryo#797。部品の `ResponseObject.Create` が、すべての値を文字列で入れる） |
| REQ-JARM-2.2-1 | JWT は署名する（署名の無い JWT を返さない） | fapi2-ms-*-jarm のプランの happy-flow | `EX-6.3`（署名を確かめる）・`RT-370.5`・`RT-394.1` | 測る |
| REQ-JARM-2.2-2 | 署名して暗号化するなら、署名してから暗号化する（Nested JWT） | — | — | 測らない（JARM の暗号化に対応しない） |
| REQ-JARM-2.3.1-1 | `token`・`id_token` を含む response_type に、暗号化しない JWT の `query.jwt` を使わない | — | `RT-487.2` の (1)（`invalid_request`。クエリで返さない） | 測る |
| REQ-JARM-2.3.1-2 | `query.jwt` は、JWT を `response` パラメタに入れ、redirect URI のクエリに `application/x-www-form-urlencoded` で足す | fapi2-ms-*-jarm のプランの happy-flow | `EX-6.3` | 測る |
| REQ-JARM-2.3.2-1 | `fragment.jwt` は、JWT を `response` パラメタに入れ、redirect URI のフラグメントに足す | — | `RT-294.19`・`RT-487.2` の (2)・(3) | 測る |
| REQ-JARM-2.3.3-1 | `form_post.jwt` は、JWT を `response` という HTML のフォームの値にして、利用者のブラウザから POST で送らせる | — | `RT-231.6` | 測る |
| REQ-JARM-2.3.4-1 | `jwt` は、`code` なら `query.jwt`、`token` と OIDC の response_type（`none` を除く）は `fragment.jwt` | — | `RT-379.1`（`code`）・`RT-487.2` の (2)（`code id_token`） | 測る |
| REQ-JARM-3-0 | `authorization_signed_response_alg` を登録したなら、その alg で署名する | — | `RT-370.5`（PS256） | 測る |
| REQ-JARM-3-1 | `authorization_signed_response_alg` に `none` を認めない | — | `RT-487.4`（動的登録の `invalid_client_metadata`） | 測る |
| REQ-JARM-3-2 | `authorization_signed_response_alg` の登録が無ければ RS256 で署名する | — | `RT-370.5`（FAPI でない登録） | 測る（FAPI の登録は、FAPI の規定で ES256。`RT-394.1`） |
| REQ-JARM-3-3 | `authorization_encrypted_response_enc` を登録するなら、`authorization_encrypted_response_alg` も登録する | — | — | 測らない（JARM の暗号化に対応しない。登録の暗号化の項目は受けずに無視し、登録の応答にも返さない） |

---

## 9. FAPI-CIBA（Implementer's Draft 1）

原典：Financial-grade API: Client Initiated Backchannel Authentication Profile（Implementer's Draft 1。2019-08）<https://openid.net/specs/openid-financial-api-ciba-ID1.html>。**Final は無い**ので、適合性テスト（`fapi-ciba-id1` のプラン）と同じ版を使う（この URL の本文の表示は「Draft-02」・2019-08-15）。
§7.7（認証デバイスの強い方法。小文字の must）は `REQ-FCIBA-5.2.2-7` と、§7.8（push を許さない）は `REQ-FCIBA-5.2.2-4` と同じなので、行にしない。
**認可サーバの要求（§5.2.2）と、認可サーバにも当たるセキュリティの要求（§7）だけを置く。** §5.2.3・§6.2 はクライアントの義務。
**`fapi_ciba` の登録の規定**で、CIBA Core の行（3 節）は全部の登録に当たる。適合性テストのモジュールは、接頭辞 `fapi-ciba-id1-` を省いて書く。ID の `<仕様>` は `FCIBA`。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FCIBA-5.2.2-1 | FAPI Part 1・Part 2（FAPI 1.0 Baseline・Advanced）の §5.2.2 の認可サーバの規定を満たす | fapi-ciba-id1 のプラン | `RT-499.*`・`RT-501.*`・`RT-502.1`・`RT-504.*`（FAPI 1.0 Advanced §5.2.2 の 5・14・16） | 一部（この一覧は FAPI 1.0 の要求を持たない。登録種別ごとの表は `ANALYSIS-IdP.profile.md`） |
| REQ-FCIBA-5.2.2-2 | CIBA には、秘密を持つクライアント（Confidential Client）だけを受ける | ensure-without-client-assertion-in-token-endpoint-request | `RT-234.4`（認証の無い要求は `invalid_client`）・`RT-501.1`〜`.3`（MTLS か `private_key_jwt`） | 測る |
| REQ-FCIBA-5.2.2-3 | 認可要求に一意の認可の文脈があることを確かめるか、`binding_message` を求める | ensure-authorization-request-with-binding-message-succeeds | `RT-543.1`（fapi_ciba の登録の、`binding_message` の無い・空白だけの要求を `invalid_request` で断る）・`RT-523.1` | 測る（#543。一意の認可の文脈は、仕様が形を決めておらず確かめる手段が無いので、`binding_message` を求める。以前は無い要求も受けていた） |
| REQ-FCIBA-5.2.2-4 | CIBA の push を扱わない | discovery-end-point-verification | `RT-189.2`（Discovery） | 測らない（push の実装が無い。Discovery は poll だけを広告する。`REQ-CIBA-11-3` と同じ） |
| REQ-FCIBA-5.2.2-5 | CIBA の poll を扱う | fapi-ciba-id1（happy-flow）・multiple-call-to-token-endpoint | `EX-8.1`・`RT-294.43` | 測る |
| REQ-FCIBA-5.2.2-6 | バックチャネル認証の口の要求に、署名（CIBA Core §7.1.1）を求める | ensure-unsigned-backchannel-authorization-request-fails | `RT-233.4`・`RT-233.3` | 測る（登録種別によらず求める） |
| REQ-FCIBA-5.2.2-7 | クライアントに認める操作に見合う水準で、利用者を認証する | — | — | 測らない（配備で決まる。認証デバイスでの認証の方法） |
| REQ-FCIBA-5.2.2-8 | `acr` に対応し、クライアントが求めたなら、ID トークンに `acr` を返す | — | — | 測らない（`acr` に対応しない。`REQ-OIDC-5.5.1.1-1` と同じ） |
| REQ-FCIBA-5.2.2-9 | 署名した要求に `nbf` と `exp` を求め、寿命を 60 分までに限る | ensure-request-object-missing-nbf-fails・ensure-request-object-missing-exp-fails・ensure-request-object-exp-is-70-minutes-in-future-fails・ensure-request-object-nbf-is-70-minutes-in-past-fails | `RT-388.1`・`RT-388.2`・`RT-336.5` | 測る |
| REQ-FCIBA-7.6-1 | JWT の署名と暗号化の alg は、FAPI Part 2 の §8.6・§8.6.1 に従う | `REQ-FCIBA-7.10-1`・`7.10-2`・`7.11-1` の行 | 同じ | 測る（§7.10・§7.11 と同じ規定） |
| REQ-FCIBA-7.9-1 | すべてのやりとりを TLS で暗号化し、BCP 195 に従う（1.2 以上。1.3 未満は 4 つの暗号スイートだけで、DHE は 2048 ビット以上の鍵。サーバ証明書を RFC 6125 で確かめる） | — | — | 測らない（配備で決まる。`1.1` 節（FAPI 2.0 の TLS）と同じ扱い） |
| REQ-FCIBA-7.10-1 | JWS は PS256 か ES256 を使う | ensure-request-object-signature-algorithm-is-bad-fails・ensure-request-object-signature-algorithm-is-RS256-fails（SKIPPED）・ensure-client-assertion-signature-algorithm-in-token-endpoint-request-is-RS256-fails（SKIPPED） | `RT-487.3`（出すトークン）・`RT-395.2`（署名した要求の RS256 を断る） | 一部（fapi_ciba の登録の `client_assertion` の RS256 を断ることは、E2E では fapi2 の登録（`RT-395.1`）だけを測る。判定は同じ `IsFapiProfileClient`） |
| REQ-FCIBA-7.10-2 | JWS に `none` を使わない | ensure-request-object-signature-algorithm-is-none-fails | `RT-487.3`・`TC-6.4`・`EX-7.3` | 測る |
| REQ-FCIBA-7.11-1 | JWE に RSA1_5 を使わない | — | — | 測らない（コードで決まる。暗号化は RSA-OAEP と A256GCM の 1 組だけ。Discovery の `id_token_encryption_alg_values_supported`） |

---

## 10. RFC 9700（OAuth 2.0 Security BCP）

原典：RFC 9700 Best Current Practice for OAuth 2.0 Security（BCP 240。2025-01）<https://www.rfc-editor.org/rfc/rfc9700>。後の RFC による更新は無い（2026-12-14 に rfc-editor.org で確かめた）。
**§2（最善の実践）と §4（攻撃と対策）の中の、AS・RS の MUST・MUST NOT を行にする。攻撃の手口と、MUST でない対策は、脅威の一覧（#486）に置く。**
§3 の、実装者があらゆる攻撃者を考えに入れる MUST は、測る対象でないので行にしない（脅威の一覧 #486 の前提）。クライアントだけの要求（CSRF の防止・mix-up の防止・`nonce` と ID トークンの確かめ・トークンをクエリで送らないこと・PKCE の値を取引ごとにすることなど）は行にしない。
**§4 の MUST のうち、§2 の行と同じ要求は行にしない**：§4.1.3 の完全一致とループバックのポート（2.1-1・2.1-2）、§4.7.1 の PKCE の対応を知らせる手段（2.1.1-4）、§4.8.2 のダウングレード（2.1.1-3）、§4.11.1・§4.11.2 の冒頭のオープン リダイレクタ（2.1-3）、§4.12 の 307（2.1-4）、§4.14.2 の公開クライアントの再利用の検知（2.2.2-1）、§4.17.2 の postMessage（2.6-2）。
**既存の行と重なるもの**（FAPI 2.0 Security Profile の行など）は、判定を RFC 9700 の文面（登録種別を問わない）で付け直した。ID の `<仕様>` は `RFC9700`。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-RFC9700-2.1-1 | `redirect_uri` を、登録と完全な文字列の一致（RFC 3986 §6.2.1）で比べる | ensure-registered-redirect-uri（fapi1）・oidcc-ensure-registered-redirect-uri | `TC-1.3`・`RT-306.2` | 測る |
| REQ-RFC9700-2.1-2 | ネイティブ アプリのループバックの `redirect_uri` は、ポート番号が変わっても受ける（RFC 8252 §7.3） | — | `RT-545.1` | 測る（#545 で直した。ループバックの IP（`127.0.0.1`・`[::1]`）の http は、ポートを除いた残りの完全一致で受ける。以前は、ポートまで完全一致させ、ポートだけ違う要求をエラー画面にしていた。`localhost` は §8.3 が推奨しないので、人の判断で例外にしない） |
| REQ-RFC9700-2.1-3 | 任意の URI へ転送する口（オープン リダイレクタ）を置かない | — | `RT-426.3`・`RT-427.3`・`RT-488.16` | 一部（`REQ-FAPI2-SP-5.3.2.1-7` と同じ。`post_logout_redirect_uri`・サインインの `ReturnUrl` の口は測る） |
| REQ-RFC9700-2.1-4 | 利用者の資格情報を含みうる要求をリダイレクトするとき、資格情報を転送しない（§4.12：307 を使わない） | — | `ResponseShape`（`SH-RED-1`） | 測る（`REQ-FAPI2-SP-5.3.2.2-10` と同じ） |
| REQ-RFC9700-2.1.1-1 | PKCE（RFC 7636）を扱う | oidcc-ensure-request-with-valid-pkce-succeeds・ensure-pkce-code-verifier-required | `TC-2.4`・`RT-220.1` | 測る |
| REQ-RFC9700-2.1.1-2 | 認可要求に正しい `code_challenge` があれば、トークン エンドポイントで `code_verifier` を正しく使わせる | ensure-pkce-code-verifier-required | `TC-2.4`・`RT-245.3`・`RT-294.58` | 測る |
| REQ-RFC9700-2.1.1-3 | `code_verifier` を含むトークン要求は、認可要求に `code_challenge` があったときだけ受ける（PKCE のダウングレード。§4.8.2） | — | `RT-487.5` | 測る |
| REQ-RFC9700-2.1.1-4 | PKCE に対応していることを知らせる手段を持つ | — | `RT-189.5`（`code_challenge_methods_supported`） | 測る |
| REQ-RFC9700-2.2.2-1 | 公開クライアントの refresh_token は、送信者に縛るか、入れ替える（§4.14.2：どちらかで再利用を検知する） | — | `RT-506.1`（入れ替え）・`RT-506.2`（DPoP の鍵に縛る） | 測る |
| REQ-RFC9700-2.3-1 | 資源サーバは、自分に宛てたものでないアクセス トークンの要求を断る | — | — | 測らない（アクセス トークンを資源サーバに限らない（`aud` は client_id）。資源は MPAS 自身の口（`/userinfo` など）だけ） |
| REQ-RFC9700-2.4-1 | ROPC（`grant_type=password`）を使わない | — | `FA-1.1`・`21-1.1` | 測らない（配備で決まる。雛形の既定（`_appsettings.json`・`_app.config` の `EnableResourceOwnerPasswordCredentialsGrantType`）は閉じる。開いた配備でも、締めた登録は断る：`REQ-FAPI2-SP-5.3.2.1-2`） |
| REQ-RFC9700-2.6-1 | 認可応答を暗号化しない接続で送らない。ループバックのネイティブ クライアントのほかは、`http` の `redirect_uri` を許さない | — | `RT-478.1`〜`.3`・`RT-546.1` | 測る（#546 で直した。fapi1・fapi2・Implicit は #478 で断っていたが、ほかの登録の `code`・Hybrid は、ループバックでない `http` に応答していた。今は登録種別・経路によらずエラー画面にする。以前の振る舞いに戻す設定は無い） |
| REQ-RFC9700-2.6-2 | 認可応答をブラウザの中の通信（postMessage）で送るなら、受け手のオリジンを登録と完全一致で比べ、信頼したオリジンにだけ送り（`"*"` を使わない）、2.1 節の認可応答の守りを同じく当てる（§4.17.2） | — | — | 測らない（対応しない機能。`response_mode` に postMessage の形（`web_message`）を持たない） |
| REQ-RFC9700-2.6-3 | 認可エンドポイントで CORS を許さない | — | `RT-265.1`・`RT-469.1` | 測る（`REQ-FAPI2-SP-5.2.3-3` と同じ） |
| REQ-RFC9700-4.2.4-1 | 認可コードは、トークン エンドポイントで最初に使った後に無効にする（RFC 6749 §4.1.2） | oidcc-codereuse・attempt-reuse-authorization-code-after-one-second | `TC-2.2`・`RT-421.*` | 測る |
| REQ-RFC9700-4.8.2-1 | PKCE を扱うなら、認可要求に `code_challenge` があるかを確かめ、出す code に結び付ける（RFC 7636） | ensure-pkce-code-verifier-required | `RT-245.3`・`TC-2.4` | 測る |
| REQ-RFC9700-4.9.3-1 | 資源サーバは、アクセス トークンをほかの秘密と同じく扱い、平文で保管・転送しない | — | — | 測らない（保管と転送の仕方は、テストで測れない） |
| REQ-RFC9700-4.11.2-1 | `client_id` と `redirect_uri` の組が正しくないときは、自動でリダイレクトしない（RFC 6749 §4.1.2.1） | oidcc-ensure-registered-redirect-uri | `TC-1.3`・`RT-306.2`・`RT-487.1`（PAR） | 測る |
| REQ-RFC9700-4.11.2-2 | リダイレクトする前に利用者を認証する（`prompt=none` の黙った認証を除き、必要なら資格情報を求める） | — | `RT-547.1` | 測る（#547 で直した。サインインしていない利用者の誤った要求は、`redirect_uri` へエラーを返す代わりにサインインの画面へ送り、サインインの後に同じ確かめで断ってエラーを返す。`prompt=none` は、すぐにエラーを返す。以前は、認証の前に `redirect_uri` へエラーで返していた） |
| REQ-RFC9700-4.13-1 | 逆プロキシは、受けた要求のセキュリティに関わるヘッダを消毒し、アプリケーション サーバとの間の通信を盗聴・挿入・再送から守る | — | — | 測らない（配備で決まる。`UseForwardedHeaders` の扱いは `13_CONFIGURATION.md`） |
| REQ-RFC9700-4.14.2-1 | refresh_token をクライアントに出すかを、リスクの評価で決める | — | — | 測らない（配備と登録で決まる（登録の `grant_types`）） |
| REQ-RFC9700-4.14.2-2 | refresh_token を、利用者が同意した scope と資源サーバに縛る | — | `RT-487.6`・`EX-1.1`・`RT-632.2` | 測る（更新の要求の scope は、元の範囲の中に狭めるものだけを受け、外は `invalid_scope`。RFC 6749 §6。#632） |
| REQ-RFC9700-4.14.2-3 | refresh_token の値に、それが属するグラントを特定する情報を入れるなら、値の完全性を守る（署名など） | — | — | 測らない（refresh_token は参照の値（`RefreshTokenProvider` の GUID）で、中身を持たない） |
| REQ-RFC9700-4.15.1-1 | クライアントの識別子と利用者の識別子が同じ名前空間にあり、クライアントが `client_id` などを左右することを避けられないなら、資源サーバが 2 種類のアクセス トークン（利用者の関わるものと関わらないもの）を見分けられる手段を用意する | — | `RT-544.*` | 測る（#544 で直した。利用者の関わらないトークン（client_credentials・JWT Bearer）に印のクレーム `urn:mpas:client_token` を書き、資源の側は印があれば利用者を引かない。以前は、`sub`（クライアントの識別の名前）をまず利用者として引いた。JWT Bearer のトークンは `RT-544.3`（#586）） |
| REQ-RFC9700-4.16-1 | クリックジャッキングを防ぐ | — | `RT-469.2`・`RT-475.1`・`RT-475.2` | 測る |

---

## 11. RFC 9068（JWT のアクセス トークン）

原典：JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens（RFC 9068。2021-10）<https://www.rfc-editor.org/rfc/rfc9068>（2026-12-20 に、改訂する RFC が無いことを rfc-editor.org で確かめた）。
**§2（トークンの形）・§3（要求）・§4（確かめ）・§5（セキュリティ）の、AS・RS の MUST・MUST NOT と、§2.2 の REQUIRED のクレームを行にする。** §6 の、クライアントがトークンの中身を見ない MUST は、クライアントだけの要求なので行にしない。
**資源サーバの役は、MPAS 自身の資源の口（`/userinfo`・CIBA の結果・Push・動的登録の管理の口など）。** 確かめは `CmnAccessToken.VerifyAccessToken` の 1 か所で、E2E は `/userinfo` に当てる。
**`aud` には `client_id` を入れる**（#288）。**Open棟梁 の流儀では、RP とその RP の Web API が同じアプリ**なので、`client_id` を、そのトークンを使う RP の API を指す既定の資源の識別子として読み、**`aud` に当たる 5 行（§2.2.3・§3 の 2 つ・§4 の資源サーバの `aud`・§5）は「測らない（設計）」にした**（人の判断。#588）。**ただし、MPAS 自身の資源の口は `aud` に自分を求めず、`aud` が登録したクライアントかだけを見る**ので、§4 を厳密に読むと満たしていない。資源サーバを分ける構成（RFC 8707 の `resource`・資源ごとの `aud`）は #288 で決める（`REQ-RFC9700-2.3-1`・脅威の一覧の THR-RFC9700-4.10-2 と同じ扱い）。
ID の `<仕様>` は `RFC9068`。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-RFC9068-2.1-1 | アクセス トークンに署名する（JWS） | — | `RT-588.1`・`RT-571.1` | 測る |
| REQ-RFC9068-2.1-2 | 署名の alg に `none` を使わない | — | `RT-588.1` | 測る |
| REQ-RFC9068-2.1-3 | AS と RS は、署名の alg に RS256 を扱う | — | `RT-571.1`（RS256 の鍵と、RS256 の access_token を `/userinfo` が受ける）・`RT-588.2` | 測る |
| REQ-RFC9068-2.1-4 | ヘッダの `typ` に、この形のアクセス トークンを示すメディア タイプ（`at+jwt`）を入れる | — | `RT-302.1`・`RT-588.1` | 測る |
| REQ-RFC9068-2.2-1 | `iss` を入れる（REQUIRED） | — | `RT-588.1`（この認可サーバの issuer） | 測る |
| REQ-RFC9068-2.2-2 | `exp` を入れる（REQUIRED） | — | `RT-588.1`・`TC-1.5` | 測る |
| REQ-RFC9068-2.2-3 | `aud` を入れる（REQUIRED） | — | `RT-588.1`（在ることを確かめ、値は観測） | 測る（値は `client_id`。資源の識別子としての扱いは REQ-RFC9068-3-2・4-4） |
| REQ-RFC9068-2.2-4 | `sub` を入れる（REQUIRED） | — | `RT-588.1`・`RT-544.*`（利用者の関わらないトークンの `sub`） | 測る |
| REQ-RFC9068-2.2-5 | `client_id` を入れる（REQUIRED。RFC 8693 §4.3） | — | `RT-584.1` | 測る（#584 で直した。以前は `client_id` が無かった） |
| REQ-RFC9068-2.2-6 | `iat` を入れる（REQUIRED） | — | `RT-588.1`・`RT-184.1` | 測る |
| REQ-RFC9068-2.2-7 | `jti` を入れる（REQUIRED） | — | `RT-588.1`（4 つの経路で値が違う） | 測る |
| REQ-RFC9068-2.2.3-1 | `scope` の各値は、`aud` が示す資源にとって意味を持つ | — | — | 測らない（設計。`aud` には `client_id` を入れ、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない（人の判断。#588）。資源サーバを分ける構成は #288） |
| REQ-RFC9068-3-1 | 権限があいまいになるトークン（`resource`・`scope` が別々の資源を指す）を出さない | — | — | 測らない（設計。`aud` には `client_id` を入れ、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない（人の判断。#588）。資源サーバを分ける構成は #288） |
| REQ-RFC9068-3-2 | 要求に `resource` が無ければ、既定の資源の識別子を `aud` に入れる | — | — | 測らない（設計。`aud` には `client_id` を入れ、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない（人の判断。#588）。資源サーバを分ける構成は #288） |
| REQ-RFC9068-4-1 | RFC 8414 のメタデータと OIDC Discovery の両方に対応するなら、両方の値をそろえる | — | — | 測らない（対応しない機能。RFC 8414 のメタデータ（`/.well-known/oauth-authorization-server`）を出さない） |
| REQ-RFC9068-4-2 | RS は、ヘッダの `typ` が `at+jwt`（`application/at+jwt`）であることを確かめ、ほかの値のトークンを断る | — | `RT-486.6`（`typ` が `JWT` の ID トークンを断る） | 測る |
| REQ-RFC9068-4-3 | RS は、認可サーバの issuer と `iss` の完全な一致を確かめる | — | `RT-588.2` | 測る |
| REQ-RFC9068-4-4 | RS は、`aud` に自分を示す資源の識別子が在ることを確かめ、無ければ断る | — | — | 測らない（設計。`aud` には `client_id` を入れ、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない（人の判断。#588）。資源サーバを分ける構成は #288） |
| REQ-RFC9068-4-5 | RS は、ヘッダの `alg` で、すべてのトークンの署名を確かめる（RFC 7515） | — | `TC-6.4`（署名はそのままで中身を書き換えたもの）・`RT-196.6`・`RT-571.2`（鍵の `alg` との食い違い） | 測る |
| REQ-RFC9068-4-6 | RS は、`alg` が `none` のトークンを断る | — | `TC-6.4` | 測る |
| REQ-RFC9068-4-7 | RS は、認可サーバが示した鍵を使う | — | `RT-588.2`（ほかの鍵で署名したものを断る） | 測る |
| REQ-RFC9068-4-8 | RS は、今が `exp` より前であることを確かめる | — | `RT-588.2` | 測る |
| REQ-RFC9068-4-9 | RS は、確かめの失敗を RFC 6750 §3.1 の形（`invalid_token`）で返す | — | `RT-196.6`・`RT-588.2` | 測る |
| REQ-RFC9068-5-1 | 同じ発行者が別々の資源に出すトークンは、資源ごとに別の `aud` の値にする（JWT の取り違えの防止） | — | — | 測らない（設計。`aud` には `client_id` を入れ、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない（人の判断。#588）。資源サーバを分ける構成は #288） |

---

## 12. 集計（2026-12-20）

| 仕様 | 要求 | 測る | 一部 | 要確認 | 無い | 不適合 | 測らない |
|---|---:|---:|---:|---:|---:|---:|---:|
| FAPI 2.0 Security Profile | 46 | 30 | 5 | 0 | 0 | 0 | 11 |
| FAPI 2.0 Message Signing | 7 | 5 | 1 | 0 | 0 | 0 | 1 |
| CIBA Core 1.0 | 36 | 25 | 0 | 0 | 0 | 0 | 11 |
| OpenID Connect Core 1.0 | 132 | 89 | 14 | 0 | 0 | 1 | 28 |
| SAML 2.0（SP の役） | 16 | 14 | 1 | 0 | 0 | 0 | 1 |
| SAML 2.0（IdP の役） | 31 | 29 | 0 | 0 | 0 | 0 | 2 |
| PAR（RFC 9126・RFC 10070 §5） | 17 | 15 | 0 | 0 | 0 | 0 | 2 |
| DPoP（RFC 9449） | 37 | 35 | 0 | 0 | 0 | 0 | 2 |
| JARM | 14 | 11 | 0 | 0 | 0 | 1 | 2 |
| FAPI-CIBA（ID1） | 14 | 7 | 2 | 0 | 0 | 0 | 5 |
| RFC 9700（Security BCP） | 25 | 17 | 1 | 0 | 0 | 0 | 7 |
| RFC 9068（JWT のアクセス トークン） | 24 | 18 | 0 | 0 | 0 | 0 | 6 |

- **#487 で、PAR（RFC 9126）・DPoP（RFC 9449）・JARM・FAPI-CIBA・RFC 9700 の MUST を足している**（PAR は 6 節、DPoP は 7 節、JARM は 8 節、FAPI-CIBA は 9 節、RFC 9700 は 10 節）
- **#588 で、RFC 9068（JWT のアクセス トークン）の MUST と REQUIRED のクレームを足した**（11 節）。**`aud` に当たる 5 行は「測らない（設計）」**（人の判断。#288）。足りなかった行（必須のクレーム・資源の側の `iss`・`exp`・鍵）は `RT-588.1`・`.2` を足して「測る」にした
- 「無い」「要確認」の行は、#469 の否定のテスト（testcase.md 2.2 節。`Tests/Issues/RequirementTests.cs` の `RT-469.*`）で埋めるか、不適合なら起票した（2026-12-04 に 0 件）。**不適合の行は、直す Issue で `RT-<Issue>` を足し、「測る」に変える**
- 不適合：RFC 9700 の #546（`http` の `redirect_uri`）・#545（ループバックのポート）・#547（認証の前のエラーのリダイレクト）は、2026-12-17 に直した（`RT-546.1`・`RT-545.1`・`RT-547.1`。RFC 9700 の不適合は 0 件）。#544（client_credentials のトークンを利用者のトークンと見分けられない）は、2026-12-15 に直した（`RT-544.1`）。FAPI-CIBA の #543（`binding_message` を求めない）は、2026-12-17 に直した（`RT-543.1`。FAPI-CIBA の不適合は 0 件）。JARM の OpenTouryo#797（`expires_in` が文字列。部品）。DPoP の #542（照会の `token_type`）は、2026-12-16 に直した（`RT-542.1`）。PAR の #541（`request_uri` の乱数が 122 ビット。2 行（§2.2 と §7.1）が同じ不具合）は、2026-12-16 に直した（`RT-541.1`）。SAML 2.0 の SP の役の OpenTouryo#792（`Destination`。部品。2 行（Core と Bindings）が同じ不具合）と、IdP の役の OpenTouryo#793（メタデータの `validUntil`・`cacheDuration`。部品の雛形）は、部品が直り、#539 で検証に上げた（`RT-485.2`・`RT-539.1`・`RT-484.5`。2026-12-13）。#537（要求の `Subject`）・#535（`ForceAuthn`）・#536（`IsPassive`）・#538（受けられない `NameIDPolicy`）は、2026-12-13 に直した（`RT-537.1`・`RT-535.*`・`RT-536.*`・`RT-538.1`）。#533（送り直し）は、2026-12-13 に直した（`RT-533.1`）。OIDC Core は #273（`prompt=select_account`）。FAPI 2.0 Security Profile の #497（PAR の必須。#496 の棚卸しで見つけた。2026-12-08）は、2026-12-09 に直した（`RT-497.1`）
