# ANALYSIS-IdP.requirement.md — 仕様の要求の一覧と、測るテスト

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役） / 最終更新: 2026-12-04（#469 で作成）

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
- **適合性テスト**：`container/CTS/ResultBaseline.csv` のモジュール名（接頭辞 `fapi2-security-profile-final-`・`fapi-ciba-id1-` は省く）。**基準で SKIPPED のモジュールは、測っていない**として扱う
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
| REQ-FAPI2-SP-5.2.3-3 | 認可エンドポイントで CORS を許さない | — | `RT-265.1`（口ごとの CORS） | 要確認（`/authorize` に CORS が付かないことまで測っているか） |

### 1.2 認可サーバ（§5.3.2.1）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.2.1-1 | Discovery のメタデータ文書で、口などを配る | discovery-end-point-verification | `SM-1`・`RT-189.2` | 測る |
| REQ-FAPI2-SP-5.3.2.1-2 | ROPC（`grant_type=password`）の要求を断る | — | `FA-1.1`・`21-1.1`（ROPC は normal の登録だけ） | 一部（fapi2 の登録の ROPC を断ることは測っていない） |
| REQ-FAPI2-SP-5.3.2.1-3 | 機密クライアントだけを扱う | — | `FA-2.1` | 測る |
| REQ-FAPI2-SP-5.3.2.1-4 | 送信者に縛ったアクセス トークンだけを出す | ensure-holder-of-key-required | `RT-429.1`〜`.3`・`RT-346.4`・`RT-346.5`・`RT-346.9` | 測る |
| REQ-FAPI2-SP-5.3.2.1-5 | 縛り方は MTLS（RFC 8705）か DPoP（RFC 9449） | 各プランの mtls・dpop のバリアント | `RT-346.4`・`RT-346.5`・`RT-423.*` | 測る |
| REQ-FAPI2-SP-5.3.2.1-6 | クライアント認証は MTLS か `private_key_jwt` | ensure-client-assertion-in-token-endpoint・ensure-invalid-client-assertions-fail | `FA-2.1`・`RT-197.2`・`RT-424.3` | 測る |
| REQ-FAPI2-SP-5.3.2.1-7 | オープン リダイレクタを置かない | — | `redirect_uri` の照合（TC）・`RT-433` | 要確認（`redirect_uri` 以外の戻り先を持つ口） |
| REQ-FAPI2-SP-5.3.2.1-8 | クライアント認証の JWT の `aud` に、issuer の文字列だけを受ける | ensure-client-assertion-with-wrong-aud-fails | `RT-323.1`・`RT-371.3` | 測る |
| REQ-FAPI2-SP-5.3.2.1-9 | refresh_token を入れ替えない（例外の場合を除く） | refresh-token | `RT-367.1` | 測る |
| REQ-FAPI2-SP-5.3.2.1-11 | 認可コードの寿命を最大 60 秒にする | — | — | **不適合**（起票する。設定 `OAuth2AuthorizationCodeExpireTimeSpanFromSeconds` は登録種別によらず 1 つで、既定 600 秒） |
| REQ-FAPI2-SP-5.3.2.1-12 | DPoP を使うなら、認可コードを DPoP の鍵に縛る（RFC 9449 §10.1） | ensure-dpop-auth-code-binding-success・ensure-mismatched-dpop-jkt-fails・ensure-token-endpoint-fails-with-mismatched-dpop-proof-jkt | `RT-365.1`・`RT-365.2` | 測る |
| REQ-FAPI2-SP-5.3.2.1-13 | JWT の `iat`・`nbf` が 0〜10 秒先なら受け、60 秒より先なら断る | ensure-dpopproof-with-iat-10seconds-after-succeeds・ensure-request-object-with-nbf-8-seconds-in-the-future-is-accepted | `RT-412.1`（CIBA の署名した要求） | 一部（60 秒より先を断ることは CIBA の要求だけ。`client_assertion`・Request Object・DPoP の証明は無い） |

### 1.3 認可の要求（§5.3.2.2・§5.3.2.3）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.2.2-1 | `response_type` を `code` に限る | ensure-response-type-code-idtoken-fails・ensure-response-type-token-fails | `RT-346.9` | 測る |
| REQ-FAPI2-SP-5.3.2.2-2 | クライアント認証付きの PAR（RFC 9126）を扱う | happy-flow | `RT-229.1`・`RT-246.1` | 測る |
| REQ-FAPI2-SP-5.3.2.2-3 | PAR を使わない認可要求を断る | ensure-unsigned-authorization-request-without-using-par-fails | `RT-346.2` | 測る（登録の `require_pushed_authorization_requests` を立てたとき。#346） |
| REQ-FAPI2-SP-5.3.2.2-4 | クライアント認証の無い PAR を断る | — | — | 無い |
| REQ-FAPI2-SP-5.3.2.2-5 | PKCE を必須にし、方式は S256 に限る | par-plain-pkce-rejected・par-ensure-pkce-required・ensure-pkce-code-verifier-required | `RT-366.1`・`RT-366.3` | 測る |
| REQ-FAPI2-SP-5.3.2.2-6 | PAR の要求に `redirect_uri` を求める | ensure-redirect-uri-in-authorization-request・ensure-request-object-without-redirect-uri-fails | `RT-422.1` | 測る |
| REQ-FAPI2-SP-5.3.2.2-7 | 認可応答に `iss`（RFC 9207）を返す | happy-flow | `RT-231.1`〜`.6` | 測る |
| REQ-FAPI2-SP-5.3.2.2-8 | 認可応答を暗号化しない接続で送らない。`http` の `redirect_uri` を許さない（ネイティブ クライアントを除く） | — | — | 無い |
| REQ-FAPI2-SP-5.3.2.2-9 | 使用済みの認可コードを断る | attempt-reuse-authorization-code-after-one-second | `TC-2.2`・`RT-421.*` | 測る |
| REQ-FAPI2-SP-5.3.2.2-10 | 利用者の資格情報を含む要求のリダイレクトに 307 を使わない | — | — | 無い |
| REQ-FAPI2-SP-5.3.2.2-12 | PAR の `request_uri` の `expires_in` を 600 秒未満にする | — | `RT-229.1`・`RT-353.2`（値の型だけ） | 無い（値の上限は測っていない） |
| REQ-FAPI2-SP-5.3.2.2-14 | OIDC を扱うなら、64 文字までの `nonce` を受ける | ensure-authorization-request-with-64-char-nonce-success | — | 測る |
| REQ-FAPI2-SP-5.3.2.3-1 | トークン応答で利用者の識別子を渡すなら、OIDC を扱う | — | — | 測らない（OIDC Core の行で測る） |

### 1.4 暗号と鍵（§5.4）

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.4.1-1.1 | JWT を作る・受けるときに RFC 8725 に従う | — | — | 測らない（包括の要求。個々は下の行と、OIDC Core の行） |
| REQ-FAPI2-SP-5.4.1-1.2 | 署名の alg は PS256・ES256・EdDSA（Ed25519） | ensure-signed-request-object-with-RS256-fails・ensure-signed-client-assertion-with-RS256-fails（**どちらも SKIPPED**） | `RT-370.2`・`RT-370.4`・`RT-394.1`・`RT-395.1` | 測る（E2E。適合性テストでは測っていない） |
| REQ-FAPI2-SP-5.4.1-1.3 | `none` の alg を使わず、受けない | ensure-request-object-signature-algorithm-is-not-none | `TC-6`・`RT-374.2` | 測る |
| REQ-FAPI2-SP-5.4.1-2 | RSA の鍵は 2048 ビット以上 | — | — | 無い（受けるクライアントの鍵の長さ。OP の鍵は配備で決まる） |
| REQ-FAPI2-SP-5.4.1-3 | 楕円曲線の鍵は 224 ビット以上 | — | — | 無い（同上） |
| REQ-FAPI2-SP-5.4.1-4 | 利用者が扱わない資格情報（トークン・認可コードなど）は 128 ビット以上のエントロピーで作る | — | — | 測らない（コードの設計で決まる） |
| REQ-FAPI2-SP-5.4.2-1 | `jwks_uri` を TLS だけで配る | — | — | 測らない（配備で決まる） |
| REQ-FAPI2-SP-5.4.3-1 | 検証の鍵を選ぶとき、`kty`・`use`・`alg` なども見る | — | `RT-370.*`・`RT-395.*`・`RT-408.*` | 要確認 |

### 1.5 資源サーバ（§5.3.4）

MPAS の資源サーバの役は `/userinfo` などの保護された口。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-FAPI2-SP-5.3.4-1 | アクセス トークンを HTTP ヘッダ（RFC 6750 §2.1・RFC 9449 §7.1）で受ける | happy-flow・access-token-type-header-case-sensitivity | `TC`（UserInfo）・`RT-346.4` | 測る |
| REQ-FAPI2-SP-5.3.4-2 | クエリのアクセス トークン（RFC 6750 §2.3）を受けない | — | — | 無い |
| REQ-FAPI2-SP-5.3.4-3 | アクセス トークンの正しさ・完全性・期限・失効を確かめる | — | `RT-196.6`（失効） | 一部（期限切れ・改ざんは要確認） |
| REQ-FAPI2-SP-5.3.4-4 | トークンの認可が資源に足りるかを確かめ、足りなければ RFC 6750 §3.1 のエラー | — | — | 無い |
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
| REQ-FAPI2-MS-5.3.1-5 | ヘッダの `typ` が `oauth-authz-req+jwt` の Request Object を受ける | — | — | 無い |
| REQ-FAPI2-MS-5.4.1-1 | 署名した認可応答（JARM）を扱い、求め、出す | fapi2-ms-*-jarm のプランの happy-flow | `RT-370.5`・`RT-394.1`・`RT-378.1` | 一部（fapi2 の登録で JARM を求めること（JARM でない要求を断ること）は要確認） |
| REQ-FAPI2-MS-5.5.1-1 | JWT の形で出すイントロスペクションの応答を、RFC 9701 に従って署名する | — | — | 測らない（JWT の形のイントロスペクションの応答は出さない） |

---

## 3. CIBA Core 1.0

原典：OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0（Final。2021-09-01）<https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html>。
**MPAS は poll だけを扱う**（Discovery の `backchannel_token_delivery_modes_supported`）。ping・push だけの要求は「測らない（対応しない）」とした。
FAPI-CIBA（ID1）の要求は、次の範囲で足す。

| ID | 要求 | 適合性テスト | E2E・単体 | 判定 |
|---|---|---|---|---|
| REQ-CIBA-4-1 | Discovery に `backchannel_token_delivery_modes_supported` を載せる | discovery-end-point-verification | `RT-189.2` | 測る |
| REQ-CIBA-4-2 | Discovery に `backchannel_authentication_endpoint` を載せる | discovery-end-point-verification | `RT-189.2` | 測る |
| REQ-CIBA-4-3 | 登録で `subject_type` が pairwise なら、正しい `jwks_uri` があるかを確かめる | — | — | 要確認（CIBA の登録を動的登録で受けるか） |
| REQ-CIBA-7-1 | バックチャネル認証の口は TLS を使う | — | — | 測らない（配備で決まる） |
| REQ-CIBA-7.1-1 | クライアント認証の `aud` に、issuer・トークン エンドポイント・バックチャネル認証の口の URL を受ける | ensure-client-assertion-with-iss-aud-to-token-endpoint-succeeds | `RT-371.1`・`RT-398.2` | 測る（**RFC 10070 §4 で更新され、MPAS は issuer だけを受ける。** #398） |
| REQ-CIBA-7.1-2 | 認証要求は `openid` の scope を含む | — | `RT-196.17` | 要確認（`openid` の無い要求を断ることまで測っているか） |
| REQ-CIBA-7.1-3 | ping・push では `client_notification_token` を求め、長さと形を確かめる | — | — | 測らない（ping・push に対応しない） |
| REQ-CIBA-7.1.1-1 | 署名した要求の JWT は、認証要求のパラメタをすべて含む | 各 ensure-request-object-* | `RT-233.1`〜`.3` | 測る |
| REQ-CIBA-7.1.1-2 | 署名した要求は、非対称の署名で守る | ensure-request-object-signature-algorithm-is-none-fails・ensure-request-object-signature-algorithm-is-bad-fails | `RT-395.2` | 測る |
| REQ-CIBA-7.1.1-3 | 署名した要求は `aud`・`iss`・`exp`・`iat`・`nbf`・`jti` を含む | ensure-request-object-missing-*-fails（6 つ） | `RT-234.2`・`RT-234.3`・`RT-336.5` | 測る |
| REQ-CIBA-7.1.1-4 | `aud` は OP の issuer | ensure-request-object-bad-aud-fails | `RT-234.1` | 測る |
| REQ-CIBA-7.1.1-5 | `iss` はクライアントの `client_id` | ensure-request-object-bad-iss-fails・ensure-different-client-id-and-issuer-in-backchannel-authorization-request | `RT-234.5` | 測る |
| REQ-CIBA-7.1.1-6 | 署名した要求のとき、認証要求のパラメタを JWT の外（HTTP の要求のパラメタ）に置かない | — | `RT-233.2`（`request` と `request_uri` の両方なら `request` を使う） | 測らない（クライアントへの要求。OP が断ることは原典に無い） |
| REQ-CIBA-7.2-1 | ヒント（`login_hint_token`・`id_token_hint`・`login_hint`）が 1 つでなければ `invalid_request` を返す（§7.1 は、クライアントに 1 つだけを求める） | ensure-authorization-request-with-multiple-hints-fails | `RT-196.17` | 測る |
| REQ-CIBA-7.2-2 | ヒントが正しく、正しい利用者に当たるかを確かめる | — | `RT-196.18`・`RT-337.1` | 測る |
| REQ-CIBA-7.2-3 | 必須のパラメタが揃い、使い方が仕様どおりかを確かめる | — | `RT-196.17`・`RT-294.76`・`RT-337.2` | 測る |
| REQ-CIBA-7.2-4 | 知らないパラメタは無視する | — | — | 無い |
| REQ-CIBA-7.2-5 | 誤りがあれば §13 のエラー応答を返す | — | `RT-196.16`〜`.18`・`RT-210.1` | 測る |
| REQ-CIBA-7.3-1 | 応答に `auth_req_id` を返す | fapi-ciba-id1 | `EX-8.1` | 測る |
| REQ-CIBA-7.3-2 | `auth_req_id` は 128 ビット以上のエントロピーを持つ | — | — | 測らない（コードの設計で決まる） |
| REQ-CIBA-7.3-3 | `auth_req_id` の文字を `A-Z`・`a-z`・`0-9`・`.`・`-`・`_` に限る | — | — | 無い |
| REQ-CIBA-7.3-4 | 応答に `expires_in`（正の整数の JSON の数値）を返す | fapi-ciba-id1 | `RT-294.76` | 一部（型は作業 4 の共通の形の判定で測る） |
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
| REQ-CIBA-13-2 | `error_description` の文字を %x20-21 / %x23-5B / %x5D-7E に限る | — | — | 無い（作業 4 の共通の形の判定で測る） |
| REQ-CIBA-13-3 | `error_uri` は URI-reference の形で、%x21 / %x23-5B / %x5D-7E に限る | — | — | 無い（`error_uri` を返さないなら測らない。要確認） |

---

## 4. 集計（2026-12-04）

| 仕様 | 要求 | 測る | 一部 | 要確認 | 無い | 不適合 | 測らない |
|---|---:|---:|---:|---:|---:|---:|---:|
| FAPI 2.0 Security Profile | 46 | 20 | 3 | 3 | 8 | 1 | 11 |
| FAPI 2.0 Message Signing | 7 | 4 | 1 | 0 | 1 | 0 | 1 |
| CIBA Core 1.0 | 36 | 19 | 1 | 2 | 4 | 0 | 10 |

- **OIDC Core 1.0 は、次の段で足す**（#469）。その後に PAR（RFC 9126）・DPoP（RFC 9449）・JARM・RFC 9700・FAPI-CIBA
- 「無い」「要確認」の行は、#469 の否定のテスト（testcase.md 2.2 節）で埋めるか、不適合なら起票する
