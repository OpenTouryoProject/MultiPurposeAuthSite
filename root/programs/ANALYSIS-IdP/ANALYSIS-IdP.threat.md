# ANALYSIS-IdP.threat.md — 脅威の一覧と、測るテスト

対象: `root/programs` の IdP / STS 実装（認可サーバ・資源サーバの役と、ID 連携のクライアントの役） / 最終更新: 2026-12-14（#486 で作成。RFC 9700 §4・RFC 8725）

**仕様が挙げる攻撃（脅威）を 1 行 1 脅威で抜き出し、それぞれに期待する対策と、それを測るテストを対応させる。**
[`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP.requirement.md) は仕様の MUST の側から書くので、MUST でない対策（SHOULD・MAY）と、攻撃の手口の側から見た漏れは見えない。本書は、攻撃の側から漏れを探す。
テストの役割分担は [`ANALYSIS-IdP.testcase.md`](ANALYSIS-IdP.testcase.md)、入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。

- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）。弱点を見つけたら、行を書く前に人に報告し、公開の Issue にするか非公開の advisory にするかを決めてもらう（#486）
- **脅威と対策の文面は、原典の要旨を日本語で書く。** 正は原典である（各節の冒頭に版と URL）
- **抜き出す役とレビューする役は、別のモデルにする**（#469 と同じ）

## 書き方

- **ID**：`THR-<出典>-<節>-<番号>`。番号は節の中の順番（例 `THR-RFC9700-4.1-1`）。**ID は変えない**（テストの根拠から引くため）。脅威を足すときは、節の中で次の番号を使う
- **対象**：MPAS が守る側に立つ脅威（認可サーバ・資源サーバの役と、ID 連携で上流へ要求するクライアントの役）。クライアント（RP）だけが守れる脅威は、MPAS がクライアントの役を持たないなら、判定を「測らない」にして理由を書く
- **期待する対策**：原典が挙げる対策のうち、MPAS の役が取るもの。MUST・SHOULD・MAY の別を括弧に書く
- **適合性テスト**：`container/CTS/ResultBaseline.csv` のモジュール名（書き方は requirement.md と同じ）
- **E2E・単体**：テストの識別子（[`../Tests/TESTCASES.md`](../Tests/TESTCASES.md)）
- **判定**：requirement.md と同じ（測る・一部・無い・要確認・不適合・測らない）。**SHOULD の対策を取らず、取らない理由（設計・配備）も無ければ、起票して「不適合」とする。** 設計として取らない SHOULD は「測らない」とし、理由と、取るなら要るものを括弧に書く（#486 で決めた）。MAY の対策は、取らなければ、その旨を判定の括弧に書く（起票しない）
- **強さ**：原典の RFC 2119 の大文字の語（MUST・SHOULD・MAY）だけを強さとして書く。小文字の must などは「（原典は小文字の must）」と書く。原典が対策を求めていない、MPAS の方針で取る対策は「（MPAS の方針）」と書く
- **関連**：同じ要求を書いた requirement.md の行（`REQ-…`）。requirement.md は AS・RS の MUST だけを行にするので、クライアントの MUST・SHOULD・MAY の対策の行は「—」になる
- **テストの根拠（`basis`）に、脅威の ID を書いてよい**（`QUALITY.md` 7 節）

---

## 1. RFC 9700（OAuth 2.0 Security BCP）§4

原典：RFC 9700 Best Current Practice for OAuth 2.0 Security（BCP 240。2025-01）<https://www.rfc-editor.org/rfc/rfc9700>。後の RFC による更新は無い（requirement.md 10 節で確かめた）。
**§4 の攻撃ごとに行を書く。** MUST の対策は requirement.md 10 節にも行があり、「関連」に書く。

| ID | 脅威 | 期待する対策 | 適合性テスト | E2E | 単体 | 判定 | 関連 |
|---|---|---|---|---|---|---|---|
| THR-RFC9700-4.1-1 | `redirect_uri` の照合が緩い（パターン・前方一致・大文字小文字）と、攻撃者の URI へ `code`・トークンを送らせられる（§4.1.1） | 登録と完全な文字列の一致で比べる（MUST）。クエリ・パスの付け足し・`/../`・別のホストのパスに登録の値を含むものも断る | ensure-registered-redirect-uri（fapi1）・oidcc-ensure-registered-redirect-uri | `TC-1.3`・`RT-306.2`・`RT-245.4`・`RT-486.1` | — | 測る | `REQ-RFC9700-2.1-1` |
| THR-RFC9700-4.1-3 | 完全一致の例外：ネイティブ アプリのループバックの `redirect_uri` で、OS が選ぶポートが変わると、正当なクライアントが断られ、固定のポートを使わせることになる（§4.1.3） | ループバックの `redirect_uri` はポート番号の違いを許す（MUST） | — | — | — | 不適合（#545） | `REQ-RFC9700-2.1-2` |
| THR-RFC9700-4.1-2 | 登録した URI がオープン リダイレクタを含むと、ブラウザがフラグメントを付け直し、Implicit のトークンが攻撃者へ渡る（§4.1.2） | 完全一致（MUST）。オープン リダイレクタを置かない（MUST）。応答に空のフラグメント `#_` を付ける（MAY） | — | `TC-3.1`・`RT-426.3`・`RT-427.3`・`RT-488.16` | — | 一部（MPAS の口にオープン リダイレクタを置かないことは測る。`#_` は付けない（MAY）。クライアントの側のリダイレクタは MPAS が測れない） | `REQ-RFC9700-2.1-3` |
| THR-RFC9700-4.2-1 | 認可エンドポイントの画面（サインイン・同意）が読む第三者の資源やリンクへ、`Referer` で `state` などの載った URL が漏れる（§4.2.2・§4.2.4） | 認可エンドポイントの画面に第三者の資源・外へのリンクを置かない（SHOULD NOT）。`Referrer-Policy` を付ける | — | `RT-427.1`（同意の画面のクライアントのリンクは `no-referrer`） | — | 不適合（#548。サインインの画面が第三者の CDN のスクリプトと CSS を読み、`Referrer-Policy` を付けない） | — |
| THR-RFC9700-4.2-2 | クライアントのリダイレクト先の画面から、`Referer` で `code` が漏れ、攻撃者が引き換える（§4.2.1・§4.2.4） | `code` を 1 回だけ使わせ、2 回目の引き換えで、1 回目で出したトークンを失効させる（SHOULD）。PKCE で引き換えをクライアントに縛る | oidcc-codereuse・attempt-reuse-authorization-code-after-one-second | `TC-2.2`・`RT-421.*`・`TC-2.4` | — | 測る | `REQ-RFC9700-4.2.4-1` |
| THR-RFC9700-4.2-3 | 同上で、ID 連携の戻り（MPAS がクライアントの役）の `state` が漏れ、送り直される（§4.2.1・§4.2.4） | `state` を最初に使った後に無効にする（SHOULD） | — | `RT-449.2` | — | 一部（控えの無い戻りを断ることは `RT-449.2` が測る。最初に読んだときに状態の Cookie を消すことは、コード（`GetIdFederationState`）を読んで確かめた。漏れた `code` は上流で 1 回だけ使える） | — |
| THR-RFC9700-4.3-1 | 認可応答の `code` がブラウザの履歴に残り、引き換えられる（§4.3.1） | THR-RFC9700-4.2-2 と同じ（1 回だけ・PKCE）。`form_post` で返す（MAY） | oidcc-codereuse | `TC-2.2`・`RT-421.*`・`EX-6.2`（form_post） | — | 測る | `REQ-RFC9700-4.2.4-1` |
| THR-RFC9700-4.3-2 | アクセス トークンを URL のクエリで資源へ送らせると、履歴やログに残る（§4.3.2） | クライアントは、アクセス トークンを URI のクエリで送らない（MUST NOT）。MPAS の資源サーバは、`Authorization` ヘッダで受け、クエリ・フォームで受けない（MPAS の方針。RFC 6750 §2.3 は、クエリの方法を使わないことを勧める） | — | `RT-486.2` | — | 測る | — |
| THR-RFC9700-4.3-3 | Implicit の応答のトークンが、フラグメントごと履歴に残る（§4.3.2） | Implicit を使わせない（§2.1.2 の SHOULD NOT） | — | `TC-3.1` | — | 測らない（配備と登録で決まる。Implicit を許すかは登録の `response_types` と配備の設定） | — |
| THR-RFC9700-4.4-1 | ミックスアップ：複数の AS を使うクライアントが、攻撃者の AS へ、正しい AS の `code` を送る（§4.4.1） | 認可応答に `iss` を付け（RFC 9207。§4.4.2.1 の方式の 1 つ。照合はクライアントの MUST で、AS が付けるのは MPAS の方針）、Discovery で `authorization_response_iss_parameter_supported` を広告する | — | `RT-231.1`〜`.6`・`RT-140.7` | — | 測る（AS の役） | — |
| THR-RFC9700-4.4-2 | 同上を、ID 連携（MPAS がクライアントの役）で受ける：攻撃者の AS へ向けた要求の戻りに、正しい上流の `code` が届く（§4.4.1） | 要求ごとに上流を控え、認可応答の `iss` を単純な文字列の比較で照合し、違えば断る（RFC 9207 §2.4 の MUST）。`iss` を返す上流からの `iss` の無い応答も断る（同 MUST） | — | `RT-486.3` | — | 不適合（#549。`iss` が違えば断るが、無ければ受ける。戻りの口は 1 本なので、`redirect_uri` を上流ごとに分ける方式（§4.4.2.2）は取れず、`iss` の照合が応答そのものの守り） | — |
| THR-RFC9700-4.5-1 | 盗んだ `code` を、攻撃者が自分のセッションでクライアントに引き換えさせる（認可コードの挿し込み。§4.5.1） | PKCE（`code_challenge` を `code` に縛る）。`code` を出したクライアントと `redirect_uri` に縛る（RFC 6749 §4.1.3）。`nonce` を ID トークンに入れる | ensure-pkce-code-verifier-required | `TC-2.4`・`RT-245.2`・`RT-245.3`・`RT-186.1`〜`.3` | — | 測る | `REQ-RFC9700-2.1.1-2`・`REQ-RFC9700-4.8.2-1` |
| THR-RFC9700-4.5-2 | 同上を、ID 連携（MPAS がクライアントの役）に挿し込む（§4.5.1） | 上流への要求に PKCE（S256）を付ける（§4.5.3.1）。`nonce` を付け、トークン エンドポイントから受けた ID トークンの `nonce` を照合する（§4.5.3.2 の MUST） | — | `RT-486.4` | — | 一部（要求に S256 の PKCE と `nonce` を付けることは測る。ID トークンの `nonce` の照合は、コード（`nonceMatched`）を読んで確かめた。上流の ID トークンを作り替えるテストが無い） | — |
| THR-RFC9700-4.6-1 | 盗んだアクセス トークンを、Implicit・Hybrid の応答に挿し込む（§4.6.1） | ID トークンに `at_hash` を入れ、クライアントに確かめさせる | — | `RT-453.1` | — | 測る（AS が `at_hash` を出すこと。確かめるのはクライアント） | — |
| THR-RFC9700-4.7-1 | CSRF：攻撃者の `code` を、利用者のブラウザでクライアントのリダイレクト先へ送る（§4.7.1） | PKCE に対応していることを知らせる（MUST）。`state` を変えずに返す | — | `RT-189.5`・`TC-1.1`・`RT-187.1` | — | 測る（AS の役） | `REQ-RFC9700-2.1.1-4` |
| THR-RFC9700-4.7-2 | 同上を、ID 連携の戻り（MPAS がクライアントの役）に送る（ログイン CSRF。§4.7.1） | 開始で控えた `state` と照合し、控えが無ければ断る | — | `RT-449.1`〜`.3` | — | 測る | — |
| THR-RFC9700-4.8-1 | PKCE のダウングレード：`code_challenge` を消した要求で取った `code` を、`code_verifier` 付きで引き換える（§4.8.1） | `code_challenge` の無い認可の `code` に `code_verifier` が来たら断る（MUST） | — | `RT-487.5` | — | 測る | `REQ-RFC9700-2.1.1-3` |
| THR-RFC9700-4.9-1 | 偽の資源サーバ・侵された資源サーバに渡ったアクセス トークンを、ほかの資源で使う（§4.9.1・§4.9.2） | 送信者に縛る（DPoP・mTLS。SHOULD）。資源ごとに宛先を限る（SHOULD） | dpop-negative-tests | `RT-311.*`・`RT-346.*` | — | 一部（送信者の拘束は登録で選び、fapi1・fapi2・fapi_ciba では必須。宛先を資源ごとに限ることは、設計として取らない：THR-RFC9700-4.10-2） | `REQ-RFC9700-2.3-1`・`REQ-RFC9700-4.9.3-1` |
| THR-RFC9700-4.10-1 | 送信者に縛ったトークンの証明を写して、再び送る（§4.10.1） | 資源サーバは、同じ証明の再送を断る（原典は小文字の must） | — | `RT-311.8`・`RT-311.9`・`RT-483.3` | — | 測る | — |
| THR-RFC9700-4.10-2 | 宛先を限らないアクセス トークンを、別の資源で使う（§4.10.2） | 宛先を限る（RFC 8707 の `resource`。SHOULD） | — | — | — | 測らない（設計として取らない。`resource` を受けず、`aud` は `client_id`。取るなら RFC 8707 の `resource` と、資源サーバごとの `aud` が要る） | `REQ-RFC9700-2.3-1` |
| THR-RFC9700-4.11-1 | クライアント（MPAS の画面）がオープン リダイレクタになり、利用者を攻撃者のサイトへ送る（§4.11.1） | 任意の URI へ転送しない（MUST） | — | `RT-426.3`・`RT-427.3`・`RT-488.16` | — | 一部（`REQ-RFC9700-2.1-3` と同じ） | `REQ-RFC9700-2.1-3` |
| THR-RFC9700-4.11-2 | AS がエラーの応答で、正しくない `client_id`・`redirect_uri` の組へ利用者を送る（§4.11.2 の冒頭。RFC 6749 §4.1.2.1） | 組が正しくなければ自動でリダイレクトしない（MUST） | oidcc-ensure-registered-redirect-uri | `TC-1.3`・`RT-306.2`・`RT-487.1`・`RT-486.1` | — | 測る | `REQ-RFC9700-4.11.2-1` |
| THR-RFC9700-4.11-3 | 攻撃者が動的に登録したクライアントの、わざと誤った要求（不正な `scope` など）で、AS に、登録した攻撃者の `redirect_uri` へ利用者を送らせる（§4.11.2 の攻撃 1） | リダイレクトする前に利用者を認証する（MUST）。信頼した URI にだけ自動で送る（SHOULD） | — | — | — | 不適合（#547。認証の前に返す） | `REQ-RFC9700-4.11.2-2` |
| THR-RFC9700-4.11-4 | 同上のクライアントの正しい要求で、利用者が同意の画面で拒否しても、AS が攻撃者の `redirect_uri` へ送る（§4.11.2 の攻撃 2） | 信頼した URI にだけ自動で送る（SHOULD）。信頼できなければ利用者に知らせる（MAY） | — | — | — | 測らない（設計として取らない。登録した `redirect_uri` はすべて信頼し、拒否は RFC 6749 §4.1.2.1 どおり `access_denied` で返す。取るなら、登録の審査か URI の評価と、知らせる画面が要る） | — |
| THR-RFC9700-4.11-5 | 同上のクライアントの `prompt=none` の要求で、AS が黙って攻撃者の `redirect_uri` へ送る（§4.11.2 の攻撃 3） | 信頼した URI にだけ自動で送る（SHOULD）。黙った認証は、認証を先にする MUST の例外 | — | — | — | 測らない（THR-RFC9700-4.11-4 と同じ理由） | — |
| THR-RFC9700-4.12-1 | 307 のリダイレクトで、サインインのフォームの資格情報がクライアントへ転送される（§4.12） | 307 を使わない（MUST NOT） | — | `ResponseShape`（`SH-RED-1`） | — | 測る | `REQ-RFC9700-2.1-4` |
| THR-RFC9700-4.13-1 | 逆プロキシの後ろで、`X-Forwarded-For` などのヘッダを偽り、送り元やクライアント証明書を装う（§4.13） | 逆プロキシがヘッダを消毒する（MUST）。信頼するプロキシを限る | — | — | — | 測らない（配備で決まる。`UseForwardedHeaders` は既定で使わず、使うなら `ForwardedHeadersKnownProxies` で限る：`13_CONFIGURATION.md`） | `REQ-RFC9700-4.13-1` |
| THR-RFC9700-4.14-1 | 漏れた refresh_token を使って、トークンを出させ続ける（§4.14.1・§4.14.2） | 秘密を持つクライアントは、更新にクライアント認証を求める（RFC 6749 §6）。公開クライアントは、入れ替えるか送信者に縛る（MUST） | — | `EX-1.*`・`RT-506.*`・`RT-367.*` | — | 測る | `REQ-RFC9700-2.2.2-1`・`REQ-RFC9700-4.14.2-1` |
| THR-RFC9700-4.14-2 | refresh_token の値を推測する（§4.14.1） | 推測できない値にする（RFC 6749 §10.10 の 2^-128） | — | — | — | 不適合（#541） | — |
| THR-RFC9700-4.14-3 | パスワードの変更・サインアウトの後も、前の refresh_token が使える（§4.14.2） | パスワードの変更・サインアウトで失効させる（MAY） | — | `RT-294.72` | — | 一部（パスワードの変更は測る。サインアウトでは失効させない（MAY。`Logout` のコードを読んで確かめた）） | — |
| THR-RFC9700-4.14-4 | 漏れた refresh_token で、同意の範囲より広い scope・別の資源のトークンを出させる（§4.14.2） | 利用者が同意した scope と資源サーバに縛る（MUST） | — | `RT-487.6`・`EX-1.1` | — | 測る | `REQ-RFC9700-4.14.2-2` |
| THR-RFC9700-4.14-5 | 使われなくなったクライアントの refresh_token が、いつまでも使える（§4.14.2） | 一定の期間使われなければ失効させる（SHOULD） | — | `RT-188.2`（`-ShortLifetimes`） | — | 測る（refresh_token は作ってから `OAuth2RefreshTokenExpireTimeSpanFromDays`（既定 14 日）で切れる。入れ替える登録は更新のたびに作り直すので、使われない期間で切れる） | — |
| THR-RFC9700-4.14-6 | グラントの情報を値に入れた refresh_token を書き換える（§4.14.2） | 値に入れるなら完全性を守る（MUST） | — | — | — | 測らない（refresh_token は参照の値で、中身を持たない） | `REQ-RFC9700-4.14.2-3` |
| THR-RFC9700-4.15-1 | クライアントが利用者を装う：client_credentials のトークンの `sub` を、資源の側が利用者と取り違える（§4.15.1） | クライアントに `client_id` などを左右させない（SHOULD NOT）。避けられないなら、資源サーバが、利用者の関わるトークンと関わらないトークンを見分けられるようにする（MUST） | — | — | — | 不適合（#544。動的登録の `client_id` は乱数で払い出すが、client_credentials のトークンの `sub` はクライアントの識別の名前で、資源の側は `sub` をまず利用者として引く） | `REQ-RFC9700-4.15.1-1` |
| THR-RFC9700-4.16-1 | クリックジャッキング：認可エンドポイントの画面（サインイン・同意・エラー）を枠に入れ、利用者に操作させる（§4.16） | 認可エンドポイント・デバイス認可の画面・サインインの画面・エラーの画面を、枠に入れさせない（MUST）。CSP level 2 以上の `frame-ancestors` を使う（SHOULD）。枠を許すなら、クライアントごとに許すオリジンを決める（SHOULD） | — | `RT-469.2`・`RT-475.1`・`RT-475.2` | — | 測る（両版のグローバルなフィルタで、form_post の応答の画面のほかのすべての画面に付ける。測るのはサインインと、サインインの後の画面。クライアントごとに枠を許す仕組みは持たない） | `REQ-RFC9700-4.16-1` |
| THR-RFC9700-4.17-1 | postMessage の応答を、攻撃者のオリジンが受け取る（§4.17） | 受け手のオリジンを完全一致で比べる（MUST） | — | — | — | 測らない（対応しない機能。`web_message` を持たない。クライアントの側の、送り元のオリジンを完全一致で確かめる MUST（§4.17.1.1〜.3）と、2.1 節の守りを同じく当てる MUST（§4.17.2）も同じ） | `REQ-RFC9700-2.6-2` |

---

## 2. RFC 8725（JSON Web Token Best Current Practices）

原典：RFC 8725 JSON Web Token Best Current Practices（BCP 225。2020-02）<https://www.rfc-editor.org/rfc/rfc8725>。後の RFC による更新は無い（2026-12-14 に rfc-editor.org で確かめた）。
**§2 の脅威ごとに、§3 の対策を、MPAS が受けて確かめる JWT の種類に当てて行を書く。** 受ける JWT は次のとおり（確かめる場所は `CommonLibrary` の `CmnEndpoints.ClientAuthentication.cs`・`CmnRequestObjectEndpoint.cs`・`CmnCibaEndpoint.cs`・`SoftwareStatementProvider.cs`・`CmnDPoP.cs`・`IdTokenHint.cs`・`CmnAccessToken.Verify.cs` と、両版の `AccountController.IdFederation.cs`。署名の確かめそのものは Open棟梁 の部品）。

| 受ける JWT | 鍵 | 受ける alg |
|---|---|---|
| `client_assertion`（`/token`・`/par`・`/ciba_authz`・`/revoke`・`/introspect`） | 登録の鍵（列の `jwks`・`jwks_uri`） | RS256・PS256・ES256（fapi1・fapi2・fapi_ciba は PS256・ES256） |
| Request Object（PAR の `request`・`/ros`・外部の `request_uri`） | 同上 | 同上 |
| CIBA の署名した要求 | 同上 | PS256・ES256 |
| JWT Bearer のグラントの `assertion` | 同上 | RS256・PS256・ES256 |
| 動的登録の `software_statement` | 運用者が設定した発行者の証明書 | 発行者ごとに設定した 1 つ |
| DPoP の証明 | ヘッダの `jwk`（RFC 9449 の設計） | RS・PS・ES の 256・384・512 |
| `id_token_hint`（`/authorize`・`/end_session`）・MPAS のアクセス トークン（`/userinfo` などの資源の口） | MPAS 自身の署名の鍵 | RS・PS・ES の 256・384・512 |
| ID 連携の上流の ID トークン（MPAS がクライアントの役） | 上流の `jwks_uri`（Discovery）か、設定した証明書 | RS256（JWE なら RSA で復号してから） |

自己テストの RP（`AccountController.SelfTest.cs`。JARM の応答・ID トークン・ログアウト トークンを受ける）は、テスト用の口（`IsLockedDownTestEndpoints` で閉じる）なので対象にしない。リフレッシュ トークンと認可コードは JWT でない（参照の値）。

| ID | 脅威 | 期待する対策 | 適合性テスト | E2E | 単体 | 判定 | 関連 |
|---|---|---|---|---|---|---|---|
| THR-RFC8725-2.1-1 | ヘッダの `alg` を `none` や HS256 に書き換え、署名を確かめさせない・公開鍵を HMAC の秘密に使わせる（§2.1） | 受ける alg を受け手が決め、それ以外で確かめない（§3.1 の MUST）。`none` を受けない（§3.2 の SHOULD NOT） | dpop-negative-tests | `TC-6.4`（アクセス トークン）・`EX-7.3`（JWT Bearer）・`RT-370.3`（Request Object）・`RT-486.5`（`client_assertion` の `none`・HS256） | Open棟梁 の `CmnJwtToken_Verify_UnexpectedAlg`・`CmnJwtToken_Verify_AlgMismatch` | 一部（CIBA の要求・`software_statement`・`id_token_hint`・上流の ID トークンの `none`・HS256 は測っていない。どれも受ける alg の一覧に `none`・HS256 が無いことを、コードを読んで確かめた） | — |
| THR-RFC8725-2.1-2 | 1 つの鍵を複数の alg で受け、alg の取り違えを許す（§2.1） | 1 つの鍵は、ちょうど 1 つの alg で使い、確かめのときにそれを見る（§3.1 の MUST） | — | — | — | 不適合（#552。登録の 1 つの RSA の鍵で、RS256 と PS256 の両方を受ける。MPAS 自身の署名の鍵も、1 本の RSA の鍵を RS・PS の 6 つの alg で共有し（`SigningKeys`）、`id_token_hint`・アクセス トークンをその 6 つで受ける。自分で署名したものだけを受けるので、鍵の持ち主は変わらない） | — |
| THR-RFC8725-2.1-3 | 弱い alg・短い鍵の署名を受ける（§3.2。鍵の長さは RFC 7518 §3.3・§3.5） | 今の暗号の要件を満たす alg だけを受け、後から変えられる作りにする（§3.2 の MUST） | — | `RT-477.1`・`RT-477.2`・`RT-490.1`・`RT-395.*`・`RT-370.*` | — | 一部（クライアントの JWT と DPoP の証明の鍵の長さは測る。ID 連携の上流の鍵（`IdFederationJwks`）と `software_statement` の発行者の証明書は、長さを見ないことをコードを読んで確かめた：#554） | — |
| THR-RFC8725-2.2-1 | 人の覚えられる秘密を HMAC の鍵に使い、総当たりで破られる（§2.2） | 覚えられるパスワードを HMAC の鍵に直に使わない（§3.5 の MUST） | — | `RT-486.5`（HS256 を受けない） | — | 測る（受ける JWT に HMAC の alg を使うものが無い。`RT-486.5` の HS256 は任意の秘密で、公開鍵を秘密に使う形ではないが、HS256 そのものを受けないことを測る。`client_secret_jwt` も受けない。動的登録の `client_secret` は 256 ビットの乱数） | — |
| THR-RFC8725-2.3-1 | JWE を復号した後、中の JWS の署名を確かめない（§2.3） | 外と中のすべての暗号の操作を、アプリが決めた鍵と alg で確かめ、1 つでも失敗すれば JWT ごと断る（§3.3 の MUST） | — | — | Open棟梁 の `CmnJwtToken_Verify_NestedJwt`・`CmnJwtToken_Verify_PlainJwsWithJwe`・`CmnJwtToken_Verify_Malformed` | 測る（JWE を受けるのは ID 連携の上流の ID トークンだけで、中が JWS でなければ断る。E2E の上流は暗号化しないので、単体で測る。単体が測るのは、中の JWS の alg の違い・復号の鍵の違い・中が JWS でないことで、中の署名だけを壊した JWE は測っていない） | — |
| THR-RFC8725-2.3-2 | ヘッダの `crit` に挙がった、受け手の知らない拡張を無視して受ける（§2 に脅威としては無く、§3.3 の「すべての操作を確かめる」から立てた行。RFC 7515 §4.1.11） | 知らない拡張を `crit` に挙げた JWS を断る（RFC 7515 §4.1.11 の MUST） | — | — | — | 不適合（OpenTouryo#813。Open棟梁 の部品が `crit` を見ない） | — |
| THR-RFC8725-2.4-1 | 圧縮してから暗号化した JWE の長さから、平文が漏れる（§2.4） | 暗号化の前に圧縮しない（§3.6 の SHOULD NOT） | — | — | — | 測らない（設計として圧縮しない。MPAS が作る JWE（暗号化した ID トークン）に `zip` を付けず、MPAS にも Open棟梁 の部品にも `zip` を扱うコードが無い） | — |
| THR-RFC8725-2.5-1 | ECDH-ES で、曲線の上に無い点の公開鍵を送り、復号の結果から秘密鍵を割り出す（§2.5） | 鍵の合意の入力を確かめる（§3.4 の MUST） | — | — | — | 測らない（対応しない機能。受ける JWE は上流の ID トークンの RSA の暗号化だけで、ECDH-ES を受けない） | — |
| THR-RFC8725-3.2-1 | RSA-PKCS1 v1.5 の暗号化で、復号の成否から平文を割り出す（§2 に脅威としては無く、§3.2 の対策から立てた行） | RSA-PKCS1 v1.5 の暗号化を避け、RSAES-OAEP を使う（§3.2 の SHOULD） | — | — | — | 測らない（MPAS が出す JWE は RSA-OAEP だけ（Discovery の `id_token_encryption_alg_values_supported`）。上流の ID トークンの復号は、Open棟梁 の部品が RSA1_5 も受けるが、上流のトークン エンドポイントの応答を直に受けるので、復号の成否を攻撃者に返す口が無い） | — |
| THR-RFC8725-3.2-2 | ECDSA の署名の乱数が予測できると、秘密鍵が割り出される（§2 に脅威としては無く、§3.2 の対策から立てた行） | ECDSA を RFC 6979 の決定的な方式で作る（§3.2 の SHOULD。JWT のライブラリに宛てたもの） | — | — | — | 測らない（MPAS の ES256・384・512 の署名は .NET の `ECDsa` が作り、乱数は OS の暗号の乱数による。決定的な方式にするなら、署名の部品（Open棟梁・.NET）の側で要る） | — |
| THR-RFC8725-2.6-1 | UTF-8 でない符号化の JSON で、受け手の確かめをすり抜ける（§2.6） | ヘッダとクレームの JSON を UTF-8 で読み、ほかの符号化を受けない（§3.7 の MUST） | — | `RT-404.1`（Request Object） | Open棟梁 の `CmnJwtToken_Verify_Utf8Payload` | 一部（Request Object は測る（#404 で PAR だけが us-ascii で読んでいた）。ほかの JWT は Open棟梁 の部品の同じ読み方で、E2E では測っていない） | — |
| THR-RFC8725-2.7-1 | 別の発行者の鍵で署名した JWT を、`iss` を名乗って受けさせる（§2.7） | `iss` があれば、署名の鍵がその発行者のものかを確かめ、違えば断る（§3.8 の MUST） | — | `EX-7.3`・`RT-408.*`・`RT-410.*`・`RT-363.1`・`RT-476.1`（ほかの OP の ID トークン）・`RT-358.1`（ID 連携の上流の鍵） | — | 測る | — |
| THR-RFC8725-2.7-2 | 正しくない主体（`sub`）の JWT を受ける（§2.7） | `sub` があれば、正しい主体（か `iss` と `sub` の組）かを確かめ、違えば断る（§3.8 の MUST） | — | `RT-476.2`・`RT-476.3`（`id_token_hint` の別の利用者） | — | 不適合（#553。JWT Bearer のグラントの `assertion` の `sub` を照らさない） | — |
| THR-RFC8725-2.7-3 | ほかの受け手に宛てた JWT を、別の受け手で使う（§2.7） | 複数の受け手に出す発行者の JWT は `aud` を持ち、受け手は自分に宛てたものかを確かめ、無いか違えば断る（§3.9 の MUST） | — | `RT-371.*`・`RT-398.*`（`client_assertion`）・`RT-336.1`・`RT-336.3`（Request Object）・`RT-336.5`（CIBA の要求）・`EX-7.2`（JWT Bearer） | `IdTokenAudienceTests`（ID 連携の上流の ID トークン） | 一部（`software_statement` の `aud` は在れば確かめ、無くても受ける。RFC 7591 §2.3 は `aud` を求めず、受けるのは運用者が信頼した発行者だけ。MPAS のアクセス トークンの `aud` は `client_id` で、資源ごとには限らない（THR-RFC9700-4.10-2 と同じ、設計として取らない SHOULD）。`id_token_hint` の `aud` は RP で、OP は自分が出したことを確かめる（OIDC Core 1.0 §3.1.2.1）） | — |
| THR-RFC8725-2.8-1 | 同じ鍵で署名する種類の違う JWT（クライアントが作るもの）を、別の種類として受ける（§2.8） | 種類ごとの確かめ方を互いに排他にし、違う種類の JWT を断る（§3.12 の MUST） | — | — | — | 不適合（#550。使い切りの `client_assertion` を、JWT Bearer のグラントの `assertion` として何度でも受ける。Request Object・CIBA の要求とは、必須のクレーム（`response_type`・`scope`・`login_hint`・`sub`）で分かれることを、コードを読んで確かめた） | — |
| THR-RFC8725-2.8-2 | MPAS が出す種類の違う JWT（ID トークン・アクセス トークン・JARM の応答）を、別の種類として受ける（§2.8） | 同上（§3.12 の MUST）。ヘッダの `typ` で種類を示す（§3.11 の RECOMMENDED） | — | `RT-486.6`（ID トークンを `/userinfo` で受けない）・`RT-476.1`（アクセス トークンを `id_token_hint` で受けない） | — | 測る（アクセス トークンは `typ` が `at+jwt`、ログアウト トークンは `logout+jwt`。JARM の応答は `id_token_hint` の確かめで `sub` が無いために断られる） | — |
| THR-RFC8725-2.8-3 | クライアントが作る JWT に `typ` が無く、種類を取り違える（§2.8） | 新しい種類の JWT は `typ` で種類を示し、確かめる（§3.11 の RECOMMENDED） | — | — | — | 測らない（設計として `typ` を求めない。`client_assertion`（RFC 7523）・Request Object（RFC 9101 §10.8 は、受け手に求めると今の配備が壊れるとして、求めない）の仕様が受け手に `typ` を求めず、求めると今の RP が断られる。種類の取り違えは THR-RFC8725-2.8-1 の確かめで防ぐ） | — |
| THR-RFC8725-2.9-1 | ヘッダの `kid` で鍵を引く処理への挿し込み、`jku`・`x5u` を辿らせる SSRF（§2.9） | `kid` を確かめるか無害にする（§3.10。原典は小文字の should）。`jku`・`x5u` を無条件に辿らない（§3.10 の SHOULD） | — | `RT-486.5`（ヘッダの `jwk`・`jku`・`x5u`・SQL の形の `kid`） | — | 測る（`RT-486.5` が測るのは、ヘッダの鍵の項目と SQL の形の `kid` を断ることと、500 にならないこと。`kid` はメモリの中の鍵の集まりを引くだけで、DB を引かない。`jku`・`x5u`・`x5c` を使わない。DPoP の証明だけが、RFC 9449 の設計でヘッダの `jwk` を使う。登録の `jwks_uri` を取りに行く先は `RT-376.*` が測る） | — |
| THR-RFC8725-2.9-2 | 受けたクレームを、確かめずに引く処理に使う（§2.9） | 受けたクレームを信じない（§3.10） | — | — | — | 不適合（#551。`client_assertion` の `iss` がオブジェクト・配列だと、クライアントを引く前の読み出しで 500 になる。`iss` で登録を引く処理はパラメタ化した SQL（Dapper）で、SQL の形・NUL の `iss` は測っていない） | — |
