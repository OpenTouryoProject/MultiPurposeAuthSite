# ANALYSIS-IdP.function.md — 機能ごとの、標準の仕様からのズレ

対象: `root/programs` の IdP / STS 実装（`CommonLibrary` ＋ 両版のサイト） / 最終更新: 2026-12-20（#588 でアクセス トークンの `aud` の行を設計の選択にした。#550 で JWT Bearer のグラントの `jti` の行を直した。#486 の脅威の一覧で「測らない」とした、対応しない機能と設計の選択を足した。6 節を足した）

**機能（OAuth 2.0 / 2.1・OIDC・FAPI・SAML2・ID 連携）ごとに、標準の仕様からどこがズレているかを書く。**
対応している範囲の一覧ではなく、**RP・SP・運用者が「仕様どおり」と思って当たると困る所**を集める。
入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。直した不具合の経緯は [`ANALYSIS-IdP.history.md`](ANALYSIS-IdP.history.md)（項目の ID はそちら）。

- **本書は公開ファイルである。** 未修正のセキュリティの弱点は書かない（[`../../../AGENTS.md`](../../../AGENTS.md)「セキュリティの指摘は、公開される前に確認を取る」）
- **節番号は、原典かリポジトリの既存の根拠（テストの `basis`・文書）で確かめたものだけを書く。** 確かめていないものは「要確認」と書く
- 設定と登録の項目の詳細は [`ANALYSIS-IdP.configuration.md`](ANALYSIS-IdP.configuration.md)、テストとの対応は [`ANALYSIS-IdP.testcase.md`](ANALYSIS-IdP.testcase.md)

## 0. ズレの種類

| 種類 | 意味 | 利用者が気にすること |
|---|---|---|
| **未対応** | 仕様の任意の機能（MAY・OPTIONAL）を持たない。広告もしない | 使いたい RP は、別の方式を選ぶ |
| **既定が違う** | 持っているが、既定では閉じている・強めている | 設定で開けられる（`ANALYSIS-IdP.configuration.md`） |
| **意図的な違い** | 仕様の求めと違うが、理由があってそうしている（新しい RFC・セキュリティの勧告に従うなど） | 古い RP・適合性テストの一部が通らない |
| **独自拡張** | 仕様に無い口・値・項目を持つ | 標準の RP は使わない。使うなら MPAS に縛られる |
| **残っている不適合** | 仕様の求め（MUST・SHOULD）に合っていない。直す Issue があるか、記録に留めている | 当たりうる RP・運用者は、回避を知っておく |
| **要確認** | ズレの疑いがあるが、原典か振る舞いを確かめていない | — |

---

## 1. OAuth 2.0 / 2.1

### 1.1 グラントとエンドポイント

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| Implicit・ROPC | RFC 6749 で定義。OAuth 2.1・RFC 9700 は使わないことを勧める | **持っているが、雛形では無効**（`EnableImplicitGrantType`・`EnableResourceOwnerPasswordCredentialsGrantType`） | 既定が違う | history の D-12（#220） |
| Token Exchange（RFC 8693）・RAR（RFC 9396）・Grant Management | 任意 | 持たない | 未対応 | 適合性テストの「足さないもの」（[`container/CTS/README.md`](../../../container/CTS/README.md)） |
| AS のメタデータ（RFC 8414 の `/.well-known/oauth-authorization-server`） | 任意 | **持たない。** メタデータは OIDC Discovery（`/.well-known/openid-configuration`）だけ | 未対応 | コードに口が無い（2026-11-30 に grep で確かめた） |
| リソース指示子（RFC 8707 の `resource`）・アクセス トークンの宛先を資源ごとに限ること | 任意（RFC 9700 §4.10 は SHOULD、OIDC Core 1.0 §16.8 は SHOULD、ASVS 5.0.0 の 9.2.3・9.2.4・10.3.1 は求める） | **持たない。** `resource` を受けず、アクセス トークンの `aud` は `client_id` | 未対応 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-RFC9700-4.10-2・THR-OIDC-16.8-1・THR-ASVS-9.2.4（#486） |
| 利用者が、クライアントに出したトークンを失効させる画面 | OIDC Core 1.0 §16.18 は SHOULD、ASVS 5.0.0 の 10.4.9 は求める | **持たない。** 管理画面で取り消すのは同意だけで、出したトークンは失効しない（クライアントの `/revoke` に任せる） | 未対応 | #272 の D-6（`RT-272.7`）。脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-OIDC-16.18-2・THR-ASVS-10.4.9（#486） |
| アクセス トークンの寿命 | OIDC Core 1.0 §16.18 は、使い切りか、ごく短くすること（SHOULD） | **既定は 360 分**（`OAuth2AccessTokenExpireTimeSpanFromMinutes`）。`/revoke` で失効でき、資源の口は失効を確かめる | 設計の選択（配備で決める） | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-OIDC-16.18-1（#486） |
| `web_message` の応答の形（postMessage） | 任意 | 持たない | 未対応 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-RFC9700-4.17-1（#486） |
| 登録した `redirect_uri` を信頼しない扱い（審査・警告） | RFC 9700 §4.11.2 は、信頼したものにだけ自動で送ること（SHOULD） | **登録した `redirect_uri` はすべて信頼する。** 拒否・`prompt=none` のエラーも、RFC 6749 §4.1.2.1 どおり返す | 設計の選択 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-RFC9700-4.11-4・THR-RFC9700-4.11-5（#486） |
| 認可要求の POST | OIDC Core 1.0 §3.1.2.1 は GET と POST の両方を求める | **受けるが、中で GET に詰め替えて処理している**（#359） | 設計の選択 | #372（POST のまま処理する案。**`wontfix`（やらないと決めた）**） |
| アクセス トークンの `aud` を資源の側でどう扱うか | RFC 9068 §3・§4・§5（資源の識別子を `aud` に入れ、資源サーバが確かめる MUST）・RFC 9700 §2.3・RFC 7662 §4 | **`aud` には `client_id` を入れ**、トークンを使う RP の API を指す既定の資源の識別子として読む。RFC 8707 の `resource` は受けない。**MPAS 自身の資源の口（`/userinfo` など）は、`aud` が登録したクライアントかだけを見る** | 設計の選択 | #588 で、要求の一覧（`ANALYSIS-IdP.requirement.md` の 11 節）の `aud` に当たる 5 行を「測らない（設計）」にした（人の判断）。資源サーバを分ける構成は #288 |

### 1.2 クライアント認証

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| `client_secret_jwt` | OIDC Core 1.0 §9 で定義（任意） | **持たない**（`client_secret_basic`・`client_secret_post`・`private_key_jwt`・`tls_client_auth`・`none`） | 未対応 | `CmnEndpoints.TokenEndpointAuthMethods`。適合性テストでも回さない |
| `self_signed_tls_client_auth`（RFC 8705 §2.2） | 任意 | 持たない（`tls_client_auth` だけ） | 未対応 | 同上 |
| `client_assertion` の `aud` | **RFC 10070 §4 は issuer の唯一の値に限り、トークン エンドポイントの URL を禁じる**（RFC 7523 §3 の 3 を置き換えた）。§5 で PAR の口の URL も外した | **issuer だけを受ける。** 配列の `aud` は断る。**ただし CIBA の口と CIBA のグラントは、トークン エンドポイントの URL と CIBA の URL も受ける**（CIBA Core 1.0 §7.1） | 意図的な違い | #397・#398・#371。**適合性テスト（Conformance Suite 5.3.4）は改訂前の受け方を求めるので、FAPI 1.0 Advanced（`private_key_jwt`）と `oidcc-dynamic` の多くのモジュールが落ちる**（`container/CTS/README.md`「落ちるのが正しいモジュール」）。以前の受け方に戻す設定は作っていない |
| 1 つの要求に複数の認証の方法 | RFC 6749 §2.3 は MUST NOT（1 要求に 1 つ） | **断らない。** 優先順位で 1 つを使い、残りは無視する（使う 1 つは必ず検証する） | 残っている不適合 | history の E-15（#294 で記録に留めた。断ると、混ぜて送る既存のクライアントが通らなくなる） |
| `client_assertion` の `jti` による使い切り | **OIDC Core 1.0 §9 は MUST**（`jti` は REQUIRED）。RFC 7523 §3 は MAY | **する。** `iss` と `jti` の組を `exp` の 60 秒後まで記録し、2 回目は口を問わず `invalid_client`。**`jti` の無い JWT は断る** | 対応 | #472（#294 では RFC 7523 §3 の MAY として見送っていた。history の C-46 の後の注記）。DDL に表 `ClientAssertion` が増えた（`13_CONFIGURATION.md`。#587 で使い切りの記録の汎用の表 `UsedOnce` へ移し、消した） |
| JWT Bearer のグラント（RFC 7523 §2.1）の `assertion` の `jti` による使い切り | RFC 7523 §3 は MAY | `jti` が在れば、`client_assertion` と同じ記録で使い切りにする。無ければしない | 未対応（一部） | **#550 で、`jti` が在れば当てるようにした**（クライアント認証に使った `client_assertion` をグラントに流用させない。RFC 8725 §2.8。`RT-550.*`）。**`jti` の無い `assertion` は、#472 で当てないと決めたまま**（OIDC Core 1.0 §9 の MUST はクライアント認証の JWT だけに掛かる。グラントの `assertion` は、利用者の名義の主張で、期限の内に同じものを使う運用がありうる。`aud` と期限で縛る） |

### 1.3 PKCE

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| `plain` | RFC 7636 は認める。OAuth 2.1・RFC 9700 は S256 を勧める | **既定では受ける。** `RequirePkceS256` で S256 だけにでき、そのときは Discovery の `code_challenge_methods_supported` からも外す | 既定が違う | history の C-7・D-12 |
| 公開クライアントの PKCE | RFC 6749 は求めない。RFC 9700 §2.1.1 は公開クライアントに求める | **公開クライアントの認可コードは、PKCE が無ければ引き換えない** | 意図的な違い（強めている） | history の C-40。**適合性テストの `client_auth_type=none` は PKCE を送らないので、回さない**（`container/CTS/README.md`） |
| 秘密を持つクライアントの PKCE | RFC 9700 §2.1.1 は勧める。ASVS 5.0.0 の 10.4.6 は求める | **既定では求めない**（`RequirePkce`・`RequirePkceS256` で、サーバ全体か登録ごとに求める。fapi2 は求める）。`plain` も、`RequirePkceS256` を立てるまで受ける（上の行） | 既定が違う | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-ASVS-10.4.6（#486） |

### 1.4 Device Authorization Grant（RFC 8628）

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| `user_code` の大文字小文字 | RFC 8628 §6.1 は区別しない入力を勧める（SHOULD） | **mem・Oracle・PostgreSQL では区別する**（SQL Server は照合順序で区別しない） | 残っている不適合 | history の E-17 |

### 1.5 動的登録（RFC 7591・RFC 7592）

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| 登録の口 | 任意 | **持っているが、既定では閉じている**（`EnableDynamicClientRegistration`）。**専用 scope の初期アクセス トークンで叩く** | 既定が違う | history の D-4（#307〜#309） |
| `client_name` | OIDC Registration 1.0 §2 | **識別の名前（`ClientName`）とは別の列に持つ。** 識別の名前は所有者の利用者名 | 独自拡張（持ち方） | history の D-18（#430） |
| `redirect_uris` のスキーム | RFC 8252 はカスタム スキームを認める | **登録では絞らず、`form_post` の画面（シンク）で http・https に絞る** | 設計の選択 | history の C-74（#433） |
| `post_logout_redirect_uris` のスキーム | RP-Initiated Logout 1.0 §3.1 | **動的登録では https（ループバックの http）に限る** | 意図的な違い（強めている） | history の C-77（#426） |

---

## 2. OpenID Connect

### 2.1 Core・Discovery

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| `request` パラメタ（値で渡す Request Object） | OIDC Core 1.0 §6.1（任意。**ただし、対応しない OP は `request_not_supported` を返すこと（MUST）**） | **対応しない**（`request_parameter_supported=false`）。`request_uri`（PAR・`/ros`・登録した外部の URL）だけ。**送られたら、`request_not_supported` のエラー画面にする**（RP へは返さない。#362 と同じ）。PAR は `request` を受ける（RFC 9126） | **直した（#446）** | 以前は黙って無視し、外側のパラメタで続けていた（#399 の testcase の分析で見つけた）。`RT-446.1`。**適合性テストでは SKIPPED になり見つからない**。FAPI 1.0 Advanced の `by_value` は回さない |
| `claims` パラメタ | OIDC Core 1.0 §5.5（任意） | **フォームでは受けない**（`claims_parameter_supported=false`）。**Request Object・PAR の中でだけ、JSON のオブジェクトとして受ける**（形を確かめて預かる）が、**個々のクレームの要求は反映しない**（`CmnIdToken` の `claims` の処理は空のまま。2026-11-30 にコードで確かめた） | 未対応（一部） | `CmnRequestObjectEndpoint.IsClaimsObjectOrAbsent`（#294） |
| RP の iframe の中の `prompt=none`（サイレント認証） | OIDC Core 1.0 §3.1.2.1・§3.1.2.6（仕様は iframe の中を区別しない） | **別のサイトの RP の iframe の中では、サインイン済みでも `login_required` を返す。** 認証 Cookie が `SameSite=Lax`（net48 は属性が無く、Chrome は `Lax` として扱う）なので、iframe の中の要求には付かない。同じサイトの iframe では `code` を返す | 意図的な違い（ブラウザの方針による） | #457（`RT-457.3` で観測。ブラウザの方針しだいで変わるので、判定はしない）。トークンの更新は `refresh_token` を使う |
| `prompt=select_account` | OIDC Core 1.0 §3.1.2.1 | **アカウントの選択ではなく、同意の画面を出す**（その画面に「別のアカウントでログイン」がある）。複数のセッションを持たない | 残っている不適合 | #273（未着手） |
| `acr_values`・`acr` | OIDC Core 1.0 §3.1.2.1（任意） | 受けない・出さない | 未対応 | コードに無い（2026-11-30 に grep で確かめた） |
| `display` | 任意 | `page` だけを広告する | 未対応（一部） | `CmnDiscoveryEndpoint` |
| 署名した UserInfo の応答 | OIDC Core 1.0 §5.3.2（任意） | **常に JSON で返す。** 登録の項目も広告も持たない | 未対応 | history の D-17（#414）。適合性テストの `oidcc-userinfo-rs256` が落ちる |
| 署名の無い id_token・Request Object（`alg=none`） | 仕様は認める | **出さない・受けない** | 意図的な違い（強めている） | 適合性テストでは SKIPPED になるのが正しい（`container/CTS/README.md`） |
| id_token の暗号化 | 任意 | **RSA-OAEP ＋ A256GCM の組だけ** | 未対応（一部） | `CmnDiscoveryEndpoint` |
| Request Object の暗号化 | 任意 | 受けない | 未対応 | コードに無い |
| クライアントが作る JWT（`client_assertion`・Request Object）の `typ` | RFC 8725 §3.11 は、種類を `typ` で示すことを勧める（RECOMMENDED） | **求めない**（RFC 7523・RFC 9101 §10.8 は受け手に求めない。求めると今の RP が断られる） | 設計の選択 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-RFC8725-2.8-3（#486） |
| Self-Issued OP | OIDC Core 1.0 §7（任意） | 持たない | 未対応 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-OIDC-16.23-1（#486） |
| pairwise の Sector（`sector_identifier_uri` が無いとき） | OIDC Core 1.0 §8.1（`redirect_uri` のホスト。ホストが複数なら、クライアントは `sector_identifier_uri` を登録する） | **`client_id` を Sector にする。** ホストが複数でも `sector_identifier_uri` を求めない（Sector が `client_id` なので決まる） | 意図的な違い | `PPIDExtension.GetSector` の remarks（#364。ホストにすると、既存の pairwise のクライアントの `sub` が変わる）。2026-12-04 に #469 で確かめた |
| `offline_access` の scope | OIDC Core 1.0 §11（任意。使うなら、`prompt=consent` が無ければ無視し、同意を得てからリフレッシュ トークンを出す） | **扱わない（常に無視する）。** リフレッシュ トークンは、`offline_access` の有無によらず OAuth 2.0 の規則で出す | 未対応 | コードに無い（2026-12-04 に #469 で確かめた） |
| `request_object_endpoint`（`/ros`） | 標準に無い | **Discovery で広告する**（PAR より前の独自の口。後方互換で残す） | 独自拡張 | #229・#379。適合性テストの Discovery の検査で WARNING になる（RFC 8414 §2。設定で 1 つだけ許している） |
| 独自の scope（`userid`・`roles`・`auth` など） | 標準に無い | 持つ | 独自拡張 | history の C-26・C-27（#294 で縛りを強めた） |

### 2.2 ログアウト

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| Session Management（`check_session_iframe`） | 任意 | 持たない（third-party cookie に頼る仕組みで、今のブラウザでは効かなくなりつつある） | 未対応 | history の D-1-2（#310） |
| Front-Channel Logout | 任意 | 持つ。**届いたかどうかは分からない**（仕様の限界。Back-Channel と補い合う） | — | history の D-1-2 |
| 3rd party initiated login | 任意 | 持たない | 未対応 | 適合性テストの「足さないもの」 |

---

## 3. FAPI

**プロファイルを 1 つの設定で表さない。** クライアント モード（`client_mode`）が経路と証明を決め、登録のメタデータとサーバ全体の設定で強制する（history の「クライアント モードとプロファイル（D-16）」、#346・#429）。

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| FAPI 1.0 Advanced の応答 | Hybrid（`code id_token`）か JARM | **fapi1 の登録に Hybrid を許さない**（JARM だけ） | 未対応（一部） | 適合性テストは `jarm` で回す（FA-1.4・#370） |
| FAPI-CIBA の配送 | poll・ping・push（ping は任意） | **poll だけ**。`user_code` も持たない（`backchannel_user_code_parameter_supported=false`） | 未対応 | `CmnDiscoveryEndpoint`。適合性テストの「足さないもの」 |
| 地域のプロファイル（Open Banking・CDR・Brazil など） | 各エコシステムの追加の規定 | 対象にしていない | 未対応 | 同上 |
| FAPI 2.0 の送信者の拘束 | FAPI 2.0 Security Profile §5.3.2.1 の 4 | **fapi2 の登録では、登録の項目によらず DPoP か MTLS を必須にする** | — | #429 |
| `refresh_token` の入れ替え | FAPI 2.0 は入れ替えないことを求める。RFC 9449 §5 は公開クライアントの `refresh_token` を DPoP の鍵に縛る | 種別に応じて入れ替え・縛りを分ける | — | #367 |
| 公開クライアントの `refresh_token` の更新 | RFC 6749 §6 は、コンフィデンシャル クライアントか資格情報を発行したクライアントにだけ、更新での認証を求める。RFC 9700 §4.14.2 は、公開クライアントの `refresh_token` を送信者に縛るか入れ替えることを求める | **秘密も鍵も持たない（方法が空か `none` の）クライアントは、`client_id` だけで更新を受ける**。入れ替え（#188）と DPoP の鍵の縛り（#311）で守る。**以前は資格情報の認証を必須にしていた**ので、出した `refresh_token` が更新で `invalid_client` になった | **直した**（`RT-506.*`） | #506 |
| 公開クライアントの失効（`/revoke`） | RFC 7009 §5 は、公開クライアントの失効の要求が `client_id` を含み、失効するトークンがそのクライアントのものであることを求める（§2.1 は RFC 6749 §2.3 の認証情報を含めることを求める） | **秘密も鍵も持たないクライアントは、`client_id` だけで、自分に出したトークンを失効できる**（`IsPublicClientRequest`）。**以前はクライアント認証を必須にしていた**ので、`invalid_client` だった。Discovery の `revocation_endpoint_auth_methods_supported` に `none` を出す。`/introspect` は開かない | **直した**（`RT-508.*`・`RT-294.49`） | #508 |
| 公開クライアントの PAR（`/par`） | RFC 9126 §2 は、PAR の口のクライアント認証を、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従わせる | **秘密も鍵も持たないクライアントは、`client_id` だけで要求を預けられる**（`IsPublicClientRequest`）。**証明は預ける要求の PKCE で、トークン エンドポイントと同じ表（`ClientModePolicy`）に突き合わせる**（認可コードの経路で PKCE が無ければ `unauthorized_client`。Implicit・Hybrid は問わない）。**以前は `invalid_client` だった** | **直した**（`RT-507.*`） | #507 |
| 預ける要求の数の上限（`/par`・`/ros`・外部の `request_uri`） | RFC 9126 は、サーバの事情で預かれないときの応答を決めていない | **期限の内に預かる要求の数に、全体の上限を置く**（`RequestObjectMaxCount`。既定 10000 件・0 で上限なし）。**超えたら `/par`・`/ros` は `503` ＋ `Retry-After`、`/authorize` の外部の `request_uri` は `temporarily_unavailable`**（RFC 6749 §4.1.2.1）。**CIBA の `jti` の記録は数えない（#587 で使い切りの記録の汎用の表へ移した）。** クライアントごとは口ごとのレート制限に任せ、`/ros` もその対象に足した（#511） |
| 預ける要求の大きさ（`/par`・`/ros`・外部の `request_uri`） | RFC 9126 §2.3 は、AS が許す大きさを超えた PAR の要求に 413 を挙げる | **1 件の大きさに上限を置く**（`RequestObjectMaxLength`。既定 65536 文字・0 で上限なし）。**超えたら PAR は `413`（本文は `invalid_request`）、`/ros`・外部の `request_uri` は `invalid_request_object`。** **以前は Oracle・PostgreSQL だけ 2000 文字を超えると 500 だった**ので、列を NCLOB・text に広げ、方言によらずそろえた（#513） |
| FAPI 2.0 の PAR の必須 | FAPI 2.0 Security Profile §5.3.2.2 の 2・3 | **fapi2 の登録は、登録の項目（`require_pushed_authorization_requests`）によらず、PAR を使わない認可要求（平文のクエリ・`/ros` に預けた `request_uri`）を、認可エンドポイントで `invalid_request` で断る**（`/ros` に預けること自体は断らない） | **直した（#497）** | 以前は登録の項目を立てたときだけ断っていた（#496 の棚卸し。`ANALYSIS-IdP.profile.md`）。**自己テストの「Test Authorization Code Flow (FAPI2 CC)」（`/ros` に預ける）のボタンは消した**。`RT-497.1` |
| FAPI 1.0 Advanced の署名した Request Object の必須 | FAPI 1.0 Advanced §5.2.2 の 1 | **fapi1 の登録は、登録の項目（`require_signed_request_object`）によらず、署名した Request Object を伴わない認可要求（平文のクエリ・フォームだけの PAR）を `invalid_request` で断る**（満たす経路は `/ros` の `request_uri` と PAR の `request`） | **直した**（`RT-498.1`） | #498（同上） |
| FAPI 1.0 Advanced の送信者の拘束 | FAPI 1.0 Advanced §5.2.2 の 5（FAPI-CIBA §5.2.2 が取り込む） | **fapi1・fapi_ciba の登録も、fapi2 と同じく、登録の項目によらず DPoP か MTLS を必須にする** | **直した（#499・#502）** | 以前は登録の項目を立てたときだけ縛っていた（#496 の棚卸し。`ANALYSIS-IdP.profile.md`）。`RT-499.1`・`.2`・`RT-502.1` |
| FAPI 1.0 Advanced のクライアント認証 | FAPI 1.0 Advanced §5.2.2 の 14・16（MTLS か `private_key_jwt`。パブリック クライアントを認めない。FAPI-CIBA §5.2.2 が取り込む） | **fapi1 は PKCE だけ（クライアント認証なし）の引き換えを断り、fapi_ciba は `/ciba_authz` とトークンの要求で `private_key_jwt`・mTLS だけを受ける。fapi1・fapi2 の `/par` も `private_key_jwt`・mTLS だけを受ける。`/revoke`・`/introspect` も、FAPI の登録には `private_key_jwt`・mTLS だけを受ける** | **直した（#500・#501・#503・#504）** | 以前は fapi1 が PKCE だけの引き換えを通し、fapi_ciba が `client_secret` の認証を通していた（#496 の棚卸し。`ANALYSIS-IdP.profile.md`）。**`/par` は証明を捨て、fapi1・fapi2 の `client_secret` の認証で要求を預けていた**（#501 の派生。#503）。**`/revoke`・`/introspect` も証明を捨てていた**（#503 の派生。#504）。`RT-500.1`・`RT-501.1`・`.2`・`RT-503.1`・`RT-504.1`・`.2` |

---

## 4. SAML2（IdP の役）

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| Single Logout | SAML Profiles（任意） | 持たない | 未対応 | コードに無い（2026-11-30 に grep で確かめた） |
| Artifact Binding | 任意 | 持たない（要求・応答とも Redirect と POST だけ） | 未対応 | 同上 |
| IdP 起点の SSO（要求の無い応答） | 任意 | 持たない（SP 起点だけ） | 未対応 | 同上 |
| **応答の Binding** | **SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect Binding を使うことを禁じる**（MUST NOT。HTTP-POST か HTTP-Artifact。§4.1.3.5 も同じ 2 つを挙げる） | **要求の `ProtocolBinding` によらず、HTTP-POST だけで返す**（`SamlProviders/CmnEndpoints.CreateSamlResponse`。Redirect を求める要求も断らない） | **直した（#445）** | 以前は要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた（#399 で、コードを読んで見つけた）。`RT-445.1` |
| 未サインインの利用者への POST の要求 | 認証の後に、その要求で応答する（SAML Profiles §4.1.3.4・§4.1.3.5） | **確かめた要求を包んだ Cookie に預け、サインインの後に続ける**（20 分。1 回だけ） | 直した（#448） | 以前は、サインインの画面へ送ると本文の `SAMLRequest` が残らず、サインインの後に要求が消えていた（Redirect Binding はクエリに在るので続いていた） |
| 返す先（ACS URL） | SAML Core 2.0 §3.4.1（要求の ACS URL は要求者に結び付いていることを確かめる。指定が無ければ既定の場所へ）。SP は複数の ACS を持てる（SAML Metadata 2.0 §2.4.4。既定の印が無ければ先頭が既定。§2.2.3） | **常に事前登録の値。** **登録は空白区切りの n 件**で、要求の ACS URL が登録値のどれかと完全一致すればその値へ、**無ければ先頭へ**、どれとも違えば先頭へ `Requester` を返す | 広げた（#463） | #276。**以前は 1 件しか登録できなかった**（#463） |
| SP のメタデータ（`<md:SPSSODescriptor>`）の読み込み | 任意（SAML Profiles §4.1.6） | **読まない。** SP は、OAuth2 のクライアント登録に ACS URL（`redirect_uri_saml`）と鍵を手で入れる。**鍵の入れ替えも手で登録し直す** | 未対応 | コードに口が無い（2026-12-13 に grep で確かめた。#484）。機能の追加は #534 |
| `AssertionConsumerServiceIndex` での ACS の指定 | 任意（SAML Core 2.0 §3.4.1） | 受けない（登録は並びだけで、index を持たない。指定は読まず、既定（先頭）へ返す） | 未対応 | コードに無い（2026-12-04 に確かめた。#463） |
| `Audience` | SAML Profiles §4.1.4.2 | SP の entityID | — | #389 |

## 5. ID 連携（RP・SP の役）

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| OIDC の上流へのクライアント認証 | 任意の方式 | **`client_secret_post` だけ**（認可コード ＋ PKCE(S256)） | 未対応（一部） | history の 1 節「ID フェデレーション」（#140 の段階 3） |
| 上流から受ける暗号化した ID トークン（JWE）の alg | 任意 | **RSA-OAEP と RSA1_5 だけ**（ECDH-ES は受けない）。中が JWS でなければ断る | 未対応（一部） | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-RFC8725-2.5-1・THR-RFC8725-3.2-1（#486） |
| 上流のバックチャネル ログアウト | OIDC Back-Channel Logout 1.0（任意） | **受けない**（上流でサインアウトしても、MPAS のサインインは続く） | 未対応 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-ASVS-10.5.5（#486） |
| 使った SAML2 の応答の送り直し | 断る（SAML Profiles §4.1.4.5。使った ID を、Assertion が有効な間は控える） | **送った要求の ID（照合済みの `InResponseTo`）を、サーバの側に記録し、2 回目は断る**（`IdFederationSaml2Replay`。記録先は `client_assertion` の表） | 直した（#533） | 以前は、開始の状態の Cookie をブラウザから消すだけで、写した Cookie と応答の組を、Cookie の期限（20 分）まで受けていた。OIDC の ID 連携は、上流が認可コードを 1 回だけ引き換えるので当たらない |
| 戻りを、開始したブラウザに結び付ける | 結び付ける（RFC 6749 §10.12・SAML Profiles §4.1.4.3） | **途中の状態を、包んだ `SameSite=None; Secure` の Cookie に置き、状態が無い戻りは断る** | 直した（#449） | 以前はセッションに置き、上流が別のサイトだと戻りで読めず、状態が無い戻りの照合（`state`・`RelayState`・`InResponseTo`）を飛ばしていた |
| RP としての適合性 | OpenID の RP の適合性テスト | **回していない**（Conformance Suite を OP にする仕掛けが要る） | 要確認 | 適合性テストの「足さないもの」 |

## 6. 利用者の認証・セッション・画面

| 項目 | 標準 | MPAS | 種類 | 根拠・経緯 |
|---|---|---|---|---|
| 自己テストの RP の画面・口のオリジン | ASVS 5.0.0 の 3.5.4 は、別のアプリを別のホスト名に置くことを求める | **OP と同じオリジンに置く**（自己テストの Implicit などの画面、`ValuesController`）。本番の配備は `IsLockedDownTestEndpoints` で閉じる（雛形は false） | 設計の選択（配備で決める） | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-ASVS-3.5.4（#486）。自己テストの画面の挿し込みは #558 で直した（`RT-558.1`） |
| システムが作る初期パスワード・有効化のコード | ASVS 5.0.0 の 6.4.1（作るなら、安全な乱数・規則・短い期限） | **持たない。** 管理者が利用者を作るときは、管理者が入れたパスワードを使い、変更を求めない | 設計の選択 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-ASVS-6.4.1（#486） |
| SMS の 2FA の危険の説明 | ASVS 5.0.0 の 6.6.1 は、利用者に危険を示すことを求める | **画面に説明を出さない。** 文言（リソース）は配備で足す | 設計の選択（配備で決める） | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-ASVS-6.6.1（#486） |
| サインインの応答での、利用者の有無 | ASVS 5.0.0 の 6.3.8（L3）は、居るかを分からないようにすることを求める | **ロックアウトの画面は、居る利用者がロックされたときだけ出す**（利用者に知らせるため）。パスワードの誤りと居ない利用者は同じ文言。**WebAuthn のサインインは、居ない利用者名にも空の資格情報の一覧を返すが、パスキーを持つ利用者が居ることは一覧から分かる**（#570） | 設計の選択 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-MPAS-ENUM-2（#486・#570） |
| 登録の応答での、利用者の有無 | 同上 | **使われている利用者名・メアドは、部品のエラーの文言で知らせる** | 設計の選択 | 脅威の一覧 `ANALYSIS-IdP.threat.md` の THR-MPAS-ENUM-3（#486） |

| STS 専用モードの利用者の識別子と状態 | OIDC Core 1.0 §5.7（`sub` は変わらず、付け直さない）、OWASP ASVS 5.0.0 6.3.1（ロックアウト）・7.4.1（サインアウトで終える） | **外のストアで引いた利用者の、MPAS の `Users` の行（影の行）に状態を持つ**（`configuration.md` 4.1 節） | 直した（#595） | **#595 までは、引くたびに新しい Id で作り直し、`sub` が変わり、ロックアウトが効かず、サインアウトでセッションが終わらなかった。** #594 までは、メアドでサインインできなかった。**サインインしているセッションの一覧（#579）も開く**（パスワードは外のストアで確かめる。`RT-579.6`） |
| STS 専用モードの個人データの削除 | — （GDPR の消去の求め。MPAS の機能として持つ） | **MPAS が持つ分（影の行と子の表）を消す。外のストアの利用者は消さない** | 直した（#596） | **#596 までは、利用者の削除を止めていたので、GDPR の画面の削除は 500 になった** |
---

## 7. 本書の直し方

- **ズレを見つけたら、該当する表に行を足す。** 未修正のセキュリティの弱点は、人に確かめてから（冒頭）
- **直したら、行を消さずに「種類」を「直した（#NNN）」にし、経緯の列に Issue を書く**（次に読む人が「まだ直っていない」と誤認しないため）
- 直した不具合の経緯（何が起きていたか）は Issue の完了コメントに書き、本書には 1 行で足りる。**history.md には足さない**（#399 までの記録）
