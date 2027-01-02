# テストケース一覧（原本）

`root/programs/Tests/E2ETests/Tests/` のテストが、
**何を・何を根拠に確かめるのか**を並べたもの。
実行結果は含まない（そちらは `Result/E2ETests.report.md`）。

> **この文書は生成物である。** テストを変えたら作り直すこと。
>
> ```powershell
> cd root
> .\2_RunAllTests.ps1 -Launch -UpdateTestCases
> ```
>
> 元になるのは、各テストが `TestReport` に書かせた内容である。
> **テスト コードが一次情報**であり、この文書はその写しにすぎない。

## 読み方

- **観点** … 何が満たされていれば良いのか
- **根拠** … その期待値がどの仕様に基づくのか（RFC / OIDC の該当箇所）
- **手順** … 何を送るか
- **検証** … **合否を判定する項目。** 1 つでも外れればテストは失敗する
- **観測** … **判定しない項目。** 仕様が幅を持つもの、現状を記録するもの

**「検証」と「観測」は別物である。**
観測に「望ましくない」と書かれていても、テストは成功する。
仕様が幅を持つ項目を合否に混ぜると、「通った」の意味が薄まるため。

テストはアプリを **HTTP で外から叩く**（ブラックボックス）。
JWT のデコードと署名検証は、実装側のコードを使わず独立に行っている。
同じテストを net10.0 版と net48 版の両方に流す。

---

# SM. 疎通（テスト基盤そのものの確認）

## SM-1 Discovery 文書が取得でき、必須のメタデータが揃っている

| | |
|---|---|
| 観点 | RP は、この 1 つの URL から各エンドポイントの位置を知る。ここが欠けると、RP は認可サーバに繋げない。 |
| 根拠 | OIDC Discovery 1.0 §3（issuer / authorization_endpoint / token_endpoint / jwks_uri は REQUIRED） |
| テスト | `SM01_Discovery文書が取得できる` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- HTTP 200 が返る
- JSON として解釈できる
- 必須メタデータ issuer が文字列で存在する
- 必須メタデータ authorization_endpoint が文字列で存在する
- 必須メタデータ token_endpoint が文字列で存在する
- 必須メタデータ jwks_uri が文字列で存在する

**観測（判定しない）**

- issuer
  - id_token の iss は、この値と完全一致しなければならない（SM-5 / TC-6.2）。

## SM-2 Discovery 文書のキー名に前後の空白が無い

| | |
|---|---|
| 観点 | キー名に空白が混じると、RP はそのメタデータを**見つけられない。**JSON のキーは完全一致で引かれるため、目視では気付きにくい。 |
| 根拠 | OIDC Discovery 1.0 §3（メタデータ名は仕様で定義された文字列） / #189 の一部として修正済み |
| テスト | `SM02_Discovery文書のキー名に空白が混じっていない` |

**手順**

1. GET /.well-known/openid-configuration し、全キー名を調べる

**検証（合否を判定する）**

- すべてのキー名に前後の空白が無い

## SM-3 Discovery の jwks_uri から JWK Set が取得できる

| | |
|---|---|
| 観点 | RP は、ここで公開される鍵だけで id_token の署名を検証する。取得できなければ、署名検証そのものが成立しない。 |
| 根拠 | OIDC Core §10.1 / OIDC Discovery 1.0 §3（jwks_uri は REQUIRED） |
| テスト | `SM03_JWKSetが取得できる` |

**手順**

1. Discovery 文書から jwks_uri を取り出す
1. その URL を GET する

**検証（合否を判定する）**

- HTTP 200 が返る
- keys が配列で存在する

**補足**

- jwks_uri = https://localhost:44300/jwkcerts

## SM-4 テスト ユーザでサインインできる

| | |
|---|---|
| 観点 | **他のテストの前提。** 認可エンドポイントを叩く前に、利用者が認証済みである必要がある。ここが落ちると、以降の失敗は認可の問題ではなく資格情報の問題。 |
| 根拠 | このリポジトリの前提（UserStoreType=mem。テスト ユーザは初回アクセスで作られる） |
| テスト | `SM04_サインインできる` |

**手順**

1. GET /Account/Login して __RequestVerificationToken を取る
1. POST /Account/Login に資格情報を送る

**検証（合否を判定する）**

- サインインできた

## SM-4.2 テスト ユーザのメアドでもサインインできる

| | |
|---|---|
| 観点 | **利用者名とメアドの両方を受ける**（#151 の段階 3）。入力が `@` を含めばメアドとして引く。**どちらか一方しか通らないなら、片方の経路が壊れている。** |
| 根拠 | #151 の段階 3（利用者名とメアドの両方でサインイン） |
| テスト | `SM0402_メアドでもサインインできる` |

**手順**

1. GET /Account/Login して __RequestVerificationToken を取る
1. POST /Account/Login に、利用者名ではなくメアドを送る

**検証（合否を判定する）**

- メアドでサインインできた

## SM-5 認可コード フローが端から端まで通る

| | |
|---|---|
| 観点 | **テスト基盤が正しく組めているかの確認。**ここが通らなければ、以降のテストの失敗は仕様への不適合ではなく基盤の問題である可能性が高い。 |
| 根拠 | RFC 6749 §4.1 / OIDC Core §3.1 |
| テスト | `SM05_認可コードフローでトークンが取得できる` |

**手順**

1. 認可 → トークン交換までを通し、応答の形を見る

**検証（合否を判定する）**

- HTTP 200 が返る
- エラーにならない
- access_token が返る
- id_token が返る

# TC. 基本テストケース

## TC-1.1 state が認可応答でそのまま返る（CSRF 対策）

| | |
|---|---|
| 観点 | 認可リクエストで送った state と、認可応答の state が完全一致すること。一致しなければ、RP はレスポンスを自分のリクエストと結び付けられない。 |
| 根拠 | RFC 6749 §4.1.1（state は RECOMMENDED）/ §10.12（CSRF） |
| テスト | `TC0101_stateが往復する` |

**手順**

1. GET /authorize に state="a&b=c d" を付けて送る（区切り文字を含む値）

**検証（合否を判定する）**

- 認可コードが発行される
- 応答の state が送信値と完全一致する

## TC-1.2 state 無しの認可リクエストの扱い

| | |
|---|---|
| 観点 | state は RFC 6749 では RECOMMENDED であって REQUIRED ではない。拒否するのも受理するのも仕様の範囲内なので、**実装の挙動を記録する**。受理する場合、応答に state を付けてはならない（送っていないものを返さない）。 |
| 根拠 | RFC 6749 §4.1.1 / OAuth 2.0 Security BCP §2.1 |
| テスト | `TC0102_stateを送らないとき` |

**手順**

1. GET /authorize を state 無しで送る

**検証（合否を判定する）**

- 送っていない state を応答に含めない

**観測（判定しない）**

- state 無しのリクエストを受理するか
  - RFC 6749 は state を必須にしていない。OAuth 2.0 Security BCP は state か PKCE のいずれかで CSRF に対処することを求めており、この実装は PKCE を別途持つ。受理は違反ではない。

## TC-1.3 事前登録と一致しない redirect_uri が拒否される

| | |
|---|---|
| 観点 | 事前登録された値と完全一致しない redirect_uri では、**認可コードを発行してはならず、その URI へリダイレクトしてもならない。**リダイレクトすると、認可サーバがオープン リダイレクタになる。 |
| 根拠 | RFC 6749 §3.1.2.3 / §4.1.2.1 / OIDC Core §3.1.2.1 |
| テスト | `TC0103_未登録のredirect_uriが拒否される` |

**手順**

1. GET /authorize に redirect_uri=https://attacker.example.com/callback を指定する

**検証（合否を判定する）**

- 認可コードを発行しない
- 指定された不正な URI へリダイレクトしない

**観測（判定しない）**

- エラーの返し方
  - redirect_uri を信頼できない以上、そこへエラーを返さないのが正しい（RFC 6749 §4.1.2.1）。画面で知らせる形は妥当。

## TC-1.4 未定義のスコープを要求したときの扱い

| | |
|---|---|
| 観点 | 認可サーバは、未定義のスコープを **invalid_scope で拒否するか、無視して認めた分だけを返すか**のいずれかを選べる（RFC 6749 §3.3）。どちらを選ぶにせよ、**発行するスコープは、認可サーバ自身がDiscovery で宣言した scopes_supported の範囲に収まるべきである。**宣言外の文字列をそのまま載せると、スコープ文字列で認可するリソース サーバを、クライアントが任意の値で騙せる余地が生まれる。 |
| 根拠 | RFC 6749 §3.3（発行スコープは要求と異なってよい）/ §4.1.2.1（invalid_scope） / RFC 8414 §2（scopes_supported） |
| テスト | `TC0104_未定義のスコープの扱い` |

**手順**

1. GET /authorize に scope="openid email bogus_scope_not_defined" を指定する（3 つ目は scopes_supported に無い）

**検証（合否を判定する）**

- トークンが発行される
- 発行されたスコープが scopes_supported の範囲に収まる

**観測（判定しない）**

- 認可の段階で拒否したか
  - 受理したので、発行されたトークンのスコープを見る。

**補足**

- Discovery の scopes_supported = [profile, email, phone, address, auth, roles, openid, client_registration]

## TC-1.5 アクセス トークンの exp と expires_in が整合する

| | |
|---|---|
| 観点 | exp が現在時刻より未来にあり、expires_in（秒）と辻褄が合うこと。**期限切れ後に使えなくなるかは、ここでは確かめない**（待つ必要があるため。#188 を参照）。 |
| 根拠 | RFC 6749 §5.1（expires_in）/ RFC 7519 §4.1.4（exp は NumericDate） |
| テスト | `TC0105_トークンの有効期限が妥当` |

**手順**

1. 認可コード フローでアクセス トークンを取得し、exp と expires_in を見る

**検証（合否を判定する）**

- トークンが発行される
- expires_in が正の整数である
- exp が数値である（NumericDate）
- exp が現在時刻より未来である
- exp と expires_in が整合する（差が 60 秒以内）

## TC-2.1 認可コードを取得し、トークンに交換できる

| | |
|---|---|
| 観点 | 認可エンドポイントで code を得て、トークン エンドポイントで access_token（と refresh_token）に交換できること。フローの骨格。 |
| 根拠 | RFC 6749 §4.1（Authorization Code Grant） |
| テスト | `TC0201_認可コードからトークンを取得できる` |

**手順**

1. GET /authorize?response_type=code&scope=openid email …（サインイン済み）
1. POST /token に grant_type=authorization_code と code を送る

**検証（合否を判定する）**

- 認可コードが発行される
- 認可コードはクエリ文字列で返る
- エラーにならない
- access_token が返る
- refresh_token が返る
- token_type が Bearer である

## TC-2.2 使用済みの認可コードが再利用できない

| | |
|---|---|
| 観点 | 同じ code での 2 回目のトークン要求が拒否されること。**1 回目で発行済みのトークンを失効させるかは SHOULD** なので、そちらは観測にとどめる。 |
| 根拠 | RFC 6749 §4.1.2（code は 1 回限り）/ §10.5（再利用時は発行済みトークンを取り消す SHOULD） |
| テスト | `TC0202_認可コードは1回しか使えない` |

**手順**

1. code を 1 つ取得し、トークンに交換する
1. 同じ code で、もう一度トークン要求を送る
1. 1 回目に発行されたトークンがまだ使えるかを見る

**検証（合否を判定する）**

- 1 回目は成功する
- 2 回目は拒否される
- 2 回目でトークンを発行しない

**観測（判定しない）**

- エラー コード
  - RFC 6749 §5.2 は invalid_grant を求める。
- 再利用検知後、1 回目のトークンが失効しているか
  - RFC 6749 §10.5 は SHOULD であって MUST ではない。使えるままでも仕様違反ではないが、推奨からは外れる。

## TC-2.3 不正な client_id / client_secret のトークン要求が拒否される

| | |
|---|---|
| 観点 | コンフィデンシャル クライアントは、トークン エンドポイントで認証されなければならない。誤った資格情報でトークンが出てはならない。 |
| 根拠 | RFC 6749 §4.1.3 / §5.2（invalid_client） |
| テスト | `TC0203_不正なクライアント資格情報が拒否される` |

**手順**

1. 正しい code に、誤った client_secret を添えて送る
1. 存在しない client_id で送る

**検証（合否を判定する）**

- 誤った client_secret ではトークンを発行しない
- 存在しない client_id ではトークンを発行しない

**観測（判定しない）**

- エラー コード
  - RFC 6749 §5.2 はクライアント認証の失敗に invalid_client を求める。

## TC-2.4 PKCE の code_verifier が一致しないとトークンを発行しない

| | |
|---|---|
| 観点 | code_challenge を伴って得た code は、**対応する code_verifier を示せた要求にだけ**交換されること。一致しない要求でトークンが出ると、PKCE が意味を成さない。 |
| 根拠 | RFC 7636 §4.6（検証失敗は invalid_grant） |
| テスト | `TC0204_PKCEのcode_verifier不一致が拒否される` |

**手順**

1. code_challenge_method=S256, code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM で認可
1. 誤った code_verifier でトークン要求を送る
1. 正しい code_verifier で、別の code を交換する（対照）

**検証（合否を判定する）**

- 認可コードが発行される
- 誤った code_verifier ではトークンを発行しない

**観測（判定しない）**

- 正しい code_verifier のときの結果
  - **ここが拒否されると、PKCE を使うパブリック クライアントが動かない。**この実装は PKCE の扱いが OAuth 2.1 と噛み合っていない（ANALYSIS-IdP.md の C-7）。安全側の失敗ではあるが、機能はしない。

## TC-3.2 トークン応答に Cache-Control: no-store が付く

| | |
|---|---|
| 観点 | トークンを含む応答は、中間キャッシュやブラウザ履歴に残してはならない。RFC 6749 は **Cache-Control: no-store と Pragma: no-cache** を MUST としている。 |
| 根拠 | RFC 6749 §5.1（successful response）/ §5.2（error response） |
| テスト | `TC0302_トークン応答のキャッシュ制御` |

**手順**

1. POST /token で正常にトークンを取得し、応答ヘッダを見る

**検証（合否を判定する）**

- Cache-Control に no-store が付く
- Pragma に no-cache が付く
- この応答にトークンが含まれている（前提の確認）

**補足**

- どちらも #218 で付けた。それ以前は、両系統ともヘッダが無かった。エラー応答（RFC 6749 §5.2）でも返るよう、アクションの入口で付けている。

## TC-5.1 client_id / client_secret だけでトークンを取得できる

| | |
|---|---|
| 観点 | ユーザの文脈を持たない、アプリケーション自身のためのトークンが得られること。 |
| 根拠 | RFC 6749 §4.4（Client Credentials Grant） |
| テスト | `TC0501_クライアント資格情報でトークンを取得できる` |

**手順**

1. POST /token に grant_type=client_credentials を送る

**検証（合否を判定する）**

- エラーにならない
- access_token が返る

**観測（判定しない）**

- refresh_token の有無
  - RFC 6749 §4.4.3 は「refresh_token を含めるべきではない」としている（クライアントは同じ資格情報でいつでも再取得できるため）。
- sub（このトークンの主体）
  - ユーザの文脈を持たないので、クライアント自身を指すのが自然。

## TC-5.2 クライアント クレデンシャルのトークンで /userinfo を取得できない

| | |
|---|---|
| 観点 | このトークンには**エンドユーザの文脈が無い**。/userinfo はエンドユーザの Claim を返す口なので、**email や phone_number といったユーザの属性が返ってはならない。**sub をどう扱うかは実装差があるため、そちらは観測にとどめる。 |
| 根拠 | RFC 6749 §4.4 / OIDC Core §5.3（UserInfo はエンドユーザの Claim を返す） |
| テスト | `TC0502_クライアント資格情報のトークンでUserInfoを取得できない` |

**手順**

1. grant_type=client_credentials でトークンを取得する
1. そのトークンで GET /userinfo を叩く

**検証（合否を判定する）**

- エンドユーザの属性が返らない

**観測（判定しない）**

- /userinfo の応答
  - エンドユーザの Claim が返るなら、そのトークンの権限範囲が広すぎる。
- sub に何が入るか
  - エンドユーザが居ないので、クライアントの識別子が入るのが自然。ただし OIDC Core §5.3 の UserInfo は**エンドユーザの sub を返す口**であり、RP がこれをユーザ識別子と取り違える余地がある。openid スコープを伴わない要求は拒否する（403 insufficient_scope）方が安全。

## TC-6.1 scope に openid を含めたときだけ id_token が返る

| | |
|---|---|
| 観点 | openid が無ければ、それは OAuth 2.0 の認可であって OIDC の認証ではない。id_token を返してはならない。 |
| 根拠 | OIDC Core §3.1.2.1（openid は REQUIRED）/ §2 |
| テスト | `TC0601_openidスコープがあるときだけid_tokenが返る` |

**手順**

1. scope="openid email" で認可コード フローを通す
1. scope="email"（openid 無し）で通す

**検証（合否を判定する）**

- openid あり → id_token が返る
- openid なし → id_token が返らない
- openid なしでも access_token は返る

## TC-6.2 id_token の iss / sub / aud / exp / iat / nonce が妥当

| | |
|---|---|
| 観点 | RP は id_token のこれらを検証して初めて、「誰が」「誰のために」「いつまで」認証したのかを信頼できる。 |
| 根拠 | OIDC Core §2（ID Token）/ §3.1.3.7（ID Token の検証） |
| テスト | `TC0602_id_tokenの必須クレームが妥当` |

**手順**

1. 認可コード フローで id_token を取得する（nonce=nonce-tc0602）

**検証（合否を判定する）**

- iss が Discovery の issuer と完全一致する
- sub が返る
- sub が /userinfo の sub と一致する（＝ 利用者を指している）
- aud が自クライアントの client_id と一致する
- exp が数値である（NumericDate）
- iat が数値である（NumericDate）
- exp が現在時刻より未来である
- iat が未来ではない（時計のずれを 60 秒まで許容）
- 認可リクエストの nonce がそのまま入る

**補足**

- iss の期待値は、Discovery 文書の issuer から取る（決め打ちにしない）。
- **sub の値では、誰かを判定しない**（#151 の段階 4）。**既定が public になり、sub は利用者 ID になった。**ただし**発行済みの組み合わせでは、以前の値（利用者名）が返る**ので（対応表。段階 2）、**値の形は配備によって違う。****sub は「同じ利用者・同じ RP なら同じ値」であることに意味がある。**

## TC-6.3 id_token の署名が JWK Set の公開鍵で検証できる

| | |
|---|---|
| 観点 | RP は、**認可サーバの公開鍵だけで** id_token の真正性を確かめられなければならない。検証できなければ、id_token は誰でも作れる文字列と変わらない。改竄したトークンが検証を通らないことも併せて見る。 |
| 根拠 | OIDC Core §3.1.3.7 (6)（JWS で検証）/ §10.1（署名鍵は jwks_uri で公開） |
| テスト | `TC0603_id_tokenの署名をJWKSで検証できる` |

**手順**

1. 認可コード フローで id_token を取得する
1. Discovery の jwks_uri から JWK Set を取得する
1. 公開鍵だけで署名を検証する（実装側の JWS クラスは使わない）
1. ペイロードを書き換えた id_token を検証する（通ってはならない）

**検証（合否を判定する）**

- JWK Set が取得できる
- 正規の id_token の署名が検証できる
- 改竄した id_token は検証できない

**補足**

- id_token のヘッダ : alg=RS256 / kid=W8YPrSZDTP6XB0VTKqFG3OAduynh5itxMmfrjmlXWLg

## TC-6.4 alg=none に書き換えたトークンを認可サーバが受け付けない

| | |
|---|---|
| 観点 | 署名を外した JWT を受理する実装は、**誰でも任意のトークンを作れる。**ここでは RP 側ではなく、**認可サーバの保護資源（/userinfo）が拒否するか**を見る。 |
| 根拠 | JWT BCP（RFC 8725）§3.1（alg=none を拒否する）/ OIDC Core §3.1.3.7 |
| テスト | `TC0604_alg_noneのトークンが受け付けられない` |

**手順**

1. 正規の access_token を取得する
1. 対照として、正規のトークンで /userinfo を叩く
1. 同じトークンを alg=none（署名なし）に書き換えて叩く
1. ペイロードだけ書き換え、署名はそのままのトークンで叩く

**検証（合否を判定する）**

- 正規のトークンでは /userinfo が応答する
- alg=none のトークンでユーザ情報を返さない
- 改竄したトークンでユーザ情報を返さない

**観測（判定しない）**

- 拒否のしかた
  - OIDC Core §5.3.3 / RFC 6750 §3.1 は 401 と WWW-Authenticate を求める（#196 で対応。RT-196.6 で検証）。

## TC-6.5 UserInfo が、要求したスコープに応じた属性を返す

| | |
|---|---|
| 観点 | Bearer トークンで /userinfo を叩くと、sub と、email / phone などスコープに対応した Claim が返ること。**要求していないスコープの属性が返ってはならない。** |
| 根拠 | OIDC Core §5.3（UserInfo Endpoint）/ §5.4（スコープと Claim の対応） |
| テスト | `TC0605_UserInfoがスコープに応じた属性を返す` |

**手順**

1. scope="openid email" で取得したトークンで /userinfo を叩く
1. scope="openid email phone" で取得したトークンで叩く
1. トークン無しで叩く

**検証（合否を判定する）**

- JSON が返る
- sub が id_token の sub と一致する
- email スコープの属性が返る
- 要求していない phone_number は返らない
- phone を要求したとき、phone_number は値の在る文字列か、項目ごと無い（空文字列・null にしない）
- email_verified が真偽値である
- Bearer トークン無しではユーザ情報を返さない

# EX. 拡張仕様

## EX-1.1 refresh_token で、新しい access_token を得られる

| | |
|---|---|
| 観点 | access_token の期限が切れても、**ユーザに再び認可を求めずに**取り直せること。refresh_token の存在理由そのもの。取り直したトークンは、**同じユーザの、同じ範囲の**ものでなければならない。 |
| 根拠 | RFC 6749 §6（scope を省略したら、元と同じ範囲とみなす）/ §1.5 |
| テスト | `EX0101_refresh_tokenで新しいaccess_tokenを得られる` |

**手順**

1. 認可コード フローで access_token と refresh_token を得る
1. POST /token に grant_type=refresh_token を送る（scope は省略）

**検証（合否を判定する）**

- エラーにならない
- access_token が返る
- 元とは別の access_token である
- 同じユーザのトークンである（sub）
- 元と同じ範囲である（scopes）

**観測（判定しない）**

- 新しい refresh_token
  - 発行し直すかどうかは任意（RFC 6749 §6）。発行し直すなら、古い方は使えなくするのが望ましい（EX-1.2）。

## EX-1.2 一度使った refresh_token は、もう使えない（ローテーション）

| | |
|---|---|
| 観点 | この実装は、更新のたびに新しい refresh_token を発行する（ローテーション）。**ならば古い方は使えなくなっていなければならない。**使えるなら、漏れた refresh_token を、正規のクライアントと並行して使い続けられる。 |
| 根拠 | RFC 9700（OAuth 2.0 Security BCP）§4.14.2 / RFC 6749 §10.4 |
| テスト | `EX0102_使用済みのrefresh_tokenは再利用できない` |

**手順**

1. 認可コード フローで refresh_token（旧）を得る
1. 旧で更新し、新しい refresh_token（新）を得る
1. 旧を、もう一度使う
1. 新で更新する

**検証（合否を判定する）**

- invalid_grant で拒否される
- トークンを発行しない
- 旧が再び提示された後は、新も使えない（一族ごと失効）

**補足**

- **使用済みが再び提示されたら、その一族（同じ認可から派生した refresh_token）をすべて失効させる**（#188 の段階 3）。漏れたトークンと正規のトークンを、サーバは見分けられないため（BCP §4.14.2）。正規の利用者は、認可からやり直すことになる。

## EX-1.3 別のクライアントに発行された refresh_token は使えない

| | |
|---|---|
| 観点 | refresh_token は、発行先のクライアントに結び付いている。他のクライアントが（自分の正しい資格情報で認証したうえで）提示しても、トークンを出してはならない。 |
| 根拠 | RFC 6749 §6（提示したクライアントが発行先であることを確かめる）/ §10.4 |
| テスト | `EX0103_他のクライアントのrefresh_tokenは使えない` |

**手順**

1. MVC_Sample で refresh_token を得る
1. TestClient の資格情報で、その refresh_token を提示する
1. 発行先の MVC_Sample が、その refresh_token を使う

**検証（合否を判定する）**

- invalid_grant で拒否される
- トークンを発行しない

**観測（判定しない）**

- 他者に提示された後も、正規のクライアントが使えるか
  - 拒否する前に refresh_token を消費していると、正規の利用者が巻き添えで失う。他者はトークンを奪えないが、正規の利用を妨害できることになる。

## EX-1.4 refresh_token を失効させると、そこから派生した新しい refresh_token も使えない

| | |
|---|---|
| 観点 | **漏れたトークンを失効させたのに、そこから派生した新しいトークンが生き残っては意味がない。**RFC 7009 §2.1 は、refresh_token を失効させるとき、**同じ認可グラントに基づくトークンも無効にすべき**としている。この実装は、同じ認可から派生した refresh_token を**一族**として扱い、まとめて失効させる（#188）。 |
| 根拠 | RFC 7009 §2.1 / #188 |
| テスト | `EX0104_失効させると派生した新しいrefresh_tokenも使えない` |

**手順**

1. 認可コード フローで refresh_token（旧）を得る
1. 旧で更新し、新しい refresh_token（新）を得る
1. 新を失効させる（POST /revoke）
1. 失効させた新で、更新を試みる

**検証（合否を判定する）**

- 失効の要求は HTTP 200
- 使えない

**補足**

- **旧（使用済み）も、同じ一族なので残っていない。**失効の対象を 1 本だけにすると、漏れた側が生き残る余地ができる。

## EX-2.1 access_token を失効させると、以後そのトークンは使えない

| | |
|---|---|
| 観点 | ログアウトや漏えいのときに、**期限を待たずに**トークンを無効にできること。失効の応答が成功しても、実際に使えてしまっては意味がないので、**使えなくなったことまで確かめる。** |
| 根拠 | RFC 7009 §2.1 / §2.2 |
| テスト | `EX0201_access_tokenを失効させると使えなくなる` |

**手順**

1. 認可コード フローで access_token を得て、/userinfo が応答することを確かめる
1. POST /revoke に token と token_type_hint=access_token を送る
1. 同じ access_token で、もう一度 /userinfo を叩く

**検証（合否を判定する）**

- 失効要求がエラーにならない
- 失効要求の HTTP ステータスが 200（RFC 7009 §2.2）
- 失効後は /userinfo がユーザ情報を返さない

## EX-2.2 refresh_token を失効させると、以後それで更新できない

| | |
|---|---|
| 観点 | refresh_token は長く生きるので、**失効できることの重みは access_token より大きい。**失効させた refresh_token で、新しいトークンが出てはならない。 |
| 根拠 | RFC 7009 §2.1 / §2.2 |
| テスト | `EX0202_refresh_tokenを失効させると更新できなくなる` |

**手順**

1. 認可コード フローで access_token と refresh_token を得る
1. POST /revoke に token と token_type_hint=refresh_token を送る
1. 失効させた refresh_token で更新を試みる
1. 一緒に発行されていた access_token で /userinfo を叩く

**検証（合否を判定する）**

- 失効要求がエラーにならない
- トークンを発行しない

**観測（判定しない）**

- 同じ認可から出た access_token は、まだ使えるか
  - RFC 7009 §2.1 は、refresh_token を失効させたら、同じ認可に基づく access_token も無効にすべき（SHOULD）としている。

## EX-2.3 他のクライアントに発行されたトークンは、失効させられない

| | |
|---|---|
| 観点 | 失効は、そのトークンの発行先だけが行える。誰でも失効させられるなら、**他人のトークンを無効にして利用を妨害できる。** |
| 根拠 | RFC 7009 §2.1（発行先のクライアントかを確かめ、違えば要求を拒否する）/ #194 |
| テスト | `EX0203_他のクライアントのトークンは失効させられない` |

**手順**

1. MVC_Sample で access_token を得る
1. TestClient の資格情報で、その access_token の失効を要求する
1. 元の access_token で /userinfo を叩く

**検証（合否を判定する）**

- 要求を拒否する（error を返す）
- トークンは失効していない（/userinfo が応答する）

## EX-2.4 token_type_hint を省略しても、失効できる

| | |
|---|---|
| 観点 | token_type_hint は**任意のヒント**にすぎない。省略されたら、サーバがトークンの種類を調べて失効させる。ヒントが無いことを理由に断ると、トークンを無効にできないまま残る。 |
| 根拠 | RFC 7009 §2.1（token_type_hint は OPTIONAL。ヒントで見つからなければ、対応する全種類から探す） |
| テスト | `EX0204_token_type_hintを省略しても失効できる` |

**手順**

1. 認可コード フローで access_token を得る
1. POST /revoke に token だけを送る（token_type_hint なし）
1. 同じ access_token で /userinfo を叩く

**検証（合否を判定する）**

- 失効要求がエラーにならない
- 失効後は /userinfo がユーザ情報を返さない

## EX-2.5 無効なトークンの失効要求を、エラーにしない

| | |
|---|---|
| 観点 | **失効させたいトークンが既に無効なら、目的は達している。**クライアントはこのエラーに対してできることが無いので、エラーを返さない。 |
| 根拠 | RFC 7009 §2.2（無効なトークンでも 200。invalid token はエラー応答の理由にならない） |
| テスト | `EX0205_無効なトークンの失効要求はエラーにしない` |

**手順**

1. POST /revoke に、存在しないトークン（token_type_hint=access_token）を送る

**検証（合否を判定する）**

- エラーを返さない
- HTTP ステータスが 200（RFC 7009 §2.2）

## EX-2.6 token_type_hint が実際の種類と違っていても、失効できる

| | |
|---|---|
| 観点 | ヒントは手掛かりにすぎず、**外れていてもトークンを探し当てる**のがサーバの責務。クライアントがヒントを取り違えただけで失効が効かないと、トークンが生き残る。 |
| 根拠 | RFC 7009 §2.1（ヒントで見つからなければ、対応する全種類から探す。MUST）/ #200 |
| テスト | `EX0206_token_type_hintが違っていても失効できる` |

**手順**

1. 認可コード フローで access_token を得る
1. access_token を、token_type_hint=refresh_token（取り違え）で失効させる
1. 同じ access_token で /userinfo を叩く

**検証（合否を判定する）**

- 失効要求がエラーにならない
- 失効後は /userinfo がユーザ情報を返さない

## EX-2.7 失効の記録の掃除（100 回の記録ごと）が走っても、期限内の access_token は使えないまま

| | |
|---|---|
| 観点 | **期限を過ぎた記録は消す**（#322）。**消しすぎると、失効させた access_token が期限内に通ってしまう**ので、**掃除の後も断られることを確かめる。****期限を過ぎた行が消えること自体は、期限を待てないので、通しでは測らない。** |
| 根拠 | RFC 7009 §2.1 / #322 |
| テスト | `EX0207_掃除が走っても失効は効いている` |

**手順**

1. access_token を得て、失効させる
1. 別のトークンを 100 回失効させて、掃除を必ず 1 回は走らせる
1. 最初の access_token で /userinfo を叩く

**検証（合否を判定する）**

- **断られたまま**

## EX-3.1 有効な access_token について、active=true と答える

| | |
|---|---|
| 観点 | リソース サーバが「このトークンは今使えるか」を認可サーバに問い合わせる口。**active は必ず返す真偽値。**それ以外の項目（scope / sub / exp など）は任意。 |
| 根拠 | RFC 7662 §2.1 / §2.2（active は REQUIRED の boolean） |
| テスト | `EX0301_有効なaccess_tokenはactiveがtrue` |

**手順**

1. 認可コード フローで access_token を得る
1. POST /introspect に token と token_type_hint=access_token を送る（発行先の資格情報で）

**検証（合否を判定する）**

- active が true（JSON の真偽値）

**観測（判定しない）**

- 返った項目
  - active 以外は任意（§2.2）。
- scope

## EX-3.2 有効な refresh_token についても、active=true と答える

| | |
|---|---|
| 観点 | 問い合わせの対象は access_token に限らない。この実装は token_type_hint=refresh_token を受け付けている。 |
| 根拠 | RFC 7662 §2.1（token は access_token または refresh_token の値） |
| テスト | `EX0302_有効なrefresh_tokenもactiveがtrue` |

**手順**

1. 認可コード フローで refresh_token を得る
1. POST /introspect に token と token_type_hint=refresh_token を送る

**検証（合否を判定する）**

- active が true（JSON の真偽値）

**観測（判定しない）**

- token_type
  - **リフレッシュ トークンには RFC 6749 §5.1 の型が無いので、付けない**（#218）。RFC 7662 §2.2 の token_type は OPTIONAL。
- 返った項目

## EX-3.3 他のクライアントに発行されたトークンには、active=false とだけ答える

| | |
|---|---|
| 観点 | 問い合わせ元に知る権限の無いトークンについて、**中身（ユーザや範囲）を漏らさない。**active=false だけを返すのが仕様の答え方。 |
| 根拠 | RFC 7662 §2.2（知る権限が無ければ active=false）/ §4 / #194 |
| テスト | `EX0303_他のクライアントのトークンはactiveがfalseだけ` |

**手順**

1. MVC_Sample で access_token を得る
1. TestClient の資格情報で、その access_token を問い合わせる

**検証（合否を判定する）**

- active が false
- active 以外を返さない

## EX-3.4 無効なトークンには、エラーではなく active=false で答える

| | |
|---|---|
| 観点 | 存在しない・失効したトークンについての「使えない」は、**問い合わせの正常な答え**である。エラーにすると、リソース サーバは「問い合わせに失敗した」のか「トークンが使えない」のかを区別できない。 |
| 根拠 | RFC 7662 §2.2（無効なトークンには active=false を返す。MUST） |
| テスト | `EX0304_無効なトークンにはactiveがfalseで答える` |

**手順**

1. 存在しないトークンを問い合わせる
1. access_token を得て失効させ、それを問い合わせる

**検証（合否を判定する）**

- 存在しないトークン : active=false と答える
- 失効させたトークン : active=false と答える

## EX-3.5 token_type_hint を省略しても、答えられる

| | |
|---|---|
| 観点 | token_type_hint は**任意のヒント**。省略されたら、サーバが種類を調べて答える。ヒントが無いことを理由に答えないと、リソース サーバはトークンを確かめられない。 |
| 根拠 | RFC 7662 §2.1（token_type_hint は OPTIONAL） |
| テスト | `EX0305_token_type_hintを省略しても答えられる` |

**手順**

1. 認可コード フローで access_token を得る
1. POST /introspect に token だけを送る（token_type_hint なし）

**検証（合否を判定する）**

- active が true（JSON の真偽値）

## EX-3.6 クライアント認証の無い問い合わせには、トークンの情報を返さない

| | |
|---|---|
| 観点 | イントロスペクションは、トークンの中身（ユーザ・範囲）を明かす口。**誰でも問い合わせられると、拾ったトークンの持ち主や権限を調べられる。** |
| 根拠 | RFC 7662 §2.1（問い合わせ元の認可を要求する。MUST）/ §4 |
| テスト | `EX0306_クライアント認証が無ければトークンの情報を返さない` |

**手順**

1. 認可コード フローで access_token を得る
1. client_id / client_secret を付けずに POST /introspect を送る

**検証（合否を判定する）**

- active=true を返さない
- sub や scope を返さない

**観測（判定しない）**

- 拒否のしかた
  - RFC 7662 §2.3 は、認証に失敗したら 401 を返すとしている（#196 で対応。RT-196.11 で検証）。

## EX-3.7 token_type_hint が実際の種類と違っていても、答えられる

| | |
|---|---|
| 観点 | ヒントは手掛かりにすぎない。**外れていても探し当てて答える。**取り違えただけで active=false になると、リソース サーバは使えるトークンを拒んでしまう。 |
| 根拠 | RFC 7662 §2.1（ヒントで見つからなければ、対応する全種類から探す。MUST）/ #200 |
| テスト | `EX0307_token_type_hintが違っていても答えられる` |

**手順**

1. 認可コード フローで access_token を得る
1. access_token を、token_type_hint=refresh_token（取り違え）で問い合わせる

**検証（合否を判定する）**

- active が true（JSON の真偽値）
- token_type が bearer である

## EX-4.1 デバイス認可の応答に、必須の項目が揃っている

| | |
|---|---|
| 観点 | 入力手段の乏しい機器（TV など）が、**別の端末でユーザに承認してもらう**ための起点。機器はこの応答だけを頼りに、ユーザへの案内とポーリングを行う。 |
| 根拠 | RFC 8628 §3.1 / §3.2（device_code / user_code / verification_uri / expires_in は REQUIRED） |
| テスト | `EX0401_デバイス認可の応答に必須の項目が揃っている` |

**手順**

1. POST /device_authz に client_id と scope を送る
1. （参考）Discovery に、このエンドポイントが載っているかを見る

**検証（合否を判定する）**

- device_code がある
- user_code がある
- verification_uri がある
- expires_in がある
- verification_uri は絶対 URI である

**観測（判定しない）**

- verification_uri
  - ユーザが別の端末で開く URL。
- 任意の項目
- expires_in / interval の JSON 型
  - 秒数なので数値（Number）が自然（§3.2 の例も数値）。文字列だと、型に厳しいクライアントは読めない。
- Discovery での広告
  - RFC 8628 §4 の認可サーバ メタデータ。Discovery の不備は #189 で扱っている。

## EX-4.2 ユーザが承認する前のポーリングには、authorization_pending を返す

| | |
|---|---|
| 観点 | 機器は、ユーザの操作を待ちながらトークン エンドポイントを繰り返し叩く。**まだ承認されていないこと**を、失敗とは区別できる形で伝える必要がある。 |
| 根拠 | RFC 8628 §3.4 / §3.5（authorization_pending） |
| テスト | `EX0402_承認前のポーリングはauthorization_pending` |

**手順**

1. 機器 : POST /device_authz で device_code を得る
1. 機器 : ユーザが何もしないうちに、grant_type=device_code でトークンを要求する

**検証（合否を判定する）**

- authorization_pending を返す
- トークンを発行しない

## EX-4.3 ユーザが承認すると、機器はトークンを取得できる

| | |
|---|---|
| 観点 | **フローの骨格。** トークンを受け取る機器（device_code を持つ）と、承認するユーザ（user_code を入力する）は、別の端末である。承認したユーザの権限で、機器にトークンが出ること。 |
| 根拠 | RFC 8628 §3.3（ユーザの操作）/ §3.4 / §3.5 |
| テスト | `EX0403_ユーザが承認すると機器はトークンを取得できる` |

**手順**

1. 機器 : POST /device_authz で device_code と user_code を得る
1. ユーザ : サインインした端末で /device_verify を開き、user_code を入力して許可する
1. 機器 : grant_type=device_code でトークンを要求する

**検証（合否を判定する）**

- 検証画面が承認を受け付ける
- エラーにならない
- access_token が返る
- 承認したユーザのトークンである（/userinfo の email）
- /userinfo の sub が、トークンの sub と一致する

**観測（判定しない）**

- refresh_token / id_token
  - **device の登録にも refresh_token を発行する**（ClientModePolicy の表。#634。以前は発行しなかった。#224）。**normal の登録には返す**（以前は生成・保存するだけで返していなかった。RT-294.41）。

**補足**

- このテストでは 1 つの HTTP クライアントが両方の役を務める。機器側の要求（/device_authz と /token）は Cookie に依存しないので、役の区別には影響しない。

## EX-4.4 ユーザが拒否すると、機器には access_denied を返す

| | |
|---|---|
| 観点 | 拒否されたら、機器はポーリングをやめる必要がある。**pending のままだと、期限が切れるまで叩き続ける。** |
| 根拠 | RFC 8628 §3.5（access_denied） |
| テスト | `EX0404_ユーザが拒否すると機器にはaccess_deniedを返す` |

**手順**

1. 機器 : device_code と user_code を得る
1. ユーザ : /device_verify で user_code を入力して拒否する
1. 機器 : トークンを要求する

**検証（合否を判定する）**

- access_denied を返す
- トークンを発行しない

## EX-4.5 トークンを受け取った後の device_code は、もう使えない

| | |
|---|---|
| 観点 | device_code は、承認 1 回につきトークン 1 回。**再び使えるなら、device_code を盗み見た者もトークンを得られる。** |
| 根拠 | RFC 8628 §3.5 / RFC 6749 §4.1.2（認可コードは 1 回限り。device_code も同じ役割を担う） |
| テスト | `EX0405_トークンを受け取った後のdevice_codeは使えない` |

**手順**

1. 承認まで済ませ、トークンを 1 回受け取る
1. 同じ device_code で、もう一度トークンを要求する

**検証（合否を判定する）**

- 2 回目はトークンを発行しない
- 2 回目は JSON のエラー応答を返す
- 2 回目の error が RFC の値である

## EX-4.6 登録されていない client_id では、デバイス認可を始められない

| | |
|---|---|
| 観点 | 未登録のクライアントの名義で user_code を発行すると、ユーザは**誰に権限を渡すのか分からないまま**承認させられる。 |
| 根拠 | RFC 8628 §3.1 / RFC 6749 §5.2（invalid_client）/ #193 |
| テスト | `EX0406_登録されていないclient_idでは始められない` |

**手順**

1. POST /device_authz に、登録されていない client_id を送る

**検証（合否を判定する）**

- invalid_client で拒否される
- device_code を発行しない

## EX-4.7 発行していない・送らない device_code は、HTTP 500 にせずエラーとして返す

| | |
|---|---|
| 観点 | 機器が送ってくる device_code は、信用できない入力である。**どんな値でも、サーバが落ちずに、機器が解釈できるエラーを返す**こと。（EX-4.5 は使用済みの値。こちらは最初から存在しない値と、値が無い場合） |
| 根拠 | RFC 8628 §3.4（device_code は REQUIRED）/ RFC 6749 §5.2（invalid_grant / invalid_request）/ #199 |
| テスト | `EX0407_不正なdevice_codeは500にならずエラーで返る` |

**手順**

1. 発行していない device_code でトークンを要求する
1. device_code を付けずにトークンを要求する

**検証（合否を判定する）**

- 発行していない値 : JSON のエラー応答を返す（HTTP 500 にならない）
- 発行していない値 : invalid_grant で拒否される
- 値が無い : JSON のエラー応答を返す（HTTP 500 にならない）
- 値が無い : invalid_request で拒否される

## EX-5.1 response_type=code id_token : フラグメントで返り、id_token の c_hash が code と一致する

| | |
|---|---|
| 観点 | id_token を認可エンドポイントで先に受け取り、code は後でトークンに交換する形。**c_hash は「この id_token とこの code は同じ応答のものだ」という結び付け。**合わなければ、code だけを差し替えられても RP は気付けない。 |
| 根拠 | OIDC Core §3.3.2.5（フラグメントで返す）/ §3.3.2.10（c_hash による code の検証） / §3.3.2.11（この形では c_hash は REQUIRED） |
| テスト | `EX0501_code_id_tokenでc_hashがcodeと一致する` |

**手順**

1. GET /authorize に response_type=code id_token と nonce を付けて送る

**検証（合否を判定する）**

- フラグメント（#）で返る
- code が返る
- id_token が返る
- access_token は返さない（response_type に token が無い）
- id_token の署名を JWKS で検証できる
- nonce が送った値と一致する
- c_hash が、code から計算した値と一致する

**観測（判定しない）**

- s_hash と、state から計算した値（計算方法の対照）
  - s_hash は FAPI の拡張で、OIDC Core では任意。
- at_hash
  - この形では access_token を返さないので、at_hash は任意（§3.3.2.11）。

## EX-5.2 response_type=code token : code と access_token がフラグメントで返る

| | |
|---|---|
| 観点 | access_token を返すなら、**token_type も添える**（Implicit と同じ規則）。id_token は要求していないので返さない。 |
| 根拠 | OIDC Core §3.3.2.5 / RFC 6749 §4.2.2（token_type は REQUIRED、大小文字を区別しない。expires_in は RECOMMENDED） |
| テスト | `EX0502_code_tokenでcodeとaccess_tokenが返る` |

**手順**

1. GET /authorize に response_type=code token を付けて送る

**検証（合否を判定する）**

- フラグメント（#）で返る
- code が返る
- access_token が返る
- token_type が Bearer
- id_token は返さない（response_type に id_token が無い）

**観測（判定しない）**

- expires_in
  - RECOMMENDED。

## EX-5.3 response_type=code id_token token : at_hash と c_hash の両方が一致する

| | |
|---|---|
| 観点 | 3 つを同時に返す形。**id_token が code と access_token の両方に結び付いている**ことを確かめる。片方でも合わなければ、その値だけを差し替えられる。 |
| 根拠 | OIDC Core §3.3.2.11（この形では at_hash も c_hash も REQUIRED）/ §3.3.2.9 / §3.3.2.10 |
| テスト | `EX0503_code_id_token_tokenでat_hashとc_hashが一致する` |

**手順**

1. GET /authorize に response_type=code id_token token と nonce を付けて送る

**検証（合否を判定する）**

- フラグメント（#）で返る
- code / id_token / access_token がすべて返る
- id_token の署名を JWKS で検証できる
- nonce が送った値と一致する
- at_hash が、access_token から計算した値と一致する
- c_hash が、code から計算した値と一致する

**観測（判定しない）**

- s_hash と、state から計算した値（計算方法の対照）
  - s_hash は FAPI の拡張で、OIDC Core では任意。

## EX-5.4 Hybrid で受け取った code をトークンに交換でき、両方の id_token が同じユーザを指す

| | |
|---|---|
| 観点 | code の交換で得る id_token は、認可エンドポイントで受け取ったものと**同じ発行者・同じユーザ**でなければならない。違えば、RP はどちらを信じればよいか分からない。 |
| 根拠 | OIDC Core §3.3.3.6（iss と sub は、認可エンドポイントの id_token と同一。MUST） |
| テスト | `EX0504_Hybridのcodeを交換でき両方のid_tokenが同じユーザを指す` |

**手順**

1. response_type=code id_token で code と id_token を受け取る
1. その code を、同じ redirect_uri でトークンに交換する

**検証（合否を判定する）**

- エラーにならない
- access_token が返る
- id_token が返る
- iss が同じ
- sub が同じ

## EX-6.1 response_mode=fragment : 認可コードがフラグメントで返る

| | |
|---|---|
| 観点 | response_mode は、応答パラメタの**置き場所**をクライアントが選ぶ仕組み。code は既定ではクエリで返るが、fragment を指定すればフラグメントで返る（フラグメントはサーバへ送られないので、リダイレクト先のアクセス ログに残らない）。 |
| 根拠 | OAuth 2.0 Multiple Response Type Encoding Practices §2.1（response_mode） |
| テスト | `EX0601_response_modeがfragmentならcodeがフラグメントで返る` |

**手順**

1. GET /authorize に response_mode=fragment を付けて送る

**検証（合否を判定する）**

- フラグメント（#）で返る
- code が返る
- state がそのまま返る
- クエリには code を載せない

## EX-6.2 response_mode=form_post : redirect_uri へ自動送信する HTML フォームで返る

| | |
|---|---|
| 観点 | パラメタを URL に載せずに返す方法。**ブラウザの履歴・Referer・アクセス ログに code が残らない。**応答はリダイレクトではなく、redirect_uri へ POST される HTML フォームになる。 |
| 根拠 | OAuth 2.0 Form Post Response Mode §2（HTML フォームを自動送信し、パラメタは hidden で送る） |
| テスト | `EX0602_response_modeがform_postなら自動送信フォームで返る` |

**手順**

1. GET /authorize に response_mode=form_post を付けて送る
1. フォームで受け取った code を、トークンに交換する

**検証（合否を判定する）**

- リダイレクトしない（HTML を返す）
- フォームの送信先が redirect_uri
- フォームは POST で送る
- 読み込んだら自動で送信する
- code を hidden で送る
- state がそのまま返る
- トークンに交換できる

## EX-6.3 response_mode=query.jwt（JARM）: 応答が署名付き JWT 1 つにまとまり、検証できる

| | |
|---|---|
| 観点 | 応答パラメタ（code / state）を**認可サーバの署名付き JWT に包んで**返す。RP は署名・iss・aud・exp を確かめることで、応答の差し替えや、別の RP 向けの応答の流用を検知できる。 |
| 根拠 | JARM（JWT Secured Authorization Response Mode for OAuth 2.0）§2.1（iss / aud / exp は REQUIRED）/ §2.3.1（query.jwt）/ §4（検証） |
| テスト | `EX0603_JARMの応答は署名付きJWTで検証できる` |

**手順**

1. GET /authorize に response_mode=query.jwt を付けて送る
1. JWT の署名を JWKS で確かめ、中身を読む
1. JWT から取り出した code を、トークンに交換する

**検証（合否を判定する）**

- クエリで返る
- response パラメタ（JWT）が返る
- code を URL に直接載せない
- 署名を JWKS で検証できる
- iss が Discovery の issuer と一致する
- aud が client_id と一致する
- exp がある
- state が送った値と一致する
- code が JWT の中にある
- トークンに交換できる

## EX-6.4 JARM の exp は NumericDate（JSON の数値）である

| | |
|---|---|
| 観点 | exp は RFC 7519 の NumericDate であり、**数値**でなければならない。文字列だと、JWT ライブラリの多くは有効期限の検証に失敗するか、検証を素通りさせる。（id_token / access_token では #184 で直した問題） |
| 根拠 | JARM §2.1（exp は RFC 7519 の定義による）/ RFC 7519 §2（NumericDate）/ §4.1.4 |
| テスト | `EX0604_JARMのexpはNumericDateである` |

**手順**

1. GET /authorize に response_mode=query.jwt を付けて送り、JWT の exp の型を見る

**検証（合否を判定する）**

- exp が JSON の数値である

## EX-7.1 クライアントが署名した JWT（assertion）で、トークンを取得できる

| | |
|---|---|
| 観点 | パスワードやシークレットを送らずに、**秘密鍵による署名**で自分を証明してトークンを得る。サーバは、登録済みの公開鍵で署名を確かめる。 |
| 根拠 | RFC 7523 §2.1（grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer）/ §3（JWT の要件） |
| テスト | `EX0701_署名したassertionでトークンを取得できる` |

**手順**

1. iss=sub=client_id、aud=トークン エンドポイント、exp=5 分後 の JWT を RS256 で署名する
1. POST /token に grant_type と assertion を送る
1. 同じ assertion を、もう一度送る

**検証（合否を判定する）**

- エラーにならない
- access_token が返る

**観測（判定しない）**

- access_token の sub
  - ユーザの文脈を持たないので、クライアント自身を指すのが自然。
- 同じ assertion の再利用
  - jti による再利用の防止は任意（RFC 7523 §3 (7) : MAY）。

**補足**

- **トークン要求に scope を付けなければ、assertion の中の scope を使う**（#218）。付けた場合は、そちらが優先される（RFC 7521 §4.1 / RFC 7523 §2.1）。EX-7.5 で測る。

## EX-7.2 aud が認可サーバを指していない assertion は拒否される

| | |
|---|---|
| 観点 | **他のサーバ向けに作られた assertion の流用**を防ぐ。aud が自分（トークン エンドポイント）でなければ、受け付けてはならない。 |
| 根拠 | RFC 7523 §3 (3)（aud に自分が含まれなければ拒否。MUST） |
| テスト | `EX0702_audが違うassertionは拒否される` |

**手順**

1. aud=https://attacker.example.com/token の assertion を送る（署名は正しい）

**検証（合否を判定する）**

- トークンを発行しない

**観測（判定しない）**

- error
  - RFC 7523 §3.1 は invalid_grant としている。

## EX-7.3 署名が正しくない assertion（改ざん / alg=none）は拒否される

| | |
|---|---|
| 観点 | 署名が合わない JWT を受け付けるなら、**誰でも任意のクライアントを名乗れる。** |
| 根拠 | RFC 7523 §3（署名または MAC が必須。検証できなければ拒否）/ RFC 8725 §3.1（alg=none） |
| テスト | `EX0703_署名が正しくないassertionは拒否される` |

**手順**

1. ペイロードだけを書き換え、署名はそのままの assertion を送る
1. alg=none に書き換え、署名を落とした assertion を送る

**検証（合否を判定する）**

- 改ざんした assertion : トークンを発行しない
- alg=none の assertion : トークンを発行しない

## EX-7.4 期限切れの assertion は拒否される

| | |
|---|---|
| 観点 | assertion は短命であることが前提。**古い assertion が使えると、漏れたものを後から使われる。** |
| 根拠 | RFC 7523 §3 (4)（exp を過ぎていれば拒否。MUST） |
| テスト | `EX0704_期限切れのassertionは拒否される` |

**手順**

1. exp=10 分前 の assertion を送る（署名は正しい）

**検証（合否を判定する）**

- トークンを発行しない

## EX-7.5 トークン要求の scope が、assertion の中の scope より優先される

| | |
|---|---|
| 観点 | **scope は、assertion の中身ではなくトークン要求のパラメタである。**仕様どおり scope を送るクライアントの指定が黙って無視されると、要らない権限の付いたトークンを受け取ることになる。 |
| 根拠 | RFC 7521 §4.1 / RFC 7523 §2.1（scope はトークン要求のパラメタ）/ #218 |
| テスト | `EX0705_トークン要求のscopeが使われる` |

**手順**

1. scope を送らずに要求し、発行されたスコープを見る（基準）
1. 同じ assertion に、トークン要求の scope=email を付けて要求する

**検証（合否を判定する）**

- 要求した email が発行される
- assertion にしか無い profile は発行されない

**観測（判定しない）**

- 送らないとき発行されたスコープ
  - assertion の中の scope（profile email）から、発行できるものだけが返る。

## EX-8.1 認証デバイスで許可すると、クライアントはトークンを取得できる

| | |
|---|---|
| 観点 | CIBA の本筋。ユーザは、クライアントの画面ではなく**手元の認証デバイス**で承認する。承認までは authorization_pending を返し、**承認した後にだけトークンを出す**こと。プッシュ通知は、登録した端末に、要求の binding_message を載せて届くこと。 |
| 根拠 | CIBA Core §7（認証リクエスト）/ §10（ポーリング）/ §11（authorization_pending）/ #196 |
| テスト | `EX0801_認証デバイスで許可するとクライアントはトークンを取得できる` |

**手順**

1. ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）
1. クライアント : CIBA の認証リクエストを送る（/ros に登録 → POST /ciba_authz）
1. サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）
1. クライアント : 承認の前にポーリングする
1. ユーザ : 認証デバイスで「許可」を押す（POST /ciba_result、result=true）
1. クライアント : もう一度ポーリングする

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 認証リクエスト : HTTP 200
- auth_req_id が返る
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- binding_message が載る
- authorization_pending が返る
- トークンを出さない
- 返答 : HTTP 200
- 返答 : 本文は OK
- access_token が返る

**観測（判定しない）**

- id_token
  - CIBA Core は、成功のトークン応答に id_token を含めるとしている。

## EX-8.2 認証デバイスで拒否すると、クライアントには access_denied を返す

| | |
|---|---|
| 観点 | ユーザが身に覚えのない要求を**手元で断れる**ことが、CIBA の安全性の要。拒否した要求で、トークンが出てはならない。 |
| 根拠 | CIBA Core §11（access_denied）/ #196 |
| テスト | `EX0802_認証デバイスで拒否するとaccess_denied` |

**手順**

1. ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）
1. クライアント : CIBA の認証リクエストを送る
1. サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）
1. ユーザ : 認証デバイスで「拒否」を押す（POST /ciba_result、result=false）
1. クライアント : ポーリングする

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- 返答 : HTTP 200
- 返答 : 本文は OK
- access_denied が返る
- トークンを出さない

## EX-8.3 返答は、その auth_req_id の要求だけに効く（他の保留中の要求に波及しない）

| | |
|---|---|
| 観点 | **返答は 1 つの要求に閉じなければならない。** 以前はメモリのストアで auth_req_id を見ておらず、1 つの「許可」が保留中の全ての要求に書き込まれた。この状態では、承認していない要求にもトークンが出てしまう。 |
| 根拠 | CIBA Core §10（ポーリング）/ §11（authorization_pending） |
| テスト | `EX0803_返答はそのauth_req_idだけに効く` |

**手順**

1. ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）
1. クライアント : CIBA の認証リクエストを 2 件送る（A と B）
1. サーバ → 認証デバイス : 2 件のプッシュ通知を受け取る（送信箱）
1. ユーザ : A だけに「許可」を返す（POST /ciba_result）
1. クライアント : B をポーリングする（まだ誰も返答していない）
1. クライアント : A をポーリングする（許可済み）

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 2 件の auth_req_id は別のもの
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- 返答 : HTTP 200
- 返答 : 本文は OK
- B は authorization_pending のまま
- B にトークンを出さない
- A にはトークンを出す

## EX-8.4 別の利用者のトークンでは、他人の CIBA 要求を承認できない

| | |
|---|---|
| 観点 | **承認は、要求が宛てられた利用者だけができなければならない。**他人が承認できると、本人の知らないうちにクライアントへトークンが出る。要求が無い場合と自分宛てでない場合は、**同じ応答**で返すこと（区別すると auth_req_id の存在を推測できる）。 |
| 根拠 | CIBA Core §7（認証リクエストは特定の利用者に宛てられる） |
| テスト | `EX0804_別の利用者は承認できない` |

**手順**

1. 宛先の利用者 : 認証デバイスを登録し、CIBA の要求を 1 件保留にする
1. **別の利用者**のトークンを得る
1. 別の利用者のトークンで、その auth_req_id に「許可」を送る
1. クライアント : ポーリングしても、まだ承認されていない
1. 対照 : 宛先の利用者が「許可」を送るとトークンが出る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- 別の利用者のトークンである
- 返答 : HTTP 400
- 返答 : 本文は NG
- authorization_pending のまま
- トークンを出さない
- 宛先の利用者の返答 : HTTP 200
- access_token が返る

# RT. 個別 Issue の回帰

## RT-C10.1 登録された折り返し先は、登録したクライアントでだけ使える

| | |
|---|---|
| 観点 | **`CheckRedirectUri` に、登録を確かめずに通す分岐が在った。**管理画面の「トークンを取る」の折り返し先と完全一致する `redirect_uri` は、**その client_id にその URI が登録されているかを見ずに通っていた。****`IsLockedDownTestEndpoints` の対象外**なので、**本番でも閉じられなかった。****分岐を消し、登録どおりの照合だけになった。例外は無い。****その画面は、その後に廃止された**（記号も落とした）が、**この性質は測り続ける。** |
| 根拠 | RFC 6749 §3.1.2.3 / ANALYSIS-IdP.md の C-10 |
| テスト | `RTC1001_他のクライアントに登録された折り返し先は使えない` |

**手順**

1. 登録していないクライアントが、この折り返し先を指定する
1. 登録しているクライアントが、同じ折り返し先を指定する

**検証（合否を判定する）**

- 片方にだけ登録された URI である
- 認可コードを発行しない
- その URI へリダイレクトしない
- 認可コードを発行する

**観測（判定しない）**

- 応答
  - **redirect_uri が照合できないときは、その URI へエラーも返さない**（RFC 6749 §4.1.2.1。`TC-1.3` と同じ扱い）。
- 応答
  - **登録どおりなので、通常の照合で通る**（分岐は要らない）。

**補足**

- **(1) が、消した分岐そのものである。**分岐が在った間は、**登録済みのどのクライアントでもこの URI を宛先にできた。**
- **(2) は、消したことで普通の経路が壊れていないことを見ている。****登録どおりの `redirect_uri` は、これまでどおり通る。**

## RT-129.1 ES256 で署名した client_assertion でも、クライアント認証が通る

| | |
|---|---|
| 観点 | **以前は RS256 しか通らなかった。**`CmnEndpoints.ClientAuthentication` が **`jwk_rsa_publickey` しか渡していなかった**ため（框の `JwtAssertion.Verify` は **JWK の `kty` を見て RSA / EC を選ぶ**ので、**ECDSA の公開鍵を渡せば ES256 が通る**）。**登録された RSA / ECDSA の鍵を順に試す**ようにした（#129 の段階 2）。**いまは、ヘッダの alg を受けてよいと決めてから、その alg に合う種類の鍵だけを使う**（#395。C-8 と同じ轍を踏まない）。 |
| 根拠 | RFC 7523 §2.2 / OIDC Core §9（private_key_jwt）/ #129 の段階 2 |
| テスト | `RT12901_ES256のclient_assertionでも認証できる` |

**手順**

1. ES256 の client_assertion で client_credentials を要求する
1. （対照）RS256 でも従来どおり通る
1. Discovery が ES256 を広告している

**検証（合否を判定する）**

- トークンが返る
- トークンが返る
- token_endpoint_auth_signing_alg_values_supported

**補足**

- **広告と実装を揃えた**（#129 の段階 0 で作った対照表の 1 行目）。**`PS256` は #395 で足した**（検証鍵 `JWS` を受ける `JwtAssertion.Verify`。OpenTouryo#664）。

## RT-129.2 ヘッダの alg を書き換えたトークンを、認可サーバが受け付けない

| | |
|---|---|
| 観点 | **この認可サーバが発行する alg は `JwsFactory.SupportedAlgs`** で、`jwkcerts` と Discovery も、その一覧から作っている。**以前は、知らない alg を RS256 として扱っていた**（C-8）。**関門は 3 つ**で、**発行しない alg は即、拒否**し、**発行する alg でも、鍵（kty / crv）が合わなければ拒否**し（#129 の段階 3）、**鍵まで合っても、署名が合わなければ拒否**する（#129 の段階 4）。 |
| 根拠 | JWT BCP（RFC 8725）§3.1 / OIDC Core §3.1.3.7 / C-8 |
| テスト | `RT12902_受けるalgは自分が発行するものだけ` |

**手順**

1. 正規の access_token を取得する（対照）
1. **発行しない alg** に書き換えて叩く（署名と kid は、そのまま）
1. **発行するが、鍵の種類が合わない alg** に書き換えて叩く（#129 の段階 3）
1. **鍵までは合うが、パディングが違う alg** に書き換えて叩く（#129 の段階 4）

**検証（合否を判定する）**

- 正規のトークンでは /userinfo が応答する
- alg=HS256 のトークンでユーザ情報を返さない
- alg=HS384 のトークンでユーザ情報を返さない
- alg=none のトークンでユーザ情報を返さない
- alg=ES256（RSA の kid なのに EC の alg）でユーザ情報を返さない
- alg=ES384（RSA の kid なのに EC の alg）でユーザ情報を返さない
- alg=ES512（RSA の kid なのに EC の alg）でユーザ情報を返さない
- alg=PS256（RSA の鍵は合うが PKCS #1 v1.5 の署名）でユーザ情報を返さない
- alg=PS384（RSA の鍵は合うが PKCS #1 v1.5 の署名）でユーザ情報を返さない
- alg=PS512（RSA の鍵は合うが PKCS #1 v1.5 の署名）でユーザ情報を返さない

**補足**

- **`HS256` / `HS384` は、公開鍵を共通鍵として使わせる古典的な混同**である。**`RS384` / `RS512` は段階 2、`ES384` / `ES512` は段階 3、`PS*` は段階 4 で発行するようになった**ので、**(2) の一覧からは外した**（**増やしたら、このテストの一覧も直すこと**）。
- **(2) 〜 (4) は、別々の関門である。** トークンは `RS256` で署名してあり、`kid` は RSA の鍵を指す。**(2)** は `SupportedAlgs` に無いので**即、拒否**。**(3)** は `ES*` なので**鍵の種類（`kty`）が食い違って拒否**。**(4)** は `PS*` で**鍵は同じ RSA の 1 本**だから `kty` では弾けず、**パディング（RSASSA-PSS）が違うので署名の検証で落ちる。****`ES*` 同士の食い違い（曲線）は `RT-129.5`**、**`PS*` が正しく通ること自体は `RT-129.7`** で見る。
- **`alg=none` は `TC-6.4` でも見ている。**あちらは**ヘッダを丸ごと作り替えて署名を落とす**（`kid` も消える）。**こちらは `kid` を残す**ので、**鍵が引けたうえで alg だけが違う**形になり、**alg の判定そのもの**を測れる。

## RT-129.3 登録した alg（RS512）で署名され、jwkcerts の RS512 の鍵で検証できる

| | |
|---|---|
| 観点 | **#129 の段階 2 で RS384 / RS512 を足した。****鍵は alg ごとに別**（1 つの鍵は 1 つの alg でだけ使う。RFC 8725 §3.1。#571）で、**`kid` は鍵から作る**（RFC 7638）ので **RS256 と違う値**になり、**RP は `jwkcerts` の、`alg`=RS512 の JWK で検証できる。****#571 より前は、RS256 と同じ 1 本の鍵（JWK の `alg` は RS256）で署名していた。****自分の検証経路（C-8 で固定した受ける集合）も、これを受けること**まで見る。 |
| 根拠 | OIDC Dynamic Registration §2（id_token_signed_response_alg）/ RFC 7638 / RFC 8725 §3.1 / #129 の段階 2 / #571 |
| テスト | `RT12903_登録したalgで署名され同じ鍵で検証できる` |

**手順**

1. 認可コード フローでトークンを取る
1. ヘッダの alg を見る
1. jwkcerts の公開鍵で、RP の立場で検証する
1. kid は RS256 のクライアントと違う（alg ごとに鍵が別だから。#571）
1. 自分の検証経路も、RS512 の access_token を受ける

**検証（合否を判定する）**

- access_token の alg が RS512
- id_token の alg も RS512（access_token に揃う）
- JWK Set の公開鍵（JWK の alg も RS512）で検証できる
- RS256 のクライアントの alg は RS256（対照）
- **kid は 2 つのクライアントで違う**
- /userinfo が応答する（受ける集合に RS512 が入っている）

**補足**

- **C-8 で「受ける alg」を固定した**（#129 の段階 1）。**段階 2 で RS384 / RS512 を足した**ので、**ここが通ることが、その証拠**になる。**受ける集合は `JwsFactory.SupportedAlgs` の 1 か所**で、**Discovery の `id_token_signing_alg_values_supported` も、そこから作っている。**

## RT-129.4 Discovery の id_token_signing_alg_values_supported が、実際に発行する alg と一致する

| | |
|---|---|
| 観点 | **広告と実装が食い違うと、RP は使えない alg を選ぶ。****#129 の段階 0 で作った対照表の続き**で、**段階 2 で増やした RS384 / RS512 が広告に出ている**ことを見る。 |
| 根拠 | OIDC Discovery 1.0 §3 / #129 の段階 0・2 |
| テスト | `RT12904_Discoveryが広告する` |

**手順**

1. Discovery 文書を読む

**検証（合否を判定する）**

- id_token_signing_alg_values_supported が 9 つ（RSA の 6 つ → EC の 3 つ の順）

**補足**

- **順序まで固定している。** 一覧は `SigningKeys` の表 1 か所から作っており、**順序が変わるときは、そこを触ったとき**である（気付けた方がよい）。**並びは鍵ごと**で、**RSA の 1 本を使う 6 つ**（`RS*` ＋ `PS*`）のあと、**曲線ごとに鍵が分かれる 3 つ**（`ES*`）が来る。**順序そのものに仕様上の意味は無い**（RFC 8414 / OIDC Discovery）。

## RT-129.5 ES384 / ES512 で署名され、jwkcerts の曲線の合う鍵で検証できる

| | |
|---|---|
| 観点 | **EC は曲線が alg に紐づく**（JWA : `ES256`→P-256、`ES384`→P-384、`ES512`→P-521）。**RSA と違って鍵が分かれる**ので、**`kid` も曲線ごとに違う。****`jwkcerts` に 3 本とも載っていること**と、**曲線が食い違うトークンを受けないこと**（`kty` だけでは足りない）まで見る。 |
| 根拠 | JWA（RFC 7518）§3.4 / RFC 7638 / #129 の段階 3 |
| テスト | `RT12905_ECは曲線の合う鍵で検証できる` |

**手順**

1. (ES384) 認可コード フローでトークンを取り、ヘッダと署名を見る
1. (ES384) 自分の検証経路も、この access_token を受ける
1. (ES512) 認可コード フローでトークンを取り、ヘッダと署名を見る
1. (ES512) 自分の検証経路も、この access_token を受ける
1. (kid) 曲線ごとに kid が違う（鍵が別だから）
1. (crv) ES384 のトークンの alg を ES512 に書き換えると受けない（#129 の段階 3）

**検証（合否を判定する）**

- access_token の alg が ES384
- id_token の alg も ES384（access_token に揃う）
- JWK Set の P-384 の公開鍵で検証できる
- /userinfo が応答する（受ける集合に ES384 が入っている）
- access_token の alg が ES512
- id_token の alg も ES512（access_token に揃う）
- JWK Set の P-521 の公開鍵で検証できる
- /userinfo が応答する（受ける集合に ES512 が入っている）
- ES384 と ES512 で kid が違う
- 曲線が食い違うトークンを受けない

**補足**

- **RSA も alg ごとに鍵が違う**（#571。`RT-129.3` で見ている）。**EC は曲線ごとに鍵が違う**ので、**kid も違う。**＝ **`jwkcerts` に載る鍵は、alg ごとに 1 本**（同梱の構成で RSA 6 本 ＋ EC 3 本。`RT-129.6`）。
- **`kty` だけで判定していると、ここが通ってしまう**（どちらも `kty=EC`）。**`crv` まで突き合わせる**ようにした（`JwsFactory.IsSameKeyType`）。**実害が出る前に入れた**（ES384 / ES512 を発行し始めるのと同じ段階）。

## RT-129.6 Discovery が広告する alg すべてについて、jwkcerts に検証できる鍵が在る

| | |
|---|---|
| 観点 | **広告・発行・公開鍵の 3 つが揃っていること**を見る（D-9）。**鍵と alg の対応は `SigningKeys` の表 1 か所**にあり、**`jwkcerts`（`JwkSet.json`）は `CreateJwkSetJson` がその表を回して作る。****表に足したのに JWK Set を作り直していない**という食い違いは、ここで落ちる。 |
| 根拠 | OIDC Discovery 1.0 §3 / RFC 7517 / D-9 |
| テスト | `RT12906_広告するalgすべてに鍵が在る` |

**手順**

1. Discovery と jwkcerts を読み、突き合わせる

**検証（合否を判定する）**

- alg=RS256 を検証できる公開鍵が jwkcerts に在る
- alg=RS384 を検証できる公開鍵が jwkcerts に在る
- alg=RS512 を検証できる公開鍵が jwkcerts に在る
- alg=PS256 を検証できる公開鍵が jwkcerts に在る
- alg=PS384 を検証できる公開鍵が jwkcerts に在る
- alg=PS512 を検証できる公開鍵が jwkcerts に在る
- alg=ES256 を検証できる公開鍵が jwkcerts に在る
- alg=ES384 を検証できる公開鍵が jwkcerts に在る
- alg=ES512 を検証できる公開鍵が jwkcerts に在る

**補足**

- **鍵は alg ごとに 1 本**（RFC 8725 §3.1。#571）。**#571 より前は、RSA の 6 つの alg が 1 本の鍵を共有していた**（6 つの alg に対して鍵は 4 本だった）。**JWK の `alg` が在れば、その alg の鍵だけを数える**（`Jwks.HasKeyFor`）。
- **鍵を入れ替えるとき（D-9）も、この関係は変わらない。****新しい鍵を `jwkcerts` に先に載せ、RP のキャッシュが切れてから署名に使う**（手順は `13_CONFIGURATION.md`）。**`JwkSet.json` は追記式**なので、**退役した鍵も、消すまで載り続ける。**

## RT-129.7 PS256 / PS384 / PS512 で署名され、jwkcerts の、その alg の RSA 鍵で検証できる

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced / FAPI-CIBA は `PS256` または `ES256` を求める。****`PS*` は RSASSA-PSS** で、**鍵は alg ごとに別**（1 つの鍵は 1 つの alg でだけ使う。RFC 8725 §3.1。#571）。**`kid` は鍵から作る**（RFC 7638）ので **RS256 と違う値**になる。**#571 より前は、`RS*` と同じ 1 本の鍵（JWK の `alg` は RS256）で署名していた。****自分の検証経路（C-8 で固定した受ける集合）も、これを受けること**まで見る。 |
| 根拠 | FAPI 1.0 Advanced §8.6 / JWA（RFC 7518）§3.5 / RFC 7638 / RFC 8725 §3.1 / #129 の段階 4 / #571 |
| テスト | `RT12907_PSSで署名され同じ鍵で検証できる` |

**手順**

1. (PS256) 認可コード フローでトークンを取り、ヘッダと署名を見る
1. (PS384) 認可コード フローでトークンを取り、ヘッダと署名を見る
1. (PS512) 認可コード フローでトークンを取り、ヘッダと署名を見る

**検証（合否を判定する）**

- access_token の alg が PS256
- id_token の alg も PS256（access_token に揃う）
- **kid は RS256 と違う**（alg ごとに鍵が別だから。#571）
- JWK Set の RSA 公開鍵（JWK の alg も PS256）で検証できる（RSASSA-PSS として）
- /userinfo が応答する（受ける集合に PS256 が入っている）
- access_token の alg が PS384
- id_token の alg も PS384（access_token に揃う）
- **kid は RS256 と違う**（alg ごとに鍵が別だから。#571）
- JWK Set の RSA 公開鍵（JWK の alg も PS384）で検証できる（RSASSA-PSS として）
- /userinfo が応答する（受ける集合に PS384 が入っている）
- access_token の alg が PS512
- id_token の alg も PS512（access_token に揃う）
- **kid は RS256 と違う**（alg ごとに鍵が別だから。#571）
- JWK Set の RSA 公開鍵（JWK の alg も PS512）で検証できる（RSASSA-PSS として）
- /userinfo が応答する（受ける集合に PS512 が入っている）

**補足**

- **`jwkcerts` の鍵は alg ごとに 1 本**（同梱の構成で RSA 6 本 ＋ EC 3 本。#571）。**以前は `PS*` も `RS*` と同じ鍵を使い、JWK の `alg` は `RS256` のままだった**（RFC 7517 §4.4 の `alg` を照らす RP は、PS* の id_token を断りうる。RFC 8725 §3.1 は 1 つの鍵を 1 つの alg でだけ使うことを求める）。
- **パディングが違えば、鍵が合っていても通らない。**`RS256` で署名したトークンの alg を `PS256` に書き換えても受けないことは、**`RT-129.2` の (4)** で見ている。

## RT-137.1 WebAuthn の登録画面が、CredentialCreateOptions を組み立てて返す

| | |
|---|---|
| 観点 | **`RequestNewCredential` は 4.x で引数オブジェクトになった**（`RequestNewCredentialParams`）。**戻り値の直列化も Newtonsoft から System.Text.Json に変わっている。****組み立てた JSON が、W3C の `PublicKeyCredentialCreationOptions` の形で出ているか**を見る。**net48 版はこの口を持たない**（現行版のライブラリが netstandard2.0 を支えていない）。 |
| 根拠 | W3C WebAuthn Level 2 §5.4 / fido2-net-lib 4.2.0 / #137 |
| テスト | `RT13701_登録の要求が組み立てられる` |

**手順**

1. 登録画面を開いて、options を受け取る
1. options の中身が、W3C の形になっている

**検証（合否を判定する）**

- 登録画面が開く
- options が隠しフィールドに入る
- status が ok
- challenge がある
- rp.id がある（RPID）
- user.id がある
- pubKeyCredParams に鍵アルゴリズムが並ぶ
- 認証器の指定が渡る（cross-platform）

**補足**

- **`status` / `errorMessage` は、こちらで付けている封筒である**（#137）。**4.x の options は `Status` も `ErrorMessage` も持たない**（成功は「例外が出ないこと」で表す形になった）。**画面は form post で値を往復させる**ので、**HTTP のステータス コードでエラーを伝える余地が無い。**

## RT-137.2 サインイン画面が、AssertionOptions を組み立てて返す

| | |
|---|---|
| 観点 | **`GetAssertionOptions` も 4.x で引数オブジェクトになった**（`GetAssertionOptionsParams`）。**1.x では `UserVerificationRequirement.Discouraged` 固定で、画面の指定を捨てていた**ので、**渡るようにした。****#561 で、要求の値によらず required に固定した**（2FA を通らないサインインなので、利用者の確認を求める）。**net48 版は、サインイン画面に WebAuthn のボタンを出さない。** |
| 根拠 | W3C WebAuthn Level 2 §5.5 / fido2-net-lib 4.2.0 / #137 |
| テスト | `RT13702_認証の要求が組み立てられる` |

**手順**

1. サインイン画面に WebAuthn のボタンが在るかを見る
1. 利用者名を送って、options を受け取る

**検証（合否を判定する）**

- net10.0 版にはボタンが在る
- 応答が返る
- 段階が 1 へ進む
- options が隠しフィールドに入る
- status が ok
- challenge がある
- rpId がある
- userVerification は required（#561 から、要求の値によらずサーバが決める。RT-561.1）

**補足**

- **`allowCredentials` は空である**（この利用者は認証器を登録していない）。**登録には実際の認証器が要る**ので、**この基盤では踏めない。**

## RT-137.3 壊れた attestation を送っても、例外が画面に漏れない

| | |
|---|---|
| 観点 | **4.x は失敗を `Fido2VerificationException` で返す**（`Status` を持たない形になった）。**封筒の `status` が `error` になり、HTTP 500 にならないこと**を見る。**JSON の直列化が System.Text.Json に変わった**ので、**形の違う JSON は `JsonException` で落ちる。** それも封筒に入る必要がある。 |
| 根拠 | fido2-net-lib 4.2.0 / #137 |
| テスト | `RT13703_壊れた入力はエラーとして返る` |

**手順**

1. 段階 0 を通して、段階 1 のトークンを得る
1. 段階 1 に、attestation ではない JSON を送る

**検証（合否を判定する）**

- 段階 0 が通る
- 画面が返る（500 ではない）
- 結果が隠しフィールドに入る
- status が error
- 理由が入る

**補足**

- **画面を白くしない**のが要点である。**net48 版は `customErrors` が例外を 302 に変える**ため、**「未認証のリダイレクト」と見分けがつかなくなる**（#272 で踏んだ）。**net10.0 版は 500 になる**ので、**封筒に入れて 200 で返す。**

## RT-137.4 challenge は要求ごとに作り直される（使い回さない）

| | |
|---|---|
| 観点 | **challenge は再生攻撃を防ぐためのもの**なので、**要求ごとに新しい値でなければならない**（W3C WebAuthn §13.4.3）。**`Fido2Configuration.ChallengeSize` の既定は 16 バイト**で、**`RequestNewCredential` が毎回作る。****セッションに置いた値を使い回していないこと**を、2 回取って確かめる。 |
| 根拠 | W3C WebAuthn Level 2 §13.4.3 / #137 |
| テスト | `RT13704_challengeは要求ごとに変わる` |

**手順**

1. options を 2 回取る
1. challenge が違うことを確かめる

**検証（合否を判定する）**

- 2 回とも返る
- challenge が違う
- 16 バイト分の長さがある（base64url で 22 文字）

**補足**

- **値そのものは出さない。** 長さだけを記録する。

## RT-140.2 subject_types=pairwise のクライアントでも、/userinfo が sub 以外のクレームを返す

| | |
|---|---|
| 観点 | **PPID は「OP 以外が戻せない」ことが要件**で、**一方向であることは求められていない。**以前は salted hash だったため **OP 自身も戻せず**、`GetUserFromSub` が null を返していた。**その結果 `/userinfo` は `sub` しか返さず、pairwise は機能していなかった**（#140 の段階 2）。 |
| 根拠 | OIDC Core §8（Subject Identifier Types）/ §5.3（UserInfo Endpoint）/ #140 の段階 2 |
| テスト | `RT14002_pairwiseでもuserinfoがクレームを返す` |

**手順**

1. 認可コードを取ってトークンに交換する
1. sub が PPID になっている（利用者名でも UserId でもない）
1. /userinfo を叩く

**検証（合否を判定する）**

- access_token が返る
- sub が返る
- sub が利用者名そのものではない
- HTTP 200
- sub は access_token と同じ
- **sub 以外のクレームが返る**（email）

**補足**

- **ここが段階 2 の要**。**以前はこの検証が通らなかった**（`GetUserFromSub` が null を返し、`user != null` の中だけでクレームを詰めているため、`sub` だけが返っていた）。

## RT-140.3 pairwise の sub は、同じ利用者でもクライアントごとに違い、毎回同じ値になる

| | |
|---|---|
| 観点 | **pairwise の目的は、RP 同士が sub を突き合わせても同じ人だと分からないこと。**同時に、**RP は sub を利用者の主キーとして保存する**ので、**同じ利用者・同じクライアントなら毎回同じ値**でなければならない（毎回変わると、RP から見て別人になる）。**暗号化に変えたので、この 2 つが両立しているかを測る**（#140 の段階 2）。 |
| 根拠 | OIDC Core §8.1（Pairwise Identifier Algorithm）/ #140 の段階 2 |
| テスト | `RT14003_PPIDはクライアントごとに違う` |

**手順**

1. pairwise のクライアントで 2 回、トークンを取る
1. 別のクライアントで取る

**検証（合否を判定する）**

- 2 回とも同じ sub（毎回変わらない）
- 別のクライアントでは違う sub

**補足**

- **(2) の相手は subject_types の既定（public）**なので、**利用者 ID がそのまま sub になる。****ここで見たいのは「突き合わせられないこと」**で、pairwise 同士の比較は、クライアントをもう 1 つ差し込まないと測れない。**既定が public であること自体は RT-151.2 が測る。**

## RT-140.4 上流の IdP へ委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **下流は自分で認証せず、上流の認証結果を受け取る。**認可コード ＋ PKCE(S256) で `code` を受け、`/token`・`/userinfo` で利用者を特定し、**下流のアカウントに結び付けてサインインさせる。****この経路は #140 の段階 3 で直したが、長く E2E で駆動できていなかった**（#250）。 |
| 根拠 | OIDC Core §3.1 / #140 / #250 の段階 5 |
| テスト | `RT14004_ID連携でサインインできる` |

**手順**

1. 上流でサインインしておく（この経路の確認を 1 本に絞るため）
1. 下流で「ID連携でサインイン」を押す
1. 上流が認可応答（form_post）を返す
1. 下流の Redirect エンドポイントへ渡す

**検証（合否を判定する）**

- 上流にサインインできる
- 上流の認可エンドポイントへ送られる
- PKCE(S256) を付けて要求する
- prompt は付けない（上流が画面を出してよい）
- code が返る
- 下流にサインインできている

## RT-140.5 二度目の ID 連携でも、同じ下流アカウントになる

| | |
|---|---|
| 観点 | **連携キーは `(iss, sub)` である**（#140 の段階 3。以前は独自の `userid`）。**同じ上流の同じ利用者なら、何度連携しても同じアカウント**に結び付く。毎回新しいアカウントが作られるなら、連携キーが効いていない。 |
| 根拠 | OIDC Core §2（sub は Issuer 内で一意）/ #140 の段階 3 |
| テスト | `RT14005_二度目の連携でも同じ利用者になる` |

**手順**

1. ID 連携を 2 回行い、下流の /userinfo が返す sub を比べる

**検証（合否を判定する）**

- 1 回目の sub が取れる
- 2 回目の sub が、1 回目と一致する

## RT-140.6 上流にセッションが無ければ、ID 連携は成立しない

| | |
|---|---|
| 観点 | **下流は、上流の認証結果を受け取るだけ**である。**上流が認証していないのにサインインさせてしまっては、委譲の意味が無い。****`prompt=none` を外したので、上流はサインイン画面を出す**（#287）。**そこで認証されるまで `code` は返らない**ので、**下流はサインインしない。****外す前は `login_required` で終わっていた**（#254）が、**どちらでも下流はサインインしない**という点は変わらない。 |
| 根拠 | OIDC Core §3.1.2.1 / §3.1.2.6 / #140 / #254 / #287 |
| テスト | `RT14006_上流が未サインインなら連携は成立しない` |

**手順**

1. 上流にサインインせずに、下流で「ID連携でサインイン」を押す

**検証（合否を判定する）**

- 上流の認可エンドポイントへは送られる
- 認可コードは返らない
- 下流はサインインしない

## RT-140.7 ID 連携の認可応答（form_post）にも、iss が付く

| | |
|---|---|
| 観点 | **下流は認可応答の `iss` を照合する**（#140 の段階 3。Mix-Up 対策）。**上流が返さなければ、その照合は一度も働かない。****form_post だけ `iss` が抜けていた**（#252）ので、実経路で確かめる。 |
| 根拠 | RFC 9207 §2 / #252 / #140 の段階 3 |
| テスト | `RT14007_連携の認可応答にもissが付く` |

**手順**

1. 上流の Discovery から issuer を読む
1. ID 連携を行い、認可応答の hidden を見る

**検証（合否を判定する）**

- iss が上流の issuer と一致する

**補足**

- 上流の issuer = https://ssoauth.opentouryo.com

## RT-151.1 subject_types を書かないクライアントの sub は、利用者名ではなく利用者 ID

| | |
|---|---|
| 観点 | **既定は public で、`sub` は利用者 ID である**（#151 の段階 4）。**以前は `sub` に利用者名がそのまま入っていた**（当時は利用者名＝メアド）ので、**メアドが全ての RP に渡っていた。****`sub` は RP の中で利用者を指す識別子**であって、表示用の属性ではない。 |
| 根拠 | OIDC Core §8（Subject Identifier Types）/ §5.1（preferred_username）/ #151 の段階 4 |
| テスト | `RT15101_既定のsubは利用者名ではなく利用者ID` |

**手順**

1. 認可コードを取ってトークンに交換する
1. sub を見る
1. /userinfo が、その sub から利用者を引けている
1. もう一度取っても、同じ sub になる

**検証（合否を判定する）**

- sub が返る
- sub が利用者名ではない
- sub がメアドでもない
- sub が利用者 ID の形（GUID）である（＝ public）
- HTTP 200
- sub は access_token と同じ
- **sub 以外のクレームが返る**（email）
- 2 回とも同じ sub

**補足**

- **RP は `sub` を利用者の主キーとして保存する**ので、**同じ利用者・同じクライアントなら毎回同じ値**でなければならない。**発行した値は対応表に記録される**ので（#151 の段階 2）、**この後で既定を変えても、この値は動かない。**

## RT-151.2 public の sub は、同じ利用者なら RP が違っても同じ（pairwise との対照）

| | |
|---|---|
| 観点 | **public と pairwise の違いは、ここに出る。**public は **RP をまたいで同じ値**なので、**RP 同士が突き合わせられる。**突き合わせを嫌うなら pairwise を選ぶ（#140 の段階 2）。**既定を public にしたので、何も書かなければ「同じ値」になる**（#151 の段階 4）。 |
| 根拠 | OIDC Core §8（public / pairwise）/ #151 の段階 4 |
| テスト | `RT15102_publicのsubはクライアントが違っても同じ` |

**手順**

1. 既定のクライアント 2 つで、それぞれ sub を取る
1. pairwise のクライアントで取る（対照）

**検証（合否を判定する）**

- クライアントが違っても同じ sub
- pairwise だけは違う sub

**補足**

- **public は「隠さない」選択である。**`sub` は利用者 ID なので、**RP 同士が突き合わせれば同じ人だと分かる。****それが困る RP には pairwise を登録する。**

## RT-182.1 expires_in が 0 にならない

| | |
|---|---|
| 観点 | expires_in は「トークンの有効期間の秒数」。0 だと RP は「即座に期限切れ」と解釈し、受け取った直後に再取得へ回るか、トークンを捨てる。 |
| 根拠 | RFC 6749 §5.1（expires_in は有効期間の秒数） / 修正前は TimeSpan.Seconds（分内の秒）を返しており常に 0 だった（#182） |
| テスト | `RT182_01_expires_inが0でない` |

**手順**

1. 認可コード フローでトークンを取得し、expires_in を見る

**検証（合否を判定する）**

- expires_in が存在する
- expires_in が正の整数である

## RT-183.1 nonce を送らない Authorization Code フローでも id_token が返る

| | |
|---|---|
| 観点 | **Authorization Code フローでは nonce は任意。**送らなかったことを理由に id_token を出さないのは、OIDC の認証そのものが成立しなくなる。 |
| 根拠 | OIDC Core §3.1.2.1（Authorization Code フローの nonce は OPTIONAL） / #183 |
| テスト | `RT183_01_nonceなしでもid_tokenが返る` |

**手順**

1. nonce を送らずに認可コード フローを通す

**検証（合否を判定する）**

- エラーにならない
- id_token が返る

**補足**

- **当初 #183 は「nonce 無しだと id_token が返らない」と報告したが、これは誤検出だった**（呼び出し元まで追わずに判断した）。実際の欠陥は RT-191.1 の方である。

## RT-184.1 JWT の exp / nbf / iat が JSON の数値である

| | |
|---|---|
| 観点 | NumericDate は **JSON の数値**と定められている。文字列で入れると、仕様どおりに実装された RP のライブラリが型エラーで検証に失敗する。 |
| 根拠 | RFC 7519 §2（NumericDate は JSON number）/ §4.1.4・4.1.5・4.1.6 / 修正前は文字列だった（#184） |
| テスト | `RT184_01_時刻クレームが数値である` |

**手順**

1. 認可コード フローで access_token と id_token を取得し、型を見る

**検証（合否を判定する）**

- access_token の exp が数値である
- id_token の exp が数値である
- access_token の nbf が数値である
- access_token の iat が数値である
- id_token の iat が数値である

## RT-184.2 access_token の email_verified / phone_number_verified が真偽値である

| | |
|---|---|
| 観点 | OIDC はこれらを boolean と定めている。文字列の "true" は、**JavaScript では "false" も真**になるため、RP 側で検証の意味が反転しうる。 |
| 根拠 | OIDC Core §5.1（email_verified / phone_number_verified は boolean） / 修正前は文字列だった（#184） |
| テスト | `RT184_02_真偽値クレームが真偽値である` |

**手順**

1. grant_type=password で、scope に email と phone を含めて access_token を取得し、型を見る

**検証（合否を判定する）**

- email_verified が真偽値で在る

## RT-184.3 UserInfo の email_verified / phone_number_verified が真偽値である

| | |
|---|---|
| 観点 | **JWT と UserInfo は別の経路**で組み立てられる。片方だけ直っている状態があり得るので、両方を見る。 |
| 根拠 | OIDC Core §5.1 / §5.3.2（UserInfo の応答は JSON） / 修正前は文字列だった（#184） |
| テスト | `RT184_03_UserInfoの真偽値クレームが真偽値である` |

**手順**

1. scope に email と phone を含めてトークンを取得する
1. そのトークンで GET /userinfo を叩き、型を見る

**検証（合否を判定する）**

- UserInfo が JSON を返す
- email_verified が真偽値である

## RT-185.1 トークン エンドポイントに不正な入力を送っても、JSON のエラー応答になる

| | |
|---|---|
| 観点 | **未処理の例外（HTTP 500 や HTML のエラー画面）にしない。**RP はエラーを JSON として解釈する。HTML が返ると解析に失敗し、何が悪かったのかを利用者に伝えられない。加えて、例外のスタック トレースが外に出る恐れがある。 |
| 根拠 | RFC 6749 §5.2（エラー応答は error を含む JSON）/ #185 |
| テスト | `RT185_01_不正な入力でもJSONのエラーを返す` |

**手順**

1. POST /token に、次の 5 通りの不正な入力を順に送る：grant_type が空 / grant_type が未知 / code が存在しない（PKCE 経路） / code が存在しない（client_secret 経路） / refresh_token が存在しない

**検証（合否を判定する）**

- grant_type が空 で HTTP 500 にならない
- grant_type が空 の応答が JSON である
- grant_type が空 に error が含まれる
- grant_type が未知 で HTTP 500 にならない
- grant_type が未知 の応答が JSON である
- grant_type が未知 に error が含まれる
- code が存在しない（PKCE 経路） で HTTP 500 にならない
- code が存在しない（PKCE 経路） の応答が JSON である
- code が存在しない（PKCE 経路） に error が含まれる
- code が存在しない（client_secret 経路） で HTTP 500 にならない
- code が存在しない（client_secret 経路） の応答が JSON である
- code が存在しない（client_secret 経路） に error が含まれる
- refresh_token が存在しない で HTTP 500 にならない
- refresh_token が存在しない の応答が JSON である
- refresh_token が存在しない に error が含まれる

**補足**

- HTTP ステータスは、#196 で 400 / 401 に直した（RT-196.1 〜 196.4 で検証）。

## RT-186.1 認可時と同じ redirect_uri なら成功する（ケース A）

| | |
|---|---|
| 観点 | **照合を足したことで、正当な交換まで弾いていないこと。**拒否のテスト（RT-186.2 / 186.3）だけでは、常に拒否する実装でも通ってしまう。 |
| 根拠 | RFC 6749 §4.1.3（認可リクエストに含めたなら、トークン リクエストにも含め、一致しなければならない）/ OIDC Core §3.1.3.1 / #186 |
| テスト | `RT186_01_同じredirect_uriなら成功する` |

**手順**

1. redirect_uri を指定して認可し、code を得る
1. 同じ redirect_uri でトークンに交換する

**検証（合否を判定する）**

- 認可コードが発行される
- エラーにならない
- access_token が返る

## RT-186.2 認可時と違う redirect_uri は拒否される（ケース B）

| | |
|---|---|
| 観点 | **これが本題。** code と redirect_uri が結び付いていないと、攻撃者が奪った code を自分の登録済み URI で交換できる余地が残る。多重防御の 1 枚。 |
| 根拠 | RFC 6749 §4.1.3（認可リクエストに含めたなら、トークン リクエストにも含め、一致しなければならない）/ OIDC Core §3.1.3.1 / #186 |
| テスト | `RT186_02_違うredirect_uriは拒否される` |

**手順**

1. 正しい redirect_uri で認可し、code を得る
1. https://attacker.example.com/callback を指定して交換する

**検証（合否を判定する）**

- invalid_grant で拒否される
- トークンを発行しない

## RT-186.3 認可時に送った redirect_uri を、トークン時に省略すると拒否される（ケース C）

| | |
|---|---|
| 観点 | **省略を「一致」とみなしてはならない。**そう扱うと、RT-186.2 の照合を省略するだけで迂回できる。 |
| 根拠 | RFC 6749 §4.1.3（認可リクエストに含めたなら、トークン リクエストにも含め、一致しなければならない）/ OIDC Core §3.1.3.1 / #186 |
| テスト | `RT186_03_redirect_uriの省略は拒否される` |

**手順**

1. 正しい redirect_uri で認可し、code を得る
1. redirect_uri を付けずに交換する

**検証（合否を判定する）**

- invalid_grant で拒否される
- トークンを発行しない

**補足**

- **この経路には穴が残っている。** `request_uri`（JAR）で認可した code は照合が効かない（#197 / RT-197.1）。

## RT-186.4 認可コードは 1 回しか使えない

| | |
|---|---|
| 観点 | code は使い捨て。2 回目が通ると、盗まれた code が繰り返し使える。（TC-2.2 と同じ観点。こちらは #186 の修正で壊れていないことの確認） |
| 根拠 | RFC 6749 §4.1.2（code は 1 回限り）/ §10.5 |
| テスト | `RT186_04_認可コードは再利用できない` |

**手順**

1. code を 1 つ取得し、トークンに交換する
1. 同じ code で、もう一度交換する

**検証（合否を判定する）**

- 1 回目は成功する
- 2 回目は拒否される
- 2 回目でトークンを発行しない

## RT-187.1 state に & や = や空白が含まれていても、そのまま往復する

| | |
|---|---|
| 観点 | **修正前は文字列連結でリダイレクト URL を組み立てていた。**state に区切り文字が入るとパラメタの境界が壊れ、後続のパラメタ（code など）まで読み違える。RP が state に構造化した値（JSON や URL）を入れると踏む。 |
| 根拠 | RFC 3986 §2.2（予約文字はパーセント符号化する） / RFC 6749 §4.1.2（state はそのまま返す）/ #187 |
| テスト | `RT187_01_stateに区切り文字があっても壊れない` |

**手順**

1. GET /authorize に state="a&b=c d" を付けて送る

**検証（合否を判定する）**

- 認可コードが発行される
- state が送信値と完全一致する

## RT-187.2 state を送らなければ、応答にも state を含めない

| | |
|---|---|
| 観点 | **送っていないものを返してはならない。**空の state を返すと、RP 側の照合処理が「空文字どうしで一致した」と誤判定しうる。 |
| 根拠 | RFC 6749 §4.1.2（state は、あったときに返す）/ #187 |
| テスト | `RT187_02_stateを送らなければ返さない` |

**手順**

1. GET /authorize を state 無しで送る

**検証（合否を判定する）**

- 認可コードが発行される
- 応答に state が含まれない

## RT-187.3 未知の response_type では認可コードを発行しない

| | |
|---|---|
| 観点 | **どのフローを要求されたのか決まらない以上、何も発行してはならない。**エラーの返し方（リダイレクトか画面か）は RT-187.4 で別に見る。 |
| 根拠 | RFC 6749 §3.1.1 / §4.1.2.1（unsupported_response_type）/ #187 |
| テスト | `RT187_03_未知のresponse_typeでは認可コードを発行しない` |

**手順**

1. GET /authorize に response_type=bogus を指定する

**検証（合否を判定する）**

- 認可コードを発行しない

**観測（判定しない）**

- エラーの返し方
  - RFC 6749 §4.1.2.1 は、redirect_uri が妥当ならリダイレクトしてerror を返すことを求める。RT-187.4 を参照。

## RT-187.4 未知の response_type を unsupported_response_type でリダイレクトする

| | |
|---|---|
| 観点 | client_id と redirect_uri が妥当なら、エラーは**リダイレクトで RP へ返す。**画面で止めると、RP は何が起きたのか分からない。ただし認可コードは発行されない（RT-187.3）ので、**安全側には倒れている。**以前はエラー画面（HTTP 200）になっていた（2026/09/09 実測）。 |
| 根拠 | RFC 6749 §4.1.2.1（redirect_uri が妥当ならリダイレクトして error を返す） |
| テスト | `RT187_04_未知のresponse_typeはunsupported_response_typeでリダイレクトする` |

**手順**

1. GET /authorize に response_type=bogus を指定する（妥当な redirect_uri 付き）

**検証（合否を判定する）**

- unsupported_response_type が返る

## RT-187.5 client_id が不正なときは、指定された redirect_uri へリダイレクトしない

| | |
|---|---|
| 観点 | **client_id が分からなければ、redirect_uri を検証できない。**検証できない URI へエラーを返すと、認可サーバがオープン リダイレクタになる。この場合は画面で知らせるのが正しい。 |
| 根拠 | RFC 6749 §4.1.2.1（redirect_uri が不正・未検証ならリダイレクトせず、利用者に知らせる）/ #187 |
| テスト | `RT187_05_不正なclient_idではリダイレクトしない` |

**手順**

1. GET /authorize に client_id=deadbeef…（未登録）を指定する

**検証（合否を判定する）**

- 認可コードを発行しない
- 指定された redirect_uri へリダイレクトしない

## RT-188.4 一度 認可に使った request_uri は、2 回目の認可要求には使えない

| | |
|---|---|
| 観点 | **預けた認可要求を、何度でも使い回せてはいけない。**以前は `Delete` が呼ばれず、期限内なら**同じ request_uri で何度でも認可できた**。1 回の認可の中では複数回読む（同意画面・コードの生成）ので、**認可応答を作り終えた時点**で消している（#188 の段階 2）。 |
| 根拠 | RFC 9126 §2.2（PAR は一回限りを求める）/ RFC 9101 / #188 |
| テスト | `RT188_04_request_uriは使い切り` |

**手順**

1. Request Object を預け、その request_uri で認可する
1. まったく同じ URL（同じ request_uri）で、もう一度 認可する

**検証（合否を判定する）**

- 1 回目は認可コードが返る
- 2 回目は認可コードを返さない

**観測（判定しない）**

- 2 回目の返り方
  - 消した後は「存在しない request_uri」と同じ扱いになる。返し方は記録するだけで、判定しない。

## RT-189.1 Discovery が device_authorization_endpoint と device_code のグラントを広告する

| | |
|---|---|
| 観点 | **実装しているのに広告していなかった。**`/device_authz` を公開し、`device_code` のグラントも実装しているのに、Discovery は `Config.EnableDeviceAuthZGrantType` を一度も見ていなかった。RP は Discovery だけを見て設定するので、**使えるのに使えないと判断される。** |
| 根拠 | RFC 8628 §4 / #189 の 6・7 |
| テスト | `RT189_01_DeviceAuthorizationGrantを広告する` |

**手順**

1. GET /.well-known/openid-configuration
1. 広告された口が、実際に応答することを確かめる

**検証（合否を判定する）**

- device_authorization_endpoint がある
- grant_types_supported に device_code が入る
- その URL は存在する（404 ではない）

## RT-189.2 Discovery の値が、仕様どおりの型（boolean / 配列）で返る

| | |
|---|---|
| 観点 | **素直に読む RP は、型が違うと落ちる。**boolean を文字列の "false" で返すと、多くの実装では**真**として読まれる。配列であるべき項目を文字列で返すと、解析でそのまま失敗する。 |
| 根拠 | CIBA Core §4 / OIDC Discovery 1.0 §3 / #189 の 3・4 |
| テスト | `RT189_02_値の型が仕様どおり` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- backchannel_user_code_parameter_supported は boolean
- backchannel_authentication_request_signing_alg_values_supported は配列

## RT-189.3 mTLS の紐づけは tls_client_certificate_bound_access_tokens（boolean）で広告する

| | |
|---|---|
| 観点 | **以前は草案の名前（mutual_tls_sender_constrained_access_tokens）に、文字列の "true" を入れていた。**RFC 8705 §3.3 の名前で出さなければ、RP は**この IdP が紐づけに対応していない**と読む。紐づけそのものは `FA-6.4` で測っている。 |
| 根拠 | RFC 8705 §3.3 / #189 の 2 |
| テスト | `RT189_03_mTLSの紐づけをRFCの名前で広告する` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- tls_client_certificate_bound_access_tokens が boolean の true
- 草案の名前は載せない

## RT-189.4 id_token の暗号化は alg と enc の対で、JARM は応答の署名アルゴリズムまで広告する

| | |
|---|---|
| 観点 | **片方だけでは使えない。** 暗号化は alg（鍵）と enc（本文）の両方が要り、`*.jwt` の response_mode を出すなら、RP は**何で検証するか**を知る必要がある。実装は JWE が RSA-OAEP ＋ A256GCM、JARM の署名が RS256。 |
| 根拠 | OIDC Discovery 1.0 §3 / JARM §4 / #189 の 5・8 |
| テスト | `RT189_04_暗号化とJARMは対の項目まで広告する` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- id_token_encryption_enc_values_supported がある（A256GCM）
- response_modes_supported に *.jwt がある（JARM）
- authorization_signing_alg_values_supported がある（RS256）

## RT-189.5 code_challenge_methods_supported は設定どおりで、service_documentation にプレースホルダを出さない

| | |
|---|---|
| 観点 | **広告は、実装に合わせる。**`plain` を受けるかどうかは `RequirePkceS256`（サーバ全体の設定）だけで決まるので、締めた配置では `plain` を広告しない。`service_documentation` は任意の項目なので、**値が無ければ出さない**（以前は "・・・" というプレースホルダを配っていた）。 |
| 根拠 | OAuth 2.1 / FAPI（S256 のみ）/ OIDC Discovery 1.0 §3 / #228 の 9・12 |
| テスト | `RT189_05_広告が実装と食い違わない` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- code_challenge_methods_supported に S256 がある
- 既定では plain も広告する（実装が受け付けるため）
- service_documentation にプレースホルダが出ない

**観測（判定しない）**

- RequirePkceS256 = true のとき
  - その場合、plain は広告されない（Discovery は要求のたびに設定を読む）。

## RT-190.1 Implicit / Hybrid フローで nonce が無ければ拒否される

| | |
|---|---|
| 観点 | **このフローでは nonce は必須。**id_token がリダイレクトで直接返るため、nonce が無いと RP は**トークンの再送（リプレイ）を検知できない。**Authorization Code フロー（RT-183.1）とは要否が逆になる。 |
| 根拠 | OIDC Core §3.2.2.1（Implicit の nonce は REQUIRED） / §3.3.2.1（Hybrid は code id_token・code id_token token で REQUIRED。code token は OPTIONAL。#361）/ #190 |
| テスト | `RT190_01_Implicitでnonce無しは拒否される` |

**手順**

1. GET /authorize を nonce 無しで送る

**検証（合否を判定する）**

- invalid_request で拒否される
- トークンを発行しない

## RT-190.2 Implicit フローで nonce があれば通る

| | |
|---|---|
| 観点 | **RT-190.1 の対照。** 必須チェックを足したことで、正当なリクエストまで弾いていないことを確かめる。「拒否する」だけのテストは、常に拒否する実装でも通ってしまう。 |
| 根拠 | OIDC Core §3.2.2.1 / §3.2.2.5（Implicit はフラグメントで返す）/ #190 |
| テスト | `RT190_02_Implicitでnonce有りは通る` |

**手順**

1. GET /authorize に nonce=nonce1 を付けて送る

**検証（合否を判定する）**

- エラーにならない
- フラグメント（#）で返る
- id_token が返る

## RT-191.1 nonce を送らなかったとき、id_token に nonce クレームを作らない

| | |
|---|---|
| 観点 | **修正前は state の値を nonce として詰めていた。**クライアントは nonce を送っていないので、その値を検証しようがなく、リプレイ検知の役に立たない。さらに state は CSRF 対策の値であり、役割が違う。 |
| 根拠 | OIDC Core §3.1.3.6（nonce は認可リクエストで送られた値をそのまま入れる） / #191 |
| テスト | `RT191_01_nonceを送らなければnonceクレームは付かない` |

**手順**

1. nonce を送らず、state だけを送って認可コード フローを通す

**検証（合否を判定する）**

- id_token に nonce クレームが無い

## RT-191.2 認可リクエストで送った nonce が、そのまま id_token に載る

| | |
|---|---|
| 観点 | RP は、自分が送った値と一致することを確かめてリプレイを検知する。**値が変換されていては照合できない。**（RT-191.1 の対照） |
| 根拠 | OIDC Core §3.1.3.6 / §15.5.2（nonce の実装に関する注意）/ #191 |
| テスト | `RT191_02_送ったnonceがそのままid_tokenに載る` |

**手順**

1. nonce="nonce-abc-123" を送って認可コード フローを通す

**検証（合否を判定する）**

- id_token に nonce クレームがある
- 送った値と完全一致する

## RT-196.1 /token : クライアント認証の失敗（client_secret_post）は HTTP 401

| | |
|---|---|
| 観点 | invalid_client は、要求の中身ではなく**誰が要求したか**の失敗。400 と区別されていれば、クライアントは「資格情報を見直す」と判断できる。 |
| 根拠 | RFC 6749 §5.2（invalid_client は 401 を返してよい）/ #196 |
| テスト | `RT196_01_tokenでクライアント認証の失敗は401` |

**手順**

1. POST /token に grant_type=client_credentials と誤った client_secret をフォームで送る

**検証（合否を判定する）**

- 誤った client_secret : HTTP 401 で返る
- 誤った client_secret : 本文は error を含む JSON のまま
- 誤った client_secret : error

**観測（判定しない）**

- WWW-Authenticate
  - フォームで認証を試みた場合は任意。付けると、受け付ける認証方式をクライアントに示せる。

## RT-196.2 /token : Authorization ヘッダでの認証の失敗は、HTTP 401 と WWW-Authenticate

| | |
|---|---|
| 観点 | Authorization ヘッダ（client_secret_basic）で認証を試みたクライアントには、**401 と、同じ方式の WWW-Authenticate を必ず返す**。HTTP 認証の約束事であり、ここを外すと汎用の HTTP クライアントが認証の失敗と認識できない。 |
| 根拠 | RFC 6749 §5.2（Authorization ヘッダで認証した場合は 401 と WWW-Authenticate が MUST） / §2.3.1 / #196 |
| テスト | `RT196_02_tokenでBasic認証の失敗は401とWWW_Authenticate` |

**手順**

1. POST /token に grant_type=client_credentials を送り、client_id と誤った client_secret を Authorization: Basic で渡す

**検証（合否を判定する）**

- 誤った client_secret（Basic） : HTTP 401 で返る
- 誤った client_secret（Basic） : 本文は error を含む JSON のまま
- 誤った client_secret（Basic） : error
- WWW-Authenticate が Basic 方式を示す

## RT-196.3 /token : クライアント認証以外のエラーは HTTP 400

| | |
|---|---|
| 観点 | 要求の中身の誤り（無効な refresh_token、grant_type の欠落・未知の値）は 400。**正しく認証したクライアントの要求は、401 にしない**（資格情報の問題と取り違えさせない）。 |
| 根拠 | RFC 6749 §5.2（エラーは 400）/ #196 |
| テスト | `RT196_03_tokenでそれ以外のエラーは400` |

**手順**

1. 存在しない refresh_token で更新する
1. grant_type を付けずに送る
1. 未知の grant_type を送る

**検証（合否を判定する）**

- 存在しない refresh_token : HTTP 400 で返る
- 存在しない refresh_token : 本文は error を含む JSON のまま
- 存在しない refresh_token : error
- grant_type なし : HTTP 400 で返る
- grant_type なし : 本文は error を含む JSON のまま
- 未知の grant_type : HTTP 400 で返る
- 未知の grant_type : 本文は error を含む JSON のまま

**観測（判定しない）**

- error の値（grant_type なし / 未知）
  - RFC 6749 §5.2 では、欠落は invalid_request、未知の値は unsupported_grant_type が相当する。本 Issue（HTTP ステータス）の範囲外なので、値は判定しない。

## RT-196.4 /token : 成功は HTTP 200 のまま（対照）

| | |
|---|---|
| 観点 | **RT-196.1 〜 196.3 の対照。** エラーの返し方を変えたことで、成功の応答まで変わっていないことを確かめる（Basic 認証の成功も含む）。 |
| 根拠 | RFC 6749 §5.1（成功は 200）/ #196 |
| テスト | `RT196_04_tokenの成功は200のまま` |

**手順**

1. client_secret_post（フォーム）で client_credentials を送る
1. client_secret_basic（Authorization ヘッダ）で同じ要求を送る

**検証（合否を判定する）**

- フォーム : HTTP 200
- フォーム : access_token が返る
- Basic : HTTP 200
- Basic : access_token が返る

## RT-196.5 /userinfo : Bearer トークンの無い要求は、HTTP 401 と WWW-Authenticate: Bearer（エラー コードなし）

| | |
|---|---|
| 観点 | トークンを付け忘れた（または別の方式で認証しようとした）クライアントに、**Bearer トークンが要ることを、HTTP の約束事で伝える。**認証情報が無いだけなので、エラー コードは付けない。 |
| 根拠 | RFC 6750 §3 / §3.1（認証情報の無い要求にはエラー情報を含めない）/ OIDC Core §5.3.3 / #196 |
| テスト | `RT196_05_userinfoでトークン無しは401とBearerの要求` |

**手順**

1. Authorization ヘッダを付けずに GET /userinfo を送る
1. Bearer ではなく Basic 方式の Authorization ヘッダで GET /userinfo を送る
1. 観測 : 方式だけで値の無い Authorization ヘッダ（Bearer のみ）で GET /userinfo を送る

**検証（合否を判定する）**

- ヘッダ無し : HTTP 401 で返る
- ヘッダ無し : WWW-Authenticate が Bearer 方式を示す
- ヘッダ無し : WWW-Authenticate にエラー コードを付けない
- ヘッダ無し : 本文に、エラー情報もユーザ情報も含めない
- Basic 方式 : HTTP 401 で返る
- Basic 方式 : WWW-Authenticate が Bearer 方式を示す

**観測（判定しない）**

- 値の無い Bearer
  - Open棟梁 の AuthenticationHeader.GetCredentials は、方式の後ろの値を確かめずに読む。値が無いと例外になり、HTTP 500 になり得る（#196 の範囲外）。

## RT-196.6 /userinfo : 無効なトークンは、HTTP 401 と error="invalid_token"

| | |
|---|---|
| 観点 | 壊れた・改竄された・失効したトークンは、**クライアントが取り直すべき**トークン。401 と invalid_token で伝えれば、クライアントは refresh_token での更新や再認可に進める。以前は invalid_request（400 に当たるコード）を HTTP 200 で返していた。 |
| 根拠 | RFC 6750 §3.1（invalid_token は 401）/ OIDC Core §5.3.3 / #196 |
| テスト | `RT196_06_userinfoで無効なトークンは401とinvalid_token` |

**手順**

1. 認可コード フローで access_token を得る
1. JWT でない文字列を Bearer トークンとして送る
1. ペイロードを書き換えた（署名はそのままの）トークンを送る
1. トークンを失効させてから送る

**検証（合否を判定する）**

- JWT でない文字列 : HTTP 401 で返る
- JWT でない文字列 : 本文は error を含む JSON のまま
- JWT でない文字列 : error
- JWT でない文字列 : WWW-Authenticate が Bearer 方式を示す
- JWT でない文字列 : WWW-Authenticate に error="invalid_token" が付く
- 改竄したトークン : HTTP 401 で返る
- 改竄したトークン : 本文は error を含む JSON のまま
- 改竄したトークン : error
- 改竄したトークン : WWW-Authenticate が Bearer 方式を示す
- 改竄したトークン : WWW-Authenticate に error="invalid_token" が付く
- 失効させたトークン : HTTP 401 で返る
- 失効させたトークン : 本文は error を含む JSON のまま
- 失効させたトークン : error
- 失効させたトークン : WWW-Authenticate が Bearer 方式を示す
- 失効させたトークン : WWW-Authenticate に error="invalid_token" が付く

## RT-196.7 /userinfo : 有効なトークンでの成功は HTTP 200 のまま（対照）

| | |
|---|---|
| 観点 | **RT-196.5 / 196.6 の対照。** エラーの返し方を変えたことで、成功の応答（ユーザ情報の JSON）まで変わっていないことを確かめる。 |
| 根拠 | OIDC Core §5.3.2（成功は 200 と JSON）/ #196 |
| テスト | `RT196_07_userinfoの成功は200のまま` |

**手順**

1. 認可コード フローで access_token を得て、GET /userinfo を送る

**検証（合否を判定する）**

- HTTP 200
- sub が id_token の sub と一致する
- WWW-Authenticate を付けない

## RT-196.8 /revoke : クライアント認証の失敗は HTTP 401（Authorization ヘッダなら WWW-Authenticate: Basic も）

| | |
|---|---|
| 観点 | 失効も、トークン エンドポイントと同じくクライアントを認証してから行う。**認証の失敗は、要求の中身の誤り（400）と区別して 401 で返す。** |
| 根拠 | RFC 7009 §2.2.1（エラーは RFC 6749 §5.2 のとおり）/ RFC 6749 §5.2 / #196 |
| テスト | `RT196_08_revokeでクライアント認証の失敗は401` |

**手順**

1. POST /revoke に token と、誤った client_secret をフォームで送る
1. 同じ要求を、client_id と誤った client_secret を Authorization: Basic で渡して送る

**検証（合否を判定する）**

- 誤った client_secret（フォーム） : HTTP 401 で返る
- 誤った client_secret（フォーム） : 本文は error を含む JSON のまま
- 誤った client_secret（フォーム） : error
- 誤った client_secret（Basic） : HTTP 401 で返る
- 誤った client_secret（Basic） : 本文は error を含む JSON のまま
- 誤った client_secret（Basic） : error
- Basic : WWW-Authenticate が Basic 方式を示す

## RT-196.9 /revoke : クライアント認証以外のエラーは HTTP 400

| | |
|---|---|
| 観点 | token の欠落（invalid_request）や、他のクライアントのトークンの失効要求（invalid_grant）は、**正しく認証したクライアントの要求の誤り**なので 400。401 にしない。 |
| 根拠 | RFC 7009 §2.1 / §2.2.1 / RFC 6749 §5.2 / #196 |
| テスト | `RT196_09_revokeでそれ以外のエラーは400` |

**手順**

1. token を付けずに POST /revoke を送る（資格情報は正しい）
1. MVC_Sample の access_token の失効を、TestClient の資格情報で要求する

**検証（合否を判定する）**

- token なし : HTTP 400 で返る
- token なし : 本文は error を含む JSON のまま
- token なし : error
- 他のクライアントのトークン : HTTP 400 で返る
- 他のクライアントのトークン : 本文は error を含む JSON のまま
- 他のクライアントのトークン : error

## RT-196.10 /revoke : 成功は HTTP 200 のまま（Authorization ヘッダでの認証を含む）

| | |
|---|---|
| 観点 | **RT-196.8 / 196.9 の対照。** エラーの返し方を変えたことで、成功の応答まで変わっていないことを確かめる。フォームでの失効と、無効なトークンの失効が 200 であることは EX-2.1 / EX-2.5 が見ているので、ここでは Authorization ヘッダ（client_secret_basic）での失効を見る。 |
| 根拠 | RFC 7009 §2.2（成功は 200）/ #196 |
| テスト | `RT196_10_revokeの成功は200のまま` |

**手順**

1. 認可コード フローで access_token を得る
1. POST /revoke に token を送り、client_id と client_secret は Authorization: Basic で渡す
1. 同じ access_token で /userinfo を叩く

**検証（合否を判定する）**

- HTTP 200
- error を返さない
- 失効している（/userinfo が 401 を返す）

## RT-196.11 /introspect : クライアント認証の失敗は HTTP 401（Authorization ヘッダなら WWW-Authenticate: Basic も）

| | |
|---|---|
| 観点 | イントロスペクションは、トークンの中身（ユーザ・範囲）を明かす口。**認証できない問い合わせ元には、401 で断る。**資格情報を付けない問い合わせも、認証の失敗として扱う。 |
| 根拠 | RFC 7662 §2.3（認証に失敗したら RFC 6749 §5.2 のとおり 401）/ §2.1 / #196 |
| テスト | `RT196_11_introspectでクライアント認証の失敗は401` |

**手順**

1. POST /introspect に token と、誤った client_secret をフォームで送る
1. 同じ要求を、client_id と誤った client_secret を Authorization: Basic で渡して送る
1. 資格情報を何も付けずに送る

**検証（合否を判定する）**

- 誤った client_secret（フォーム） : HTTP 401 で返る
- 誤った client_secret（フォーム） : 本文は error を含む JSON のまま
- 誤った client_secret（フォーム） : error
- 誤った client_secret（Basic） : HTTP 401 で返る
- 誤った client_secret（Basic） : 本文は error を含む JSON のまま
- 誤った client_secret（Basic） : error
- Basic : WWW-Authenticate が Basic 方式を示す
- 資格情報なし : HTTP 401 で返る
- 資格情報なし : 本文は error を含む JSON のまま
- 資格情報なし : error

## RT-196.12 /introspect : token の無い問い合わせは HTTP 400

| | |
|---|---|
| 観点 | token は必須のパラメタ。欠けているのは要求の誤りなので 400（invalid_request）。**正しく認証したクライアントの要求は、401 にしない。** |
| 根拠 | RFC 7662 §2.1（token は REQUIRED）/ RFC 6749 §5.2 / #196 |
| テスト | `RT196_12_introspectでtokenが無ければ400` |

**手順**

1. token を付けずに POST /introspect を送る

**検証（合否を判定する）**

- token なし : HTTP 400 で返る
- token なし : 本文は error を含む JSON のまま
- token なし : error

## RT-196.13 /introspect : 問い合わせへの答えは、active=true でも active=false でも HTTP 200（対照）

| | |
|---|---|
| 観点 | **RT-196.11 / 196.12 の対照。** 使えないトークンについての「使えない」（active=false）は、エラーではなく正常な答え。**4xx にしてはならない。**あわせて、Authorization ヘッダ（client_secret_basic）での問い合わせを見る。 |
| 根拠 | RFC 7662 §2.2（active=false も正常な応答）/ §2.3 / #196 |
| テスト | `RT196_13_introspectの答えはactiveによらず200` |

**手順**

1. 認可コード フローで access_token を得る
1. その access_token を、Authorization: Basic で認証して問い合わせる
1. 存在しないトークンを、同じく問い合わせる

**検証（合否を判定する）**

- 有効なトークン : HTTP 200
- 有効なトークン : active が true
- 無効なトークン : HTTP 200（エラーにしない）
- 無効なトークン : active が false

## RT-196.14 /device_authz : クライアント認証の失敗は HTTP 401（Authorization ヘッダなら WWW-Authenticate: Basic も）

| | |
|---|---|
| 観点 | デバイス認可エンドポイントのクライアント認証は、トークン エンドポイントと同じ。**登録されていない client_id や、誤った資格情報は 401 で断る。**パブリック クライアントは client_id だけで識別する（#193）。 |
| 根拠 | RFC 8628 §3.1（クライアント認証は RFC 6749 §3.2.1 のとおり）/ RFC 6749 §5.2 / #196 |
| テスト | `RT196_14_device_authzでクライアント認証の失敗は401` |

**手順**

1. POST /device_authz に、登録されていない client_id をフォームで送る
1. コンフィデンシャル クライアントの client_id と誤った client_secret を、Authorization: Basic で渡して送る

**検証（合否を判定する）**

- 登録されていない client_id : HTTP 401 で返る
- 登録されていない client_id : 本文は error を含む JSON のまま
- 登録されていない client_id : error
- 誤った client_secret（Basic） : HTTP 401 で返る
- 誤った client_secret（Basic） : 本文は error を含む JSON のまま
- 誤った client_secret（Basic） : error
- Basic : WWW-Authenticate が Basic 方式を示す
- device_code を発行しない

## RT-196.15 /device_authz : 成功は HTTP 200 のまま（対照）

| | |
|---|---|
| 観点 | **RT-196.14 の対照。** エラーの返し方を変えたことで、成功の応答（device_code / user_code の JSON）まで変わっていないことを確かめる。 |
| 根拠 | RFC 8628 §3.2（成功は 200 と JSON）/ #196 |
| テスト | `RT196_15_device_authzの成功は200のまま` |

**手順**

1. POST /device_authz に client_id と scope を送る

**検証（合否を判定する）**

- HTTP 200
- device_code が返る
- error を返さない

## RT-196.16 /ciba_authz : request_uri が無い・存在しない要求は、HTTP 400 と invalid_request

| | |
|---|---|
| 観点 | CIBA の認証リクエストは、事前に /ros へ登録した Request Object を request_uri で指す。**指していない・指す先が無い要求は、要求の誤りとして 400 で返す。** |
| 根拠 | CIBA Core §13（invalid_request は 400）/ #196 |
| テスト | `RT196_16_ciba_authzでrequest_uriの不備は400` |

**手順**

1. request_uri を付けずに POST /ciba_authz を送る
1. 登録されていない request_uri を送る

**検証（合否を判定する）**

- request_uri なし : HTTP 400 で返る
- request_uri なし : 本文は error を含む JSON のまま
- request_uri なし : error
- 存在しない request_uri : HTTP 400 で返る
- 存在しない request_uri : 本文は error を含む JSON のまま
- 存在しない request_uri : error

## RT-196.17 /ciba_authz : 認証リクエストの中身の誤りは、HTTP 400 と CIBA Core §13 のエラー コード

| | |
|---|---|
| 観点 | 以前は、これらの誤りで error が**空文字列**のまま返っていた（コードが無いと、クライアントは原因を判断できない）。CIBA Core §13 のコードを返し、HTTP ステータスはコードから決める（invalid_client 以外は 400）。 |
| 根拠 | CIBA Core §7.1 / §13 / #196 |
| テスト | `RT196_17_ciba_authzで要求の中身の誤りは400とCIBAのコード` |

**手順**

1. scope に openid が無い要求
1. nbf が未来の要求（まだ有効になっていない。request で送る）
1. exp が過去の要求（期限切れ。request で送る）

**検証（合否を判定する）**

- openid なし : HTTP 400 で返る
- openid なし : 本文は error を含む JSON のまま
- openid なし : error
- nbf が未来 : HTTP 400 で返る
- nbf が未来 : 本文は error を含む JSON のまま
- nbf が未来 : error
- exp が過去 : HTTP 400 で返る
- exp が過去 : 本文は error を含む JSON のまま
- exp が過去 : error

## RT-196.18 /ciba_authz : login_hint のユーザが見つからない要求は、HTTP 400 と unknown_user_id

| | |
|---|---|
| 観点 | CIBA では、認証を求める相手（ユーザ）を login_hint などで指す。**見つからないなら、それを unknown_user_id で伝える。**以前は error が空のまま返っていた。 |
| 根拠 | CIBA Core §13（unknown_user_id は 400）/ #196 |
| テスト | `RT196_18_ciba_authzでユーザが見つからなければ400とunknown_user_id` |

**手順**

1. login_hint に存在しないユーザを入れた要求を /ros に登録し、その request_uri を送る

**検証（合否を判定する）**

- ユーザ不明 : HTTP 400 で返る
- ユーザ不明 : 本文は error を含む JSON のまま
- ユーザ不明 : error

**補足**

- 成功経路（見つかったユーザへのプッシュ通知）は FCM に送るので、E2E では測らない。

## RT-196.19 /SetDeviceToken : 失敗は本文 NG のまま、パラメタの不備は HTTP 400、トークンの不備は 401

| | |
|---|---|
| 観点 | 認証デバイスを登録する口。以前は失敗でも HTTP 200 と NG だった。**本文（OK / NG）は認証デバイス（authentication_device）が見ているので変えず、ステータスだけを直す。**トークンの不備には、Bearer トークンが要ることを WWW-Authenticate で示す。 |
| 根拠 | RFC 6750 §3 / #196 |
| テスト | `RT196_19_SetDeviceTokenの失敗は400と401` |

**手順**

1. device_token を付けずに送る
1. Authorization ヘッダを付けずに送る
1. 無効なトークンで送る

**検証（合否を判定する）**

- device_token なし : HTTP 400 で返る
- device_token なし : 本文は NG のまま
- トークンなし : HTTP 401 で返る
- トークンなし : 本文は NG のまま
- トークンなし : WWW-Authenticate が Bearer 方式を示す
- トークンなし : WWW-Authenticate にエラー コードを付けない
- 無効なトークン : HTTP 401 で返る
- 無効なトークン : 本文は NG のまま
- 無効なトークン : WWW-Authenticate が Bearer 方式を示す
- 無効なトークン : WWW-Authenticate に error="invalid_token" が付く

**補足**

- 成功（200 と OK）は EX-8 で見る。ここで登録すると、並行して動く CIBA のテストの宛先を書き換えてしまう。

## RT-196.20 /ciba_result : 失敗は本文 NG のまま、トークンの不備は HTTP 401、パラメタの不備は 400

| | |
|---|---|
| 観点 | 認証デバイスが、CIBA の要求に「許可 / 拒否」を返す口。以前は失敗でも HTTP 200 と NG だった。本文（OK / NG）は変えず、ステータスだけを直す。 |
| 根拠 | RFC 6750 §3 / #196 |
| テスト | `RT196_20_ciba_resultの失敗は400と401` |

**手順**

1. Authorization ヘッダを付けずに送る
1. 無効なトークンで送る
1. ユーザの有効なトークンで、auth_req_id を付けずに送る
1. result が真偽値でない値で送る

**検証（合否を判定する）**

- トークンなし : HTTP 401 で返る
- トークンなし : 本文は NG のまま
- トークンなし : WWW-Authenticate が Bearer 方式を示す
- トークンなし : WWW-Authenticate にエラー コードを付けない
- 無効なトークン : HTTP 401 で返る
- 無効なトークン : 本文は NG のまま
- 無効なトークン : WWW-Authenticate が Bearer 方式を示す
- 無効なトークン : WWW-Authenticate に error="invalid_token" が付く
- auth_req_id なし : HTTP 400 で返る
- auth_req_id なし : 本文は NG のまま
- result が不正 : HTTP 400 で返る
- result が不正 : 本文は NG のまま

**補足**

- 成功（200 と OK）は EX-8 で見る。なお auth_req_id が自分宛ての要求でない場合も、ここと同じ 400 ＋ NG で返る（EX-8.4）。

## RT-197.1 FAPI2 の自己テストが、PAR に預けてから request_uri の認可リクエストまで到達する

| | |
|---|---|
| 観点 | **以降のテストの前提。** アプリ同梱の自己テストが、Request Object を作って PAR（RFC 9126）に預け、`request_uri` 付きの認可リクエストを組み立てられること。**fapi2 の登録は PAR を使わない認可要求を断る**ので、`/ros`（独自）に預けるボタンは消した（#497）。ここで止まる場合、原因は経路の不備ではなく**起動 URL の食い違い**であることが多い。 |
| 根拠 | RFC 9101 §5 / RFC 9126 §2・§4 / FAPI 2.0 Security Profile §5.3.2.2 / #497 |
| テスト | `RT197_01_FAPI2の自己テストがrequest_uriを組み立てる` |

**手順**

1. POST /Home/Saml2OAuth2Starters に submit.AuthorizationCodeFAPI2_PAR を送り、預けた結果の画面から、認可へ進む URL を取り出す

**検証（合否を判定する）**

- 認可へ進む URL が出る
- その URL に request_uri が付く

## RT-197.2 FAPI2 クライアントは、client_secret だけのトークン要求を受け付けない

| | |
|---|---|
| 観点 | `client_mode=fapi2` のクライアントは、より強いクライアント認証（mTLS / private_key_jwt）を要求する。**この性質のため、FAPI2 の経路では redirect_uri の照合まで到達しない。**照合そのものは RT-197.4 で、normal モードのクライアントを使って測る。 |
| 根拠 | FAPI 2.0 Security Profile（クライアント認証は mTLS または private_key_jwt）/ RFC 6749 §5.2 |
| テスト | `RT197_02_FAPI2クライアントはclient_secretのトークン要求を拒否する` |

**手順**

1. FAPI2 の自己テスト（PAR）で request_uri 経路の code を得る
1. client_secret を添えてトークンに交換する

**検証（合否を判定する）**

- request_uri 経路で認可コードが発行される
- トークンを発行しない
- invalid_client で拒否される

**補足**

- **#307 の段階 3 より前は `unauthorized_client` だった** — **`client_secret` で認証が通った後、登録種別の判定で断っていた。****いま断るのはクライアント認証**（**登録された方法が `private_key_jwt`**）なので、**`RT-197.2` の観点（FAPI2 では秘密だけでトークンが出ない）は、より早い段で守られている。**

## RT-197.3 自前で署名した Request Object でも、認可コードが発行される

| | |
|---|---|
| 観点 | **RT-197.4 / 197.5 の前提。** 実装側の JWS クラスを使わず、テスト側で RS256 の署名を作って PAR に登録し、認可まで通せること。normal モードのクライアントを使うのは、FAPI2 だとクライアント認証で先に弾かれる（RT-197.2）ため。 |
| 根拠 | RFC 9101 §4（Request Object の署名）/ OIDC Core §6.2（request_uri） |
| テスト | `RT197_03_request_uriの認可リクエストで認可コードが発行される` |

**手順**

1. SpRp_RsaPfxFilePath の秘密鍵で Request Object に署名する
1. POST /ros に登録して request_uri を得る
1. GET /authorize?request_uri=… で認可する

**検証（合否を判定する）**

- 認可コードが発行される

## RT-197.4 request_uri 経路でも、同じ redirect_uri ならトークンが取得できる

| | |
|---|---|
| 観点 | **RT-197.5 の対照。** この経路が機能していること自体を先に示す。これが通らなければ、RT-197.5 の結果は「照合が効いていない」ではなく「経路が壊れている」になる。 |
| 根拠 | RFC 6749 §4.1.3 / OIDC Core §3.1.3.1 |
| テスト | `RT197_04_request_uri経路で同じredirect_uriなら成功する` |

**手順**

1. Request Object に redirect_uri を入れて認可する
1. 同じ redirect_uri でトークンに交換する

**検証（合否を判定する）**

- エラーにならない
- access_token が返る

## RT-197.5 request_uri 経路でも、redirect_uri が認可コードに紐付いている

| | |
|---|---|
| 観点 | Request Object には redirect_uri が入っている。**クエリ文字列で渡したときと扱いが変わってはならない。**以前は `AuthorizationCodeProvider.Create` がクエリ文字列だけを読んだため、この経路では null が保存され、照合が素通りになっていた（#186 の対応が及んでいなかった。#197 で修正）。 |
| 根拠 | RFC 6749 §4.1.3 / OIDC Core §3.1.3.1 / #197 |
| テスト | `RT197_05_request_uri経路でもredirect_uriが照合される` |

**手順**

1. Request Object に正しい redirect_uri を入れて認可する
1. https://attacker.example.com/callback を指定して交換する

**検証（合否を判定する）**

- トークンを発行しない
- invalid_grant で拒否される

## RT-197.6 request_uri 経路でも PKCE が働く（正しい検証子で通り、誤った検証子で拒否される）

| | |
|---|---|
| 観点 | `code_challenge` は redirect_uri と同じく Request Object の中にある。以前は記録されず、正しい `code_verifier` を示しても `invalid_client` になっていた（安全側だが、`request_uri` ＋ PKCE のパブリック クライアントが機能しない）。**正しい検証子で通り、誤った検証子では通らないこと**の両方を確かめる。片方だけでは、常に拒否する実装も常に通す実装も見逃す。 |
| 根拠 | RFC 7636 §4.5 / §4.6 / RFC 9101 / #197 |
| テスト | `RT197_06_request_uri経路でもPKCEが働く` |

**手順**

1. Request Object に code_challenge（S256）を入れて認可する
1. 正しい code_verifier で交換する（client_secret は送らない）
1. 誤った code_verifier で交換する（別の code を取り直す）

**検証（合否を判定する）**

- 認可コードが発行される
- 正しい code_verifier でトークンが発行される
- 誤った code_verifier ではトークンを発行しない

## RT-198.1 client_credentials : scopes_supported に無いスコープを発行しない

| | |
|---|---|
| 観点 | 起票時の再現手順そのもの。宣言外の `admin` `superuser` `whatever` まで、認可サーバの署名付きで発行されていた。**宣言済みのものは残し、宣言外のものだけを外す**こと、そして**要求と異なる発行をしたことを、トークン応答の scope で伝える**ことを確かめる。 |
| 根拠 | RFC 6749 §3.3（発行スコープは要求と異なってよい）/ §5.1（異なる場合は scope が必須） / RFC 8414 §2（scopes_supported）/ #198 |
| テスト | `RT198_01_client_credentialsで宣言外のスコープを発行しない` |

**手順**

1. POST /token に grant_type=client_credentials、scope="roles userid auth admin superuser whatever" を送る

**検証（合否を判定する）**

- 発行されたスコープが scopes_supported の範囲に収まる
- 宣言済みのスコープは落とさない（絞り込みすぎない）
- トークン応答の scope が、発行したスコープと一致する
- auth は発行されない（登録に明記していない）

**補足**

- Discovery の scopes_supported = [profile, email, phone, address, auth, roles, openid, client_registration]

## RT-198.2 password : scopes_supported に無いスコープを発行しない

| | |
|---|---|
| 観点 | ユーザの文脈を持つトークンでも同じであること。RT-198.1（client_credentials）とはサーバ側の発行経路が別なので、個別に確かめる。 |
| 根拠 | RFC 6749 §3.3 / §5.1 / #198 |
| テスト | `RT198_02_passwordで宣言外のスコープを発行しない` |

**手順**

1. POST /token に grant_type=password、scope="email profile admin" を送る

**検証（合否を判定する）**

- 発行されたスコープが scopes_supported の範囲に収まる
- 宣言済みのスコープは落とさない（絞り込みすぎない）
- トークン応答の scope が、発行したスコープと一致する

**補足**

- Discovery の scopes_supported = [profile, email, phone, address, auth, roles, openid, client_registration]

## RT-198.3 クライアントの登録（scope）の範囲に収める : client_credentials

| | |
|---|---|
| 観点 | scopes_supported に載っていても、**そのクライアントに許していないスコープは発行しない。**登録の scope は、RFC 7591 §2 の client metadata と同じく、要求してよいスコープの一覧。許した範囲は残し、許していないもの（phone / roles）と宣言外のもの（admin）だけを外すことを確かめる。 |
| 根拠 | RFC 6749 §3.3 / §5.1 / RFC 7591 §2（scope）/ #198 |
| テスト | `RT198_03_登録したscopeの範囲に収める_client_credentials` |

**手順**

1. POST /token に grant_type=client_credentials、scope="profile email phone roles admin" を送る

**検証（合否を判定する）**

- 登録の scope に無いスコープを発行しない
- 発行されたスコープが scopes_supported の範囲に収まる
- 宣言済みのスコープは落とさない（絞り込みすぎない）
- トークン応答の scope が、発行したスコープと一致する

**補足**

- Discovery の scopes_supported = [profile, email, phone, address, auth, roles, openid, client_registration]

## RT-198.4 クライアントの登録（scope）の範囲に収める : 認可コード フロー

| | |
|---|---|
| 観点 | 認可エンドポイントを通る経路（CreateCodeInAuthZNRes）でも同じであること。この経路は device / CIBA も通る。openid は許しているので、id_token も発行されることを確かめる（絞り込みすぎていない）。 |
| 根拠 | RFC 6749 §3.3 / OIDC Core §3.1.2.1 / RFC 7591 §2（scope）/ #198 |
| テスト | `RT198_04_登録したscopeの範囲に収める_認可コード` |

**手順**

1. GET /authorize に scope="openid profile email phone roles" を付けて code を得る
1. code をトークンに交換する

**検証（合否を判定する）**

- 登録の scope に無いスコープを発行しない
- 発行されたスコープが scopes_supported の範囲に収まる
- 宣言済みのスコープは落とさない（絞り込みすぎない）
- トークン応答の scope が、発行したスコープと一致する
- id_token が返る（openid は許している）

## RT-210.1 /ciba_authz : 端末が登録されていないユーザ宛ての要求は、HTTP 400 と access_denied

| | |
|---|---|
| 観点 | CIBA は、ユーザの**別の端末**に承認を求める。その端末が登録されていなければ、要求は成立しない。**以前は空の宛先のままプッシュ通知を送ろうとして例外になり、HTTP 500 と JSON でない本文を返していた**（#210）。ユーザ自体は見つかっているので、unknown_user_id（RT-196.18）ではなく access_denied で返す。 |
| 根拠 | CIBA Core §13（access_denied は 400）/ #210 |
| テスト | `RT210_01_ciba_authzで端末が未登録なら400とaccess_denied` |

**手順**

1. 端末を登録していない利用者を login_hint に入れた要求を /ros に登録し、その request_uri を送る

**検証（合否を判定する）**

- 端末未登録 : HTTP 400 で返る
- 端末未登録 : 本文は error を含む JSON のまま
- 端末未登録 : error

**補足**

- 送信そのものの失敗（server_error）は、E2E では測れない。test.ps1 -Launch は送信箱を使い、FcmService は宛先を検証せずファイルに書くため。

## RT-213.1 /2fa_result : 失敗は本文 NG のまま、トークンの不備は HTTP 401、コードの不備は 400

| | |
|---|---|
| 観点 | 認証デバイスが、プッシュ通知で受け取った 2FA のコードを送り返す口（#213）。**合わないコードを記録させない**のが要点で、コードは保存する前に検証する。存在を推測させないよう、合わないコードは「コードが無い」と同じ 400 ＋ NG で返す。 |
| 根拠 | RFC 6750 §3 / #213 |
| テスト | `RT213_01_2fa_resultの失敗は400と401` |

**手順**

1. Authorization ヘッダを付けずに送る
1. 無効なトークンで送る
1. ユーザの有効なトークンで、code を付けずに送る
1. ユーザの有効なトークンで、合わない code を送る

**検証（合否を判定する）**

- トークンなし : HTTP 401 で返る
- トークンなし : 本文は NG のまま
- トークンなし : WWW-Authenticate が Bearer 方式を示す
- トークンなし : WWW-Authenticate にエラー コードを付けない
- 無効なトークン : HTTP 401 で返る
- 無効なトークン : 本文は NG のまま
- 無効なトークン : WWW-Authenticate が Bearer 方式を示す
- 無効なトークン : WWW-Authenticate に error="invalid_token" が付く
- code なし : HTTP 400 で返る
- code なし : 本文は NG のまま
- 合わない code : HTTP 400 で返る
- 合わない code : 本文は NG のまま

**補足**

- 成功（200 と OK）は E2E では測れない。2FA を有効にした利用者のコードが要るが、共用のテスト ユーザで 2FA を有効にすると他の全テストのサインインが変わるため。成功経路は手で確かめる（10_CHEATSHEET.md）。

## RT-218.1 /introspect・/userinfo・/device_authz・/ciba_authz にもキャッシュ制御が付く

| | |
|---|---|
| 観点 | **RFC が MUST としているのは /token だけ**（RFC 6749 §5.1 / §5.2）。しかしこの 4 つも、資格情報（device_code / auth_req_id）や利用者の属性を返すので、**中間キャッシュやブラウザ履歴に残ると困る点は同じ**。 |
| 根拠 | RFC 6749 §5.1 / §5.2（/token の MUST）/ #218 |
| テスト | `RT218_01_資格情報や属性を返す口にもキャッシュ制御が付く` |

**手順**

1. 認可コード フローでトークンを得る
1. /introspect の応答ヘッダを見る
1. /userinfo の応答ヘッダを見る
1. /device_authz の応答ヘッダを見る
1. /ciba_authz の応答ヘッダを見る（要求の中身は問わない）

**検証（合否を判定する）**

- /introspect : Cache-Control に no-store が付く
- /introspect : Pragma に no-cache が付く
- /userinfo : Cache-Control に no-store が付く
- /userinfo : Pragma に no-cache が付く
- /device_authz : Cache-Control に no-store が付く
- /device_authz : Pragma に no-cache が付く
- /ciba_authz : Cache-Control に no-store が付く
- /ciba_authz : Pragma に no-cache が付く

**補足**

- (5) は要求が不正でもよい。**エラー応答にも付くこと**を確かめる（RFC 6749 §5.2 と同じ考え方）。

## RT-220.1 コンフィデンシャル クライアントでも、client_secret と PKCE を併用できる

| | |
|---|---|
| 観点 | PKCE は当初「client_secret を持てないクライアントの代わり」だったが、**いまは種別によらない標準的な防壁**で、client_secret と併用される（OAuth 2.1 / 最近の RP ライブラリ）。**以前は、両方を送るとどの分岐にも入らず invalid_client になっていた**（#220）。 |
| 根拠 | RFC 7636 / OAuth 2.1 §4.1.1（PKCE は全クライアント種別で必須）/ #220 |
| テスト | `RT220_01_client_secretとPKCEを併用できる` |

**手順**

1. code_challenge_method=S256 で認可コードを得る
1. client_secret と code_verifier の**両方**を送って交換する
1. 対照 : client_secret は正しく、code_verifier だけ誤った要求を送る

**検証（合否を判定する）**

- トークンが返る
- 誤った code_verifier ではトークンを発行しない

**補足**

- **PKCE を素通りさせていないこと**を確かめる。client_secret で認証が通っても、PKCE の検証に失敗すれば発行してはならない。

## RT-220.2 plain の PKCE は、既定では受理される（設定で拒否できる）

| | |
|---|---|
| 観点 | **plain は保護にならない**（横取りした者が challenge をそのまま送れる）。OAuth 2.1 / FAPI は S256 のみを許すが、**下位互換のため既定では受理する**。設定 RequirePkceS256 を true にすると拒否する（#220）。 |
| 根拠 | RFC 7636 §4.2（plain は非推奨）/ OAuth 2.1 / #220 |
| テスト | `RT220_02_plainのPKCEは既定では受理される` |

**手順**

1. code_challenge_method=plain で認可コードを得る
1. 同じ値を code_verifier として交換する

**検証（合否を判定する）**

- 既定（RequirePkceS256=false）では受理される

**補足**

- **RequirePkceS256=true のときに拒否すること**は、E2E では測っていない（設定ファイルを変えて起動し直す必要があるため）。設定は 13_CONFIGURATION.md を参照。

## RT-220.3 code_challenge を送らない認可リクエストは、既定では通る（設定で必須にできる）

| | |
|---|---|
| 観点 | **OAuth 2.1 は、クライアントの種別によらず PKCE を必須とする。**ただし必須にすると PKCE 無しの既存クライアントが通らなくなるため、**既定は従来どおり任意**。設定 RequirePkce を true にすると、認可エンドポイントで invalid_request になる（#220）。 |
| 根拠 | OAuth 2.1 draft §4.1.1 / RFC 7636 / #220 |
| テスト | `RT220_03_PKCE無しの認可は既定では通る` |

**手順**

1. code_challenge 無しで認可リクエストを出す

**検証（合否を判定する）**

- 既定（RequirePkce=false）では認可コードが返る

**補足**

- **RequirePkce=true のときに invalid_request で拒否すること**は、E2E では測っていない（設定ファイルを変えて起動し直す必要があるため）。設定は 13_CONFIGURATION.md を参照。
- **Device AuthZ / CIBA は、この判定の対象外**（認可エンドポイントを通らないため）。EX-7 / EX-8 は影響を受けない。

## RT-220.4 normal 登録のクライアントが S256 の PKCE を使っても、トークンは fapi を名乗らない

| | |
|---|---|
| 観点 | **PKCE のメソッドは「クライアント認証の強度」ではない。**S256 を使うと、その経路で通す登録種別（ClientModePolicy の表。#224）に fapi1 が加わるが、**それはクライアントが何として登録されているか（clientMode）とは別**。アクセス トークンの fapi クレームは clientMode で書く（#220）。 |
| 根拠 | FAPI 1.0 Advanced / RFC 7636 / #220 |
| テスト | `RT220_04_S256で取ったトークンがfapiを名乗らない` |

**手順**

1. code_challenge_method=S256 で認可コードを得る
1. client_secret を送らず、code_verifier だけで交換する
1. アクセス トークンのクレームを見る

**検証（合否を判定する）**

- fapi クレームが載っていない

**補足**

- **このクライアントは normal 登録。** fapi1 で登録されたクライアントがPKCE で通ること自体は、これまでどおり（表の「PKCE の S256」の行が fapi1 を通す）。

## RT-221.1 登録で require_pkce を true にしたクライアントは、PKCE 無しの認可を拒否する

| | |
|---|---|
| 観点 | **サーバ全体の RequirePkce（#220）は、全クライアントが揃わないと有効にできない。**移行の途中でも、**締められるクライアントから順に締められる**必要がある。client_mode=fapi1 でも PKCE は必須になるが、**そちらは ROPC / client_credentials / refresh_token も巻き添えで塞ぐ**（#222）。 |
| 根拠 | OAuth 2.1 draft §4.1.1 / #221 |
| テスト | `RT221_01_クライアント単位でPKCEを必須にできる` |

**手順**

1. code_challenge を送らずに認可リクエストを出す
1. 同じクライアントに、PKCE（S256）を付けて出す

**検証（合否を判定する）**

- 認可コードを発行しない
- エラーは invalid_request
- PKCE を付ければ認可コードが返る

**補足**

- **認可エンドポイントで弾いている。** client_mode=fapi1 の経路は認可コードを発行してから /token で拒否するので、**利用者が同意まで進んだ後に失敗する**（#222）。

## RT-221.2 require_pkce は、そのクライアントにだけ効く

| | |
|---|---|
| 観点 | **クライアント単位の設定が、他のクライアントに漏れないこと。**サーバ全体の RequirePkce が false なら、登録で締めていないクライアントは従来どおり PKCE 無しで通る（#221）。 |
| 根拠 | #221 |
| テスト | `RT221_02_他のクライアントには波及しない` |

**手順**

1. code_challenge を送らずに認可リクエストを出す

**検証（合否を判定する）**

- 認可コードが返る（従来どおり）

**補足**

- **サーバ全体の RequirePkce を true にすれば、こちらも通らなくなる。**クライアント側の設定は「個別の引き上げ」であって、**床を下げることはできない**。

## RT-229.1 /par に認可要求を預けると request_uri と expires_in が返り、その request_uri で認可できる

| | |
|---|---|
| 観点 | **PAR は、認可要求をブラウザ経由ではなく、先にサーバ同士で預ける仕組み。**URL に載らないので改ざんされず、長い要求も送れる。FAPI 2.0 は PAR を必須としている。独自の `/ros` と違い、**クライアント認証**を行い、応答は **`expires_in`**（秒）を返す。 |
| 根拠 | RFC 9126 §2 / §2.2 / #229 |
| テスト | `RT229_01_parに預けた要求で認可できる` |

**手順**

1. Discovery から pushed_authorization_request_endpoint を引く
1. client_secret_basic で認証し、認可要求を預ける
1. その request_uri で認可する

**検証（合否を判定する）**

- PAR の口が広告されている
- HTTP 201
- request_uri が返る
- expires_in（秒）が返る
- 認可コードが返る
- state がそのまま返る

## RT-229.2 /par は、クライアント認証がなければ受け付けない

| | |
|---|---|
| 観点 | **これが独自の `/ros` との一番の違い。**`/ros` は Request Object の署名だけで受け付けるので、**登録済みの鍵を持たないクライアントでも、誰の要求かを主張できてしまう。**PAR は、トークン エンドポイントと同じクライアント認証を求めている（RFC 9126 §2）。 |
| 根拠 | RFC 9126 §2 / §2.3 / #229 |
| テスト | `RT229_02_クライアント認証が要る` |

**手順**

1. 資格情報を付けずに預ける
1. 誤った client_secret で預ける

**検証（合否を判定する）**

- HTTP 401
- エラーは invalid_client
- request_uri を返さない
- HTTP 401
- エラーは invalid_client

## RT-229.3 /par は、フォームの request に署名付き Request Object（JAR）を入れる形でも受け付ける

| | |
|---|---|
| 観点 | **FAPI 2.0 の実運用では、PAR に JAR を入れて送る形が多い。**この実装は、`request` があればその中身を、無ければフォームの個別パラメタを預かる。**署名の検証に加えて、クライアント認証も行う**ので、`/ros`（署名だけ）より厳しい。 |
| 根拠 | RFC 9126 §3 / RFC 9101 / #229 |
| テスト | `RT229_03_requestのJARでも預けられる` |

**手順**

1. Request Object を作り、request に入れて預ける
1. その request_uri で認可する

**検証（合否を判定する）**

- HTTP 201
- request_uri が返る
- 認可コードが返る

## RT-229.4 /par に request_uri を渡すと invalid_request になる

| | |
|---|---|
| 観点 | **預ける口に、預けた結果を渡させない。**RFC 9126 §2.1 は、PAR の要求に `request_uri` を含めてはならないとしている（入れ子にすると、検証の前提が崩れる）。 |
| 根拠 | RFC 9126 §2.1 / #229 |
| テスト | `RT229_04_parにrequest_uriは渡せない` |

**手順**

1. request_uri を付けて預ける

**検証（合否を判定する）**

- HTTP 400
- エラーは invalid_request

## RT-230.1 UserClaimsMapping で対応付けたクレームが、profile / address スコープで /userinfo に出る

| | |
|---|---|
| 観点 | **`scopes_supported` に profile / address が載っているのに、空実装で何も返らなかった**（ANALYSIS-IdP.md の D-7）。RP から見ると「要求できるのに返ってこない」状態だった。**この実装は氏名・住所の項目を持たない**ので、入れ物（UnstructuredData）の**どのキーをどのクレームとして返すかを設定で対応付ける**。 |
| 根拠 | OIDC Core §5.1 / §5.1.1 / §5.4 / #230 |
| テスト | `RT23001_対応付けたクレームがuserinfoに出る` |

**手順**

1. 利用者 : 画面から非構造化データを入れる（POST /Manage/AddUnstructuredData）
1. クライアント : profile と address を要求してトークンを取る
1. /userinfo を呼ぶ
1. address が、副フィールドを持つオブジェクトで返る

**検証（合否を判定する）**

- 非構造化データを保存できる
- HTTP 200
- name が、usd1 に入れた値で返る
- preferred_username が、UserName で返る
- address.locality が、usd2 に入れた値で返る

**補足**

- **address は JSON オブジェクト**（OIDC Core §5.1.1）。設定に `address.locality` と書くと、副フィールドとして組み立てる。

## RT-230.2 profile / address を要求しなければ、対応付けたクレームは返らない

| | |
|---|---|
| 観点 | **どのクレームがどのスコープに属するかは、仕様が決めている**（OIDC Core §5.4）。設定にはスコープを書かせず、**クレーム名から仕様の表で引く。**対応付けただけで無条件に返すと、**利用者が許可していない情報を渡す**ことになる。 |
| 根拠 | OIDC Core §5.4 / #230 |
| テスト | `RT23002_スコープを要求しなければ返らない` |

**手順**

1. 利用者 : 画面から非構造化データを入れる
1. openid email だけを要求してトークンを取り、/userinfo を呼ぶ

**検証（合否を判定する）**

- HTTP 200
- name は返らない
- address も返らない
- email は返る（要求したので）

## RT-230.3 対応付けた先が空なら、そのクレームは返さない

| | |
|---|---|
| 観点 | **空の項目を並べても RP の役に立たない**（`"name": ""` を返すより、返さない方が正しい）。入れ物の中身は導入する側が決めるので、**一部だけ埋まっている状態が普通にある。** |
| 根拠 | OIDC Core §5.3.2 / #230 |
| テスト | `RT23003_値が空ならクレームを返さない` |

**手順**

1. 利用者 : usd1 を空、usd2 だけ入れる
1. profile と address を要求して /userinfo を呼ぶ

**検証（合否を判定する）**

- 空の name は返らない（キーごと出さない）
- 入っている address.locality は返る

## RT-230.4 Discovery の claims_supported に、対応付けたクレームが載る

| | |
|---|---|
| 観点 | **固定の一覧にすると、設定と食い違う**（#228 の 13 : profile / address のクレームが`claims_supported` に無かった）。**対応付けから作れば、設定を変えても追随する。**`address.<副フィールド>` は、クレームとしては `address` ひとつにまとめる。 |
| 根拠 | OIDC Discovery / #228 / #230 |
| テスト | `RT23004_claims_supportedが対応付けから作られる` |

**手順**

1. Discovery を読む

**検証（合否を判定する）**

- name が載る（対応付けたので）
- preferred_username が載る
- address が載る（副フィールドではなく address）
- address.locality は載らない（クレーム名ではない）
- 元からの項目（sub / email）も残る

**観測（判定しない）**

- claims_supported
  - 対応付けと固定の項目の合成。

## RT-231.1 認可コードを返す応答に、iss（発行者）が付く

| | |
|---|---|
| 観点 | **RP が複数の IdP を使うとき、応答の取り違えを誘う攻撃（Mix-Up）がある。**RP は `iss` を見て、**自分が要求した IdP からの応答か**を確かめられる。以前は付けていなかったので、対策が RP 側任せだった。 |
| 根拠 | RFC 9207 §2 / #231 |
| テスト | `RT231_01_成功の認可応答にissが付く` |

**手順**

1. Discovery の issuer を読む
1. 認可コードを要求する

**検証（合否を判定する）**

- 認可コードが返る
- 応答の iss が Discovery の issuer と一致する

**補足**

- issuer = https://ssoauth.opentouryo.com

## RT-231.2 エラーを返す応答にも、iss が付く

| | |
|---|---|
| 観点 | **エラーも取り違えの対象になる。** RFC 9207 §2 は、**成功・失敗のどちらの認可応答にも** `iss` を含めることを求めている。エラーだけ付けないと、RP は「どの IdP が断ったのか」を確かめられない。 |
| 根拠 | RFC 9207 §2 / RFC 6749 §4.1.2.1 / #231 |
| テスト | `RT231_02_失敗の認可応答にもissが付く` |

**手順**

1. Discovery の issuer を読む
1. 未知の response_type で認可を要求する（RP へエラーが返る）

**検証（合否を判定する）**

- RP へリダイレクトで返る
- エラーは unsupported_response_type
- エラー応答の iss が Discovery の issuer と一致する

## RT-231.3 JARM（response_mode=query.jwt）では、平文の iss を付けない（JWT の中に入っている）

| | |
|---|---|
| 観点 | **JARM は応答を認可サーバの署名付き JWT に包む。**その JWT に `iss` が入っており、**署名で守られている分だけ強い。**平文の `iss` を重ねて付ける必要はない。 |
| 根拠 | JARM / RFC 9207 §2 / #231 |
| テスト | `RT231_03_JARMでは平文のissを付けない` |

**手順**

1. Discovery の issuer を読む
1. response_mode=query.jwt で認可を要求する

**検証（合否を判定する）**

- response（JWT）が返る
- 平文の iss は付かない
- JWT の中の iss が Discovery の issuer と一致する

## RT-231.4 Discovery が authorization_response_iss_parameter_supported: true を広告する

| | |
|---|---|
| 観点 | **RP は Discovery を見て、`iss` を確かめる処理を有効にする。**広告していなければ、対応していても使われない。 |
| 根拠 | RFC 9207 §3 / #231 |
| テスト | `RT231_04_Discoveryがissの対応を広告する` |

**手順**

1. GET /.well-known/openid-configuration

**検証（合否を判定する）**

- authorization_response_iss_parameter_supported が boolean の true

## RT-231.5 response_mode=form_post の応答にも、iss が hidden で付く

| | |
|---|---|
| 観点 | **返し方を変えても、Mix-Up への守りは同じだけ要る。**`iss` を付けているのは URL を組む経路だけで、**自動送信フォームで返すときは抜けていた**（Discovery は対応を広告しているのに）。 |
| 根拠 | RFC 9207 §2 / OAuth 2.0 Form Post Response Mode §2 / #252 |
| テスト | `RT231_05_form_postの認可応答にもissが付く` |

**手順**

1. Discovery の issuer を読む
1. response_mode=form_post で認可を要求する

**検証（合否を判定する）**

- リダイレクトしない（自動送信フォームを返す）
- code を hidden で送る
- iss を hidden で送る（Discovery の issuer と一致）

**補足**

- issuer = https://ssoauth.opentouryo.com

## RT-231.6 JARM（response_mode=form_post.jwt）では、平文の iss を付けない

| | |
|---|---|
| 観点 | **JARM は応答を署名付き JWT に包む。** その JWT に `iss` が入っており、**署名で守られている分だけ強い。** 平文の `iss` を重ねて付ける必要はない。**query.jwt（RT-231.3）と同じ規則が、form_post.jwt にも掛かること**を確かめる。 |
| 根拠 | JARM / RFC 9207 §2 / #252 |
| テスト | `RT231_06_form_post_jwtでは平文のissを付けない` |

**手順**

1. Discovery の issuer を読む
1. response_mode=form_post.jwt で認可を要求する

**検証（合否を判定する）**

- response（JWT）を hidden で送る
- 平文の iss は付かない
- JWT の中の iss が Discovery の issuer と一致する

## RT-232.1 Discovery が end_session_endpoint を広告する

| | |
|---|---|
| 観点 | **RP は Discovery だけを見てログアウトの口を知る。**実装していても広告しなければ、RP からは使えない（実装も広告も無い状態だった。D-1）。 |
| 根拠 | OpenID Connect RP-Initiated Logout 1.0 §2.1（REQUIRED） |
| テスト | `RT23201_end_session_endpointをDiscoveryが広告する` |

**手順**

1. end_session_endpoint を読む

**検証（合否を判定する）**

- end_session_endpoint が有る
- https である
- Front-Channel Logout も広告されている（#310 の段階 3）

**観測（判定しない）**

- 広告された URL
  - 設定キー OAuth2EndSessionEndpoint（既定 /end_session）で決まる。
- Session Management
  - **見送っている**（third-party cookie を読む仕組み。#310）。

## RT-232.2 id_token_hint 付きの GET で、サインアウトして post_logout_redirect_uri へ戻る

| | |
|---|---|
| 観点 | **RP 主導のログアウトの本筋。**id_token_hint で要求元が確かめられるので、**確認画面を挟まずに**ログアウトし、登録された戻り先へ state を添えて返す。 |
| 根拠 | RP-Initiated Logout 1.0 §2 / §3 |
| テスト | `RT23202_id_token_hintつきのGETでログアウトしRPへ戻る` |

**手順**

1. ログアウト要求を送る
1. サインアウトされたことを確かめる

**検証（合否を判定する）**

- 前提: サインインしている
- HTTP 302
- 登録された戻り先へ返す
- state をそのまま返す
- iss は付けない（認可応答ではない）
- セッションが消えている

**補足**

- **id_token は、`TestClient_4` に認可コード フローで発行したもの**を使う（`scope=openid`）。このクライアントには `post_logout_redirect_uri` が登録されている。

## RT-232.3 POST でもログアウト要求を受ける

| | |
|---|---|
| 観点 | **GET と POST の両方を受けることが MUST。**GET しか受けないと、id_token_hint が長い（URL 長の上限に当たる）ときにRP はログアウトできない。 |
| 根拠 | RP-Initiated Logout 1.0 §2（MUST） |
| テスト | `RT23203_POSTでもログアウトを受ける` |

**手順**

1. ログアウト要求を送る

**検証（合否を判定する）**

- HTTP 302
- 登録された戻り先へ返す
- state をそのまま返す
- セッションが消えている

**補足**

- **id_token は、`TestClient_4` に認可コード フローで発行したもの**を使う（`scope=openid`）。このクライアントには `post_logout_redirect_uri` が登録されている。

## RT-232.4 登録と完全一致しない post_logout_redirect_uri へは戻さない

| | |
|---|---|
| 観点 | **戻り先は、オープン リダイレクタになりうる。**登録値と完全一致しなければ戻してはならない（§3）。**仕様が exactly match と書いているので、正規化せずそのまま比較している。****`redirect_uri` の照合も、いまは同じ単純文字列比較である**（#263 で揃えた。それまではあちらだけ大文字小文字を無視していた。C-10）。 |
| 根拠 | RP-Initiated Logout 1.0 §3（MUST）／§4 |
| テスト | `RT23204_登録と一致しないpost_logout_redirect_uriへは戻さない` |

**手順**

1. 登録されていない URL を指定する
1. 大文字小文字だけが違う URL を指定する

**検証（合否を判定する）**

- HTTP 200（確認画面。リダイレクトしない）
- その URL へは飛ばさない
- セッションは残っている（勝手にログアウトしない）
- HTTP 200（完全一致でないので戻さない）

**補足**

- **id_token は、`TestClient_4` に認可コード フローで発行したもの**を使う（`scope=openid`）。このクライアントには `post_logout_redirect_uri` が登録されている。
- **完全一致にしている。** 大文字小文字を無視すると、登録と違う URL へ戻すことになる（§3 は exactly match）。

## RT-232.5 id_token_hint が無ければ、利用者に確認してからログアウトする

| | |
|---|---|
| 観点 | **確認なしに応じると、誰でも他人をログアウトさせられる**（§6 : DoS の手段）。id_token_hint が無い要求は、要求元が確かめられないので**確認しなければならない**（§2 の MUST）。 |
| 根拠 | RP-Initiated Logout 1.0 §2（MUST）／§6 |
| テスト | `RT23205_id_token_hintが無ければ確認してからログアウトする` |

**手順**

1. id_token_hint を付けずに要求する
1. 確認画面で「はい」を押す

**検証（合否を判定する）**

- HTTP 200（確認画面）
- まだサインアウトしていない
- HTTP 302（自サイトへ戻る）
- サインアウトされた

## RT-232.6 client_id が id_token_hint の aud と一致しなければ、要求として扱わない

| | |
|---|---|
| 観点 | **両方来ているなら、一致を確かめることが MUST**（§2）。一致を見ないと、**他のクライアントに発行された id_token で**自分の戻り先へ戻させることができてしまう。 |
| 根拠 | RP-Initiated Logout 1.0 §2（MUST） |
| テスト | `RT23206_client_idがid_tokenのaudと違えば断る` |

**手順**

1. 食い違う client_id を添えて要求する
1. 壊れた id_token_hint も同じ扱いになることを確かめる

**検証（合否を判定する）**

- HTTP 200（確認画面。リダイレクトしない）
- セッションは残っている
- HTTP 200（500 にしない）

**補足**

- **id_token は、`TestClient_4` に認可コード フローで発行したもの**を使う（`scope=openid`）。このクライアントには `post_logout_redirect_uri` が登録されている。
- **JWT でない値でも 500 にしない**（#241 と同じ扱い）。id_token_hint は署名検証の前に payload を読む必要がある。

## RT-232.7 サインインしていなくても、ログアウト要求はエラーにしない

| | |
|---|---|
| 観点 | **ログアウト要求は冪等である**（§4）。「その RP でログインしていない」ことは**エラーではない**と明記されている。RP は、OP 側の状態を知らずにログアウトを要求できる。 |
| 根拠 | RP-Initiated Logout 1.0 §4 |
| テスト | `RT23207_サインインしていなくてもエラーにしない` |

**手順**

1. 先に自サイトからサインアウトする
1. その状態でログアウト要求を送る

**検証（合否を判定する）**

- サインアウトできた
- HTTP 302（エラーにしない）
- 登録された戻り先へ返す
- state をそのまま返す

**補足**

- **id_token は、`TestClient_4` に認可コード フローで発行したもの**を使う（`scope=openid`）。このクライアントには `post_logout_redirect_uri` が登録されている。
- **確認画面は出さない。** 消すセッションが無いので、確認を求める意味が無い（§4 : エラーでもない）。

## RT-232.8 アプリ同梱の自己テスト（Starters）のボタンから、ログアウトを試せる

| | |
|---|---|
| 観点 | **手で試せる口を、他のフローと同じ場所に置く。**この画面は id_token を持たないので、**確認画面の経路**（§2 の MUST）を通る。`id_token_hint` 付きの経路は `RT-232.9` で見る。 |
| 根拠 | RP-Initiated Logout 1.0 §2 ／ #232 |
| テスト | `RT23208_自己テストのボタンから確認画面まで進める` |

**手順**

1. ボタンを押す
1. 飛び先（/end_session）を開く
1. 確認画面で「はい」を押す

**検証（合否を判定する）**

- HTTP 302
- Discovery が広告する end_session_endpoint へ飛ばす
- HTTP 200（確認画面）
- まだサインアウトしていない
- HTTP 302
- サインアウトされた

## RT-232.9 認可コード フローの結果画面から、id_token_hint 付きでログアウトできる

| | |
|---|---|
| 観点 | **取得した id_token をそのまま `id_token_hint` に使える**ことを、画面の側から確かめる。`RT-232.2` は要求の組み立てをテストが行うが、ここは**画面が出しているフォーム**をそのまま送る（自己テストの口が壊れていないこと）。 |
| 根拠 | RP-Initiated Logout 1.0 §2 / §3 ／ #232 |
| テスト | `RT23209_認可コードの結果画面からid_token_hintつきでログアウトできる` |

**手順**

1. 自己テストで認可コード フローを通し、結果画面まで進む
1. 画面が出しているログアウトのフォームを確かめる
1. そのフォームを送る

**検証（合否を判定する）**

- 結果画面が開く（HTTP 200）
- フォームの宛先が end_session_endpoint である
- id_token_hint に id_token が入っている
- 戻り先が test_self_logout の解決先と一致する
- state を返す
- サインアウトされた

**観測（判定しない）**

- 戻り先
  - **登録（post_logout_redirect_uri）が有る**ので、確認なしで RP へ戻った。

## RT-232.10 openid が無いフローの結果画面は、戻り先を送らず、理由を表示する

| | |
|---|---|
| 観点 | **`scope` に `openid` が無ければ `id_token` は発行されない**（自己テストの `Test Authorization Code Flow` は `openid` を付けない）。`id_token_hint` を送れないので、**戻り先を送っても仕様上戻せない**（§3）。画面が戻り先を送ってしまうと、押すたびに`post_logout_redirect_uri requires id_token_hint.` になる。**送らずに、理由を画面に出す。** |
| 根拠 | RP-Initiated Logout 1.0 §2 / §3 ／ #232 |
| テスト | `RT23210_openidが無いフローでは戻り先を送らず理由を出す` |

**手順**

1. 自己テストを通し、結果画面まで進む
1. 画面が出しているものを確かめる
1. それでもログアウトはできる（確認画面の経路）

**検証（合否を判定する）**

- 結果画面が開く（HTTP 200）
- id_token_hint に id_token が載らない
- 戻り先（post_logout_redirect_uri）を送らない
- 理由を画面に出す
- HTTP 200（確認画面）
- 確認すればログアウトする（HTTP 302）
- サインアウトされた

**補足**

- **Razor の分岐は実行時にコンパイルされる**ので、この経路（id_token が無い側）も叩いておく。ビルドでは確かめられない。

## RT-233.1 /ciba_authz に request（署名付き JWT）を直接送ると、CIBA が成立する

| | |
|---|---|
| 観点 | **CIBA Core が定めている送り方**（§7.1.1 : 署名した認証要求を request パラメタで POST）。以前は /ros に預けた request_uri しか受け付けておらず、これは CIBA Core に無い独自拡張だった。**標準の CIBA クライアントが繋がるかどうか**を、ここで見る。 |
| 根拠 | CIBA Core §7.1.1 / #233 |
| テスト | `RT23301_requestを直接送ってCIBAが成立する` |

**手順**

1. 利用者 : 認証デバイスを登録する（POST /SetDeviceToken）
1. クライアント : request に署名付き JWT を入れて POST /ciba_authz
1. サーバ → 認証デバイス : プッシュ通知を受け取る（送信箱）
1. 利用者 : 認証デバイスで「許可」を押す（POST /ciba_result、result=true）
1. クライアント : ポーリングしてトークンを取る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 認証リクエスト : HTTP 200
- auth_req_id が返る
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- request に入れた binding_message が載る
- 返答 : HTTP 200
- access_token が返る

**補足**

- **/ros を一度も呼んでいない。** 認証要求は request で直接渡している。

## RT-233.2 request と request_uri の両方を送ると、request が使われる

| | |
|---|---|
| 観点 | **後方互換のため request_uri の受け口を残す**ので、両方が届き得る。そのとき**どちらが効くかを決めておく**（仕様にある request を優先）。決めていないと、実装によって結果が変わる。 |
| 根拠 | CIBA Core §7.1.1 / #233 |
| テスト | `RT23302_両方あればrequestを優先する` |

**手順**

1. 利用者 : 認証デバイスを登録する
1. /ros に別の binding_message の要求を預けて、request_uri を得る
1. クライアント : request と request_uri の両方を入れて POST /ciba_authz
1. プッシュ通知の binding_message を見る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 認証リクエスト : HTTP 200
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- request 側の binding_message が届く（request_uri 側ではない）

## RT-233.3 署名が壊れている request は、認証要求として受け付けない

| | |
|---|---|
| 観点 | **request は署名だけがクライアントの証明**である（/ciba_authz は HTTP のクライアント認証を行わない）。署名を確かめずに中身を信じると、誰でも他人のクライアントを名乗れる。**利用者に通知を送る前に断る**こと。 |
| 根拠 | CIBA Core §7.1.1 / §13 / #233 |
| テスト | `RT23303_署名が壊れたrequestを断る` |

**手順**

1. 正しい request を作り、署名の部分だけを書き換える
1. POST /ciba_authz

**検証（合否を判定する）**

- auth_req_id を返さない（利用者へ通知しない）
- HTTP 400
- エラーは invalid_request

## RT-233.4 request も request_uri も無い認証要求は、invalid_request で断る

| | |
|---|---|
| 観点 | **受け口を 2 つにしたので、「どちらも無い」が新しい入口になる。**エラーの形（400 と invalid_request）が変わっていないことを見る。 |
| 根拠 | CIBA Core §13 / #233 |
| テスト | `RT23304_requestもrequest_uriも無ければ断る` |

**手順**

1. POST /ciba_authz（scope だけを入れ、request も request_uri も入れない）

**検証（合否を判定する）**

- HTTP 400
- エラーは invalid_request

## RT-234.1 aud が OP の Issuer Identifier でない認証要求は、invalid_request で断る

| | |
|---|---|
| 観点 | **CIBA Core §7.1.1 は、aud に OP の Issuer Identifier を入れることを MUST としている。**見ないと、**別の認可サーバ宛てに作られた要求**を、同じクライアントの鍵が登録されているこの IdP でも受け付けてしまう。以前は exp / nbf だけを見ており、aud は取り出してもいなかった。 |
| 根拠 | CIBA Core §7.1.1 / §13 / #234 の段階 1 |
| テスト | `RT23401_audがissuerでなければ断る` |

**手順**

1. Discovery から issuer を読む（テストに値を書かない）
1. aud に別の認可サーバの識別子を入れた request を送る

**検証（合否を判定する）**

- issuer が広告されている
- auth_req_id を返さない（利用者へ通知しない）
- HTTP 400
- エラーは invalid_request

**観測（判定しない）**

- issuer
  - **待ち受けている URL とは別の値**（設定キー IssuerId）。aud はこちらでなければならない。

**補足**

- **署名は正しい。** 正しい鍵で署名されていても、宛先が違えば受け付けない。

## RT-234.2 aud が入っていない認証要求は、invalid_request で断る

| | |
|---|---|
| 観点 | **CIBA Core §7.1.1 の必須クレーム**（aud / iss / exp / iat / nbf / jti）の 1 つ。欠落は、Open棟梁 が返す server_error ではなく invalid_request に読み替える（#196 と同じ扱い）。 |
| 根拠 | CIBA Core §7.1.1 / §13 / #234 の段階 1 |
| テスト | `RT23402_audが無ければ断る` |

**手順**

1. aud を入れずに request を作って送る

**検証（合否を判定する）**

- HTTP 400
- エラーは invalid_request

## RT-234.3 同じ認証要求（同じ jti）を送り直すと、invalid_request で断る

| | |
|---|---|
| 観点 | **CIBA Core §7.1.1 は jti を「署名した認証要求の一意な識別子」としている。**見ないと、**同じ要求 JWT を exp まで何度でも送り直せる**。`/ciba_authz` はクライアント認証をしないので（段階 3 で入れる）、要求を手に入れた者が、利用者に通知を繰り返し送れてしまう。`request_uri` の経路も同じで、`/ros` に預け直せば新しい参照を取れた。 |
| 根拠 | CIBA Core §7.1.1 / §13 / #234 の段階 2 |
| テスト | `RT23403_同じjtiの要求を二度は受け付けない` |

**手順**

1. 認証要求を 1 回送る
1. まったく同じ要求を、もう一度送る

**検証（合否を判定する）**

- 1 回目 : エラーは unknown_user_id（検証は通っている）
- 2 回目 : HTTP 400
- 2 回目 : エラーは invalid_request（jti は使用済み）
- 2 回目 : エラーが変わる（1 回目と同じ応答ではない）

**補足**

- **記録は、使い切りの記録の汎用の表 `UsedOnce`（名前の空間 `ciba-jti`）に持つ**（#587。以前は Request Object のストアに接頭辞付きのキーで相乗りしていた）。

## RT-234.4 クライアント認証の無い認証要求は、invalid_client（401）で断る

| | |
|---|---|
| 観点 | **CIBA Core §7.1 は、この口でのクライアント認証を MUST としている**（FAPI-CIBA は private_key_jwt を求める）。以前は署名だけで識別しており、`/token` や `/device_authz` と違って`ClientAuthentication` を呼んでいなかった。**署名が正しくても、資格情報が無ければ受け付けない。** |
| 根拠 | CIBA Core §7.1 / §13 / #234 の段階 3 |
| テスト | `RT23404_クライアント認証が無ければ断る` |

**手順**

1. 資格情報を付けずに POST /ciba_authz
1. 誤った client_secret で POST /ciba_authz

**検証（合否を判定する）**

- auth_req_id を返さない（利用者へ通知しない）
- HTTP 401
- エラーは invalid_client
- WWW-Authenticate が付く（RFC 6749 §5.2）
- HTTP 401
- エラーは invalid_client

## RT-234.5 自分の資格情報で認証し、他人の client_id を iss にした要求は断る

| | |
|---|---|
| 観点 | **認証を入れただけでは足りない。**CIBA Core §7.1.1 は `iss` を「クライアントの client_id」と定めている。**これを確かめないと、自分の資格情報で認証して、他人の要求を代わりに送れる**（要求の署名は、その他人の鍵で正しく検証できてしまう）。 |
| 根拠 | CIBA Core §7.1 / §7.1.1 / #234 の段階 3 |
| テスト | `RT23405_認証したクライアントとissが違えば断る` |

**手順**

1. CIBA クライアントの鍵で、正しく署名した要求を作る
1. 別のクライアントの資格情報で認証して送る

**検証（合否を判定する）**

- auth_req_id を返さない（利用者へ通知しない）
- HTTP 400
- エラーは invalid_request

**補足**

- **認証そのものは通っている**（資格情報は正しい）。断っているのは、認証したクライアントと要求の iss が違うため。

## RT-237.1 form-urlencode した Basic で、記号を含む client_secret のクライアントが認証できる

| | |
|---|---|
| 観点 | **RFC 6749 §2.3.1 に従うクライアントが認証できない**という不整合だった。秘密が base64（`+` `/` `=` を含む）で生成されることは普通にあるため、**仕様どおりに送る相手ほど繋がらない**という状態になっていた（#237）。 |
| 根拠 | RFC 6749 §2.3.1 / Appendix B |
| テスト | `RT23701_符号化したBasicで記号を含む秘密のクライアントが認証できる` |

**手順**

1. POST /token に、符号化した Basic（Authorization ヘッダ）で client_credentials を送る

**検証（合否を判定する）**

- HTTP 200
- エラーにならない
- access_token が返る

**補足**

- 秘密は `+` `/` `=` を含む。符号化すると `%2B` `%2F` `%3D` になるので、**復号しないと一致しない**。

## RT-237.2 符号化しない Basic でも、記号を含む client_secret のクライアントが認証できる

| | |
|---|---|
| 観点 | **符号化しないクライアントは配備済みである**（Open棟梁 の従来のクライアントを含む）。復号だけを入れると、そちらが繋がらなくなる。**復号後で認証できなければ復号前の値でも照合する**ことで、どちらも受ける（#237）。**この照合（OpenTouryo#634 の H-3）は、Open棟梁 4.0 で既定ではやめる**（OpenTouryo#645）。**4.0 に上げたら、このケースは落ちる**（期待を変えること）。 |
| 根拠 | RFC 6749 §2.3.1 |
| テスト | `RT23702_符号化しないBasicでも認証できる` |

**手順**

1. POST /token に、符号化しない Basic で client_credentials を送る

**検証（合否を判定する）**

- HTTP 200
- エラーにならない
- access_token が返る

**補足**

- この秘密は `+` を含むので、**復号すると空白に変わる**（`WebUtility.UrlDecode`）。つまり復号後の値では一致せず、**復号前で照合して初めて通る**。ここが通ることが、互換が保たれている証拠になる。**Open棟梁 4.0 で既定ではやめる**（OpenTouryo#645）。

## RT-237.3 client_secret に `:` だけを含む場合、符号化してもしなくても認証できる

| | |
|---|---|
| 観点 | **Basic は最初の `:` で `id` と秘密に分ける**（`:` を含められないのは user-id の側だけ）ので、**符号化しなくても、`:` を含む秘密を送れる。** 符号化した側は復号で通る（#237）。**この秘密は英数字と `:` だけ**なので、**復号前の値での照合には頼らない**（Open棟梁 4.0 でも変わらない）。**Open棟梁 #643 で分け方が直った**（以前は 3 つに割れて読めなかった）。 |
| 根拠 | RFC 6749 §2.3.1 / RFC 7617 §2 |
| テスト | `RT23703_コロンだけを含む秘密は符号化してもしなくても通る` |

**手順**

1. 符号化した Basic（`:` は `%3A` になる）
1. 符号化しない Basic（`:` がそのまま載る）

**検証（合否を判定する）**

- HTTP 200
- access_token が返る
- HTTP 200
- access_token が返る

**補足**

- **最初の `:` で分ける**ので、秘密は `e2e:abcd` のまま読める（RFC 7617 §2）。**復号しても同じ値**なので、復号後の値で一致する。**Open棟梁 #643 より前は、ヘッダが 3 つに割れて断っていた**。

## RT-237.4 client_secret に `:` と `+` を含む場合、符号化すれば通る。符号化しなくても、復号前の値の照合で通る

| | |
|---|---|
| 観点 | **符号化すれば通る。符号化しなくても、復号前の値の照合（OpenTouryo#634 の H-3）で通る。****この照合は、Open棟梁 4.0 で既定ではやめる**（OpenTouryo#645）。**4.0 に上げたら (2) は落ちる**（期待を変えること）。`:` の分け方は `RT-237.3` が測る。 |
| 根拠 | RFC 6749 §2.3.1 / RFC 7617 §2 |
| テスト | `RT23704_コロンと記号を含む秘密は符号化しなくても復号前の照合で通る` |

**手順**

1. 符号化した Basic（`:` は `%3A`、`+` は `%2B` になる）
1. 符号化しない Basic（`:` と `+` がそのまま載る）

**検証（合否を判定する）**

- HTTP 200
- access_token が返る
- HTTP 200
- access_token が返る

**補足**

- **`+` は復号で空白に変わる**ので、復号後の値（`e2e:ab cd`）では一致しない。**復号前の値（`e2e:ab+cd`）で照合して通る**（H-3）。**Open棟梁 4.0 で既定ではやめる**（OpenTouryo#645）。

## RT-238.1 RFC 7523 §2.2 の client_assertion で、private_key_jwt のクライアント認証が通る

| | |
|---|---|
| 観点 | **仕様の名前は `client_assertion`**（＋ `client_assertion_type`）。この実装は `assertion` だけを読んでいたため、**仕様に従うクライアントは private_key_jwt で認証できなかった**（#238）。Open棟梁 の PAR / CIBA のクライアント（OpenTouryo#592）は `client_assertion` を送る。 |
| 根拠 | RFC 7523 §2.2 / RFC 9126 §2 / #238 |
| テスト | `RT23801_client_assertionでparに預けられる` |

**手順**

1. client_assertion（PS256）を作り、client_assertion_type を添えて POST /par

**検証（合否を判定する）**

- HTTP 201（RFC 9126 §2.2）
- request_uri が返る

**補足**

- **client_secret は送っていない。** 署名したアサーションだけで認証している。

## RT-238.2 従来の名前（assertion）でも、private_key_jwt のクライアント認証が通る

| | |
|---|---|
| 観点 | **Open棟梁 の既存のクライアントは `assertion` を送る**（`GetAccessTokenByCodeAsync` の private_key_jwt）。名前を仕様に合わせるだけだと、**既存のクライアントが繋がらなくなる。**`client_assertion` を優先し、**無ければ `assertion` も読む。** |
| 根拠 | RFC 7523 §2.2 / #238 |
| テスト | `RT23802_従来のassertionでも通る` |

**手順**

1. assertion（従来の名前）で POST /par

**検証（合否を判定する）**

- HTTP 201
- request_uri が返る

## RT-238.3 client_assertion_type が仕様の値でなければ、クライアント認証を通さない

| | |
|---|---|
| 観点 | **RFC 7523 §2.2 は型を URN で定めている**（`urn:ietf:params:oauth:client-assertion-type:jwt-bearer`）。型が違うものを受け付けると、**別の種類のアサーションを取り違える**。**省略されていれば受ける**（この実装は従来、型を見ていなかったため）。 |
| 根拠 | RFC 7523 §2.2 / #238 |
| テスト | `RT23803_client_assertion_typeが違えば断る` |

**手順**

1. client_assertion_type に別の URN を入れて POST /par

**検証（合否を判定する）**

- HTTP 401
- エラーは invalid_client
- request_uri は返らない

**補足**

- **型が違うときは「アサーション無し」として扱う**ので、クライアント認証の失敗（invalid_client）になる。

## RT-238.4 トークン エンドポイントでも、client_assertion で認証してトークンを得られる

| | |
|---|---|
| 観点 | **FAPI 2.0 は、クライアント認証を private_key_jwt か mTLS に限っている。**fapi2 の登録は client_secret を通さない（`FA-2.1`）ので、**この経路が通らないと、fapi2 のクライアントはトークンを得られない。** |
| 根拠 | RFC 7523 §2.2 / FAPI 2.0 / #238 |
| テスト | `RT23804_tokenでもclient_assertionが通る` |

**手順**

1. FAPI2 の自己テスト（PAR）で、request_uri 経路の code を得る
1. client_assertion を添えて、code をトークンに交換する（code_verifier も送る。#345）

**検証（合否を判定する）**

- HTTP 200
- access_token が返る

**観測（判定しない）**

- 応答
  - 切り分け用（値は伏せられる）。

**補足**

- **client_secret は送っていない**（fapi2 の登録は受け付けない）。`client_id` も送っていない（アサーションの `iss` から引く）。

## RT-239.1 refresh_token の更新を、private_key_jwt のクライアント認証で行える

| | |
|---|---|
| 観点 | **RFC 6749 §6 は、コンフィデンシャル クライアントの認証を求めている**が、方式は限定していない。**FAPI 2.0 は MTLS と private_key_jwt に限る**ので、ここが通らないと、**アクセス トークンが切れるたびに認可からやり直す**ことになる。`GrantRefreshTokenCredentials` は**引数にアサーションを持っていなかった**（#239）。 |
| 根拠 | RFC 6749 §6 / RFC 7523 §2.2 / FAPI 2.0 / #239 |
| テスト | `RT23901_refresh_tokenをprivate_key_jwtで更新できる` |

**手順**

1. 認可コード フローで refresh_token を得る（交換も client_assertion）
1. client_secret を送らず、client_assertion で更新する

**検証（合否を判定する）**

- HTTP 200
- access_token が返る

**補足**

- **client_id も送っていない。** アサーションの `iss` から引く（RFC 7523 §3）。refresh_token と発行先の結び付け（#188）も、その client_id で確かめられる。

## RT-239.2 トークンの失効（/revoke）を、private_key_jwt のクライアント認証で行える

| | |
|---|---|
| 観点 | **RFC 7009 §2.1 は「RFC 6749 §2.3 の資格情報を含める」としている**（＝トークン エンドポイントと同じ方式）。以前は `client_assertion` を読んでおらず、**秘密を持たないクライアントは失効できなかった。**失効できないと、**漏れたトークンを止める手段が無い。** |
| 根拠 | RFC 7009 §2.1 / RFC 7523 §2.2 / #239 |
| テスト | `RT23902_revokeをprivate_key_jwtで呼べる` |

**手順**

1. トークンを得る（交換も client_assertion）
1. client_assertion で POST /revoke
1. 失効したことを確かめる（/userinfo が 401）

**検証（合否を判定する）**

- HTTP 200（RFC 7009 §2.2）
- 失効後は 401

## RT-239.3 トークンの問い合わせ（/introspect）を、private_key_jwt のクライアント認証で行える

| | |
|---|---|
| 観点 | **RFC 7662 §2.1 は、この口に何らかの認可を求めている**（方法は決めていない。MPAS はトークン エンドポイントと同じクライアント認証にしている。#505）。以前は `client_assertion` を読んでおらず、**秘密を持たないクライアントは問い合わせできなかった。** |
| 根拠 | RFC 7662 §2.1 / RFC 7523 §2.2 / #239 |
| テスト | `RT23903_introspectをprivate_key_jwtで呼べる` |

**手順**

1. トークンを得る（交換も client_assertion）
1. client_assertion で POST /introspect

**検証（合否を判定する）**

- HTTP 200
- active が true

## RT-239.4 署名が壊れた client_assertion では、/revoke も /introspect も通らない

| | |
|---|---|
| 観点 | **受け口を増やしたら、そこが緩んでいないことも確かめる。**アサーションは署名だけがクライアントの証明なので、**検証せずに通すと、誰でも他人のトークンを失効できる。** |
| 根拠 | RFC 7009 §2.1 / RFC 7662 §2.1 / #239 |
| テスト | `RT23904_誤ったアサーションは断る` |

**手順**

1. 署名を壊した client_assertion を作る
1. POST /revoke
1. POST /introspect

**検証（合否を判定する）**

- /revoke : HTTP 401
- /revoke : エラーは invalid_client
- /introspect : HTTP 401
- /introspect : エラーは invalid_client

## RT-239.5 fapi2 の登録でも、非対称の証明なら refresh_token を使える

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced も FAPI 2.0 も refresh token を禁じていない。**以前は ClientModePolicy が認可コード以外を normal に限っていたため、**fapi1 / fapi2 は refresh_token を受け取れなかった**（MayUse が false なので発行もされない）。**client_secret では開かない**（FAPI は秘密ベースの認証を認めない）。 |
| 根拠 | FAPI 2.0 / RFC 6749 §6 / #239 の段階 3 |
| テスト | `RT23905_fapi2もrefresh_tokenを使える` |

**手順**

1. FAPI2 の自己テストで code を得て、client_assertion で交換する
1. client_assertion で refresh_token を更新する

**検証（合否を判定する）**

- fapi2 にも refresh_token が発行される
- HTTP 200
- access_token が返る
- 更新後も fapi クレームは登録どおり fapi2

**補足**

- **client_secret では通らない**（fapi2 は秘密を持たず、表も開いていない）。mTLS でも通る（同じ行に Mtls を置いた）。

## RT-241.1 /ros に JWT でない本文を渡しても、HTTP 400 で返す（500 にしない）

| | |
|---|---|
| 観点 | **処理されない例外は、JSON でない本文（開発モードでは例外の平文）を返す**ので、RP は何が起きたか読めない（#196 / #210 と同じ理由）。公開鍵を引くために**署名検証の前に payload を読む**必要があり、そこが外から来た文字列で壊れていた（#241）。 |
| 根拠 | RFC 6749 §5.2 / #196 / #210 / #241 |
| テスト | `RT24101_rosにJWTでない本文を渡しても500にしない` |

**手順**

1. `.` が無い文字列
1. `.` はあるが Base64URL でない文字列
1. JSON がオブジェクトでない JWT

**検証（合否を判定する）**

- HTTP 400
- HTTP 400
- HTTP 400

## RT-241.2 client_assertion が JWT でなければ、クライアント認証の失敗（401）で返す

| | |
|---|---|
| 観点 | **`client_assertion` は #238 / #239 で受け口が増えた**（`/token` の各グラント・`/par`・`/ciba_authz`・`/revoke`・`/introspect`）。**どの口からでも 500 に落とせる**状態だったので、**アサーション無しとして扱い**、認証失敗にする（`client_assertion_type` が誤りのときと同じ扱い。#238）。 |
| 根拠 | RFC 7523 §2.2 / RFC 6749 §5.2 / #241 |
| テスト | `RT24102_client_assertionにJWTでない値を渡しても500にしない` |

**手順**

1. `.` が無い文字列を client_assertion に入れる
1. トークン エンドポイント（refresh_token グラント）でも同じ

**検証（合否を判定する）**

- /revoke : HTTP 401
- /revoke : エラーは invalid_client
- /introspect : HTTP 401
- /introspect : エラーは invalid_client
- /token : HTTP 401
- /token : エラーは invalid_client

## RT-241.3 iss が無い・未登録のクライアントを指す client_assertion も、401 で返す

| | |
|---|---|
| 観点 | **公開鍵は `iss` で引く**ので、`iss` が無ければ引けない（以前は辞書の参照で例外）。**未登録のクライアントでは登録値が空**で、それを Base64URL として復号しようとして例外になっていた（**空かどうかを確かめる前に復号していた**）。 |
| 根拠 | RFC 7523 §3 / #241 |
| テスト | `RT24103_issが無いか未登録でも500にしない` |

**手順**

1. iss の無い JWT
1. 未登録の client_id を iss にした JWT

**検証（合否を判定する）**

- HTTP 401
- エラーは invalid_client
- HTTP 401
- エラーは invalid_client

**補足**

- **登録の値が壊れている場合も同じ扱い**（運用の誤りだが、要求の側から区別できないので認証失敗にする）。

## RT-243.1 jti が長くても、使い切りの記録ができる（HTTP 500 にならない）

| | |
|---|---|
| 観点 | **`jti` はクライアントが決める値で、長さの上限が無い。**記録先（`RequestObject.Urn`）は **38 文字**なので、`jti` をそのままキーに繋いでいると **DB ストアで書き込みが失敗し、HTTP 500** になっていた（#243。`mem` は辞書なので桁の制限が無く、`RT-234.3` では現れなかった）。**キーを固定長の要約にして**、長さに依らず記録できるようにした。 |
| 根拠 | CIBA Core §7.1.1 / #234 の段階 2 / #243 |
| テスト | `RT24301_長いjtiでも使い切りが効く` |

**手順**

1. 長い jti の認証要求を 1 回送る
1. まったく同じ要求を、もう一度送る

**検証（合否を判定する）**

- 1 回目 : HTTP 400（500 にしない）
- 1 回目 : エラーは unknown_user_id（検証は通っている）
- 2 回目 : HTTP 400
- 2 回目 : エラーは invalid_request（jti は使用済み）

**補足**

- **このテストは `mem` でも通るが、意味があるのは DB ストア**（`-UserStoreType sql` など）。`mem` は桁の制限が無いため、直す前でも通ってしまう。#243 の再発は、ストアを変えた通しで捕まる。

## RT-245.1 `/par` に預けた request_uri は `/ciba_authz` では使えず、CIBA の request は `/par` に預けられない

| | |
|---|---|
| 観点 | **`/ros` と `/par` は、保存先（`RequestObjectProvider`）と `urn:` の名前空間を共有している**（どちらも GUID キーで `urn:…` を返す）。**口をまたいで参照を持ち込めないことを、テストで固定する**（#245 の段階 2）。いまは `/par` が**認可リクエストとして検証する**ので CIBA の要求は預けられないが、**それは検証の副作用で、設計上の分離ではない。** |
| 根拠 | RFC 9126 / CIBA Core §7.1.1 / #245 の段階 2 |
| テスト | `RT24501_request_uriは預けた口でしか使えない` |

**手順**

1. /par に認可要求を預けて request_uri を得る
1. その request_uri を /ciba_authz に渡す
1. 逆向き : CIBA の request（ES256）を /par に預ける

**検証（合否を判定する）**

- request_uri が返る
- auth_req_id を返さない（利用者へ通知しない）
- request_uri を返さない

**観測（判定しない）**

- /ciba_authz の応答
  - **認可リクエストの参照は、CIBA の認証要求として成立しない。**エラー コードは実装の都合で決まるため、観察として残す。
- /par の応答
  - **CIBA の認証要求は、認可リクエストの検証を通らない**（`response_type` などが無い）。

**補足**

- **保存先が同じでも、口をまたいだ参照は成立しない**ことを、この 2 方向で押さえた（#245 の段階 2）。

## RT-245.2 改竄した認可コードと、他クライアントに発行された認可コードは、トークンに交換できない

| | |
|---|---|
| 観点 | **使用済み（`TC-2.2` / `RT-186.4`）と期限切れ（`RT-188.1`）は測っていたが、改竄と「他人のコード」は測っていなかった**（#245 の段階 2）。コードは**発行先のクライアントに紐づく**（RFC 6749 §4.1.3 : 認証したクライアントに発行されたものであることを確かめる）。 |
| 根拠 | RFC 6749 §4.1.3 / §5.2（invalid_grant）/ #245 の段階 2 |
| テスト | `RT24502_改竄した認可コードと他クライアントの認可コードは使えない` |

**手順**

1. 1 文字だけ書き換えたコードは交換できない
1. 別のクライアントの資格情報では交換できない
1. その試行で、コードは失効している
1. （対照）本来のクライアントが、自分のコードを 1 度出せば交換できる

**検証（合否を判定する）**

- トークンを発行しない
- エラーは invalid_grant
- トークンを発行しない
- エラーは invalid_grant
- トークンが返る

**観測（判定しない）**

- 本来のクライアントが同じコードを出したときの応答
  - **他のクライアントが提示した時点で、コードは消えている。**`Receive` が照合の**前に**削除するため。**これは安全側の振る舞いで、RFC 6819 §5.2.1.1 / OAuth 2.1 §4.1.3 が求める「誤用されたコードの失効」に当たる**（コードを提示できるのは、既にコードを握っている者だけなので、これで正当な利用者が害を受ける経路は無い）。利用者は認可をやり直せばよい。

**補足**

- **「壊したら通らない」だけでは足りない。**(4) の対照が無いと、**壊し方に関係なく全部落ちている**状態と区別できない。

## RT-245.3 code_challenge を送った認可の code は、code_verifier が無ければトークンに交換できない

| | |
|---|---|
| 観点 | **不一致（`TC-2.4`）は測っていたが、欠落は測っていなかった**（#245 の段階 2）。**欠落を通してしまうと、PKCE を付けた意味が無くなる**（横取りしたコードは、検証子を知らなくても使えてしまう）。 |
| 根拠 | RFC 7636 §4.6 / RFC 6749 §5.2（invalid_grant）/ #245 の段階 2 |
| テスト | `RT24503_code_verifierの欠落は拒否される` |

**手順**

1. code_challenge（S256）を付けて認可コードを取る
1. code_verifier を送らずに交換する
1. （対照）正しい code_verifier なら交換できる
1. パブリック クライアント（client_secret 無し）では、そもそも認証が通らない

**検証（合否を判定する）**

- トークンを発行しない
- エラーは invalid_grant
- トークンが返る
- トークンを発行しない

**観測（判定しない）**

- パブリック クライアントの応答
  - **`client_secret` も証明書も無いので、クライアント認証そのものが通らない**（`invalid_client`）。つまり**パブリック クライアントは、PKCE 以外に交換の手段が無い。****この項の影響は、秘密や鍵・証明書を持つクライアントに限られる**（C-22 の「影響」の根拠。実測で押さえておく）。

## RT-245.4 登録値とパスの大文字小文字が違う redirect_uri は、認可応答を返さない

| | |
|---|---|
| 観点 | **未登録（`TC-1.3`）は測っていたが、「似ているが違う」は測っていなかった**（#245 の段階 2）。RFC 6749 §3.1.2 は**単純な文字列比較**を求めている（スキームとホストは大文字小文字を区別しないが、**パスは区別する**）。**緩い比較は、別のパスへコードを送る余地になる。****#263 で単純文字列比較に直した**（`StringComparison.Ordinal`）。それまでは `ToLower()` 同士で比べており、**認可コードが発行されていた**（C-10）。 |
| 根拠 | RFC 6749 §3.1.2 / RFC 3986 §6.2.2.1 / #245 の段階 2 |
| テスト | `RT24504_redirect_uriは大文字小文字まで一致しなければ通らない` |

**手順**

1. パスの大文字小文字を変えた redirect_uri で認可を要求する

**検証（合否を判定する）**

- 登録値とは違う値になっている（パスだけを変えた）
- 認可コードを発行しない
- その URI へリダイレクトしない

**観測（判定しない）**

- 応答
  - **redirect_uri が照合できないときは、その URI へエラーも返さない**（RFC 6749 §4.1.2.1。`TC-1.3` と同じ扱い）。

## RT-245.5 client_assertion の aud が違う・exp が切れていれば、クライアント認証を通さない

| | |
|---|---|
| 観点 | **署名の壊れ（`RT-239.4`）と JWT でない値（`RT-241.2`）、`iss` の不備（`RT-241.3`）は測っていたが、`aud` と `exp` は測っていなかった**（#245 の段階 2）。**`aud` を見ないと、他のサーバへ送ったアサーションを転用できる**（RFC 7523 §3 は `aud` の検証を求めている）。 |
| 根拠 | RFC 7523 §3 / RFC 6749 §5.2（invalid_client）/ #245 の段階 2 |
| テスト | `RT24505_client_assertionのaud違いとexp切れは通らない` |

**手順**

1. aud が別のサーバを指すアサーションで client_credentials を要求する
1. exp が切れたアサーションで要求する
1. （対照）aud と exp が正しいアサーションなら通る

**検証（合否を判定する）**

- トークンを発行しない
- エラーは invalid_client
- HTTP 401
- トークンを発行しない
- エラーは invalid_client
- トークンが返る

## RT-245.6 自己テストの「FAPI1 PC, PKCE」は、S256 で計算した値を S256 と宣言する

| | |
|---|---|
| 観点 | **壊れたパラメタを数えていて、自己テスト側の取り違えが 1 件出た**（#245 の段階 2）。**S256 で計算した `code_challenge` を `code_challenge_method=plain` と宣言していた**ため、トークン要求では `challenge == verifier` の比較になり、**このボタンは必ず失敗していた。****FAPI 1.0 Advanced は S256 を求める**ので、plain は宣言としても誤りである。**E2E が押していなかったボタン**なので、ここで固定する。 |
| 根拠 | RFC 7636 §4.2 / FAPI 1.0 Advanced §5.2.2 / #245 の段階 2 |
| テスト | `RT24506_FAPI1のPKCEボタンはS256を宣言する` |

**手順**

1. ボタンを押して、認可エンドポイントへのリダイレクト先を見る

**検証（合否を判定する）**

- 認可エンドポイントへ、request_uri（/ros に預けた Request Object）で送る

**観測（判定しない）**

- リダイレクト先

**補足**

- **宣言（S256）と値が噛み合っていることは、`RT-341.2` で、`code_verifier` を送った引き換えが通ることで確かめる**（plain と宣言していれば、challenge == verifier の比較になり通らない）。**以前は URL の `code_challenge_method` と `code_challenge` の長さを見ていた**（#498 で Request Object の中に移った）。

## RT-246.1 自己テストの PAR ボタンが、Open棟梁 のクライアントで /par に預け、その request_uri で認可できる

| | |
|---|---|
| 観点 | **#229 で実装した PAR を、この実装自身のクライアントが呼んでいなかった**（自己テストの FAPI2 は `/ros` を使っていた）。**自己テストは Open棟梁 のクライアント ライブラリを使う唯一の場**なので、ここを通すことが、クライアントとサーバの相互接続性の確認になる（#246）。**画面（Razor）は実行時コンパイル**なので、ビルドでは分からない。 |
| 根拠 | RFC 9126 / FAPI 2.0 / #229 / #246 |
| テスト | `RT24601_自己テストのPARボタンで預けて認可できる` |

**手順**

1. ボタンを押す（Open棟梁 のクライアントが /par に預ける）
1. 画面に、預けた結果が出ていることを確かめる
1. リンクを辿って、認可できることを確かめる
1. 結果画面が、トークンを取れていることを確かめる

**検証（合否を判定する）**

- HTTP 200（預けた結果の画面）
- request_uri が画面に出る
- クライアント認証が private_key_jwt である
- その request_uri で認可へ進むリンクが出る
- 認可コードが返る
- 結果画面が開く（HTTP 200）
- エラー画面ではない
- access_token が画面に出る

**補足**

- **トークン交換は private_key_jwt で行う**（#246）。FAPI 2.0 は MTLS と private_key_jwt の 2 つを認めており、**証明書の配置を前提にしない方**に寄せた。mTLS の経路は `FA-6` が測る。

## RT-246.2 自己テストの CIBA ボタンが、判定とその理由を画面に出す

| | |
|---|---|
| 観点 | **以前は `?ret=OK_ABNORMAL_END` という URL に移るだけだった。**`OK_` が接頭辞で、その後ろが判定という形なので、**可否が読めず、失敗した理由も出ていなかった**（#246 の 3-a）。**画面（Razor）は実行時コンパイル**なので、ビルドでは分からない。ここでは login_hint が **端末（device_token）を登録していない 2 人目の利用者**（tanaka_core）なので、**認証要求が受け付けられず ABNORMAL_END で終わるのが正しい。** |
| 根拠 | #246 の 3-a / 3-b |
| テスト | `RT24602_自己テストのCIBAボタンが判定と理由を画面に出す` |

**手順**

1. ボタンを押す（CIBA を通す）
1. 判定が画面に出ていることを確かめる
1. 失敗した理由が画面に出ていることを確かめる

**検証（合否を判定する）**

- HTTP 200（結果の画面）
- エラー画面ではない
- 判定が出る（端末が無いので ABNORMAL_END）
- `OK_` の接頭辞は付かない
- 理由（/ciba_authz が受け付けなかった）が出る
- 認証デバイスの登録と承認が要ることが書かれている

**補足**

- **net10.0 版の Razor は非 ASCII を数値文字参照で出す**ので、この確認は HTML の実体参照を戻してから行っている（net48 版はそのまま出す）。
- **承認まで通す経路（NORMAL_END）は、実機の認証デバイスが要るので目視で確かめる**（authentication_device/CHEATSHEET.md）。ここで測るのは、**判定と理由が画面に出ること**と、**端末が無い場合に待ち続けずに終わること**（#246 の 3-b）。

## RT-246.3 自己テストの Device AuthZ ボタンが、ポーリングの判定を画面に出す

| | |
|---|---|
| 観点 | **以前は `?ret=OK_NORMAL_END` という URL に移るだけだった**（CIBA と同じ形。#246 の 3-a）。`OK_` が接頭辞なので可否が読めず、ポーリングの実値も出ていなかった。**画面（Razor）は実行時コンパイル**なので、ビルドでは分からない。**承認まで通す経路を測れるのは、この流れだけである**（CIBA は実機の認証デバイスが要るため、`RT-246.2` は異常系しか測れない）。 |
| 根拠 | RFC 8628 §3.4 / §3.5 / #246 の 3-a / 3-b |
| テスト | `RT24603_自己テストのDeviceAuthZボタンが判定を画面に出す` |

**手順**

1. 機器 : ボタンを押して device_code と user_code を得る
1. 利用者 : 別の端末で user_code を入力して許可する
1. 機器 : [Start polling.] を押して、結果の画面を確かめる

**検証（合否を判定する）**

- HTTP 200（DeviceAuthZResponse 画面）
- user_code が画面に出る
- interval を hidden で持ち回す（RFC 8628 §3.5）
- 承認の画面へのリンクがある
- そのリンクが開く（HTTP 200）
- 検証画面が承認を受け付ける
- HTTP 200（結果の画面）
- エラー画面ではない
- 判定は NORMAL_END（承認済みなので通る）
- `OK_` の接頭辞は付かない
- トークンの応答が画面に出る
- ポーリングの回数が画面に出る

**補足**

- **承認済みなので 1 回で終わる。** 承認しなければ interval（既定 5 秒）ごとに問い合わせ、上限（60 秒）で打ち切って ABNORMAL_END になる（#246 の 3-b）。以前は `ExponentialBackoff(10, 5)` で、**間隔がサーバの interval と無関係**だった。

## RT-246.5 自己テストが、POST Binding で受け取ったアサーションを画面に出す

| | |
|---|---|
| 観点 | **署名の対象が Redirect Binding と違う**（クエリ文字列ではなく XML の中）。**自動送信フォームで戻る経路**も、同じ画面で見えるようにする（#246 の項目 3）。 |
| 根拠 | SAML 2.0 Bindings（HTTP-POST）/ #246 の項目 3 |
| テスト | `RT24605_SAMLのアサーションを画面に出す_Post` |

**手順**

1. 自己テストの SAML ボタンを押す（要求を組み立てて IdP へ）
1. IdP が応答（アサーション）を返す
1. SP の結果画面を確かめる

**検証（合否を判定する）**

- IdP のエンドポイントへ送られる
- 自動送信フォームで返る（action は SP）
- フォームに SAMLResponse がある
- HTTP 200（結果の画面）
- エラー画面ではない
- 判定は NORMAL_END
- 署名を検証できたことが出る
- Issuer の一致が出る
- バインディングが出る（POST（署名は XML の中）…）
- アサーションの XML が画面に出る
- 署名の要素も XML に出る
- 属性（NameID / NameIDFormat など）が表になって出る
- RelayState が送った state と一致する

**補足**

- **IdP は自動送信フォーム（`PostBinding` 画面）で返す。**テストは、そのフォームの hidden をそのまま POST している。

## RT-246.6 認可画面（同意）が「何を確かめる画面か」を出し、結果画面がクライアント認証の方式を出す

| | |
|---|---|
| 観点 | **#246 の項目 3 の残り 2 つ。**認可画面は押せても**何を確かめるのかが書かれておらず**、**どのクライアント認証でトークンを交換したのかも画面から分からなかった。**`prompt` / `max_age` は固定だったので、**効き方を試せなかった。****画面（Razor）は実行時コンパイル**なので、ビルドでは分からない。 |
| 根拠 | OIDC Core §3.1.2.1（prompt / max_age）/ #246 の項目 3 |
| テスト | `RT24606_認可画面に確かめる内容とpromptとmax_ageが出る` |

**手順**

1. prompt と max_age を選んで、認可コード フロー（OIDC）を始める
1. 認可画面（同意）に、確かめる内容が出ていることを確かめる
1. 同意して、結果画面にクライアント認証の方式が出ることを確かめる

**検証（合否を判定する）**

- 認可エンドポイントへ送られる
- 要求に prompt が乗る
- 要求に max_age が乗る（選んだ値）
- max_age が二重にならない
- HTTP 200（認可画面）
- 「この画面で確かめること」が出る
- なぜこの画面が出たかが書かれている
- prompt の値が出る
- max_age の値が出る
- 同意を記録することが書かれている
- 取り消しの場所が書かれている
- 認可コードが返る
- 結果画面が開く（HTTP 200）
- エラー画面ではない
- クライアント認証の方式が出る
- この経路は client_secret_basic である

**補足**

- **以前は「prompt=consent は無視される」と書いていた**（同意を記録しなかったため、毎回この画面になっていた。C-3）。**#272 の段階 2 で記録するようになった**ので、**画面の文面も直した。解説を測るテストは、文面を変えると落ちる。**
- **PKCE の経路は `client_secret_post`**（Open棟梁 のクライアントの既定が違う）、**FAPI1 / FAPI2 は `private_key_jwt`** と出る。**どれを送ったのかが画面から分かるようになった**（#246 の項目 3）。

## RT-247.1 max_age を超えていれば、エラー画面ではなく再認証へ送る

| | |
|---|---|
| 観点 | **以前は、文面の無いエラー画面だった**（`ANALYSIS-IdP.md` の A-12）。OIDC Core §3.1.2.1 は「経過が `max_age` を超えていれば、**利用者を再認証しなければならない**」としている。**サインイン画面へ送る**（サインアウトして同じ URL に戻すので、認証が要る）。 |
| 根拠 | OIDC Core §3.1.2.1 / #247 |
| テスト | `RT24701_max_ageを超えていれば再認証へ送る` |

**手順**

1. max_age=0（毎回、再認証）で認可リクエストを送る
1. その先が、サインイン画面（再認証）であることを確かめる
1. 再認証すると先へ進む（繰り返しにならない）
1. OIDC のボタンは prompt を固定しない（#272 の段階 2）
1. 自己テストのボタン（max_age=0）でも、再認証へ送られることを確かめる

**検証（合否を判定する）**

- エラー画面ではなく、リダイレクトで返る
- 認可コードは発行されない
- サインイン画面へ送られる
- 先へ進む（再びサインインへ送られない）
- prompt は付かない（画面で選んでいないので）
- 自己テストが max_age=0 を乗せる
- prompt は付かない（このボタンは付けない）
- 自己テスト経由でも、リダイレクトで返る（同じ URL へ）

**補足**

- **`prompt=none` を試したいときは、画面の選択で指定する**（#246 の項目 3）。**手順 1〜3 が、`prompt=none` を送ったときの `login_required` を測っている。**
- **固定で `prompt=none` を付けていたのをやめた**（#272 の段階 2）。**同意を記録するようになったので、付けたままだと記録が無い配備で初回に必ず `consent_required` になる。**
- **画面で prompt を選べば、このボタンの prompt=none を上書きできる**（#247 で直した）。**選択と実際が食い違っていた**（`max_age` を選んでも prompt=none のままだった）。
- **再認証を求めた時刻を Cookie（`re_auth_at`）に残している**（#247）。`max_age=0` は再認証の直後でも経過が 0 を超えるため、印が無いと「送る → 認証する → また超過」で戻り続ける。**この手順 (3) が、その繰り返しが起きないことを押さえている。**

## RT-247.2 max_age を超えていて prompt=none なら、redirect_uri へ login_required を返す

| | |
|---|---|
| 観点 | **UI を出せない指定**（`prompt=none`）で再認証が必要になったときは、**エラーを `redirect_uri` へ返す**のが仕様（OIDC Core §3.1.2.6）。**以前はエラー画面**で、RP はエラーの理由を受け取れなかった。 |
| 根拠 | OIDC Core §3.1.2.6（login_required）/ #247 |
| テスト | `RT24702_promptがnoneならlogin_requiredを返す` |

**手順**

1. max_age=0 と prompt=none を付けて認可リクエストを送る

**検証（合否を判定する）**

- エラー画面ではなく、リダイレクトで返る
- redirect_uri へ返る
- エラーは login_required
- state が返る
- 認可コードは発行されない

## RT-247.3 max_age が数値でなければ、redirect_uri へ invalid_request を返す

| | |
|---|---|
| 観点 | `max_age` は**0 以上の整数**（OIDC Core §3.1.2.1）。**以前は、数値でない値でもエラー画面**になっていた（`CheckAuthTime` が false を返し、そのまま落ちていた）。**不正なパラメタは `invalid_request` として `redirect_uri` へ返す**（RFC 6749 §4.1.2.1）。 |
| 根拠 | RFC 6749 §4.1.2.1 / OIDC Core §3.1.2.1 / #247 |
| テスト | `RT24703_max_ageが数値でなければinvalid_request` |

**手順**

1. max_age=abc（数値でない）で認可リクエストを送る
1. （対照）負の値でも同じであることを確かめる

**検証（合否を判定する）**

- エラー画面ではなく、redirect_uri へ返る
- エラーは invalid_request
- 認可コードは発行されない
- max_age=-1 も invalid_request

## RT-247.4 サインインしていない状態で prompt=none なら、redirect_uri へ login_required を返す

| | |
|---|---|
| 観点 | **`prompt=none` は「画面を出すな」という指定**である（OIDC Core §3.1.2.1）。**認証できないなら、エラーを `redirect_uri` へ返す**（同 §3.1.2.6）。**以前はサインイン画面が出ていた。** RP は「セッションが無い」ことを**黙って確かめられなかった**（サイレント認証・セッション監視ができない）。 |
| 根拠 | OIDC Core §3.1.2.1 / §3.1.2.6 / #254 |
| テスト | `RT24704_未サインインでpromptがnoneならlogin_requiredを返す` |

**手順**

1. サインインせずに、prompt=none で認可リクエストを送る

**検証（合否を判定する）**

- サインイン画面を出さない（リダイレクトで返る）
- redirect_uri へ返る（ログイン画面ではない）
- エラーは login_required
- state がそのまま返る

## RT-257.1 利用者名とメアドを入れると、サインアップできる

| | |
|---|---|
| 観点 | **利用者を作る唯一の口**（種データ以外）。**#151 の段階 3 で、利用者名とメアドを別々に受け取る形に変えた**ので、**両方を入れて通ることを押さえる。**成功すると**メアド検証の画面**へ進む（リダイレクトではない）。 |
| 根拠 | #151 の段階 3 / #257 |
| テスト | `RT25701_利用者名とメアドでサインアップできる` |

**手順**

1. サインアップ画面を開く
1. 利用者名・メアド・パスワードを送る
1. 後片付け : 管理画面から削除する

**検証（合否を判定する）**

- HTTP 200
- **サインアップ画面が再表示されない**（＝ 検証エラーが無い）
- メアド検証の画面へ進む（入力欄が無く、エラーも無い）
- 作った利用者を削除できた（DB ストアに残さない）

**観測（判定しない）**

- 作った利用者の状態
  - **この利用者ではサインインできない**（サインインは EmailConfirmed を見る）。**メールは送られる**が、`IsDebug` のときは送信せずデバッグ出力に書くだけである。

**補足**

- **後片付けを、同じテストの中で行う。** `mem` では再起動で消えるが、**DB ストアでは残る**ので、**次の回の一覧に積み上がる。**削除には**管理者のサインイン**が要る（`SystemAdmin` ロール）。

## RT-257.2 利用者名に「@」を入れると弾かれる（モデル全体のエラーになる）

| | |
|---|---|
| 観点 | **サインインは 1 つの欄で受け、`@` を含むならメアドとして引く**（#151 の段階 3）。**利用者名に `@` を許すと、入力がどちらなのか決まらなくなる。****欄のエラーではなくモデル全体のエラー**になることまで見るのは、**空欄のときと入れ替わらない**ことを押さえるためである。 |
| 根拠 | #151 の段階 3 / #257 |
| テスト | `RT25702_利用者名にアットマークは使えない` |

**手順**

1. 利用者名に「@」を入れて送る

**検証（合否を判定する）**

- HTTP 200（再表示。500 にならない）
- サインアップ画面が再表示される（入力欄が在る）
- エラーが出ている
- **モデル全体のエラーである**（利用者名の欄のエラーではない）

**補足**

- **入力した値は出力しない方針だが、ここは例外にしている。**`bad@name` は**テストが作った値**で、秘密ではない。

## RT-257.3 利用者名が空／メアドが空のとき、それぞれの欄のエラーになる

| | |
|---|---|
| 観点 | **ここが「あべこべ」だった。****空欄なのに「利用者名に `@` は使えません」と出ていた**（#151 の段階 3 で、空と `@` 入りを区別していなかった）。**両方を `[Required]` にして、属性に言わせる形に直した。****欄のエラーとして出ること**が、その直し方が効いている証拠になる。 |
| 根拠 | #151 の段階 3（目視で見つかった不具合）/ #257 |
| テスト | `RT25703_空欄はそれぞれの欄のエラーになる` |

**手順**

1. 利用者名だけ空で送る
1. メアドだけ空で送る

**検証（合否を判定する）**

- HTTP 200（再表示）
- **利用者名の欄のエラーになる**
- メアドの欄のエラーにはならない
- HTTP 200（再表示）
- **メアドの欄のエラーになる**
- 利用者名の欄のエラーにはならない

**補足**

- **文言は見ない。** 画面の言語は配備で変わる。**「どの欄が間違っていると言われたか」**で判定している（`input-validation-error`）。

## RT-257.4 メアドの形式が不正なら弾かれる（メアドの欄のエラー）

| | |
|---|---|
| 観点 | **メアドは、サインインの識別子であり、ID 連携の鍵でもある**（#151 の段階 3）。**形になっていない値を入れさせない。** |
| 根拠 | #151 の段階 3 / #257 |
| テスト | `RT25704_メアドの形式が不正なら弾かれる` |

**手順**

1. メアドの形になっていない値を送る

**検証（合否を判定する）**

- HTTP 200（再表示）
- **メアドの欄のエラーになる**
- 利用者は作られない（入力欄が残る）

## RT-257.5 一覧が開き、利用者名とメアドが別の列で出る

| | |
|---|---|
| 観点 | **#151 の段階 3 で、利用者名とメアドは別の項目になった。**一覧は**利用者名しか出していなかった**ので、メアドの列を足した。**両方が、それぞれの列に出ている**ことを押さえる。 |
| 根拠 | #151 の段階 3 / #257 |
| テスト | `RT25705_一覧に利用者名とメアドが別の列で出る` |

**手順**

1. 管理者で一覧を開く
1. テスト利用者の行を読む

**検証（合否を判定する）**

- 一覧の画面が開く（検索の欄が在る）
- テスト利用者の行が在る
- **メアドの列に、その利用者のメアドが出る**

**補足**

- **利用者名の列とメアドの列を、別に読んでいる。****同じ値が両方に出ていた**のが、段階 3 より前の姿である（当時は「利用者名＝メアド」だった）。

## RT-257.6 作成の検証エラーで 500 にならず、ロールの選択肢が出たまま再表示される

| | |
|---|---|
| 観点 | **ここが HTTP 500 になっていた**（#151 の段階 3）。**検証エラーの再表示で `ViewBag.RoleId` を詰めていなかった**ため、**ビューがロールの一覧を描こうとして落ちていた。****選択肢が出たまま再表示される**ことが、直っている証拠になる。 |
| 根拠 | #151 の段階 3（目視で見つかった不具合）/ #257 |
| テスト | `RT25706_作成の検証エラーで500にならない` |

**手順**

1. 利用者名に「@」を入れて作成する

**検証（合否を判定する）**

- **HTTP 200（500 にならない）**
- 作成の画面が再表示される（入力欄が在る）
- **ロールの選択肢が出ている**（ViewBag.RoleId を詰めている）
- エラーが出ている

## RT-257.7 作成でき、編集画面に利用者名とメアドが別々に保存されている

| | |
|---|---|
| 観点 | **#151 の段階 3 で、作成・編集を 2 欄にした。****入れた 2 つが、それぞれの項目として保存される**ことを押さえる（以前は「利用者名＝メアド」で、片方しか残らなかった）。 |
| 根拠 | #151 の段階 3 / #257 |
| テスト | `RT25707_作成できて編集画面に別々に出る` |

**手順**

1. 利用者名とメアドを入れて作成する（ロールも付ける）
1. 一覧で、利用者名とメアドを読む
1. 編集画面で、2 つの欄の値を読む
1. 後片付け : 作った利用者を削除する

**検証（合否を判定する）**

- 一覧へリダイレクトする（作成の成功）
- 一覧に出る
- メアドの列が、入れたメアドである
- HTTP 200
- 利用者名の欄に、入れた利用者名が入っている
- メアドの欄に、入れたメアドが入っている
- ロールのチェックボックスが出ている
- 削除できた（DB ストアに残さない）

**補足**

- **削除まで 1 つのテストで行う。** `mem` では再起動で消えるが、**DB ストアでは残る**ので、**次の回の一覧に積み上がる。****削除そのものの確認**にもなっている。
- **ロールを 1 つ付けて作っている。** **net48 版は、ロールを選ばないと一覧へ戻らない**（`params string[]` に何も来ないと null になり、**利用者は作られるのに作成画面が再表示される**）。**net10.0 版は空の配列が来る**ので一覧へ戻る。**この非対称は #257 で作ったものではなく、元から在る。**

## RT-257.8 編集の検証エラーで 500 にならず、ロールのチェックボックスが出たまま再表示される

| | |
|---|---|
| 観点 | **作成と同じ不具合が、編集にも在った**（#151 の段階 3）。**再表示で `RolesList` を詰めていなかった**ため、ビューが落ちていた。**チェックボックスが出たまま再表示される**ことが、直っている証拠になる。 |
| 根拠 | #151 の段階 3（目視で見つかった不具合）/ #257 |
| テスト | `RT25708_編集の検証エラーで500にならない` |

**手順**

1. 測る対象の利用者を作る
1. 利用者名に「@」を入れて更新する
1. 利用者名が変わっていない
1. 後片付け : 作った利用者を削除する

**検証（合否を判定する）**

- **HTTP 200（500 にならない）**
- **ロールのチェックボックスが出ている**（RolesList を詰めている）
- エラーが出ている
- 利用者名は元のまま
- 削除できた（DB ストアに残さない）

## RT-257.9 管理画面は SystemAdmin のときだけ開く（付与すると開き、無ければ開かない）

| | |
|---|---|
| 観点 | **これは認可の確認である。****門番（`Authorize`）とメニューの出し分けは、どちらも `SystemAdmin` を見る**（`Admin` では開かない。雛形のテスト利用者は `User` / `Admin` しか持たない）。**付与の前後を 1 つのテストで通す**ので、**「誰でも開ける」退行と「誰も開けない」退行の両方**を捕まえられる。 |
| 根拠 | #257 / #258（導線は EnableAdministrationOfUsersAndRoles でも出し分ける） |
| テスト | `RT25709_管理画面はSystemAdminでだけ開く` |

**手順**

1. 管理者が、使い捨ての利用者を作る（ロールは User）
1. その利用者でサインインする（SystemAdmin は持っていない）
1. 管理者が、その利用者に SystemAdmin を付ける
1. 入り直して、開けるようになる
1. 後片付け : 使い捨ての利用者を削除する

**検証（合否を判定する）**

- **一覧が開かない**
- メニューに導線が出ない
- 付与できた（一覧へリダイレクトする）
- **一覧が開く**
- メニューに導線が出る（UsersAdmin / RolesAdmin）
- 削除できた（SystemAdmin を持つ利用者を残さない）

**観測（判定しない）**

- 断り方
  - **門番は例外を投げる**ので、エラー画面になる（401 / 403 ではない。そこは直していない）。

**補足**

- **入り直さないと効かない。** ロールは**サインインのときに Cookie のクレームへ入る**ので、**付与しただけでは、その人の今のセッションは変わらない。**テストが `force: true` で入り直しているのは、そのためである。
- **種データの利用者には付与しない。** 戻し忘れると、**DB ストアで権限が残り続け、他のテストの前提が変わる。****使い捨ての利用者なら、消せば終わる。**

## RT-257.10 ロールの一覧が開き、種データの 3 つのロールが出る

| | |
|---|---|
| 観点 | **この画面も、一度も叩いていなかった。****ビューの文字列は実行時に反射で探される**ので、**足し忘れはビルドでも E2E でも分からなかった**（`11_CODING.md`）。**#258 で net10.0 版へ移植したばかり**でもあり、**退行に気付く手段が無い**状態だった。 |
| 根拠 | #257 / #258 |
| テスト | `RT25710_一覧に種データのロールが出る` |

**手順**

1. 管理者でロールの一覧を開く

**検証（合否を判定する）**

- SystemAdmin が出る
- Admin が出る
- User が出る

**補足**

- **行を読んで判定している**（ロール名の列と、編集のリンクの id）。**本文に文字列が在るかどうかでは見ていない**（メニューや他の語に含まれてしまう）。

## RT-257.11 ロールを作ると一覧に出て、削除すると消える

| | |
|---|---|
| 観点 | **ロールは、管理画面からしか作れない**（種データ以外）。**作成と削除は、利用者へのロール割り当ての前提**でもある。 |
| 根拠 | #257 |
| テスト | `RT25711_ロールを作って消せる` |

**手順**

1. ロールを作る
1. 一覧に出る
1. 削除する（後片付けでもある）
1. 一覧から消えている

**検証（合否を判定する）**

- 一覧へリダイレクトする（作成の成功）
- 作ったロールが一覧に在る
- 削除できた
- 一覧から消えている

**補足**

- **削除まで 1 つのテストで行う。** `mem` では再起動で消えるが、**DB ストアでは残る。** 名前に `Guid` を混ぜて、回をまたいだ衝突も避けている。

## RT-257.12 ロールの詳細に、そのロールに属する利用者が出る（属さなければ出ない）

| | |
|---|---|
| 観点 | **詳細は、全利用者を 1 人ずつ `IsInRole` で確かめて一覧する。****0 人のときと 1 人以上のときで、画面の分岐が違う**（`ViewBag.UserCount`）。**両方を通す。** |
| 根拠 | #257 |
| テスト | `RT25712_詳細に属する利用者が出る` |

**手順**

1. 種データのロール（User）の詳細を開く
1. 誰も属していないロールを作って、詳細を開く
1. 後片付け : 作ったロールを削除する

**検証（合否を判定する）**

- HTTP 200
- **属している利用者が出る**（テスト利用者）
- HTTP 200（0 人でも落ちない）
- 属していない利用者は出ない
- 削除できた

## RT-257.13 ロール名が空のとき、500 にならず、その欄のエラーとして再表示される

| | |
|---|---|
| 観点 | **利用者管理の作成・編集は、ここで 500 になっていた**（#151 の段階 3）。**同じ形の画面なので、こちらも押さえる。**ロール名は `[Required]` なので、**欄のエラーになる**のが正しい姿である。 |
| 根拠 | #151 の段階 3（同じ性質の不具合）/ #257 |
| テスト | `RT25713_作成の検証エラーで500にならない` |

**手順**

1. ロール名を空で送る

**検証（合否を判定する）**

- **HTTP 200（500 にならない）**
- 作成の画面が再表示される（入力欄が在る）
- **ロール名の欄のエラーになる**

## RT-261.1 仕込んだ標準クレームが、profile / address スコープで /userinfo に出る

| | |
|---|---|
| 観点 | **IdP として何を返せるのかが、触っても分からなかった**（#261）。入力画面は `usd1` / `usd2` の 2 欄で、`UserClaimsMapping` の既定は空だった。**入れ物（`UnstructuredData`）は JSON のまま**にしつつ、**`IsDebug` のときに標準クレームのサンプルを仕込む**ようにした。**雛形の対応付けも、設定ファイルにコメントで示してある。** |
| 根拠 | OIDC Core §5.1 / §5.1.1 / §5.4 / #261 |
| テスト | `RT26101_標準クレームのサンプルがuserinfoに出る` |

**手順**

1. profile と address を要求してトークンを取り、/userinfo を呼ぶ
1. profile のクレームが、仕込んだ値で返る
1. updated_at は数値で返る（NumericDate。OIDC Core §5.1）
1. address は、副フィールドを持つオブジェクトで返る（OIDC Core §5.1.1）
1. 入れていないキーは返らない

**検証（合否を判定する）**

- HTTP 200
- given_name
- family_name
- nickname
- profile
- picture
- website
- gender
- birthdate
- zoneinfo
- locale
- updated_at の型が数値
- updated_at の値
- address が JSON オブジェクト
- address.formatted
- address.street_address
- address.region
- address.postal_code
- address.country
- middle_name は返らない（サンプルに入れていない）

**補足**

- **`name` と `address.locality` は、ここでは見ない。**雛形の対応付けは、その 2 つを **`usd1` / `usd2`（管理画面で入れられる 2 欄）**へ向けてある。**画面から入れた値が返ることは `RT-230.*` で測る**ので、**サンプルと二重に持たせていない**（#261 の判断）。
- **`preferred_username` / `email` / `phone_number` もサンプルに入れていない。****`user:` で `ApplicationUser` から直に取れる**ため（#151 の段階 1）。
- **管理画面で入れられるのは `usd1` / `usd2` の 2 欄だけ**である。**このサンプルは、管理画面で保存すると消える**（画面が持たないキーは、読み込みで捨てられ、保存で JSON ごと置き換わる）。**1 人目ではなく 2 人目に仕込んでいるのは、そのため**である。

## RT-262.1 token_endpoint_auth_signing_alg を登録すると、その alg 以外の client_assertion は通らない

| | |
|---|---|
| 観点 | **いまは「サーバが受ける集合」だけがあり、「このクライアントはこの alg で来る」という宣言が無かった**（#262）。**鍵を両方登録したクライアントは、RS256 でも ES256 でも認証が通る。****登録で片方に絞れる**ようにした（OIDC Registration 1.0 §2）。**書かなければ、従来どおり両方が通る**（`RT-129.1`）。 |
| 根拠 | OIDC Registration 1.0 §2 / FAPI 1.0 Advanced §8.6 / #262 |
| テスト | `RT26201_登録で絞ったalg以外のアサーションは通らない` |

**手順**

1. 登録した alg（RS256）の client_assertion は通る
1. 絞った alg と違う ES256 の client_assertion は通らない
1. （対照）alg を絞っていないクライアントは、ES256 でも通る

**検証（合否を判定する）**

- トークンが返る
- トークンが返らない
- トークンが返る（登録を書かなければ従来どおり）

**補足**

- **絞るのは「受ける側」だけ**である。**発行する側（`id_token_signed_response_alg`）は #129 の段階 2 で入っており、別の項目。**
- **`token_endpoint_auth_signing_alg` と `token_endpoint_auth_method` は別物。****方法（#307 の段階 3）は「何で認証するか」**、**alg（#262）は「`private_key_jwt` のとき、どの署名を受けるか」**である。**どちらの対照も `private_key_jwt` のクライアントで測る。**
- **`request_object_signing_alg` も同じ形で足した**（#262）。**ただし、受ける集合が `RS256` だけ**なので（上流の `RequestObject.Verify` が RS256 固定）、**いまは書ける値が 1 つしか無く、絞っても結果が変わらない。****受ける alg を増やすのは「広げる側」の話**で、#262 では扱っていない。

## RT-265.1 公開情報は全開、ブラウザから叩く口は登録から導いたオリジンだけ、/revoke と /introspect には CORS を付けない

| | |
|---|---|
| 観点 | **以前は全エンドポイントで `AllowAnyOrigin` だった**（#265）。`Startup.cs` の `UseCors` にインラインの全開ポリシーが在り、**`/token` `/revoke` `/introspect` まで任意オリジンから叩けた。****開ける必要があるのは `/userinfo` と公開情報、それに SPA が叩く `/token` 程度**で、**`/revoke` `/introspect` はブラウザから叩く口ではない。****許すオリジンは、登録した `redirect_uri` から導く**（Keycloak の Web origins の既定値 `+` と同じ考え方）。 |
| 根拠 | Fetch Standard（CORS）/ OAuth 2.0 for Browser-Based Apps / #265 |
| テスト | `RT26501_CORSが口の性質ごとに分かれている` |

**手順**

1. 公開情報は、許していないオリジンにも開く
1. ブラウザから叩く口は、導出したオリジンだけ通る
1. /revoke と /introspect には CORS を付けない
1. 資格情報は許さない

**検証（合否を判定する）**

- 導出したオリジンが、サイト自身のオリジンとは違う（測る前提）
- /.well-known/openid-configuration の Access-Control-Allow-Origin
- /jwkcerts の Access-Control-Allow-Origin
- /token は、導出したオリジンを許す
- /token は、それ以外を許さない
- /SetDeviceToken は、導出したオリジンを許す
- /SetDeviceToken は、それ以外を許さない
- /ciba_result は、導出したオリジンを許す
- /ciba_result は、それ以外を許さない
- /2fa_result は、導出したオリジンを許す
- /2fa_result は、それ以外を許さない
- /userinfo は、導出したオリジンを許す
- /userinfo は、それ以外を許さない
- /revoke は、許したオリジンにも CORS を付けない
- /introspect は、許したオリジンにも CORS を付けない
- /token に Access-Control-Allow-Credentials を付けない

**補足**

- **`Access-Control-Allow-Credentials` は、どちらのポリシーにも付けていない。****Cookie で通る口をこの範囲に入れない**ため（入れると、他オリジンの JS から利用者の資格情報で呼べる）。
- **プリフライトは、実際に叩くメソッドで測ること。**ASP.NET Core は `Access-Control-Request-Method` で経路を選ぶので、**GET だけの口に `POST` を書くと、経路が当たらず 404 になる**（実測で踏んだ）。

## RT-266.1 クライアント登録の web_origins が、CORS の許可オリジンになる

| | |
|---|---|
| 観点 | **#265 では、許可オリジンを「構成ファイルの public クライアントの `redirect_uri_*`」から導いていた。****画面から登録した SPA は導出に含まれず**、配備側で `CorsAllowedOrigins` に 書く必要があった。**クライアント単位の登録項目 `web_origins` を足した**（#266）。**空なら従来どおり `redirect_uri_*` から導く**（Keycloak の Web origins の既定値 `+` と同じ考え方）。 |
| 根拠 | Fetch Standard（CORS）/ OIDC Dynamic Client Registration（web_origins 相当）/ #266 |
| テスト | `RT26601_web_originsを登録するとそのオリジンだけが許される` |

**手順**

1. 登録した web_origins は許される（画面登録＝user store の経路）
1. web_origins を書いたら、redirect_uri_code からは導出しない
1. CORS を付けない口は、web_origins を登録しても開かない

**検証（合否を判定する）**

- /token が web_origins を許す
- /token は redirect_uri_code のオリジンを許さない
- /revoke は CORS を付けない

**補足**

- **(1) が #266 の本題である。****画面から登録したクライアントのオリジンが、設定を書かずに効く。**種データは user store（`saml2OAuth2Data`）に入るので、**画面登録と同じ経路**である。
- **(2) は、`web_origins` が `redirect_uri_*` に勝つことを見ている。****書いたときは導出しない**（登録どおりに絞る）。**空なら従来どおり導出する**（`RT-265.1` が、その経路を測っている）。
- **許可オリジンはキャッシュしている**（60 秒＋登録の保存で破棄）。**複数インスタンスでは、他のインスタンスのキャッシュは捨てられない。****期限が、その取りこぼしを拾う**（共有キャッシュには E-2 が要る）。

## RT-267.1 response_type の並びを変えても、同じ応答になる

| | |
|---|---|
| 観点 | **`response_type` は順不同の空白区切り集合**である（OAuth 2.0 Multiple Response Type Encoding Practices §3。**並びは意味を持たない**）。**以前は文字列の完全一致で照合していた**ため、`OAuth2AndOIDCConst` の定数の並び（`code id_token token` など）でなければ**`unsupported_response_type` で弾いていた**（#267）。**`id_token code` と書く RP が通らない**という相互運用性の問題である。 |
| 根拠 | OAuth 2.0 Multiple Response Type Encoding Practices §3 / OIDC Core §3.3 / #267 |
| テスト | `RT26701_response_typeの並びを変えても同じ応答になる` |

**手順**

1. (code id_token) と、並べ替えた (id_token code) を比べる
1. (id_token token) と、並べ替えた (token id_token) を比べる
1. (code token) と、並べ替えた (token code) を比べる
1. (code id_token token) と、並べ替えた (token id_token code) を比べる

**検証（合否を判定する）**

- `code id_token` は通る（前提）
- `id_token code` のエラー（`code id_token` と同じ）
- `id_token code` が返す項目（`code id_token` と同じ）
- `id_token token` は通る（前提）
- `token id_token` のエラー（`id_token token` と同じ）
- `token id_token` が返す項目（`id_token token` と同じ）
- `code token` は通る（前提）
- `token code` のエラー（`code token` と同じ）
- `token code` が返す項目（`code token` と同じ）
- `code id_token token` は通る（前提）
- `token id_token code` のエラー（`code id_token token` と同じ）
- `token id_token code` が返す項目（`code id_token token` と同じ）

**補足**

- **値そのものは比べていない。** code / id_token / access_token は毎回変わるため、**返る項目の有無**で比べている。**どの項目が返るかは `response_type` の集合で決まる**ので、これで十分である。
- **大文字小文字の扱いは変えていない。****仕様では値は case-sensitive** だが、**以前から `ToLower()` していて `CODE` も通っていた。** **弾く範囲が変わるだけ**なので、寛容さを残した。

## RT-269.1 2000 文字を超えるクライアント登録も、保存でき、読み出せる

| | |
|---|---|
| 観点 | **`UnstructuredData` の幅が 3 方言で揃っていなかった**（#269）。**SQL Server は `nvarchar(max)`、Oracle と PostgreSQL は 2000 文字**で、**SQL Server で保存できる登録が Oracle / PostgreSQL では保存できなかった**（`22001: value too long`）。**クライアント登録は全項目が 1 つの JSON に入る**ので（`Saml2OAuth2Data.UnstructuredData`）、**画面から入れられる範囲でも 2000 文字を超える**（`Const.MaxLengthOfUri` = 512 の項目が 5 つ ＋ JWK 2 本）。**Oracle は `NCLOB`、PostgreSQL は `text`** にした。 |
| 根拠 | #269 / #266 で踏んだ |
| テスト | `RT26901_2000文字を超える登録も保存でき読み出せる` |

**手順**

1. 保存できていれば、登録した web_origins で CORS が通る
1. 24 件の末尾まで読めている（途中で切れていない）

**検証（合否を判定する）**

- /token が、長い登録の web_origins を許す
- /token が、web_origins の末尾のオリジンも許す

**補足**

- **`mem` では、このテストは幅の問題を測れない**（辞書なので上限が無い）。**効くのは `sql` / `ora` / `npg`** で、**直す前は Oracle / PostgreSQL で種データの作成そのものが失敗していた**（`GET /Account/Login` が HTTP 500 になり、その対象のテストが大量に落ちる）。**4 ストアの実測は `14_TESTING.md` 1 節。**
- **切れていないことを、先頭と末尾の両方で見ている。****幅が足りないと、黙って切り捨てる方言もある**ため（今回の Oracle / PostgreSQL は例外にしたが、設定で変わりうる）。

## RT-270.1 画面登録（user store）に書いた require_pkce も、構成ファイルと同じように効く

| | |
|---|---|
| 観点 | **`RT-221.1` の RequirePKCE_Client は構成ファイル側のクライアントである。**そのため、**画面登録側の `require_pkce` は測られていなかった**。**#270 で登録を JSON 1 列から専用列に切り出した**とき、**`require_pkce` だけが bool** で、**方言ごとに形が違う**（SQL Server : `bit` / PostgreSQL : `boolean` / Oracle : `NUMBER(3)` の -1）。**この往復が落ちると、登録で締めたつもりのクライアントが、黙って PKCE 無しを受け入れる。** |
| 根拠 | OAuth 2.1 draft §4.1.1 / #221 / #270 |
| テスト | `RT27001_登録経由のrequire_pkceも効く` |

**手順**

1. code_challenge を送らずに認可リクエストを出す
1. 同じクライアントに、PKCE（S256）を付けて出す

**検証（合否を判定する）**

- 認可コードを発行しない
- エラーは invalid_request
- PKCE を付ければ認可コードが返る

**補足**

- **4 つのストアで回すと、方言ごとの往復をまとめて測れる**（`mem` は変換無し、`sql` は `bit`、`npg` は `boolean`、`ora` は `NUMBER(3)`）。

## RT-272.1 prompt に none と他の値を併記したら、redirect_uri へ invalid_request を返す

| | |
|---|---|
| 観点 | **`prompt` は空白区切りの集合**（OIDC Core §3.1.2.1）。**`none` は他の値と併記できない**（仕様が「エラーを返す」としている）。**以前は照合が完全一致だった**ため、`prompt=none login` は **`none` と見なされないまま通っていた**（同意画面が出ていた）。**集合の判定に揃えるなら、ここをエラーにしないと「同意を飛ばして code を発行する」ことになる。** |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 1 |
| テスト | `RT27201_promptのnoneは他の値と併記できない` |

**手順**

1. prompt に「none login」を指定して認可リクエストを送る

**検証（合否を判定する）**

- エラー画面ではなく、リダイレクトで返る
- redirect_uri へ返る
- エラーは invalid_request
- state が返る
- 認可コードは発行されない

**補足**

- **判定は `redirect_uri` を確かめた後**に置いてある（`ValidateAuthZReqParamCore`）。**でないとエラーを RP へ返せない**（#187）。

## RT-272.2 prompt=none だけなら、同意画面を出さずに認可コードを返す（従来どおり）

| | |
|---|---|
| 観点 | **集合の判定に替えても、単体の `none` の扱いは変えない。****`prompt=none` で同意画面を飛ばすこと自体は、まだ直していない**（同意を記録していないので「以前に同意済みか」を判定できない。`ANALYSIS-IdP.md` の C-3 / D-6。**この Issue の段階 2**）。 |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 1 |
| テスト | `RT27202_promptのnone単体は従来どおり通る` |

**手順**

1. prompt=none を指定して認可リクエストを送る

**検証（合否を判定する）**

- 認可コードが返る
- state が返る

**補足**

- **`prompt=none` が同意画面を無条件に飛ばすのは、仕様どおりではない。**本来は「同意が必要なら `consent_required` を返す」。**段階 2 で同意を記録してから直す。**

## RT-272.3 prompt=nonexistent は none として扱わない（部分文字列で照合しない）

| | |
|---|---|
| 観点 | **以前は `Contains("none")` で見ていた**ので、**`nonexistent` でも `none` と見なしていた**。**集合の要素として照合する**ようにしたので、一致しない。**既知でない値は、それ自身ではエラーにしない**（§3.1.2.1 は未知の値を `invalid_request` とはしていない）。 |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 1 |
| テスト | `RT27203_noneを含む別の語はnoneとして扱わない` |

**手順**

1. prompt=nonexistent を指定して認可リクエストを送る

**検証（合否を判定する）**

- invalid_request にはならない
- 同意画面で止まる（＝ none 扱いになっていない）
- 認可コードは発行されない

**補足**

- **`none` を含む語でも併記のエラーにならないこと**を見ている（`nonexistent` は `none` ではないので、単独の未知の値として扱う）。**`prompt=nonexistent none` なら併記のエラーになる。**

## RT-272.4 同意の記録が無いまま prompt=none で来たら、redirect_uri へ consent_required を返す

| | |
|---|---|
| 観点 | **これが C-3 そのものである。** 以前は**同意の記録を持っていなかった**ため、`prompt=none` は**同意画面を出さずに code を発行**していた。**セッションさえ生きていれば、どのクライアントも無音で認可を取得できた。**いまは**記録が無ければ UI が必要**と判断し、**UI を出せない指定なのでエラーを返す**（OIDC Core §3.1.2.6）。 |
| 根拠 | OIDC Core §3.1.2.1 / §3.1.2.6（consent_required）/ #272 の段階 2 / C-3 / D-6 |
| テスト | `RT27204_同意の記録が無ければpromptのnoneはconsent_required` |

**手順**

1. prompt=none を指定して認可リクエストを送る

**検証（合否を判定する）**

- エラー画面ではなく、リダイレクトで返る
- redirect_uri へ返る
- エラーは consent_required
- state が返る
- 認可コードは発行されない

**補足**

- **このテストは「許可」を押さない。** 押すと記録が残り、**DB ストアでは 2 回目の実行から測れなくなる**（`TestClients` の表に注記してある）。

## RT-272.5 prompt=consent は、同意済みでも同意画面を出す

| | |
|---|---|
| 観点 | **同意を記録すると「2 回目からは出ない」**ことになるが、**利用者が確かめ直したいときの口が要る。**§3.1.2.1 は `prompt=consent` を「同意を取り直せ」と定めている。 |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 2 |
| テスト | `RT27205_promptのconsentは記録が在っても同意画面を出す` |

**手順**

1. まず同意を記録する（記録が在る状態を作る）
1. prompt を付けずに送ると、同意画面は出ない（記録が効いている）
1. prompt=consent を付けると、同意画面が出る

**検証（合否を判定する）**

- 同意画面は出ない
- 同意画面が出る

**補足**

- **`prompt=none consent` は段階 1 で `invalid_request`** になる（`none` の併記）。**矛盾する指定は、そこで弾いている。**

## RT-272.6 同意画面で「拒否」を押すと、redirect_uri へ access_denied を返す

| | |
|---|---|
| 観点 | **以前は認可画面に Deny ボタンが無く、利用者は拒否できなかった**（`ANALYSIS-IdP.md` の E-6）。**`access_denied` を返す経路も無かった。****同意を記録するなら、拒否もできなければ筋が通らない。** |
| 根拠 | RFC 6749 §4.1.2.1（access_denied）/ E-6 / #272 の段階 2 |
| テスト | `RT27206_同意画面で拒否するとaccess_denied` |

**手順**

1. prompt=consent で同意画面を出す
1. 「拒否」を押す

**検証（合否を判定する）**

- 同意画面が出る
- リダイレクトで返る
- エラーは access_denied
- 認可コードは発行されない

**補足**

- **拒否は記録しない。** 「拒否した」を覚えて次回以降自動で断ると、**利用者が気を変えられなくなる。**

## RT-272.7 管理画面から同意を取り消すと、次の prompt=none が consent_required になる

| | |
|---|---|
| 観点 | **記録するなら、取り消せなければならない。**取り消さないと**記録が増えるだけ**になり、**利用者が「どのアプリに何を許したか」を解除できない。****取り消しても、発行済みのトークンは失効しない**（そちらは `/revoke`（RFC 7009）の役目）。**効果は「次の認可で同意画面が出る」こと**である。 |
| 根拠 | OIDC Core §3.1.2.6 / #272 の段階 2 / D-6 |
| テスト | `RT27207_管理画面から同意を取り消せる` |

**手順**

1. 同意を記録する
1. 管理画面の一覧に、このクライアントが出る
1. 管理画面から取り消す
1. 取り消した後の prompt=none は consent_required

**検証（合否を判定する）**

- prompt=none で認可コードが返る（記録が効いている）
- 一覧に client_name が出る
- 取り消しが受け付けられる
- エラーは consent_required
- 認可コードは発行されない

**補足**

- **このテストは、終わった時点で記録を残さない。****DB ストアでも 2 回目以降の実行で同じ結果になる。**

## RT-272.8 prompt=login は、サインイン済みでも再認証を求める

| | |
|---|---|
| 観点 | **`prompt=login` は「利用者を認証し直せ」という指定**（OIDC Core §3.1.2.1）。**以前は未処理で、無視していた**（`ANALYSIS-IdP.md` の C-3）。**`max_age` の再認証と同じ経路**を使う — 印を残してサインアウトし、同じ URL に戻す。**印（`re_auth_at`）が無いと、戻ってきた要求にも `prompt=login` が付いているので永久に送り返すことになる。** |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 2 |
| テスト | `RT27208_promptのloginは再認証を求める` |

**手順**

1. prompt=login を付けて認可リクエストを送る
1. 戻された先は、サインイン画面（サインアウトされている）
1. 再認証すると先へ進む（繰り返しにならない）
1. 別の要求の prompt=login は、また再認証を求める（印は要求ごと）

**検証（合否を判定する）**

- 認可コードは発行されない
- 同じ URL へ戻される（再認証の経路）
- サインイン画面へ送られる
- 認可コードが返る（印が効いている）
- **別の要求には、印が効かない**（認可コードは発行されず、同じ URL へ戻される）

**補足**

- **印が無いと、ここで永久に送り返す。** `max_age=0` でも同じことが起きるので、**#247 で入れた印（`re_auth_at`）をそのまま使っている。**
- **印は、再認証を求めた要求に結び付けてある**（#294）。**以前は、どの要求にも効いた**ので、途中でやめた再認証の印が残ると、**別の RP の `prompt=login` が再認証なしで通った。**
- **`prompt=none login` は段階 1 で `invalid_request`** になる（`none` の併記）。**「UI を出せないのに再認証」にはならない。**

## RT-272.9 prompt=select_account は、同意済みでも同意画面を出す（アカウントを選べる画面へ）

| | |
|---|---|
| 観点 | **`prompt=select_account` は「アカウントを選ばせろ」という指定**（OIDC Core §3.1.2.1）。**以前は未処理で、無視していた**。**この実装はアカウントの一覧から選ぶ仕組みを持っていない**ので、**同意画面を出す**ところまでである（その画面に「別のアカウントでログイン」が在り、そこから切り替えられる）。 |
| 根拠 | OIDC Core §3.1.2.1 / #272 の段階 2 |
| テスト | `RT27209_promptのselect_accountは同意画面を出す` |

**手順**

1. prompt を付けなければ、同意画面は出ない（記録が効いている）
1. prompt=select_account を付けると、同意画面が出る
1. その画面から、別のアカウントへ切り替えられる

**検証（合否を判定する）**

- 同意画面は出ない
- 同意画面が出る
- 「別のアカウントでログイン」が在る

**補足**

- **アカウントの一覧から選ぶ仕組みは持っていない。** 仕様（§3.1.2.1）は「選ばせろ」だが、**この実装は 1 利用者ずつのサインインしか持たない**。**`account_selection_required` を返す道もあった**が、**切り替えの口が画面に在るので、画面を出す方を選んだ。**

## RT-277.1 クライアント登録は client_id → client_secret → 登録 の 3 回押しで入る

| | |
|---|---|
| 観点 | **`/Manage/AddSaml2OAuth2Data` は、`client_id` が空のままでは登録できない。****1 回目で「登録」を押しても、黙って何も起きない**（`submit.Add` は `model.ClientID` が空なら素通りする）。**#277 の段階 1・3 で手を入れた画面**なので、**登録の経路そのものを測って残す**（段階 7）。 |
| 根拠 | #277 / ManageController.AddSaml2OAuth2Data |
| テスト | `RT27701_クライアント登録は3回押しで入る` |

**手順**

1. 画面を開く
1. この時点で「登録」を押しても、入らない
1. client_id を発行する
1. client_secret を発行する
1. 登録する

**検証（合否を判定する）**

- client_id は空から始まる
- 登録されない
- client_id が入る
- client_secret が入る
- client_id は変わらない
- 登録される
- 消せる（後片付け）

**補足**

- **エラーも出ない。** 画面が出し直されるだけである。**「押したのに何も起きない」ので、3 回押しだと気付けない。**

## RT-277.2 折り返し先の記号が、画面の候補（datalist）から選べる

| | |
|---|---|
| 観点 | **`redirect_uri_*` には記号（`test_self_code` など）を書ける**が、**画面には何も出ておらず、知っている人しか書けなかった**（#277 の段階 3）。**`<input>` ＋ `<datalist>` にして、候補を画面に出した。****新規登録の `redirect_uri_code` の既定も `test_self_code`** である（**以前は `test_self_code_manage`**。管理画面のトークン取得の廃止で戻した）。 |
| 根拠 | #277 / ManageAddSaml2OAuth2DataViewModel の *Candidates |
| テスト | `RT27702_折り返し先の候補がdatalistに出る` |

**手順**

1. 入力欄に datalist が結び付いている
1. 候補の中身
1. 新規登録の redirect_uri_code の既定

**検証（合否を判定する）**

- RedirectUriSaml に候補が付いている
- RedirectUriCode に候補が付いている
- RedirectUriToken に候補が付いている
- PostLogoutRedirectUri に候補が付いている
- BackChannelLogoutUri に候補が付いている
- FrontChannelLogoutUri に候補が付いている
- RedirectUriSaml の候補に test_self_saml が在る
- RedirectUriCode の候補に test_self_code が在る
- RedirectUriToken の候補に test_self_token が在る
- PostLogoutRedirectUri の候補に test_self_logout が在る
- BackChannelLogoutUri の候補に test_self_bclogout が在る
- FrontChannelLogoutUri の候補に test_self_fclogout が在る
- 既定は test_self_code

**補足**

- **`test_self_code_manage` は削除した。** **管理画面の「トークンを取る」（＝ その記号の行き先）ごと廃止した**ため。

## RT-277.3 WebAuthn の資格情報は、選んだものだけが、選んだ数だけ消える

| | |
|---|---|
| 観点 | **画面は同じ名前のチェックボックスを並べる**ので、**選んだ数だけ同名の値が送られる**（`publicKeys=A&publicKeys=B`）。**`string` で受けると先頭の 1 つしか届かない**（`ValueProviderResult.FirstValue`）ので、**複数選んでも 1 件しか消えなかった**（#277 の段階 6）。**`string[]` で受けるように直した。** |
| 根拠 | #277 / ManageController.RemoveWebAuthnData |
| テスト | `RT27703_選んだ資格情報だけが選んだ数だけ消える` |

**手順**

1. 一覧を開く（種データが 3 件入っている）
1. 2 つ選んで削除する

**検証（合否を判定する）**

- 2 件以上ある（前提）
- 選んだ数だけ減る
- 選んだものが消えている
- 選んでいないものは残っている

**観測（判定しない）**

- 登録されている資格情報
  - **種データが用意したもの**（`TestCredentials`）。**認証器が無いと作れない**ので、E2E では作れない。
- 削除した値

**補足**

- **直す前は、ここで 1 件しか減らなかった。** **2 つ送っても、先頭の 1 つしか届いていなかった**ためである。
- **描画は測っていない。** **段階 6 のもう一方の不具合**（`class="form-control"` で**チェックの印が描かれない**）は、**ブラウザでなければ見えない。**

## RT-277.4 利用者名を変えると、新しい名前でサインインでき、古い名前では入れない

| | |
|---|---|
| 観点 | **利用者名の編集は、常に出せる**（#151 の段階 3）。**画面が「変えた」と言うだけでは足りない** — **新しい名前で入れて、古い名前では入れない**ことまで見る。**元に戻せること**も押さえる（#277 の段階 7）。 |
| 根拠 | #151 の段階 3 / #277 / ManageController.ChangeUserName |
| テスト | `RT27704_利用者名を変えると新しい名前でサインインできる` |

**手順**

1. 使い捨ての利用者を作る
1. 利用者名を変える
1. 新しい名前で入れて、古い名前では入れない
1. 元に戻す

**検証（合否を判定する）**

- 作った利用者でサインインできる
- 管理画面へ戻る（変更の成功）
- 画面の値が新しい名前になる
- 新しい名前でサインインできる
- 古い名前ではサインインできない
- 元の名前に戻せる

**補足**

- **メアドは変えていない。** 利用者名とメアドは別の項目である（#151 の段階 3）。

## RT-277.5 パスワードを変えると、新しいパスワードで入れ、古いものでは入れない

| | |
|---|---|
| 観点 | **変更の後は再サインインが要る**（`ReSignInAsync`）。**画面が「変えた」と言うだけでは足りない** — **新しいパスワードで入れて、古いものでは入れない**ことまで見る。**元に戻せること**も押さえる（#277 の段階 7）。 |
| 根拠 | #277 / ManageController.ChangePassword |
| テスト | `RT27705_パスワードを変えると新しいパスワードでサインインできる` |

**手順**

1. 使い捨ての利用者を作る
1. パスワードを変える
1. 新しいパスワードで入れて、古いものでは入れない
1. 元に戻す

**検証（合否を判定する）**

- 管理画面へ戻る（変更の成功）
- 新しいパスワードでサインインできる
- 古いパスワードではサインインできない
- 元のパスワードに戻せる

**補足**

- **値は出していない。** 新しいパスワードは構成ファイルの値から作っている（`14_TESTING.md` 9 節）。

## RT-277.6 メアドの変更は、確認メールを挟む（押しただけでは変わらない）

| | |
|---|---|
| 観点 | **メアドは、その場では変わらない。****確認用の符号を作ってメールを送り、確認画面を返す**（`CustomizedConfirmationProvider` ＋ `VerifyEmailAddress`）。**他人のメアドを勝手に自分のものにできない**ための作りである。**E2E はメールを読めない**ので、**ここまでを測る**（#277 の段階 7）。 |
| 根拠 | #277 / ManageController.ChangeEmail |
| テスト | `RT27706_メアドの変更は確認を挟む` |

**手順**

1. 使い捨ての利用者を作る
1. 管理画面に、いまのメアドが出ている
1. メアドの変更を送る
1. この時点では、まだ変わっていない
1. 古いメアドのままサインインできる

**検証（合否を判定する）**

- いまのメアドが出る
- HTTP 200（確認の画面）
- 入力の画面ではない（確認の画面に移っている）
- その場で変わってはいない
- メアドは元のまま
- 新しいメアドにはなっていない
- 古いメアドでサインインできる

**補足**

- **確認の後（メールの符号を使った先）は測っていない。****E2E はメールを読めない。** 測っているのは**「押しただけでは変わらない」**ところまで。

## RT-277.7 GDPR の参照は、自分の利用者データを JSON のファイルとして返す

| | |
|---|---|
| 観点 | **自分のデータを持ち出せること**（データ ポータビリティ）を見る。**ファイルとして返す**ので、`Content-Type` と `Content-Disposition` も押さえる。**中身は自分のもの**であること（利用者名とメアドが入っている）。 |
| 根拠 | #277 / ManageController.ReferGdprPersonalData |
| テスト | `RT27707_GDPRの参照は自分のデータをJSONで返す` |

**手順**

1. 使い捨ての利用者を作って、サインインする
1. 参照の口を叩く
1. 中身が自分のものである

**検証（合否を判定する）**

- HTTP 200
- application/json で返る
- ファイル名が user.json である
- JSON として読める
- 利用者名が自分のものである
- メアドが自分のものである
- PasswordHash は入っていない
- SecurityStamp は入っていない
- TotpAuthenticatorKey は入っていない
- TotpTokens は入っていない
- DeviceToken は入っていない

## RT-277.8 GDPR の消去で、利用者の行ごと消え、その利用者ではサインインできなくなる

| | |
|---|---|
| 観点 | **消去は、行ごと消す**（#299 でそう改めた）。**`Users` の行と、外部キー（`ON DELETE CASCADE`）で落ちる子**（ロール・外部ログイン・クレーム・2 要素認証のトークン・WebAuthn の資格情報・同意の記録・`sub` の対応表・**その利用者が登録したクライアント**）**が消える。****以前は属性を潰す実装**だったが、**潰す対象（`Users.UserName` / `ClientID`）が外部キーの参照先**で、**WebAuthn を使う人とクライアントを登録した人は、消去が DB に弾かれていた**（例外は握られるので画面は成功に見えた。#300）。 |
| 根拠 | #277 / #299 / ManageController.DeleteGdprPersonalData |
| テスト | `RT27708_GDPRの消去で個人情報が消える` |

**手順**

1. 使い捨ての利用者を作って、属性データとクライアント登録を入れる
1. 消去の口を叩く
1. サインアウトしている
1. 消した利用者では、もうサインインできない
1. 管理画面の一覧から、その利用者が消えている

**検証（合否を判定する）**

- クライアントを登録できている（前提）
- 属性データが入っている（前提）
- どこかへリダイレクトする（消去の成功）
- 管理画面が開かない
- 利用者名では入れない
- メアドでも入れない
- 元の利用者名が出ない
- 元のメアドが出ない
- 利用者 id も一覧に出ない（行ごと消えている）

**補足**

- **行ごと消える**（#299）。**以前は属性を潰すだけだった**ので、**一覧には利用者 id の名前で残っていた。****`Users` への外部キーは 8 本すべて `ON DELETE CASCADE`** なので、**子の行は DB が落とす**（`mem` では WebAuthn の資格情報だけ、画面の側で消している）。
- **クライアントを登録した利用者で測っている**（#299）。**当時は `Saml2OAuth2Data.ClientID` が `Users.ClientID` を参照していた**ので、**「`ClientID` を利用者 id で潰す」実装では、`UPDATE` が外部キーで弾かれ、消去が丸ごと失敗していた**（例外は握られ、画面は成功に見えた。#300）。**行ごと消す形では、cascade で登録も落ちる。** **#307 の段階 5-a-1 で、外部キーは `OwnerUserId` → `Users.Id` に張り替わった** — **1 人が n 件持てるので、n 件とも落ちる。**
- **この 3 つは、別々のことを見ている。****サインインできないこと**は、**行が無くても、属性が潰れていても成り立つ**（以前の実装では `EmailConfirmed = false` が効いていた。実測）。**行ごと消えたかどうかは、利用者 id が一覧に出ないこと**で分かる。

## RT-277.9 管理画面の一覧に n 件出て、**別々に編集できる**

| | |
|---|---|
| 観点 | **1 利用者 n クライアント**になった（#307 の段階 5-a-1）が、**画面は「所有者の先頭 1 件」しか扱えなかった** — **2 件目は、動的登録で作れても画面に出てこなかった。****段階 5-a-2 で一覧にした**ので、**並ぶこと・どれを編集するか指せること・取り違えないこと**を測る。 |
| 根拠 | #307 の段階 5-a-2 / ManageController.Saml2OAuth2DataList |
| テスト | `RT27709_一覧にn件出て別々に編集できる` |

**手順**

1. 画面から 2 件登録する
1. 一覧に 2 件とも出る
1. 並びは client_id の昇順
1. 2 件目を指して編集の画面を開く
1. 2 件目だけを直しても、1 件目は変わらない
1. 後片付け

**検証（合否を判定する）**

- 1 件目が登録できる
- 2 件目も登録できる
- 別の client_id である
- 一覧は 2 件
- 1 件目が出る
- 2 件目が出る
- 昇順である
- その client_id が出る
- 編集中の印が付く
- client_id を作り直すボタンは出ない
- 2 件目は直った
- 1 件目は変わっていない
- 一覧は 2 件のまま
- 全部消える

**補足**

- **段階 5-a-2 より前は、2 件目の保存で 1 件目が消えていた** — **画面が 1 件だけを扱うために、古い行を消していた**ためである。
- **並びを決めたのは段階 5-a-2**（`Saml2OAuth2DataProvider.GetByOwner` の `ORDER BY`）。**`mem` も方言 3 つも同じ順**にしてある — **決めていないと、一覧の行が毎回入れ替わる。**
- **作り直すと別のクライアントになり、更新ではなく新規の登録になる。****`registration_access_token` も引き継げない**ので、**動的登録で作られた行は、管理 API（RFC 7592）から触れなくなる。**

## RT-277.10 **他人の `client_id` は、画面から編集も削除もできない**

| | |
|---|---|
| 観点 | **一覧から `clientId` を受ける**ようにした（#307 の段階 5-a-2）。**URL もフォームも書き換えられる**ので、**所有者の照合はサーバ側で行う。****動的登録の側は `registration_access_token` で守っている**（RFC 7592 §2）が、**画面の側は「サインインしている利用者が所有者か」だけが頼り**である。 |
| 根拠 | #307 の段階 5-a-2 / Saml2OAuth2DataProvider.GetByOwnerAndClientID |
| テスト | `RT27710_他人のclient_idは画面から触れない` |

**手順**

1. 他人の client_id を指して、編集の画面を開く
1. 自分の一覧にも出ない
1. 在りもしない client_id でも、同じように断る
1. 削除も通らない（他人の登録は残る）

**検証（合否を判定する）**

- 編集の画面にならない
- その client_id が画面に出ない
- 一覧に他人の登録が出ない
- 自分の一覧は 0 件
- 編集の画面にならない
- 他人の登録は残っている

**補足**

- **「在るが自分の物でない」と「無い」を撃ち分けない** — **他人の `client_id` を当てられたかどうかを、外から分からせない**ためである（**動的登録の `404` と同じ倒し方**。RFC 7592 §2.1）。

## RT-277.11 一覧から **1 件だけ**消せる（残りは残る）

| | |
|---|---|
| 観点 | **削除は一覧の行から行う**ようにした（#307 の段階 5-a-2）。**段階 5-a-1 までは「所有者の先頭 1 件」を黙って消していた** — **n 件になると、どれが消えるのか押す側に分からない。****行から `clientId` を渡す**ので、**指した 1 件だけが消える。** |
| 根拠 | #307 の段階 5-a-2 / ManageController.RemoveSaml2OAuth2Data |
| テスト | `RT27711_一覧から1件だけ消せる` |

**手順**

1. 2 件登録する
1. 一覧の 2 行目だけを消す
1. 残った 1 行目は、まだ編集できる
1. 消した行は、もう開けない
1. 後片付け

**検証（合否を判定する）**

- 一覧は 2 件
- 一覧の行から送れた
- 一覧は 1 件になる
- 残っているのは 1 行目
- 編集の画面が開く
- 編集の画面にならない
- 全部消える

## RT-279.1 SameSite=None を宣言した Cookie が、Cookie ポリシーで格上げされない

| | |
|---|---|
| 観点 | **`app.UseCookiePolicy()` の引数を外し、DI 側に一本化した**（#279）。**引数を渡す overload は DI の設定を読まない**ので、**一本化し損なうと `MinimumSameSitePolicy` の明示が失われ、`samesite` 属性ごと出なくなる**（実測）。**属性が無ければブラウザ側の既定（Chrome は `Lax`）が適用される**ので、**ID 連携の外部ログインや `response_mode=form_post` の戻りで、Cookie が送られなくなる。****ブラウザを使わないと気付けない**ので、ここで固定する。 |
| 根拠 | #279（上流 Open棟梁 #541） |
| テスト | `RT27901_SameSiteがNoneのCookieが格上げされない` |

**手順**

1. 自己テストのボタンを押して、Set-Cookie を受け取る
1. test_state の Cookie が SameSite=None のままである
1. HttpOnly も効いている

**検証（合否を判定する）**

- Set-Cookie が返る
- test_state の Set-Cookie がある
- samesite=none である
- httponly が付く

**補足**

- **`CookieSecurePolicy` の既定（空）は、`Secure` を強制する**（#566。以前は各 Cookie の宣言に従った）。**平文 HTTP では サインインできなくなる**ので、そのときだけ `sameasrequest` にする。強制する配備では、名前の先頭に `__Host-` が付く。

## RT-292.1 上流 IdP の管理画面で、登録を足して・直して・消せる

| | |
|---|---|
| 観点 | **上流の登録を、運用で足せるようにする**（#292 の段階 2）。**設定ファイルを書き換えずに増やせる**ことが、この段階の値打ちである。**上流の登録は配備全体のもの**なので、**画面は `UsersAdmin` の隣**に置き、**認可も同じ**（`EnableAdministrationOfUsersAndRoles` ＋ `SystemAdmin`）。 |
| 根拠 | #292 の段階 2 |
| テスト | `RT29201_管理画面で上流を足して直して消せる` |

**手順**

1. 一覧が開く
1. 上流を足す（SAML2 の行）
1. 表示名を直す
1. 消す

**検証（合否を判定する）**

- 一覧に「追加」の導線が在る
- 追加すると一覧へ戻る
- 一覧に出る
- 表示名も出る
- 編集すると一覧へ戻る
- 新しい表示名が出る
- 削除できる
- 一覧から消える

## RT-292.2 user store に足した上流が、サインイン画面の導線に出る

| | |
|---|---|
| 観点 | **設定ファイルを書き換えずに、上流を増やせること**（#292 の段階 2）。**読む順は 設定 → user store** なので、**設定の行と DB の行が、両方とも導線に出る。****出なければ、画面は登録を見ていない** — **管理画面だけ在っても、連携は増えない。** |
| 根拠 | #292 の段階 1・2 |
| テスト | `RT29202_DBに足した上流がサインイン画面に出る` |

**手順**

1. 足す前のサインイン画面を見る
1. user store に 1 件足す
1. サインイン画面に、その導線が出る
1. 後片付け（消して、導線も消える）

**検証（合否を判定する）**

- 足す前は、その導線が無い
- 足した上流の導線が出る
- 設定の行（既定の導線）も残っている
- 消すと導線も消える

## RT-292.3 管理者でなければ、上流 IdP の管理画面は開かない

| | |
|---|---|
| 観点 | **上流の登録は配備全体のもの**なので、**`SystemAdmin` だけが編める**（`UsersAdmin` / `RolesAdmin` と同じ認可）。**雛形のテスト利用者は `User` / `Admin` しか持たない**ので、**その利用者では開かないこと**を見る。 |
| 根拠 | #292 の段階 2 / #258 |
| テスト | `RT29203_管理者でなければ上流の管理画面は開かない` |

**手順**

1. テスト利用者でサインインする（管理者とは別の入れ物）
1. 一覧を開く

**検証（合否を判定する）**

- テスト利用者でサインインできている
- 一覧の画面にならない

**観測（判定しない）**

- 応答
  - **門番が例外を投げる**ので、エラー画面か 500 になる（`UsersAdmin` と同じ振る舞い）。

## RT-292.4 上流ごとの署名鍵（`.pfx`）が、user store でも往復する

| | |
|---|---|
| 観点 | **(2) の署名鍵を、上流ごとに替えられるようにした**（#292 の段階 4-a）。**段階 4-b は、それを DB と画面からも扱えるようにしたもの**である。**`.pfx` のパスワードは暗号化して保管する**（#297）ので、**読み直したときに平文に戻ること**を測る — **戻らなければ `.pfx` を開けず、黙って共通設定に倒れる。** |
| 根拠 | #292 の段階 4-b / #297 |
| テスト | `RT29204_上流ごとの署名鍵がuser_storeでも往復する` |

**手順**

1. 署名鍵付きで足す
1. 編集画面を開くと、同じ値が出る
1. 後片付け

**検証（合否を判定する）**

- 追加できる
- `.pfx` のパスが往復する
- パスワードが平文に戻る
- 暗号文がそのまま出ていない
- 消せる

**補足**

- **このケースが測るのは、入れ物（表・辞書）と画面である。****DB の行の鍵で実際に署名するところまでは測っていない** — **配備の `.pfx` のパスワードをテストに持たせない**ためである（`14_TESTING.md` 9 節）。**指定した鍵で署名していることは、`CN-5.5`（コンテナ。設定の行）とその歯抜けで測っている。**

## RT-294.1 登録に auth を明記していないクライアントは、scope=auth を付けても同意画面を飛ばせない

| | |
|---|---|
| 観点 | **以前は、要求に `auth` を付けるだけで同意画面を飛ばせた**（`AccountController.OAuth2Authorize` が、要求された scope をそのまま見ていた）。**同意を求めるかを、クライアントが決めていた**ことになる。**いまは、登録に明記したクライアントの要求だけを数える。** |
| 根拠 | OIDC Core §3.1.2.4 / §3.1.2.6（consent_required）/ #294 |
| テスト | `RT29401_登録にauthが無ければ同意画面を飛ばさない` |

**手順**

1. scope=openid auth、prompt=none を指定して認可リクエストを送る

**検証（合否を判定する）**

- エラーは consent_required
- 認可コードは発行されない

**補足**

- **このテストは「許可」を押さない。** 押すと記録が残り、**DB ストアでは 2 回目の実行から測れなくなる**（`TestClients` の表に注記してある）。

## RT-294.2 登録に auth を明記したクライアントは、同意画面を出さずに code を返し、scope を auth と openid に絞る

| | |
|---|---|
| 観点 | **`auth` の働きそのものは残す**（認証だけをしたいクライアント向け）。**登録で絞った結果、明記したクライアントで効かなくなっていない**ことを確かめる。**属性は渡さない**ので、`email` を一緒に要求しても発行されない（`FilterClaimAtAuth`）。 |
| 根拠 | OIDC Core §3.1.2.4 / #294 |
| テスト | `RT29402_登録にauthを明記すれば同意画面を飛ばす` |

**手順**

1. scope=openid auth email、prompt=none を指定して認可リクエストを送る
1. code をトークンに交換し、発行された scope を見る

**検証（合否を判定する）**

- 認可コードが返る（同意画面を飛ばした）
- auth が発行される
- email は発行されない（属性を渡さない）

## RT-294.3 scope=AUTH は auth として扱わない（登録に auth を明記したクライアントでも、同意画面を飛ばさない）

| | |
|---|---|
| 観点 | **以前は小文字にしてから比べていた**ので、`AUTH` でも同意画面を飛ばした。**scope の値は case-sensitive**（RFC 6749 §3.3）。**`AUTH` は、この配備が扱わない別の scope** である。 |
| 根拠 | RFC 6749 §3.3 / #294 |
| テスト | `RT29403_authは大文字小文字を区別する` |

**手順**

1. scope=openid AUTH、prompt=none を指定して認可リクエストを送る

**検証（合否を判定する）**

- エラーは consent_required
- 認可コードは発行されない

## RT-294.4 確認待ちのメアドで登録し直しても、既存の利用者は作り直されない

| | |
|---|---|
| 観点 | **以前は、確認待ちの利用者を消して、送られてきたパスワードで作り直していた。****他人が登録し直すとパスワードを差し替えられ**、**確認のメールは本人に届くので、本人が踏むと差し替えたパスワードのまま確認済みになった。****作り直しをやめ、既存の利用者に確認のメールを送り直すだけにした**（画面は成功のときと同じ）。 |
| 根拠 | #294（AccountController.SignUp.cs のレビュー 1・3・4） |
| テスト | `RT29404_確認待ちのメアドで登録し直しても作り直されない` |

**手順**

1. 1 人目をサインアップする（メアドは確認待ちのまま）
1. 同じメアドで、別の利用者名で登録し直す
1. 管理画面の一覧で、利用者を確かめる
1. 後片付け : 管理画面から削除する

**検証（合否を判定する）**

- HTTP 200
- **成功のときと同じ画面**（メアド検証の画面。入力欄もエラーも無い）
- **1 人目が残っている**（消して作り直していない）
- **2 人目は作られていない**

**補足**

- **パスワードは変わらない。** 忘れていれば、パスワードの失念から戻せる（確認前でもリセットできる）。**確認のメールは 1 人目に送り直される**（中身は測れない）。

## RT-294.5 パスワードの失念は、居ないメアドでも、居るメアドと同じ画面になる

| | |
|---|---|
| 観点 | **コメントには「ユーザーが存在しないことを（UI経由で）公開しない」と書いてあった**が、**居なければ入力画面を出し直し、居れば確認画面を出していた。****画面の違いで、メアドが登録されているかが分かった。****どちらも確認画面を返す**ように直した（メールは居るときだけ送る）。 |
| 根拠 | #294（AccountController.SignUp.cs のレビュー 2） |
| テスト | `RT29405_パスワードの失念は居ないメアドでも同じ画面になる` |

**手順**

1. 居る利用者を作る（サインアップ。確認待ちでもリセットできる）
1. 居るメアドで、パスワードの失念を送る
1. 居ないメアドで、パスワードの失念を送る
1. 後片付け : 管理画面から削除する

**検証（合否を判定する）**

- HTTP 200（居る）
- 確認画面になる（入力欄が無い）
- HTTP 200（居ない）
- **確認画面になる**（入力画面を出し直さない）
- **居るときと同じ画面である**（題名・見出し・欄）

## RT-294.6 利用者が居ないメアド検証・リセットは、500 にならずエラー画面になる

| | |
|---|---|
| 観点 | **メールのリンクは、利用者が消えた後にも踏まれる**（古いメール・書き換えた URL）。**以前は、引けなかった利用者（null）をそのまま Identity に渡し、500 になっていた。****4 か所とも、エラー画面を返す**ように直した。 |
| 根拠 | #294（AccountController.SignUp.cs のレビュー 5） |
| テスト | `RT29406_利用者が居ないときはエラー画面になる` |

**手順**

1. GET /Account/EmailConfirmation
1. POST /Account/EmailConfirmation（約款に同意）
1. GET /Account/ResetPassword
1. POST /Account/ResetPassword

**検証（合否を判定する）**

- GET /Account/EmailConfirmation : HTTP 200（500 にならない）
- GET /Account/EmailConfirmation : エラー画面になる
- POST /Account/EmailConfirmation : HTTP 200（500 にならない）
- POST /Account/EmailConfirmation : エラー画面になる
- GET /Account/ResetPassword : HTTP 200（500 にならない）
- GET /Account/ResetPassword : エラー画面になる
- POST /Account/ResetPassword : HTTP 200（500 にならない）
- POST /Account/ResetPassword : エラー画面になる

**補足**

- **(2) は約款を出す配備（DisplayAgreementScreen）でだけ、利用者を引く枝に入る。****出さない配備では、入口でエラー画面になる**（どちらでもエラー画面であることは同じ）。

## RT-294.7 リセット画面は、code が合わなければメアドを出さない（エラー画面になる）

| | |
|---|---|
| 観点 | **以前は code を確かめずに、userId の利用者のメアドを画面に出していた。****userId が分かれば、code が何でもメアドが読めた。****code を確かめてから画面を出す**ように直した（合わなければエラー画面）。 |
| 根拠 | #294（AccountController.SignUp.cs のレビュー 6） |
| テスト | `RT29407_リセット画面はcodeが合わなければメアドを出さない` |

**手順**

1. 利用者を作り、管理画面の一覧で id を引く
1. でたらめな code で、リセット画面を開く
1. 後片付け : 管理画面から削除する

**検証（合否を判定する）**

- HTTP 200（500 にならない）
- **エラー画面になる**
- **メアドが画面に出ない**

**補足**

- **正しい code での表示は測れない**（code はメールでしか届かない）。

## RT-294.8 TOTP でサインインすると、セッションが初期化され、1 回間違えても戻り先へ戻る

| | |
|---|---|
| 観点 | **パスワード・コードの 2FA・プッシュ承認は、サインインの後にセッションを初期化する**（セッション ID の切り替え、`auth_time` と OP のセッション（#310 の `sid`）の Cookie）。**TOTP の 2 か所だけ、それを呼んでいなかった。****また、1 回間違えると画面を出し直すときに戻り先を渡さず、認可要求の続きに戻れなかった。** |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 1・4） |
| テスト | `RT29408_TOTPでサインインするとセッションが初期化される` |

**手順**

1. 利用者を作り、認証アプリを登録して 2FA を有効にする
1. パスワードでサインインし、手段に認証アプリを選ぶ
1. まず、間違ったコードを送る
1. 正しいコードを送る（再表示されたフォームから）

**検証（合否を判定する）**

- TOTP の入力画面へ送られる
- HTTP 200（再表示）
- エラーが出ている
- **再表示のフォームが、戻り先を持っている**
- **戻り先へリダイレクトする**
- **`auth_time` の Cookie が書かれている**（InitSessionAfterlogin）
- **OP のセッションの Cookie が書かれている**（#310 の `sid` の元）
- 保護された画面が開く

## RT-294.9 回復コードでサインインしても、セッションが初期化され、戻り先へ戻る

| | |
|---|---|
| 観点 | **RT-294.8 と同じ穴が、回復コードの口にもあった。** |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 1） |
| テスト | `RT29409_回復コードでサインインするとセッションが初期化される` |

**手順**

1. 利用者を作り、認証アプリを登録して 2FA を有効にする（回復コードも受け取る）
1. パスワードでサインインし、認証アプリを選んだ後、回復コードの画面へ
1. 回復コードを送る

**検証（合否を判定する）**

- 回復コードの入力画面が開く
- **戻り先へリダイレクトする**
- **`auth_time` の Cookie が書かれている**（InitSessionAfterlogin）
- **OP のセッションの Cookie が書かれている**（#310 の `sid` の元）

## RT-294.10 2FA の途中でなければ、TOTP・回復コードの画面はエラー画面になる

| | |
|---|---|
| 観点 | **コードの 2FA（SendCode / VerifyCode）は、パスワードを通った後でなければエラー画面を返す。****TOTP・回復コードの画面だけ、確かめるコードがコメントアウトされていて、誰でも開けた。** |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 5） |
| テスト | `RT29410_2FAの途中でなければTOTPの画面は開かない` |

**手順**

1. GET /Account/LoginWithTwoFactorAuthenticator?rememberMe=false
1. GET /Account/LoginWithTwoFactorAuthenticatorRecoveryCode

**検証（合否を判定する）**

- /Account/LoginWithTwoFactorAuthenticator?rememberMe=false : HTTP 200
- /Account/LoginWithTwoFactorAuthenticator?rememberMe=false : **エラー画面になる**（入力画面を出さない）
- /Account/LoginWithTwoFactorAuthenticatorRecoveryCode : HTTP 200
- /Account/LoginWithTwoFactorAuthenticatorRecoveryCode : **エラー画面になる**（入力画面を出さない）

## RT-294.11 TOTP を続けて間違えると、ロックアウトの画面になる（404 にならない）

| | |
|---|---|
| 観点 | **`Lockout` はアクションではなく画面である**（`Views/Shared/Lockout.cshtml`）。**TOTP・回復コードの 2 か所だけ `RedirectToAction("Lockout")` で、行き先が 404 だった。** |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 3） |
| テスト | `RT29411_TOTPを続けて間違えるとロックアウトの画面になる` |

**手順**

1. パスワードでサインインし、認証アプリを選ぶ
1. ロックアウトするまで、間違ったコードを送る（上限 20 回）

**検証（合否を判定する）**

- HTTP 200（404 にならない）
- **ロックアウトの画面になる**

## RT-294.12 画面に出していない手段を選ぶと、送らずに選び直しになる

| | |
|---|---|
| 観点 | **選ばれた手段を、画面に出した選択肢と突き合わせていなかった。****知らない値は TOTP として扱い、認証アプリを登録していない利用者も TOTP の画面へ送っていた。** |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 9） |
| テスト | `RT29412_画面に出していない手段は選べない` |

**手順**

1. パスワードでサインインし、存在しない手段を選ぶ

**検証（合否を判定する）**

- HTTP 200（選び直しの画面）
- **手段の選択画面が、エラー付きで出し直される**

## RT-294.13 コードの 2FA（Email）で間違えると文言が出て、ブラウザ記憶は既定で入っていない

| | |
|---|---|
| 観点 | **net10.0 版は、コードの誤り（`Failed`）で文言を出していなかった**（`IsNotAllowed` だけを見ていた）。**両版とも、ブラウザ記憶を常に入れた状態で画面を出していた**（既定のままだと、そのブラウザでは次から 2FA を飛ばした）。 |
| 根拠 | #294（AccountController.TwoFactor.cs のレビュー 2・6） |
| テスト | `RT29413_コードの2FAで間違えると文言が出る` |

**手順**

1. 利用者を作り、2FA を有効にする
1. パスワードでサインインし、手段に Email を選ぶ
1. 間違ったコードを送る

**検証（合否を判定する）**

- **ブラウザ記憶のチェックボックスが、既定で入っていない**
- HTTP 200（再表示）
- **エラーの文言が出る**

## RT-294.14 メールの送信に失敗しても、画面は普段どおりで、サイトは落ちない

| | |
|---|---|
| 観点 | **メールの送信は `async void` で、呼ぶ側は待っていなかった。****SMTP の失敗が処理されない例外になり、net10.0 版ではプロセスが落ちた**（サインアップ・パスワードの失念は、誰でも押せる）。**送信を要求から切り離し、失敗は受け止めて記録する**ように直した。 |
| 根拠 | #294（AccountController.Helper.cs のレビュー 1） |
| テスト | `RT29414_メールの送信に失敗してもサイトは落ちない` |

**手順**

1. サインアップする（確認のメールの送信が失敗する）
1. 同じメアドで、パスワードの失念を送る（リセットのメールの送信も失敗する）
1. 送信の失敗が起きるのを待ってから、サイトがまだ応えるかを見る
1. 後片付け : 管理画面から削除する

**検証（合否を判定する）**

- HTTP 200
- **メアド検証の画面になる**（送信の失敗を画面に出さない）
- HTTP 200
- 確認画面になる（入力欄が無い）
- **サイトが応える**（プロセスが落ちていない）

**補足**

- **送信の失敗は、OPERATION ログに「could not be sent」として残る**（E2E では読まない）。

## RT-294.15 /device_verify は、AntiForgery トークンが無ければ承認しない

| | |
|---|---|
| 観点 | **画面はトークンを埋めていたが、アクションが検証していなかった。****認証の Cookie は `SameSite=None`** なので、**別のサイトからの POST にも Cookie が付く。****利用者が意図しない `user_code` の承認を送らせられた。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー S1）/ OWASP CSRF Prevention |
| テスト | `RT29415_device_verifyはトークンが無ければ承認しない` |

**手順**

1. 機器 : デバイス認可を始める
1. サインイン済みの利用者のブラウザから、トークン無しで承認を送る
1. 機器 : トークンを要求する

**検証（合否を判定する）**

- **承認されない**（"Accepted." を出さない）
- **まだ authorization_pending**（承認は通っていない）
- トークンを発行しない

## RT-294.16 同意の記録が無いクライアントの Hybrid は、同意を求める（prompt=none なら consent_required）

| | |
|---|---|
| 観点 | **同意の判定は、code の分岐の中にしか無かった。****Implicit と Hybrid は、サインインしていれば同意を確かめずにトークンを発行した**（#272 の `consent_required` も効いていなかった）。**3 つのフローで共通にした。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー S2）/ OIDC Core §3.1.2.6 |
| テスト | `RT29416_同意の無いHybridは同意を求める` |

**手順**

1. prompt=none で要求する
1. prompt を付けずに要求する

**検証（合否を判定する）**

- **consent_required が返る**
- code も id_token も返さない
- **フラグメントで返る**（トークンを含む応答の形）
- **同意画面が出る**（トークンを返さない）

**補足**

- **「許可」は押さない**（`TestClient_19` に同意の記録を残さない）。

## RT-294.17 auth_time の Cookie を書き換えても、max_age の再認証は飛ばせない

| | |
|---|---|
| 観点 | **`max_age` の判定と id_token の `auth_time` は、平文の Cookie を読んでいた。****ブラウザ側で書き換えると、再認証を飛ばし、偽の時刻を RP に保証した。****値を改ざんできない形で包む**ようにした（DataProtection / MachineKey）。 |
| 根拠 | #294（AccountController.Authorize.cs のレビュー S3）/ OIDC Core §3.1.2.1 |
| テスト | `RT29417_auth_timeのCookieを書き換えても再認証は飛ばせない` |

**手順**

1. サインインから 5 秒待ち（本当の auth_time は max_age を越える）、auth_time の Cookie を「いま」の平文に書き換える
1. max_age=3 で要求する

**検証（合否を判定する）**

- **認可コードは発行されない**（書き換えた時刻を信じない）
- **再認証の経路へ送られる**（同じ URL へ戻される）

**補足**

- **窓を過ぎてから再認証になった結果は、合否に使わない。** サインインし直したクライアントで、手順 1 から数え直す（`MaxAgeWindow`。#409）。

## RT-294.18 再認証の印の Cookie を書き換えても、prompt=login の再認証は飛ばせない

| | |
|---|---|
| 観点 | **`prompt=login` の印は、平文の Cookie が有るか無いかしか見ていなかった。****ブラウザ側で置くだけで、再認証を飛ばせた。****印は改ざんできない形で包み、再認証を求めた要求に結び付けた。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー S3）/ OIDC Core §3.1.2.1 |
| テスト | `RT29418_再認証の印を書き換えてもprompt_loginは飛ばせない` |

**手順**

1. 再認証の印の Cookie を、平文で置く
1. prompt=login で要求する

**検証（合否を判定する）**

- **認可コードは発行されない**（置いた印を信じない）
- **再認証の経路へ送られる**（同じ URL へ戻される）

## RT-294.19 Hybrid のエラーを JARM（fragment.jwt）で求めると、iss・aud・exp の入った JWT で返る

| | |
|---|---|
| 観点 | **エラーは、response_mode に関係なく query の平文で返していた。****また、Implicit の JARM は aud / exp / iss を入れていなかった**（JARM §2.1 では必須）。**応答の組み立てを 1 か所にまとめ、エラーも response_mode に従うようにした。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー 4・6）/ JARM §2.1 / §2.3 |
| テスト | `RT29419_HybridのエラーはJARMで返る` |

**検証（合否を判定する）**

- **フラグメントに response（JWT）が返る**
- error は consent_required
- **iss が入る**
- **aud は client_id**
- **exp が数値で入る**

## RT-294.20 Hybrid に response_mode=query は使えない（invalid_request が、フラグメントで返る）

| | |
|---|---|
| 観点 | **トークンを含む応答に query は使わない**（OAuth 2.0 Multiple Response Types §5）。**以前は、発行した後で応答を作れず、`error` が空のまま RP へ返っていた。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー 6） |
| テスト | `RT29420_Hybridにresponse_modeのqueryは使えない` |

**検証（合否を判定する）**

- **invalid_request が返る**（error が空でない）
- **フラグメントで返る**（その response_type の既定の形）
- code も id_token も返さない

## RT-294.21 request_uri（PAR）の Request Object と違う client_id を付けると、断る

| | |
|---|---|
| 観点 | **クエリの client_id を、Request Object の値で確かめずに上書きしていた**（RFC 9126 §4 / RFC 9101 §5 は一致を求める）。 |
| 根拠 | #294（AccountController.Authorize.cs のレビュー 8） |
| テスト | `RT29421_RequestObjectと違うclient_idは断る` |

**手順**

1. TestClient で、認可要求を預ける
1. 別のクライアントの client_id と、その request_uri で認可する

**検証（合否を判定する）**

- **認可コードは発行されない**
- **RP へ送らず、エラー画面になる**（どちらの redirect_uri も信じない）

## RT-294.22 同意画面のボタン（許可・拒否・別のアカウント）を送らない POST は、invalid_request を RP へ返す

| | |
|---|---|
| 観点 | **以前は画面を出し直していたが、画面の値（ViewBag）を組まずに返していた。** |
| 根拠 | #294（AccountController.Authorize.cs のレビュー 7） |
| テスト | `RT29422_同意画面のボタンが無いPOSTはinvalid_request` |

**手順**

1. 同意画面を出す
1. ボタンを付けずに POST する（トークンだけを送る）

**検証（合否を判定する）**

- **invalid_request を RP へ返す**
- state がそのまま返る

## RT-294.23 OIDC の ID 連携でサインインすると、連携を始めた画面の ReturnUrl へ戻る

| | |
|---|---|
| 観点 | **以前は、ID 連携の後は常に Home へ戻していた**（`RedirectToLocal(絶対 URL)` はローカルと判定されず Home になる）。**認可要求の途中で ID 連携を使うと、RP への認可が続かなかった。****連携を始めるときに ReturnUrl を控え、戻ってきたら、そこへ返す**ようにした。 |
| 根拠 | #294（AccountController.*.cs のレビュー：ID 連携の戻り先） |
| テスト | `RT29423_OIDCのID連携の後はReturnUrlへ戻る` |

**手順**

1. ReturnUrl を付けて「ID連携でサインイン」を押し、最後まで流す

**検証（合否を判定する）**

- **ReturnUrl へ戻る**（Home ではない）

## RT-294.24 SAML2 の ID 連携でサインインすると、連携を始めた画面の ReturnUrl へ戻る

| | |
|---|---|
| 観点 | **RT-294.23 と同じ穴が、SAML2 の ID 連携にもあった。** |
| 根拠 | #294（AccountController.*.cs のレビュー：ID 連携の戻り先） |
| テスト | `RT29424_SAML2のID連携の後はReturnUrlへ戻る` |

**手順**

1. ReturnUrl を付けて「SAML2 の ID 連携」を押し、最後まで流す

**検証（合否を判定する）**

- **ReturnUrl へ戻る**（Home ではない）

## RT-294.25 登録されていない外部ログインの provider は、500 にならず、サインイン画面へ戻す

| | |
|---|---|
| 観点 | **net10.0 版は、知らない provider で `Challenge` が例外を出し、500 になっていた。****登録されている provider かを確かめてから始める**ようにした（両版）。 |
| 根拠 | #294（AccountController.*.cs のレビュー B4） |
| テスト | `RT29425_知らない外部ログインのproviderはサインイン画面へ戻す` |

**検証（合否を判定する）**

- **500 にならない**
- **サインイン画面へ戻す**

## RT-294.26 サインアップして、メールの確認のリンクを踏むと、サインインできるようになる

| | |
|---|---|
| 観点 | **確認のリンクはメールでしか届かない**ので、**この流れは E2E で 1 度も通していなかった**（カバレッジで `EmailConfirmation` が通っていなかった）。**メールの送信箱（`MailOutbox`）から読む。** |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29426_メアドの確認のリンクを踏むとサインインできる` |

**手順**

1. サインアップする
1. 送信箱から、確認のメールを読む
1. リンクを踏む（約款を出す配備なら、同意して送る）
1. サインインする

**検証（合否を判定する）**

- 確認の前は、サインインできない
- 確認のメールが届く
- HTTP 200
- **エラー画面にならない**（確認が通る）
- **確認の後は、サインインできる**

## RT-294.27 パスワードの失念のメールのリンクから、パスワードをリセットできる

| | |
|---|---|
| 観点 | **リセットのリンクはメールでしか届かない**ので、**この流れは E2E で 1 度も通していなかった。****正しい code のときは、画面に利用者のメアドが出る**（C-30 の裏返し）。 |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29427_パスワードをリセットできる` |

**手順**

1. パスワードの失念を送る
1. 送信箱から、リセットのメールを読む
1. リンクを踏む
1. 新しいパスワードを送る
1. 新しいパスワードでサインインする

**検証（合否を判定する）**

- リセットのメールが届く
- **リセットの画面が開く**（正しい code）
- **画面に利用者のメアドが出る**（正しい code のときだけ。C-30）
- **完了の画面になる**（入力欄もエラーも無い）
- **新しいパスワードで入れる**
- **古いパスワードでは入れない**

## RT-294.28 確認待ちの利用者は、パスワードが合っても違っても、サインインできない（画面にエラーが出る）

| | |
|---|---|
| 観点 | **確認待ちの利用者でサインインするテストが無かった**（C-33 の経路）。**パスワードが合えば確認のメールを送り直し、違えば利用者が居ないときと同じ応答にする。** |
| 根拠 | #294（E2E の拡充 / C-33） |
| テスト | `RT29428_確認待ちの利用者はサインインできない` |

**手順**

1. 正しいパスワードでサインインする
1. 違うパスワードでサインインする

**検証（合否を判定する）**

- 正しいパスワード : **サインインしない**（画面を出し直し、エラーを出す）
- 違うパスワード : **サインインしない**（画面を出し直し、エラーを出す）

## RT-294.29 コードの 2FA（Email）で、メールのコードを入れるとサインインでき、戻り先へ戻る

| | |
|---|---|
| 観点 | **コードはメールでしか届かない**ので、**コードの 2FA が成功する経路は E2E で通していなかった**（RT-294.13 は、間違ったコードの経路だけ）。 |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29429_メールのコードで2FAを通る` |

**手順**

1. パスワードでサインインし、手段に Email を選ぶ
1. 送信箱から、コードを読む
1. コードを入れる

**検証（合否を判定する）**

- コードのメールが届く
- **戻り先へリダイレクトする**（サインインできた）
- `auth_time` の Cookie が書かれている（セッションの初期化）

## RT-294.30 外部ログインの戻りの口（ExternalLoginCallback）は、失敗を 500 にせず、サインインもしない

| | |
|---|---|
| 観点 | **外部プロバイダ（Google など）は E2E で動かせない**ので、**この口は 1 度も叩いていなかった。****失敗の口だけは叩ける**（プロバイダのエラー、外部ログインの Cookie が無い）。 |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29430_外部ログインの戻りの失敗は500にしない` |

**手順**

1. GET /Account/ExternalLoginCallback?remoteError=access_denied
1. GET /Account/ExternalLoginCallback

**検証（合否を判定する）**

- /Account/ExternalLoginCallback?remoteError=access_denied : **サインイン画面へ戻すか、失敗の画面を出す**（500 にしない）
- /Account/ExternalLoginCallback : **サインイン画面へ戻すか、失敗の画面を出す**（500 にしない）
- **サインインしていない**（保護された画面は開かない）

## RT-294.31 ID 連携の受け口（OIDC の Redirect エンドポイント・SAML2 の ACS）は、連携を始めていない要求をエラー画面で断る

| | |
|---|---|
| 観点 | **受け口の失敗の経路を叩いていなかった。****連携を始めた記録（セッションの state・上流）が無ければ、上流の応答を受け取らない。** |
| 根拠 | #294（E2E の拡充）/ #253 |
| テスト | `RT29431_ID連携の受け口は始めていない要求を断る` |

**手順**

1. GET /Account/IDFederationRedirectEndPoint?code=dummy&state=dummy
1. GET /Account/IDFederationRedirectEndPoint?error=access_denied&state=dummy
1. GET /Account/IDFederationAssertionConsumerService?SAMLResponse=dummy&RelayState=dummy

**検証（合否を判定する）**

- /Account/IDFederationRedirectEndPoint?code=dummy&state=dummy : HTTP 200（500 にならない）
- /Account/IDFederationRedirectEndPoint?code=dummy&state=dummy : **エラー画面になる**（サインインしない）
- /Account/IDFederationRedirectEndPoint?error=access_denied&state=dummy : HTTP 200（500 にならない）
- /Account/IDFederationRedirectEndPoint?error=access_denied&state=dummy : **エラー画面になる**（サインインしない）
- /Account/IDFederationAssertionConsumerService?SAMLResponse=dummy&RelayState=dummy : HTTP 200（500 にならない）
- /Account/IDFederationAssertionConsumerService?SAMLResponse=dummy&RelayState=dummy : **エラー画面になる**（サインインしない）
- **サインインしていない**（保護された画面は開かない）

## RT-294.32 既に使われている利用者名でサインアップすると、画面にエラーを出し、利用者を作らない

| | |
|---|---|
| 観点 | **利用者の作成（`CreateAsync`）が失敗する経路を通していなかった**（`AddErrors` が 1 度も通っていなかった）。**確認待ちのメアドの登録し直し（RT-294.4）とは別の経路である**（利用者名の重複は、作成で断られる）。 |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29432_使われている利用者名ではサインアップできない` |

**手順**

1. 同じ利用者名・別のメアドでサインアップする

**検証（合否を判定する）**

- **サインアップの画面を出し直し、エラーを出す**
- **先の利用者のメアドは変わらない**
- **別のメアドの利用者は作られない**

## RT-294.33 メアドの確認・パスワードのリセットは、パラメタが無い・code が違えば、通さない（パスワードは変わらない）

| | |
|---|---|
| 観点 | **RT-294.6 / .7 は「利用者が居ない」経路だけ**で、**パラメタが無い・code が違う・入力が合わない経路は通していなかった。** |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29433_パラメタが無いかcodeが違えば確認もリセットも通さない` |

**手順**

1. GET /Account/EmailConfirmation
1. GET /Account/EmailConfirmation?userId=<作った利用者の Id>&code=bogus
1. GET /Account/ResetPassword
1. POST /Account/ResetPassword（code が違う）
1. POST /Account/ResetPassword（確認の入力が合わない）

**検証（合否を判定する）**

- /Account/EmailConfirmation : HTTP 200（500 にならない）
- /Account/EmailConfirmation : **エラー画面になる**
- /Account/EmailConfirmation?userId=<作った利用者の Id>&code=bogus : HTTP 200（500 にならない）
- /Account/EmailConfirmation?userId=<作った利用者の Id>&code=bogus : **エラー画面になる**
- /Account/ResetPassword : HTTP 200（500 にならない）
- /Account/ResetPassword : **エラー画面になる**
- code が違う : **リセットの画面を出し直し、エラーを出す**
- 確認の入力が合わない : **リセットの画面を出し直し、エラーを出す**
- **パスワードは変わらない**（元のパスワードで入れる）

## RT-294.34 パスワードの失念を続けて送っても、リセットのメールは 1 通だけ（画面は同じ）

| | |
|---|---|
| 観点 | **`MailResendIntervalSeconds` の絞り（C-31）を、パスワードの失念で確かめていなかった**（`SendConfirmEmailForPasswordReset` の絞りの分岐が通っていなかった）。**画面は変えない**ので、**数えられるのは送信箱だけ**である。 |
| 根拠 | #294（E2E の拡充 / C-31） |
| テスト | `RT29434_リセットのメールは続けて送らない` |

**手順**

1. パスワードの失念を送る
1. パスワードの失念を送る

**検証（合否を判定する）**

- (1) **確認の画面になる**（入力欄もエラーも無い）
- (2) **確認の画面になる**（入力欄もエラーも無い）
- **リセットのメールは 1 通だけ**

## RT-294.35 2FA の途中でなければ、コードの 2FA の口（手段の選択・コードの入力・プッシュの状態）は通さない

| | |
|---|---|
| 観点 | **RT-294.10 は TOTP・回復コードの画面（GET）だけ**で、**コードの 2FA の口と、POST・プッシュの状態の口は、2FA の途中でない要求を通していなかった。** |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29435_2FAの途中でなければコードの口は通さない` |

**手順**

1. GET /Account/SendCode?rememberMe=false
1. GET /Account/VerifyCode?provider=Email&rememberMe=false&rememberBrowser=false
1. POST /Account/SendCode
1. POST /Account/VerifyCode
1. GET /Account/TwoFactorPushStatus
1. POST /Account/LoginWithTwoFactorAuthenticator?rememberMe=false
1. POST /Account/LoginWithTwoFactorAuthenticatorRecoveryCode

**検証（合否を判定する）**

- /Account/SendCode?rememberMe=false : HTTP 200
- /Account/SendCode?rememberMe=false : **エラー画面になる**
- /Account/VerifyCode?provider=Email&rememberMe=false&rememberBrowser=false : HTTP 200
- /Account/VerifyCode?provider=Email&rememberMe=false&rememberBrowser=false : **エラー画面になる**
- POST /Account/SendCode : **エラー画面になる**（コードを送らない）
- POST /Account/VerifyCode : **リダイレクトしない**（サインインしない）
- GET /Account/TwoFactorPushStatus : **承認されていない**（`approved` が false）
- POST /Account/LoginWithTwoFactorAuthenticator?rememberMe=false : **エラー画面になる**
- POST /Account/LoginWithTwoFactorAuthenticatorRecoveryCode : **エラー画面になる**
- **サインインしていない**（保護された画面は開かない）

## RT-294.36 2FA のコードのメールが送れなければ、手段の選択の画面を出し直し、文言を出す（500 にしない）

| | |
|---|---|
| 観点 | **コードの送信に失敗する経路（#214 の catch）を通していなかった。****送信の失敗は、IsDebug のサイトが特定のドメイン宛てで起こす**（RT-294.14 と同じ）。 |
| 根拠 | #294（E2E の拡充）/ #214 |
| テスト | `RT29436_2FAのコードを送れなければ選び直しになる` |

**手順**

1. パスワードでサインインし、手段に Email を選ぶ

**検証（合否を判定する）**

- **手段の選択の画面を出し直し、文言を出す**（コードの入力へ進まない）

## RT-294.37 パスワードを続けて間違えると、ロックアウトの画面になり、正しいパスワードでも入れない（確認済み・確認待ちとも）

| | |
|---|---|
| 観点 | **パスワードのサインインでロックアウトする経路を通していなかった**（RT-294.11 は TOTP）。**確認待ちの利用者は、別の経路で失敗を数える**（C-33。`AccessFailedAsync`）。**確認待ちは、上限に達した次の要求でロックアウトの画面になる**（確認済みは、達した要求で）。 |
| 根拠 | #294（E2E の拡充 / C-33） |
| テスト | `RT29437_パスワードを続けて間違えるとロックアウトになる` |

**手順**

1. 確認済み : ロックアウトするまで、違うパスワードを送る（上限 20 回 ＋ 1）
1. 確認待ち : ロックアウトするまで、違うパスワードを送る（上限 20 回 ＋ 1）

**検証（合否を判定する）**

- 確認済み : **ロックアウトの画面になる**
- 確認済み : **正しいパスワードでも、ロックアウトの画面になる**
- 確認待ち : **ロックアウトの画面になる**
- 確認待ち : **正しいパスワードでも、ロックアウトの画面になる**

## RT-294.38 自己テストの結果画面のボタン（UserInfo・リフレッシュ・照会・取り消し）が動き、取り消したトークンは照会で無効になる

| | |
|---|---|
| 観点 | **自己テストは結果画面までしか通していなかった**（`OAuth2AuthorizationCodeGrantClient2` が 1 度も通っていなかった）。**画面のボタンは、トークン・UserInfo・照会・取り消しの各エンドポイントを、サイト自身が叩く。** |
| 根拠 | #294（E2E の拡充） |
| テスト | `RT29438_自己テストの結果画面のボタンが動く` |

**手順**

1. 自己テストを通し、結果画面まで進む
1. 「GetUserClaims」を押す
1. 「IntrospectAccess」を押す
1. 「Refresh」を押す
1. 「IntrospectRefresh」を押す
1. 「RevokeAccess」を押す
1. 「IntrospectAccess」を押す
1. 「RevokeRefresh」を押す
1. 「IntrospectRefresh」を押す

**検証（合否を判定する）**

- UserInfo : **`sub` が返る**
- 照会（access_token）: **有効**
- リフレッシュ : **新しい access_token が画面に出る**
- 照会（refresh_token）: **有効**
- **取り消した access_token は、照会で無効**
- **取り消した refresh_token は、照会で無効**

## RT-294.39 自己テストの受け口は、fragment・form_post の値を画面に出し、検証できない JARM はエラー画面で断る（500 にしない）

| | |
|---|---|
| 観点 | **自己テストの Implicit の受け口（`OAuth2ImplicitGrantClient`）を 1 度も叩いていなかった。****叩いたら、自己テストを始めていない要求の JARM で 500 になった**（net48 版は 302）。**JARM の検証に失敗したら先へ進めない**（#294 の B7）。 |
| 根拠 | #294（E2E の拡充 / B7） |
| テスト | `RT29439_自己テストのImplicitの受け口は検証できないJARMを断る` |

**手順**

1. 値なし（fragment で返る場合。値は画面のスクリプトが読む）
1. state ＋ 値（form_post・query で返る場合）
1. 検証できない JARM : GET /Account/OAuth2ImplicitGrantClient?response=not.a.jwt
1. 検証できない JARM : GET /Account/OAuth2AuthorizationCodeGrantClient?response=not.a.jwt

**検証（合否を判定する）**

- 値なし : HTTP 200（画面を出す）
- state あり : **受け取った値を画面に出す**
- /Account/OAuth2ImplicitGrantClient?response=not.a.jwt : **エラー画面になる**（値を使わない。500 にしない）
- /Account/OAuth2AuthorizationCodeGrantClient?response=not.a.jwt : **エラー画面になる**（値を使わない。500 にしない）

## RT-294.40 プッシュの 2FA（MobileApp）で、端末が承認すると、待っているブラウザのサインインが完了する

| | |
|---|---|
| 観点 | **プッシュの 2FA の成功の経路を、E2E で通していなかった**（RT-213.1 は `/2fa_result` の失敗の口だけ）。**端末の役は、送信箱（`FcmOutbox`）を読んで `/2fa_result` を叩くテストがする。** |
| 根拠 | #294（E2E の拡充）/ #213 |
| テスト | `RT29440_プッシュの2FAで端末が承認するとサインインできる` |

**手順**

1. パスワードでサインインし、手段に MobileApp を選ぶ
1. 端末の役 : 送信箱から、プッシュ通知のコードを読む
1. 端末の役 : `/2fa_result` で承認する
1. ブラウザの役 : 承認の状態を問い合わせる

**検証（合否を判定する）**

- **端末を登録した利用者には、手段に MobileApp が出る**
- **登録した端末へ、コードのプッシュ通知が届く**
- 承認の前 : **`approved` は false**
- 承認の後 : **`approved` が true で、戻り先が返る**
- **サインインが完了している**（保護された画面が開く）

## RT-294.41 **normal の登録のクライアントは、Device グラントでも refresh_token を受け取り、それで更新できる**

| | |
|---|---|
| 観点 | **以前は refresh_token を作って保存するだけで、応答に入れていなかった**（**使われない行が溜まり、機器は期限が切れるたびに利用者の承認からやり直していた**）。**device の登録には、従来どおり発行しない**（ClientModePolicy の表。EX-4.3）。 |
| 根拠 | RFC 8628 §3.5 / RFC 6749 §5.1 / #294 |
| テスト | `RT29441_Deviceグラントでrefresh_tokenが返る` |

**手順**

1. 機器 : POST /device_authz
1. 利用者 : /device_verify で許可する
1. 機器 : grant_type=device_code でトークンを取る
1. その refresh_token で更新できる

**検証（合否を判定する）**

- access_token が返る
- refresh_token が返る
- normal の登録のトークンは device を名乗らない
- 更新で access_token が返る

## RT-294.42 **DPoP で縛ったトークンを /introspect で照会すると、`cnf` の中に `jkt` が返る**

| | |
|---|---|
| 観点 | **リソース サーバは照会の `cnf.jkt` を見て、証明の鍵と突き合わせる**（RFC 9449 §6.2）。**以前は `jkt` を返していなかった**ので、**照会で確かめるリソース サーバは、縛りに気付けなかった**（mTLS の `x5t#S256` だけ入っていた）。 |
| 根拠 | RFC 7662 §2.2 / RFC 7800 §3.1 / RFC 9449 §6.2 / #294 |
| テスト | `RT29442_DPoPで縛ったトークンの照会でcnfのjktが返る` |

**手順**

1. 証明を添えて、認可コードを交換する
1. 発行先の資格情報で照会する

**検証（合否を判定する）**

- active が true
- cnf.jkt が、証明の鍵の指紋と一致する

## RT-294.43 **CIBA を、`/ciba_authz` から `/token` まで `client_assertion`（private_key_jwt）で通せる**

| | |
|---|---|
| 観点 | **FAPI-CIBA は、クライアント認証に private_key_jwt か mTLS を求める。****以前は `/ciba_authz` は `client_assertion` を受けるのに、`/token` は読まなかった**ので、**利用者が承認した後で `invalid_client` になっていた。** |
| 根拠 | CIBA Core §7.1 / §10.1 / RFC 7523 §2.2 / #294 |
| テスト | `RT29443_CIBAをprivate_key_jwtで最後まで通せる` |

**手順**

1. 利用者 : 認証デバイスを登録する
1. クライアント : client_assertion で POST /ciba_authz
1. 利用者 : 認証デバイスで許可する
1. クライアント : client_assertion で POST /token（DPoP の証明を添える。fapi_ciba は送信者に縛れない要求を断る。#502）

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- access_token が返る

## RT-294.44 **発行していない auth_req_id でポーリングすると、`invalid_grant` が返る**

| | |
|---|---|
| 観点 | **以前は内部の状態名（`not_found`）を、そのまま error に入れていた**（仕様に無い値で、RP は意味を読めない）。**Device グラントは #199 で直してあった**ので、それに揃えた。 |
| 根拠 | CIBA Core §11 / RFC 6749 §5.2 / #294 |
| テスト | `RT29444_CIBAの知らないauth_req_idはinvalid_grant` |

**検証（合否を判定する）**

- HTTP 400
- error が invalid_grant

## RT-294.45 **JWT Bearer グラントに壊れた assertion を渡しても、HTTP 500 にしない**

| | |
|---|---|
| 観点 | **以前は `Split('.')[1]`・`dic[iss]`・登録の無い鍵の復号を、確かめずに行っていた**ので、**外から来た値で 500 に落とせた**（他の口は #241 で直してあった）。 |
| 根拠 | RFC 7523 §3.1 / RFC 6749 §5.2 / #241 / #294 |
| テスト | `RT29445_JWTBearerの壊れたassertionで500にしない` |

**手順**

1. JWT でない値
1. iss が文字列でない JWT
1. 登録されていない iss

**検証（合否を判定する）**

- HTTP 400 か 401（500 にしない）
- error が返る
- HTTP 400 か 401（500 にしない）
- error が返る
- HTTP 400 か 401（500 にしない）
- error が返る

## RT-294.46 **scope を省いたトークン要求でも、HTTP 500 にしない**（client_credentials / password / JWT Bearer）

| | |
|---|---|
| 観点 | **scope は OPTIONAL である**（RFC 6749 §4.3.2 / §4.4.2）。**以前は null の `Split` で 500 になっていた**（client_credentials は、上の方では null を守っていた）。 |
| 根拠 | RFC 6749 §3.3 / §4.3.2 / §4.4.2 / RFC 7523 §2.1 / #294 |
| テスト | `RT29446_scopeを省いてもトークンが取れる` |

**手順**

1. client_credentials
1. password
1. JWT Bearer（assertion にも scope を入れない）

**検証（合否を判定する）**

- HTTP 200
- access_token が返る
- HTTP 200
- access_token が返る
- HTTP 200
- access_token が返る

## RT-294.47 **CIBA の request が、payload がオブジェクトでない・iss が文字列でない JWT でも、HTTP 400 で返す**

| | |
|---|---|
| 観点 | **以前は Base64URL の復号だけを守っていて、その後の JSON の読み取りで 500 になっていた。** |
| 根拠 | CIBA Core §13 / RFC 6749 §5.2 / #241 / #294 |
| テスト | `RT29447_CIBAの壊れたrequestで500にしない` |

**手順**

1. payload が配列の JWT
1. iss がオブジェクトの JWT

**検証（合否を判定する）**

- HTTP 400
- HTTP 400

## RT-294.48 **他のクライアントが出した refresh_token は、消費せずに断る**（持ち主はその後も使える）

| | |
|---|---|
| 観点 | **以前は消費（ローテーション）してから、発行先が違うと断っていた。****持ち主が次に使うと「使用済みの再提示」と見なされ、一族ごと失効した**（#188 の段階 3）。 |
| 根拠 | RFC 6749 §6 / RFC 9700 §4.14 / #294 |
| テスト | `RT29448_他のクライアントのrefresh_tokenは消費せずに断る` |

**手順**

1. 持ち主（MVC_Sample）が refresh_token を得る
1. 他のクライアント（TestClient）が出す
1. 持ち主は、その後も更新できる

**検証（合否を判定する）**

- error が invalid_grant
- access_token が返る

## RT-294.49 **revoke の認証方法は、トークン エンドポイントと同じ一覧（`none` を含む）を、introspect は `none` を除いた一覧を広告する**

| | |
|---|---|
| 観点 | **#239 から、revoke / introspect も private_key_jwt と mTLS で通る**のに、**広告は秘密の 2 つのままだった**（広告を見て方法を選ぶ RP は、使えないと判断する）。**一覧は 1 か所（`TokenEndpointAuthMethods`）から作る。****revoke は、秘密を持たないクライアントを `client_id` だけで受ける**ので、`none` も広告する（#508。`RT-508.1`）。**introspect は認証を要する**ので、`none` を除く。 |
| 根拠 | RFC 8414 §2 / RFC 7009 §2.1 / RFC 7662 §2.1 / #294 / #508 |
| テスト | `RT29449_Discoveryが受け付ける認証方法を広告する` |

**検証（合否を判定する）**

- token_endpoint_auth_methods_supported に none（パブリック）が在る
- revocation_endpoint_auth_methods_supported が token_endpoint_auth_methods_supported と同じ（none を含む）
- introspection_endpoint_auth_methods_supported が token_endpoint_auth_methods_supported から none を除いたもの
- request_object_signing_alg_values_supported に RS256 が在る

## RT-294.50 **client_credentials のトークンは、クライアントと同じ名前の利用者が居ても、その利用者に結び付かない**

| | |
|---|---|
| 観点 | **以前は ClientName と同じ名前の利用者を引き、居ればその利用者の sub にしていた。****ClientName はラベル**（登録の時点の所有者の利用者名）なので、**名前を付け替えた後に同じ名前を取った別の利用者に、トークンが結び付いた**（S3）。**client_credentials は資源所有者の居ないトークン**である。 |
| 根拠 | RFC 6749 §4.4 / #294 |
| テスト | `RT29450_client_credentialsのsubは同じ名前の利用者に結び付かない` |

**手順**

1. 管理者 : クライアントと同じ名前の利用者を作る
1. クライアント : client_credentials でトークンを取る
1. /userinfo は、その利用者のメアドを返さない

**検証（合否を判定する）**

- sub はクライアント名
- 利用者のメアドを返さない

## RT-294.51 **fapi2 のクライアントが、PKCE と client_assertion（private_key_jwt）を併用して、認可コードを引き換えられる**

| | |
|---|---|
| 観点 | **FAPI 2.0 は、PKCE と、private_key_jwt か mTLS の両方を求める。****以前は code_verifier が在ると、client_assertion を見ずに PKCE だけで認証した**ので、**証明が PKCE になり、fapi2 の登録は通らなかった**（N1）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / §5.3.2.2 / RFC 7636 / RFC 7523 §2.2 / #294 |
| テスト | `RT29451_PKCEとprivate_key_jwtを併用できる` |

**手順**

1. PKCE（S256）で認可コードを取る（PAR に預ける。#497）
1. code_verifier と client_assertion を送って交換する
1. 違う code_verifier では、client_assertion が正しくても通らない

**検証（合否を判定する）**

- access_token が返る
- access_token を返さない
- error は invalid_grant（RFC 7636 §4.6。F1）

## RT-294.52 **認証の方法を明示したクライアントは、PKCE だけでは認可コードを引き換えられない**（`none` を明示したクライアントは引き換えられ、秘密では認証できない）

| | |
|---|---|
| 観点 | **RFC 6749 §4.1.3 は、コンフィデンシャル クライアントの認証を MUST としている。****以前は code_verifier が在り client_secret が無ければ、登録に関わらず PKCE だけで通した**（C-40）。**登録が空のクライアントは、従来どおり PKCE だけで通す**（既定の挙動を変えない）。 |
| 根拠 | RFC 6749 §4.1.3 / RFC 7591 §2（token_endpoint_auth_method）/ #294 |
| テスト | `RT29452_PKCEだけの引き換えは明示していないクライアントだけ` |

**手順**

1. client_secret_basic を明示したクライアント : PKCE だけでは通らない
1. 同じクライアント : client_secret ＋ PKCE なら通る
1. none を明示したクライアント : PKCE だけで通る
1. none を明示したクライアント : 秘密では認証できない

**検証（合否を判定する）**

- invalid_client
- access_token が返る
- access_token が返る
- invalid_client

## RT-294.53 **scope を省いた認可要求（OAuth 2.0 の code）でも、HTTP 500 にしない**

| | |
|---|---|
| 観点 | **scope は省略できる**（RFC 6749 §3.3）。**以前は null の `Split` で 500 になっていた**（N2）。 |
| 根拠 | RFC 6749 §3.3 / §4.1.1 / #294 |
| テスト | `RT29453_scopeを省いた認可要求で500にしない` |

**検証（合否を判定する）**

- HTTP 500 にならない
- code が返る

## RT-294.54 **fapi2 以外の登録の client_assertion の aud も、issuer の文字列だけを受ける**（トークン エンドポイントの URL・配列は、500 にせず invalid_client で断る）

| | |
|---|---|
| 観点 | **RFC 10070 §4 は、クライアント認証の JWT の aud を issuer の唯一の値に限り、そうでない JWT を断ることを求め、トークン エンドポイントの URL を audience にすることを禁じた**（RFC 7523 §3 の 3 を置き換えた）。**#294 では RFC 7523 §3 に従い、トークン エンドポイントの URL と issuer を受けていた**（#398 でトークン エンドポイントの URL をやめた）。**#294 より前はトークン エンドポイントの URL との完全一致だけ**だったので、**issuer を入れる FAPI 2.0 のクライアントは invalid_client になった**（N4）。**配列の aud は断る**（**以前は HTTP 500** だった）。**issuer を含む要素 2 つ以上の配列（適合性テストの test-array-as-audience-for-client-JWT-assertion の形）も断る**（#397）。 |
| 根拠 | RFC 10070 §4 / RFC 7519 §4.1.3 / #294 / #397 / #398 |
| テスト | `RT29454_client_assertionのaudはissuerだけを受ける` |

**手順**

1. aud = issuer
1. aud = トークン エンドポイント（RFC 10070 §4。#398）
1. aud = 他の値
1. aud = [issuer]（配列）
1. aud = [issuer, 他の値]（配列。RFC 10070 §4。#397）

**検証（合否を判定する）**

- 認証が通る（HTTP 200）
- invalid_client（500 にしない）
- invalid_client（500 にしない）
- invalid_client（500 にしない）
- invalid_client（500 にしない）

## RT-294.55 **登録の grant_types に implicit が無いクライアントの Hybrid（code id_token）の要求は、同意の前に unauthorized_client で断る**

| | |
|---|---|
| 観点 | **認可エンドポイントで発行する経路は、発行の時点（`CheckClientMode`）で grant_types を見ていた**が、**要求の検査では見ていなかった**ので、**利用者に同意させた後で server_error になっていた。****動的登録は組み合わせを揃えるが、構成ファイル・画面の登録は揃っているとは限らない。****code は従来どおり /token で見る**（#307 の段階 1。`RT-307.7`）。 |
| 根拠 | RFC 7591 §2（grant_types）/ RFC 6749 §4.1.2.1 / #294 |
| テスト | `RT29455_grant_typesにimplicitが無ければHybridは同意の前に断る` |

**検証（合否を判定する）**

- 同意画面を出さない
- unauthorized_client

## RT-294.56 **poll の CIBA は、client_notification_token の無い request で受け付ける**

| | |
|---|---|
| 観点 | **client_notification_token は ping / push のときだけ REQUIRED**（CIBA Core §7.1）。**この実装は poll だけを扱う**のに、**以前は必須にしていた**ので、**標準の poll のクライアントは invalid_request で断られた**（N5）。**binding_message は、CIBA Core では OPTIONAL だが、fapi_ciba の登録には FAPI-CIBA ID1 §5.2.2 で求める**（#543。RT-543.1）ので、入れて送る。 |
| 根拠 | CIBA Core §7.1 / #294 |
| テスト | `RT29456_pollのCIBAはclient_notification_tokenを要らない` |

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- auth_req_id が返る
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末

## RT-294.57 **PAR に預ける Request Object の client_id が、認証したクライアントと違えば、invalid_request_object で断る**

| | |
|---|---|
| 観点 | **RFC 9126 §3 は、Request Object の client_id が認証したクライアントであることを求める。****以前は iss だけを照合し、検証と保存は中の client_id で行っていた**ので、**別のクライアントの名義で、預けた要求を作れた**（C-41）。 |
| 根拠 | RFC 9126 §3 / RFC 9101 §6.3 / #294 |
| テスト | `RT29457_PARのRequestObjectのclient_idを照合する` |

**検証（合否を判定する）**

- invalid_request_object
- request_uri を返さない

## RT-294.58 **code_verifier が合わなければ、invalid_grant で断る**（PKCE だけでも、client_secret と併せても）

| | |
|---|---|
| 観点 | **RFC 7636 §4.6 は、code_verifier の不一致を invalid_grant とする。****以前は invalid_client で返していた**ので、**クライアントは「資格情報が違う」のか「code_verifier が違う」のかを区別できなかった**（F1）。 |
| 根拠 | RFC 7636 §4.6 / RFC 6749 §5.2 / #294 |
| テスト | `RT29458_合わないcode_verifierはinvalid_grant` |

**手順**

1. PKCE だけ（TestClient_31。none）
1. client_secret ＋ PKCE（TestClient_30。client_secret_basic）
1. 秘密が違えば、従来どおり invalid_client

**検証（合否を判定する）**

- invalid_grant
- invalid_grant
- invalid_client

## RT-294.59 **/ros に預ける Request Object の client_id が、署名したクライアント（iss）と違えば、預からない**

| | |
|---|---|
| 観点 | **RFC 9101 §6.3 は、Request Object の client_id が要求したクライアントであることを求める。****以前は署名（iss）だけを確かめていた**ので、**自分の鍵で署名した Request Object を、別のクライアントの名義で預けられた**（PAR は C-41 で直した。F5）。 |
| 根拠 | RFC 9101 §6.3 / #294 |
| テスト | `RT29459_rosのRequestObjectのclient_idを照合する` |

**手順**

1. client_id が他のクライアント
1. client_id が署名したクライアント（従来どおり預かる）

**検証（合否を判定する）**

- request_uri を返さない
- request_uri を返す

## RT-294.60 認証アプリの登録画面を開いただけでは、TOTP は登録されない（コードを確かめてから登録される）

| | |
|---|---|
| 観点 | **以前は登録画面（GET）を開いただけで、鍵を保存していた。****そのため、コードを確かめていなくても、管理画面は TOTP を登録済みと出し、サインインの手段にも認証アプリが出ていた。****鍵は TempData に置き、コードを確かめてから保存する**ようにした。**間違えて出し直すときは、同じ鍵を出す。** |
| 根拠 | #294（ManageController.*.cs のレビュー B10） |
| テスト | `RT29460_登録画面を開いただけではTOTPは登録されない` |

**手順**

1. 利用者を作り、2FA を有効にする（認証アプリは、まだ登録しない）
1. 認証アプリの登録画面を開く
1. 管理画面と、サインインの手段を見る
1. 間違ったコードを送る
1. 正しいコードを送る

**検証（合否を判定する）**

- 管理画面は、TOTP を登録済みと出さない
- サインインの手段に、認証アプリが出ない
- エラーの文言が出る
- 出し直した画面の鍵は、最初と同じ
- 間違えた後も、管理画面は TOTP を登録済みと出さない
- 回復コードの画面へ進む
- 管理画面は、TOTP を登録済みと出す

**観測（判定しない）**

- サインインの手段

## RT-294.61 メアドの変更で、いまと同じメアドは断られ、他の利用者のメアドは、新しいメアドと同じ画面になる

| | |
|---|---|
| 観点 | **変わったかどうかを、利用者名と比べていた**（「利用者名＝メアド」だった頃の名残。#151）。**いまと同じメアドを送っても、何も言わずに画面を出し直していた。****他の利用者のメアドを送ると、やはり何も言わずに出し直していた**ので、**そのメアドが使われていることが、画面から分かった。****いまのメアドと比べ、同じなら文言を出し、他の利用者のメアドなら送らずに確認の画面を出す**ようにした。 |
| 根拠 | #294（ManageController.*.cs のレビュー B7） / ManageController.ChangeEmail |
| テスト | `RT29461_同じメアドは断られ他の利用者のメアドは区別されない` |

**手順**

1. 使い捨ての利用者を 2 人作る
1. いまと同じメアド（大文字にしたもの）を送る
1. 他の利用者のメアドを送る
1. メアドは変わっていない

**検証（合否を判定する）**

- 入力の画面が出し直される
- エラーの文言が出る
- HTTP 200（確認の画面）
- 新しいメアドを送ったときと同じ、確認の画面になる
- メアドは元のまま

**補足**

- **パスワードの確認は、2FA を有効にした利用者が必ず失敗していた**（サインインそのもので確かめていた）。**メアドの変更は、設定によらず確かめるようになった**（`RT-294.68`）。

## RT-294.62 利用者名を変えると、WebAuthn の資格情報も新しい名前へ移り、元の名前には残らない

| | |
|---|---|
| 観点 | **資格情報は利用者名で持っている**（`FIDO2Data.UserName` と `StoredCredential.UserId`）。**以前は利用者名を変えても、資格情報を移していなかった。****本人は自分の資格情報を使えなくなり、資格情報は元の名前に残っていた。****名前を変えるときに、資格情報も移す**ようにした（`FIDO.DataProvider.RenameUser`）。 |
| 根拠 | #294（ManageController.*.cs のレビュー S1） / ManageController.ChangeUserName |
| テスト | `RT29462_利用者名を変えると資格情報も移る` |

**手順**

1. 一覧を開く（種データが入っている）
1. 利用者名を変える
1. 変えた後の一覧
1. 元の名前で利用者を作り直しても、資格情報は付いていない

**検証（合否を判定する）**

- 1 件以上ある（前提）
- 資格情報が、新しい名前に付いて来る
- 元の名前に残った資格情報

## RT-294.63 管理画面でサインインし直しただけでは、auth_time は新しくならない（max_age の再認証が効く）

| | |
|---|---|
| 観点 | **以前は、管理画面の操作のたびにサインインし直し、auth_time を「いま」にしていた。****資格情報を確かめない操作（非構造化データの削除など）でも新しくなる**ので、RP が `max_age` で求めた再認証が、行われないまま通っていた。**auth_time を書くのは、資格情報を確かめた所だけ**にした（パスワードの再確認など）。 |
| 根拠 | OIDC Core §2 auth_time / §3.1.2.1 / #294（ManageController.*.cs の 2 回目のレビュー S1） |
| テスト | `RT29463_管理画面の再サインインではauth_timeを新しくしない` |

**手順**

1. サインインし、2FA を有効にしておく（手順 2 で、パスワードを確かめて無効にするため）
1. パスワードを確かめて 2FA を無効にし、すぐに max_age=2 で認可リクエストを送る
1. 非構造化データを消し（サインインし直すだけで、資格情報は確かめない）、すぐに max_age=2 で送る

**検証（合否を判定する）**

- パスワードを確かめた直後は、再認証を求めない（先へ進む）
- 再認証を求める（同意画面にも、認可コードにも進まない）

**補足**

- **手順 3 の操作は、以前は 2FA の有効化だった**が、#568 で有効化もパスワードを確かめる（auth_time を書く）ようにしたので、資格情報を確かめずにサインインし直す、非構造化データの削除に替えた。
- **窓を過ぎてから確かめた結果は、合否に使わない**（通しの負荷で応答が遅れると、窓を越える。#409）。**利用者とクライアントを作り直して、手順 1 から数え直す**（再認証を求めると、OP は再認証の印を残すため。`MaxAgeWindow`）。

## RT-294.64 2FA の無効化は、パスワードを確かめる（無い・間違いなら無効にしない）

| | |
|---|---|
| 観点 | **以前は、セッションさえあれば 2FA を無効にできた**（電話番号の削除・外部ログインの解除も同じ）。**パスワードの再確認を求める**ようにした。**電話番号の削除・外部ログインの解除も、同じ補助（`VerifyPasswordAsync`）で確かめる**（電話番号は SMS が、外部ログインは上流が要るので、E2E では 2FA の無効化で測る）。 |
| 根拠 | #294（ManageController.*.cs の 2 回目のレビュー） |
| テスト | `RT29464_2FAの無効化はパスワードを確かめる` |

**手順**

1. パスワードを送らずに無効にする
1. 間違ったパスワードで無効にする
1. 正しいパスワードで無効にする

**検証（合否を判定する）**

- 無効化のフォームに、パスワードの入力欄がある
- 2FA は有効のまま
- 2FA は有効のまま
- 2FA が無効になる

## RT-294.65 認証アプリの未確定の鍵は、同じブラウザで後からサインインした利用者に使われない

| | |
|---|---|
| 観点 | **未確定の鍵は TempData（Cookie）に置く**（RT-294.60）。**TempData はサインアウトしても残る**ので、**以前は、同じブラウザで後からサインインした利用者に、前の利用者が見た鍵を出していた**（そのまま登録すると、前の利用者がコードを作れる）。**鍵を利用者の id と組にして置き、id が合うときだけ使う**ようにした。 |
| 根拠 | #294（ManageController.*.cs の 2 回目のレビュー） |
| テスト | `RT29465_未確定のTOTPの鍵はほかの利用者に使われない` |

**手順**

1. 利用者 A で、認証アプリの登録画面を開く（登録はしない）
1. 同じブラウザで利用者 B としてサインインし直し、登録画面を開く
1. A の鍵で作ったコードを、B の登録に送る

**検証（合否を判定する）**

- B には、A に出した鍵を出さない
- 登録されない

## RT-294.66 認証アプリを登録した後は、登録画面を開いても鍵を出さない（管理の画面へ戻す）

| | |
|---|---|
| 観点 | **以前は、登録済みの鍵を登録画面に何度でも出していた**（共有鍵と QR コード）。**セッションさえあれば、認証アプリと同じコードを作れるようになった。****登録済みなら、登録画面は出さずに管理の画面へ戻す。** 登録し直すときは、リセットを通す。 |
| 根拠 | #294（ManageController.*.cs の 3 回目のレビュー S1） |
| テスト | `RT29466_登録済みのTOTPの鍵は出さない` |

**手順**

1. 登録画面を開く（GET）
1. 登録の POST を直接送る

**検証（合否を判定する）**

- 管理の画面へ戻す
- 鍵を出さない
- 受けずに、管理の画面へ戻す

## RT-294.67 回復コードの再発行と、認証アプリのリセットは、パスワードを確かめる（無い・間違いなら行わない）

| | |
|---|---|
| 観点 | **以前は、セッションさえあれば、新しい回復コードを画面に出せ、認証アプリを外せた。****回復コードは、それだけで 2FA を通れる。****どちらもパスワードを確かめる**ようにした。 |
| 根拠 | #294（ManageController.*.cs の 3 回目のレビュー S2） |
| テスト | `RT29467_回復コードの再発行とリセットはパスワードを確かめる` |

**手順**

1. 回復コードの再発行 : パスワード無し → 間違い → 正しい
1. 認証アプリのリセット : 間違い → 正しい

**検証（合否を判定する）**

- パスワード無しでは、回復コードを出さない
- 間違ったパスワードでは、回復コードを出さない
- 正しいパスワードなら、回復コードを出す
- 間違ったパスワードでは、認証アプリは登録済みのまま
- 正しいパスワードなら、認証アプリが外れる

## RT-294.68 メアドの変更は、設定によらずパスワードを確かめる（無い・間違いなら確認の画面へ進まない）

| | |
|---|---|
| 観点 | **以前は `RequirePasswordInEditingUserNameAndEmail` が false（既定）だと確かめなかった。****メアドを変えられると、パスワード リセットで乗っ取れる**ので、**メアドの変更だけは、設定によらず確かめる**ようにした（利用者名の変更は、従来どおり設定に従う）。 |
| 根拠 | #294（ManageController.*.cs の 3 回目のレビュー S2） / ManageController.ChangeEmail |
| テスト | `RT29468_メアドの変更はパスワードを確かめる` |

**手順**

1. パスワードを空で送る
1. 間違ったパスワードで送る
1. 正しいパスワードで送る

**検証（合否を判定する）**

- パスワードの入力欄が在る（設定によらず）
- 入力の画面が出し直される（確認の画面へ進まない）
- エラーの文言が出る
- 入力の画面が出し直される（確認の画面へ進まない）
- エラーの文言が出る
- 確認の画面へ進む

## RT-294.69 WebAuthn の資格情報（パスキー）の登録は、パスワードを確かめる（段階 0）

| | |
|---|---|
| 観点 | **以前は、セッションさえあれば資格情報を足せた。****パスキーは、それだけでサインインできる**ので、足した側がずっと入れるようになった。**段階 0（options を作る段）でパスワードを確かめる。** **段階 1 は、段階 0 で Session に置いた options が無いと通らない。** |
| 根拠 | #294（ManageController.*.cs の 3 回目のレビュー S2） |
| テスト | `RT29469_資格情報の登録はパスワードを確かめる` |

**手順**

1. パスワードを空で送る
1. 間違ったパスワードで送る
1. 正しいパスワードで送る

**検証（合否を判定する）**

- options を返さない（status が error）
- challenge を返さない
- options を返さない（status が error）
- challenge を返さない
- options を返す（challenge が在る）

## RT-294.70 管理画面で外したロールは外れる（SystemAdmin を外すと、管理画面が開かなくなる）

| | |
|---|---|
| 観点 | **権限を取り上げられることの確認である。****net10.0 版の mem ストアでは、外しても外れなかった** — Identity Core は正規化した名前（大文字）をストアに渡すが、**ストアは `Name` と突き合わせて見つけられず、何もせずに成功を返していた**（付ける方は #257 で直っていた）。**RT-257.9 は「付ける」しか測っていなかった**ので、見つからなかった。 |
| 根拠 | #294（CmnUserStore.RemoveFromRole。ANALYSIS-IdP.md の C-52） |
| テスト | `RT29470_外したロールは外れる` |

**手順**

1. 管理者が、使い捨ての利用者を SystemAdmin で作る
1. 管理者が、ロールを User だけにする（SystemAdmin を外す）
1. 入り直して、開けなくなる
1. 後片付け : 使い捨ての利用者を削除する

**検証（合否を判定する）**

- 編集できた（一覧へリダイレクトする）
- **一覧が開かない**（SystemAdmin が外れている）
- メニューに導線が出ない
- 削除できた（SystemAdmin を持つかもしれない利用者を残さない）

## RT-294.71 利用者を消したら、その人の refresh_token では access_token を取れない

| | |
|---|---|
| 観点 | **利用者の削除（管理画面・GDPR の削除）は、その人への発行を止めることでもある。****以前は `RefreshTokenDictionary` に利用者の列が無く、更新は利用者を確かめなかった**ので、**消された利用者の access_token を、RP が取り続けられた。** |
| 根拠 | #294（CmnEndpoints.GrantRefreshTokenCredentials。ANALYSIS-IdP.md の C-54） |
| テスト | `RT29471_消された利用者のrefresh_tokenは使えない` |

**手順**

1. 使い捨ての利用者を作り、その人で refresh_token を得る
1. 管理者が、その利用者を消す
1. 消された利用者の refresh_token で更新する

**検証（合否を判定する）**

- 消す前は、更新できる
- invalid_grant で断る
- **access_token を返さない**

**補足**

- **発行済みの access_token は、期限まで残る**（短命なので、ここでは失効させない）。

## RT-294.72 パスワードを変えたら、それより前に発行した refresh_token は使えない（照会も active=false）

| | |
|---|---|
| 観点 | **パスワードを変えるのは、漏れたと思ったときである。****そのとき、漏れた先で取られた refresh_token も止まらなければならない。****SecurityStamp のハッシュを refresh_token に預け、更新と照会で照合する**（パスワードの変更・リセットなど、Identity が SecurityStamp を変える操作で止まる）。 |
| 根拠 | #294（CmnEndpoints.CheckUserOfRefreshToken。ANALYSIS-IdP.md の C-54） |
| テスト | `RT29472_パスワードを変えたら前のrefresh_tokenは使えない` |

**手順**

1. 使い捨ての利用者を作り、その人で refresh_token を得る
1. 本人がパスワードを変える
1. 変える前の refresh_token を照会し、更新する

**検証（合否を判定する）**

- 変える前は、照会が active=true
- **照会に、預けた SecurityStamp のハッシュが出ない**
- 照会が active=false
- 更新は invalid_grant で断る
- **access_token を返さない**

**補足**

- **値は出していない。** 新しいパスワードは構成ファイルの値から作っている（`14_TESTING.md` 9 節）。

## RT-294.73 /SetDeviceToken・/ciba_result・/2fa_result は、認証デバイスのクライアントに発行したトークンだけを受ける

| | |
|---|---|
| 観点 | **以前はトークンの発行先を見ておらず、利用者が同意したどの RP のトークンでも通った。****RP が、利用者の端末の登録を差し替え、CIBA の要求を「許可」し、2FA のプッシュ承認を記録できた。****`AuthenticationDeviceClientIds`（既定は同梱の AuthenticationDevice_Web）に挙げたクライアントだけ**を受ける。 |
| 根拠 | #294（ANALYSIS-IdP.md の C-55） |
| テスト | `RT29473_認証デバイスの口は認証デバイスのトークンだけを受ける` |

**手順**

1. 同じ利用者で、RP のトークンと、認証デバイスのトークンを取る
1. RP のトークンで、3 つの口を叩く
1. 認証デバイスのトークンなら、通る（対照）
1. Android / iOS 版の認証デバイス（AuthenticationDevice）のトークンも、通る

**検証（合否を判定する）**

- /SetDeviceToken : **RP のトークンは 401 で断る**
- /ciba_result : **RP のトークンは 401 で断る**
- /2fa_result : **RP のトークンは 401 で断る**
- /SetDeviceToken : HTTP 200（端末を登録できる）
- /ciba_result : トークンは受ける（合わない auth_req_id なので 400）
- /2fa_result : トークンは受ける（合わないコードなので 400）
- /SetDeviceToken : Android / iOS 版でも HTTP 200（端末を登録できる）

## RT-294.74 /token : grant_type が無ければ invalid_request、未知・大文字小文字の違う値なら unsupported_grant_type

| | |
|---|---|
| 観点 | **以前はどちらも invalid_grant だった**（RFC 6749 §5.2 では、invalid_grant は「グラントそのものが無効」）。**grant_type は大文字小文字を区別する値**なので、`AUTHORIZATION_CODE` も知らない値として扱う（以前は ToLower で通していた）。`RT-196.3` は HTTP ステータスだけを判定し、値は記録していた。 |
| 根拠 | RFC 6749 §5.2 / #294 |
| テスト | `RT29474_grant_typeの誤りをRFCのコードで返す` |

**手順**

1. grant_type を付けずに送る
1. 未知の grant_type を送る
1. 大文字の grant_type（AUTHORIZATION_CODE）を送る

**検証（合否を判定する）**

- invalid_request
- unsupported_grant_type
- unsupported_grant_type（大文字小文字まで比べる）

## RT-294.75 /device_authz の expires_in / interval は、JSON の数値で返る

| | |
|---|---|
| 観点 | **以前は文字列（"1800"）だった。** RFC 8628 §3.2 は数値を求めている。**型に厳しいクライアントは、文字列を読めない。** `EX-4.1` は型を記録するだけだった。 |
| 根拠 | RFC 8628 §3.2 / #294 |
| テスト | `RT29475_device_authzのexpires_inとintervalは数値` |

**検証（合否を判定する）**

- HTTP 200
- expires_in は数値
- interval は数値

## RT-294.76 CIBA : requested_expiry が正の整数でなければ invalid_request、大きすぎれば設定の上限で返す

| | |
|---|---|
| 観点 | **以前は検証も上限も無かった。** 読めない値は `int.TryParse` が 0 にして、**要求は作った瞬間に期限が切れた。** 大きな値なら、**待ちの要求をいくらでも長く残せた。****応答の expires_in / interval も、JSON の数値で返す**（以前は文字列）。 |
| 根拠 | CIBA Core §7.1 / §7.3 / #294 |
| テスト | `RT29476_CIBAのrequested_expiryを検証し上限で頭を打つ` |

**手順**

1. 認証デバイスを登録する（宛先が無いと access_denied になるため）
1. requested_expiry に数値でない値を送る
1. requested_expiry に上限より大きな値を送る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- invalid_request
- HTTP 200
- expires_in は数値
- interval は数値
- **expires_in は上限で頭を打つ**

## RT-294.77 /device_authz を、private_key_jwt（client_assertion）のクライアント認証で通せる

| | |
|---|---|
| 観点 | **以前は RFC 8628 の口（/device_authz と /token）が client_assertion を読んでおらず、****private_key_jwt で登録したクライアントは、デバイス フローを使えなかった**（動的登録は、その組み合わせを登録の時点で断っていた）。 |
| 根拠 | RFC 8628 §3.1 / RFC 7523 / #294 |
| テスト | `RT29477_デバイス認可でprivate_key_jwtが通る` |

**検証（合否を判定する）**

- HTTP 200（以前は 401 / invalid_client）
- device_code が返る

## RT-294.78 /revoke・/introspect : 資格情報も token も無ければ 401（認証の失敗）、資格情報が正しく token が無ければ 400

| | |
|---|---|
| 観点 | **以前は token の有無を先に見ていた**ので、**認証していない要求にも 400 を返していた**（RFC 6749 §5.2 : クライアント認証の失敗は 401）。 |
| 根拠 | RFC 7009 §2.1 / RFC 7662 §2.1 / RFC 6749 §5.2 / #294 |
| テスト | `RT29478_revokeとintrospectは認証を先に行う` |

**手順**

1. 資格情報も token も付けずに送る
1. 資格情報だけを付けて送る（token なし）

**検証（合否を判定する）**

- /revoke : 401
- /introspect : 401
- /revoke : 400 / invalid_request
- /introspect : 400 / invalid_request

## RT-294.79 /par : 同じ名前のパラメタが 2 回来たら invalid_request で断る（1 回なら受ける）

| | |
|---|---|
| 観点 | **以前はカンマでつないだ 1 つの値として受けていた**（例 : scope を 2 回送ると "openid,email"）。**認可要求のパラメタは、1 回までしか含めてはならない。** |
| 根拠 | RFC 6749 §3.1 / RFC 9126 §2.1 / #294 |
| テスト | `RT29479_parは同じ名前のパラメタを断る` |

**手順**

1. scope を 2 回送る
1. 対照 : 1 回なら受ける

**検証（合否を判定する）**

- 400 / invalid_request
- 201（request_uri が返る）

## RT-294.80 /userinfo : POST でも答える。openid スコープの無いトークンには 403 / insufficient_scope

| | |
|---|---|
| 観点 | **以前は GET しか受けず**（OIDC Core 5.3.1 は GET と POST の両方を MUST としている）、**openid の無いトークン（client_credentials など）にも 200 で sub を返していた**（UserInfo は、OIDC の認証要求で得たトークンで問い合わせる口。RFC 6750 §3.1）。 |
| 根拠 | OIDC Core 5.3 / 5.3.1 / RFC 6750 §3.1 / #294 |
| テスト | `RT29480_userinfoはPOSTも受けopenidの無いトークンを断る` |

**手順**

1. openid を含むトークンで、POST で問い合わせる
1. openid の無いトークン（client_credentials）で問い合わせる

**検証（合否を判定する）**

- POST : HTTP 200
- POST : sub と email が返る
- **403 / insufficient_scope**

## RT-294.81 /Home/Saml2OAuth2Starters・/Home/DeviceAuthZResponse : AntiForgery トークンの無い POST では動かない

| | |
|---|---|
| 観点 | **画面はトークンを出していたが、アクションが確かめていなかった**（`[ValidateAntiForgeryToken]` が無かった）。**#294 で `/device_verify` に付けたのと同じ種類の抜け**である。 |
| 根拠 | OWASP CSRF Prevention / #294 |
| テスト | `RT29481_自己テストのPOSTはAntiForgeryトークンが無ければ動かない` |

**手順**

1. トークンを付けずに、自己テストの開始（認可コード フロー）を送る
1. トークンを付けずに、Device AuthZ のポーリングを送る

**検証（合否を判定する）**

- **認可エンドポイントへ送られない**
- **ポーリングしない**（結果の画面が出ない）

## RT-294.82 /Home/DeviceAuthZResponse : interval を 1 にして送っても、設定値より短い間隔では問い合わせない

| | |
|---|---|
| 観点 | **interval は画面（hidden）から戻ってくる値**なので、**以前は 1 秒にすれば、60 秒で 60 回、サーバに自分の /token を問い合わせさせられた**（C-56）。 |
| 根拠 | RFC 8628 §3.5 / #294 |
| テスト | `RT29482_DeviceAuthZのポーリングの間隔を画面から短くできない` |

**手順**

1. 自己テストの Device AuthZ を始めて、画面（AntiForgery トークン）を得る
1. interval=1・存在しない device_code で、ポーリングを送る（1 回目で終わる）

**検証（合否を判定する）**

- **間隔は 1 秒にならない**（設定値で頭を押さえる）

**観測（判定しない）**

- 問い合わせた回数
  - 存在しない device_code なので、1 回目で終わる。

## RT-294.83 /Home/Saml2OAuth2Starters の ROPC : 取ったトークンの sub はテスト利用者

| | |
|---|---|
| 観点 | **以前は管理者（AdministratorUID / AdministratorPWD）でトークンを取り、画面に出していた。****この POST は匿名で受ける**ので、自己テストの口が開いている間は、**ログインしていない人にも管理者のトークンを見せていた**（C-56）。 |
| 根拠 | RFC 6749 §4.3 / #294 |
| テスト | `RT29483_自己テストのROPCはテスト利用者でトークンを取る` |

**手順**

1. ログインせずに、自己テストの ROPC を押す
1. テスト利用者（2 人目）で、同じクライアントから ROPC を直接送り、sub を比べる

**検証（合否を判定する）**

- **sub はテスト利用者**（tanaka_core）

## RT-294.84 自己テストの PKCE（SPA 向け）: 画面で response_mode を選んでいても、response_mode は fragment の 1 つだけ

| | |
|---|---|
| 観点 | **以前は `&response_mode=fragment` を後から足していた**ので、**画面で選んでいると response_mode が 2 つ載った**（RFC 6749 §3.1 : 同じパラメタを 2 回含めてはならない）。 |
| 根拠 | RFC 6749 §3.1 / #294 |
| テスト | `RT29484_SPA向けのPKCEでresponse_modeが2つ載らない` |

**手順**

1. response_mode=query を選んで、PKCE（S256・SPA 向け）を始める

**検証（合否を判定する）**

- **response_mode は 1 つ**
- その値は fragment

## RT-294.85 自己テストの開始 : prompt に `&` を含めても、別のパラメタにならない（URL 符号化される）

| | |
|---|---|
| 観点 | **以前は画面から来る値（prompt・max_age・response_mode）を符号化せずに連結していた**ので、**`&` を入れると別のパラメタを差し込めた**（自分への要求なので、影響は自己テストの中だけ）。scope・response_type の空白も、そのまま載っていた。 |
| 根拠 | RFC 6749 Appendix B / RFC 3986 §2.1 / #294 |
| テスト | `RT29485_画面から来る値はURL符号化される` |

**手順**

1. prompt に `none&rt29485=injected` を入れて、認可コード フローを始める

**検証（合否を判定する）**

- **別のパラメタにならない**
- prompt の値として符号化されている
- scope の空白も符号化されている

## RT-294.86 /Home/DeviceAuthZResponse : interval をとても大きくしても、待ち時間の上限（60 秒）で結果の画面を返す

| | |
|---|---|
| 観点 | **以前は、待つ前に残り時間を見ていなかった**ので、**画面から interval を大きくすると、承認待ちの間は 1 回の要求で何日も待ち続けた**（C-56）。**net48 は executionTimeout（110 秒）で打ち切られる。** |
| 根拠 | RFC 8628 §3.5 / #294 |
| テスト | `RT29486_ポーリングは待ち時間の上限を越えて待たない` |

**手順**

1. 自己テストの Device AuthZ を始めて、承認していない device_code を得る
1. interval=100000 で、ポーリングを送る（承認しないので、上限まで待つ）

**検証（合否を判定する）**

- **結果の画面が返る**
- **上限（60 秒）から大きく越えない**

**観測（判定しない）**

- 問い合わせた回数
  - 1 回目は承認待ち。上限まで待ってから 2 回目を問い合わせ、期限で終わる。

## RT-294.87 pairwise のクライアント : 利用者を消したら、その人の access_token は /userinfo で通らない

| | |
|---|---|
| 観点 | **以前は pairwise なら、利用者が居るかを確かめずに access_token を受けていた**ので、**利用者を消しても、その人の access_token が期限まで通った**（public のクライアントでは落ちていた）。**C-54（refresh_token）と同じ種類の抜け**である（C-57）。 |
| 根拠 | OIDC Core §8.1 / #294（CmnAccessToken.VerifyAccessToken。ANALYSIS-IdP.md の C-57） |
| テスト | `RT29487_pairwiseでも消された利用者のaccess_tokenは通らない` |

**手順**

1. 使い捨ての利用者を作り、pairwise のクライアントで access_token を得る
1. 管理者が、その利用者を消す
1. 消された利用者の access_token で /userinfo を叩く

**検証（合否を判定する）**

- 消す前は /userinfo が通る
- **401 で断る**

## RT-294.88 max_age を付けた認可コード フロー : id_token と access_token の auth_time は JSON の数値

| | |
|---|---|
| 観点 | **以前は W3C 形式の文字列（`2026-10-31T…Z`）で載せていた**（`AccountController.AddAuthTimeClaim` が W3C で渡すものを、そのまま入れていた）。**OIDC Core §2 は auth_time を、エポックからの秒数（JSON の数値）と定めている。****厳密な RP は max_age の照合で読めない。** |
| 根拠 | OIDC Core §2 / RFC 7519 §2（NumericDate）/ #294 |
| テスト | `RT29488_auth_timeはJSONの数値` |

**手順**

1. max_age=600 を付けて、認可コード フローを通す

**検証（合否を判定する）**

- **id_token の auth_time は数値**
- access_token の auth_time も数値

## RT-294.89 Implicit（id_token token）: claims パラメタが access_token に載る

| | |
|---|---|
| 観点 | **以前は Claims 経由の作り方（`CreateFromClaims`）が claims を拾っていなかった**ので、**Implicit / Hybrid で要求された claims が access_token に載らず、/userinfo で効かなかった**（認可コード フローの `CreatePayloadForCode` は拾っていた）。 |
| 根拠 | OIDC Core §5.5 / #294 |
| テスト | `RT29489_Implicitでもclaimsパラメタがaccess_tokenに載る` |

**手順**

1. claims（userinfo の email）を付けた Implicit の要求を、PAR に預ける
1. その request_uri で認可する

**検証（合否を判定する）**

- **access_token に claims が載る**

## RT-294.90 /par : claims が JSON のオブジェクトでなければ、invalid_request で断る（500 にしない）

| | |
|---|---|
| 観点 | **以前は claims を文字列のまま預けていた**ので、**/authorize で `(JObject)` の変換に失敗して 500 になった**（正しい JSON でも同じだった。RT-294.89）。**いまは JSON のオブジェクトとして預け、読めなければ PAR の時点で断る。** |
| 根拠 | RFC 9126 §2.1 / §2.3 / OIDC Core §5.5 / #294 |
| テスト | `RT29490_parはJSONのオブジェクトでないclaimsを断る` |

**手順**

1. JSON でない claims を付けて、PAR に預ける

**検証（合否を判定する）**

- **HTTP 400**
- invalid_request

## RT-294.91 PAR の claims が {"id_token":null} でも、認可は 500 にならず code を返す

| | |
|---|---|
| 観点 | **auth_time を載せるかの判定（`AddAuthTimeClaim`）が、claims の id_token を `(JObject)` で読んでいた**ので、**オブジェクトでないと 500 になった**（RT-294.89 で PAR の claims を受けるようにしたので、誰でも届く）。**いまは、オブジェクトでなければ auth_time の要求は無いものとして扱う。** |
| 根拠 | OIDC Core §5.5 / #294 |
| テスト | `RT29491_claimsのid_tokenがオブジェクトでなくても500にしない` |

**手順**

1. claims={"id_token":null} の認可コードの要求を、PAR に預ける
1. その request_uri で認可する

**検証（合否を判定する）**

- **500 にならず、code を返す**

## RT-294.92 /ros : claims が JSON のオブジェクトでない Request Object を預からない（PAR と同じ扱い）

| | |
|---|---|
| 観点 | **以前は預かり、/authorize で黙って無視していた**（その前は `(JObject)` の変換で 500）。**PAR のフォーム（RT-294.90）と扱いを揃えた。** |
| 根拠 | OIDC Core §5.5 / RFC 9101 §6.3 / #294 |
| テスト | `RT29492_rosはclaimsがオブジェクトでないRequestObjectを預からない` |

**手順**

1. claims を文字列にした Request Object を預ける
1. claims をオブジェクトにすれば預かる（対照）

**検証（合否を判定する）**

- **request_uri を返さない**
- request_uri を返す

## RT-294.93 自己テスト（ログイン・ユーザの Client）: 利用者 testclient は、構成ファイルの TestClient ではなく、自分の登録で認可要求を送る

| | |
|---|---|
| 観点 | **以前はクライアント名を大文字小文字を区別せずに、利用者名より先に照合していた**ので、**クライアント名と大文字小文字だけ違う利用者は、構成ファイルのクライアントで動いた**（認可の記録の「User Account」も、そのクライアントになった）。 |
| 根拠 | #294（Helper.GetClientIdByName） |
| テスト | `RT29493_クライアント名と大文字小文字だけ違う利用者は自分の登録を使う` |

**手順**

1. 使い捨ての利用者を作り、サインインして、クライアントを 1 件登録する
1. 自己テストを「ログイン・ユーザの Client」で始める（認可コード フロー）

**検証（合否を判定する）**

- **client_id は、その人が登録したもの**
- 構成ファイルの TestClient ではない

## RT-294.94 自己テスト（ログイン・ユーザの Client）: 利用者 WebForms_Sample は、構成ファイルの WebForms_Sample ではなく、自分の登録で認可要求を送る

| | |
|---|---|
| 観点 | **RT-294.93 で大文字小文字を区別した後も、名前が完全に同じなら、構成ファイルのクライアントが勝っていた**（**1 つの口で、クライアント名 → 利用者名の順に引いていた**）。**利用者名で引く口（`GetClientIdByUserName`）を分けた。** |
| 根拠 | #294（Helper.GetClientIdByUserName） |
| テスト | `RT29494_クライアント名と同じ名前の利用者も自分の登録を使う` |

**手順**

1. 使い捨ての利用者を作り、サインインして、クライアントを 1 件登録する
1. 自己テストを「ログイン・ユーザの Client」で始める（認可コード フロー）

**検証（合否を判定する）**

- **client_id は、その人が登録したもの**
- 構成ファイルの WebForms_Sample ではない

## RT-294.95 利用者の作成に失敗して再表示しても、入力した値が残る

| | |
|---|---|
| 観点 | **net48 版と net10.0 版で、再表示の書き方が違っていた**（`View()` と `View(userViewModel)`）。 |
| 根拠 | #294 |
| テスト | `RT29495_作成に失敗しても入力した値が残る` |

**手順**

1. 1 人目を作る
1. 同じメアドで 2 人目を作り、失敗させる

**検証（合否を判定する）**

- 再表示の利用者名
- 再表示のメアド

## RT-294.96 ロールの作成に失敗して再表示しても、入力した値が残る

| | |
|---|---|
| 観点 | **net48 版と net10.0 版で、再表示の書き方が違っていた**（`View()` と `View(roleViewModel)`）。 |
| 根拠 | #294 |
| テスト | `RT29496_作成に失敗しても入力した値が残る` |

**手順**

1. 既に在るロール名で作り、失敗させる

**検証（合否を判定する）**

- 再表示のロール名

## RT-297.1 クライアント登録の `client_secret` が、暗号化しても往復する

| | |
|---|---|
| 観点 | **user store の秘密を暗号化した**（#297）。**`client_secret` は上流へ送る・画面で再表示する**ので、**元に戻せる形でなければならない**（ハッシュは取れない）。**保存して読み直したときに同じ値が出ること**を測る — **ここが崩れると、クライアント認証が通らなくなる。** |
| 根拠 | #297 / #270 |
| テスト | `RT29701_クライアント登録の秘密が暗号化しても往復する` |

**手順**

1. client_id と client_secret を発行して、登録する
1. 画面を開き直すと、同じ client_secret が出る
1. 後片付け

**検証（合否を判定する）**

- client_secret が入る
- 登録される
- 発行した値と同じである
- 暗号文がそのまま出ていない
- 消せる

## RT-297.2 上流の登録の `client_secret` が、暗号化しても往復する

| | |
|---|---|
| 観点 | **上流の `client_secret` は上流へ送る値**（`/token` のクライアント認証）なので、**必ず平文に戻せなければならない**（#297）。**保存して読み直したときに同じ値が出ること**を測る — **ここが崩れると、上流と連携できなくなる。** |
| 根拠 | #297 / #292 の段階 2 |
| テスト | `RT29702_上流の登録の秘密が暗号化しても往復する` |

**手順**

1. client_secret 付きで足す
1. 編集画面を開くと、同じ client_secret が出る
1. 後片付け

**検証（合否を判定する）**

- 追加できる
- 入れた値と同じである
- 暗号文がそのまま出ていない
- 消せる

**補足**

- **DB に平文が残っていないこと**は、`-UserStoreType sql` で SELECT して確かめる（手順は `14_TESTING.md`）。**E2E からは DB を見ない**（テストに接続文字列を持たせない。`14_TESTING.md` 9 節）。

## RT-302.1 発行するトークンのヘッダに `jku` を入れず、`kid` で鍵を引けるようにする

| | |
|---|---|
| 観点 | **`jku` は、検証する側に「ヘッダに書かれた URL を取りに行く」動作を誘う。****鍵の出どころを発行者が自由に指し示せる**ことになり、**検証側の SSRF を誘発しうる**（`ANALYSIS-IdP.md` の D-10）。**標準の経路は `kid` ＋ discovery の `jwks_uri`** である。**消しても他のテストは落ちない**（検証は `kid` で引く）ので、**ここだけが「消えたこと」を測る。** |
| 根拠 | RFC 8725 §3.10 / RFC 9068 §2.1 / #302 の段階 1 / D-10 |
| テスト | `RT30201_トークンのヘッダにjkuを入れない` |

**手順**

1. 認可コード フローで access_token と id_token を取る
1. JARM（`response_mode=query.jwt`）の応答も見る

**検証（合否を判定する）**

- access_token のヘッダに `jku` が無い
- access_token のヘッダに `kid` が在る
- access_token の `typ`
- id_token のヘッダに `jku` が無い
- id_token のヘッダに `kid` が在る
- id_token の `typ`
- JARM の response のヘッダに `jku` が無い
- JARM の response のヘッダに `kid` が在る
- JARM の response の `typ`

**補足**

- **`typ` は、出す側と受ける側の両方で効いている。****受ける側**（`CmnAccessToken.VerifyAccessToken`）**は `at+jwt` を期待する**ので、**access_token に `JWT` が付いていると、トークンを使う経路が全部落ちる** — **このケースだけでなく、通し全体が落ちる**のが歯抜けの形である（`14_TESTING.md`）。
- **配備のとき、発行済みの access_token は検証に通らなくなる**（`typ` が `JWT` のため）。**有効期限が切れるまでの間だけ**で、**`refresh_token` で取り直せば新しい `typ` になる**（`RefreshTokenProvider` は JWS ではない）。

## RT-303.1 `/jwkcerts` が `ETag` と `Cache-Control` を返し、`304` を使える

| | |
|---|---|
| 観点 | **この口は、トークンを検証する相手が必ず読む。****内容は鍵を入れ替えるまで変わらない**のに、**要求ごとにファイルを開いて読み、キャッシュの指示も付けていなかった**（`ANALYSIS-IdP.md` の E-7）。**持ち回らせることで、読む側の往復と、こちらのファイル読み出しを減らす。** |
| 根拠 | RFC 9110 §8.8.3（ETag）/ §13.1.2（If-None-Match）/ #303 |
| テスト | `RT30301_jwkcertsがETagとCacheControlを返す` |

**手順**

1. 1 回目の取得
1. 2 回目の取得（中身と `ETag` が変わらない）
1. `If-None-Match` を付けると `304`（本文なし）

**検証（合否を判定する）**

- HTTP 200
- `ETag` が付く
- `Cache-Control` が `public, max-age=300`
- 本文が JWK Set である（`keys` が在る）
- `ETag` が同じ
- 本文が同じ
- HTTP 304
- 本文を送らない

**補足**

- **覚えているかどうかは、応答からは見えない。****見えるのは `ETag` と `Cache-Control`、そして 304 である。****ファイルの読み出しを減らしたことは、(4) の「追随する」側から裏を取る** — **覚えていなければ追随は自明で、覚えているからこそ測る価値がある。**

## RT-303.2 `JwkSet.json` が変われば、`/jwkcerts` は読み直す（鍵の入れ替えに追随する）

| | |
|---|---|
| 観点 | **覚えたまま返し続けると、鍵を入れ替えても古い鍵を配る。****出す側が新旧 2 本を広告する**作り（#291 / #292 の段階 3）**も、読み直すことが前提**である。**ファイルの最終更新時刻と長さで、変わったかどうかだけを見る**（#303）。 |
| 根拠 | #303 / E-7 / #292 の段階 3 |
| テスト | `RT30302_鍵の入れ替えに追随する` |

**手順**

1. 触る前の `ETag`
1. `JwkSet.json` の末尾に空白を 1 つ足す（鍵は変えない）
1. 戻すと、`ETag` も元に戻る（中身から作っているため）

**検証（合否を判定する）**

- `ETag` が取れる
- `ETag` が変わる（読み直した）
- 本文も新しい（末尾が変わっている）
- `ETag` が 1 回目と同じ

## RT-305.1 Device Authorization Grant : `interval` より短い間隔のポーリングに `slow_down` を返す

| | |
|---|---|
| 観点 | **機器は `interval` を守る義務があるが、守らなくても何も起きなかった**（`ANALYSIS-IdP.md` の D-13。**コードにも「slow_down を検討する」とコメントだけ残っていた**）。**叩き続けられると、`/token` が総当たりの的になる。****`slow_down` は、仕様が用意した断り方**である。 |
| 根拠 | RFC 8628 §3.5（slow_down）/ #305 の段階 1 |
| テスト | `RT30501_Deviceの速すぎるポーリングはslow_down` |

**手順**

1. 機器 : POST /device_authz で device_code を得て、(2) 1 回目のポーリング（初回は slow_down にしない）、(3) 続けて 2 回目（間隔を守っていない）
1. interval ＋ 1 秒待ってから、3 回目

**検証（合否を判定する）**

- 1 回目は authorization_pending を返す
- 2 回目は slow_down を返す
- トークンは発行しない
- authorization_pending に戻る（要求は生きている）

**観測（判定しない）**

- 応答の interval
  - **機器はこの秒数だけ待つ**（RFC 8628 §3.2）。

**補足**

- **`slow_down` で要求を消していない**ことが、(4) で分かる。**消していたら `invalid_grant` か `expired_token` になる。**

## RT-305.2 CIBA : `interval` より短い間隔のポーリングに `slow_down` を返す

| | |
|---|---|
| 観点 | **CIBA も、クライアントが `/token` を繰り返し叩く。****Device と同じ判定**（`LastPolledAt`）で、**同じ断り方**をする。 |
| 根拠 | CIBA Core §11（slow_down）/ #305 の段階 1 |
| テスト | `RT30502_CIBAの速すぎるポーリングはslow_down` |

**手順**

1. ユーザ : 認証デバイスを登録する（POST /SetDeviceToken）
1. クライアント : CIBA の認証リクエストを送り、(3) 1 回目のポーリング（初回は slow_down にしない）、(4) 続けて 2 回目（間隔を守っていない）
1. interval ＋ 1 秒待ってから、3 回目

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 1 回目は authorization_pending を返す
- 2 回目は slow_down を返す
- authorization_pending に戻る（要求は生きている）

## RT-305.3 `user_code` を続けて間違えると、その利用者は一定時間断られる

| | |
|---|---|
| 観点 | **機器の `user_code` は、画面から人が打ち込む。****間違えた回数を数えていなかった**ので、**当て続けられた**（`ANALYSIS-IdP.md` の D-13。RFC 8628 §5.2 は制限を要求する）。**断っている間は、正しい `user_code` でも通さない** — **それが「効いている」ことの見え方**である。 |
| 根拠 | RFC 8628 §5.2 / #305 の段階 2 |
| テスト | `RT30503_user_codeを続けて間違えると断られる` |

**手順**

1. 使い捨ての利用者を作る（共用のテスト利用者を断らないため）
1. 機器 : POST /device_authz で user_code を得る
1. 間違った user_code を 20 回送る
1. 正しい user_code を送っても、断られる
1. 5 ＋ 1 秒待つと、また通る

**検証（合否を判定する）**

- 間違いは受け付けない（1 回目）
- 間違いは受け付けない（2 回目）
- 間違いは受け付けない（3 回目）
- 間違いは受け付けない（4 回目）
- 間違いは受け付けない（5 回目）
- 間違いは受け付けない（6 回目）
- 間違いは受け付けない（7 回目）
- 間違いは受け付けない（8 回目）
- 間違いは受け付けない（9 回目）
- 間違いは受け付けない（10 回目）
- 間違いは受け付けない（11 回目）
- 間違いは受け付けない（12 回目）
- 間違いは受け付けない（13 回目）
- 間違いは受け付けない（14 回目）
- 間違いは受け付けない（15 回目）
- 間違いは受け付けない（16 回目）
- 間違いは受け付けない（17 回目）
- 間違いは受け付けない（18 回目）
- 間違いは受け付けない（19 回目）
- 間違いは受け付けない（20 回目）
- 正しい user_code でも通らない
- 待てば通る

**補足**

- **断りは「その利用者」に効く**（`device_verify:<利用者>`）。**間違えた `user_code` では、どの要求を狙ったか分からない**ので、**投入した人で数えている。**

## RT-305.4 クライアント認証を続けて失敗すると、その `client_id` は一定時間断られる

| | |
|---|---|
| 観点 | **`client_secret` は何回でも試せた**（`ANALYSIS-IdP.md` の D-13）。**連続した失敗を数え、上限で断る。****断っている間は、正しい `client_secret` でも通さない。****応答は従来どおり `invalid_client`** で、**断っていること自体は教えない。** |
| 根拠 | #305 の段階 2 / RFC 6749 §5.2（invalid_client） |
| テスト | `RT30504_クライアント認証を続けて失敗すると断られる` |

**手順**

1. 使い捨ての利用者を作り、その利用者でクライアントを登録する
1. 正しい秘密なら通る（断る前の確認）
1. 間違った秘密で 20 回失敗する
1. 正しい秘密でも断られる
1. 5 ＋ 1 秒待つと、また通る

**検証（合否を判定する）**

- HTTP 200
- invalid_client（1 回目）
- invalid_client（2 回目）
- invalid_client（3 回目）
- invalid_client（4 回目）
- invalid_client（5 回目）
- invalid_client（6 回目）
- invalid_client（7 回目）
- invalid_client（8 回目）
- invalid_client（9 回目）
- invalid_client（10 回目）
- invalid_client（11 回目）
- invalid_client（12 回目）
- invalid_client（13 回目）
- invalid_client（14 回目）
- invalid_client（15 回目）
- invalid_client（16 回目）
- invalid_client（17 回目）
- invalid_client（18 回目）
- invalid_client（19 回目）
- invalid_client（20 回目）
- 正しい秘密でも invalid_client
- 待てば HTTP 200

**補足**

- **断りは「`client_id` ＋ 送信元」ごと**である（段階 4）。**他のクライアントも、他の送信元も、影響を受けない**（**このケースは 1 つの送信元から測っている**ので、**送信元ごとに分かれていること自体は `RT-305.7`**）。 **使い捨ての利用者で登録している** — **当時はクライアント登録が 1 人 1 件**で、**共用の利用者で登録すると、`RT-277.1` と登録を奪い合った**（実測で踏んだ。`14_TESTING.md`）。 **#307 の段階 5-a-1 で 1 人 n 件になったが、使い捨てのままにしている** — **管理画面が扱うのは、その利用者の 1 件**だからである。

## RT-305.5 クライアントごとの上限を超えた要求は 429（Retry-After）になる

| | |
|---|---|
| 観点 | **口に対する要求の回数が、どこにも制限されていなかった**（`ANALYSIS-IdP.md` の D-13）。**段階 2 は「失敗の回数」を数えるが、成功する要求を浴びせる形の負荷は止まらない。****窓の中の要求の回数を数え、超えた分を `429` で断る。****数えるのは口ごと**なので、**ある口の洪水で別の口は止まらない。** |
| 根拠 | #305 の段階 3 / RFC 6585 §4（429 Too Many Requests） |
| テスト | `RT30505_クライアントごとの上限を超えると429` |

**手順**

1. 使い捨ての利用者を作り、その利用者でクライアントを登録する
1. 上限までは通る（1 回目の確認）
1. 上限を超えるまで叩く（40 本ずつ並べて、窓の中で叩き切る。最大 60 秒）
1. 別の口は止まらない（数えるのは口ごと）
1. 窓が変わると、また通る（最大 23 秒待つ）

**検証（合否を判定する）**

- HTTP 200
- 429 が返る
- HTTP 429
- Retry-After が付く（秒）
- /introspect は 429 にならない
- 待てば HTTP 200

**補足**

- **断りは「口 × クライアント」ごと**である。**他のクライアントも、他の口も、影響を受けない。** **使い捨ての利用者で登録している** — **管理画面が扱うのは、その利用者の 1 件**なので、**共用の利用者で登録すると、同じ `client_id` を他のケースと分け合ってしまう**（実測で踏んだ。**当時は DB 側も 1 人 1 件だった** — **#307 の段階 5-a-1 で、画面だけがこの形になった**）。**窓は固定窓**なので、**境目では瞬間的に上限の 2 倍まで通り得る。**

## RT-305.8 `/token` の `grant_type=password` も、続けて間違えると断られる

| | |
|---|---|
| 観点 | **この口だけ、パスワードの失敗を数えていなかった** — **`SignInManager` を通らず、`VerifyHashedPassword` を直に呼んでいた**ため、**画面のサインインのロックアウトが効かなかった。****クライアント認証の失敗は数えていたが、それはクライアントの秘密の話**であって、**同じ `client_id` の下で利用者名を変えながら試す経路は止まらなかった。****応答は、どの場合も誤パスワードと同じ `invalid_grant`**（**断っていることも、利用者が居るかも、教えない**。`TC-4.2`。#443 より前は `access_denied`）。 |
| 根拠 | RFC 6749 §4.3 / §5.2（invalid_grant）/ #305 の段階 4 / #443 |
| テスト | `RT30508_tokenのパスワードも続けて間違えると断られる` |

**手順**

1. 使い捨ての利用者を作る（共用のテスト利用者を断らないため）
1. 正しいパスワードなら通る（断る前の確認）
1. 間違ったパスワードで 20 回失敗する
1. 正しいパスワードでも断られる
1. 5 ＋ 1 秒待つと、また通る

**検証（合否を判定する）**

- access_token が出る
- トークンを出さない（1 回目）
- トークンを出さない（2 回目）
- トークンを出さない（3 回目）
- トークンを出さない（4 回目）
- トークンを出さない（5 回目）
- トークンを出さない（6 回目）
- トークンを出さない（7 回目）
- トークンを出さない（8 回目）
- トークンを出さない（9 回目）
- トークンを出さない（10 回目）
- トークンを出さない（11 回目）
- トークンを出さない（12 回目）
- トークンを出さない（13 回目）
- トークンを出さない（14 回目）
- トークンを出さない（15 回目）
- トークンを出さない（16 回目）
- トークンを出さない（17 回目）
- トークンを出さない（18 回目）
- トークンを出さない（19 回目）
- トークンを出さない（20 回目）
- 正しいパスワードでもトークンが出ない
- 応答は誤パスワードと同じ invalid_grant
- error_description も誤パスワードと同じ
- 待てば access_token が出る

**補足**

- **数えているのは `Users` 表**（`AccessFailedCount` / `LockoutEndDateUtc`）であって、`AuthFailure` 表ではない。 **画面のサインインと同じ数え**なので、**口を変えれば回数が戻る、という抜けが無い。** **利用者名が見つからないときは数えられない**（鍵が無い）— **利用者名を変えながら試す経路は、口ごとのレート制限が頭を打つ**（段階 3）。

## RT-306.1 `redirect_uri` を 2 件登録すると、どちらを指定しても認可コードが取れる

| | |
|---|---|
| 観点 | **以前は 1 本しか登録できなかった**（`ANALYSIS-IdP.md` の D-8）。**開発と本番を 1 つの `client_id` で共存させられず**、**Web とモバイルのような複数のプラットフォームも扱えなかった。****登録は空白区切りの列挙**で、**要求の値は、そのいずれかと完全一致すればよい。** |
| 根拠 | RFC 6749 §3.1.2.2 / OIDC Core §3.1.2.1 / #306 |
| テスト | `RT30601_2件登録するとどちらでも認可コードが取れる` |

**手順**

1. 1 本目（https://localhost:44300/e2e/rt306/a）で認可コードが取れる
1. 2 本目（https://localhost:44300/e2e/rt306/b）でも認可コードが取れる

**検証（合否を判定する）**

- 1 本目で code が返る
- 折り返し先は 1 本目
- 2 本目でも code が返る
- 折り返し先は 2 本目

**補足**

- **区切りは空白である。** **URI に空白は入らない**（RFC 3986 §2）ので曖昧にならない。 **カンマは区切りにしていない** — **`sub-delims` に含まれるので URI に入り得る**（RFC 3986 §2.2）。

## RT-306.2 登録に無い `redirect_uri` は `invalid_request` になる

| | |
|---|---|
| 観点 | **n 件になっても、照合は完全一致のままである。****前方一致にはしていない** — **#263 で `StartsWith` をやめ、`ToLower()` 同士の比較もやめた**（C-10）。**登録の数が増えても、そこは変えていない。** |
| 根拠 | RFC 6749 §3.1.2.3（RFC 3986 §6.2.1 の単純文字列比較）/ #306 |
| テスト | `RT30602_登録に無いredirect_uriは断られる` |

**手順**

1. 登録に無い https://localhost:44300/e2e/rt306/c を送る
1. 1 本目の接頭辞（末尾を削った値）も通らない

**検証（合否を判定する）**

- code を返さない
- 接頭辞でも code を返さない

**補足**

- **登録に無い折り返し先へは、応答を飛ばさない。** **飛ばせると、任意の URL に認可コードを渡せる**ことになる。

## RT-306.3 2 件以上登録しているとき、`redirect_uri` の省略は `invalid_request` になる

| | |
|---|---|
| 観点 | **1 本しか登録できなかった頃は、省略すると登録値がそのまま使われていた。****n 件になると、どれを使うべきか決められない。****RFC 6749 §3.1.2.3 は、複数登録しているなら要求に含めること**としている。**1 件だけの配備では、従来どおり省略できる** — **既存のケースの大半が、その経路で回っている。** |
| 根拠 | RFC 6749 §3.1.2.3 / #306 |
| テスト | `RT30603_2件登録のとき省略は断られる` |

**手順**

1. redirect_uri を送らない

**検証（合否を判定する）**

- code を返さない

**補足**

- **1 件だけ登録している配備は、従来どおり省略できる。** **この分岐は件数で決まる** — **設定は増えていない。**

## RT-307.1 `registration_endpoint` で登録でき、返った `client_id` / `client_secret` で実際に認可コードが取れる

| | |
|---|---|
| 観点 | **登録が「本当に効いている」ことまで測る。****201 と `client_id` が返るだけでは、使える登録になったとは言えない** — **`redirect_uri` が正しい列に入っていなければ、認可要求が通らない。** |
| 根拠 | RFC 7591 §3.1 / §3.2.1（201 Created）/ OIDC DCR 1.0 §2 / #307 |
| テスト | `RT30701_登録でき返った資格情報で認可コードが取れる` |

**手順**

1. redirect_uris を 2 本登録する
1. 返った資格情報で、認可コードを取る

**検証（合否を判定する）**

- HTTP の状態は 201
- client_id が返る
- client_secret が返る
- client_id_issued_at が返る
- client_secret_expires_at は 0（期限なし）
- grant_types の既定は authorization_code
- response_types の既定は code
- redirect_uris に 1 本目が入る
- redirect_uris に 2 本目が入る
- code が返る

**補足**

- **`client_name` は、画面に出す名前の列（`ClientDisplayName`）に入り、応答で返る**（#430。`RT-430.3`）。**`ClientName` の列（識別の名前）は利用者名のまま**で、`Helper.GetClientName` が「登録が在るか」の判定に使っている。**応答にも入れない**（利用者名を漏らさないため）。

## RT-307.2 トークンが無ければ `401`、scope が足りなければ `403` ＋ `insufficient_scope`

| | |
|---|---|
| 観点 | **この口は、クライアント登録を作れる。****誰でも叩けてはならないし、普通のアクセス トークンでも叩けてはならない。****専用 scope（`client_registration`）は、登録に明記したクライアントにしか出さない** — **他の scope の「登録が無ければ制限しない」とは逆の倒し方である。** |
| 根拠 | RFC 6750 §3.1（invalid_token / insufficient_scope）/ #307 |
| テスト | `RT30702_トークンが無ければ401scopeが足りなければ403` |

**手順**

1. Bearer を付けずに叩く
1. 出来合いでない（偽の）トークンで叩く
1. 専用 scope を持たないトークンで叩く

**検証（合否を判定する）**

- HTTP の状態は 401
- WWW-Authenticate: Bearer が付く
- HTTP の状態は 401
- error は invalid_token
- HTTP の状態は 403
- error は insufficient_scope

**補足**

- **`client_registration` は、登録に明記していなければ出さない。** **「登録が無ければ制限しない」を当てはめると、`scope` を登録していない既存のクライアントが全て、ROPC で登録を作れることになる。**

## RT-307.3 **1 利用者 n クライアント** — 2 件目以降も登録でき、**別々に使え、別々に消せる**

| | |
|---|---|
| 観点 | **段階 1 では 2 件目を `403` ＋ `access_denied` で断っていた。** **絞っていたのは仕様の要求ではなく、器の都合である** — **所有者が `Users.ClientID`（1 枠・NOT NULL・一意索引）だった。** **段階 5-a で `Saml2OAuth2Data.OwnerUserId`（行ごと）へ移したので、縛りが外れた。** **201 が 2 回返るだけでは足りない** — **2 つが本当に別の登録として生きていること**（**資格情報が違い、片方を消してももう片方が動くこと**）**まで測る。** |
| 根拠 | RFC 7591 §3.1 / §3.2.1 / RFC 7592 §2.3 / #307 の段階 5-a |
| テスト | `RT30703_2件目以降も登録でき別々に使える` |

**手順**

1. 1 件目を登録する
1. 同じトークンで 2 件目も登録できる
1. 2 つは別の登録である（資格情報が違う）
1. どちらでも認可コードが取れる（それぞれの折り返し先で）
1. 1 件目を DELETE しても、2 件目は生きている
1. 所有者を消すと、その人の登録は全部消える

**検証（合否を判定する）**

- HTTP の状態は 201
- HTTP の状態は 201
- client_id が違う
- client_secret が違う
- registration_access_token が違う
- 1 件目で code が取れる
- 2 件目で code が取れる
- DELETE は 204
- 2 件目は GET で読める（200）
- 2 件目で、まだ code が取れる
- 1 件目は、もう読めない（401）
- 2 件目も、もう読めない（401）

**補足**

- **`POST` を upsert にはしていない。** **2 回 `POST` すれば、2 件の別の登録になる**（それが n 件である）。**特定の登録を直すのは RFC 7592 の `PUT`**（段階 2）。
- **上限は設けていない**（設定キーも増やしていない）。**洪水はレート制限で受ける**（#305 の段階 3。口の名前 `register`）。
- **管理画面は、まだ 1 件だけを扱う**（段階 5-a-1）。**API から 2 件作った利用者が画面で保存すると、画面が扱う 1 件に寄る** — **一覧にするのは段階 5-a-2。**
- **行が無くなるので `401`**（`404` ではない。RFC 7592 §2.1 の MUST）。**撃ち分けると「在るが触れない」ことが外から分かる**ためである。
- **所有者を書いていなければ、ここで落ちる** — **`OwnerUserId` が空の登録は、利用者を消しても残る**（**種データが、わざとその立場に在る**）。

## RT-307.4 メタデータの誤りは `400`（`invalid_redirect_uri` / `invalid_client_metadata`）

| | |
|---|---|
| 観点 | **知らないメタデータは無視してよい**（RFC 7591 §3.2.1）が、**無視すると黙って弱くなるものは断る。****`jwks_uri` は受け付けるようになった**（#309 の段階 1）が、**読めない URL は、登録のその場で断る** — **受け取って無視すると、`private_key_jwt`（#239）や Request Object（JAR）の検証が、登録したつもりの鍵で通らなくなる。** |
| 根拠 | RFC 7591 §3.2.1 / §3.2.2 / RFC 6749 §3.1.2 / #307 |
| テスト | `RT30704_メタデータの誤りは400になる` |

**手順**

1. redirect_uris が無い
1. redirect_uri にフラグメントが付いている
1. 相対 URI は通らない
1. 読めない jwks_uri は受け付けない（#309 の段階 1）
1. 壊れた software_statement は受け付けない（段階 4）
1. response_types と grant_types が噛み合っていない
1. 専用 scope は、動的登録では付けられない
1. auth（同意画面を出さない）も、動的登録では付けられない
1. どの誤りでも、登録は作られていない

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 400
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- error は invalid_software_statement
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- error は invalid_client_metadata
- この後で、正しい要求は 201 になる

**補足**

- **この URL には JWK Set が無い**（この配備自身の、存在しないパス）。**登録の口は取りに行って、読めなければ断る**（#309 の決め (B)）。**読める `jwks_uri` を登録して使うところは `RT-309.*`** で測る。
- **自分と同じ強さの scope を、自分で配らせない。** **`client_registration` を動的登録で付けられるようにすると、権限を際限なく増やせる。** **配るのは、管理画面か構成ファイルからだけ**にしてある。
- **同意画面を飛ばすかは、登録を管理する人が決める**（#294）。**自分で `auth` を登録できると、クライアントが決めることになる。**

## RT-307.5 管理 API 専用のアクセス トークンは、scope も有効期限も絞られている

| | |
|---|---|
| 観点 | **配備ぜんたいの `OAuth2AccessTokenExpireTimeSpanFromMinutes`（既定 360 分）では長すぎる** — **この口は、人の操作より CI から叩く想定**で、長く持たせる理由が無い。**scope も混ぜない** — **登録を作れる権限を持ったトークンが、利用者の属性を読む用途でも使い回されると、寿命を短くした意味が薄れる。** |
| 根拠 | RFC 6749 §3.3 / #307 |
| テスト | `RT30705_専用トークンはscopeも有効期限も絞られている` |

**手順**

1. 専用 scope を、他の scope と一緒に要求する
1. 有効期限が、配備ぜんたいの値より短い
1. 応答の expires_in も、絞った期限を言う（#294）

**検証（合否を判定する）**

- scope は専用の 1 本だけ
- 1 時間より短い
- expires_in が exp - iat と一致する（差が 5 秒以内）

**観測（判定しない）**

- exp - iat（秒）

**補足**

- **既定は 300 秒**（`DcrAccessTokenExpireTimeSpanFromSeconds`。**未設定・0 以下なら既定値に倒す**）。**ここで値そのものを突き合わせないのは、配備で変えられる設定だから**である。

## RT-307.6 登録した `response_types` が、認可エンドポイントで効く

| | |
|---|---|
| 観点 | **保存して返すだけにはしない。****登録が「`code` だけ」と言っているのに認可サーバが `token` も通すのでは、登録の意味が無い。****絞りは認可エンドポイントで効く** — **利用者を操作させる前に断る**ため。**`ClientModePolicy`（登録種別で、その経路を許すか）の手前に 1 段置いてある。** |
| 根拠 | RFC 7591 §2（response_types）/ RFC 6749 §4.1.2.1（unauthorized_client）/ #307 |
| テスト | `RT30706_登録したresponse_typesが効く` |

**手順**

1. 登録した response_type（code）は通る
1. 登録に無い response_type（token）は断られる

**検証（合否を判定する）**

- code が返る
- error は unauthorized_client

**観測（判定しない）**

- error_description

**補足**

- **列が空なら絞らない**（#198 と同じ倒し方）。**既存の登録はこの列を持たないので、RFC 7591 §2 の既定（`code`）を当てはめてはならない** — **当てはめると「`code` 以外が通らなくなる」破壊になる。** **既定を書き込むのは、動的登録で作るときだけ。**

## RT-307.7 登録した `grant_types` が、トークン エンドポイントで効く

| | |
|---|---|
| 観点 | **`grant_types` と `response_types` は別物である。****認可エンドポイントは `response_types` を見る**が、**どのグラントでトークンを出すかは `grant_types` で決まる。****`ClientModePolicy`（登録種別 × 証明）の手前に 1 段置いてある** — **`ClientModePolicy` は AS の方針、`grant_types` は RP の申告**であり、**役割が違う。** |
| 根拠 | RFC 7591 §2（grant_types）/ RFC 6749 §5.2（unauthorized_client）/ #307 |
| テスト | `RT30707_登録したgrant_typesが効く` |

**手順**

1. 認可コードは取れる（認可エンドポイントは grant_types を見ない）
1. その code の交換は、unauthorized_client で断られる
1. 登録した grant_type（password）は通る

**検証（合否を判定する）**

- code が返る
- access_token を返さない
- error は unauthorized_client
- access_token が返る

**観測（判定しない）**

- error_description

**補足**

- **列が空なら絞らない。** **通しの大半が、この経路（列を持たない既存の登録）で回っている。**

## RT-307.8 登録した `scope` が、DB に登録したクライアントでも効く

| | |
|---|---|
| 観点 | **これまで、クライアントごとの `scope` の絞りは構成ファイルのクライアントにしか効いていなかった** — **`Helper.GetClientScopes` が構成ファイル（`OAuth2ClientsInformation`）だけを見ていたため、DB に登録したクライアントは「登録が無い」扱いになり、#198 の後半（クライアントごとの絞り）が一切効かなかった**（`scopes_supported` の絞りだけが効いていた）。**#307 の段階 1 で `Scopes` の列を足し、DB も見るようにした。** |
| 根拠 | RFC 7591 §2（scope）/ RFC 6749 §3.3 / #198 / #307 |
| テスト | `RT30708_登録したscopeが効く` |

**手順**

1. scope を openid だけにして登録する
1. 登録に無い scope（email）も一緒に要求する

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答の scope は openid
- 登録した openid は載る
- 登録に無い email は載らない

**観測（判定しない）**

- トークンに載った scope

**補足**

- **断る（`invalid_scope`）のではなく、外す** — **RFC 6749 §3.3 : 認可サーバは、要求されたスコープの一部または全部を無視してよい**（#198 と同じ倒し方）。 **列が空なら絞らない。**

## RT-307.9 `registration_client_uri` を `GET` すると、登録の全体が返る

| | |
|---|---|
| 観点 | **登録の応答は 1 回しか返らない** — **RP が自分の登録を確かめる口が無いと、「登録したつもりの値」と「実際に登録された値」の食い違いに気付けない**（**RFC 7591 §3.2.1 は、サーバが値を拒否・置換してよい**としている）。**`client_secret` は返さない** — **トークンが漏れても、秘密は漏らさない。** |
| 根拠 | RFC 7592 §2.1 / §3 / #307 の段階 2 |
| テスト | `RT30709_登録を読める` |

**手順**

1. 登録する（応答に管理の口と、その鍵が入る）
1. その口を読む

**検証（合否を判定する）**

- HTTP の状態は 201
- registration_access_token が返る（§3 で REQUIRED）
- registration_client_uri が返る（§3 で REQUIRED）
- registration_client_uri は client_id で終わる（絶対 URI）
- HTTP の状態は 200
- client_id は変わらない（§2.1 の MUST）
- redirect_uris が返る
- scope が返る
- grant_types が返る
- registration_client_uri が返る（§3 で REQUIRED）
- registration_access_token が返る（§3 で REQUIRED）
- client_secret は返らない

**補足**

- **提示されたトークンを、そのまま返している** — **保管しているのはハッシュ**なので、**こうでなければ §3 の REQUIRED を満たせない。** **トークンは回さない**（§5 / A.1 は MAY）— **回すと、どちらが有効か取り違えた RP が、管理できなくなる。**
- **`client_id_issued_at` は `GET` では返さない** — **保管していない**（§3.2.1 で任意）。**発行時の `201` だけが返す。**

## RT-307.10 `PUT` で登録を置き換えられ、**新しい値が実際に効く**

| | |
|---|---|
| 観点 | **`200` と新しい値が返るだけでは、効いたことにならない** — **古い `redirect_uri` が通り続けたら、置換できていない。****全置換である**（§2.2 : 省いた項目は消える）ことも、ここで測る。 |
| 根拠 | RFC 7592 §2.2 / RFC 6749 §3.1.2.3 / #307 の段階 2 |
| テスト | `RT30710_PUTで全置換でき置換が実際に効く` |

**手順**

1. redirect_uris = A、scope = openid email で登録する
1. redirect_uris = B、scope = openid に置き換える
1. 新しい redirect_uri（B）で認可コードが取れる
1. 古い redirect_uri（A）は、もう通らない
1. 置換で外した scope（email）は、トークンに載らない

**検証（合否を判定する）**

- HTTP の状態は 200
- redirect_uris が B になる
- redirect_uris から A が消える
- scope が openid になる
- code が返る
- code は返らない
- 置換で残した openid は載る
- 置換で外した email は載らない

**観測（判定しない）**

- error
- トークンに載った scope

**補足**

- **`scope` を省くと、絞りが消える**（**列が空 ＝ 絞らない**。段階 1 の決め）— **§2.2 の「省略は削除要求」に従うと、そうなる。****`client_registration` だけは、明記しても断る**（自己昇格の禁止）。
- **`redirect_uris` は省けない**（OIDC DCR 1.0 §2 で必須）ので、**うっかり全消しにはならない**（`RT-307.13` の (4) が、それを測る）。**`grant_types` / `response_types` を省くと、RFC 7591 §2 の既定（`authorization_code` / `code`）に戻る** ＝ **狭まる。**

## RT-307.11 `DELETE` で登録が消え、**既に出ているアクセス トークンも通らなくなり**、**同じ利用者が登録し直せる**

| | |
|---|---|
| 観点 | **消えたクライアントのトークンが期限まで通ると、払い下げの意味が無い**（RFC 7592 §2.3 : 削除したら、そのクライアントのトークンを無効にすべき）。**`VerifyAccessToken` の「クライアントがまだ在るか」の確認は、効いていなかった** — **`GetClientSecret` は未登録でも `""` を返す**ので、**`!= null` が常に真**だった（**#307 の段階 2 で `Helper.HasClient` にした**）。**段階 1 〜 4 は 1 利用者 1 クライアントだった**ので、**消せないと登録し直せなかった** — **その確認も、ここで一緒に測る**（**段階 5-a-1 で上限は無くなった**）。 |
| 根拠 | RFC 7592 §2.3 / §5 / #307 の段階 2 |
| テスト | `RT30711_DELETEできて登録し直せる` |

**手順**

1. 登録して、そのクライアントのアクセス トークンを取る
1. 消す
1. 既に出ていたアクセス トークンが、もう通らない
1. 2 回目の GET は 401（払い下げたトークンは無効。§5）
1. 消えたクライアントでは、認可コードも取れない
1. 同じ利用者が、登録し直せる

**検証（合否を判定する）**

- 消す前は /userinfo が 200
- HTTP の状態は 204（§2.3 の MUST）
- 本体は空
- /userinfo は 401
- HTTP の状態は 401
- code は返らない
- HTTP の状態は 201

**補足**

- **消すのは登録の行だけ** — **所有者（`Users`）の行は触らない。** **所有者は `Saml2OAuth2Data.OwnerUserId`（登録の行ごと）**なので、**行が消えれば結び付きも一緒に消える**（**管理画面の削除も同じ**）。 **同じ利用者が、何件でも登録できる**（**#307 の段階 5-a-1 で上限が無くなった**）。**同意は落とす**（`ConsentProvider.Revoke`）。
- **段階 1 〜 4 は、所有者が `Users.ClientID`（利用者の行の 1 枠）だった** — **`DELETE` でそこを空にしようとして、`sql` で `500` になった**（**NOT NULL ＋ 一意索引 ＋ 外部キー。`mem` には制約が無く、出なかった**。**この (6) と `RT-307.12` の (6) が捕まえた**）。**段階 5-a-1 で、その列ごと落とした。**
- **外部のリソース サーバが、自前で JWT を検証する場合は止まらない** — **鍵と `exp` だけで通るため**（`/revoke` と同じ限界）。**この IdP の検証を通る口（`/userinfo` ほか）では止まる。**

## RT-307.12 管理 API は、**`registration_access_token` 以外では叩けない**

| | |
|---|---|
| 観点 | **作る権限と、直す権限は別物である**（§2 : クライアントは `registration_access_token` を使うこと）。**段階 1 の専用 scope のアクセス トークンで管理まで出来てしまうと、「作った人」が「他の誰かの登録」を触れる形に近づく。****知らない `client_id` も `401` にする** — **`404` と撃ち分けると、「在るが触れない」ことが外から分かる。** |
| 根拠 | RFC 7592 §2.1 / §5 / RFC 6750 §3.1 / #307 の段階 2 |
| テスト | `RT30712_管理APIの守り` |

**手順**

1. 登録する
1. トークンを付けずに読む
1. 偽のトークンで読む
1. 段階 1 の専用 scope のアクセス トークンでは読めない
1. 知らない client_id は 401（404 ではない）
1. 別の登録のトークンでは触れない

**検証（合否を判定する）**

- HTTP の状態は 401
- WWW-Authenticate が付く（RFC 6750 §3）
- HTTP の状態は 401
- error は invalid_token
- HTTP の状態は 401
- HTTP の状態は 401
- HTTP の状態は 401

**補足**

- **管理画面で作った登録・段階 1 で作った登録には、`registration_access_token` が無い** — **それらは、この口では触れない**（`401`）。**所有者は、管理画面で自分の 1 件を編集・削除できる。**

## RT-307.13 `PUT` のメタデータの誤りは `400` で、**登録は変わらない**

| | |
|---|---|
| 観点 | **全置換の口である**ことが、そのまま危うさになる — **誤った要求が中途まで適用されると、動いていた登録が壊れる。****`client_id` の一致**（§2.2 の MUST）と**`client_secret` を自分で決めさせない**（同）ことも、ここで測る。 |
| 根拠 | RFC 7592 §2.2 / RFC 7591 §3.2.2 / #307 の段階 2 |
| テスト | `RT30713_PUTの誤りは400で登録は変わらない` |

**手順**

1. redirect_uris = A、scope = openid で登録する
1. client_id を入れない
1. 別の client_id を入れる
1. redirect_uris を入れない（§2.2 の「省略は削除」でも、必須は必須）
1. 違う client_secret を入れる
1. 専用 scope を、自分に付けようとする
1. どの誤りでも、登録は変わっていない

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 200
- redirect_uris は A のまま
- redirect_uris に B は入っていない
- scope は openid のまま

**補足**

- **読み取り専用の 4 つ**（`registration_access_token` / `registration_client_uri` / `client_id_issued_at` / `client_secret_expires_at`）**は、入っていても無視する** — **§2.2 は「入れるな」と書くが、断ると 「`GET` して直して返す」が成り立たない。**

## RT-307.14 token_endpoint_auth_method=private_key_jwt と jwks を登録すると、その鍵の client_assertion で認証でき、client_secret では認証できない

| | |
|---|---|
| 観点 | **段階 1・2 は、秘密ベースの 2 つしか登録できなかった**（`jwks` は断っていた）。**強い認証方法を使う配備では、API で作ったクライアントを、管理画面で直す手作業が残っていた。****検証する側は #239 / #129 の段階 2 で実装済み**なので、**段階 3 で足したのは「登録を受けて列に入れる」ところだけ**である。**登録された方法は、認証でも効く** — **鍵を登録したクライアントは、秘密では通らない。** |
| 根拠 | RFC 7591 §2 / RFC 7523 §2.2 / RFC 7592 §3 / #307 の段階 3 |
| テスト | `RT30714_private_key_jwtで登録するとその鍵で認証できる` |

**手順**

1. jwks（RSA 1 本）と token_endpoint_auth_method=private_key_jwt で登録する
1. 登録した鍵の client_assertion で、認可コードを交換する
1. （対照）同じクライアントを client_secret で交換すると、通らない

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答の token_endpoint_auth_method は private_key_jwt
- 応答に jwks が返る（登録した鍵）
- client_secret も返る（方法に関わらず発行する）
- HTTP の状態は 200
- access_token が返る
- HTTP の状態は 401
- エラーは invalid_client

**補足**

- **登録された方法でなければ通さない**（段階 3）。**以前は「登録されている資格のどれかで通る」**作りだったので、**鍵を登録しても、秘密でも入れた** ＝ **登録で求めた強さが効かなかった。**
- **`client_secret_basic` と `client_secret_post` は区別しない** — **どちらで来たかを、この層は知らない**（口が同じ形に正規化して渡す）。

## RT-307.15 token_endpoint_auth_method=tls_client_auth と tls_client_auth_subject_dn を登録すると、その証明書で認証できる

| | |
|---|---|
| 観点 | **照合は `x509.Subject` との完全一致**である（RFC 8705 §2.1）。**検証する側は #226 で実装済み**で、**#305 の段階 4 で「登録が空なら通さない」まで入っている。****段階 3 で足したのは、動的登録から DN を登録できるようにしたところだけ。** |
| 根拠 | RFC 8705 §2.1 / §2.1.2 / RFC 7591 §2 / #307 の段階 3 |
| テスト | `RT30715_tls_client_authで登録するとその証明書で認証できる` |

**手順**

1. tls_client_auth と Subject DN を登録する
1. Subject が一致する証明書を添えて交換する（client_secret は送らない）
1. （対照）Subject が違う証明書では、通らない

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答の token_endpoint_auth_method は tls_client_auth
- 応答に tls_client_auth_subject_dn が返る
- access_token が返る
- access_token は返らない

**補足**

- **DN は 1 文字も違ってはならない**（`#263` の `redirect_uri` と同じ厳しさ）。**`tls_client_auth` を登録すると、RFC 8705 §3 の「証明書に縛られたアクセス トークン」も効く**（既存の振る舞い）。

## RT-307.16 認証できない登録は作らせない（材料が無い・鍵が多い・知らない方法・jwks_uri）

| | |
|---|---|
| 観点 | **黙って作ると、クライアントは「登録した方法で認証できる」と考えるが、永久に通らない。** **どれも「無視すると黙って弱くなる／壊れる」もの**なので、**登録の時点で断る**（RFC 7591 §3.2.2 : `invalid_client_metadata`）。 |
| 根拠 | RFC 7591 §2 / §3.2.2 / RFC 7517 §5 / RFC 8705 §2.1.2 / #307 の段階 3 |
| テスト | `RT30716_方法と鍵の誤りは登録の時点で断る` |

**手順**

1. private_key_jwt なのに jwks が無い
1. tls_client_auth なのに tls_client_auth_subject_dn が無い
1. 知らない token_endpoint_auth_method
1. jwks に RSA が 2 本
1. jwks_uri（鍵を URL から引く）は、受け付けない

**検証（合否を判定する）**

- HTTP の状態は 400（鍵が無ければ、その方法では認証できない）
- error は invalid_client_metadata
- HTTP の状態は 400（DN が無ければ、照合する相手が無い）
- error は invalid_client_metadata
- HTTP の状態は 400（広告していない方法（既知でない値は拒否する。#224 の段階 2 と同じ方針））
- error は invalid_client_metadata
- HTTP の状態は 400（列は RSA 1 本しか持てない。先頭を採ると、もう一方の鍵で署名したときに失敗する）
- error は invalid_client_metadata
- HTTP の状態は 400（クライアント認証の経路が同期なので、取得を差し込めない（別 Issue））
- error は invalid_client_metadata

**観測（判定しない）**

- error_description
- error_description
- error_description
- error_description
- error_description

**補足**

- **`jwks` と `jwks_uri` を同時に送ることも断る**（RFC 7591 §2 は、どちらか一方としている）。**ここでは `jwks_uri` を単独で送って断られることだけを測った。**

## RT-307.17 PUT で token_endpoint_auth_method を省くと秘密ベースに戻り、jwks は持ち越される

| | |
|---|---|
| 観点 | **`PUT` は全置換**（§2.2 : 省いた項目は「消す要求」）。**方法は、その規則どおり省略で消える** ＝ **秘密ベースに戻る。****鍵と DN だけは持ち越す** — **管理画面から入れた鍵を、`PUT` で消してはならない**（段階 2 の「動的登録で設定できない列」と同じ考え方）。**方法を明記するなら、材料も毎回送ること**（材料が無ければ `400`）。 |
| 根拠 | RFC 7592 §2.2 / §3 / #307 の段階 3 |
| テスト | `RT30717_PUTで方法を省くと秘密に戻るが鍵は消えない` |

**手順**

1. private_key_jwt ＋ jwks で登録する
1. 方法と jwks を省いて PUT する（redirect_uris と client_id だけ）
1. GET で読み直しても、同じである
1. 秘密ベースに戻ったので、client_secret で交換できる

**検証（合否を判定する）**

- HTTP の状態は 200
- token_endpoint_auth_method は client_secret_basic に戻る
- jwks は残っている（省いても消さない）
- GET も client_secret_basic
- GET でも jwks が返る
- access_token が返る

**補足**

- **省略で方法が戻るのは、§2.2 のとおり**である。**ただし「方法だけ戻って、鍵が残る」状態になる** — **鍵は使われなくなるだけで、害は無い**（**認証に使えるのは、登録された方法だけ**）。

## RT-307.18 署名付きの `software_statement` で登録でき、**主張した値が本文（plain JSON）に勝つ**

| | |
|---|---|
| 観点 | **これが機能の要点である。** **ベンダは security に効く項目を statement で固定し**、**配置ごとに変わる項目は本文に書かせる。** **配置側が折り返し先を勝手な所に書き換えても、statement が上書きして効かない。** **201 が返るだけでは足りない** — **どちらの値で登録されたかを、実際の認可要求で確かめる。** |
| 根拠 | RFC 7591 §2.3（MUST take precedence）/ §3.1.1 / #307 の段階 4 |
| テスト | `RT30718_software_statementで登録でき主張が本文に勝つ` |

**手順**

1. 本文は redirect_uris = B、statement は A を主張する
1. statement だけに在る項目は、そのまま使われる
1. 本文だけに在る項目も、そのまま使われる
1. software_statement 自身は、応答に出ない（保管しない）
1. 主張された折り返し先（A）で、実際に認可コードが取れる
1. 本文に書いた折り返し先（B）では、通らない

**検証（合否を判定する）**

- HTTP の状態は 201
- redirect_uris は A（statement が勝つ）
- redirect_uris に B は入らない
- software_id が入る
- scope は本文の値
- software_statement は返らない
- A では認可コードが返る
- B では認可コードが返らない

**補足**

- **食い違っても断らない。** **statement を採り、オペレーション ログに残す**（§2.3 が優先順位を MUST で定めているため）。**上書きされた項目の名前だけを残し、値は書かない。**
- **statement は認可ではない。** **この登録でも、専用 scope のアクセス トークンは要る**（**statement はソフトウェアに同梱されて配布される ＝ 秘密ではない**）。

## RT-307.19 壊れた `software_statement` は `400` ＋ `invalid_software_statement`

| | |
|---|---|
| 観点 | **「読めたが信頼していない」のと「壊れている」のを分ける**（§3.2.2 の 2 つのコード）。**黙って無視してはならない** — **クライアントは「主張した内容で登録された」と考える。** |
| 根拠 | RFC 7591 §2.3 / §3.2.2（invalid_software_statement）/ #307 の段階 4 |
| テスト | `RT30719_壊れたsoftware_statementは400` |

**手順**

1. JWT ではない値
1. 署名が合わない（最後の 1 文字を変える）
1. iss が無い（§2.3 は必須）
1. exp が切れている
1. aud が、この認可サーバではない

**検証（合否を判定する）**

- HTTP の状態は 400（3 つに分かれていても、Base64URL の JSON でなければ読めない）
- error は invalid_software_statement
- HTTP の状態は 400（発行者の証明書で検証して落ちる）
- error は invalid_software_statement
- HTTP の状態は 400（iss が無いと、どの発行者の鍵で検証するかが決まらない）
- error は invalid_software_statement
- HTTP の状態は 400（exp は任意だが、在るなら効かせる（切れた保証を使わせない））
- error は invalid_software_statement
- HTTP の状態は 400（他の認可サーバ向けの statement を、ここで使い回させない）
- error は invalid_software_statement

**観測（判定しない）**

- error_description
- error_description
- error_description
- error_description
- error_description

**補足**

- **`aud` の扱いは、仕様が定めていない。** **在るときだけ `IssuerId` と照合する**（無い statement は通る）。**在るのに見ないと、他の AS へ出した保証がそのまま通る。**
- **`iat` / `nbf` は見ない**（段階 4 の決定）。**`exp` が在れば、それで足りる。**

## RT-307.20 **知らない発行者**の `software_statement` は `400` ＋ `unapproved_software_statement`

| | |
|---|---|
| 観点 | **署名が正しいことと、信頼していることは別である。** **鍵は「発行者ごと」に設定で登録する** — **設定に無い `iss` は、署名が通る鍵で作られていても受けない。** |
| 根拠 | RFC 7591 §3.2.2（unapproved_software_statement）/ #307 の段階 4 |
| テスト | `RT30720_知らない発行者は400` |

**手順**

1. 同じ鍵で署名し、iss だけを設定に無い値にする

**検証（合否を判定する）**

- HTTP の状態は 400（署名は通る鍵だが、その iss を信頼していない）
- error は unapproved_software_statement

**観測（判定しない）**

- error_description

**補足**

- **信頼する発行者を 1 件も設定していない配備では、どの statement もこれになる**（**従来どおり**）。**段階 4 の設定を書いていない配備の振る舞いは、変わっていない。**
- **認可の判定（401 / 403）が先である。** **認可されていない相手には、自分の statement が信頼されているかを教えない** — **信頼一覧の中身を、外から探らせないため。**

## RT-307.21 `PUT`（RFC 7592）でも `software_statement` が効き、**省くと本文が通る**

| | |
|---|---|
| 観点 | **検査は `Validate` の 1 か所**なので、**`POST` と `PUT` で同じ判定になる。****省いたときの振る舞いまで測る** — **statement を保管しない**決めの帰結であり、**`RequireSoftwareStatement` で閉じる穴**だからである。 |
| 根拠 | RFC 7592 §2.2（全置換）/ RFC 7591 §2.3 / #307 の段階 4 |
| テスト | `RT30721_PUTでもsoftware_statementが効く` |

**手順**

1. statement（A を主張）で登録する
1. PUT の本文は B、statement は A を主張する → A のまま
1. 壊れた statement を添えた PUT は 400（登録は変わらない）
1. statement を省いた PUT は、本文が通る（全置換）

**検証（合否を判定する）**

- HTTP の状態は 200
- redirect_uris は A のまま（statement が勝つ）
- B にはならない
- HTTP の状態は 400
- error は invalid_software_statement
- 登録は変わっていない（A のまま）
- HTTP の状態は 200
- redirect_uris は B になる

**補足**

- **(4) は仕様どおりである**（RFC 7592 §2.2 は全置換で、**`software_statement` を省いた要求は「statement 無しの登録」**）。**statement を保管しない**決め（§3.2.1 で任意）の帰結でもある。
- **閉じたい配備は `RequireSoftwareStatement` を true にする** — **`PUT` にも効く**ので、**statement を毎回添えないと `400`** になる。**この E2E は false の配備で測っている**（**true にすると既存の `RT-307.*` が全部落ちる**ため）。

## RT-307.22 **`client_credentials` のトークンで登録でき**、**所有者は「認証したクライアントの所有者」になる**

| | |
|---|---|
| 観点 | **段階 1 〜 5-a は、所有者をトークンの `sub` からしか引けなかった** — **ROPC を開けないと動的登録が使えなかった**（利用者のパスワードが要る）。**CI / IaC から叩くのに、利用者のパスワードを置きたくない。****段階 5-b で、利用者の居ないトークンも受ける** — **作る登録の所有者は、認証したクライアントの所有者**である。 |
| 根拠 | RFC 6749 §4.4 / #307 の段階 5-b |
| テスト | `RT30722_client_credentialsで登録でき所有者はクライアントの所有者` |

**手順**

1. 画面から、専用 scope を持つクライアントを登録する
1. 所有者の利用者名を変える
1. client_credentials で、専用 scope のトークンを取る
1. そのトークンで登録できる
1. 所有者は、認証したクライアントの所有者である

**検証（合否を判定する）**

- 登録できる
- この時点の一覧は 1 件
- 利用者名を変えられる
- access_token が返る
- scope は専用 scope 1 本
- HTTP の状態は 201
- client_id が返る
- その人の一覧は 2 件になる
- 動的登録で作った 1 件が、その人の一覧に出る

**補足**

- **この時点で、登録の `ClientName` は古い名前のまま**である（**ラベルだから**。段階 5-a）。**所有者の鍵は `OwnerUserId`**（`Users.Id`）なので、**切れない。**
- **他の scope と混ぜない** — **ROPC の経路と同じ規則**である（段階 1）。**期限も `DcrAccessTokenExpireTimeSpanFromSeconds`** に絞る。
- **所有者が決まるのは、認証したクライアントが所有者を持っているから**である。**構成ファイル発のクライアントは `owner` 属性**で持つ（`RT-307.23`）。**所有者を持たないクライアントでは断る**（`RT-307.24`）。

## RT-307.23 **構成ファイルの `owner`（利用者名）から、登録の所有者が決まる**

| | |
|---|---|
| 観点 | **構成ファイル発のクライアントは、利用者の行と結び付いていない** — **配備全体のもの**である。**`owner` を 1 属性足して、持ち主を書けるようにした**（#307 の段階 5-b）。**`client_credentials` で叩いたときの所有者**になる。**名前で持つ**のは**設定ファイルは人が書く物**だからで、**利用者名を変えたら設定も直す**必要がある（**登録の表の側は `Users.Id` なので切れない**）。 |
| 根拠 | #307 の段階 5-b / Helper.GetOwnerUserId |
| テスト | `RT30723_構成ファイルのownerから所有者が決まる` |

**手順**

1. `owner` に書かれた利用者を作る
1. client_credentials で、専用 scope のトークンを取る
1. 登録できる
1. 所有者は、`owner` に書かれた利用者である

**検証（合否を判定する）**

- access_token が返る
- scope は専用 scope 1 本
- HTTP の状態は 201
- その人の一覧に出る

**補足**

- **`ClientName` は所有者の利用者名**である（従来どおり）。**`client_name` を要求に書いても無視する**（RFC 7591 §3.2.1 が認めている）。

## RT-307.24 **所有者の決まらないクライアントでは、登録を断る**（`403` ＋ `access_denied`）

| | |
|---|---|
| 観点 | **`client_credentials` のトークンには利用者が居ない**ので、**所有者は認証したクライアントから引く**（#307 の段階 5-b）。**引けないことがある** — **`owner` を書いていない構成ファイルのクライアント**（配備全体のもの）、**`owner` の利用者が居ない**（設定の誤り）、**所有者の無い登録**（種データ）。**そのときは断る** — **誰のものでもない登録を作らない。** |
| 根拠 | #307 の段階 5-b / ClientRegistrationProvider.Register |
| テスト | `RT30724_所有者の決まらないクライアントでは断る` |

**手順**

1. client_credentials で、専用 scope のトークンを取る
1. 登録は断られる

**検証（合否を判定する）**

- トークンそのものは取れる
- HTTP の状態は 403
- error は access_denied
- client_id は返らない

**補足**

- **トークンの発行は通る** — **`scope` は登録に明記してある。****止まるのは `/register` の側**で、**所有者が決まらないため**である。
- **`401` ではない** — **トークンは正しい。****`401` にすると「取り直せ」と読めて、同じ失敗を繰り返させる。**

## RT-307.25 **発行者に許した範囲の外**を主張した `software_statement` は、**`unapproved_software_statement` で断る**

| | |
|---|---|
| 観点 | **段階 4 では「信じるか、信じないか」の 2 択**だった — **信頼した発行者は、何でも主張できた。****提携の範囲を技術的な上限として持てないと、無人の自動登録を許せない**（**人が審査しない道**である）。**発行者の鍵が漏れたときの被害を囲む**意味もある。 |
| 根拠 | RFC 7591 §3.2.2 / #307 の段階 6 |
| テスト | `RT30725_発行者に許した範囲の外は断る` |

**手順**

1. 範囲内の scope は通る
1. 範囲の外の scope を主張すると、断られる
1. 本文（plain JSON）に書いても、同じく断られる
1. PUT（RFC 7592）でも効く

**検証（合否を判定する）**

- HTTP の状態は 201
- 登録された scope は、主張したもの
- HTTP の状態は 400
- error は unapproved_software_statement
- HTTP の状態は 400
- error は unapproved_software_statement
- HTTP の状態は 400
- error は unapproved_software_statement

**観測（判定しない）**

- error_description

**補足**

- **黙って狭めない。** **断る** — **主張が通ったのか削られたのかが、要求した側に分からなくなる**ためである。
- **statement を付けない要求には、この上限は効かない** — **発行者が決まらない**ためである（**`RequireSoftwareStatement` でstatement を必須にすれば、その穴も閉じる**。段階 4）。
- **検査は `Validate` の 1 か所**なので、**`POST` と `PUT` で同じ判定**になる（段階 4 と同じ作り）。

## RT-307.26 **発行者の鍵を入れ替える間、新旧のどちらで署名された `software_statement` でも登録できる**

| | |
|---|---|
| 観点 | **段階 4 は証明書を 1 本しか持てなかった** — **発行者が鍵を替えると、出荷済みのソフトが一斉に登録できなくなる。****入れ替えには、新旧が並ぶ期間が要る**（**鍵のロールオーバー**）。**どちらでもない鍵は通らない**ことも、併せて測る。 |
| 根拠 | #307 の段階 6 / SoftwareStatementIssuer.CerFilePaths |
| テスト | `RT30726_発行者の鍵を入れ替える間は新旧どちらでも通る` |

**手順**

1. 1 本目の鍵で署名した statement は通る
1. 2 本目の鍵で署名した statement も通る
1. どちらでもない鍵で署名した statement は通らない

**検証（合否を判定する）**

- HTTP の状態は 201
- HTTP の状態は 201
- 主張した折り返し先が入る
- HTTP の状態は 400
- error は invalid_software_statement

**補足**

- **試す順は、書いた順**である。**1 本目以外で通ったときは、ログに残す** — **運用者が「古い鍵をいつ消せるか」を判断する材料**になる。
- **`iss` は合っていて、署名だけが合わない**ので **`invalid_software_statement`** である（**知らない発行者なら `unapproved_software_statement`**。`RT-307.20`）。

## RT-307.27 動的登録で作り・読み・直し・消した後も、**保存された登録の行が正しい**

| | |
|---|---|
| 観点 | **`PUT` は全置換**だが、**置き換えるのは動的登録が持つ列だけ**である — **所有者（`OwnerUserId`）や、管理画面から入れた列は持ち越す。** **応答だけを見ても分からない**（所有者は応答に出ない）ので、**所有者の一覧と編集の画面から、行そのものを読む。** |
| 根拠 | RFC 7591 §3.1 / RFC 7592 §2.1〜§2.3 / #307 の段階 2・5-a / #294 |
| テスト | `RT30727_動的登録のCRUDの後も登録の行が正しい` |

**手順**

1. 作る : redirect_uris = A、scope = openid email で登録する
1. 動的登録では設定できない列を、管理画面から入れる
1. 直す : redirect_uris = B、scope = openid に置き換える
1. 読む : 直した値が返る
1. 消す : 一覧から消え、もう読めない
1. 直した登録は、所有者を消すと一緒に消える

**検証（合否を判定する）**

- 所有者の一覧に出る
- 行の redirect_uri は A
- 行の scope は openid email
- HTTP の状態は 200
- 所有者の一覧に、まだ出る（所有者が保たれている）
- 行の redirect_uri は B（置き換わる）
- 行の scope は openid（置き換わる）
- 行の post_logout_redirect_uri は消える（#426 で動的登録が持つ列になった。省いた PUT は消す）
- 行の web_origins は残る（画面から入れた列）
- HTTP の状態は 200
- redirect_uris は B
- scope は openid
- HTTP の状態は 204
- 所有者の一覧から消える
- もう読めない（401）
- 所有者を消すと、もう読めない（401）

**補足**

- **`PUT` は、現行の行を土台にして、動的登録が持つ列だけを置き換える。** **要求の値を土台にしていた頃は、持ち越しを書き忘れた列が消えていた** — **所有者（`OwnerUserId`）がそれで、一覧から外れ、所有者を消しても登録が残った。**
- **所有者が `PUT` で消えていると、ここで `200` が返る** — **所有者で消す仕掛け**（DB は `OwnerUserId` → `Users.Id` の `ON DELETE CASCADE`、`mem` は `CmnUserStore` の削除）が、**空の所有者には効かない**ためである。

## RT-307.28 管理画面で保存しても、**画面に出ない列（EC の公開鍵）は残る**

| | |
|---|---|
| 観点 | **画面の保存は行を丸ごと書き換える**ので、**フォームに欄の無い列は、現行の行から持ち越さないと消える。** **EC の鍵は画面に欄が無い**（動的登録の `jwks` か構成ファイルから入る）。**保存の後で、管理 API から読み直して確かめる。** |
| 根拠 | #307 の段階 3 / #294 / ManageController.AddSaml2OAuth2Data |
| テスト | `RT30728_管理画面で保存しても画面に出ない列は残る` |

**手順**

1. jwks に RSA と EC の鍵を 1 本ずつ入れて登録する
1. 管理画面で redirect_uri を B に直して保存する
1. 管理 API で読み直す

**検証（合否を判定する）**

- 画面には EC の鍵の欄が無い
- HTTP の状態は 200（registration_access_token も残る）
- 画面で直した redirect_uri（B）が返る
- RSA の鍵は残る（画面に欄が在る）
- EC の鍵も残る（画面に欄が無い）

**補足**

- **画面に欄の無い列は、保存のときに現行の行から持ち越す**（`registration_access_token` のハッシュと同じ扱い）。**持ち越していなかった頃は、画面で保存するたびに EC の鍵が消えていた。**

## RT-307.29 登録を消すと、**所有者以外の利用者の同意も消える**（動的登録の `DELETE`・管理画面の削除）

| | |
|---|---|
| 観点 | **同意の表の `ClientID` には外部キーが無い**ので、**登録を消しても同意は残る。** **`DELETE` は所有者の同意だけを、管理画面の削除は 1 件も消していなかった。** **消した後で、利用者ごとの同意の一覧を読み直して確かめる。** |
| 根拠 | RFC 7592 §2.3 / #272 の段階 2 / #294 / ConsentProvider.RevokeByClient |
| テスト | `RT30729_登録を消すと全利用者の同意が消える` |

**手順**

1. 登録 X を作り、所有者（B）と別の利用者（C）が同意する
1. 動的登録の DELETE で X を消し、同意の一覧を読み直す
1. 登録 Y を作って C が同意し、管理画面から Y を消して、同意の一覧を読み直す

**検証（合否を判定する）**

- HTTP の状態は 204
- 所有者（B）の同意は消える
- 別の利用者（C）の同意も消える
- 管理画面から消せる
- 別の利用者（C）の同意も消える

**補足**

- **`DELETE` は、以前は所有者の同意だけを消していた**（`ConsentProvider.Revoke(所有者, client_id)`）。**管理画面の削除は、同意を 1 件も消していなかった。** **どちらも `ConsentProvider.RevokeByClient` で、全利用者の分を消すようにした。**

## RT-308.1 **発行者（ベンダ）の台帳を、画面から足して・直して・消せる**

| | |
|---|---|
| 観点 | **発行者は設定ファイルにしか置けなかった**（#307 の段階 4）。**提携先が増えるたびに配備のファイルを触り、再起動していた。****段階 6 で「許す範囲」（`allowed_scope`）が増えて、台帳としての性格が強くなった**ので、**画面で動かせるようにした**（#308）。 |
| 根拠 | #308 の段階 2 / SoftwareStatementAdminController |
| テスト | `RT30801_画面から発行者を足して直して消せる` |

**手順**

1. 足す
1. 直す
1. 消す

**検証（合否を判定する）**

- 一覧へ戻る（追加の成功）
- 一覧に出る
- 一覧へ戻る（更新の成功）
- 直した表示名が出る
- 直した上限が出る
- 一覧へ戻る（削除の成功）
- 一覧から消える

**補足**

- **鍵（`IssuerKey`）は追加のときだけ入れられる**（PK なので後から変えない）。**編集では hidden で持ち回る。**

## RT-308.2 **DB に入れた発行者**（**証明書を本文で持つ**）**の `software_statement` で、登録が通る**

| | |
|---|---|
| 観点 | **設定ファイルに書くには `.cer` をサーバへ配る必要があった**（#307 の段階 4）。**本文（`CerBody`）で持てるようにした**（#308 の段階 1）ので、**台帳を複製するだけで、提携先を増やせる。****Open棟梁 の X509 の口はファイル パスだけ**なので、**本文からはパラメタ渡しで検証している**（`JWS_*_Param`）。 |
| 根拠 | #308 の段階 1 / SoftwareStatementProvider.JwsFromCerBody |
| テスト | `RT30802_DBに入れた発行者の本文の鍵で登録が通る` |

**手順**

1. 画面から、証明書の本文で発行者を足す
1. その発行者の statement で登録できる
1. 発行者を消すと、同じ statement は通らなくなる

**検証（合否を判定する）**

- 一覧へ戻る（追加の成功）
- HTTP の状態は 201
- 主張した折り返し先が入る
- HTTP の状態は 400
- error は unapproved_software_statement

**補足**

- **`CerFilePath` は空**である（**ファイルを指していない**）。**検証に使うのは、貼った本文だけ。**
- **台帳から消すと、その発行者の保証は、その場で効かなくなる** — **設定ファイルを触って再起動する必要が無い**（これが #308 の値打ち）。

## RT-308.3 **設定ファイルに在る鍵は、画面から足せない**（**同じ鍵なら設定が勝つ**）

| | |
|---|---|
| 観点 | **読み出しは 設定 → DB の順**で、**同じ鍵なら設定が勝つ**（`IdFederationUpstreams` と同じ流儀。#292 の段階 2）。**使われない行を台帳に増やさない**ために、**追加の時点で断る。** |
| 根拠 | #308 の段階 2 / SoftwareStatementAdminController.IsInSetting |
| テスト | `RT30803_同じ鍵なら設定が勝つ` |

**手順**

1. 設定の鍵と同じ鍵では足せない
1. 設定の発行者は、そのまま効いている

**検証（合否を判定する）**

- 一覧へ戻らない（再表示）
- 誤りが出る
- 設定の行は、この画面に出ない

**観測（判定しない）**

- 誤りの文面

**補足**

- **この画面が編むのは user store の行だけ**である。**設定ファイルの行は、画面からは触れない** — **設定を直して再起動する**のが、その行の直し方になる。

## RT-309.1 動的登録で `jwks_uri` を登録でき、**その URL に置いた鍵**の `client_assertion` で `/token` が通る

| | |
|---|---|
| 観点 | **`jwks_uri` は断っていた**（#307 の段階 3）。**受け取って無視すると `private_key_jwt` が黙って通らなくなる**ので、**断る方に倒していた。** **`jwks`（鍵そのもの）だけが使えたため、RP は鍵を入れ替えるたびに登録を直す必要があった** — **`jwks_uri` が在れば、置いてある鍵を替えるだけで済む。** |
| 根拠 | RFC 7591 §2 / RFC 7523 §2.2 / #309 の段階 1 |
| テスト | `RT30901_jwks_uriを登録するとその鍵で認証できる` |

**手順**

1. 相手の JWK Set を、その URL に置く
1. jwks_uri ＋ token_endpoint_auth_method=private_key_jwt で登録する
1. その URL の鍵の client_assertion で、認可コードを交換する
1. jwks と jwks_uri の併記は 400（RFC 7591 §2 の MUST NOT）
1. 読めない jwks_uri は 400（登録のその場で断る）

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答に jwks_uri が返る
- 応答に jwks は返らない（排他）
- HTTP の状態は 200
- access_token が返る
- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 400
- error は invalid_client_metadata

**観測（判定しない）**

- jwks_uri

**補足**

- **本来この URL は RP が公開する。** **E2E のクライアントは HTTP サーバを持たない**ので、**静的配信のコンテナ（44305）に置いている**（#309 の決め (H)）。
- **鍵は列に無い** — **この認証は、URL から引いた鍵で通っている。**
- **登録の口は `async` なので、ここでは取りに行って待てる**（決め (B)）。**後から黙って `private_key_jwt` が通らなくなるより、登録のその場で分かる方が良い。**

## RT-309.2 **画面から登録した `jwks_uri`**（**まだ取りに行っていない**）**は、1 回目のクライアント認証で断られ、背景で補充された後は通る**

| | |
|---|---|
| 観点 | **要求の経路ではキャッシュを読むだけ**にしてある（#309 の決め (A)）。**クライアント認証は同期の鎖**で、**そこで取得を待つと net48 で止まる** — **継続が `AspNetSynchronizationContext` へ Post され、その順番を握っているのは待っている自分**だからである。**キャッシュはプロセスの中に在る**ので、**画面から登録した直後・再起動の直後は、空である。****そのときは断って、背景で取り直す**（決め (C)(1)）。 |
| 根拠 | #309 の段階 1 / RFC 7009 §2.1 / RemoteJwkSetStore.RefillInBackground |
| テスト | `RT30902_取りに行っていないjwks_uriは1回目に断られる` |

**手順**

1. 相手の JWK Set を、その URL に置く
1. 画面から、jwks_uri ＋ private_key_jwt で登録する
1. 1 回目のクライアント認証は断られる（キャッシュが空）
1. 背景で補充された後は通る（再試行する）

**検証（合否を判定する）**

- error は invalid_client
- 再試行すると通る
- HTTP の状態は 200（知らないトークンは成功。RFC 7009 §2.2）

**観測（判定しない）**

- jwks_uri
- HTTP の状態
- 通るまでの試行

**補足**

- **この URL は、この回のテストでしか使わない名前にしてある** — **キャッシュはプロセスの中で URL ごと**なので、**他のケースと同じ URL では「空の状態」を測れない。**
- **画面は取りに行かない** — **動的登録の口だけが、登録の前に 1 回取りに行く**（決め (B)）。
- **1 回断られることは、仕様である**（#309 の決め (C)(1)）。**起動時に登録済みの `jwks_uri` を温める形は段階 2** — **温めが間に合わない窓は、どちらにしても残る**ので、**先にこの振る舞いを決めてある。**

## RT-309.3 **同じ `jwks_uri` の中身を入れ替える**と、**`PUT` で読み直して新しい鍵で認証でき、古い鍵では認証できなくなる**

| | |
|---|---|
| 観点 | **これが `jwks_uri` の存在理由**である — **鍵を入れ替えても、登録のメタデータを書き換えずに済む。****登録の時点で 1 回引いて列に焼く形**（起票時の案 (c)）**では、この性質が消える**ので、**「対応した」と言えない。** |
| 根拠 | RFC 7591 §2 / #309 の段階 1 / RemoteJwkSetStore.WarmUpAsync |
| テスト | `RT30903_同じURLの鍵を入れ替えるとPUTで読み直す` |

**手順**

1. RSA の鍵を置いて登録し、その鍵で認証できることを見る
1. 置いてある鍵を EC に入れ替える（登録は触らない）
1. PUT で同じ jwks_uri を出し直すと、読み直す

**検証（合否を判定する）**

- RSA の鍵で通る（error は無い）
- まだ RSA の鍵で通る（キャッシュが効いている）
- HTTP の状態は 200
- 古い鍵（RSA）では通らなくなる
- 新しい鍵（EC / ES256）で通る

**補足**

- **この assertion はヘッダに `kid` を入れない**ので、キャッシュに在る鍵（RSA）を試して通る。**ヘッダに知らない `kid` があれば、その場で取り直して通す**（#363。`RT-363.1`）。**取り直しの下限は 1 分**（`RemoteJwkSetStore.MinRefetchInterval`）— **`kid` を偽った要求を並べれば、外から取得を起こせる**ので、下限を置いてある。ここは `PUT` で読み直す口を測る。
- **登録の口は、取り直しの下限を見ない**（**毎回取りに行く**）。**認可が要り**（専用 scope のトークン）**レート制限も掛かっている**ので、**外から叩く経路にはならない。****鍵を入れ替えた相手は、`PUT` でその場で反映できる。**

## RT-309.4 **`software_statement` の中だけで主張された `jwks_uri`** でも登録でき、**その URL の鍵で、1 回目のクライアント認証から通る**

| | |
|---|---|
| 観点 | **段階 1 では断っていた** — **「署名を検証する前に、本文の外の URL へ出て行かない」**という理由だったが、**過剰だった。****同じ呼び出し元は、本文の `jwks_uri` に任意の URL を書ける**（段階 1 で既に取りに行く）ので、**statement の中に書いても、行き先の範囲は変わらない。** **キャッシュは信頼ではない** — **URL → 鍵の対応**でしかなく、**statement の検証が落ちれば登録は作られない**ので、**温めた分は誰にも使われない。** |
| 根拠 | RFC 7591 §2.3 / #309 の段階 2 |
| テスト | `RT30904_statementが主張したjwks_uriでも登録できる` |

**手順**

1. 相手の JWK Set を置き、statement だけが jwks_uri を主張する
1. 1 回目のクライアント認証から通る（登録のときに温めてある）

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答に jwks_uri が返る（statement の値）
- error は無い（1 回目から通る）
- HTTP の状態は 200（知らないトークンは成功。RFC 7009 §2.2）

**補足**

- **段階 1 では `400` ＋ `invalid_client_metadata`（`The jwks_uri could not be read.`）だった** — **本文の値しか温めていなかった**ためである。
- **`jwks` を 1 本も登録していない** — **`private_key_jwt` の「材料」として `jwks_uri` を数えている**（#309 の段階 1）。

## RT-310.1 **`id_token` に `sid` が出る**（OIDC Core §2）。**同じセッション・同じ RP なら、2 回目も同じ値**で、**`refresh_token` で取り直しても同じ**

| | |
|---|---|
| 観点 | **`sid` は「どのセッションか」を言う手段**である（Front-Channel / Back-Channel Logout。#310 の段階 2・3）。**毎回違う値だと、ログアウトを伝える先と結び付かない** — **台帳（`SessionClient`）から引いていることを、ここで押さえる。** |
| 根拠 | OIDC Core §2 / #310 の段階 1 |
| テスト | `RT31001_id_tokenにsidが出て同じセッションでは変わらない` |

**手順**

1. 1 回目の id_token に sid が出る
1. 2 回目の id_token も、同じ sid である
1. refresh_token で取り直しても、同じ sid である

**検証（合否を判定する）**

- id_token に sid が在る
- 2 回目も同じ sid
- 取り直した id_token も同じ sid

**補足**

- **`refresh_token` の経路は、access_token から ClaimsIdentity を組み直して作る**（`CmnAccessToken.AddClaims`）。**そこで `sid` を戻さないと、作り直した `id_token` から消える。**
- **`access_token` にも `sid` が入る** — **`id_token` は access_token のクレーム集合から作られる**ためである（`CmnIdToken.ChangeToIdTokenFromAccessToken`）。**RP ごとに別の値**なので、**RP 同士の突き合わせには使えない。**

## RT-310.2 **同じセッションでも、`sid` は RP ごとに別の値**になる

| | |
|---|---|
| 観点 | **セッション単位で 1 つにすると、`sub` を `pairwise` にしている配備で、2 つの RP が突き合わせたときに同じ利用者だと分かってしまう**（**`sub` を分けた意味が消える**）。**仕様が求めるのは「その RP に出した `id_token` の `sid` と、その RP へ送る `logout_token` の `sid` が同じこと」**なので、**RP ごとに別の値でよい。** |
| 根拠 | OIDC Back-Channel Logout 1.0 §2.4 / OIDC Core §8 / #310 の段階 1 |
| テスト | `RT31002_sidはRPごとに別の値である` |

**手順**

1. 1 つ目の RP に id_token を発行する
1. 2 つ目の RP にも id_token を発行する（同じセッション）

**検証（合否を判定する）**

- 2 つ目の RP にも sid が在る
- 1 つ目と 2 つ目で、sid が違う

**補足**

- **セッションそのものは 1 つである**（Cookie が持つ識別子は同じ）。**台帳（`SessionClient`）が、セッション × クライアントで 1 行**を持ち、**行ごとに別の `sid`** を記録している。**段階 2 では、この表からログアウトを伝える先を引く。**

## RT-310.3 **サインアウトして入り直すと、同じ RP でも `sid` が変わる**

| | |
|---|---|
| 観点 | **`sid` が指すのはセッションであって、利用者でもクライアントでもない。****サインアウトでセッションが終わる**ので、**入り直した後は別のセッション ＝ 別の `sid`** でなければならない（**同じ値が返るなら、それはセッションを識別していない**）。 |
| 根拠 | OIDC Core §2 / #310 の段階 1 |
| テスト | `RT31003_サインアウトして入り直すとsidが変わる` |

**手順**

1. サインアウトの前に id_token を取る
1. サインアウトする（POST /Account/Logout）
1. 入り直して、同じ RP に id_token を取る

**検証（合否を判定する）**

- サインアウトできた（リダイレクトで返る）
- 入り直した後も sid が在る
- サインアウトの前後で、sid が違う

**補足**

- **サインアウトでは、台帳のその セッションの行も消している**（`SessionClientProvider.DeleteBySession`）。**消えたことは E2E では見えない**（**新しいセッションでは、どの行も引かれない**）。**SQL が通ることは、方言の通しで確かめている。**

## RT-310.4 **Discovery が `backchannel_logout_supported` と `backchannel_logout_session_supported` を広告する**

| | |
|---|---|
| 観点 | **RP は、OP が伝えてくれるかどうかを知る必要が在る。****広告が無ければ、RP は `backchannel_logout_uri` を登録する理由が無い。****`sid` を入れることも広告する** — **RP は `logout_token` の `sid` で、どのセッションを閉じるかを決める。** |
| 根拠 | OIDC Back-Channel Logout 1.0 §3 / #310 の段階 2 |
| テスト | `RT31004_DiscoveryがBackChannelLogoutを広告する` |

**手順**

1. 広告を読む
1. Front-Channel Logout も広告されている（段階 3 で入った）

**検証（合否を判定する）**

- backchannel_logout_supported が true
- backchannel_logout_session_supported が true
- end_session_endpoint も在る（#232 のまま）
- frontchannel_logout_supported が出ている

**補足**

- **Session Management（`check_session_iframe`）は見送った**（third-party cookie を読む仕組みで、現代のブラウザでは効かなくなりつつある）。**広告しないので、RP は使おうとしない。**

## RT-310.5 **`/end_session` でサインアウトすると、`backchannel_logout_uri` を登録した RP に `logout_token` が POST される**（中身も確かめる）。**登録が無い RP には届かない**

| | |
|---|---|
| 観点 | **OP のセッションが終わっても、RP のセッションは残る。****伝えなければ、RP では入ったままになる** — **これが D-1-2 の「他の RP へログアウトを伝えられない」である。****`logout_token` は `id_token` と別のトークン**なので、**`events` が在り、`nonce` が無いことまで見る**（**`id_token` として受け取られると、RP でサインインに使われる恐れが在る**）。 |
| 根拠 | OIDC Back-Channel Logout 1.0 §2.4 / §2.5 / #310 の段階 2 |
| テスト | `RT31005_end_sessionでlogout_tokenが届く` |

**手順**

1. 受け口を登録した RP に、トークンを発行する
1. 受け口を登録していない RP にも、トークンを発行する
1. RP からのログアウト（/end_session）
1. 受け口に logout_token が届く（背景で送られるので待つ）
1. logout_token の中身
1. 登録が無い RP には届いていない

**検証（合否を判定する）**

- id_token に sid が在る（段階 1）
- 2 つ目の RP にもトークンが出た（台帳に 2 行）
- HTTP 302
- セッションが消えている
- 届いた logout_token の数
- aud は、登録した RP の client_id
- iss は、この OP である
- sid は、その RP の id_token と同じ値
- sub も入っている（引けたので）
- jti が在る（使い回しを RP が弾ける）
- events に backchannel-logout が在る
- nonce は入っていない（MUST NOT）
- typ ヘッダは logout+jwt
- kid が在る（id_token と同じ鍵で引ける）
- 登録していない RP 宛ての logout_token が無い

**補足**

- **受信箱を空にしてから測る**（前のケースの通知が混ざらないように）。
- **署名の検証は、ここでは行っていない。** **鍵は `id_token` と同じ**（`kid` も同じ引き方）なので、**`/jwkcerts` で検証できることは `RT-302.*` が押さえている。**
- **再送はしない**（仕様も求めていない）。**届かなかったことはログに残る**（`The back-channel logout notified n of m RPs.`）。

## RT-310.6 **同意画面を出しただけ・拒否された RP には、ログアウトを伝えない**

| | |
|---|---|
| 観点 | **伝える先は「トークンを発行した相手」である。****段階 1 では、認可の口に入った時点で台帳に書いていた**ので、**同意画面を見せただけの相手・拒否された相手も、伝える先に残っていた** — **その RP に「この利用者が来た」ことを教えてしまう。****段階 2 の冒頭で、台帳に書くのを「発行の直前」に移した。** |
| 根拠 | OIDC Back-Channel Logout 1.0 §2.3 / #310 の段階 2 |
| テスト | `RT31006_同意していないRPには伝えない` |

**手順**

1. 拒否する RP の認可要求を出し、同意画面で「拒否」を押す
1. 別の RP には、きちんと発行する（伝える先が 1 つ在る状態にする）
1. サインアウトして、届いた通知を見る

**検証（合否を判定する）**

- 同意画面が出た
- access_denied が返る
- HTTP 302
- 発行した RP には届く
- 拒否した RP には届かない

**補足**

- **受信箱を空にしてから測る**（前のケースの通知が混ざらないように）。
- **同意画面を出した時点では、台帳に行が無い。** **`sid` も、そのとき初めて作られる**（`AddSidClaim` は発行の直前で呼ぶ）。

## RT-310.7 **Discovery が `frontchannel_logout_supported` と `frontchannel_logout_session_supported` を広告する**

| | |
|---|---|
| 観点 | **RP は、どちらの伝え方に対応しているかを知る必要が在る。****受け口を持てない RP**（ブラウザの中だけで動く RP）**は、Front-Channel しか使えない。****`sid` を付けることも広告する** — **RP は `sid` で、どのセッションを閉じるかを決める。** |
| 根拠 | OIDC Front-Channel Logout 1.0 §3 / #310 の段階 3 |
| テスト | `RT31007_DiscoveryがFrontChannelLogoutを広告する` |

**手順**

1. 広告を読む
1. 段階 2 の広告も、そのまま在る
1. Session Management は見送ったので、広告しない

**検証（合否を判定する）**

- frontchannel_logout_supported が true
- frontchannel_logout_session_supported が true
- backchannel_logout_supported が true
- check_session_iframe は出ていない

**補足**

- **Session Management（`check_session_iframe`）は見送った** — **third-party cookie を読む仕組み**で、**現代のブラウザでは効かなくなりつつある。**

## RT-310.8 **`/end_session` が `iframe` の画面を返し、`iss` と `sid` を付けた URL で RP を叩ける**。**登録が無い RP の `iframe` は無い**。**画面の後は、登録された戻り先へ進む**

| | |
|---|---|
| 観点 | **受け口を持てない RP には、ブラウザ経由でしか伝えられない。****`iframe` の URL に `iss` と `sid` が要る** — **Cookie が送られない文脈も在る**ので、**URL だけで「どの OP の・どのセッションか」が分からなければ、RP は閉じるセッションを決められない。** |
| 根拠 | OIDC Front-Channel Logout 1.0 §2 / #310 の段階 3 |
| テスト | `RT31008_end_sessionがiframeの画面を返す` |

**手順**

1. 受け口を登録した RP に、トークンを発行する
1. 受け口を登録していない RP にも、トークンを発行する
1. RP からのログアウト（/end_session）
1. 画面に在る iframe
1. 画面の後に進む先（meta refresh）
1. ブラウザの代わりに、その URL を叩く

**検証（合否を判定する）**

- id_token に sid が在る（段階 1）
- 2 つ目の RP にもトークンが出た（台帳に 2 行）
- リダイレクトではなく、画面が返る（HTTP 200）
- セッションが消えている
- iframe の数
- 登録された frontchannel_logout_uri で始まる
- iss が付いている
- sid は、その RP の id_token と同じ値
- 登録していない RP の iframe は無い
- 登録された post_logout_redirect_uri へ進む
- state も付いている
- 受け口が応える（2xx）
- RP が受け取った回数
- 受け取った sid が、id_token と同じ

**補足**

- **受信箱を空にしてから測る**（前のケースの記録が混ざらないように）。
- **E2E のクライアントは `iframe` を開かない**ので、**画面から URL を取り出して自分で叩いた**（ブラウザの代わり）。**本物の RP は、この要求で自分のセッションを閉じる。**
- **Back-Channel（段階 2）も同時に動く**（登録が在れば）。**この RP には `backchannel_logout_uri` を登録していない**ので、**ここで測っているのは Front-Channel だけ**である。

## RT-310.9 **`/Account/Logout`（OP 主導のサインアウト）でも `iframe` の画面が出る**。**登録が在る RP が 1 つも無ければ、画面は出ない**

| | |
|---|---|
| 観点 | **伝えるのは「OP のセッションが終わるとき」である。****RP から言われたときだけ伝えるのでは、足りない。****一方で、登録している RP が 1 つも無い配備では、画面が増えてはならない** — **応答が変わると、既存の導線が壊れる。** |
| 根拠 | OIDC Front-Channel Logout 1.0 §3 / #310 の段階 3 |
| テスト | `RT31009_Logoutでも画面が出る` |

**手順**

1. 登録が無い RP だけのセッションでは、画面が出ない
1. 登録が在る RP が居れば、画面が出る
1. 画面の後は Home へ進む（RP の指定が無いので）

**検証（合否を判定する）**

- 前提: トークンが出た（台帳に 1 行）
- 従来どおりリダイレクトで返る（HTTP 302）
- 前提: id_token に sid が在る
- 画面が返る（HTTP 200）
- iframe の数
- sid は、その RP の id_token と同じ値
- 進む先が在る
- セッションが消えている

**補足**

- **受信箱を空にしてから測る**（前のケースの記録が混ざらないように）。
- **同じ口を、サインアウトの 5 か所から呼んでいる**（`/Account/Logout` / `/end_session` / `prompt=login` の再認証 / `max_age` の再認証 / 別のアカウントでログイン）。**再認証の経路では、画面の後に同じ認可要求へ戻る**（測っていない）。

## RT-311.1 **Discovery が `dpop_signing_alg_values_supported` を広告する**

| | |
|---|---|
| 観点 | **クライアントは、DPoP が使えるかどうかと、どの `alg` で証明を署名すればよいかを知る必要が在る。****広告が無ければ、クライアントは縛りようが無い。****`none` が入っていてはならない** — **署名の無い証明を受けるなら、鍵を持っている証明にならない。** |
| 根拠 | RFC 9449 §5.1 / #311 の段階 1 |
| テスト | `RT31101_DiscoveryがDPoPを広告する` |

**手順**

1. 広告を読む
1. mTLS の広告は、そのままである

**検証（合否を判定する）**

- dpop_signing_alg_values_supported が在る
- ES256 が入っている
- RS256 が入っている
- none は入っていない
- tls_client_certificate_bound_access_tokens が true

**観測（判定しない）**

- 広告された alg
  - **一覧は `SigningKeys` の表が持つ**（発行・検証・広告が同じ表を見る。#129 の段階 3）。

**補足**

- **2 つの縛り方は、どちらも在ってよい**（RFC 8705 / RFC 9449）。**FAPI 2.0 は、どちらかを必須としている。**

## RT-311.2 **認可コードの `/token` に DPoP の証明を添えると、`token_type` が `DPoP` になり、`access_token` の `cnf.jkt` が鍵の指紋と一致する**

| | |
|---|---|
| 観点 | **これが「持ち主に縛る」の中身**である。**`cnf.jkt` が鍵の指紋でなければ、保護されたリソースは照合できない**（段階 2）。**`token_type` が変わらなければ、クライアントは縛られたことに気付けない。** |
| 根拠 | RFC 9449 §5 / §6 / #311 の段階 1 |
| テスト | `RT31102_認可コードでDPoPに縛れる` |

**手順**

1. 認可コードを取る
1. 証明を添えて交換する
1. access_token の cnf.jkt

**検証（合否を判定する）**

- HTTP 200
- token_type が DPoP
- access_token が返る
- cnf.jkt が、証明の鍵の指紋と一致する
- id_token も返る（OIDC の経路は壊れていない）

**補足**

- **指紋（`jkt`）は RFC 7638 の計算**である。**テスト側でも独立に計算している**（実装のコードは使っていない）。
- **`refresh_token` は、まだ DPoP に縛っていない**（段階 4）。**パブリック クライアントの `refresh_token` を縛ることは RFC 9449 §5 が求めている**ので、**そこで入れる。**

## RT-311.3 **証明が無ければ、従来どおり `bearer`**（`cnf` も無い）。**`refresh_token` の経路でも、証明を添えれば縛れる**

| | |
|---|---|
| 観点 | **既定の挙動を変えないこと**が、この段階の約束である（**DPoP を知らないクライアントは、何もしなくてよい**）。**一方で、縛りたいクライアントは、どのグラントでも縛れる**必要が在る — **`/token` を叩く経路は認可コードだけではない。** |
| 根拠 | RFC 9449 §5 / #311 の段階 1 |
| テスト | `RT31103_証明が無ければbearerのままでrefreshでも縛れる` |

**手順**

1. 証明を添えずに交換する（従来どおり）
1. その refresh_token を、証明を添えて使う

**検証（合否を判定する）**

- token_type が bearer
- cnf が入っていない（縛られていない）
- HTTP 200
- token_type が DPoP
- 取り直した access_token の cnf.jkt が一致する

**補足**

- **縛られていないトークンから、縛られたトークンへ乗り換えられる**（RFC 9449 は禁じていない）。**逆向き（縛られた `refresh_token` を、証明なしで使う）を拒むのは段階 4** である。

## RT-311.4 **壊した証明は `invalid_dpop_proof` で断る**。**断った要求は、`refresh_token` を消費していない**

| | |
|---|---|
| 観点 | **証明を見ずに通すなら、縛りは飾りである。****`htm` / `htu` / `iat` を見ないと、別の口への証明や古い証明が使い回せる**（RFC 9449 §4.3）。**断る前に資格情報を消費してしまうと、クライアントは作り直しもできない** — **だから、証明の検証はグラントの入口で行っている。** |
| 根拠 | RFC 9449 §4.3 / §5 / #311 の段階 1 |
| テスト | `RT31104_壊した証明は断る` |

**手順**

1. 証明なしで refresh_token を取る
1. 壊した証明を、順に投げる
1. 断られた後も、refresh_token はまだ使える

**検証（合否を判定する）**

- typ が JWT → invalid_dpop_proof
- typ が JWT → 400
- htm が違う（GET） → invalid_dpop_proof
- htm が違う（GET） → 400
- htu が別の口 → invalid_dpop_proof
- htu が別の口 → 400
- iat が古い（10 分前） → invalid_dpop_proof
- iat が古い（10 分前） → 400
- jti が無い → invalid_dpop_proof
- jti が無い → 400
- 署名が合わない → invalid_dpop_proof
- 署名が合わない → 400
- 証明なしで使える（消費されていない）
- access_token が返る

**補足**

- **`jwk` に秘密鍵が混ざっている証明**（§4.3）**は、ここでは測っていない** — **ヘッダを後から書き替えると署名が合わなくなり、「署名が合わない」と区別が付かない**ためである（実装では見ている）。
- **`jti` の使い回しは、段階 3 で拒むようにした**（`RT-311.8`）。**ここで投げている証明は、どれも検証を通らない** — **だから `jti` は焼かれず、台帳とは関わりなく断られている。**

## RT-311.5 **`cnf.jkt` で縛ったトークンは、`Authorization: DPoP …` ＋ その鍵で署名した証明（`ath` 付き）を添えれば、`/userinfo` で使える**

| | |
|---|---|
| 観点 | **縛った結果が「使えなくなる」だけでは意味が無い。****正しい持ち主は、これまでと同じことができなければならない。****`ath` は、その証明がこのトークンのためのものだと示す**（§4.2） — **無ければ、別のトークンに付けた証明を使い回せる。** |
| 根拠 | RFC 9449 §7.1 / #311 の段階 2 |
| テスト | `RT31105_縛ったトークンは証明と一緒なら使える` |

**手順**

1. 証明を添えて呼ぶ

**検証（合否を判定する）**

- HTTP 200
- sub が返る（利用者の情報が取れている）

**補足**

- **トークンは、認可コードの `/token` に証明を添えて取ったもの**である（段階 1。`token_type` は `DPoP`）。
- **`ath` は access_token の SHA-256 を BASE64URL したもの**（§4.2）。**`htm` は `GET`、`htu` は広告された `userinfo_endpoint`** である。

## RT-311.6 **縛ったトークンは、出し方を変えると断られる**（`Bearer` で出す／証明なし／`ath` が違う／別の鍵／`htu` が別の口）。**正しい出し方なら、また使える**

| | |
|---|---|
| 観点 | **縛りを「使う側の出し方」で外せてはいけない。****`Bearer` で出せば通るなら、漏えいしたトークンはそのまま使える** — **縛った意味が無くなる。****最後に正しい出し方で通ることまで見る** — **断りが「トークンを壊した」結果ではないことを、ここで押さえる。** |
| 根拠 | RFC 9449 §7.1 / #311 の段階 2 |
| テスト | `RT31106_出し方を変えると断られる` |

**手順**

1. Bearer で出す（スキームを変える）
1. (1-b) Bearer で出すが、正しい証明を添える
1. DPoP スキームだが、証明が無い
1. ath が、別のトークンの指紋
1. 別の鍵（RSA）で署名した証明
1. htu が別の口（/token への証明）
1. 正しい出し方なら、また使える

**検証（合否を判定する）**

- 401
- 401（スキームを見ている）
- 401
- 401
- 401
- 401
- 200

**補足**

- **トークンは、認可コードの `/token` に証明を添えて取ったもの**である（段階 1。`token_type` は `DPoP`）。
- **(4) は「鍵が違う」**のであって、**署名が壊れているのではない** — **証明そのものは正しく、`cnf.jkt` と合わない**だけである。
- **`WWW-Authenticate` のスキームは `Bearer` のまま**である（RFC 9449 §7.1 は `DPoP` を求めている）。**`DPoP-Nonce` を返す段階 4 で直す** — **チャレンジに `algs` と `nonce` を載せるのは、そこで要るため。**

## RT-311.7 **縛っていないトークンは、従来どおり `Bearer` で `/userinfo` が通る**

| | |
|---|---|
| 観点 | **段階 2 の約束は「縛ったものだけを縛る」**ことである。**DPoP を知らないクライアントが、照合を入れた途端に動かなくなってはならない。** |
| 根拠 | RFC 9449 §7.1 / #311 の段階 2 |
| テスト | `RT31107_縛っていないトークンは従来どおり` |

**手順**

1. 証明を添えずにトークンを取る
1. Bearer で /userinfo を呼ぶ
1. 縛っていないトークンを DPoP スキームで出した場合

**検証（合否を判定する）**

- token_type が bearer
- HTTP 200
- sub が返る

**観測（判定しない）**

- 応答
  - **仕様は、この場合を明示していない。** **この実装は通す**（**縛っていないトークンは、縛りを見ない**）。**判定にはしていない。**

## RT-311.8 **一度使った証明は、二度と通らない**（`/userinfo` と `/token` の両方）。**新しい `jti` なら通る。** **検証に通らなかった証明の `jti` は、焼かれない**

| | |
|---|---|
| 観点 | **証明が「正しいこと」だけを見ていると、横から写し取った証明がそのまま通る**（RFC 9449 §11.1）。**縛りは「鍵を持っていること」の確認であって、「証明という文字列を持っていること」の確認ではない。****焼くのは通った証明だけ**でなければならない — **壊した証明を投げるだけで相手の `jti` を使えなくできるなら、それは別の邪魔立てになる。** |
| 根拠 | RFC 9449 §11.1 / #311 の段階 3 |
| テスト | `RT31108_同じ証明は2回目で断られる` |

**手順**

1. 証明を添えて呼ぶ
1. **同じ証明をもう一度** 添えて呼ぶ
1. 新しい `jti` の証明なら、また使える
1. 認可コードを 2 本取り、同じ証明で 2 回 `/token` を叩く
1. 同じ `jti` で、まず壊れた証明（`htu` が別の口）を投げる
1. **同じ `jti`** で、正しい証明を投げる

**検証（合否を判定する）**

- 200
- 401（使い回しは断る）
- 200
- 1 回目は 200
- 1 回目の token_type は DPoP
- 2 回目は invalid_dpop_proof
- 2 回目は 400
- 401（`htu` が合わない）
- 200（焼けるのは通った証明だけ）

**補足**

- **(3) が通ることで、(2) の断りが「使い回し」に対するものだと分かる** — **トークンも鍵も壊れていない。**
- **別の認可コードで叩いている** — **断りの理由はコードではなく、証明の使い回しである。**
- **記録は、検証の最後に行っている** — **先に記録すると、壊した証明を投げるだけで相手の `jti` を奪える。**

## RT-311.9 **別の鍵が同じ `jti` を使っても、互いを塞がない**（**台帳は「鍵 × `jti`」で持つ**）

| | |
|---|---|
| 観点 | **`jti` の値はクライアントが決める。****`jti` だけを台帳の鍵にすると、先に使われた値は他の相手が使えなくなる** — **よく使われる値を先に撃つだけで、相手の要求を断らせられる。****RFC 9449 §11.1 も、証明の公開鍵と組にして持つことを挙げている。** |
| 根拠 | RFC 9449 §11.1 / #311 の段階 3 |
| テスト | `RT31109_台帳は鍵ごとである` |

**手順**

1. 鍵の違う 2 本のトークンを取る（EC と RSA）
1. EC の鍵で、その `jti` を使う
1. **RSA の鍵で、同じ `jti`** を使う
1. EC の鍵で、その `jti` をもう一度

**検証（合否を判定する）**

- 2 本とも取れた
- 200
- 200（鍵が違えば塞がらない）
- 401（同じ鍵なら、やはり断る）

**補足**

- **(3) と (4) を並べることで、台帳が効いていることと、鍵ごとに別であることが、同時に見える。****`jti` だけを鍵にしていたら、(3) が 401 になる。**

## RT-311.10 **認可要求に `dpop_jkt` を付けると、その `code` はその鍵でしか引き換えられない**（別の鍵・証明なしは `invalid_grant`）。**断られた `code` は、正しい鍵でまだ引き換えられる**

| | |
|---|---|
| 観点 | **`code` を盗んで `/token` に持ち込む筋**は、**PKCE が `code_verifier` で塞いでいる所**である。**`dpop_jkt` は、同じ所を鍵で塞ぐ**（RFC 9449 §10） — **`access_token` を縛っても、`code` の段階で奪われては間に合わない。****断るときに `code` を消費してはいけない** — **消費すると、正しい持ち主がやり直せなくなる。** |
| 根拠 | RFC 9449 §10 / #311 の段階 4 |
| テスト | `RT31110_dpop_jktでcodeが鍵に縛られる` |

**手順**

1. `dpop_jkt`（EC の鍵の指紋）を付けて code を取り、EC の証明で引き換える
1. 同じ `dpop_jkt` の code を、**別の鍵（RSA）の証明**で引き換える
1. 同じ code を、**証明なし**で引き換える
1. **その code は、まだ使える**（EC の証明で引き換える）
1. `dpop_jkt` を付けない code は、従来どおり証明なしで引き換えられる

**検証（合否を判定する）**

- HTTP 200
- token_type が DPoP
- cnf.jkt が `dpop_jkt` と一致する
- invalid_grant
- 400
- invalid_grant
- 400
- HTTP 200（断りで消費していない）
- HTTP 200
- token_type は bearer

**補足**

- **`invalid_dpop_proof` ではなく `invalid_grant` で断っている** — **証明そのものは正しく、「この `code` のものではない」**のである。**証明の作りが悪いのか、持ち主が違うのかを、クライアントが区別できる。**
- **デバイス / CIBA の経路には `dpop_jkt` が無い**（**認可要求がブラウザを通らない**ため）。**そこは測っていない。**

## RT-311.11 **秘密を持つクライアントの `refresh_token` は、DPoP の鍵に縛られない**（証明なしでも、別の鍵の証明でも更新できる）。**更新で出る `access_token` は、その要求の証明の鍵に縛られる**

| | |
|---|---|
| 観点 | **秘密を持つクライアントの `refresh_token` は、クライアント認証で既に縛られている**ので、**DPoP の鍵には縛らない**（RFC 9449 §5）。**鍵を作り直したクライアントも、更新を続けられる。****縛りが要るのは `access_token` の方**で、**それは更新の要求の証明で縛る。****以前は縛っていた**ので、**鍵を作り直すと更新できなかった**（適合性テストの `refresh-token`）。 |
| 根拠 | RFC 9449 §5 / #311 の段階 4 / #367 |
| テスト | `RT31111_秘密を持つクライアントのrefresh_tokenは鍵に縛られない` |

**手順**

1. EC の証明を添えて code を引き換える
1. **別の鍵（RSA）の証明**で更新する（鍵を作り直したクライアント）
1. **証明なし**で更新する
1. **元の鍵（EC）の証明**で更新する

**検証（合否を判定する）**

- token_type が DPoP
- HTTP 200（縛られていない）
- token_type が DPoP
- cnf.jkt が、この要求の鍵（RSA）の指紋
- HTTP 200（縛られていない）
- token_type は bearer（証明が無いので縛らない）
- HTTP 200
- cnf.jkt が、この要求の鍵（EC）の指紋

**補足**

- **どの更新でも、クライアント認証（client_secret）は求めている**（`DPoPBindingTests.RefreshAsync` が送る）。

## RT-311.12 **`DPoP` スキームで来た要求を断るときは、`WWW-Authenticate: DPoP` ＋ `algs` で答える**。**`Bearer` で来た要求には、従来どおり `Bearer`**

| | |
|---|---|
| 観点 | **チャレンジは「次はこう出せ」と伝えるもの**である。**`DPoP` で出した相手に `Bearer` と答えては、何を直せばよいか分からない**（RFC 9449 §7.1）。**`algs` は、証明の署名に使える alg** — **クライアントが鍵の種類を選べる。****`Bearer` しか知らない相手に `DPoP` を突き付けない**のも、同じ理由である。 |
| 根拠 | RFC 9449 §7.1 / #311 の段階 4 |
| テスト | `RT31112_チャレンジのスキームがDPoPになる` |

**手順**

1. `DPoP` スキームで、証明を添えずに出す
1. `Bearer` スキームで出す

**検証（合否を判定する）**

- 401
- スキームが DPoP
- `algs` が在る
- `algs` に ES256 が在る
- 401
- スキームは Bearer のまま
- `algs` は入らない

**観測（判定しない）**

- `DPoP-Nonce` ヘッダ（既定では要求しない）
  - **nonce を要求する配備でだけ付く**（`RT-311.13` / `RT-311.14`）。

**補足**

- **両方のスキームを並べて広告はしない。** **できるが、`Bearer` だけを知るクライアントが 2 つ目を読めるとは限らず、得るものが無い。**

## RT-316.1 画面のサインインを同時に間違えても、すべて数える

| | |
|---|---|
| 観点 | **`Users` の更新は後勝ちだったので、並行した失敗が少なく数えられ、ロックアウトに届きにくかった。** **競合したら読み直して数え直す。** |
| 根拠 | #316 |
| テスト | `RT31601_画面のサインインを同時に間違えてもすべて数える` |

**手順**

1. 間違ったパスワードで、同時に 上限 - 1 回（19 回）失敗する
1. もう 1 回間違えて、上限に届かせる
1. 正しいパスワードでも断られる

**検証（合否を判定する）**

- どの回も入れない
- 最後の 1 回も入れない
- **正しいパスワードでも入れない**

## RT-316.2 `/token` のパスワードを同時に間違えても、すべて数える

| | |
|---|---|
| 観点 | **読み・足し・書きの 3 手が原子的でなく、並行した失敗が少なく数えられていた**（`ANALYSIS-IdP.md` の E-14）。**競合したら読み直して数え直す。** |
| 根拠 | RFC 6749 §4.3 / #316 |
| テスト | `RT31602_tokenのパスワードを同時に間違えてもすべて数える` |

**手順**

1. 間違ったパスワードで、同時に 上限 - 1 回（19 回）失敗する
1. もう 1 回間違えて、上限に届かせる
1. 正しいパスワードでも断られる

**検証（合否を判定する）**

- どの回もトークンを出さない
- 最後の 1 回もトークンを出さない
- **正しいパスワードでもトークンが出ない**

## RT-316.3 同じ回復コードを同時に送っても、1 回しか使えない

| | |
|---|---|
| 観点 | **コードの一覧を読んで書き戻していたので、同時に送ると、どれも「まだ在る」と読んで通っていた。** **読んだ値が変わっていないときだけ書き戻す。** |
| 根拠 | #316 |
| テスト | `RT31603_同じ回復コードを同時に送っても1回しか使えない` |

**手順**

1. 利用者を作り、認証アプリを登録して 2FA を有効にする（回復コードも受け取る）
1. パスワードでサインインし、認証アプリを選んだ後、回復コードの画面へ
1. 同じ回復コードを、同時に 5 回送る

**検証（合否を判定する）**

- **戻り先へ進むのは 1 回だけ**

## RT-323.1 **fapi2 の登録の client_assertion の aud は、issuer の文字列だけを受ける**

| | |
|---|---|
| 観点 | **FAPI 2.0 は、issuer だけを文字列で受けることを求める。****以前は登録の種別を見ず、トークン エンドポイントの URL も受けていた。** |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / #323 |
| テスト | `RT3231_fapi2のclient_assertionのaudはissuerだけを受ける` |

**手順**

1. aud = issuer
1. aud = トークン エンドポイント
1. aud = [issuer]（配列）

**検証（合否を判定する）**

- 認証が通る（HTTP 200）
- invalid_client
- invalid_client

## RT-324.1 ロールの編集で名前を変えると、一覧の名前が変わり、元の名前は無くなる

| | |
|---|---|
| 観点 | **編集の画面は、一度も通っていなかった**（`COVERAGE.md`）。 |
| 根拠 | #324 |
| テスト | `RT32401_ロールの名前を変えられる` |

**手順**

1. ロールを作る
1. 編集の画面を開く
1. 名前を変える

**検証（合否を判定する）**

- 編集の画面 : HTTP 200
- 更新 : 一覧へリダイレクトする
- 一覧に新しい名前が出る
- 一覧に元の名前が出ない

## RT-324.2 利用者の一覧を名前で絞り込むと、当たる利用者だけが出る

| | |
|---|---|
| 観点 | **絞り込みの口は、一度も通っていなかった**（`COVERAGE.md`）。 |
| 根拠 | #324 |
| テスト | `RT32402_利用者を名前で絞り込める` |

**手順**

1. 利用者を作る
1. その名前で絞り込む

**検証（合否を判定する）**

- HTTP 200
- 当たる利用者が出る
- 当たらない利用者は出ない

## RT-324.3 利用者の詳細に、利用者名と、付けたロールが出る

| | |
|---|---|
| 観点 | **詳細の画面は、一度も通っていなかった**（`COVERAGE.md`）。 |
| 根拠 | #324 |
| テスト | `RT32403_利用者の詳細に名前とロールが出る` |

**手順**

1. ロール付きで利用者を作る
1. 詳細を開く

**検証（合否を判定する）**

- HTTP 200
- 利用者名が出る
- ロールが出る

## RT-324.4 利用者が自分の属性データを消すと、管理画面の削除の口が消える

| | |
|---|---|
| 観点 | **削除の口は、一度も通っていなかった**（`COVERAGE.md`）。**使い捨ての利用者で測る**（テスト利用者の属性データを消さないため）。 |
| 根拠 | #324 |
| テスト | `RT32404_属性データを消せる` |

**手順**

1. 利用者を作り、属性データを入れる
1. 属性データを消す

**検証（合否を判定する）**

- 削除の口が出る（前提）
- 管理画面へリダイレクトする
- 削除の口が消える

## RT-324.5 自己テストの入口（Implicit・Hybrid・PKCE plain）が、決まった response_type で /authorize へ送る

| | |
|---|---|
| 観点 | **これらの入口は、一度も通っていなかった**（`COVERAGE.md`）。**送るところまでを見る。** 認可の応答は `TC`・`EX` のテストが直接確かめている。 |
| 根拠 | RFC 6749 §4.2.1 / OIDC Core 1.0 §3.2.2.1 / OIDC Core 1.0 §3.3.2.1 / RFC 7636 §4.3 |
| テスト | `RT32405_自己テストの入口がresponse_typeを組み立てる` |

**検証（合否を判定する）**

- Implicit : /authorize へ送る
- Implicit : response_type
- Implicit_OIDC1 : /authorize へ送る
- Implicit_OIDC1 : response_type
- Implicit_OIDC2 : /authorize へ送る
- Implicit_OIDC2 : response_type
- Hybrid_OIDC1 : /authorize へ送る
- Hybrid_OIDC1 : response_type
- Hybrid_OIDC2 : /authorize へ送る
- Hybrid_OIDC2 : response_type
- Hybrid_OIDC3 : /authorize へ送る
- Hybrid_OIDC3 : response_type
- PKCE_Plain : /authorize へ送る
- PKCE_Plain : response_type
- PKCE_Plain : code_challenge_method

## RT-324.6 自己テストの Client Credentials と JWT Bearer が、JWT の access_token を受け取って画面に出す

| | |
|---|---|
| 観点 | **これらの入口は、一度も通っていなかった**（`COVERAGE.md`）。 |
| 根拠 | RFC 6749 §4.4 / RFC 7523 §2.1 |
| テスト | `RT32406_自己テストのクライアント認証の入口がトークンを受け取る` |

**検証（合否を判定する）**

- ClientCredentialsFlow : HTTP 200
- ClientCredentialsFlow : JWT の access_token が出る
- JWTBearerTokenFlow : HTTP 200
- JWTBearerTokenFlow : JWT の access_token が出る

## RT-324.7 自己テストの FAPI1 の入口が、署名した Request Object を /ros に預け、その request_uri で /authorize へ送る

| | |
|---|---|
| 観点 | **これらの入口は、一度も通っていなかった**（`COVERAGE.md`）。**#498 から、認可要求は署名した Request Object の中にあり、URL には client_id と request_uri だけが載る**（中身が通ることは `RT-341.*`）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 9101 §5 / #324 / #498 |
| テスト | `RT32407_自己テストのFAPI1の入口がパラメタを組み立てる` |

**検証（合否を判定する）**

- AuthorizationCodeFAPI1 : /authorize へ送る
- AuthorizationCodeFAPI1 : request_uri（/ros に預けた Request Object）で送る
- AuthorizationCodeFAPI1_OIDC : /authorize へ送る
- AuthorizationCodeFAPI1_OIDC : request_uri（/ros に預けた Request Object）で送る

## RT-328.1 poll の CIBA は、client_notification_token が無くても同じでも、要求を別々に保存する

| | |
|---|---|
| 観点 | **この値は ping / push の通知にしか使わない**（CIBA Core §7.1）。**以前は保存のキーにしていた**ので、DB では 500 になり、`mem` では 2 件目が保存されなかった。**2 件目もポーリングで authorization_pending になる**ことで、保存されたことを確かめる。 |
| 根拠 | CIBA Core §7.1 / #328 |
| テスト | `RT32801_CIBAの要求はclient_notification_tokenに関わらず別々に保存する` |

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 1 件目（token 無し） : auth_req_id が返る
- 1 件目（token 無し） : authorization_pending
- 2 件目（token 無し） : auth_req_id が返る
- 2 件目（token 無し） : authorization_pending
- 3 件目（token 同じ） : auth_req_id が返る
- 3 件目（token 同じ） : authorization_pending
- 4 件目（token 同じ） : auth_req_id が返る
- 4 件目（token 同じ） : authorization_pending
- auth_req_id はすべて別
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末

## RT-331.1 クライアント認証を同時に間違えても、すべて数える

| | |
|---|---|
| 観点 | **`AuthFailureProvider.Record` は、読んで足して書き戻していた**ので、**並行した失敗が少なく数えられ、断りに届きにくかった。****同時の 1 件目が重なると、主キーの違反にもなり得た。** |
| 根拠 | #331 / RFC 6749 §5.2（invalid_client） |
| テスト | `RT33101_クライアント認証を同時に間違えてもすべて数える` |

**手順**

1. 間違った秘密で、同時に 上限 - 1 回（19 回）失敗する
1. もう 1 回間違えて、上限に届かせる
1. 正しい秘密でも断られる

**検証（合否を判定する）**

- どの回も invalid_client
- 最後の 1 回も invalid_client
- **正しい秘密でも invalid_client**

## RT-331.2 同意を同時に記録しても、落ちず、どの scope も消えない

| | |
|---|---|
| 観点 | **`ConsentProvider.Grant` は、読んでから入れるか書き戻していた**ので、**同時の 1 件目が主キーの違反になり、後の書き込みが前の scope を消し得た。** |
| 根拠 | #331 / OIDC Core 1.0 §3.1.2.4 |
| テスト | `RT33102_同意を同時に記録しても落ちずscopeも消えない` |

**手順**

1. 別々のセッションから、scope を変えて同時に要求する
1. 両方の scope を、同意画面なしで要求する

**検証（合否を判定する）**

- **どの要求も code を受け取る**
- **どの scope も消えていない**

## RT-331.3 DB が受け付けない利用者名でも、500 にしない

| | |
|---|---|
| 観点 | **NUL 文字を含む名前と、列の幅を大きく超える名前は、`/Account/Login` と `/token` で「居ない」と同じ結果になる**こと。 |
| 根拠 | #331 / RFC 6749 §5.2 |
| テスト | `RT33103_DBが受け付けない利用者名でも500にしない` |

**手順**

1. NUL 文字 の利用者名
1. 5000 文字 の利用者名

**検証（合否を判定する）**

- NUL 文字：サインインせず、画面を出し直すか、要求の誤りで返す
- NUL 文字：`/token` はトークンを出さず、要求の誤りで返す
- 5000 文字：サインインせず、画面を出し直すか、要求の誤りで返す
- 5000 文字：`/token` はトークンを出さず、要求の誤りで返す

## RT-331.4 同じ利用者の端末の登録を同時に送っても、どれも失敗しない

| | |
|---|---|
| 観点 | **同じ利用者の行を同時に書くと、楽観排他で負ける要求が出る**（#316）。**負けた要求は、読み直して書き直し、200 を返す**こと（以前は 500）。 |
| 根拠 | #331 / #316 |
| テスト | `RT33104_端末の登録を同時に送っても失敗しない` |

**手順**

1. 認証デバイスのトークンを取る
1. 同じトークンで、端末の登録を同時に 10 回送る

**検証（合否を判定する）**

- **どれも 200**（競合で負けても、書き直す）

## RT-331.5 認証アプリの登録（コードの確認）を同時に送っても、500 にならない

| | |
|---|---|
| 観点 | **登録が済むと、回復コードを作る**（`GenerateNewTwoFactorRecoveryCodesAsync`）。**作った後の利用者の行の更新が、同時の要求と競合すると null が返り、以前はそのまま 500 になった**（楽観排他。#316）。**競合したら、読み直して作り直す。** |
| 根拠 | #331 |
| テスト | `RT33105_認証アプリの登録を同時に送っても500にならない` |

**手順**

1. 利用者を作り、2FA を有効にして、認証アプリの登録画面を開く
1. 正しいコードで、登録を同時に 5 回送る

**検証（合否を判定する）**

- **500 にならない**（302, 302, 302, 302, 302）
- どれかは、回復コードの画面へ進む

## RT-331.7 同じ利用者の画面からの保存（非構造化データ）を同時に送っても、どれも失敗しない

| | |
|---|---|
| 観点 | **同時に送ると、利用者の行の更新が楽観排他で負ける要求が出る**（#316）。**負けた要求は、読み直して、変えた項目だけを当て直す**こと（以前は保存に失敗した）。**同じ項目なので、後から書いた方が残る。** |
| 根拠 | #331 / #316 |
| テスト | `RT33107_画面からの保存を同時に送っても失敗しない` |

**手順**

1. 利用者を作り、サインインする
1. 5 台の端末から、非構造化データの保存を同時に送る

**検証（合否を判定する）**

- **どれも保存できる**（競合で負けても、当て直す）

## RT-331.9 DB の列の幅を超える値で、コード・トークン・クライアントを引いても 500 にしない

| | |
|---|---|
| 観点 | **`mem` には列の幅が無い。** DB では、幅を大きく超える値で引くと例外になることがある（Oracle は、利用者名で実際に起きた。`RT-331.3`）。**外から来た値で引く口は、「無い」と同じ結果になる**こと。 |
| 根拠 | #331 / RFC 6749 §5.2 / RFC 7009 §2.2.1 / RFC 7662 §2.3 |
| テスト | `RT33109_列の幅を超える値でトークンを引いても500にしない` |

**検証（合否を判定する）**

- **どの口も 500 にならない**（/token code=400, /token refresh_token=400, /token client_id=401, /token device_code=400, /token auth_req_id=400, /revoke token=200, /introspect token=200, /authorize request_uri=200）

## RT-331.10 DB の列の幅を超える値で、画面から同意・資格情報・管理の行を引いても 500 にしない

| | |
|---|---|
| 観点 | **`RT-331.9` と同じ型を、サインインした利用者と管理者の画面で見る。****外から来た値で引く口は、「無い」と同じ結果になる**こと。 |
| 根拠 | #331 |
| テスト | `RT33110_列の幅を超える値で画面から引いても500にしない` |

**検証（合否を判定する）**

- **どの口も 500 にならない**（RevokeConsent clientId=302, RemoveWebAuthnData publicKeys=200, SoftwareStatementAdmin/Edit key=302, IdFederationAdmin/Edit key=302）
- **同意の取り消しは、一覧の画面へ戻る**（エラー画面へ送らない）

## RT-332.1 同じ認可コードを同時に引き換えても、トークンは 1 回しか出ない

| | |
|---|---|
| 観点 | **認可コードは 1 回しか使えない。** 読む処理と消す処理が別々で、消せたかを見ていなかったので、**同時に来た要求の両方が読めて、両方にトークンが出る**可能性があった。 |
| 根拠 | RFC 6749 §4.1.2 / #332 |
| テスト | `RT33201_同じ認可コードを同時に引き換えてもトークンは1回` |

**手順**

1. 認可コードを得る
1. 同じ認可コードで、同時に 10 回引き換える

**検証（合否を判定する）**

- **トークンを受け取ったのは 1 つだけ**

## RT-332.2 同じリフレッシュトークンを同時に使っても、トークンは 1 回しか出ない

| | |
|---|---|
| 観点 | **リフレッシュトークンは 1 回しか使えない**（使用済みを再び使うと、一族ごと失効させる。#188）。**読む処理と使用済みにする処理が別々で、使用済みにできたかを見ていなかった**ので、**同時に来た要求の両方が「未使用」と読めて、両方にトークンが出る**可能性があった。 |
| 根拠 | #332 / #188 |
| テスト | `RT33202_同じリフレッシュトークンを同時に使ってもトークンは1回` |

**手順**

1. refresh_token を得る
1. 同じ refresh_token で、同時に 10 回更新する

**検証（合否を判定する）**

- **トークンを受け取ったのは 1 つだけ**

## RT-332.3 同じ device_code を同時に引き換えても、トークンは 1 回しか出ない

| | |
|---|---|
| 観点 | **承認された device_code は、トークンを出したら使えなくなる**（引き換えた行を消している）。**読む処理と消す処理が別々で、消せたかを見ていなかった**ので、**同時に来た要求の両方にトークンが出る**可能性があった。 |
| 根拠 | #332 |
| テスト | `RT33203_同じdevice_codeを同時に引き換えてもトークンは1回` |

**手順**

1. 機器 : device_code と user_code を得て、ユーザが許可する
1. 同じ device_code で、同時に 10 回トークンを要求する

**検証（合否を判定する）**

- **トークンを受け取ったのは 1 つだけ**

## RT-332.4 同じ auth_req_id を同時に引き換えても、トークンは 1 回しか出ない

| | |
|---|---|
| 観点 | **許可された auth_req_id は、トークンを出したら使えなくなる**（引き換えた行を消している）。**読む処理と消す処理が別々で、消せたかを見ていなかった**ので、**同時に来た要求の両方にトークンが出る**可能性があった。 |
| 根拠 | #332 |
| テスト | `RT33204_同じauth_req_idを同時に引き換えてもトークンは1回` |

**手順**

1. ユーザ : 認証デバイスを登録する
1. クライアント : CIBA の認証リクエストを送り、ユーザが認証デバイスで許可する
1. 同じ auth_req_id で、同時に 10 回トークンを要求する

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- **トークンを受け取ったのは 1 つだけ**

## RT-336.1 /ros は、Request Object の aud が issuer でなければ預からない

| | |
|---|---|
| 観点 | **aud は認可サーバの issuer にすべき**（RFC 9101 §4）。**FAPI は issuer を求める。****以前は署名しか確かめず、別の認可サーバ宛ての Request Object も預かっていた。****待ち受けている URL（issuer と違う）も、もう受けない。** |
| 根拠 | RFC 9101 §4 / FAPI 1.0 Advanced §5.2.2-15 / FAPI 2.0 Message Signing §5.3.1-2 / #336 |
| テスト | `RT33601_rosはRequestObjectのaudをissuerと照合する` |

**手順**

1. aud = issuer
1. aud = 待ち受けている URL
1. aud = 別の認可サーバ

**検証（合否を判定する）**

- aud = issuer : 預かる（request_uri が返る）
- aud = 待ち受けている URL : HTTP 400 で断る
- aud = 待ち受けている URL : request_uri を返さない
- aud = 別の認可サーバ : HTTP 400 で断る
- aud = 別の認可サーバ : request_uri を返さない

## RT-336.2 /ros は、exp の過ぎた・nbf がまだ来ていない Request Object を預からない

| | |
|---|---|
| 観点 | **exp を過ぎた JWT は受けてはならない**（RFC 7519 §4.1.4）。nbf より前も同じ（§4.1.5）。**以前は確かめず、期限の過ぎた Request Object を預け直して、新しい request_uri を得られた**（預かったものの期限 300 秒は、JWT の exp とは別のもの）。 |
| 根拠 | RFC 7519 §4.1.4 / RFC 7519 §4.1.5 / #336 |
| テスト | `RT33602_rosは時刻の外れたRequestObjectを預からない` |

**手順**

1. exp が過去
1. nbf が未来

**検証（合否を判定する）**

- exp が過去 : HTTP 400 で断る
- exp が過去 : request_uri を返さない
- nbf が未来 : HTTP 400 で断る
- nbf が未来 : request_uri を返さない

## RT-336.3 /par の request（JAR）も、aud が issuer でないもの・exp の過ぎたものを invalid_request_object で断る

| | |
|---|---|
| 観点 | **/ros と同じ確認をする。** PAR はクライアント認証をするが、**以前は Request Object の aud と exp を確かめていなかった。** |
| 根拠 | RFC 9101 §4 / RFC 9101 §6.3 / RFC 7519 §4.1.4 / RFC 9126 §3 / #336 |
| テスト | `RT33603_PARのrequestもaudとexpを確かめる` |

**手順**

1. aud = 待ち受けている URL
1. exp が過去

**検証（合否を判定する）**

- aud = 待ち受けている URL : HTTP 400
- aud = 待ち受けている URL : invalid_request_object
- exp が過去 : HTTP 400
- exp が過去 : invalid_request_object

**補足**

- aud = issuer で預けられることは RT-229.3 が確かめる。

## RT-336.4 FAPI の登録の Request Object は、exp・nbf が無いもの、寿命が 60 分を超えるもの、nbf が 60 分より前のものを預からない

| | |
|---|---|
| 観点 | **FAPI は exp・nbf を必須とし、exp は nbf から 60 分以内、nbf は 60 分より前でないことを求める。****RFC 9101 は求めないので、FAPI でない登録には求めない**（対照）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2-13 / FAPI 1.0 Advanced §5.2.2-17 / FAPI 2.0 Message Signing §5.3.1-3 / FAPI 2.0 Message Signing §5.3.1-4 / #336 |
| テスト | `RT33604_FAPIのRequestObjectはexpとnbfが必須で寿命は60分以内` |

**手順**

1. exp・nbf があり、寿命が 60 分ちょうど（受ける）
1. exp が無い
1. nbf が無い
1. 寿命が 60 分を超える
1. nbf が 60 分より前
1. (対照) FAPI でない登録は、exp が無くても預かる

**検証（合否を判定する）**

- 寿命 60 分 : 預かる（request_uri が返る）
- exp が無い : HTTP 400 で断る
- exp が無い : request_uri を返さない
- nbf が無い : HTTP 400 で断る
- nbf が無い : request_uri を返さない
- 寿命が 60 分を超える : HTTP 400 で断る
- 寿命が 60 分を超える : request_uri を返さない
- nbf が 60 分より前 : HTTP 400 で断る
- nbf が 60 分より前 : request_uri を返さない
- FAPI でない登録で exp が無い : 預かる（request_uri が返る）

## RT-336.5 /ros は、CIBA の要求（ES256）も、aud が issuer でないもの・exp の過ぎたもの・nbf の来ていないものを預からない

| | |
|---|---|
| 観点 | **CIBA Core は aud を OP の Issuer Identifier、exp・nbf を必須とする。****以前は /ros では署名だけを確かめ、/ciba_authz で初めて断っていた**（RT-196.17 は /ciba_authz の側を確かめる）。 |
| 根拠 | CIBA Core §7.1.1 / RFC 7519 §4.1.4 / RFC 7519 §4.1.5 / #336 |
| テスト | `RT33605_rosはCIBAの要求もaudとexpとnbfを確かめる` |

**手順**

1. 正しい要求（受ける）
1. aud が別の認可サーバ
1. exp が過去
1. nbf が未来

**検証（合否を判定する）**

- 正しい要求 : 預かる（request_uri が返る）
- aud が別の認可サーバ : HTTP 400 で断る
- aud が別の認可サーバ : request_uri を返さない
- exp が過去 : HTTP 400 で断る
- exp が過去 : request_uri を返さない
- nbf が未来 : HTTP 400 で断る
- nbf が未来 : request_uri を返さない

## RT-336.6 FAPI の登録は、/par の request（JAR）でも、exp・nbf の無いものを invalid_request_object で断る

| | |
|---|---|
| 観点 | **/ros と同じ確認をする**（RT-336.4）。PAR のクライアント認証は private_key_jwt で行う。 |
| 根拠 | FAPI 2.0 Message Signing §5.3.1-3 / FAPI 2.0 Message Signing §5.3.1-4 / RFC 9101 §6.3 / #336 |
| テスト | `RT33606_FAPIの登録はPARのrequestでもexpとnbfが必須` |

**手順**

1. exp・nbf がある（受ける）
1. exp が無い

**検証（合否を判定する）**

- HTTP 201
- exp が無い : HTTP 400
- exp が無い : invalid_request_object

## RT-336.7 client_assertion の sub が client_id でなければ、invalid_client で断る

| | |
|---|---|
| 観点 | **クライアント認証の JWT では、sub は client_id でなければならない。****以前は sub を見ず**、iss の鍵で署名されていれば通した。 |
| 根拠 | RFC 7523 §3 / OIDC Core 1.0 §9 / #336 |
| テスト | `RT33607_client_assertionのsubはclient_idでなければならない` |

**手順**

1. sub = client_id（通る）
1. sub = 別の値

**検証（合否を判定する）**

- 認証が通る（HTTP 200）
- invalid_client

## RT-337.1 /ciba_authz : login_hint は、日付の形でも文字列のまま読む。null・オブジェクトは invalid_request で断る

| | |
|---|---|
| 観点 | **login_hint は文字列のクレーム**で、日付の形をしていても、利用者を指す値として読む（日付として読めずに断らない）。**必須のクレームが null・オブジェクトなら、要求の誤り**として invalid_request（HTTP 400）で返す（500・server_error にしない）。 |
| 根拠 | CIBA Core §7.1 / §13 / #337 |
| テスト | `RT33701_ciba_authzはlogin_hintを文字列のまま読みnullとオブジェクトを断る` |

**手順**

1. login_hint が日付の形の文字列（その利用者は居ない）
1. login_hint が null
1. login_hint がオブジェクト

**検証（合否を判定する）**

- 日付の形の login_hint : HTTP 400 で返る
- 日付の形の login_hint : error
- null の login_hint : HTTP 400 で返る
- null の login_hint : error
- オブジェクトの login_hint : HTTP 400 で返る
- オブジェクトの login_hint : error

## RT-337.2 /ciba_authz : 任意のクレーム（binding_message・user_code・requested_expiry・client_notification_token）でも、オブジェクト・配列なら invalid_request で断る

| | |
|---|---|
| 観点 | **任意のクレームは、無いのはよいが、在るなら文字列（requested_expiry は正の整数）でなければならない。**読めない値を無いものとして受けると、requested_expiry の {} が既定の期限で通るなど、要求の誤りを握りつぶす。 |
| 根拠 | CIBA Core §7.1 / §13 / #337 |
| テスト | `RT33702_ciba_authzは任意のクレームでもオブジェクトと配列を断る` |

**手順**

1. 対照：任意のクレームが正しい要求
1. binding_message がオブジェクト・配列
1. user_code がオブジェクト・配列
1. requested_expiry がオブジェクト・配列
1. client_notification_token がオブジェクト・配列

**検証（合否を判定する）**

- 正しい要求 : HTTP 400 で返る
- 正しい要求 : error
- binding_message がオブジェクト : HTTP 400 で返る
- binding_message がオブジェクト : error
- binding_message が配列 : HTTP 400 で返る
- binding_message が配列 : error
- user_code がオブジェクト : HTTP 400 で返る
- user_code がオブジェクト : error
- user_code が配列 : HTTP 400 で返る
- user_code が配列 : error
- requested_expiry がオブジェクト : HTTP 400 で返る
- requested_expiry がオブジェクト : error
- requested_expiry が配列 : HTTP 400 で返る
- requested_expiry が配列 : error
- client_notification_token がオブジェクト : HTTP 400 で返る
- client_notification_token がオブジェクト : error
- client_notification_token が配列 : HTTP 400 で返る
- client_notification_token が配列 : error

## RT-341.1 自己テストの FAPI1 のボタン（FAPI1・FAPI1, OIDC）が、private_key_jwt を明示した fapi1 の登録を選び、トークンを得て結果の画面まで進む

| | |
|---|---|
| 観点 | **自己テストは、FAPI1 の認可コードを `private_key_jwt`（`client_assertion`）で引き換える。****登録が方法を明示していないと、`private_key_jwt` は通らない**（登録が空なら `client_secret` だけ）。**fapi1 の登録は `client_secret` では引き換えられない**ので、**明示した登録を選ぶ必要がある。** |
| 根拠 | RFC 7523 §2.2 / RFC 7591 §2 / #341 |
| テスト | `RT34101_自己テストのFAPI1のボタンが結果の画面まで進む` |

**手順**

1. 「AuthorizationCodeFAPI1」を押し、認可して、戻りの画面を開く
1. 「AuthorizationCodeFAPI1_OIDC」を押し、認可して、戻りの画面を開く

**検証（合否を判定する）**

- AuthorizationCodeFAPI1 : client_id は FAPI1_PrivateKeyJwt_Client
- AuthorizationCodeFAPI1 : 結果の画面が返る（エラー画面にならない）
- AuthorizationCodeFAPI1 : access_token が出る（トークン要求が通った）
- AuthorizationCodeFAPI1_OIDC : client_id は FAPI1_PrivateKeyJwt_Client
- AuthorizationCodeFAPI1_OIDC : 結果の画面が返る（エラー画面にならない）
- AuthorizationCodeFAPI1_OIDC : access_token が出る（トークン要求が通った）
- AuthorizationCodeFAPI1_OIDC : id_token が出る

## RT-341.2 自己テストの「FAPI1 PC, PKCE」のボタンが、private_key_jwt で認証し code_verifier も送って引き換え、結果の画面まで進む

| | |
|---|---|
| 観点 | **`code_challenge` を付けて認可を求めたコードは、トークン要求で `code_verifier` が要る。****クライアント認証（`private_key_jwt`）とは別に送る**（PKCE はクライアント認証ではない）。**アサーションだけを送っていた間は、このボタンは通らなかった。** |
| 根拠 | RFC 7636 §4.5 / RFC 7523 §2.2 / #341 |
| テスト | `RT34102_自己テストのFAPI1のPKCEのボタンが結果の画面まで進む` |

**手順**

1. 「AuthorizationCodeFAPI1_PKCE」を押す
1. 認可して、戻りの画面を開く（トークン要求は private_key_jwt ＋ code_verifier）

**検証（合否を判定する）**

- client_id は FAPI1_PrivateKeyJwt_Client
- request_uri（/ros に預けた署名した Request Object）で送る
- 応答は JARM（response に JWT。Request Object の response_mode=jwt）
- 結果の画面が返る（エラー画面にならない）
- access_token が出る（トークン要求が通った）
- id_token が出る

## RT-345.1 自己テストの FAPI2 のボタン（FAPI2 CC, PAR）が、Request Object に code_challenge（S256）を入れ、code_verifier を送って引き換え、結果の画面まで進む

| | |
|---|---|
| 観点 | **FAPI 2.0 はクライアントに S256 の PKCE を求める。** PAR と Request Object を使うとき、**PKCE のパラメタは Request Object の中に入る。** **`code_challenge` を付けて認可を求めたコードは、トークン要求で `code_verifier` が要る**（無ければ引き換えられない）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.3.2 / RFC 9101 §4 / RFC 7636 §4.3・§4.5 / #345 |
| テスト | `RT34501_自己テストのFAPI2のボタンがPKCEで結果の画面まで進む` |

**手順**

1. 「AuthorizationCodeFAPI2_PAR」を押す
1. 認可して、戻りの画面を開く（トークン要求は private_key_jwt ＋ code_verifier）

**検証（合否を判定する）**

- AuthorizationCodeFAPI2_PAR : Request Object に code_challenge_method = S256 が入る
- AuthorizationCodeFAPI2_PAR : Request Object に code_challenge が入る
- AuthorizationCodeFAPI2_PAR : 自己テストが code_verifier を用意する（43 文字以上）
- AuthorizationCodeFAPI2_PAR : 結果の画面が返る（エラー画面にならない）
- AuthorizationCodeFAPI2_PAR : access_token が出る（code_verifier を送って引き換えられた）
- AuthorizationCodeFAPI2_PAR : id_token が出る
- AuthorizationCodeFAPI2_PAR : 画面のクライアント認証の欄が、private_key_jwt と code_verifier を示す

## RT-345.2 FAPI2 の自己テストの結果の画面で、照会・更新・取り消しのボタンが、登録の方法（private_key_jwt）で送って通る

| | |
|---|---|
| 観点 | **サーバは、登録が明示した方法でしか通さない**（`token_endpoint_auth_method`）。**以前の結果の画面のボタンは、クライアントによらず秘密を Basic で送っていた**ので、**private_key_jwt を明示した fapi2 の登録では断られていた。** fapi2 は refresh_token を、非対称の証明でだけ使える。 |
| 根拠 | RFC 7523 §2.2 / RFC 6749 §6 / RFC 7009 §2.1 / RFC 7662 §2.1 / #345 |
| テスト | `RT34502_FAPI2の結果の画面のボタンがprivate_key_jwtで通る` |

**手順**

1. 自己テストを通し、結果の画面まで進む
1. 「IntrospectAccess」を押す
1. 「Refresh」を押す
1. 「RevokeAccess」を押す
1. 「IntrospectAccess」を押す

**検証（合否を判定する）**

- 照会（access_token）: **有効**（private_key_jwt で認証できた）
- 更新 : **新しい access_token が画面に出る**（private_key_jwt で認証できた）
- **取り消した access_token は、照会で無効**（取り消しも通った）

## RT-345.3 自己テストの MTLS のボタンが、tls_client_auth を明示した fapi2 の登録を選び、PAR とトークン要求をクライアント証明書で認証して、結果の画面まで進む

| | |
|---|---|
| 観点 | **FAPI 2.0 が認めるクライアント認証は MTLS か private_key_jwt。** **自己テストは private_key_jwt しか試せなかった**（MTLS で引き換える口が Open棟梁 に無かった。OpenTouryo#676）。**MTLS は明示した登録でしか通らない**ので、ボタンはその登録だけを選ぶ。 |
| 根拠 | RFC 8705 §2 / RFC 9126 §2 / FAPI 2.0 Security Profile §5.3.2.1 / #345 |
| テスト | `RT34503_自己テストのMTLSのボタンが結果の画面まで進む` |

**手順**

1. 「AuthorizationCodeFAPI2_PAR_MTLS」を押す（tls_client_auth で /par に預ける）
1. 認可して、戻りの画面を開く（トークン要求は tls_client_auth ＋ code_verifier）

**検証（合否を判定する）**

- HTTP 200（預けた結果の画面）
- 選んだ登録が FAPI2_MTLS_Client である
- PAR のクライアント認証が tls_client_auth である
- request_uri で認可へ進むリンクが出る（PAR が証明書で認証できた）
- 結果の画面が返る（エラー画面にならない）
- access_token が出る（証明書で認証して引き換えられた）
- 画面のクライアント認証の欄が、tls_client_auth と code_verifier を示す

## RT-346.1 プロファイルを強制する 4 つのメタデータを、動的登録で立てられ、`GET` で読み戻せる。真偽値でなければ `400`。`PUT` で省いても下がらない

| | |
|---|---|
| 観点 | **4 つは、それぞれの RFC がクライアントのメタデータとして定める真偽値**である。**保存の経路（DB の列。方言で真偽値の形が違う）を通って、立てた値が残ること**を測る。**`"true"` の文字列を黙って false にすると、締めたつもりで締まっていない登録ができる**ので断る。**締める向きの項目なので、`PUT` では下げられない**（下げるのは管理画面から。#346 の決定） |
| 根拠 | RFC 9126 §6 / RFC 9101 §10.5 / RFC 9449 §5.2 / RFC 8705 §3.4 / RFC 7591 §3.2.2 / #346 |
| テスト | `RT34601_強制のメタデータを立てて読み戻せる` |

**手順**

1. 4 つを true にして登録する
1. GET で読み戻す（保存した行から作り直した応答）
1. 4 つを省いた PUT（全置換）をして、もう一度読む
1. 何も立てずに登録する
1. 真偽値でない値（文字列の "true"）で登録する

**検証（合否を判定する）**

- HTTP の状態は 201
- 登録の応答の require_pushed_authorization_requests は true
- 登録の応答の require_signed_request_object は true
- 登録の応答の dpop_bound_access_tokens は true
- 登録の応答の tls_client_certificate_bound_access_tokens は true
- HTTP の状態は 200
- GET の require_pushed_authorization_requests は true
- GET の require_signed_request_object は true
- GET の dpop_bound_access_tokens は true
- GET の tls_client_certificate_bound_access_tokens は true
- HTTP の状態は 200
- PUT の後の require_pushed_authorization_requests は true のまま
- PUT の後の require_signed_request_object は true のまま
- PUT の後の dpop_bound_access_tokens は true のまま
- PUT の後の tls_client_certificate_bound_access_tokens は true のまま
- HTTP の状態は 201
- 登録の応答に require_pushed_authorization_requests は無い（省略は false）
- 登録の応答に require_signed_request_object は無い（省略は false）
- 登録の応答に dpop_bound_access_tokens は無い（省略は false）
- 登録の応答に tls_client_certificate_bound_access_tokens は無い（省略は false）
- require_pushed_authorization_requests が文字列なら 400 ＋ invalid_client_metadata
- require_signed_request_object が文字列なら 400 ＋ invalid_client_metadata
- dpop_bound_access_tokens が文字列なら 400 ＋ invalid_client_metadata
- tls_client_certificate_bound_access_tokens が文字列なら 400 ＋ invalid_client_metadata

**補足**

- **判定（使わない要求を断ること）は、段階 2 で足す。** ここでは保存と読み戻しだけを測る。**`-UserStoreType` を切り替えて回すと、3 方言の列（Oracle は -1 / 0）を通る。**

## RT-346.2 `require_pushed_authorization_requests` の登録は、PAR で預けた `request_uri` の無い認可要求を `invalid_request` で断る

| | |
|---|---|
| 観点 | **FAPI 2.0 は、PAR 以外の認可要求を断ることを求める。****`/ros`（独自の口）で預けた `request_uri` も、PAR ではないので断る**（経路は、預けた中身にサーバが付けた印で見分ける）。**`redirect_uri` を確かめた後に断るので、エラーは RP へ返る。** |
| 根拠 | RFC 9126 §4・§6 / FAPI 2.0 Security Profile 5.3.2.2 の 3 / #346 |
| テスト | `RT34602_PARを必須にした登録はPARで預けた要求だけが通る` |

**手順**

1. クエリで認可要求を送る
1. /ros で署名付きの Request Object を預け、その request_uri で送る
1. PAR に預け、その request_uri で送る

**検証（合否を判定する）**

- invalid_request で断られる（RP へ返る）
- code は返らない
- /ros の request_uri も invalid_request で断られる（PAR ではない）
- PAR は HTTP 201
- 認可コードが返る
- state がそのまま返る

## RT-346.3 `require_signed_request_object` の登録は、署名付きの Request Object で送られていない認可要求を断る

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced は、署名付きの Request Object を求める。****この実装は `request` パラメタを受けない**ので、**署名付きの Request Object は `/ros` か PAR の `request` で預ける。****フォームのパラメタだけの PAR は、PAR の口で `invalid_request`（400）で断る**（RFC 9126 §2.3）。 |
| 根拠 | RFC 9101 §10.5 / RFC 9126 §2.3 / FAPI 1.0 Advanced 5.2.2 の 1 / #346 |
| テスト | `RT34603_署名付きのRequestObjectを必須にした登録はそれだけが通る` |

**手順**

1. クエリで認可要求を送る
1. フォームのパラメタだけで PAR に預ける
1. PAR の request に署名付きの Request Object を入れて預け、その request_uri で送る
1. /ros に署名付きの Request Object を預け、その request_uri で送る

**検証（合否を判定する）**

- invalid_request で断られる（RP へ返る）
- HTTP 400 ＋ invalid_request
- request_uri を返さない
- PAR は HTTP 201
- 認可コードが返る
- 認可コードが返る

## RT-346.4 `dpop_bound_access_tokens` の登録は、DPoP の証明の無いトークン要求を `invalid_request` で断る

| | |
|---|---|
| 観点 | **RFC 9449 §5.2 は、証明の無いトークン要求を断ることを求める（MUST）が、エラー コードを決めていない。****`invalid_dpop_proof` は「証明が在って通らない」ときのコード**なので使わず、`invalid_request` にした。**code を消費する前に断る**ので、**断られた code は、証明を添えればまだ使える。** |
| 根拠 | RFC 9449 §5.2 / FAPI 2.0 Security Profile 5.3.2.1 の 4・5 / #346 |
| テスト | `RT34604_DPoPを必須にした登録は証明の無いトークン要求を断る` |

**手順**

1. client_credentials を、証明なしで要求する
1. 同じ要求に、証明を添える
1. 認可コードを取り、証明なしで交換する
1. 同じ code を、証明を添えて交換する

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_request
- HTTP 200
- token_type は DPoP
- HTTP 400 ＋ invalid_request
- HTTP 200（断られた code は消費されていない）
- access_token に cnf.jkt が入る

## RT-346.5 `tls_client_certificate_bound_access_tokens` の登録は、クライアント証明書の無いトークン要求を `invalid_request` で断り、在れば、秘密で認証していても、その証明書でトークンを縛る

| | |
|---|---|
| 観点 | **RFC 8705 §3.4 は「エラーにするか、縛らないトークンを出すかはサーバが決める」としている。この実装は断る。****縛るのは、認証の方法によらない**（RFC 8705 §3）。**以前は、証明書で認証した登録（`tls_client_auth`）のときだけ縛っていた**（秘密で認証すると、証明書を捨てていた）。 |
| 根拠 | RFC 8705 §3・§3.1・§3.4 / FAPI 2.0 Security Profile 5.3.2.1 の 4・5 / #346 |
| テスト | `RT34605_証明書を必須にした登録は証明書の無いトークン要求を断る` |

**手順**

1. client_credentials を、証明書なしで要求する
1. 同じ要求に、クライアント証明書を添える

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_request
- HTTP 200
- access_token の cnf の x5t#S256 は、提示した証明書の SHA-256（BASE64URL）

## RT-346.6 Discovery の `require_pushed_authorization_requests`・`require_signed_request_object` は、サーバ全体の設定の値（既定は false）

| | |
|---|---|
| 観点 | **どちらも AS のメタデータとして標準に在る**（RFC 9126 §5・RFC 9101 §10.5）。**以前は `require_pushed_authorization_requests` を false に固定し、`require_signed_request_object` は出していなかった。****登録ごとの必須は、ここには出ない**（Discovery にクライアント別の項目は無い）。 |
| 根拠 | RFC 9126 §5 / RFC 9101 §10.5 / RFC 8414 §2 / #346 |
| テスト | `RT34606_サーバ全体の設定をDiscoveryに出す` |

**検証（合否を判定する）**

- require_pushed_authorization_requests は false（真偽値。既定の配備）
- require_signed_request_object は false（真偽値。既定の配備）

**補足**

- **true にした配備は、E2E では測っていない**（既定の通しの他のテストが落ちる）。**値は `Config.RequirePushedAuthorizationRequests`・`Config.RequireSignedRequestObject` をそのまま出している。**

## RT-346.7 `tls_client_auth` で認証した client_credentials のトークンは、その証明書に縛られる（`cnf.x5t#S256`）

| | |
|---|---|
| 観点 | **以前は、client_credentials・ROPC・JWT Bearer のトークンを証明書に縛っていなかった**（トークンを作る `CreateFromClaims` が、証明書を受けていなかった）。**認可コード・refresh_token は縛っていた**ので、グラントによって振る舞いが違った。**#346 で、必須にした登録の縛りを足すときに見つけて、揃えた。** |
| 根拠 | RFC 8705 §3・§3.1 / #346 |
| テスト | `RT34607_tls_client_authのclient_credentialsは証明書に縛られる` |

**手順**

1. 証明書で認証して、client_credentials でトークンを取る

**検証（合否を判定する）**

- HTTP 200
- access_token の cnf の x5t#S256 は、認証した証明書の SHA-256（BASE64URL）

**補足**

- **ROPC も同じ関数で作る**ので、同じ直し方で縛られる（E2E は client_credentials だけで測る）。**JWT Bearer はクライアント認証を通らない**ので、`tls_client_auth` の登録でも縛らない（証明書を必須にした登録だけ）。

## RT-346.8 `tls_client_certificate_bound_access_tokens` の device の登録は、device_code の要求でも、証明書が無ければ断り、在ればトークンを縛る

| | |
|---|---|
| 観点 | **device_code のグラントだけ、トークンを作るときに証明書を渡していなかった**（`ProtectFromPayload` に null）。**証明書を求めるのに、縛らない**ことになっていた（#346 のレビューで見つかった）。**断られた device_code は、まだ使える**（消費する前に断る）。 |
| 根拠 | RFC 8705 §3・§3.1・§3.4 / RFC 8628 §3.4 / #346 |
| テスト | `RT34608_証明書を必須にしたdeviceの登録はdevice_codeでも縛る` |

**手順**

1. 機器 : device_code と user_code を得て、ユーザが許可する
1. 機器 : 証明書なしでトークンを要求する
1. 機器 : 同じ device_code で、証明書を添えて要求する

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_request
- HTTP 200（断られた device_code は消費されていない）
- access_token の cnf の x5t#S256 は、提示した証明書の SHA-256（BASE64URL）

## RT-346.9 送信者の拘束を必須にした登録は、`token` を含む response_type（Implicit・Hybrid）を `unauthorized_client` で断られる

| | |
|---|---|
| 観点 | **認可エンドポイントで出す access_token には、DPoP の証明もクライアント証明書も届かないので、縛れない。****縛ったトークンだけを出す**には、この経路を断るしかない。**以前はトークン エンドポイントだけで判定していた**ので、ここから縛らないトークンが出た（別モデルのレビューの指摘）。 |
| 根拠 | FAPI 2.0 Security Profile 5.3.2.1 の 4・5 / RFC 6749 §4.2.2.1 / #346 |
| テスト | `RT34609_拘束を必須にした登録はImplicitとHybridのtokenを断る` |

**手順**

1. client_name=TestClient_39 で response_type=token を送る
1. client_name=TestClient_39 で response_type=code token を送る
1. client_name=TestClient_40 で response_type=token を送る
1. client_name=TestClient_40 で response_type=code token を送る
1. 対照 : 拘束を必須にしていない登録（TestClient）で、response_type=token を送る

**検証（合否を判定する）**

- TestClient_39 / token は unauthorized_client（RP へ返る）
- TestClient_39 / token で access_token は返らない
- TestClient_39 / token の error_description は、送信者の拘束による断り
- TestClient_39 / code token は unauthorized_client（RP へ返る）
- TestClient_39 / code token で access_token は返らない
- TestClient_39 / code token の error_description は、送信者の拘束による断り
- TestClient_40 / token は unauthorized_client（RP へ返る）
- TestClient_40 / token で access_token は返らない
- TestClient_40 / token の error_description は、送信者の拘束による断り
- TestClient_40 / code token は unauthorized_client（RP へ返る）
- TestClient_40 / code token で access_token は返らない
- TestClient_40 / code token の error_description は、送信者の拘束による断り
- TestClient / token は access_token が返る（対照）

**補足**

- **`code` だけの要求は通る**（トークン エンドポイントで縛る。`RT-346.4`・`.5`）。**`id_token` だけの要求（access_token を出さない）は、ここでは断らない。**

## RT-346.10 `dpop_bound_access_tokens` の登録は、refresh_token の要求でも、DPoP の証明が無ければ `invalid_request` で断る

| | |
|---|---|
| 観点 | **RFC 9449 §5.2 の「トークン要求」は、refresh_token の要求を含む。****断られた refresh_token は、証明を添えればまだ使える**（消費する前に断る。ローテーションで一族ごと失効させない）。 |
| 根拠 | RFC 9449 §5.2 / §5 / #346 |
| テスト | `RT34610_DPoPを必須にした登録はrefresh_tokenでも証明を求める` |

**手順**

1. 証明を添えて、認可コードを refresh_token 付きのトークンに引き換える
1. 証明なしで、refresh_token を使う
1. 同じ refresh_token を、証明を添えて使う

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_request
- HTTP 200（断られた refresh_token は消費されていない）
- token_type は DPoP

## RT-346.11 JWT Bearer（RFC 7523）のトークンは、`tls_client_auth` だけの登録では縛られず、`tls_client_certificate_bound_access_tokens` の登録では証明書が無ければ断られ、在れば縛られる

| | |
|---|---|
| 観点 | **JWT Bearer はクライアント認証を通らない**（assertion が資格）。**提示された証明書の Subject は確かめていない**ので、`tls_client_auth` の登録でも、ここでは縛らない。**縛るのは、証明書を必須にした登録だけ**（縛る相手は提示した本人）。 |
| 根拠 | RFC 7523 §2.1 / RFC 8705 §3・§3.4 / #346 |
| テスト | `RT34611_JWT_Bearerは証明書を必須にした登録だけ縛る` |

**手順**

1. tls_client_auth だけの登録で、証明書を添えて JWT Bearer を使う
1. 必須にした登録で、証明書なしで JWT Bearer を使う
1. 必須にした登録で、証明書を添えて JWT Bearer を使う

**検証（合否を判定する）**

- HTTP 200
- cnf の x5t#S256 は付かない
- HTTP 400 ＋ invalid_request
- HTTP 200
- access_token の cnf の x5t#S256 は、提示した証明書の SHA-256（BASE64URL）

## RT-346.12 `tls_client_auth` の device 登録（必須にはしていない）は、device_code のトークンも、認証した証明書に縛られる

| | |
|---|---|
| 観点 | **以前は、device_code のグラントだけ、トークンを作るときに証明書を渡していなかった**（`tls_client_auth` で認証しても bearer）。**認可コード・client_credentials と揃えた**（別モデルのレビューの指摘で、振る舞いの変化を測る）。 |
| 根拠 | RFC 8705 §3・§3.1 / RFC 8628 §3.4 / #346 |
| テスト | `RT34612_tls_client_authのdevice登録はdevice_codeでも縛られる` |

**手順**

1. 機器 : 証明書で認証して device_code と user_code を得て、ユーザが許可する
1. 機器 : 証明書で認証して、トークンを要求する

**検証（合否を判定する）**

- HTTP 200
- access_token の cnf の x5t#S256 は、認証した証明書の SHA-256（BASE64URL）

## RT-352.1 fapi2 の id_token（Nested JWT）の中の JWS は、jwks_uri の鍵（kid）で検証できる

| | |
|---|---|
| 観点 | **中の JWS の `kid` は、署名した IdP の鍵の `kid` であること**（JWK Set に鍵が複数あるなら `kid` は必須。RP は `kid` で `jwks_uri` から鍵を引く）。以前は、暗号化に使うクライアントの鍵（`jwk_rsa_publickey`）の `kid` が入っていた。**認可コードの引き換えと、refresh_token の更新の両方**で確かめる（どちらも同じ組み立てを通る）。 |
| 根拠 | OIDC Core 1.0 §10.1 / RFC 7515 §4.1.4 / #352 |
| テスト | `RT35201_fapi2のid_tokenの中のJWSはjwks_uriの鍵で検証できる` |

**手順**

1. FAPI2 の自己テストで code を得て、client_assertion で交換する
1. client_assertion で refresh_token を更新し、返った id_token も同じく確かめる

**検証（合否を判定する）**

- 引き換え：id_token を、クライアントの秘密鍵で復号できる
- 引き換え：中の JWS の alg
- 引き換え：中の JWS の kid は、jwks_uri の ES256（P-256）の鍵の kid
- 引き換え：中の JWS の kid が jwks_uri の鍵を指し、その鍵で署名を検証できる
- 更新：id_token を、クライアントの秘密鍵で復号できる
- 更新：中の JWS の alg
- 更新：中の JWS の kid は、jwks_uri の ES256（P-256）の鍵の kid
- 更新：中の JWS の kid が jwks_uri の鍵を指し、その鍵で署名を検証できる

**補足**

- **外側の JWE のヘッダには `kid` を入れていない**（RFC 7516 §4.1.6 で任意。#352 では扱わない）。

## RT-353.1 トークン応答の expires_in は、JSON の数値で返る

| | |
|---|---|
| 観点 | **トークン応答の数値は JSON の数値で返す**（`"3600"` のような文字列にしない）。応答は 1 か所（`CreateAccessTokenResponse`）で作るので、**認可コード・refresh_token・client_credentials** の 3 つのグラントで確かめる。 |
| 根拠 | RFC 6749 §5.1 / #353 |
| テスト | `RT35301_トークン応答のexpires_inは数値` |

**手順**

1. 認可コードを引き換える
1. refresh_token で更新する
1. client_credentials でトークンを取る

**検証（合否を判定する）**

- 認可コード：expires_in は JSON の数値
- 認可コード：expires_in は正の整数
- refresh_token：expires_in は JSON の数値
- refresh_token：expires_in は正の整数
- client_credentials：expires_in は JSON の数値
- client_credentials：expires_in は正の整数

## RT-353.2 PAR の応答の expires_in は、JSON の数値で返る

| | |
|---|---|
| 観点 | **PAR の応答の `expires_in` は JSON の数値**（`request_uri` の有効期間の秒数）。 |
| 根拠 | RFC 9126 §2.2 / #353 |
| テスト | `RT35302_PARの応答のexpires_inは数値` |

**手順**

1. /par に認可要求を預ける

**検証（合否を判定する）**

- PAR：expires_in は JSON の数値
- PAR：expires_in は正の整数

## RT-354.1 値の無い phone_number は、userinfo にも access_token にも出ない（空文字列で返さない）

| | |
|---|---|
| 観点 | **値の無いクレームは、名前ごと省く**（空文字列・null で返さない）。**`phone_number_verified` も、`phone_number` が無ければ出さない**（確かめた対象が無いため）。対照として、値の在る `email` と `email_verified` は返ることを見る。**JWT の access_token のクレームも、userinfo と同じ部品で作る。** |
| 根拠 | OIDC Core 1.0 §5.3.2 / #354 |
| テスト | `RT35401_値の無いphone_numberはuserinfoにもaccess_tokenにも出ない` |

**手順**

1. scope="openid email phone" で認可コードを引き換え、/userinfo を叩く
1. grant_type=password で取った access_token（JWT）のペイロードを見る

**検証（合否を判定する）**

- userinfo：phone_number は、項目なしか値の在る文字列（空文字列・null にしない）
- userinfo：phone_number_verified は、phone_number が在るときだけ在る
- userinfo：（対照）値の在る email は返る
- userinfo：（対照）email_verified は真偽値で返る
- access_token：phone_number は、項目なしか値の在る文字列（空文字列・null にしない）
- access_token：phone_number_verified は、phone_number が在るときだけ在る
- access_token：（対照）値の在る email は返る
- access_token：（対照）email_verified は真偽値で返る

**観測（判定しない）**

- userinfo の phone_number（種データの利用者は電話番号を持たない）
  - 電話番号を持つ利用者なら、値の在る文字列で返る（E2E では登録できないので測っていない）。

## RT-355.1 fapi2 の id_token（Nested JWT）の中の JWS は、登録の id_token_signed_response_alg（PS256）で署名される

| | |
|---|---|
| 観点 | **暗号化しても、中の JWS は、登録の alg で署名する**（signed then encrypted）。**access_token と同じ alg になる。** 以前は登録にかかわらず ES256 だった。**`kid` は署名した鍵（`jwks_uri` の RSA の鍵）のもの**で、その鍵で検証できること。**認可コードの引き換えと、refresh_token の更新の両方**で確かめる。 |
| 根拠 | OIDC Registration 1.0 §2（id_token_signed_response_alg）/ OIDC Core 1.0 §10.2 / #355 |
| テスト | `RT35501_fapi2のid_tokenの中のJWSは登録のalgで署名される` |

**手順**

1. PKCE（S256）で認可コードを取り、client_assertion で交換する
1. client_assertion で refresh_token を更新し、返った id_token も同じく確かめる

**検証（合否を判定する）**

- access_token のヘッダの alg は、登録の値
- 引き換え：id_token を、クライアントの秘密鍵で復号できる
- 引き換え：中の JWS の alg
- 引き換え：中の JWS の kid は、jwks_uri の RSA の鍵の kid
- 引き換え：中の JWS の kid が jwks_uri の鍵を指し、その鍵で署名を検証できる
- 更新：id_token を、クライアントの秘密鍵で復号できる
- 更新：中の JWS の alg
- 更新：中の JWS の kid は、jwks_uri の RSA の鍵の kid
- 更新：中の JWS の kid が jwks_uri の鍵を指し、その鍵で署名を検証できる

**補足**

- **登録が無い fapi2 のクライアントでは、中の JWS は ES256 のまま**（`RT-352.1`）。**暗号化しない側の既定（RS256）には倒さない**（FAPI 2.0 Security Profile §5.4.1 は RS256 を認めない）。

## RT-358.1 **上流の鍵（issuer ＋ jwks_uri か証明書）を決められない OIDC の上流で ID 連携すると、上流が認可コードを返しても、下流にはサインインさせない**

| | |
|---|---|
| 観点 | **上流の鍵が決まらなければ、id_token を検証できないので断る。****以前は、この配備の設定の鍵で検証する版に進んでいた**（1:1 のテスト構成の名残。上流と下流が同じ鍵を持つ構成でだけ通った）。**直す前も、上流の鍵が違うので落ちていた**（理由の違いはサイトのログにしか出ない）。**「通す」側に戻らないことを測る。** |
| 根拠 | OIDC Core 1.0 §3.1.3.7 / #358 |
| テスト | `RT35801_上流の鍵が決まらないID連携はサインインさせない` |

**手順**

1. 管理画面で、issuer・jwks_uri・discovery・証明書の無い OIDC の上流の行を足す
1. 上流でサインインしておき、下流でその上流を選んで ID 連携する
1. 下流は、上流の鍵が決まらないので id_token を受けず、サインインさせない

**検証（合否を判定する）**

- 上流は認可コードを返す（上流の行の口とクライアントは正しい）
- 下流にサインインしていない

## RT-359.1 未サインインで POST の認可要求を送ると、GET の認可要求へ送り返され、サインインの後も元の要求のパラメタで続く

| | |
|---|---|
| 観点 | **以前は、POST の口が同意画面の送信の口で、サインインの戻り先（ReturnUrl）にパラメタが残らず、サインインの後に `client_id not set` のエラー画面になった。** |
| 根拠 | OIDC Core 1.0 §3.1.2.1（認可エンドポイントは GET と POST を受ける）/ #359 |
| テスト | `RT35901_未サインインのPOSTの認可要求はサインインの後も続く` |

**手順**

1. POST /authorize（フォームの本文に client_id・redirect_uri・state など）
1. 送り返された GET の認可要求を開く（未サインインなので、サインイン画面へ）
1. サインインして、元の要求（送り返された GET）で続ける

**検証（合否を判定する）**

- **303 で送り返す**（次の要求を GET にする）
- **送り返す先は、GET の認可要求（同じパラメタ）**
- **サインイン画面の戻り先（ReturnUrl）に、元の要求のパラメタが残る**
- **認可コードが返る**
- state がそのまま返る

## RT-359.2 サインイン済みで POST の認可要求を送ると、GET と同じく認可コードまで進む

| | |
|---|---|
| 観点 | **以前は、POST の口が同意画面の送信の口で、偽造防止のトークンの無い要求として断られていた。** |
| 根拠 | OIDC Core 1.0 §3.1.2.1（認可エンドポイントは GET と POST を受ける）/ #359 |
| テスト | `RT35902_サインイン済みのPOSTの認可要求は認可コードまで進む` |

**手順**

1. POST /authorize（フォームの本文にパラメタ）
1. 送り返された GET の認可要求で続ける（同意画面が出たら許可する）

**検証（合否を判定する）**

- **303 で送り返す**
- **認可コードが返る**
- state がそのまま返る

## RT-359.3 クエリとフォームの両方に同じパラメタ（state）がある POST の認可要求は、送り返さず、RP へも返さず、エラー画面になる

| | |
|---|---|
| 観点 | **どちらの値を使うかを決められない。** `redirect_uri` を確かめる前なので、RP へは返さない（オープン リダイレクトにしない）。 |
| 根拠 | RFC 6749 §3.1（要求のパラメタを 2 回含めてはならない）/ #359 |
| テスト | `RT35903_同じパラメタが2回来たPOSTの認可要求はエラー画面` |

**手順**

1. POST /authorize?state=…（フォームの本文にも state）

**検証（合否を判定する）**

- **送り返さない・RP へ返さない**（Location が無い）
- **エラー画面になる**

## RT-359.4 同意画面で「別のアカウント」を押すと、サインアウトして、認可の口（同じ要求）へ戻る

| | |
|---|---|
| 観点 | **同意画面の送信の口を `<認可の口>/consent` に移したので、「同じ URL へ戻す」では、GET の無いその口へ戻って行き止まりになる。**戻る先は認可の口でなければならない。 |
| 根拠 | #359（同意画面の送信の口を移した後の戻り先） |
| テスト | `RT35904_同意画面の別のアカウントは認可の口へ戻す` |

**手順**

1. 同意画面を出す
1. 「別のアカウント」（submit.Login）を押す

**検証（合否を判定する）**

- **同意画面の送信先は、同意画面の送信の口**（`<認可の口>/consent`）
- **戻る先は、認可の口（同じ要求）**（`/consent` ではない）

## RT-359.5 同意画面の送信の口（`<認可の口>/consent`）に、偽造防止のトークンを付けずに「許可」を送っても、認可コードは返らない

| | |
|---|---|
| 観点 | **同意の送信を別の口に移した後も、偽造防止のトークンを確かめている。** POST の認可要求の口（トークンを確かめない）と取り違えて、同意を偽造できる口にしていない。 |
| 根拠 | #359（同意の送信の口を移した後の CSRF の対策） |
| テスト | `RT35905_偽造防止のトークンの無い同意の送信は受けない` |

**手順**

1. 同意画面を出す
1. 偽造防止のトークンを付けずに「許可」（submit.Grant）を送る

**検証（合否を判定する）**

- **認可コードが返らない**
- **RP の折り返し先へ送らない**

## RT-359.6 本文が text/plain の POST の認可要求は、送り返さず、RP へも返さず、エラー画面になる

| | |
|---|---|
| 観点 | **POST の認可要求は Form Serialization でなければならない。** `redirect_uri` を確かめる前なので、RP へは返さない。 |
| 根拠 | OIDC Core 1.0 §3.1.2.1（POST は Form Serialization）/ OIDC Core 1.0 §13.2 / #359 |
| テスト | `RT35906_フォームの形でないPOSTの認可要求はエラー画面` |

**手順**

1. POST /authorize（本文は text/plain。中身はフォームと同じ文字列）

**検証（合否を判定する）**

- **送り返さない・RP へ返さない**（Location が無い）
- **エラー画面になる**

## RT-359.7 クエリの中だけで同じパラメタ（prompt）が 2 回ある POST の認可要求は、送り返さず、RP へも返さず、エラー画面になる

| | |
|---|---|
| 観点 | **2 つの値を「,」でつないだ 1 つの値として送り返さない。** `redirect_uri` を確かめる前なので、RP へは返さない。 |
| 根拠 | RFC 6749 §3.1（要求のパラメタを 2 回含めてはならない）/ #359 |
| テスト | `RT35907_クエリの中で同じパラメタが2回来たPOSTの認可要求はエラー画面` |

**手順**

1. POST /authorize?prompt=login&prompt=none（フォームの本文にほかのパラメタ）

**検証（合否を判定する）**

- **送り返さない・RP へ返さない**（Location が無い）
- **エラー画面になる**

## RT-359.8 送り返すクエリが 8192 文字を超える POST の認可要求は、送り返さず、RP へも返さず、エラー画面になる（500 にならない）

| | |
|---|---|
| 観点 | **送り返した先の GET で URL の上限に当たる要求を、そのまま送り返さない。** net48 は、長すぎる値の符号化で例外になりうる（500 にしない）。長い要求を POST のまま処理するのは #372。 |
| 根拠 | #359（POST の認可要求を 303 で GET に詰め替える形の制約）/ #372 |
| テスト | `RT35908_長すぎるPOSTの認可要求はエラー画面` |

**手順**

1. POST /authorize（フォームの本文の login_hint に 9000 文字）

**検証（合否を判定する）**

- **送り返さない・RP へ返さない**（Location が無い）
- **エラー画面になる**（500 ではない）

## RT-359.9 クエリが 3000 文字ほどになる POST の認可要求は、エラー画面になるか、送り返した先の GET が受け付けられる（送り返した先で 4xx・5xx にならない）

| | |
|---|---|
| 観点 | **上限は、転送の先の GET で受けられる長さに合わせている**（net48 は `maxQueryStringLength`。既定 2048。net10.0 は Kestrel の要求行の上限。既定 8 KB）。**どちらの版でも、行き止まりの 303 を返さない。** |
| 根拠 | #359（POST の認可要求を 303 で GET に詰め替える形の制約）/ #372 |
| テスト | `RT35909_転送の先のGETで断られるURLへは送り返さない` |

**手順**

1. POST /authorize（フォームの本文の login_hint に 3000 文字）
1. 送り返された GET の認可要求を開く

**検証（合否を判定する）**

- **送り返した先の GET が受け付けられる**（4xx・5xx ではない）

## RT-359.10 同意画面の送信の口（`<認可の口>/consent?…`）を GET で開くと、認可の口（同じクエリ）へ戻る

| | |
|---|---|
| 観点 | **同意画面を開いたままサインインが切れて送信すると、サインインの戻り先がこの口になる。** この口の送信は POST だけなので、サインインの後の GET が行き止まり（404・405）にならないよう、認可の口へ戻す。 |
| 根拠 | #359（同意画面の送信の口を移した後の、サインインの戻り先） |
| テスト | `RT35910_同意画面の送信の口をGETで開くと認可の口へ戻す` |

**手順**

1. 同意画面を出し、その送信先（`/authorize/consent?…`）を GET で開く

**検証（合否を判定する）**

- **認可の口（同じ要求）へ戻る**（`/consent` ではない）

## RT-359.11 フォームの本文の中だけで同じパラメタ（redirect_uri）が 2 回ある POST の認可要求は、送り返さず、RP へも返さず、エラー画面になる

| | |
|---|---|
| 観点 | **どちらの値を使うかを決められない。** `redirect_uri` を確かめる前なので、RP へは返さない（オープン リダイレクトにしない）。 |
| 根拠 | RFC 6749 §3.1（要求のパラメタを 2 回含めてはならない）/ #359 |
| テスト | `RT35911_フォームの中で同じパラメタが2回来たPOSTの認可要求はエラー画面` |

**手順**

1. POST /authorize（フォームの本文に redirect_uri を 2 回）

**検証（合否を判定する）**

- **送り返さない・RP へ返さない**（Location が無い）
- **エラー画面になる**

## RT-360.1 response_type=id_token の id_token に、at_hash を付けない（access token を返さないため）

| | |
|---|---|
| 観点 | **at_hash は、id_token と一緒に返した access token との結び付けである。** **access token を返さない応答に at_hash を付けても、RP は確かめられない**（以前は付けていた）。 |
| 根拠 | OIDC Core 1.0 §3.2.2.10（at_hash は access token を出さないときは使わない）/ #360 |
| テスト | `RT36001_id_tokenの応答のid_tokenにat_hashを付けない` |

**手順**

1. GET /authorize に response_type=id_token と nonce を付けて送る

**検証（合否を判定する）**

- access_token は返さない
- id_token の署名を JWKS で検証できる
- nonce が送った値と一致する
- **at_hash を付けない**

## RT-360.2 response_type=id_token で scope=openid email phone を要求すると、email と email_verified が id_token に入る（値の無い phone_number は入らない）

| | |
|---|---|
| 観点 | **access token を返さないので、RP は UserInfo を引けない。** scope のクレームは id_token で返す（以前は入れていなかった）。**値の無いクレームは名前ごと省く**（UserInfo と同じ。種データの利用者は電話番号を持たない）。 |
| 根拠 | OIDC Core 1.0 §5.4（response_type=id_token ではクレームを ID Token で返す）/ OIDC Core 1.0 §5.3.2 / #360 |
| テスト | `RT36002_id_tokenの応答のid_tokenにscopeのクレームを入れる` |

**手順**

1. GET /authorize に response_type=id_token、scope=openid email phone を付けて送る

**検証（合否を判定する）**

- **email が文字列で入る**
- **email_verified が真偽値で入る**
- 値の無い phone_number・phone_number_verified は入らない
- access token の項目（scopes・jti など）は入らない

## RT-360.3 response_type=code id_token の id_token に、at_hash を付けない（c_hash は付けて、code と一致する。scope のクレームは入れない）

| | |
|---|---|
| 観点 | **この形は access token を認可エンドポイントから返さない。** 仕様では、この形の at_hash は任意（OPTIONAL）である。**ただし、付けていた値は返さない access token のもの**で、トークン エンドポイントの access token とも別の値なので、**RP はどの access token とも突き合わせられない**（以前は付けていた。適合性テストの `oidcc-server [code id_token]` が落ちた）。**付けないことにした。** scope のクレームは UserInfo で受け取れるので、id_token には入れない（従来どおり）。 |
| 根拠 | OIDC Core 1.0 §3.3.2.11（at_hash は access token を返すとき REQUIRED、ほかは OPTIONAL。c_hash は REQUIRED）/ #360（付けない） |
| テスト | `RT36003_code_id_tokenの応答のid_tokenにat_hashを付けない` |

**手順**

1. GET /authorize に response_type=code id_token、scope=openid email を付けて送る

**検証（合否を判定する）**

- **at_hash を付けない**
- c_hash が、code から計算した値と一致する
- scope のクレーム（email）は入れない

## RT-360.4 response_type=id_token token の id_token には at_hash を付け、返した access_token から計算した値と一致する（scope のクレームは入れない）

| | |
|---|---|
| 観点 | **at_hash を付けるのを「access token を返すとき」に絞った後も、返すときは付けている**ことを確かめる。**scope のクレームは、返した access token で UserInfo から受け取れるので、id_token には入れない**（従来どおり）。 |
| 根拠 | OIDC Core 1.0 §3.2.2.10（access token を返すとき at_hash は REQUIRED）/ #360 |
| テスト | `RT36004_id_token_tokenの応答のid_tokenのat_hashはaccess_tokenと一致する` |

**手順**

1. GET /authorize に response_type=id_token token、scope=openid email を付けて送る

**検証（合否を判定する）**

- **at_hash が、access_token から計算した値と一致する**
- scope のクレーム（email）は入れない

## RT-360.5 Implicit を開いた配備の Discovery は、response_types_supported に id_token を載せる

| | |
|---|---|
| 観点 | **受け付ける response_type は広告する。** 以前は `id_token` 単独を「受け付けるが広告しない」としていたので、Discovery を見る RP が `id_token` を選べなかった（Implicit を閉じた配備では、受け付けも広告もしない。RT-314.1・.4）。 |
| 根拠 | OIDC Discovery 1.0 §3（response_types_supported）/ OIDC Core 1.0 §15.2（動的な OP は id_token を MUST）/ #360 |
| テスト | `RT36005_Discoveryのresponse_types_supportedにid_tokenを載せる` |

**検証（合否を判定する）**

- **id_token を載せる**

## RT-360.6 response_type=id_token で scope=openid だけを要求すると、email・email_verified は id_token に入らない

| | |
|---|---|
| 観点 | **id_token に入れるのは、要求して許された scope のクレームだけ**である（RT-360.2 の対照）。**クレームを残す判定が、scope に関係なく利用者の値を出していないか**を確かめる。 |
| 根拠 | OIDC Core 1.0 §5.4（scope の値で要求したクレームを返す）/ #360 |
| テスト | `RT36006_id_tokenの応答でも要求していないscopeのクレームは入れない` |

**手順**

1. GET /authorize に response_type=id_token、scope=openid を付けて送る

**検証（合否を判定する）**

- **email・email_verified は入らない**

## RT-361.1 Hybrid フローの response_type=code token は、nonce が無くても通り、code と access_token が返る

| | |
|---|---|
| 観点 | **`code token` は認可エンドポイントから id_token を返さない**ので、nonce は任意である（守る対象の id_token が無い）。**以前は `code token` でも nonce を必須にしていた**ので、nonce を送らない RP が使えなかった（適合性テストの `oidcc-ensure-request-without-nonce-succeeds-for-code-flow [code token]` が落ちた）。 |
| 根拠 | OIDC Core 1.0 §3.3.2.1（nonce は code token では OPTIONAL）/ #361 |
| テスト | `RT361_01_Hybridのcode_tokenはnonce無しでも通る` |

**手順**

1. GET /authorize を nonce 無しで送る

**検証（合否を判定する）**

- **エラーにならない**
- code と access_token が返る

## RT-361.2 Hybrid フローの response_type=code id_token は、nonce が無ければ invalid_request で断る

| | |
|---|---|
| 観点 | **RT-361.1 の対照。** `code token` の nonce を任意にした後も、**認可エンドポイントから id_token を返す形では、これまでどおり必須**であることを確かめる。 |
| 根拠 | OIDC Core 1.0 §3.3.2.1（nonce は code id_token・code id_token token では REQUIRED）/ #361 |
| テスト | `RT361_02_Hybridのcode_id_tokenはnonce無しを断る` |

**手順**

1. GET /authorize を nonce 無しで送る

**検証（合否を判定する）**

- invalid_request で断る
- code も id_token も返さない

## RT-361.3 Hybrid フローの response_type=code id_token token は、nonce が無ければ invalid_request で断る

| | |
|---|---|
| 観点 | **RT-361.1 の対照。** `code token` の nonce を任意にした後も、**3 つを返す形（id_token を含む）では、これまでどおり必須**であることを確かめる。 |
| 根拠 | OIDC Core 1.0 §3.3.2.1（nonce は code id_token・code id_token token では REQUIRED）/ #361 |
| テスト | `RT361_03_Hybridのcode_id_token_tokenはnonce無しを断る` |

**手順**

1. GET /authorize を nonce 無しで送る

**検証（合否を判定する）**

- invalid_request で断る
- code も id_token も access_token も返さない

## RT-362.1 外部の https の request_uri を付けた認可要求は、クエリだけで続けずに、request_uri_not_supported のエラー画面になる（RP へ返さない）

| | |
|---|---|
| 観点 | **この OP は外部の request_uri を取りに行かない。** 取りに行かないなら、黙って続けずに断る（以前は、クエリだけで認可を続け、Request Object の state・nonce が落ちていた）。**`redirect_uri` を照合する前なので、RP へは返さない。** |
| 根拠 | OIDC Core 1.0 §3.1.2.6（request_uri_not_supported）/ #362 |
| テスト | `RT36201_外部のrequest_uriはrequest_uri_not_supportedで断る` |

**手順**

1. GET /authorize に、クエリのパラメタと外部の request_uri を付けて送る

**検証（合否を判定する）**

- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に request_uri_not_supported が出る**

## RT-362.2 この OP の形（urn:）だが存在しない request_uri を付けた認可要求は、クエリだけで続けずに、invalid_request_uri のエラー画面になる（RP へ返さない）

| | |
|---|---|
| 観点 | **存在しない・期限切れ・使用済みの request_uri は、預けた要求を引けない。** 黙って続けずに断る（以前は、クエリだけで認可を続けていた）。**`redirect_uri` を照合する前なので、RP へは返さない。** |
| 根拠 | OIDC Core 1.0 §3.1.2.6（invalid_request_uri）/ #362 |
| テスト | `RT36202_引けないurnのrequest_uriはinvalid_request_uriで断る` |

**手順**

1. /ros に Request Object を預け、払い出された request_uri の形（urn:）を得る
1. GET /authorize に、クエリのパラメタと、存在しない urn: の request_uri を付けて送る

**検証（合否を判定する）**

- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に invalid_request_uri が出る**

## RT-362.3 一度認可に使った request_uri を、クエリのパラメタと一緒にもう一度送ると、クエリだけで続けずに、invalid_request_uri のエラー画面になる

| | |
|---|---|
| 観点 | **預けた要求は、認可応答を作り終えた時点で消している**（#188）。**消した後の request_uri は「引けない urn:」として断る**（以前は、クエリだけで認可を続けていた）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.6（invalid_request_uri）/ RFC 9126 §2.2（request_uri は一回限り）/ #362 |
| テスト | `RT36203_使用済みのrequest_uriはinvalid_request_uriで断る` |

**手順**

1. /ros に Request Object を預け、その request_uri で一度認可する
1. 同じ request_uri を、クエリのパラメタと一緒にもう一度送る

**検証（合否を判定する）**

- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に invalid_request_uri が出る**

## RT-363.1 **`jwks_uri` に置いた鍵を、`kid` の違う鍵に入れ替える**と、**登録を直さなくても、新しい鍵の `client_assertion`（ヘッダにその `kid`）が 1 回目から通る**

| | |
|---|---|
| 観点 | **検証する側は、知らない `kid` を見たら `jwks_uri` を取り直す**（OIDC Core 1.0 §10.1.1。OP の鍵を RP が追う話を、RP の鍵を OP が追う向きに準用する）。**以前は、キャッシュに無い `kid` の 1 本は断り、背景で取り直していた**ので、**入れ替えの後の最初の 1 本が 401 になった**（適合性テストの `oidcc-refresh-token-rp-key-rotation`）。 |
| 根拠 | OIDC Core 1.0 §10.1.1（準用：RP の鍵の入れ替えを、検証する OP が追う）/ #363 |
| テスト | `RT36301_登録を直さずに鍵を入れ替えても新しい鍵が1回目から通る` |

**手順**

1. RSA の鍵を置いて動的登録し、その鍵で認証できることを見る
1. 置いてある鍵を EC に入れ替える（登録は直さない）
1. すぐに（取り直しの下限の内側で）、新しい鍵（ヘッダにその kid）で認証する
1. 取り直しの下限（1 分）が過ぎるまで待つ
1. 新しい鍵（EC / ES256）で、ヘッダに その kid（キャッシュに無い kid）を入れて、もう一度認証する

**検証（合否を判定する）**

- **下限の内側では取り直さず、断る**（invalid_client）
- **下限を過ぎた後は、その場で取り直して通る**（error は無い。再試行を待たない）
- HTTP の状態は 200

**観測（判定しない）**

- 1 回目の応答までの時間
  - 取り直しを待つ上限は 3 秒（CmnEndpoints.JwksUriRefetchWait）。

**補足**

- **取り直すかどうかは、Open棟梁 の `RemoteJwkSetStore.GetJwkAsync` が、前に取った時刻から 1 分の下限で決める**（`MinRefetchInterval`。`kid` を偽った要求で、外から何度も取得を起こせないように）。**登録のときに取ってから 1 分経たないうちは、知らない `kid` でも取り直さない。****適合性テストの `oidcc-refresh-token-rp-key-rotation` も、入れ替えの後に 60 秒待ってから送る。**
- **ヘッダに `kid` を入れて送る**（適合性テストの RP と同じ）。**実装は、知らない `kid` を見たときに取り直す**（OIDC Core 1.0 §10.1.1）。**`kid` の無い署名は、キャッシュに在る鍵を順に試すだけ**で、取り直さない。

## RT-364.1 動的登録で `sector_identifier_uri` を付け、**その中身（JSON の配列）に `redirect_uris` がすべて在れば**、登録できる

| | |
|---|---|
| 観点 | **OP は `sector_identifier_uri` を取りに行き、登録する `redirect_uris` がすべて含まれることを確かめる**（§5）。**含まれていれば登録する**（一覧に、登録しない URI が余分に在ってもよい）。 |
| 根拠 | OIDC Registration 1.0 §5 / #364 |
| テスト | `RT36401_sector_identifier_uriにredirect_urisが在れば登録できる` |

**手順**

1. redirect_uris の 2 つと、余分な 1 つを並べた配列を、その URL に置く
1. redirect_uris に 2 つを入れ、sector_identifier_uri を付けて登録する

**検証（合否を判定する）**

- HTTP の状態は 201
- client_id が返る
- 応答に sector_identifier_uri が返る（登録したメタデータ）

## RT-364.2 `sector_identifier_uri` の中身に、**登録する `redirect_uris` の 1 つが無ければ**、`400` ＋ `invalid_client_metadata` で断る

| | |
|---|---|
| 観点 | **登録する `redirect_uris` は、すべて中身に含まれなければならない**（§5）。**以前は確かめずに `201` で登録していた**（適合性テストの `oidcc-registration-sector-bad`）。**確かめずに受けると、別の RP のホストを名乗れる**（Sector をそのホストにすると、その RP と同じ pairwise の `sub` を得られる。OIDC Core 1.0 §8.1）。 |
| 根拠 | OIDC Registration 1.0 §5 / #364 |
| テスト | `RT36402_sector_identifier_uriに無いredirect_uriが在れば断る` |

**手順**

1. redirect_uris の 1 つ（a）だけを並べた配列を、その URL に置く
1. redirect_uris に a と b を入れて登録する（b は中身に無い）
1. 同じ中身で、redirect_uris を a だけにすれば登録できる（取りに行った中身で判定している）
1. その登録を PUT（全置換）で a と b にしようとすると、同じく 400（更新の口でも確かめる）

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_client_metadata
- HTTP の状態は 201
- HTTP の状態は 400
- error は invalid_client_metadata

**観測（判定しない）**

- error_description

## RT-364.3 `sector_identifier_uri` が**読めなければ**（取れない・配列でない・文字列でない要素・`https` でない）、`400` ＋ `invalid_client_metadata` で断る

| | |
|---|---|
| 観点 | **中身は `redirect_uri` の値を並べた JSON の配列で、URL は `https`**（§5）。**確かめられないものは、含まれていると見なさない。****ループバックだけは `http` を許す**（`jwks_uri` と同じ扱い。RFC 8252 §7.3）。 |
| 根拠 | OIDC Registration 1.0 §5 / #364 |
| テスト | `RT36403_読めないsector_identifier_uriは断る` |

**手順**

1. 置いていない URL（404）
1. 配列でない（オブジェクト）
1. 文字列でない要素が在る
1. https でない（ループバックでもない http）

**検証（合否を判定する）**

- (1) 置いていない URL（404）：HTTP の状態は 400
- (1) 置いていない URL（404）：error は invalid_client_metadata
- (2) 配列でない（オブジェクト）：HTTP の状態は 400
- (2) 配列でない（オブジェクト）：error は invalid_client_metadata
- (3) 文字列でない要素が在る：HTTP の状態は 400
- (3) 文字列でない要素が在る：error は invalid_client_metadata
- (4) https でない（ループバックでもない http）：HTTP の状態は 400
- (4) https でない（ループバックでもない http）：error は invalid_client_metadata

## RT-364.4 同じ `sector_identifier_uri` で登録した **pairwise のクライアント 2 つは、同じ利用者に同じ `sub` を返す**。**付けないクライアントと、同じ `sector_identifier_uri` の public のクライアントは別の `sub`**。**管理画面で保存しても `sector_identifier_uri` は残る**

| | |
|---|---|
| 観点 | **`sector_identifier_uri` が在れば、そのホストが pairwise の Sector になり、Sector ごとに `sub` を決める**（OIDC Core 1.0 §8.1）。**付けなければ、Sector は `client_id`**（以前どおり。クライアントごとに `sub` が変わる）。**ホストで揃えるのは pairwise だけ**（public のクライアントは Sector が `client_id`。**混ぜると、先に記録された `sub` が他方に返り、pairwise のクライアントに利用者 ID が出る**）。**以前は値を捨てていた**ので、同じ RP の複数のクライアントでも `sub` が揃わなかった。 |
| 根拠 | OIDC Core 1.0 §8.1 / OIDC Registration 1.0 §2 / #364 |
| テスト | `RT36404_同じsector_identifier_uriのクライアントは同じsubになる` |

**手順**

1. 先に、同じ sector_identifier_uri の public のクライアントを登録し、sub を出させる（対応表に先に記録させる）
1. a と b を並べた配列で、a のクライアントと b のクライアントを、同じ sector_identifier_uri の pairwise で登録する
1. sector_identifier_uri を付けない pairwise のクライアントを登録する
1. 同じ利用者で、3 つのクライアントの認可コード フローを通し、id_token の sub を比べる
1. a のクライアントを管理画面で開き、そのまま保存して、管理 API で読み直す
1. 管理画面で、client_id を「host:」＋ そのホスト名にした pairwise の登録を作ろうとしても、作れない
1. 管理画面の新規作成に、欄の無い SectorIdentifierUri を送って pairwise の登録を作っても、その値は使われない

**検証（合否を判定する）**

- sub が返る（3 つとも）
- **同じ sector_identifier_uri の 2 つは、同じ sub**
- **付けないクライアントは、別の sub**（Sector は client_id）
- **同じ sector_identifier_uri の public のクライアントとは、別の sub**（先に記録された public の sub を返さない）
- 画面には sector_identifier_uri の欄が無い
- 画面で保存しても sector_identifier_uri が残る
- 保存の後も、同じ sub
- **「host:」で始まる client_id の登録は作られない**
- **画面から送った sector_identifier_uri では、Sector が揃わない**（別の sub）

**補足**

- **Sector は `host:` ＋ ホスト名**（`client_id` の Sector と名前を分ける）。**管理画面では `host:` で始まる `client_id` を作れない**（(5)）。

## RT-365.1 **PAR の要求に `DPoP` ヘッダを付けると、その `code` はその鍵の証明でしか引き換えられない**（別の鍵・証明なしは `invalid_grant`）。**ヘッダを付けない PAR は、従来どおり縛られない**

| | |
|---|---|
| 観点 | **§10.1 は、PAR の `DPoP` ヘッダの鍵の指紋を「`dpop_jkt` で渡されたもの」として扱えとしている** — **続くトークン要求は、同じ鍵の証明でなければ断る。****以前はヘッダを見ておらず、`code` が鍵に縛られなかった**（**盗まれた `code` への備えの 1 つが効いていなかった**）。 |
| 根拠 | RFC 9449 §10.1 / #365 |
| テスト | `RT36501_PARのDPoPヘッダの鍵にcodeが縛られる` |

**手順**

1. EC の鍵の証明を付けて PAR に預け、その code を EC の証明で引き換える
1. EC の鍵の証明で預けた code を、**別の鍵（RSA）の証明**で引き換える
1. 同じ code を、**証明なし**で引き換える
1. **その code は、まだ使える**（EC の証明で引き換える）
1. `DPoP` ヘッダを付けない PAR の code は、従来どおり証明なしで引き換えられる

**検証（合否を判定する）**

- HTTP 200
- token_type が DPoP
- cnf.jkt が PAR の証明の鍵の指紋と一致する
- invalid_grant
- 400
- invalid_grant
- 400
- HTTP 200（断りで消費していない）
- HTTP 200
- token_type は bearer

## RT-365.2 **PAR に `dpop_jkt` と `DPoP` ヘッダの両方が来て、指紋が違えば `400` ＋ `invalid_request` で断る。****同じなら受け付け、その鍵に縛る**

| | |
|---|---|
| 観点 | **§10.1 は、`dpop_jkt` の指紋が `DPoP` ヘッダの公開鍵と合わなければ、要求を断れとしている**（MUST）。**エラー コードは決めていない。** **証明は正しく、要求が食い違っている**ので `invalid_request` にした（**証明が通らないときの `invalid_dpop_proof` と分ける**。RT-365.3）。 |
| 根拠 | RFC 9449 §10.1 / #365 |
| テスト | `RT36502_dpop_jktとDPoPヘッダの鍵が違えばPARで断る` |

**手順**

1. `dpop_jkt` に RSA の鍵の指紋、`DPoP` ヘッダに EC の鍵の証明を付けて預ける
1. `dpop_jkt` も EC の鍵の指紋にして預け、その code を RSA の証明で引き換える

**検証（合否を判定する）**

- HTTP 400
- invalid_request
- request_uri を返さない
- invalid_grant（EC の鍵に縛られている）

**補足**

- **`request`（JAR）の中の `dpop_jkt` も、同じ所で照合している**（預ける中身を作った後で見る）。**JAR の経路は測っていない。**

## RT-365.3 **PAR の `DPoP` ヘッダが通らなければ `400` ＋ `invalid_dpop_proof` で断る**（壊れた証明・宛先（`htu`）の違う証明・使い回した証明）。**ほかの理由で断った PAR では、証明を使い済みにしない**

| | |
|---|---|
| 観点 | **§10.1 は、PAR の証明を §4.3 のとおり確かめよとしている**（MUST）。**通らない証明を黙って捨てると、縛ったつもりのクライアントが縛られない**（`/token` で `invalid_dpop_proof` にしているのと同じ。§5）。**証明は一度しか通らない**（§11.1）ので、**別の理由で断る要求が証明を使い済みにすると、クライアントは作り直しを強いられる。** |
| 根拠 | RFC 9449 §10.1 / RFC 9449 §4.3 / #365 |
| テスト | `RT36503_PARのDPoPの証明も確かめる` |

**手順**

1. JWT として読めない値を `DPoP` ヘッダに入れて預ける
1. **`/token` 宛ての証明**（`htu` が違う）で預ける
1. 正しい証明で、**`request_uri` を付けた（断られる）PAR** を送り、同じ証明で正しい PAR を送る
1. その証明を、**もう一度**使って預ける

**検証（合否を判定する）**

- HTTP 400
- invalid_dpop_proof
- HTTP 400
- invalid_dpop_proof
- 先の PAR は invalid_request
- 同じ証明の PAR は HTTP 201（**先の断りで使い済みになっていない**）
- HTTP 400
- invalid_dpop_proof（使い回し）

**補足**

- **`nonce` を要求する配備（`EnableDPoPNonce`）では、PAR の口も `use_dpop_nonce` ＋ `DPoP-Nonce` で答える**（`/token` と同じ用途の nonce）。**既定の配備では要求しないので、測っていない。**

## RT-366.1 fapi2 の登録の /par は、S256 の PKCE だけを受け、plain・code_challenge_method の省略・PKCE 無しを invalid_request で断る

| | |
|---|---|
| 観点 | **FAPI 2.0 は、認可サーバに「S256 の PKCE を必須にする」ことを求める。****code_challenge_method を省くと plain の扱い**（RFC 7636 §4.3）なので、これも断る。**以前は plain で預けた要求にも code を出していた**（適合性テストの par-plain-pkce-rejected）。**S256 で預けた request_uri は、認可の口でも断られない**（Request Object の code_challenge_method を読む）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / RFC 7636 §4.3 / RFC 7636 §4.4.1 / #366 |
| テスト | `RT36601_fapi2の登録のPARはS256のPKCEだけを受ける` |

**手順**

1. S256 で預ける（受ける）
1. その request_uri で認可の口へ行く（断られない）
1. plain で預ける
1. code_challenge_method を省く（plain の扱い）
1. PKCE を使わない

**検証（合否を判定する）**

- HTTP 201
- 認可の口で断られない（同意画面か code）
- plain : HTTP 400
- plain : invalid_request
- plain : request_uri を返さない
- code_challenge_method の省略 : HTTP 400
- code_challenge_method の省略 : invalid_request
- code_challenge_method の省略 : request_uri を返さない
- PKCE 無し : HTTP 400
- PKCE 無し : invalid_request
- PKCE 無し : request_uri を返さない

## RT-366.2 fapi2 でない登録の /par は、従来どおり plain の PKCE と PKCE 無しを受ける

| | |
|---|---|
| 観点 | **S256 に限るのは、fapi2 の登録と、サーバ全体の RequirePkceS256 だけ。****既定の配備（RequirePkceS256=false）の normal の登録は、振る舞いを変えない**（RFC 7636 §4.2 は plain も定義している）。 |
| 根拠 | RFC 7636 §4.2 / RFC 7636 §4.3 / #366 |
| テスト | `RT36602_fapi2でない登録は従来どおりplainを受ける` |

**手順**

1. plain で預ける
1. PKCE を使わずに預ける

**検証（合否を判定する）**

- plain : HTTP 201
- PKCE 無し : HTTP 201

## RT-366.3 PAR を使わない /authorize（クエリ）では、fapi2 の登録は S256 を含むどの PKCE の形でも invalid_request で断られる（code を出さない）

| | |
|---|---|
| 観点 | **#497 から、fapi2 の登録は、PAR を使わない認可要求を、PKCE の判定より前に断る**（FAPI 2.0 Security Profile §5.3.2.2 の 3）。**以前はクエリの code_challenge_method を読み、S256 なら code を出していた。** **S256 の判定は PAR の口で測る**（`RT-366.1`・`.2`）。**エラーは RP へリダイレクトで返す**（redirect_uri を照合した後の判定のため。RFC 6749 §4.1.2.1）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / RFC 7636 §4.2 / RFC 7636 §4.3 / RFC 7636 §4.4.1 / RFC 6749 §4.1.2.1 / #366 / #497 |
| テスト | `RT36603_authorizeのクエリではfapi2はPKCEの形によらず断る` |

**手順**

1. S256（PAR を使わないので、これも断られる。#497）
1. plain
1. code_challenge_method の省略
1. 小文字の s256
1. PKCE 無し

**検証（合否を判定する）**

- S256 : code を出さない
- S256 : PAR を使わないことで断る（invalid_request。#497）
- plain : code を出さない
- plain : RP へ invalid_request を返す
- plain : 断る理由は PAR の必須（PKCE の判定には届かない。#497）
- code_challenge_method の省略 : code を出さない
- code_challenge_method の省略 : RP へ invalid_request を返す
- code_challenge_method の省略 : 断る理由は PAR の必須（PKCE の判定には届かない。#497）
- 小文字の s256 : code を出さない
- 小文字の s256 : RP へ invalid_request を返す
- 小文字の s256 : 断る理由は PAR の必須（PKCE の判定には届かない。#497）
- PKCE 無し : code を出さない
- PKCE 無し : RP へ invalid_request を返す
- PKCE 無し : 断る理由は PAR の必須（PKCE の判定には届かない。#497）

## RT-367.1 fapi2 の登録は、更新で新しい refresh_token を返さず、同じ refresh_token で（DPoP の鍵を作り直しても）何度でも更新できる

| | |
|---|---|
| 観点 | **FAPI 2.0 は、特別な事情が無い限り refresh_token を入れ替えない**ことを求める。**新しい refresh_token を返さなければ、クライアントは今のものを使い続ける**（RFC 6749 §6）。**秘密を持つクライアント（private_key_jwt）の refresh_token は、DPoP の鍵に縛らない**（RFC 9449 §5）。**以前は入れ替えて前のものを使用済みにし、鍵にも縛っていた**ので、適合性テストの refresh-token が落ちた。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 6749 §6 / RFC 9449 §5 / #367 |
| テスト | `RT36701_fapi2の登録はrefresh_tokenを入れ替えない` |

**手順**

1. PKCE（S256）と client_assertion で、認可コードを引き換える
1. EC の鍵の DPoP の証明を添えて更新する
1. 同じ refresh_token で、**作り直した鍵（RSA）**の証明を添えて、もう一度更新する

**検証（合否を判定する）**

- HTTP 200
- cnf.jkt が EC の鍵の指紋
- 新しい refresh_token を返さない（入れ替えない）
- HTTP 200（使用済みにしていない・鍵に縛っていない）
- cnf.jkt が、作り直した鍵（RSA）の指紋

## RT-367.2 fapi2 でない登録は、従来どおり更新のたびに refresh_token を入れ替え、前のものは invalid_grant で断る

| | |
|---|---|
| 観点 | **入れ替えないのは fapi2 の登録だけ。** **ほかの登録は、盗まれた refresh_token への備えとして入れ替えを続ける**（再利用の検知。#188 の段階 3）。 |
| 根拠 | RFC 6749 §6 / #188 / #367 |
| テスト | `RT36702_fapi2でない登録は従来どおり入れ替える` |

**手順**

1. 認可コード フローで refresh_token を得る
1. 更新する
1. 前の refresh_token で、もう一度更新する

**検証（合否を判定する）**

- HTTP 200
- 新しい refresh_token を返す（入れ替える）
- invalid_grant（使用済み）

## RT-368.1 client_assertion_type の無い client_assertion は、PAR でも /revoke でも invalid_client で断り、型を付ければ通す

| | |
|---|---|
| 観点 | **RFC 7521 §4.2 は、client_assertion_type を REQUIRED としている。****以前は、型が来ていなければ client_assertion をそのまま検証して通していた**（型が違うときだけ断っていた。RT-238.3）。**断るときのエラーは invalid_client**（クライアント認証の失敗。RFC 6749 §5.2）。 |
| 根拠 | RFC 7521 §4.2 / RFC 6749 §5.2 / #368 |
| テスト | `RT36801_client_assertion_typeの無いclient_assertionはinvalid_client` |

**手順**

1. client_assertion_type を付けずに POST /par
1. (1') 対照 : 同じアサーションの作り方で、client_assertion_type を付けて POST /par（通る）
1. client_assertion_type を付けずに POST /revoke
1. 同じクライアントで、client_assertion_type を付けて POST /revoke（通る）

**検証（合否を判定する）**

- PAR : HTTP 401
- PAR : invalid_client
- PAR : request_uri を返さない
- PAR（型あり）: HTTP 201
- /revoke : invalid_client
- /revoke : 認証が通る（HTTP 200）

## RT-370.1 FAPI でない登録の /ros は、RS256・PS256（登録の RSA の鍵）と ES256（登録の EC の鍵）の Request Object を預かる。Discovery の request_object_signing_alg_values_supported も 3 つを広告する

| | |
|---|---|
| 観点 | **検証鍵は、ヘッダの alg と登録の鍵から作る**（RS256・PS256 は RSA、ES256 は EC）。**以前は登録の RSA の鍵による RS256 しか検証できず、ES256 の Request Object を断っていた**（適合性テストの FAPI 2.0 Message Signing・FAPI 1.0 Advanced）。**既存の RS256 の RP は変わらない。****1 つの RSA の鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1。#552）ので、**PS256 は、JWK の alg が PS256 の鍵を持つ登録（TestClient_55）で測る**（`TestClient` の鍵の alg は RS256）。 |
| 根拠 | RFC 9101 §6.2 / RFC 7518 §3.1 / OIDC Discovery 1.0 §3 / #370 |
| テスト | `RT37001_FAPIでない登録はRS256とPS256とES256のRequestObjectを預かる` |

**手順**

1. RS256
1. PS256
1. ES256
1. Discovery の広告

**検証（合否を判定する）**

- RS256 : request_uri が返る
- PS256 : request_uri が返る
- ES256 : request_uri が返る
- request_object_signing_alg_values_supported に RS256 が在る
- request_object_signing_alg_values_supported に PS256 が在る
- request_object_signing_alg_values_supported に ES256 が在る

## RT-370.2 FAPI の登録（fapi1・fapi2）の /ros は、RS256 の Request Object を預からず、PS256・ES256 なら預かる

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced は PS256 か ES256 を使い、RS256（RSASSA-PKCS1-v1_5）を使わないことを、FAPI 2.0 は PS256・ES256・EdDSA を使うことを求める。****登録の request_object_signing_alg が無くても、FAPI の登録はこの 2 つに限る。** |
| 根拠 | FAPI 1.0 Advanced §8.6 / FAPI 2.0 Security Profile §5.4.1 / #370 |
| テスト | `RT37002_FAPIの登録はRS256のRequestObjectを預からない` |

**手順**

1. fapi2
1. fapi1

**検証（合否を判定する）**

- fapi2 の RS256 : request_uri を返さない
- fapi2 の RS256 : HTTP 400
- fapi2 の PS256 : request_uri が返る
- fapi2 の ES256 : request_uri が返る
- fapi1 の RS256 : request_uri を返さない
- fapi1 の RS256 : HTTP 400
- fapi1 の PS256 : request_uri が返る

## RT-370.3 RSA の鍵だけを登録したクライアントの、ES256 の Request Object を預からない。alg が none の Request Object も預からない

| | |
|---|---|
| 観点 | **ヘッダの alg と鍵の種類が食い違えば、検証しない**（アルゴリズムの取り違えを防ぐ）。**EC の鍵を登録していないので、ES256 の署名を確かめる鍵が無い。****none は扱う alg の一覧に無いので、鍵を選ぶ前に断る。** |
| 根拠 | RFC 8725 §3.1 / RFC 8725 §2.1 / RFC 9101 §6.2 / #370 |
| テスト | `RT37003_algに合う鍵が登録されていなければ預からない` |

**手順**

1. alg が none（署名の無い JWT）

**検証（合否を判定する）**

- ES256 : request_uri を返さない
- ES256 : HTTP 400
- none : request_uri を返さない
- none : HTTP 400

## RT-370.4 fapi2 の登録の /par は、RS256 の request を 400 ＋ invalid_request_object で断り、PS256 なら預かる

| | |
|---|---|
| 観点 | **Request Object が受けられない alg なら invalid_request_object**（RFC 9101 §7。PAR の口の誤りは 400。RFC 9126 §2.3）。**FAPI の登録は RS256 を受けない**（RT-370.2 と同じ判定を PAR でも行う）。 |
| 根拠 | RFC 9101 §7 / RFC 9126 §2.3 / FAPI 2.0 Security Profile §5.4.1 / #370 |
| テスト | `RT37004_PARはFAPIの登録のRS256をinvalid_request_objectで断る` |

**手順**

1. RS256
1. PS256

**検証（合否を判定する）**

- RS256 : HTTP 400
- RS256 : invalid_request_object
- PS256 : HTTP 201
- PS256 : request_uri が返る

## RT-370.5 JARM の応答は、登録の authorization_signed_response_alg（PS256）で署名され、登録が無ければ RS256 のまま。Discovery の authorization_signing_alg_values_supported も、選べる alg を広告する

| | |
|---|---|
| 観点 | **JARM §3 の authorization_signed_response_alg は、応答の署名 alg を選ぶ登録項目で、既定は RS256。****以前は登録で選べず、RS256 に固定だった。****鍵は id_token と同じ表（jwks_uri に載る）なので、RP は kid で引いて検証できる。** |
| 根拠 | JARM §3 / JARM §4 / #370 |
| テスト | `RT37005_JARMは登録のalgで署名され登録が無ければRS256` |

**手順**

1. 登録が PS256
1. 登録が無い（FAPI でない）
1. Discovery の広告

**検証（合否を判定する）**

- response（JWT）が返る
- PS256 の登録の JARM : alg
- PS256 の登録の JARM : 署名を JWKS で検証できる
- response（JWT）が返る
- 登録の無い JARM : alg
- 登録の無い JARM : 署名を JWKS で検証できる
- authorization_signing_alg_values_supported に RS256 が在る
- authorization_signing_alg_values_supported に PS256 が在る
- authorization_signing_alg_values_supported に ES256 が在る

## RT-371.1 **/ciba_authz は、client_assertion の aud に CIBA の口（Backchannel Authentication Endpoint）の URL を受ける。PAR の口の URL は受けない**

| | |
|---|---|
| 観点 | **CIBA Core 1.0 §7.1 は、OP が issuer・トークン エンドポイントの URL・CIBA の口の URL を aud として受けることを求める（MUST）。****以前は、トークン エンドポイントの URL と issuer だけを受けていた**ので、CIBA の口の URL を書いた RP は invalid_client で断られた。**足すのはその口の URL だけ**（ほかの口に宛てたアサーションは受けない）。 |
| 根拠 | CIBA Core 1.0 §7.1 / #371 |
| テスト | `RT37101_ciba_authzはaudにCIBAの口のURLを受ける` |

**手順**

1. aud = CIBA の口の URL（通る）
1. aud = PAR の口の URL（ほかの口の URL は受けない）

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- auth_req_id が返る（認証が通る）
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- HTTP 401
- invalid_client

## RT-371.2 **/par は、client_assertion の aud に issuer だけを受ける。PAR の口の URL・CIBA の口の URL・トークン エンドポイントの URL は受けない。/revoke も PAR の口の URL を受けない**

| | |
|---|---|
| 観点 | **RFC 10070 §5 は、RFC 9126 §2 が認めていたトークン エンドポイントの URL・PAR の口の URL を外し、issuer を唯一の aud とした**（§4：認可サーバは、そうでない JWT を断らなければならない）。**#371 では、RFC 9126 §2 に従って PAR の口の URL も受けるようにしていた**（#398 でやめた）。 |
| 根拠 | RFC 10070 §5 / RFC 10070 §4 / #371 / #398 |
| テスト | `RT37102_parはaudにissuerだけを受ける` |

**手順**

1. /par に aud = issuer（通る）
1. (1b) /par に aud = PAR の口の URL（RFC 10070 §5。受けない）
1. (1c) /par に aud = トークン エンドポイントの URL（RFC 10070 §4・§5。受けない）
1. /par に aud = CIBA の口の URL（ほかの口の URL は受けない）
1. /revoke に aud = PAR の口の URL（PAR の口でしか受けない）
1. 対照：/revoke に aud = issuer（同じクライアント・同じ鍵で通る）

**検証（合否を判定する）**

- HTTP 201（RFC 9126 §2.2）
- request_uri が返る
- HTTP 401
- invalid_client
- HTTP 401
- invalid_client
- HTTP 401
- invalid_client
- invalid_client
- 認証が通る（HTTP 200）

## RT-371.3 **fapi2 の登録は、/par でも client_assertion の aud に issuer だけを受ける（PAR の口の URL は受けない）**

| | |
|---|---|
| 観点 | **FAPI 2.0 Security Profile §5.3.2.1 は、issuer だけを文字列で受けることを求める**（RFC 9126 §2 より狭い）。**口の URL を足したのは fapi2 以外の登録**で、fapi2 は口によらず issuer だけ（RT-323.1）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / #323 / #371 |
| テスト | `RT37103_fapi2の登録はparでもaudにissuerだけを受ける` |

**手順**

1. aud = issuer（通る）
1. aud = PAR の口の URL（fapi2 は受けない）

**検証（合否を判定する）**

- HTTP 201
- HTTP 401
- invalid_client

## RT-374.1 動的登録の `request_uris` を受けて応答と `GET` に返し、`PUT` で省けば消える。内部のアドレス・相対の値・6 件以上は `400` ＋ `invalid_client_metadata`

| | |
|---|---|
| 観点 | **`request_uris` は、認可要求の `request_uri` に使ってよい外部の URL**（OIDC Core 1.0 §6.2）。**OP が取りに行く先なので、`https` と行き先のアドレスを確かめる**（#376）。**`#` を付けた値も受ける**（RP がキャッシュのために付けてよい）。**以前は受けておらず、外部の `request_uri` は使えなかった**（#362）。 |
| 根拠 | OIDC Registration 1.0 §2 / RFC 7592 §2.2 / #374 |
| テスト | `RT37401_動的登録のrequest_urisを受けて返す` |

**手順**

1. request_uris に 2 つを入れて登録する（片方は # 付き）
1. GET でも返る（保存されている）
1. PUT で request_uris を省くと消える（全置換）
1. 断る値

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答に request_uris が返る（a）
- 応答に request_uris が返る（# 付きの b）
- GET の request_uris に a が在る
- HTTP の状態は 200
- GET の request_uris は無い
- 内部のアドレス : HTTP の状態は 400
- 内部のアドレス : invalid_client_metadata
- 相対の値 : HTTP の状態は 400
- 相対の値 : invalid_client_metadata
- 6 件 : HTTP の状態は 400
- 6 件 : invalid_client_metadata

**観測（判定しない）**

- 内部のアドレス : error_description
- 相対の値 : error_description
- 6 件 : error_description

## RT-374.2 登録した `request_uris` の外部の `request_uri` は、取りに行って検証し、その Request Object（`state` など）で認可コードまで進む。登録していない URL は `request_uri_not_supported`、署名の無いものは `invalid_request_object`、取れないものは `invalid_request_uri` のエラー画面

| | |
|---|---|
| 観点 | **OP は、`request_uri` の URL から Request Object を取り、署名を検証して使う**（OIDC Core 1.0 §6.2。動的登録を提供する OP の MUST。§15.2）。**取りに行くのは、登録した `request_uris` だけ。** **署名を検証できないものは受けない**（`alg=none` を受けない方針）。**以前は、外部の `request_uri` を取りに行かずに断っていた**（#362）。 |
| 根拠 | OIDC Core 1.0 §6.2 / OIDC Core 1.0 §3.1.2.6 / OIDC Registration 1.0 §2 / #374 |
| テスト | `RT37402_登録した外部のrequest_uriを取りに行って使う` |

**手順**

1. 鍵（jwks）と request_uris を付けて登録する（Request Object の検証鍵は、登録の列の鍵から引く）
1. 署名した Request Object を、登録した URL に置き、request_uri で認可する
1. 登録していない URL は、取りに行かずに request_uri_not_supported
1. 署名の無い Request Object（alg=none）は invalid_request_object
1. 登録した URL でも、取れない（404）なら invalid_request_uri

**検証（合否を判定する）**

- 預けた urn: の認可の URL へ送り直す
- 認可コードが返る
- state は Request Object の値
- 登録していない URL : code を返さない
- 登録していない URL : エラー画面に request_uri_not_supported が出る
- 署名の無いもの : code を返さない
- 署名の無いもの : エラー画面に invalid_request_object が出る
- 取れないもの : code を返さない
- 取れないもの : エラー画面に invalid_request_uri が出る

## RT-375.1 `jwks_uri` の応答が**1MB を超える**と読まず、登録を `400` ＋ `invalid_client_metadata` で断る。**同じ鍵を小さく置けば登録できる**

| | |
|---|---|
| 観点 | **OP が外へ出す要求（共有の HttpClient。#405 からは、`jwks_uri` を取りに行く専用の HttpClient も同じ設定）に、時間と大きさの上限を掛けた。****以前は何も設定しておらず（.NET の既定の 100 秒・大きさの上限なし）、大きな応答を返されるとメモリを使われた。****既定は 30 秒・1MB**（設定 `OutboundHttpTimeoutSeconds`・`OutboundHttpMaxResponseBytes`）。 |
| 根拠 | 設計：OutboundHttpLimits の remarks / RFC 7591 §3.2.2 / #375 |
| テスト | `RT37501_1MBを超えるjwks_uriの応答は読まない` |

**手順**

1. 有効な JWK Set に、使わない項目を足して 1MB を超えさせる
1. 対照：同じ鍵を、足した項目なしで置けば登録できる

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_client_metadata
- 断る理由は「読めない」
- HTTP の状態は 201

## RT-376.1 動的登録の `jwks_uri` が**内部のアドレス**（プライベート・リンクローカル・ユニーク ローカル）なら、`400` ＋ `invalid_client_metadata` で断る

| | |
|---|---|
| 観点 | **動的登録では、登録できる相手が OP に取りに行かせる URL を書ける。****以前はスキーム（https か、ループバックの http）しか見ておらず、OP の内側のアドレスへ要求を出させられた。****既定では内部のアドレスへ行かない**（配備が許可の一覧で開ける）。 |
| 根拠 | RFC 7591 §2 / #376 |
| テスト | `RT37601_内部のアドレスのjwks_uriは断る` |

**手順**

1. jwks_uri = https://10.0.0.1/e2e/rt376
1. jwks_uri = https://192.168.0.1/e2e/rt376
1. jwks_uri = https://169.254.169.254/latest/meta-data
1. jwks_uri = https://[fd00::1]/e2e/rt376

**検証（合否を判定する）**

- https://10.0.0.1/e2e/rt376 : HTTP 400
- https://10.0.0.1/e2e/rt376 : invalid_client_metadata
- https://10.0.0.1/e2e/rt376 : 断る理由は行き先
- https://192.168.0.1/e2e/rt376 : HTTP 400
- https://192.168.0.1/e2e/rt376 : invalid_client_metadata
- https://192.168.0.1/e2e/rt376 : 断る理由は行き先
- https://169.254.169.254/latest/meta-data : HTTP 400
- https://169.254.169.254/latest/meta-data : invalid_client_metadata
- https://169.254.169.254/latest/meta-data : 断る理由は行き先
- https://[fd00::1]/e2e/rt376 : HTTP 400
- https://[fd00::1]/e2e/rt376 : invalid_client_metadata
- https://[fd00::1]/e2e/rt376 : 断る理由は行き先

## RT-376.2 動的登録の `sector_identifier_uri` が**内部のアドレス**（プライベート・リンクローカル・ユニーク ローカル）なら、`400` ＋ `invalid_client_metadata` で断る

| | |
|---|---|
| 観点 | **`jwks_uri` と同じく、OP が取りに行く URL である**（§5）。**以前はスキームしか見ておらず、OP の内側のアドレスへ要求を出させられた。** |
| 根拠 | OIDC Registration 1.0 §5 / #376 |
| テスト | `RT37602_内部のアドレスのsector_identifier_uriは断る` |

**手順**

1. sector_identifier_uri = https://10.0.0.1/e2e/rt376
1. sector_identifier_uri = https://192.168.0.1/e2e/rt376
1. sector_identifier_uri = https://169.254.169.254/latest/meta-data
1. sector_identifier_uri = https://[fd00::1]/e2e/rt376

**検証（合否を判定する）**

- https://10.0.0.1/e2e/rt376 : HTTP 400
- https://10.0.0.1/e2e/rt376 : invalid_client_metadata
- https://10.0.0.1/e2e/rt376 : 断る理由は行き先
- https://192.168.0.1/e2e/rt376 : HTTP 400
- https://192.168.0.1/e2e/rt376 : invalid_client_metadata
- https://192.168.0.1/e2e/rt376 : 断る理由は行き先
- https://169.254.169.254/latest/meta-data : HTTP 400
- https://169.254.169.254/latest/meta-data : invalid_client_metadata
- https://169.254.169.254/latest/meta-data : 断る理由は行き先
- https://[fd00::1]/e2e/rt376 : HTTP 400
- https://[fd00::1]/e2e/rt376 : invalid_client_metadata
- https://[fd00::1]/e2e/rt376 : 断る理由は行き先

## RT-377.1 PAR に預ける Request Object の中の認可要求の値（redirect_uri・code_challenge・code_challenge_method・dpop_jkt・nonce・prompt・response_mode・state・max_age）が文字列でなければ、400 ＋ invalid_request_object。文字列・整数の max_age なら 201

| | |
|---|---|
| 観点 | **これらは、預けた中身から文字列として読まれる。****以前は型を見ずに預かり、配列・オブジェクトだと、PAR そのもの（nonce・prompt・response_mode）か /authorize（state・max_age・dpop_jkt など）が 500（net48 はエラー画面）になっていた。****数値の dpop_jkt は、引き換えられない code を出していた**（dpop_jkt は鍵の指紋の文字列。RFC 9449 §10）。**max_age は秒数なので、整数も受ける**（OIDC Core 1.0 §3.1.2.1）。 |
| 根拠 | RFC 9101 §7 / RFC 9449 §10 / OIDC Core 1.0 §3.1.2.1 / #377 |
| テスト | `RT37701_PARは認可コードに縛る値が文字列でないRequestObjectを預からない` |

**手順**

1. 対照：文字列の dpop_jkt は 201
1. 文字列でない値を入れる

**検証（合否を判定する）**

- 文字列の dpop_jkt : HTTP 201
- 整数の max_age : HTTP 201
- 日付の形の nonce : HTTP 201
- 日付の形の state : HTTP 201
- 配列の dpop_jkt : HTTP 400
- 配列の dpop_jkt : invalid_request_object
- 配列の dpop_jkt : 断る理由は dpop_jkt の型
- オブジェクトの dpop_jkt : HTTP 400
- オブジェクトの dpop_jkt : invalid_request_object
- オブジェクトの dpop_jkt : 断る理由は dpop_jkt の型
- 数値の dpop_jkt : HTTP 400
- 数値の dpop_jkt : invalid_request_object
- 数値の dpop_jkt : 断る理由は dpop_jkt の型
- 配列の redirect_uri : HTTP 400
- 配列の redirect_uri : invalid_request_object
- 配列の redirect_uri : 断る理由は redirect_uri の型
- オブジェクトの code_challenge : HTTP 400
- オブジェクトの code_challenge : invalid_request_object
- オブジェクトの code_challenge : 断る理由は code_challenge の型
- 数値の code_challenge_method : HTTP 400
- 数値の code_challenge_method : invalid_request_object
- 数値の code_challenge_method : 断る理由は code_challenge_method の型
- オブジェクトの nonce : HTTP 400
- オブジェクトの nonce : invalid_request_object
- オブジェクトの nonce : 断る理由は nonce の型
- 配列の prompt : HTTP 400
- 配列の prompt : invalid_request_object
- 配列の prompt : 断る理由は prompt の型
- 配列の response_mode : HTTP 400
- 配列の response_mode : invalid_request_object
- 配列の response_mode : 断る理由は response_mode の型
- 配列の state : HTTP 400
- 配列の state : invalid_request_object
- 配列の state : 断る理由は state の型
- 配列の max_age : HTTP 400
- 配列の max_age : invalid_request_object
- 配列の max_age : 断る理由は max_age の型

## RT-377.2 /ros : dpop_jkt が文字列でない Request Object を預からない（PAR と同じ扱い）。文字列なら預かる

| | |
|---|---|
| 観点 | **/ros も、預けた request_uri を /authorize で使う**ので、PAR と同じく型を確かめる。**以前は型を見ずに預かっていた**（#377）。 |
| 根拠 | RFC 9101 §7 / RFC 9449 §10 / #377 |
| テスト | `RT37702_rosはdpop_jktが文字列でないRequestObjectを預からない` |

**手順**

1. dpop_jkt を配列にした Request Object を預ける
1. 対照：文字列の dpop_jkt なら預かる（日付の形の文字列も）

**検証（合否を判定する）**

- request_uri を返さない
- dpop_jkt=e2e-rt3772-thumbprint : request_uri を返す
- dpop_jkt=2026-11-18T10:00:00Z : request_uri を返す

## RT-378.1 state を送らない認可要求の JARM（response の JWT）には、成功・エラーとも state の名前を入れない。state を送れば、その値が入る

| | |
|---|---|
| 観点 | **state は要求に在ったときだけ返す文字列である。****以前は、要求に無い state が "state": null として JWT に載り、型を確かめる RP（適合性テスト）が応答を断っていた。****クエリの応答では値の無いパラメタを省いていたので、JARM だけで起きていた。** |
| 根拠 | RFC 6749 §4.1.2 / RFC 6749 §4.1.2.1 / JARM §2.1.1 / #378 |
| テスト | `RT37801_stateを送らない要求のJARMにstateを入れない` |

**手順**

1. state を送らずに要求する（成功の応答）
1. state を送らずに、エラーになる要求をする（prompt=none login。エラーの応答）
1. 対照：state を送れば、その値が JWT に入る

**検証（合否を判定する）**

- 成功 : code が在る
- 成功 : JWT に state の名前が無い（"state": null も出さない）
- エラー : error が在る
- エラー : JWT に state の名前が無い（"state": null も出さない）
- state を送ったとき : state

## RT-379.1 Discovery の response_modes_supported に jwt を広告し（*.jwt も従来どおり）、広告した jwt で要求すると JARM で返る

| | |
|---|---|
| 観点 | **jwt は、応答の型の既定の置き場所で JARM にする短い形である。****以前は受けていたのに広告していなかった**（適合性テストの discovery-end-point-verification）。**広告と受け付けが一致していること**を、要求まで送って確かめる。 |
| 根拠 | JARM §2.3.4 / OpenID Connect Discovery 1.0 §3 / #379 |
| テスト | `RT37901_response_modes_supportedにjwtを広告する` |

**手順**

1. response_modes_supported を読む
1. 広告した jwt で要求すると、JARM（response）で返る

**検証（合否を判定する）**

- response_modes_supported に jwt が在る
- response_modes_supported に query.jwt が在る
- response_modes_supported に fragment.jwt が在る
- response_modes_supported に form_post.jwt が在る
- response_mode=jwt : code を URL に直接載せず、response で返る
- response_mode=jwt : response の中に code が在る

## RT-380.1 PAR に預ける Request Object の中に request_uri が在れば、400 ＋ invalid_request_object で断る。無ければ 201。フォームの request_uri は従来どおり invalid_request

| | |
|---|---|
| 観点 | **RFC 9126 は、PAR の要求で request_uri を使うことを禁じる。Request Object で預ける形も PAR の要求である。****以前は、フォームの request_uri だけを断り、Request Object の中は見ていなかった**（適合性テストの par-authorization-request-containing-request_uri）。 |
| 根拠 | RFC 9126 §2.1 / RFC 9126 §3 / RFC 9101 §7 / #380 |
| テスト | `RT38001_PARのRequestObjectの中のrequest_uriを断る` |

**手順**

1. 対照：request_uri の無い Request Object は 201
1. Request Object の中に request_uri を入れる（値が在る・空文字）
1. 対照：フォームの request_uri は、従来どおり invalid_request

**検証（合否を判定する）**

- request_uri 無し : HTTP 201
- 中の request_uri : HTTP 400
- 中の request_uri : invalid_request_object
- 中の request_uri : 断る理由は request_uri
- 中の request_uri : request_uri を返さない
- 中の空の request_uri : HTTP 400
- 中の空の request_uri : invalid_request_object
- 中の空の request_uri : 断る理由は request_uri
- 中の空の request_uri : request_uri を返さない
- フォームの request_uri : HTTP 400
- フォームの request_uri : invalid_request

## RT-381.1 fapi1 の登録は、JARM でない認可要求（response_mode 無し・query）を invalid_request で断り（/ros・PAR とも）、JARM の要求には code を返す。fapi1 でない登録は従来どおり

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced は、認可サーバが「code id_token、または code と response_mode=jwt の組」を求めることを求める。****MPAS は fapi1 に Hybrid を許さないので、code ＋ JARM だけを受ける。****以前は fapi1 の素の code（クエリ）に code を返していた**（適合性テストの ensure-response-type-code-fails・ensure-response-mode-query）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / JARM §2.3 / #381 |
| テスト | `RT38101_fapi1の登録はJARMの認可要求だけを受ける` |

**手順**

1. fapi1・response_mode 無し（/ros の Request Object）は、invalid_request を RP へ返す
1. fapi1・response_mode=query（/ros の Request Object）は、invalid_request を RP へ返す
1. fapi1・JARM（jwt・query.jwt・fragment.jwt・大文字の JWT。/ros の Request Object）は、code を返す
1. fapi1・response_mode 無し（PAR の request）は、400 ＋ invalid_request。jwt なら 201
1. 対照：fapi1 でない登録・response_mode 無しは、従来どおり code をクエリで返す

**検証（合否を判定する）**

- response_mode 無し : error
- response_mode 無し : 断る理由は JARM
- response_mode 無し : code を返さない
- response_mode=query : error
- response_mode=query : 断る理由は JARM
- response_mode=query : code を返さない
- response_mode=jwt : code を URL に直接載せず、JARM の response で返す
- response_mode=jwt : response の中に code が在る
- response_mode=query.jwt : code を URL に直接載せず、JARM の response で返す
- response_mode=query.jwt : response の中に code が在る
- response_mode=fragment.jwt : code を URL に直接載せず、JARM の response で返す
- response_mode=fragment.jwt : response の中に code が在る
- response_mode=JWT : code を URL に直接載せず、JARM の response で返す
- response_mode=JWT : response の中に code が在る
- PAR・response_mode 無し : HTTP 400
- PAR・response_mode 無し : invalid_request
- PAR・response_mode=jwt : HTTP 201
- normal : code が返る

**補足**

- **fapi1 の Hybrid（code id_token）は、この確かめより前に `ClientModePolicy` が `unauthorized_client` で断る**（`FA-1.4`）。

## RT-382.1 fapi1 の登録の openid の認可要求は、nonce が無ければ invalid_request で断る（クエリ・PAR とも）。openid を含まない要求・fapi1 でない登録は従来どおり

| | |
|---|---|
| 観点 | **FAPI 1.0 Baseline は、openid を要求するクライアントに対して、認可サーバが nonce を求めることを求める。****以前は response_type=code の fapi1 の要求が nonce 無しで通っていた**（適合性テストの ensure-request-object-without-nonce-fails）。**OIDC Core の Authorization Code フローでは nonce は任意**なので、fapi1 でない登録は変えない。 |
| 根拠 | FAPI 1.0 Baseline §5.2.2.2 / OIDC Core 1.0 §3.1.2.1 / #382 |
| テスト | `RT38201_fapi1の登録のopenidの要求はnonceが無ければ断る` |

**手順**

1. fapi1・openid・nonce 無し（/ros の Request Object）は、invalid_request を RP へ返す
1. 対照：fapi1・openid・nonce 在り（/ros の Request Object）は、code を返す
1. fapi1・openid・nonce 無し（PAR の request）は、400 ＋ invalid_request
1. fapi1・openid を含まない要求は、nonce 無しでも nonce では断らない
1. fapi1 でない登録・openid・nonce 無しは、従来どおり code を返す（OIDC Core では任意）

**検証（合否を判定する）**

- error
- クエリ : 断る理由は nonce
- code を返さない
- fapi1・nonce 在り : code が返る
- PAR : HTTP 400
- PAR : invalid_request
- PAR : 断る理由は nonce
- fapi1・openid 無し : code が返る
- normal・nonce 無し : code が返る

## RT-383.1 fapi1 の登録の /par は、S256 の PKCE だけを受け、plain・code_challenge_method の省略・PKCE 無しを invalid_request で断る

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced は、認可サーバに「PAR の要求には S256 の PKCE を求める」ことを求める。****code_challenge_method を省くと plain の扱い**（RFC 7636 §4.3）なので、これも断る。**以前は fapi1 の登録の PAR が、PKCE 無し・plain でも受けていた**（適合性テストの par-ensure-pkce-required・par-plain-pkce-rejected）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 7636 §4.3 / RFC 7636 §4.4.1 / #383 |
| テスト | `RT38301_fapi1の登録のPARはS256のPKCEだけを受ける` |

**手順**

1. S256 で預ける（受ける）
1. (1') その request_uri で認可の口へ行く（預けた要求を読み直しても断られない）
1. plain で預ける
1. code_challenge_method を省く（plain の扱い）
1. PKCE を使わない

**検証（合否を判定する）**

- S256 : HTTP 201
- 認可の口で断られない（同意画面か code）
- plain : HTTP 400
- plain : invalid_request
- plain : 断る理由は PKCE（code_challenge）
- plain : request_uri を返さない
- code_challenge_method の省略 : HTTP 400
- code_challenge_method の省略 : invalid_request
- code_challenge_method の省略 : 断る理由は PKCE（code_challenge）
- code_challenge_method の省略 : request_uri を返さない
- PKCE 無し : HTTP 400
- PKCE 無し : invalid_request
- PKCE 無し : 断る理由は PKCE（code_challenge）
- PKCE 無し : request_uri を返さない

## RT-383.2 PAR を使わない fapi1 の登録の要求（/ros に預けた署名した Request Object）は、従来どおり PKCE 無しでも断らない

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §5.2.2 の 18 が S256 の PKCE を求めるのは、PAR の要求だけ。****PAR を使わない fapi1 の RP を壊さない**（#383 の決め。fapi2 は #366 で全要求に必須）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / #383 |
| テスト | `RT38302_PARを使わないfapi1の要求は従来どおり` |

**手順**

1. PKCE を付けずに、/ros に預けた Request Object で認可要求を送る

**検証（合否を判定する）**

- code が返る（PKCE 無しで断らない）

## RT-384.1 **FAPI の登録（fapi1）のトークンの /userinfo は、要求の x-fapi-interaction-id（UUID）をそのまま返し、無い・UUID の形でないときは新しい UUID を返す。FAPI でない登録・検証できないトークンには付けない**

| | |
|---|---|
| 観点 | **FAPI 1.0 Baseline §6.2.1 の 11 は、保護された資源が、要求の値か RFC 4122 の UUID を応答のヘッダに付けることを求める。****§6.2.2 の 5 は、クライアントが送る値を UUID とする**ので、形の違う値は使わず新しく作る（ヘッダとログに外の値を書かない）。**以前はこのヘッダを扱っていなかった。** |
| 根拠 | FAPI 1.0 Baseline §6.2.1 の 11 / §6.2.2 の 5 / #384 |
| テスト | `RT38401_FAPIの登録のトークンのuserinfoはx_fapi_interaction_idを返す` |

**手順**

1. fapi1 : 要求に UUID を付ける（そのまま返る）
1. fapi1 : 要求に付けない（新しい UUID が返る）
1. fapi1 : UUID の形でない値を付ける（使わずに、新しい UUID が返る）
1. (3') fapi1 : openid の無いトークン（検証できた後の 403。付く）
1. FAPI でない登録（normal）のトークン（付けない）
1. 検証できないトークン（FAPI の登録かどうか分からないので、付けない）

**検証（合否を判定する）**

- HTTP 200
- x-fapi-interaction-id が要求の値
- x-fapi-interaction-id が UUID
- x-fapi-interaction-id が UUID
- 要求の値は返さない
- HTTP 403
- x-fapi-interaction-id が要求の値
- HTTP 200
- x-fapi-interaction-id を付けない
- HTTP 401
- x-fapi-interaction-id を付けない

## RT-387.1 **CIBA のトークン要求で、別のクライアントに出した auth_req_id は、承認の前も後も invalid_grant。正規のクライアントは影響を受けない**

| | |
|---|---|
| 観点 | **CIBA Core 1.0 §11 は、別のクライアントに出した auth_req_id に invalid_grant を求める（MUST）。****以前は照合する前に、状態を返し、ポーリングの時刻を書き換え、承認済みなら記録と認可コードを消していた**ので、auth_req_id を知る別のクライアントが先に引くと、正規のクライアントが結果を受け取れなかった。 |
| 根拠 | CIBA Core 1.0 §11 / #387 |
| テスト | `RT38701_CIBAの別のクライアントはinvalid_grantで正規のクライアントは影響を受けない` |

**手順**

1. 利用者 : 認証デバイスを登録し、FAPI_CIBA_Client が CIBA を始める
1. 承認の前に、別のクライアントが、その auth_req_id でトークンを要求する
1. 続けて、正規のクライアントがポーリングする
1. 利用者 : 認証デバイスで許可する
1. 承認の後に、別のクライアントが、その auth_req_id でトークンを要求する
1. 正規のクライアントがポーリングする（記録と認可コードが残っている）

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- invalid_grant（authorization_pending を返さない）
- authorization_pending（slow_down にならない ＝ 別のクライアントの要求は、ポーリングの時刻を書き換えていない）
- invalid_grant
- トークンを出さない
- access_token が返る

## RT-387.2 **Device のトークン要求で、別のクライアントに出した device_code は、承認の前も後も invalid_grant。正規のクライアントは影響を受けない**

| | |
|---|---|
| 観点 | **RFC 8628 §3.5 は RFC 6749 §5.2 のエラーを使い、§5.2 の invalid_grant は「issued to another client」を含む。****以前は CIBA と同じく、照合する前に、状態を返し、ポーリングの時刻を書き換え、承認済みなら記録と認可コードを消していた。** |
| 根拠 | RFC 8628 §3.5 / RFC 6749 §5.2 / #387 |
| テスト | `RT38702_Deviceの別のクライアントはinvalid_grantで正規のクライアントは影響を受けない` |

**手順**

1. 機器 : Device_Client が POST /device_authz で device_code を得る
1. 承認の前に、別のクライアントが、その device_code でトークンを要求する
1. 続けて、正規のクライアントがポーリングする
1. 利用者 : user_code を入力して許可する
1. 承認の後に、別のクライアントが、その device_code でトークンを要求する
1. 正規のクライアントがポーリングする（記録と認可コードが残っている）

**検証（合否を判定する）**

- invalid_grant（authorization_pending を返さない）
- authorization_pending（slow_down にならない ＝ 別のクライアントの要求は、ポーリングの時刻を書き換えていない）
- invalid_grant
- トークンを出さない
- access_token が返る

## RT-388.1 CIBA の署名した要求の寿命が 60 分を超える（exp が nbf から 70 分先・nbf が 70 分前）なら、invalid_request で断る

| | |
|---|---|
| 観点 | **FAPI-CIBA は、署名した認証要求に nbf・exp を求め、寿命を 60 分以内に限ることを求める。****以前は exp が過ぎていないこと・nbf が先でないことだけを見ていた**（適合性テストの ensure-request-object-exp-is-70-minutes-in-future-fails・nbf-is-70-minutes-in-past-fails）。 |
| 根拠 | FAPI-CIBA ID1 §5.2.2 / CIBA Core §13 / #388 |
| テスト | `RT38801_CIBAの要求の寿命が60分を超えるなら断る` |

**手順**

1. exp が nbf から 70 分先（nbf は今）
1. nbf が 70 分前（exp は 5 分先）

**検証（合否を判定する）**

- exp が 70 分先 : auth_req_id を返さない（利用者へ通知しない）
- exp が 70 分先 : HTTP 400
- exp が 70 分先 : invalid_request
- exp が 70 分先 : 断る理由は寿命
- nbf が 70 分前 : auth_req_id を返さない（利用者へ通知しない）
- nbf が 70 分前 : HTTP 400
- nbf が 70 分前 : invalid_request
- nbf が 70 分前 : 断る理由は寿命

## RT-388.2 CIBA の署名した要求の寿命がちょうど 60 分なら寿命では断らず、60 分 1 秒なら invalid_request で断る

| | |
|---|---|
| 観点 | **FAPI-CIBA は寿命を「60 分以内」に限る**（60 分ちょうどは許す）。**境界の取り違え（< と <=）を測る。** 60 分ちょうどの要求は、寿命の後の確かめ（端末の登録など）で止まってよい。 |
| 根拠 | FAPI-CIBA ID1 §5.2.2 / #388 |
| テスト | `RT38802_寿命がちょうど60分なら寿命では断らない` |

**手順**

1. 寿命がちょうど 60 分（nbf は今、exp は 3600 秒先）は、寿命では断らない
1. 寿命が 60 分 1 秒（exp は 3601 秒先）は、断る

**検証（合否を判定する）**

- 60 分ちょうど : 寿命では断らない
- 60 分 1 秒 : auth_req_id を返さない（利用者へ通知しない）
- 60 分 1 秒 : HTTP 400
- 60 分 1 秒 : invalid_request
- 60 分 1 秒 : 断る理由は寿命

## RT-389.1 **SAML2 の応答の Audience は、要求の Issuer（SP の entityID）と一致し、ACS の URL ではない。Recipient は ACS の URL**

| | |
|---|---|
| 観点 | **SAML Profiles §4.1.4.2 は、bearer の確認を持つアサーションの AudienceRestriction に、SP の一意の識別子（entityID）を入れることを求める。****以前は ACS の URL を入れていた**ので、Audience を entityID と照合する SP とは通らなかった。 |
| 根拠 | SAML Profiles §4.1.4.2 / #389 |
| テスト | `RT38901_SAML2の応答のAudienceはSPのentityID` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- StatusCode
- Audience は、要求の Issuer（SP の entityID）
- Audience は ACS の URL ではない
- Recipient（ACS の URL）は在る

## RT-390.1 署名した要求で、NCName の形でない ID を、応答の InResponseTo に使わない

| | |
|---|---|
| 観点 | **要求の `ID` は送る側が決め、署名の検証より前に取り出され、IdP が署名する応答に入る。****Open棟梁 の部品は値を文字列の置換で埋め込む**ので、**XML として意味のある文字を含む `ID` で、応答の構造が変わっていた。****`ID` は `xs:ID`（NCName）なので、形の合わないものは検証の失敗とし、応答に使わない**（#390）。 |
| 根拠 | SAML Core 1.3.4 / SAML Core 3.2.2 / #390 |
| テスト | `RT39001_NCNameでないIDを応答に使わない` |

**手順**

1. 対照：NCName の ID（`_`・`.`・`-` を含む）は通り、InResponseTo に返る
1. 引用符と空白を含む ID は Requester で、応答の構造が変わらない
1. `<`・`&` を含む ID も Requester で、応答を読める
1. 数字で始まる ID・`:` を含む ID も NCName ではないので、Requester

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- StatusCode
- InResponseTo（送った要求の ID）
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答のどの要素にも、属性が増えていない（構造が変わらない）
- StatusCode
- InResponseTo に送った ID を入れない
- エラー応答に Assertion を入れない
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答のどの要素にも、属性が増えていない（構造が変わらない）
- StatusCode
- InResponseTo に送った ID を入れない
- エラー応答に Assertion を入れない
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答のどの要素にも、属性が増えていない（構造が変わらない）
- StatusCode
- InResponseTo に送った ID を入れない
- エラー応答に Assertion を入れない
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答のどの要素にも、属性が増えていない（構造が変わらない）
- StatusCode
- InResponseTo に送った ID を入れない
- エラー応答に Assertion を入れない

**補足**

- **鍵の無い SP の要求を、署名を確かめずに通す扱いは続ける**（#390 の決め）。**要求から取った値（`ID`）の形を確かめる**ことで、応答に入る値を絞る。**`nameID`・ACS の URL を DOM の API で入れる直しは、Open棟梁 の側で行う。**

## RT-390.2 鍵を登録した SP の、署名の無い要求（エラー応答の経路）でも、NCName の形でない ID を使わない

| | |
|---|---|
| 観点 | **署名の検証に失敗しても、IdP は要求の `ID` を `InResponseTo` に入れた、署名したエラー応答を返す**（`AccountController.Saml2` の Error Response の枝）。**`ID` は検証の前に取り出される**ので、**鍵を登録した SP でも当たっていた**（#390）。 |
| 根拠 | SAML Core 1.3.4 / SAML Core 3.2.2 / #390 |
| テスト | `RT39002_エラー応答でもNCNameでないIDを使わない` |

**手順**

1. 引用符と空白を含む ID で、署名の無い要求を送る

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答のどの要素にも、属性が増えていない（構造が変わらない）
- StatusCode
- InResponseTo に送った ID を入れない
- エラー応答に Assertion を入れない

**補足**

- **NCName の ID なら、エラー応答の `InResponseTo` に返る**（`SA-5.1`・`SA-5.4`）。

## RT-390.3 NameID（EmailAddress の形式の利用者のメアド）に < や & を含むなら、アサーションを作らず Responder を返す

| | |
|---|---|
| 観点 | **Open棟梁 の部品は、NameID を文字列の置換で要素の中に埋め込む。****EmailAddress の形式では利用者のメアドがそのまま入り、net10.0 版の `[EmailAddress]` は `<` を通す。****`<`・`&` を含む値は、アサーションの構造を変えるか XML を壊すので、アサーションを作らない**（#390）。**エスケープはしない**（部品が値を DOM の API で入れるようになったとき、二重になるため）。 |
| 根拠 | SAML Core 3.2.2.2 / #390 |
| テスト | `RT39003_NameIDにマークアップの文字を含むならアサーションを作らない` |

**手順**

1. メアドに `<` を含む利用者を作る（受けない版は `&` にする）
1. EmailAddress の形式で要求する

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- 応答を XML として読める
- 応答に、要素が増えていない（構造が変わらない）
- StatusCode
- Assertion を入れない

**補足**

- **ほかの形式（Unspecified の `user.Id`・Persistent の PPID）は、サーバが作る値**なので当たらない。**値を DOM の API で入れる直しは、Open棟梁 の側で行う。**

## RT-391.1 **自己テストの SP の 2 通りの SAML2 の要求（Redirect・POST）に、送った先と同じ Destination が入る**

| | |
|---|---|
| 観点 | **SAML Bindings §3.4.5.2（Redirect）・§3.5.5.2（POST）は、署名した要求の Destination を、送り先の URL にすることを求める（MUST）。****以前は Open棟梁 の従来の版（OpenTouryo#693 で Obsolete）を使い、Destination を入れていなかった。** |
| 根拠 | SAML Bindings §3.4.5.2 / §3.5.5.2 / #391 |
| テスト | `RT39101_自己テストのSPの要求のDestinationは送った先と同じ` |

**手順**

1. submit.Saml2RedirectPostBinding（要求は Redirect）
1. submit.Saml2PostPostBinding（要求は POST）

**検証（合否を判定する）**

- Destination が、要求を送った先と同じ
- Destination が、要求を送った先と同じ

## RT-392.1 署名の無い要求でも、Destination が受けた口と違えば捨てる（エラー画面）。合う・無い Destination なら、署名を確かめられないので Requester のエラー応答

| | |
|---|---|
| 観点 | **SAML Core 3.2.1 は、署名の有無によらず、Destination が在れば受けた場所と照合し、違えば要求を捨てることを求める（MUST）。** **以前は照合していなかった**（#392）。**Destination の照合は、署名の確かめより前に行う**（違えば捨てる）。**照合を通った署名の無い要求は、署名を確かめられないので Requester で断る**（#400。以前は、鍵を登録していない SP の要求を通していた）。 |
| 根拠 | SAML Core 3.2.1 / #392 / #400 |
| テスト | `RT39201_署名の無い要求でも違うDestinationは捨てる` |

**手順**

1. Destination が受けた口と同じなら、照合は通り、署名が無いので Requester（#400）
1. Destination が無ければ、照合は通り、署名が無いので Requester（#400）
1. Destination が受けた口と違えば、捨てる（SP へ応答を返さない）
1. 空の Destination も、受けた場所を指さないので、捨てる

**検証（合否を判定する）**

- SP へ応答を返す（捨てない）
- StatusCode（署名を確かめられない）
- SP へ応答を返す（捨てない）
- StatusCode（署名を確かめられない）
- 500 にしない
- SP へ応答を返さない（捨てる）
- エラー画面が開く
- 500 にしない
- SP へ応答を返さない（捨てる）
- エラー画面が開く

## RT-392.2 鍵を登録した SP の署名した要求（Redirect）は、Destination が無いか受けた口と違えば捨てる（エラー画面）

| | |
|---|---|
| 観点 | **SAML Bindings 3.4.5.2 は、署名した要求の Destination に送り先の URL を入れ、受け手は受けた場所と一致することを確かめることを求める（MUST）。****以前は照合していなかった**ので、別の IdP 宛ての署名した要求を、この IdP で使えた（#392）。 |
| 根拠 | SAML Bindings §3.4.5.2 / SAML Core 3.2.1 / #392 |
| テスト | `RT39202_署名した要求はDestinationが無いか違えば捨てる` |

**手順**

1. 対照：署名して、Destination が受けた口と同じなら、通る（署名を検証できている）
1. 署名して、Destination が無ければ、捨てる
1. 署名して、Destination が受けた口と違えば、捨てる
1. 署名しないで、Destination が受けた口と違えば、署名の検証の失敗（Requester）ではなく、捨てる

**検証（合否を判定する）**

- SP へ応答を返す
- StatusCode
- 500 にしない
- SP へ応答を返さない（捨てる）
- エラー画面が開く
- 500 にしない
- SP へ応答を返さない（捨てる）
- エラー画面が開く
- 500 にしない
- SP へ応答を返さない（捨てる）
- エラー画面が開く

**補足**

- **同梱の自己テストと ID 連携の SP は、Destination を入れて署名する**（#391。`RT-391.1`・`SA-6.1`）ので、**流れは従来どおり通る**（`SA-1.*`・`SA-6.*`）。

## RT-394.1 **署名の alg を登録していない FAPI の登録（fapi1）の access_token・id_token・JARM は ES256 で署名され、JWKS で検証できる。FAPI でない登録は RS256 のまま**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §8.6 は PS256 か ES256 を、FAPI 2.0 Security Profile §5.4.1 は PS256・ES256・EdDSA を求め、RS256 を認めない。****以前は FAPI の登録も、登録が無ければ RS256 だった**（#370 で見送った。OpenTouryo#695 で RP 側の検証が直った）。**FAPI でない登録の既定は RS256**（OIDC Core・JARM §3）。 |
| 根拠 | FAPI 1.0 Advanced §8.6 / FAPI 2.0 Security Profile §5.4.1 / #394 |
| テスト | `RT39401_algを登録していないFAPIの登録はES256で署名する` |

**手順**

1. fapi1 : 認可コード（PKCE・private_key_jwt）を引き換える
1. fapi1 : JARM（response_mode=query.jwt）
1. 対照 : FAPI でない登録（normal）は RS256 のまま

**検証（合否を判定する）**

- fapi1 の access_token : alg
- fapi1 の access_token : 署名を JWKS で検証できる
- fapi1 の id_token : alg
- fapi1 の id_token : 署名を JWKS で検証できる
- fapi1 の JARM : alg
- fapi1 の JARM : 署名を JWKS で検証できる
- normal の access_token : alg
- normal の access_token : 署名を JWKS で検証できる
- normal の id_token : alg
- normal の id_token : 署名を JWKS で検証できる

## RT-395.1 **client_assertion は PS256 でも通る（fapi2 の登録）。fapi2 の登録の RS256 は invalid_client。JWK の alg が RS256 の鍵の PS256 も invalid_client。Discovery は PS256 を広告する**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §8.6 は、クライアントも認可サーバも PS256 か ES256 を使うことを求める**（FAPI 2.0 Security Profile §5.4.1 も同じ）。**以前は RS256・ES256 だけを受け**、PS256 の FAPI のクライアントは認証できなかった。**FAPI の登録は RS256 を断る**（Request Object と同じ。#370）。**1 つの鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1。#552）ので、**JWK の alg が RS256 の鍵（FAPI でない登録）では、PS256 を断る**（以前は通っていた。FAPI でない登録の PS256 は `RT-552.1` で測る）。 |
| 根拠 | FAPI 1.0 Advanced §8.6 / FAPI 2.0 Security Profile §5.4.1 / RFC 7523 §2.2 / RFC 8725 §3.1 / #395 / #552 |
| テスト | `RT39501_client_assertionでPS256を受けfapi2の登録のRS256は断る` |

**手順**

1. FAPI でない登録（JWK の alg が RS256 の鍵）: PS256 のアサーション（鍵の alg と違う。#552）
1. fapi2 の登録 : PS256 のアサーション（aud は issuer）
1. fapi2 の登録 : RS256 のアサーション（FAPI は RS256 を認めない）
1. Discovery の広告

**検証（合否を判定する）**

- 認証が通らない（HTTP 401）
- 認証が通る（HTTP 200）
- invalid_client
- token_endpoint_auth_signing_alg_values_supported に PS256 が在る

## RT-395.2 **CIBA の署名した要求（request）は、PS256（RSA の鍵）でも ES256（EC の鍵）でも受け付け（auth_req_id が返る）、RS256 は断る。Discovery は PS256・ES256 を広告する**

| | |
|---|---|
| 観点 | **FAPI-CIBA ID1 §7.10 は、PS256 か ES256 を求める**（§7.6 は FAPI 1.0 Advanced §8.6 に従うとする）。**以前は ES256 だけを受けていた**（使っていた版の `RequestObject.VerifyCiba` が ES256 に固定）。**検証鍵は、ヘッダの alg と登録の鍵（PS256 は RSA、ES256 は EC）で決める。** |
| 根拠 | FAPI-CIBA ID1 §7.10 / CIBA Core 1.0 §7.1.1 / #395 |
| テスト | `RT39502_CIBAの署名した要求でPS256を受けRS256は断る` |

**手順**

1. PS256 で署名した要求（受け付ける）
1. ES256 で署名した要求（同じクライアント。EC の鍵で検証する）
1. RS256 で署名した要求（FAPI-CIBA は RS256 を認めない）
1. Discovery の広告

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- auth_req_id が返る
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- auth_req_id が返る
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- auth_req_id を返さない
- invalid_request
- backchannel_authentication_request_signing_alg_values_supported

## RT-398.1 **/token の client_credentials は、client_assertion の aud にトークン エンドポイントの URL を受けず（invalid_client）、issuer なら通る**

| | |
|---|---|
| 観点 | **RFC 10070 §4 は、クライアント認証の JWT の aud を issuer の唯一の値に限り、トークン エンドポイントの URL を audience にすることを禁じた**（認可サーバは、そうでない JWT を断らなければならない）。**以前は、fapi2 以外の登録でトークン エンドポイントの URL も受けていた**（#294）。 |
| 根拠 | RFC 10070 §4 / #398 |
| テスト | `RT39801_tokenのclient_credentialsはaudにissuerだけを受ける` |

**手順**

1. aud = トークン エンドポイントの URL
1. 対照：aud = issuer（同じクライアント・同じ鍵）

**検証（合否を判定する）**

- invalid_client
- HTTP 401
- トークンを出さない
- トークンが返る

## RT-398.2 **/token の CIBA のグラントは、client_assertion の aud に issuer とトークン エンドポイントの URL を受ける。CIBA の口・PAR の口の URL は受けない**

| | |
|---|---|
| 観点 | **CIBA の流れは以前のまま**（RFC 10070 は CIBA を直接の対象にしていない。#398 で人と決めた）。**ほかのグラントは issuer だけ**（RT-398.1）。**知らない auth_req_id で測る**：クライアント認証を通れば invalid_grant（CIBA Core 1.0 §11）、通らなければ invalid_client。 |
| 根拠 | CIBA Core 1.0 §11 / RFC 10070 §4 / #398 |
| テスト | `RT39802_tokenのCIBAのグラントはaudにトークンエンドポイントのURLも受ける` |

**手順**

1. aud = issuer（クライアント認証を通る）
1. aud = トークン エンドポイントの URL（クライアント認証を通る）
1. aud = CIBA の口の URL（/token では受けない）
1. aud = PAR の口の URL

**検証（合否を判定する）**

- invalid_grant（知らない auth_req_id。invalid_client ではない）
- invalid_grant（知らない auth_req_id。invalid_client ではない）
- invalid_client
- invalid_client

## RT-399.1 動的登録の `request_uris` は、管理画面で開いて保存しても残る。フォームに `RequestUris` を足して送っても、値は変わらない

| | |
|---|---|
| 観点 | **画面の保存は行を丸ごと書き換える**ので、**フォームに欄の無い列は、現行の行から持ち越さないと消える**（`RT-307.28` の EC の鍵、`RT-364.4` の `sector_identifier_uri` と同じ形）。**`request_uris` は OP が取りに行く先なので、入るのは動的登録で行き先を確かめた値だけ**（#374）。**フォームの値は受けない。** |
| 根拠 | OIDC Registration 1.0 §2 / #374 / #399 |
| テスト | `RT39901_request_urisは管理画面で保存しても残る` |

**手順**

1. request_uris を付けて登録する
1. 管理画面で開き、そのまま保存して、管理 API で読み直す
1. 欄の無い RequestUris をフォームに足して保存しても、値は変わらない

**検証（合否を判定する）**

- 画面には request_uris の欄が無い
- HTTP の状態は 200（registration_access_token も残る）
- **画面で保存しても request_uris が残る**
- **フォームの値は入らない**
- **登録した値は残る**

**補足**

- **#399 の testcase の分析で、`request_uris` の持ち越しを測るテストが無いと分かって足した**（EC の鍵と `sector_identifier_uri` は測っていた）。

## RT-400.1 **鍵を登録していない SP の、署名の無い要求は、登録済みの ACS URL へ Requester のエラー応答を返す（アサーションを入れない）**

| | |
|---|---|
| 観点 | **メタデータの WantAuthnRequestsSigned=true は、この IdP が受ける AuthnRequest に署名を求めることを示す。****以前は、鍵を登録していない SP の要求を、署名を確かめずに通していた**（振る舞いと広告が食い違っていた）。**署名を確かめられない要求は、署名の検証に失敗した要求と同じく断る**（#400）。 |
| 根拠 | SAML Metadata（IDPSSODescriptor の WantAuthnRequestsSigned） / #400 |
| テスト | `RT40001_鍵を登録していないSPの署名の無い要求は断る` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- 登録済みの ACS URL へ応答を返す
- StatusCode（署名を確かめられない要求は断る）
- アサーション（NameID）を入れない
- InResponseTo（送った要求の ID）

## RT-403.1 PAR・/ros に預けた Request Object の中の日付の形の state（UTC・時差付き）が、/authorize の応答（prompt=none の login_required）で預けた値のまま返る

| | |
|---|---|
| 観点 | **state は、受けた値をそのまま返す。****以前は、日付の形の文字列が JSON の読み方で Date になり、書式の変わった文字列（11/18/2026 10:00:00）で返っていた**（OpenTouryo#662）。 |
| 根拠 | RFC 6749 §4.1.2.1 / #403 |
| テスト | `RT40301_預けたRequestObjectの日付の形のstateが応答で書き換わらない` |

**手順**

1. PAR：state=2026-11-18T10:00:00Z
1. PAR：state=2026-11-18T10:00:00+05:30
1. /ros：state=2026-11-18T10:00:00-03:00

**検証（合否を判定する）**

- PAR（2026-11-18T10:00:00Z） : HTTP 201
- PAR（2026-11-18T10:00:00Z） : 応答の state
- PAR（2026-11-18T10:00:00+05:30） : HTTP 201
- PAR（2026-11-18T10:00:00+05:30） : 応答の state
- /ros : request_uri を返す
- /ros : 応答の state

## RT-404.1 PAR・/ros に、生の UTF-8 で日本語の state を書いた Request Object を預け、/authorize の応答（prompt=none の login_required）で預けた値のまま返る

| | |
|---|---|
| 観点 | **JWT の Claims Set は UTF-8 で表す。** state は受けた値をそのまま返す。**以前は PAR だけが us-ascii で読み、ASCII でない文字が「?」に変わっていた。** |
| 根拠 | RFC 7519 §7.1 / RFC 7519 §7.2 / RFC 6749 §4.1.2.1 / #404 |
| テスト | `RT40401_生のUTF8のRequestObjectの日本語のstateをPARが書き換えない` |

**手順**

1. PAR
1. 対照：/ros

**検証（合否を判定する）**

- PAR : HTTP 201
- PAR : 応答の state
- /ros : 応答の state

## RT-405.1 動的登録の `jwks_uri` が**リダイレクト（302）を返す**と、追わずに読めないとして `400` ＋ `invalid_client_metadata` で断る。**同じ JWK Set を、リダイレクトの先の URL で登録すれば通る**

| | |
|---|---|
| 観点 | **クライアントが登録した `jwks_uri` は、専用の HttpClient（リダイレクトを追わず、net10.0 版は接続の時点のアドレスも判定する）で取りに行く。****以前は共有の HttpClient で取りに行き、リダイレクトを追っていた**（取りに行く前に判定した後で、別の行き先に移れた）。 |
| 根拠 | 設計：OutboundUrlPolicy の remarks / #376 / #405 |
| テスト | `RT40501_リダイレクトするjwks_uriは追わずに断る` |

**手順**

1. 足場の確かめ：リダイレクトの URL は 302 を返し、先は同じ JWK Set の URL
1. リダイレクトを返す jwks_uri で登録する
1. 対照：同じ JWK Set を、リダイレクトの先の URL で登録すれば通る

**検証（合否を判定する）**

- HTTP の状態は 302
- 先は JWK Set の URL
- HTTP の状態は 400
- error は invalid_client_metadata
- 断る理由は「読めない」
- HTTP の状態は 201

## RT-408.1 鍵を `jwks_uri` だけで登録したクライアントの、署名した Request Object を、`jwks_uri` の鍵で検証して受ける（外部の `request_uri`（`/ros` と同じ検証）と、PAR の `request`）。`jwks_uri` に無い鍵・署名が合わないものは断る

| | |
|---|---|
| 観点 | **`jwks_uri` は、クライアントが要求の署名に使う鍵の置き場所である**（OIDC Registration 1.0 §2）。**Request Object の署名は、クライアントの鍵で検証する**（RFC 9101 §6.2）。**以前は登録の列（`jwks`）の鍵しか見ず、`jwks_uri` のクライアントの Request Object を検証できなかった**（クライアント認証は `jwks_uri` を見ていた）。 |
| 根拠 | OIDC Registration 1.0 §2 / RFC 9101 §6.2 / #408 |
| テスト | `RT40801_jwks_uriの鍵でRequest_Objectを検証する` |

**手順**

1. 鍵を jwks_uri だけで登録する（jwks は登録しない）
1. 外部の request_uri（/ros と同じ検証）
1. PAR の request（クライアント認証も jwks_uri の鍵）
1. jwks_uri に無い鍵（EC の鍵。jwks_uri には RSA の鍵だけを置いた）で署名したものは断る
1. jwks_uri の鍵と同じ種類（RS256）でも、署名が合わないものは断る（候補はあるが、どれでも検証できない）

**検証（合否を判定する）**

- 外部の request_uri : 認可コードが返る
- 外部の request_uri : state は Request Object の値
- PAR : HTTP 201 で預かる
- PAR : request_uri が返る
- 外部の request_uri : jwks_uri に無い鍵 : code を返さない
- 外部の request_uri : jwks_uri に無い鍵 : エラー画面に invalid_request_object が出る
- PAR : jwks_uri に無い鍵 : HTTP 400 で断る
- PAR : jwks_uri に無い鍵 : request_uri を返さない
- 外部の request_uri : 署名が合わない : code を返さない
- 外部の request_uri : 署名が合わない : エラー画面に invalid_request_object が出る
- PAR : 署名が合わない : HTTP 400 で断る
- PAR : 署名が合わない : error

## RT-408.2 鍵を `jwks_uri` だけで登録した fapi_ciba のクライアントの、CIBA の署名した要求（`/ciba_authz` の `request`）を、`jwks_uri` の鍵で検証して先へ進む（居ない利用者を指すので `unknown_user_id`。`invalid_client`・検証の失敗にならない）。`jwks_uri` に無い鍵・署名が合わないものは `invalid_request`

| | |
|---|---|
| 観点 | **CIBA の署名した要求は、クライアントの鍵で検証する**（CIBA Core 1.0 §7.1.1）。**`jwks_uri` はクライアントの鍵の置き場所である**（OIDC Registration 1.0 §2）。**以前は、列の鍵が無ければ `invalid_client` で断っていた。** |
| 根拠 | CIBA Core 1.0 §7.1.1 / OIDC Registration 1.0 §2 / #408 |
| テスト | `RT40802_jwks_uriの鍵でCIBAの署名した要求を検証する` |

**手順**

1. kid 付きの署名した要求を送る（控えに無い kid なので、OP は jwks_uri を取りに行く）
1. jwks_uri に無い鍵（RSA の鍵。写し元の列の鍵で、この登録には無い）で署名した PS256 の要求は断る
1. jwks_uri の鍵と同じ種類（ES256・同じ kid）でも、署名が合わないものは断る

**検証（合否を判定する）**

- 署名を検証して先へ進む（居ない利用者なので unknown_user_id）
- jwks_uri に無い鍵 : invalid_request で断る
- 署名が合わない : invalid_request で断る

## RT-410.1 鍵を `jwks_uri` だけで登録したクライアントの、JWT Bearer グラントの `assertion`（RS256・PS256）を、`jwks_uri` の鍵で検証してトークンを出す。`jwks_uri` に無い鍵（ES256）・署名が合わないものは `invalid_client`

| | |
|---|---|
| 観点 | **`assertion` は、発行者（iss）の鍵で署名を検証する**（RFC 7523 §3 の 9）。**`jwks_uri` はクライアントの鍵の置き場所である**（OIDC Registration 1.0 §2）。**以前は列の RSA の鍵だけで RS256 だけを受け、`jwks_uri` の鍵を使わなかった**（`client_assertion`・Request Object・CIBA の要求は `jwks_uri` を見る。#408）。**1 つの RSA の鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1。#552）ので、**alg ごとに、JWK の alg がその alg の鍵を置いた登録で測る。** |
| 根拠 | RFC 7523 §3 / OIDC Registration 1.0 §2 / #410 |
| テスト | `RT41001_jwks_uriの鍵でJWT_Bearerのassertionを検証する` |

**手順**

1. 鍵（RSA）を jwks_uri だけで登録する（JWK の alg が RS256 の登録と、PS256 の登録。#552）
1. RS256・PS256 の assertion（jwks_uri の RSA の鍵。JWK の alg がその alg の登録）でトークンが出る
1. jwks_uri に無い鍵（EC の鍵）・署名が合わないものは invalid_client

**検証（合否を判定する）**

- RS256 : access_token が返る
- PS256 : access_token が返る
- jwks_uri に無い鍵（ES256） : access_token を返さない
- jwks_uri に無い鍵（ES256） : error
- 署名が合わない（RS256） : access_token を返さない
- 署名が合わない（RS256） : error

## RT-410.2 JWT Bearer グラントの `assertion` は、列の鍵（RSA・EC）で、PS256・ES256 も受けてトークンを出す。署名が合わないものは `invalid_client`

| | |
|---|---|
| 観点 | **受ける JWT ごとに alg の扱いをそろえる**（`client_assertion` は RS256・PS256・ES256。#395）。**ヘッダの alg と鍵の種類が食い違う鍵では検証しない**（RFC 8725 §3.1）。**以前は RS256 だけ**だった。**1 つの RSA の鍵は 1 つの alg でだけ使う**（RFC 8725 §3.1。#552）ので、**JWK の alg が PS256 の鍵を持つ登録で測る**（`TestClient` の鍵の alg は RS256）。 |
| 根拠 | RFC 7523 §3 / RFC 8725 §3.1 / #410 |
| テスト | `RT41002_JWT_BearerのassertionはPS256とES256も受ける` |

**手順**

1. PS256（RSA の鍵）・ES256（EC の鍵）の assertion でトークンが出る
1. 署名が合わないもの（ES256）は invalid_client

**検証（合否を判定する）**

- PS256 : access_token が返る
- ES256 : access_token が返る
- 署名が合わない（ES256） : access_token を返さない
- 署名が合わない（ES256） : error

## RT-412.1 CIBA の署名した要求の nbf が 5 秒先なら要求の確かめを通り、90 秒先なら invalid_request で断る

| | |
|---|---|
| 観点 | **認可サーバは、時計のずれを見込んで、nbf が 0〜10 秒先の JWT を受け、60 秒より先のものを断る。****以前は、部品（VerifyCiba）が受けた要求を、MPAS の自前の確かめが許容幅なしで断っていた**（OpenTouryo#689 の取り込み）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 7519 §4.1.5 / #412 |
| テスト | `RT41201_CIBAの要求のnbfが許容幅の中なら受ける` |

**手順**

1. nbf が 5 秒先（exp は 5 分先）は、nbf では断らない
1. nbf が 90 秒先（exp は 5 分先）は、断る

**検証（合否を判定する）**

- 5 秒先 : 要求の確かめを通る（auth_req_id か、その先の access_denied）
- 90 秒先 : auth_req_id を返さない（利用者へ通知しない）
- 90 秒先 : HTTP 400
- 90 秒先 : invalid_request

## RT-413.1 PAR の request_uri の認可要求を、サインインしないまま 2 回送り、2 回目でサインインすると、認可コードが返ってトークンに引き換えられる。その後は同じ request_uri を使えない

| | |
|---|---|
| 観点 | **request_uri の使い切りは、認可を終えた時点で効かせる。** サインインの画面を出しただけで使い切りにすると、**利用者がサインインの画面を開き直したり、ブラウザが URL を先読みしたりしただけで、認可できなくなる。****一方で、認可を終えた後は使えない**（RT-188.4 と同じ）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 NOTE 3 / RFC 9126 §4 / #413 |
| テスト | `RT41301_サインインの前に使い回したrequest_uriで認可できる` |

**手順**

1. PAR に認可要求を預け、request_uri を受け取る
1. サインインしないまま、その request_uri で認可要求を送り、サインインの画面を開く（サインインはしない）
1. 同じ request_uri で認可要求をもう一度送り、今度はサインインの画面からサインインする（ReturnUrl で認可要求へ戻る）
1. 認可コードをトークンに引き換える
1. 認可を終えた後に、同じ request_uri をもう一度送る

**検証（合否を判定する）**

- 1 回目 : サインインの画面へ送られる（request_uri を断らない）
- 1 回目 : 認可コードもエラーも返さない
- 1 回目 : サインインの画面が開く
- 2 回目 : サインインの画面へ送られる（request_uri を断らない）
- 2 回目 : 認可コードもエラーも返さない
- サインインの後、預けた要求の認可要求へ戻る
- 同意の画面が出る（prompt=consent を預けた）
- 認可コードが返る
- 預けた state が返る
- トークンの応答 : HTTP 200
- access_token が返る
- 認可を終えた後は、認可コードを返さない

**観測（判定しない）**

- 認可を終えた後の返り方
  - 消した後は「存在しない request_uri」と同じ扱いになる（RT-362.3）。返し方は記録するだけで、判定しない。

## RT-413.2 PAR に預けた要求を同意の画面で拒否すると、redirect_uri へ access_denied を返す。その後に同じ request_uri を送ると、invalid_request_uri のエラー画面になる

| | |
|---|---|
| 観点 | **PAR で預けた要求でも、拒否は access_denied で返す**（RT-272.6 は、預けない要求で測っている）。**拒否も認可の結果なので、RP へ返した時点で request_uri を使い切る**（#420）。**以前は成功の応答を作ったときだけ消しており、拒否の後も、期限まで同じ request_uri でやり直せた**（#413 で観測した）。 |
| 根拠 | RFC 6749 §4.1.2.1（access_denied）/ RFC 9126 §4・§7.3 / #413 / #420 |
| テスト | `RT41302_PARの要求を拒否するとaccess_denied` |

**手順**

1. PAR に認可要求を預け、request_uri を受け取る
1. その request_uri で認可要求を送り、同意の画面で「拒否」を押す
1. 拒否した後に、同じ request_uri をもう一度送る

**検証（合否を判定する）**

- 同意の画面が出る
- リダイレクトで返る
- エラーは access_denied
- 預けた state が返る
- 認可コードは発行されない
- 拒否した後 : 認可コードを返さない
- 拒否した後 : 同意の画面を出さない（request_uri を使い切っている）
- 拒否した後 : invalid_request_uri のエラー画面になる（RP へ返さない）

## RT-420.1 PAR に prompt=none を預け、サインインしていない状態で認可要求を送ると、redirect_uri へ login_required を返す。その後に同じ request_uri を送ると、invalid_request_uri のエラー画面になる

| | |
|---|---|
| 観点 | **拒否に限らず、redirect_uri へエラーを返した時点で、その認可は終わっている**ので、request_uri を使い切る。**RP がやり直すなら、預け直す**（クライアントは request_uri を 1 回だけ使う。RFC 9126 §4 の MUST）。 |
| 根拠 | RFC 9126 §4・§7.3 / FAPI 2.0 Security Profile §5.3.2.2 NOTE 3 / OIDC Core 1.0 §3.1.2.6（login_required）/ #420 |
| テスト | `RT42001_エラーを返した後のrequest_uriは使えない` |

**手順**

1. PAR に prompt=none の認可要求を預け、request_uri を受け取る
1. サインインしないまま、その request_uri で認可要求を送る
1. 同じ request_uri をもう一度送る

**検証（合否を判定する）**

- redirect_uri へ返る
- エラーは login_required
- エラーを返した後 : 認可コードを返さない
- エラーを返した後 : 同意の画面を出さない（request_uri を使い切っている）
- エラーを返した後 : invalid_request_uri のエラー画面になる（RP へ返さない）

## RT-420.2 PAR に預けた要求の request_uri を、別のクライアントの client_id で送るとエラー画面になるが、request_uri は消えず、正しい client_id で送り直すと認可を続けられる

| | |
|---|---|
| 観点 | **エラー画面で止めるときは、RP へ何も返していない**（どちらの redirect_uri も信じない。RT-294.21）。**ここで消すと、要求を取り違えただけで、正しいクライアントの認可まで終わってしまう。****消すのは、redirect_uri へ結果を返したときだけ**（#420）。 |
| 根拠 | RFC 9126 §4 / #420 |
| テスト | `RT42002_エラー画面で止めたときはrequest_uriを消さない` |

**手順**

1. PAR に認可要求を預け、request_uri を受け取る
1. 別のクライアントの client_id と、その request_uri で認可要求を送る
1. 正しい client_id で、同じ request_uri をもう一度送る

**検証（合否を判定する）**

- エラー画面になる（RP へ返さない）
- 同意の画面が出る（request_uri は消えていない）

## RT-420.3 /ros に prompt=none の Request Object を預け、サインインしていない状態で認可要求を送ると、redirect_uri へ login_required を返す。その後に同じ request_uri を送ると、invalid_request_uri のエラー画面になる

| | |
|---|---|
| 観点 | **`/ros`（この OP の独自の口）で預けた request_uri も、PAR と同じ預け先・同じ消し方**なので、エラーを返した時点で使い切る（#420）。 |
| 根拠 | RFC 9126 §4・§7.3 / RFC 9101 §5.2 / #420 |
| テスト | `RT42003_rosで預けたrequest_uriもエラーの後は使えない` |

**手順**

1. /ros に prompt=none の Request Object を預け、request_uri を受け取る
1. サインインしないまま、その request_uri で認可要求を送る
1. 同じ request_uri をもう一度送る

**検証（合否を判定する）**

- redirect_uri へ返る
- エラーは login_required
- エラーを返した後 : 認可コードを返さない
- エラーを返した後 : 同意の画面を出さない（request_uri を使い切っている）
- エラーを返した後 : invalid_request_uri のエラー画面になる（RP へ返さない）

## RT-421.1 認可コードの 2 回目の引き換えは invalid_grant で断り、1 回目で出した access_token（/userinfo）と refresh_token が使えなくなる

| | |
|---|---|
| 観点 | **RFC 6749 §4.1.2**：コードが 2 回以上使われたら、要求を断らなければならず（MUST）、**そのコードに基づいて出したトークンを、できれば失効させるべき（SHOULD）。****コードが漏れて攻撃者が先に引き換えても、正規のクライアントが引き換えを試みた時点で、攻撃者のトークンを止められる。****以前は 2 回目を断るだけで、1 回目のトークンは期限まで使えた。** |
| 根拠 | RFC 6749 §4.1.2 / #421 |
| テスト | `RT42101_認可コードを再利用すると1回目のトークンが使えなくなる` |

**手順**

1. 認可コードを得て、引き換える
1. 同じ認可コードを、もう一度引き換える
1. 1 回目の access_token で /userinfo を呼ぶ
1. 1 回目の refresh_token で更新する

**検証（合否を判定する）**

- access_token に認可の ID（urn:mpas:authorization_id）が在る
- 引き換えた直後は /userinfo が HTTP 200
- HTTP 400 ＋ invalid_grant
- トークンは出ない
- HTTP 401（失効した）
- HTTP 400 ＋ invalid_grant（失効した）

## RT-421.2 認可コードから出した refresh_token で更新した access_token・refresh_token も、そのコードの再利用で使えなくなる

| | |
|---|---|
| 観点 | **更新で出したトークンも「そのコードに基づいて出したトークン」である**（RFC 6749 §4.1.2）。**認可の ID は payload に入り、更新しても引き継がれる**ので、まとめて失効させられる。**refresh_token の一族（FamilyId）も同じ値**で、一族ごと消す（#188 の段階 3 と同じ失効）。 |
| 根拠 | RFC 6749 §4.1.2 / #421 |
| テスト | `RT42102_更新で出したトークンも認可コードの再利用で使えなくなる` |

**手順**

1. 認可コードを引き換え、refresh_token で 1 回更新する
1. 同じ認可コードを、もう一度引き換える
1. 更新で出した access_token と refresh_token を使う

**検証（合否を判定する）**

- 更新した直後は /userinfo が HTTP 200
- HTTP 400 ＋ invalid_grant
- 更新で出した access_token の /userinfo は HTTP 401（失効した）
- 更新で出した refresh_token は HTTP 400 ＋ invalid_grant（失効した）

## RT-421.3 使用済みの認可コードを、別のクライアントが自分の資格情報で出しても invalid_grant で断るだけで、コードを出したクライアントのトークンは失効させない

| | |
|---|---|
| 観点 | **そのクライアントに出したコードではない**ので、再利用（同じコードの 2 回目の引き換え）に当たらない。**別のクライアントの要求で、正規のクライアントのトークンを止められない**ようにする（コードを出したクライアントの照合は、以前から `aud` で行っている）。 |
| 根拠 | RFC 6749 §4.1.2・§4.1.3 / #421 |
| テスト | `RT42103_別のクライアントが使用済みのコードを出しても失効させない` |

**手順**

1. MVC_Sample で認可コードを得て、引き換える
1. 同じ認可コードを、TestClient の資格情報で引き換える
1. MVC_Sample の access_token で /userinfo を呼ぶ

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_grant
- HTTP 200（失効していない）

## RT-421.4 refresh_token を /revoke で失効させると、同じ認可から出した access_token も使えなくなる

| | |
|---|---|
| 観点 | **RFC 7009 §2.1**：refresh_token を失効させるなら、**同じ認可グラントに基づく access_token も無効にすべき（SHOULD）。****以前は refresh_token の一族だけを消し、access_token は期限まで使えた**（`ANALYSIS-IdP.md` の E-13）。**一族の識別子を認可の ID にしたので、同じ仕組みで止められる**（#421）。 |
| 根拠 | RFC 7009 §2.1 / #421 |
| テスト | `RT42104_refresh_tokenを失効させると同じ認可のaccess_tokenも使えなくなる` |

**手順**

1. 認可コードを引き換える
1. refresh_token を /revoke で失効させる
1. 同じ認可の access_token で /userinfo を呼ぶ

**検証（合否を判定する）**

- 失効させる前は /userinfo が HTTP 200
- HTTP 200
- HTTP 401（失効した）

## RT-421.5 使用済みの refresh_token が再び出されたら、一族に加えて、同じ認可から出した access_token（更新の前と後の両方）も使えなくなる

| | |
|---|---|
| 観点 | **使用済みの refresh_token が出されたら、一族ごと失効させる**（漏れたトークンと正規のトークンを見分けられないため。#188 の段階 3）。**以前は一族だけで、access_token は期限まで使えた**（E-13）。**漏れた refresh_token で攻撃者が取った access_token も止める。** |
| 根拠 | RFC 7009 §2.1 / #188 / #421 |
| テスト | `RT42105_使用済みのrefresh_tokenが出されたら同じ認可のaccess_tokenも使えなくなる` |

**手順**

1. 認可コードを引き換え、refresh_token で 1 回更新する
1. 使用済みの（1 回目の）refresh_token で、もう一度更新する
1. 更新の前と後の access_token で /userinfo を呼ぶ
1. 更新で出した refresh_token で更新する

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_grant
- 最初の access_token は HTTP 401（失効した）
- 更新で出した access_token も HTTP 401（失効した）
- HTTP 400 ＋ invalid_grant（一族ごと失効した。#188 から）

## RT-421.6 PKCE を使ったコードの 2 回目の引き換えを、誤った code_verifier で出したら invalid_grant で断るだけで失効させず、正しい code_verifier で出したら失効させる

| | |
|---|---|
| 観点 | **PKCE の確かめは、引き換え（使用済みの印）より前に済む**（RFC 7636 §4.6）。**誤った code_verifier の要求は、コードを使えていない**ので再利用に当たらず、**コードを知るだけの相手に、正規のクライアントのトークンを止めさせない。** |
| 根拠 | RFC 6749 §4.1.2 / RFC 7636 §4.6 / #421 |
| テスト | `RT42106_誤ったcode_verifierでの再利用では失効させない` |

**手順**

1. S256 の code_challenge で認可コードを得て、正しい code_verifier で引き換える
1. 同じコードを、誤った code_verifier で引き換える
1. 同じコードを、正しい code_verifier で引き換える（再利用）

**検証（合否を判定する）**

- HTTP 400 ＋ invalid_grant
- 1 回目の access_token の /userinfo は HTTP 200（失効していない）
- HTTP 400 ＋ invalid_grant
- 1 回目の access_token の /userinfo は HTTP 401（失効した）

## RT-422.1 fapi2 の登録の /par は、openid の有無によらず、redirect_uri の無い要求を invalid_request で断る（付ければ受ける）

| | |
|---|---|
| 観点 | **FAPI 2.0 は、認可サーバに「PAR の要求には redirect_uri を求める」ことを求める**（openid の有無を問わない）。**以前は openid の無い要求を、登録の 1 件で補って受け、認可コードまで出していた**（適合性テストの fapi2-sp-plain-oauth）。openid の要求は、以前から OIDC Core で断っていた。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / OIDC Core 1.0 §3.1.2.1 / #422 |
| テスト | `RT42201_fapi2の登録のPARはredirect_uriの無い要求を断る` |

**手順**

1. openid の無い要求に、redirect_uri を付けて預ける（受ける）
1. openid の無い要求から、redirect_uri を省く
1. openid の要求から、redirect_uri を省く（以前から断る）

**検証（合否を判定する）**

- redirect_uri あり : HTTP 201
- openid 無し・redirect_uri 無し : HTTP 400
- openid 無し・redirect_uri 無し : invalid_request
- openid 無し・redirect_uri 無し : 理由が redirect_uri（error_description）
- openid 無し・redirect_uri 無し : request_uri を返さない
- openid・redirect_uri 無し : HTTP 400
- openid・redirect_uri 無し : invalid_request
- openid・redirect_uri 無し : 理由が redirect_uri（error_description）
- openid・redirect_uri 無し : request_uri を返さない

## RT-422.2 fapi1 の登録は、openid の無い要求でも、/ros・PAR のどちらでも redirect_uri を求める（省くと invalid_request）

| | |
|---|---|
| 観点 | **FAPI 1.0 Baseline は、認可サーバに「認可要求に redirect_uri を求める」ことを求め、経路を限らない**（Advanced §5.2.2 が引き継ぐ）。**認可エンドポイント（/ros に預けた Request Object。fapi1 は署名した Request Object を伴わない要求を断る。#498）では、エラーを登録の redirect_uri へ返す**（登録が 1 件なので、返し先は決まる。RFC 6749 §4.1.2.1）。**PAR では、400 で断り、request_uri を返さない。** |
| 根拠 | FAPI 1.0 Baseline §5.2.2 / FAPI 1.0 Advanced §5.2.2 / RFC 6749 §4.1.2.1 / #422 |
| テスト | `RT42202_fapi1の登録は経路によらずredirect_uriを求める` |

**手順**

1. /ros の Request Object：openid の無い要求に、redirect_uri を付ける（断らない）
1. /ros の Request Object：openid の無い要求から、redirect_uri を省く
1. PAR の request：openid の無い要求から、redirect_uri を省く（S256 の PKCE と JARM は付ける。#383・#381）

**検証（合否を判定する）**

- redirect_uri あり : code が返る
- redirect_uri 無し : code を出さない
- redirect_uri 無し : RP へ invalid_request を返す
- redirect_uri 無し : 理由が redirect_uri（error_description）
- PAR・redirect_uri 無し : HTTP 400
- PAR・redirect_uri 無し : invalid_request
- PAR・redirect_uri 無し : 理由が redirect_uri（error_description）
- PAR・redirect_uri 無し : request_uri を返さない

## RT-422.3 openid の無い要求で redirect_uri を省いたとき、fapi2 の PAR を使わない要求（クエリ）は redirect_uri ではなく PAR の必須で断られ、normal の登録は従来どおり断らない

| | |
|---|---|
| 観点 | **FAPI 2.0 Security Profile §5.3.2.2 の 6 が redirect_uri を求めるのは、PAR の要求だけ**（原典が経路を限るなら、その経路だけにする。#383 と同じ決め）。**fapi2 の PAR を使わない要求は、§5.3.2.2 の 3 で断る**（#497）。**normal の登録は、RFC 6749 §3.1.2.3 のとおり、登録が 1 件なら省ける。** |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / RFC 6749 §3.1.2.3 / #422 / #497 |
| テスト | `RT42203_fapi2のPARを使わない要求はPARの必須で断りnormalは従来どおり省ける` |

**手順**

1. fapi2 の登録（FAPI2_Client。登録の項目では PAR を必須にしていない）。S256 の PKCE を付ける（#366）
1. normal の登録（TestClient）

**検証（合否を判定する）**

- fapi2・クエリ : redirect_uri ではなく、PAR の必須で断られる（invalid_request。#497）
- normal : code が返る（断らない）

## RT-423.1 `tls_client_auth` で認証し、DPoP の証明を添えて認可コードを交換したトークンは、DPoP の鍵だけに縛られ（`cnf.x5t#S256` が無い）、証明書を提示せずに DPoP だけで `/userinfo` を使える

| | |
|---|---|
| 観点 | **mTLS の認証と、証明書に縛ることは、別々に選べる**（RFC 8705 §4）。**証明書に縛るかは登録で決まり、既定は縛らない**（§3.4）。**DPoP は、認証の方法によらず縛れる**（RFC 9449 §1）。**以前は両方に縛り、DPoP だけで呼ぶと 401（「The access token is bound to a client certificate.」）だった。** |
| 根拠 | RFC 8705 §4・§3.4 / RFC 9449 §1・§7.1 / #423 |
| テスト | `RT42301_mTLSで認証しDPoPで縛るトークンはDPoPだけで資源を使える` |

**手順**

1. 証明書で認証し、DPoP の証明を添えて、認可コードを交換する
1. 証明書を提示せずに、DPoP の証明だけで /userinfo を呼ぶ
1. DPoP の証明を添えずに、/userinfo を呼ぶ（縛りが外れていないこと）

**検証（合否を判定する）**

- HTTP 200
- token_type が DPoP
- access_token の cnf に jkt が在る（DPoP の鍵に縛られている）
- access_token の cnf に x5t#S256 が無い（証明書には縛られていない）
- HTTP 200
- sub が返る（利用者の情報が取れている）
- HTTP 401

**補足**

- **DPoP の証明を添えなければ、従来どおり認証した証明書に縛る**（`FA-6.4`・`RT-346.7`・`.12`）。

## RT-423.2 `tls_client_auth` で認証し、DPoP の証明を添えた client_credentials のトークンは、DPoP の鍵だけに縛られる（`cnf.x5t#S256` が無い）

| | |
|---|---|
| 観点 | **client_credentials のトークンは、認可コードとは別の関数（`CreateFromClaims`）で作る**ので、別に測る。**どちらも、縛るものを決めるのは `CheckSenderConstraint` の 1 か所**である。 |
| 根拠 | RFC 8705 §4・§3.4 / RFC 9449 §1・§5 / #423 |
| テスト | `RT42302_mTLSで認証しDPoPで縛るclient_credentialsは証明書に縛られない` |

**手順**

1. 証明書で認証し、DPoP の証明を添えて、client_credentials でトークンを取る

**検証（合否を判定する）**

- HTTP 200
- token_type が DPoP
- access_token の cnf に jkt が在る（DPoP の鍵に縛られている）
- access_token の cnf に x5t#S256 が無い（証明書には縛られていない）

## RT-423.3 `tls_client_certificate_bound_access_tokens` の登録は、DPoP の証明を添えても、従来どおり提示した証明書にも縛る（`cnf.x5t#S256` と `cnf.jkt` の両方）

| | |
|---|---|
| 観点 | **証明書に縛るかは、登録で決まる**（RFC 8705 §3.4）。**登録が求めたなら、DPoP の証明が在っても外さない**（#423 で外すのは、登録が求めていないときだけ）。 |
| 根拠 | RFC 8705 §3.4 / RFC 9449 §6 / #346 / #423 |
| テスト | `RT42303_証明書を必須にした登録はDPoPが在っても証明書にも縛る` |

**手順**

1. 証明書と DPoP の証明を添えて、client_credentials でトークンを取る

**検証（合否を判定する）**

- HTTP 200
- access_token の cnf に jkt が在る（DPoP の鍵に縛られている）
- access_token の cnf の x5t#S256 は、提示した証明書の SHA-256（BASE64URL）

## RT-424.1 **fapi2 の登録は、`private_key_jwt` で認証すれば client_credentials を使える。`aud` は issuer だけを受ける**

| | |
|---|---|
| 観点 | **以前は、client_credentials を normal の登録にしか許していなかった**（`unauthorized_client`）。**FAPI 2.0 Security Profile は、要件が client credentials grant のような他の grant にも使えるように組み立ててあるとする**（§5.3.2.1 の NOTE 2）。**`aud` を issuer だけにすることは、fapi2 に固有の分岐ではない**（normal の登録も同じ。RFC 10070 §4。`RT-398.1`）。**fapi2 の登録が開けた後も、この規則で断られることを対照として見る**（§5.3.2.1 の 8）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 6749 §4.4 / #424 |
| テスト | `RT42401_fapi2の登録はprivate_key_jwtでclient_credentialsを使える` |

**手順**

1. aud = issuer の client_assertion と DPoP の証明で、client_credentials を要求する
1. 対照：aud = トークン エンドポイントの URL（同じクライアント・同じ鍵）

**検証（合否を判定する）**

- HTTP 200
- トークンが返る
- token_type が DPoP
- access_token の cnf に jkt が在る（DPoP の鍵に縛られている）
- access_token の cnf に x5t#S256 が無い（証明書には縛られていない）
- invalid_client
- トークンを出さない

## RT-424.2 **fapi2 の登録は、mTLS（`tls_client_auth`）で認証すれば client_credentials を使える**

| | |
|---|---|
| 観点 | **FAPI 2.0 が認めるクライアント認証は、MTLS と `private_key_jwt`**（§5.3.2.1 の 6）。**`private_key_jwt`（RT-424.1）と同じく開けた。****`tls_client_auth` で認証し、DPoP の証明を添えなければ、認証した証明書に縛る**（RFC 8705 §3。#346・#423）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 8705 §2・§3 / #424 |
| テスト | `RT42402_fapi2の登録はmTLSでclient_credentialsを使える` |

**手順**

1. 証明書で認証して、client_credentials を要求する

**検証（合否を判定する）**

- HTTP 200
- トークンが返る
- access_token の cnf に jkt が無い（DPoP の証明を添えていない）
- access_token の cnf の x5t#S256 は、提示した証明書の SHA-256（BASE64URL）

## RT-424.3 **fapi2 の登録は、client_secret で認証できても、client_credentials のトークンを出さない**（`unauthorized_client`）

| | |
|---|---|
| 観点 | **FAPI 2.0 が認めるクライアント認証は、MTLS と `private_key_jwt` だけ**（§5.3.2.1 の 6）。**#424 で開けたのは、非対称の証明の行だけ**である（`ClientModePolicy`。認可コード・refresh_token の行と同じ形）。**`invalid_client` ではない** ＝ 秘密による認証は通り、その後の登録種別の判定で断られた（RFC 6749 §5.2）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 6749 §5.2 / #424 |
| テスト | `RT42403_fapi2の登録はclient_secretではclient_credentialsを使えない` |

**手順**

1. client_secret で、client_credentials を要求する

**検証（合否を判定する）**

- トークンを出さない
- エラーは unauthorized_client（認証は通っている）

## RT-424.4 **fapi1 の登録は、`private_key_jwt` で認証しても、client_credentials のトークンを出さない**（`unauthorized_client`）

| | |
|---|---|
| 観点 | **#424 で開けたのは fapi2 だけ**（`ClientModePolicy` の `private_key_jwt`・mTLS の行は normal と fapi2）。**FAPI 1.0 Advanced は認可コードの流れを前提にする**ので、fapi1 には開けていない。**`FA-1.1` は fapi1 × `client_secret` を見る**（`Proof.Any` の行）ので、**非対称の証明の行の除外は、ここで見る**（別モデルのレビューの指摘）。 |
| 根拠 | RFC 6749 §5.2 / #424 |
| テスト | `RT42404_fapi1の登録にはclient_credentialsを開けていない` |

**手順**

1. aud = issuer の client_assertion で、client_credentials を要求する

**検証（合否を判定する）**

- トークンを出さない
- エラーは unauthorized_client（認証は通っている）

## RT-425.1 **`openid` の無い client_credentials のトークンで、`/TestResource` は 200（`client_id`・`scope`）。`/userinfo` は今までどおり 403。トークンが無い・壊れたトークンは 401**

| | |
|---|---|
| 観点 | **適合性テストの FAPI 2.0 の `openid=plain_oauth`・client_credentials のプランが呼ぶ資源**（#425）。**`openid` を求めないところだけが `/userinfo` と違う**（OIDC Core 1.0 §5.3 は UserInfo に `openid` を求める）。**断り方は RFC 6750 §3**（トークンが無ければエラー コード無しの 401、壊れていれば `invalid_token`）。 |
| 根拠 | RFC 6750 §3・§3.1 / #425 |
| テスト | `RT42501_openidの無いトークンで資源は200でuserinfoは403` |

**手順**

1. client_credentials（scope=profile）でトークンを取る
1. /TestResource を Bearer で呼ぶ
1. 同じトークンで /userinfo を呼ぶ（今までどおり断る）
1. トークンを付けずに呼ぶ
1. 壊れたトークンで呼ぶ

**検証（合否を判定する）**

- 200
- client_id は、トークンを取ったクライアント
- scope に profile がある
- scope に openid が無い（openid を求めない）
- /userinfo は 403（insufficient_scope）
- 401
- WWW-Authenticate が付く（RFC 6750 §3）
- 401
- invalid_token

## RT-425.2 **DPoP に縛ったトークンは、`/TestResource` で、正しい証明でだけ使える**（`Bearer` で出す・証明なし・別の鍵・`ath` が別のトークン・`htu` が別の口は 401）

| | |
|---|---|
| 観点 | **資源の側の送信者の拘束**（RFC 9449 §7.1）。**照合は `/userinfo` と同じ製品の部品**（`CmnAccessToken.VerifyDPoPBinding`）で、**`htu` は、この口の URL**（`CmnDPoP.EndpointUriOf` に足した。#425）。 |
| 根拠 | RFC 9449 §4.3・§7.1・§7.2 / #425 |
| テスト | `RT42502_DPoPに縛ったトークンは正しい証明でだけ使える` |

**手順**

1. client_credentials で、DPoP の証明を添えてトークンを取る
1. Bearer で出す（証明なし）
1. DPoP スキームだが、証明が無い
1. 別の鍵（RSA）で署名した証明
1. ath が別のトークンの指紋
1. htu が別の口（/userinfo への証明）
1. 正しい証明なら使える

**検証（合否を判定する）**

- 401
- 401
- 401
- 401
- 401
- 200

## RT-426.1 **`post_logout_redirect_uri` を 2 件登録したクライアントで、2 件目（記号）にも 1 件目（512 文字を超える URL）にも戻る。どれとも完全一致しない値には戻さない**

| | |
|---|---|
| 観点 | **§3.1 の `post_logout_redirect_uris` は配列で、§3 は登録値と完全一致しなければ戻してはならない。****以前は 1 本だけ持てた**（#232）。**#426 で `redirect_uri` と同じ空白区切りの n 件にした**（動的登録の値を受けるため）。**1 件目を 512 文字より長くしてある**ので、**列を広げ忘れると 3 方言では保存できないか、2 件目が落ちる。** |
| 根拠 | RP-Initiated Logout 1.0 §3.1 / §3 / #426 |
| テスト | `RT42601_登録したn件のどれかと完全一致すれば戻す` |

**手順**

1. 2 件目（記号。解決後の URL）を指定する
1. 1 件目（512 文字を超える URL）を指定する
1. どれとも完全一致しない値を指定する（並べたまま・1 件目の前方・1 件目の後ろに足したもの）

**検証（合否を判定する）**

- HTTP 302
- 2 件目へ戻す
- HTTP 302
- 1 件目へ戻す
- 登録を並べたままの値 : HTTP 200（確認画面。リダイレクトしない）
- 1 件目の前方（? より前） : HTTP 200（確認画面。リダイレクトしない）
- 1 件目の後ろに足した値 : HTTP 200（確認画面。リダイレクトしない）
- セッションは残っている（勝手にログアウトしない）

## RT-426.2 **動的登録で `post_logout_redirect_uris`（2 件）・`frontchannel_logout_uri`・`backchannel_logout_uri` を登録でき、応答と `GET` で返る。`/end_session` は 2 件目へ戻し、`backchannel_logout_uri` へ `logout_token` が届く。`PUT` で省けば消える**

| | |
|---|---|
| 観点 | **3 つとも OIDC の動的登録のメタデータ**（RP-Initiated Logout 1.0 §3.1・Front-Channel Logout 1.0 §2・Back-Channel Logout 1.0 §2.2）。**以前は「RFC 7591 のメタデータではない」として受けず、黙って捨てていた**（#310）。**原典と合わなかったので受ける**（#426）。**動的登録したクライアントへの通知は、行き先のアドレスを確かめる HttpClient で送る**（`OutboundUrlPolicy`。E2E はループバックを許して起動する）。**`PUT` は全置換**（RFC 7592 §2.2 の MUST：省いた項目は消す要求）。 |
| 根拠 | RP-Initiated Logout 1.0 §3.1 / Back-Channel Logout 1.0 §2.2・§2.5 / Front-Channel Logout 1.0 §2 / RFC 7592 §2.2 / #426 |
| テスト | `RT42602_動的登録でログアウトのURLを登録でき効きPUTで省けば消える` |

**手順**

1. ログアウトの URL を付けて登録する
1. 登録したクライアントでトークンを取り、/end_session で 2 件目へ進む（frontchannel_logout_uri の画面を挟む）
1. backchannel_logout_uri に logout_token が届く（背景で送られるので待つ）
1. ログアウトの URL を省いて PUT する

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答の post_logout_redirect_uris は、送った 2 件
- 応答の frontchannel_logout_uri
- 応答の backchannel_logout_uri
- 応答の backchannel_logout_session_required は true（必ず sid を付ける）
- GET の backchannel_logout_uri も、登録した値
- ログアウトの画面が返る（HTTP 200）
- iframe が、動的登録した frontchannel_logout_uri を開く
- 画面の後に、2 件目（動的登録した値）へ進む
- このクライアント宛ての logout_token が届いた
- PUT は 200
- GET で post_logout_redirect_uris が無い（消えた）
- GET で frontchannel_logout_uri が無い（消えた）
- GET で backchannel_logout_uri が無い（消えた）

## RT-426.3 **動的登録で、フラグメントを持つ `post_logout_redirect_uris`・https でない `frontchannel_logout_uri`・https でない／内部のアドレスを指す `backchannel_logout_uri`・真偽値でない `*_session_required` は `invalid_client_metadata`。https（ループバックは http）でない `post_logout_redirect_uris`、フラグメントを持つ `frontchannel_logout_uri`・`backchannel_logout_uri`、`redirect_uris` とスキーム・ホスト・ポートの違う `frontchannel_logout_uri` も**

| | |
|---|---|
| 観点 | **`post_logout_redirect_uri` は完全一致で照合する戻り先**なので、`redirect_uris` と同じ形だけを受ける。**さらに https に限る**（**Front-Channel Logout の画面が、リンクと meta refresh に出す**ので、`javascript:` などを登録させない。#426）。**`backchannel_logout_uri` は OP が POST する先**で、**登録する側が決められる**ので、**`jwks_uri`・`request_uris` と同じく、行き先のアドレスも確かめる**（`OutboundUrlPolicy`。#376）。**ログアウトの URL はフラグメントを持たない**（Front-Channel §2・Back-Channel §2.2 の MUST NOT）。**`frontchannel_logout_uri` のスキーム・ホスト・ポートは、登録した `redirect_uris` のどれかと同じ**（Front-Channel §2 の MUST）。 |
| 根拠 | RFC 7591 §3.2.2 / Front-Channel Logout 1.0 §2 / Back-Channel Logout 1.0 §2.2 / #376 / #426 |
| テスト | `RT42603_動的登録のログアウトのURLは使う側と同じ規則で確かめる` |

**手順**

1. フラグメントを持つ post_logout_redirect_uris
1. https でない frontchannel_logout_uri
1. https でない backchannel_logout_uri
1. 内部のアドレス（プライベート）を指す backchannel_logout_uri
1. 真偽値でない backchannel_logout_session_required
1. javascript: の post_logout_redirect_uris（ログアウトの画面がリンクに出す）
1. http（ループバックでない）の post_logout_redirect_uris
1. フラグメントを持つ frontchannel_logout_uri（redirect_uris と同じオリジン）
1. redirect_uris とホストの違う frontchannel_logout_uri
1. フラグメントを持つ backchannel_logout_uri（ループバック）

**検証（合否を判定する）**

- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）

## RT-427.1 **同意の画面に、クライアントのロゴ（`logo_uri`）・ポリシー（`policy_uri`）・利用規約（`tos_uri`）が出る**

| | |
|---|---|
| 観点 | **以前は、3 つとも登録で受けて保存するだけで、どの画面にも出していなかった。****OIDC Registration 1.0 §2 は、承認の間に利用者へ出すことを求める（SHOULD）。****外へのリンクは、開いた先から元の画面を触らせない（`noopener`）・参照元を渡さない（`noreferrer`）。** |
| 根拠 | OIDC Registration 1.0 §2 / #427 |
| テスト | `RT42701_同意の画面にクライアントのロゴとリンクが出る` |

**手順**

1. prompt=consent で認可を要求し、同意の画面を開く

**検証（合否を判定する）**

- 同意の画面が出る
- ロゴが出る（img の src が登録した logo_uri）
- ロゴの画像は参照元を渡さない（referrerpolicy="no-referrer"）
- ポリシーへのリンクが出る（noopener noreferrer）
- 利用規約へのリンクが出る（noopener noreferrer）

## RT-427.2 **認可の要求から来たサインインの画面にも、クライアントのロゴ・ポリシー・利用規約が出る。認可の要求から来ていないサインインの画面には出ない**

| | |
|---|---|
| 観点 | **MPAS は同意を記録した後は同意の画面を出さない**ので、同意の画面だけでは 2 回目以降の認可で出ない。**サインインの画面は、戻り先（`ReturnUrl`）が認可の口で、登録のある `client_id` を持つときだけ出す**（適合性テストの `oidcc-registration-logo-uri` などもサインインの画面で写す）。 |
| 根拠 | OIDC Registration 1.0 §2 / #427 |
| テスト | `RT42702_認可の要求から来たサインインの画面にも出る` |

**手順**

1. サインインしていない状態で認可を要求し、サインインの画面へ送られる
1. サインインの画面を開く
1. 対照：認可の要求から来ていないサインインの画面（ReturnUrl 無し）
1. 対照：ReturnUrl が認可の口でない（client_id は登録のあるもの）
1. 対照：ReturnUrl の client_id に登録が無い

**検証（合否を判定する）**

- サインインの画面へ送られる
- HTTP 200（サインインの画面）
- ロゴが出る（img の src が登録した logo_uri）
- ロゴの画像は参照元を渡さない（referrerpolicy="no-referrer"）
- ポリシーへのリンクが出る（noopener noreferrer）
- 利用規約へのリンクが出る（noopener noreferrer）
- クライアントの情報を出さない
- HTTP 200（サインインの画面）
- クライアントの情報を出さない
- HTTP 200（サインインの画面）
- クライアントの情報を出さない

## RT-427.3 **https でない `logo_uri`・`policy_uri`・`tos_uri`（`http:`・`javascript:`・`data:`）は、同意の画面に出さない**

| | |
|---|---|
| 観点 | **登録（動的登録・管理画面・構成ファイル）は、絶対 URI であることしか確かめていない**ので、`javascript:` なども入る。**画面に出す側で、https の絶対 URI だけに絞る**（#427 で決めた。登録の振る舞いは変えない）。 |
| 根拠 | OIDC Registration 1.0 §2 / #427 |
| テスト | `RT42703_httpsでない値は出さない` |

**手順**

1. prompt=consent で認可を要求し、同意の画面を開く

**検証（合否を判定する）**

- 同意の画面が出る
- 出すものが無いので、枠ごと出さない
- ロゴ（http:）を出さない
- ポリシー（javascript:）を出さない
- 利用規約（data:）を出さない
- javascript: の値を出さない
- data: の値を出さない
- http: の値を出さない

## RT-429.1 **fapi2 の登録の認可コードの引き換えは、DPoP の証明も証明書も無ければ `invalid_request` で断る。断られた code は使っておらず、DPoP の証明を添えれば引き換えられる**

| | |
|---|---|
| 観点 | **FAPI 2.0 は、送信者に縛ったトークンだけを出すことを求める**（§5.3.2.1 の 4）。**以前は、縛りの登録の項目を立てていない fapi2 の登録に、Bearer のトークンを出していた**（#346 の D-16。#424 の別モデルのレビューの指摘）。**断るのは code を使う前**（断られた後に、同じ code でやり直せる。#346 と同じ）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / #429 |
| テスト | `RT42901_fapi2の認可コードはDPoPが無ければ断る` |

**手順**

1. PKCE（S256）で認可コードを得る
1. DPoP の証明を添えずに引き換える
1. 同じ code を、DPoP の証明を添えて引き換える（client_assertion は作り直す）

**検証（合否を判定する）**

- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない
- HTTP 200（断られた code は使っていない）
- token_type が DPoP

## RT-429.2 **fapi2 の登録の refresh_token の更新は、DPoP の証明も証明書も無ければ `invalid_request` で断る。添えれば更新できる**

| | |
|---|---|
| 観点 | **更新で出す access_token も、送信者に縛る**（§5.3.2.1 の 4 はグラントを限らない）。**秘密を持つクライアントの refresh_token そのものは鍵に縛らない**（RFC 9449 §5。#367）ので、更新のたびに今の鍵の証明を添える。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 9449 §5 / #429 |
| テスト | `RT42902_fapi2のrefresh_tokenはDPoPが無ければ断る` |

**手順**

1. DPoP の証明を添えて認可コードを引き換え、refresh_token を得る
1. DPoP の証明を添えずに更新する
1. DPoP の証明を添えて更新する

**検証（合否を判定する）**

- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない
- HTTP 200
- token_type が DPoP

## RT-429.3 **fapi2 の登録の client_credentials は、DPoP の証明も証明書も無ければ `invalid_request` で断る**

| | |
|---|---|
| 観点 | **#424 で fapi2 に開けた client_credentials も、送信者に縛る**（§5.3.2.1 の 4）。**DPoP の証明を添えれば通ることは `RT-424.1`** が測る。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / #429 |
| テスト | `RT42903_fapi2のclient_credentialsはDPoPが無ければ断る` |

**手順**

1. DPoP の証明を添えずに、client_credentials を要求する

**検証（合否を判定する）**

- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない

## RT-430.1 **画面に出す名前（`client_display_name`・`ClientDisplayName`）を登録したクライアントは、同意の画面と、認可の要求から来たサインインの画面に、その名前が出る。値はエスケープして出す**

| | |
|---|---|
| 観点 | **OIDC Registration 1.0 §2 の `client_name` は、利用者に示すクライアントの名前。****識別の名前（`ClientName`。利用者名・内部の名前）とは別に持つ**（#430）。**登録者が決めた値なので、`<`・`&` などを生で出さない**（Razor のエスケープ）。 |
| 根拠 | OIDC Registration 1.0 §2 / #430 |
| テスト | `RT43001_画面に出す名前を登録したクライアントは名前が出る` |

**手順**

1. 同意の画面（prompt=consent）
1. 認可の要求から来たサインインの画面（サインインしていない別のクライアントで）

**検証（合否を判定する）**

- 同意の画面が出る
- 名前の欄に、画面に出す名前が出る
- `<` を生で出さない（エスケープしている）
- 名前の欄に、画面に出す名前が出る
- `<` を生で出さない（エスケープしている）

## RT-430.2 **画面に出す名前を登録していないクライアントは、同意の画面に名前を出さない**（識別の名前 `client_name`・`ClientName` には倒さない）

| | |
|---|---|
| 観点 | **構成ファイルの `client_name` は内部の名前**（自己テスト・E2E が引く名前）、**DB の `ClientName` は所有者の利用者名**なので、利用者に見せない（#430）。 |
| 根拠 | #430 |
| テスト | `RT43002_画面に出す名前が無ければ名前を出さない` |

**手順**

1. 同意の画面（prompt=consent）

**検証（合否を判定する）**

- 同意の画面が出る
- 名前の欄を出さない
- 識別の名前（client_name）を、名前として出さない

## RT-430.3 **動的登録で送った `client_name` は、応答の `client_name` で返り、同意の画面に名前として出る。登録者の利用者名は名前として出ない**

| | |
|---|---|
| 観点 | **以前は `client_name` を受け取っても無視し、応答にも入れなかった**（`ClientName` の列は所有者の利用者名のため）。**画面に出す名前の列（`ClientDisplayName`）を別に持ち、そこに入れる**（#430）。**OIDC Registration 1.0 §2 の `client_name` は、利用者に示すクライアントの名前。** |
| 根拠 | OIDC Registration 1.0 §2 / RFC 7591 §3.2.1 / #430 |
| テスト | `RT43003_動的登録のclient_nameは応答で返り同意の画面に出る` |

**手順**

1. client_name を付けて登録する
1. 返った資格情報で、同意の画面を開く（prompt=consent）

**検証（合否を判定する）**

- HTTP の状態は 201
- 応答の client_name は、送った値
- 同意の画面が出る
- 名前の欄に、送った client_name が出る
- 名前の欄に、登録者の利用者名は出ない

## RT-430.4 **動的登録の `client_name` は、`GET` で返り、`PUT` で省けば消える。文字列でない値・制御文字（双方向の制御文字を含む）・256 文字を超える名前は `invalid_client_metadata`**

| | |
|---|---|
| 観点 | **`PUT` は全置換**（RFC 7592 §2.2。ほかの登録したメタデータと同じ）。**画面に出す名前なので、人が読む文字列だけを受ける**（RFC 7591 §2。**改行や RLO で表示を偽らせない**。#430 の別モデルのレビューの指摘）。 |
| 根拠 | RFC 7592 §2.1・§2.2 / RFC 7591 §2・§3.2.2 / #430 |
| テスト | `RT43004_client_nameはGETで返りPUTで省けば消え人が読めない値は断る` |

**手順**

1. client_name を付けて登録し、GET で読む
1. client_name を省いて PUT する
1. 文字列でない client_name（オブジェクト）
1. 双方向の制御文字（RLO）を含む client_name
1. 改行を含む client_name
1. 257 文字の client_name
1. 対照：256 文字の client_name は登録できる

**検証（合否を判定する）**

- GET の client_name は、登録した値
- PUT は 200
- PUT の応答に client_name が無い（消えた）
- GET でも client_name が無い
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 400
- invalid_client_metadata
- HTTP 201

## RT-430.5 **管理画面の「表示名」の欄で保存した名前は、同意の画面に出る。見えない文字（双方向の制御文字など）を含む名前は出さない**

| | |
|---|---|
| 観点 | **動的登録は見えない文字を含む `client_name` を断る**（`RT-430.4`）が、**管理画面と構成ファイルは確かめない**。**入口によらず、出す側で絞る**（`ClientDisplay`。#430 の別モデルのレビューの指摘）。 |
| 根拠 | #430（設計：ClientDisplay の remarks） |
| テスト | `RT43005_管理画面の表示名は出て見えない文字を含む名前は出さない` |

**手順**

1. 表示名「E2E 管理画面の表示名 430」で登録し、同意の画面を開く
1. 表示名「abc<RLO>def」で登録し、同意の画面を開く

**検証（合否を判定する）**

- 同意の画面が出る
- 名前の欄に、保存した表示名が出る
- 同意の画面が出る
- 見えない文字を含む表示名は、名前の欄に出さない

## RT-433 **`response_mode=form_post` の応答は、`redirect_uri` が `http` / `https` のときだけ返す。`javascript:` スキームの `redirect_uri` は、自動 submit の form の action に出さず、エラー画面にする**

| | |
|---|---|
| 観点 | **form_post の画面は form の action を自動 submit する**（印 `data-mpas-autosubmit` の付いた form。#576 の前は `onload`）ので、**`http` / `https` 以外（`javascript:` など）は、OP のオリジンのスクリプトとして動く**（登録経由の XSS）。**`redirect_uris` はネイティブ アプリのカスタム スキームを正当に含む**ので登録側では絞らず、**出す側（form_post のシンク）で絞る**（#426 の post_logout とは違い、登録は通す）。 |
| 根拠 | OAuth 2.0 Form Post Response Mode / 設計：CreateAuthorizationResponse（form_post のシンクを http・https に限る。#433） |
| テスト | `RT433_formpostの応答はhttpかhttpsのredirect_uriのときだけ出す` |

**手順**

1. javascript: の redirect_uri を動的登録する（登録側はスキームを絞らないので通る）
1. その client で、response_mode=form_post・prompt=none の認可要求を送る（consent_required が form_post のシンクを通る）
1. (2b) form_post.jwt（JARM）でも同じ（ガードは JARM の分岐より前にある）
1. 対照：https の redirect_uri なら、form_post は従来どおり出る

**検証（合否を判定する）**

- HTTP の状態は 201（登録は通る）
- 自動 submit の form を出さない
- http/https を求める理由つきのエラー画面
- form_post.jwt でも、自動 submit の form を出さずエラー画面にする
- HTTP の状態は 201
- http/https の form_post は、自動 submit の form を出す
- その action は、登録した https の redirect_uri

## RT-437.1 `//host`・`C:/x`・`file:///`・符号化していない非 ASCII の `redirect_uri` は `400`（`invalid_redirect_uri`）

| | |
|---|---|
| 観点 | **.NET の `Uri.TryCreate` は、`//host`・`C:/x` を `file` の絶対 URI として読む**（Windows でも。Linux では `/` で始まる相対パスも。`RT-307.4` の (3)）。**書かれたとおりの絶対 URI でなければ断り、`file` のスキームも断る**（OS によらない）。**非 ASCII は、`IsWellFormedUriString` が .NET Framework と .NET で分かれるので、文字で断る**（両版で揃える） |
| 根拠 | RFC 6749 §3.1.2 / RFC 3986 §2 / #437 |
| テスト | `RT43701_fileの形のredirect_uriはOSによらず断る` |

**手順**

1. // で始まる値（ホストだけの相対参照）
1. ドライブ文字で始まる値
1. file のスキーム
1. カスタム スキーム（ネイティブ アプリ。RFC 8252 §7.1）は通す
1. 符号化していない非 ASCII の文字は、両版とも断る（符号化した形は通す）

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 400
- error は invalid_redirect_uri
- HTTP の状態は 201
- 符号化していない値は 400
- error は invalid_redirect_uri
- 符号化した値は 201

## RT-440.1 サインインの画面で、jQuery の ready のハンドラが動く前にボタンを押しても、サインインできる

| | |
|---|---|
| 観点 | **ボタンは `type="button"` で、送信するのはハンドラだけ**である。**ハンドラを `$(function)` の中で付けると、jQuery 3 はタイマーで後から呼ぶ**ので、**それまでに押すと何も起きない**（適合性テストの自動操作のブラウザが落ちていた）。**ready のハンドラを止めて**、押した瞬間にハンドラが付いていない状態を作る。 |
| 根拠 | #440 |
| テスト | `RT440_1_readyの前に押してもサインインできる` |

**手順**

1. ready のハンドラを止めて、サインインの画面を開く
1. ready のハンドラが止まったまま、入力してボタンを押す

**検証（合否を判定する）**

- jQuery の ready を止める差し込みが効いている
- サインインの画面から移る

**観測（判定しない）**

- 使っているブラウザ
- 止めた ready のハンドラの数
  - **直した後は、サインインのボタンは ready に頼らない**ので、0 でもよい
- 移った先

## RT-443.1 ROPC で、パスワードが違う・利用者が居ないときは、どちらも 400 と invalid_grant を返し、error_description も同じ

| | |
|---|---|
| 観点 | **利用者の資格情報が無効なときのトークン エンドポイントのエラーは invalid_grant**（§5.2 の一覧に access_denied は無い）。**以前は access_denied を返していた。** **「パスワードが違う」と「利用者が居ない」を応答で区別させない性質は保つ**（`TC-4.2`）。 |
| 根拠 | RFC 6749 §5.2（invalid_grant）/ §4.3.3 / #443 |
| テスト | `RT44301_ROPCで資格情報が通らないときはinvalid_grant` |

**手順**

1. 実在する利用者 ＋ 誤ったパスワード
1. 存在しない利用者
1. 2 つの応答を区別できない

**検証（合否を判定する）**

- 誤ったパスワード : access_token を返さない
- 誤ったパスワード : HTTP 400
- 誤ったパスワード : invalid_grant
- 存在しない利用者 : access_token を返さない
- 存在しない利用者 : HTTP 400
- 存在しない利用者 : invalid_grant
- error_description が同じ

## RT-445.1 **SAML2 の要求の `ProtocolBinding` が HTTP-Redirect でも、無くても、IdP は `<Response>` を HTTP-POST の自動送信フォームで ACS へ返す**（リダイレクトで返さない）。`Audience` は SP の entityID、署名は XML の中に入る

| | |
|---|---|
| 観点 | **SAML Profiles §4.1.2 の手順 5 は、`<Response>` に HTTP-Redirect Binding を使うことを禁じる**（MUST NOT）。**§4.1.3.5 も、HTTP-POST と HTTP-Artifact だけを挙げる。****以前は要求の `ProtocolBinding` に従い、無ければ HTTP-Redirect で返していた。****HTTP-Redirect を求める要求も断らず、POST で返す**（#445 で決めた）。 |
| 根拠 | SAML Profiles §4.1.2 / SAML Profiles §4.1.3.5 / #445 |
| テスト | `RT44501_応答はProtocolBindingによらずPOSTで返す` |

**手順**

1. (ProtocolBinding=HTTP-Redirect) 署名した要求を Redirect Binding で送る
1. (ProtocolBinding 無し) 署名した要求を Redirect Binding で送る

**検証（合否を判定する）**

- ProtocolBinding=HTTP-Redirect : **リダイレクトで返さない**（Location が無い）
- ProtocolBinding=HTTP-Redirect : HTTP 200（自動送信フォーム）
- ProtocolBinding=HTTP-Redirect : フォームに SAMLResponse が在る
- ProtocolBinding=HTTP-Redirect : StatusCode
- ProtocolBinding=HTTP-Redirect : Audience は、要求の Issuer（SP の entityID）
- ProtocolBinding=HTTP-Redirect : **署名は XML の中に在る**（POST Binding）
- ProtocolBinding 無し : **リダイレクトで返さない**（Location が無い）
- ProtocolBinding 無し : HTTP 200（自動送信フォーム）
- ProtocolBinding 無し : フォームに SAMLResponse が在る
- ProtocolBinding 無し : StatusCode
- ProtocolBinding 無し : Audience は、要求の Issuer（SP の entityID）
- ProtocolBinding 無し : **署名は XML の中に在る**（POST Binding）

**補足**

- **#399 の function の分析で見つけた**（適合性テストに SAML のプランは無い）。

## RT-446.1 request パラメタ（値で渡す Request Object）を付けた認可要求は、GET でも POST でも未サインインでも、外側のパラメタだけで続けずに、request_not_supported のエラー画面になる（RP へ返さない）。同じ要求から request を除けば、認可コードが返る

| | |
|---|---|
| 観点 | **この OP は `request` に対応しない**（Discovery の `request_parameter_supported` は false。`request_uri` だけ）。**対応しない OP は `request_not_supported` を返す**（OIDC Core 1.0 §6.1 の MUST）。**以前は `request` を黙って無視し、外側のパラメタで認可を続けていた**ので、RP が Request Object に入れた値が使われなかった。**`redirect_uri` を照合する前なので、RP へは返さない**（#362 と同じ）。**PAR（`/par`）は `request` を受ける**（RFC 9126）。 |
| 根拠 | OIDC Core 1.0 §6.1 / OIDC Core 1.0 §3.1.2.6（request_not_supported）/ #446 |
| テスト | `RT44601_requestパラメタはrequest_not_supportedで断る` |

**手順**

1. 対照 : 同じクエリのパラメタで、request を付けずに送る
1. GET /authorize に、クエリのパラメタと request を付けて送る
1. POST /authorize（フォームの本文）に、同じパラメタと request を付けて送り、送り返された GET を開く
1. 未サインインで、GET /authorize に request を付けて送る（サインインの画面へ進まずに断る）

**検証（合否を判定する）**

- request が無ければ、認可コードが返る（対照）
- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に request_not_supported が出る**
- POST は 303 で GET へ送り返す（#359）
- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に request_not_supported が出る**
- **code を返さない**（クエリだけで続けない）
- **RP へ返さない**（Location が無い）
- **エラー画面に request_not_supported が出る**

**補足**

- **適合性テストでは測れない**（`request_parameter_supported=false` の広告に合わせて、該当のモジュールが SKIPPED になる）。#399 の testcase の分析で見つけた。

## RT-448.1 未サインインの利用者に HTTP-POST Binding で届いた AuthnRequest で、サインインの後に SSO が続く

| | |
|---|---|
| 観点 | **POST の要求は本文に在り、サインインの戻り先（パスとクエリ）に残らない。****以前は、サインインの後に要求が消え、SSO が続かなかった。****確かめた要求を預け、サインインの後に、その要求（`InResponseTo` が要求の `ID`）への応答を返す。****預けた要求は 1 回だけ使う** |
| 根拠 | SAML Profiles §4.1.3.4・§4.1.3.5 / #448 |
| テスト | `RT448_1_未サインインのPOSTの要求でサインインの後にSSOが続く` |

**手順**

1. 自己テストで、署名した POST の要求を作る（サインイン済みのブラウザ）
1. 未サインインのブラウザで、その要求を IdP へ POST する
1. (2') 未サインインのまま、続きの口へ進む
1. サインインして、戻り先へ進む
1. もう一度、続きの口へ進む（預けた要求は 1 回だけ）

**検証（合否を判定する）**

- 前提：要求の自動送信フォームが返る
- 続きの口へ送られる（#456）
- サインインの画面へ送られる
- 戻り先が、預けた要求で続ける口
- SP の ACS への応答（POST の自動送信フォーム）が返る
- 応答の InResponseTo が、預けた要求の ID
- 応答の StatusCode が Success
- RelayState が、要求の RelayState
- 2 回目は応答を返さない

## RT-448.2 未サインインで、署名が合わない POST の要求を送ると、預けずに、サインインを求めずにエラーを返す

| | |
|---|---|
| 観点 | **未サインインの POST の要求は、確かめてから預ける**（以前はクラスの `[Authorize]` が先に止めていた口で、**いまは未サインインの外から届く**）。**確かめに通らない要求は、預けず（Cookie を出さない）、サインインの画面へも送らない**（エラーの応答か、エラー画面） |
| 根拠 | SAML Profiles §4.1.3.5 / #448 |
| テスト | `RT448_2_確かめに通らない未サインインのPOSTの要求は預けない` |

**手順**

1. 自己テストで署名した POST の要求を作り、署名の対象（ID）を書き換える
1. 未サインインのブラウザで、その要求を IdP へ POST する

**検証（合否を判定する）**

- サインインの画面へは送らない
- 要求を預けない（Cookie を出さない）
- 成功の応答を返さない

## RT-448.3 続きの口（?saml2_resume=1）は、未サインインならサインインへ送り、預けた要求が無ければ応答しない

| | |
|---|---|
| 観点 | **未サインインの GET は、従来の `[Authorize]` と同じくサインインへ送る**（戻り先に続きの口が残る）。**サインイン済みでも、預けた要求（Cookie）が無ければ、応答（`SAMLResponse`）を返さない** |
| 根拠 | #448 |
| テスト | `RT448_3_続きの口は未サインインならサインインへ送り預けた要求が無ければ応答しない` |

**手順**

1. 未サインインで、続きの口へ GET する
1. サインイン済みで、預けた要求なしに、続きの口へ GET する

**検証（合否を判定する）**

- サインインの画面へ送り、戻り先に続きの口が残る
- 応答を返さない

## RT-449.1 ID 連携の上流が別のサイトにあっても、戻りでサインインできる（oidc・同じサイト（対照））

| | |
|---|---|
| 観点 | **上流からの戻りは、上流のサイトから始まる POST** である。**途中の状態を、その POST でも送られる Cookie（`SameSite=None; Secure`）に置いているか**（以前はセッションに置き、セッションの Cookie（net10.0 は `Strict`、net48 は `Lax`）が送られずに失敗した） |
| 根拠 | #449 |
| テスト | `RT449_1_上流が別のサイトでもID連携の戻りでサインインできる` |

**手順**

1. 下流のサインインの画面から、ID 連携（oidc）を始める
1. 上流でサインインする（同意の画面が出れば許可する）。上流の自動送信のページが、下流の戻り口へ POST する
1. 下流でサインインしているか

**検証（合否を判定する）**

- 前提：戻りの POST を、上流のページから送った
- 前提：下流と上流のサイトの関係が、ケースのとおり（別のサイト・同じサイト）
- 前提：戻りの応答を受けた（下流のオリジンへ移った）
- 下流でサインインしている

**観測（判定しない）**

- 使っているブラウザ
- 下流の Cookie（名前・SameSite）
- 戻りの要求に付いた Cookie の名前
- 戻りの後の画面

## RT-449.2 OIDC の ID 連携：連携を始めていないブラウザに、上流の認可応答（state なし）を渡しても、サインインしない

| | |
|---|---|
| 観点 | **戻りは、そのブラウザで始めた連携のものだけを受ける**（開始で控えた `state` が無ければ断る）。**以前は、要求の `state` も無ければ照合が通り**、`nonce`・PKCE の無い要求で得た `code` なら、**渡されたブラウザが上流の利用者としてサインインした**（ログイン CSRF） |
| 根拠 | RFC 6749 §10.12 / #449 |
| テスト | `RT449_2_OIDCの連携を始めていないブラウザは認可応答を受けない` |

**手順**

1. 別のブラウザで、上流にサインインし、連携の認可要求の形を得る
1. state・nonce・PKCE を外した認可要求で、上流から code を得る（form_post）
1. 連携を始めていないブラウザで、その form_post を送る

**検証（合否を判定する）**

- 前提：上流が code を返す（form_post）
- 連携を始めていないブラウザは、サインインしない

**観測（判定しない）**

- form_post に state が在るか
- 戻りの応答

## RT-449.3 SAML2 の ID 連携：連携を始めていないブラウザに、上流の応答を渡しても、サインインしない

| | |
|---|---|
| 観点 | **応答は、そのブラウザで始めた連携のものだけを受ける**（開始で控えた `RelayState` と要求の ID が無ければ断る）。**以前は、控えた値が無いと `RelayState`・`InResponseTo` の照合が効かず**、**渡されたブラウザが上流の利用者としてサインインした**（ログイン CSRF）。**控えた値が在るときは、別の開始の応答（`InResponseTo` が違う）と、書き換えた `RelayState` を断る。**対照として、始めたブラウザでは、その開始の応答を受ける |
| 根拠 | SAML Profiles §4.1.4.3 / #449 |
| テスト | `RT449_3_SAML2の連携を始めていないブラウザは応答を受けない` |

**手順**

1. 別のブラウザで、上流にサインインし、連携を始めて、上流の応答を得る
1. 連携を始めていないブラウザで、その応答を ACS へ送る
1. 始めたブラウザで、前の開始の応答を、後の開始の RelayState を付けて送る（InResponseTo が違う）
1. 始めたブラウザで、RelayState を書き換えた応答を送る
1. 対照：始めたブラウザで、その開始の応答をそのまま送る

**検証（合否を判定する）**

- 連携を始めていないブラウザは、サインインしない
- 別の開始の応答（InResponseTo が違う）は、受けない
- RelayState を書き換えた応答は、受けない
- 始めたブラウザは、その開始の応答でサインインする

**観測（判定しない）**

- ACS の応答

## RT-450.1 自己テストの ACS が、Redirect Binding の応答（GET）を確かめる

| | |
|---|---|
| 観点 | **ACS の GET の分岐は、受け取ったままのクエリを署名の対象にする**（#294）。**#445 から IdP が応答を POST だけで返すので、本物の POST の応答から Redirect の応答を作り直して渡す。**正しく署名したものは受け、署名の後の書き換えと、別の開始の応答（`InResponseTo` が違う）は受けない |
| 根拠 | SAML Bindings §3.4.4.1・SAML Profiles §4.1.4.3 / #450 |
| テスト | `RT450_1_自己テストのACSがRedirectの応答を確かめる` |

**手順**

1. 正しく署名した Redirect の応答を渡す
1. 署名の後に RelayState を書き換える
1. 署名の後に SAMLResponse を別の応答に替える
1. Signature を壊す
1. 別の開始の応答を、正しく署名して渡す（InResponseTo が違う）

**検証（合否を判定する）**

- 受け付ける（署名・InResponseTo・RelayState が通り、NORMAL_END）
- 受けない（署名が合わない）
- 受けない（署名が合わない）
- 受けない（署名が合わない）
- 受けない（InResponseTo が合わない）

## RT-450.2 ID 連携の ACS が、上流の Redirect Binding の応答（GET）を確かめる

| | |
|---|---|
| 観点 | **ID 連携の ACS も、Redirect の応答（GET）を受ける**（Redirect で返す外部の上流のため）。**上流の POST の応答から、上流の鍵で署名した Redirect の応答を作り直して渡す。**正しく署名したものでサインインし、署名の後の書き換えと、別の開始の応答（`InResponseTo` が違う）ではサインインしない |
| 根拠 | SAML Bindings §3.4.4.1・SAML Profiles §4.1.4.3 / #450 |
| テスト | `RT450_2_ID連携のACSがRedirectの応答を確かめる` |

**手順**

1. 正しく署名した Redirect の応答で、サインインする
1. 署名の後に RelayState を書き換える
1. Signature を壊す
1. 別の開始の応答を、正しく署名して渡す（InResponseTo が違う）

**検証（合否を判定する）**

- サインインする
- サインインしない
- サインインしない
- サインインしない

## RT-453.1 id_token の at_hash・c_hash・s_hash を、id_token の署名の alg のハッシュ（384 は SHA-384、512 は SHA-512）で作る

| | |
|---|---|
| 観点 | **ハッシュは alg が決める。** **以前は alg によらず SHA-256** で、登録の `id_token_signed_response_alg` が 384・512 のクライアントでは、**仕様と違う値になり、仕様どおりに照合する RP（OpenTouryo#730 の後の Open棟梁 を含む）に断られた。****RS256 のクライアントは対照**（値は以前と変わらない）。テスト側は、実装の `CreateHash` を使わずに計算する。 |
| 根拠 | OIDC Core 1.0 §3.1.3.6 / §3.3.2.11 / #453 |
| テスト | `RT45301_id_tokenのハッシュは署名のalgのハッシュで作る` |

**手順**

1. RS256：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る
1. RS512：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る
1. PS384：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る
1. PS512：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る
1. ES384：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る
1. ES512：同意を通し、GET /authorize に response_type=code id_token token を prompt=none で送る

**検証（合否を判定する）**

- RS256：id_token の alg が登録の値
- **RS256：at_hash が、access_token の RS256 のハッシュの左半分と一致する**
- **RS256：c_hash が、code の RS256 のハッシュの左半分と一致する**
- RS256：s_hash が、state の RS256 のハッシュの左半分と一致する
- RS512：id_token の alg が登録の値
- **RS512：at_hash が、access_token の RS512 のハッシュの左半分と一致する**
- **RS512：c_hash が、code の RS512 のハッシュの左半分と一致する**
- RS512：s_hash が、state の RS512 のハッシュの左半分と一致する
- PS384：id_token の alg が登録の値
- **PS384：at_hash が、access_token の PS384 のハッシュの左半分と一致する**
- **PS384：c_hash が、code の PS384 のハッシュの左半分と一致する**
- PS384：s_hash が、state の PS384 のハッシュの左半分と一致する
- PS512：id_token の alg が登録の値
- **PS512：at_hash が、access_token の PS512 のハッシュの左半分と一致する**
- **PS512：c_hash が、code の PS512 のハッシュの左半分と一致する**
- PS512：s_hash が、state の PS512 のハッシュの左半分と一致する
- ES384：id_token の alg が登録の値
- **ES384：at_hash が、access_token の ES384 のハッシュの左半分と一致する**
- **ES384：c_hash が、code の ES384 のハッシュの左半分と一致する**
- ES384：s_hash が、state の ES384 のハッシュの左半分と一致する
- ES512：id_token の alg が登録の値
- **ES512：at_hash が、access_token の ES512 のハッシュの左半分と一致する**
- **ES512：c_hash が、code の ES512 のハッシュの左半分と一致する**
- ES512：s_hash が、state の ES512 のハッシュの左半分と一致する

**補足**

- **以前の値（SHA-256 の左半分）は、384・512 では長さも違う**（16 バイト → 24・32 バイト）。**対照の RS256 は、以前と同じ値**である。

## RT-453.2 自己テストの ACS が、NotBefore が未来の応答を断り、理由に NotBefore を出す

| | |
|---|---|
| 観点 | **OpenTouryo#733 から、Open棟梁 の SP 側の検証が NotBefore を確かめる**（理由 `NotYetValid`）。**以前は理由の表示に場合が無く、「署名が不正」と出していた**（断ることは同じ）。**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Conditions の NotBefore だけを 1 時間先にして渡す |
| 根拠 | SAML Core 2.5.1.2 / #453 |
| テスト | `RT453_2_自己テストのACSがNotBeforeが未来の応答を断り理由を出す` |

**手順**

1. Conditions の NotBefore を 1 時間先にし、IdP の鍵で署名し直して渡す

**検証（合否を判定する）**

- 受けない（ABNORMAL_END）
- **理由に、まだ始まっていないことと NotBefore の値を出す**（「署名が不正」ではない）

## RT-455.1 RP のサイトから POST した /end_session でも、ログアウトして RP へ戻る（同じサイト（対照））

| | |
|---|---|
| 観点 | **RP-Initiated Logout 1.0 §2 は GET と POST の両方を MUST とする。****RP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない**ので、**以前はログアウトせずに RP へ戻していた**（OP のセッションが残った）。**サインインが見えなければ、同じサイトから送り直させる** |
| 根拠 | RP-Initiated Logout 1.0 §2 / #455 |
| テスト | `RT455_1_RPのサイトからPOSTしたend_sessionでもログアウトする` |

**手順**

1. ブラウザでサインインする
1. 同じサイトのページの自動送信フォームで、/end_session に POST する（id_token_hint・登録済みの post_logout_redirect_uri・state）
1. 続けて、サインインが要る画面を開く

**検証（合否を判定する）**

- 登録された戻り先へ戻る
- state をそのまま返す
- OP のセッションが終わっている（サインインの画面へ送られる）

**観測（判定しない）**

- 使っているブラウザ
- 認証 Cookie（名前・SameSite）
- /end_session への POST の数（送り直しを含む）

## RT-455.2 サインインが見えない POST の /end_session は、受けた値と印を詰めた自動送信のページで送り直させ、送り直した要求は従来どおり処理する

| | |
|---|---|
| 観点 | **送り直しのページは、受けた値をそのまま、自分の口へ送る**（判定は送り直した要求で行う）。**印がある要求は送り直さない**（循環しない。本当に未サインインなら、従来どおり戻り先へ戻す。§4 : サインインしていなくてもエラーではない） |
| 根拠 | RP-Initiated Logout 1.0 §2・§4 / #455 |
| テスト | `RT455_2_サインインが見えないPOSTは同じサイトから送り直させる` |

**手順**

1. サインインしていないクライアントで POST する
1. そのフォームを送る（サインインしていないまま）

**検証（合否を判定する）**

- HTTP 200（送り直しのページ）
- 送り先が自分の /end_session
- id_token_hint を受けたまま詰める
- post_logout_redirect_uri を受けたまま詰める
- state を受けたまま詰める
- 受けていない client_id は詰めない
- 送り直しの印を詰める
- HTTP 302（もう送り直させない）
- 登録された戻り先へ戻す（従来どおり）

## RT-456.1 SP のサイトから HTTP-POST Binding で届いた AuthnRequest でも、サインイン済みならパスワードを求めずに応答する（同じサイト（対照））

| | |
|---|---|
| 観点 | **SP のサイトからの POST には、認証 Cookie（`SameSite=Lax`）が付かない。****以前は要求を預けてサインインの画面へ直に送り、net10.0 版は毎回パスワードを求めた**（SSO が効かなかった）。**続きの口（GET）へ送り、そこに付く認証 Cookie で、サインイン済みなら応答する** |
| 根拠 | SAML Profiles §4.1.3.4・§4.1.3.5 / #456 |
| テスト | `RT456_1_SPのサイトからのPOSTの要求でもサインイン済みならSSOする` |

**手順**

1. ブラウザでサインインする
1. 同じサイトのページの自動送信フォームで、自己テストで作った署名した AuthnRequest を IdP へ POST する

**検証（合否を判定する）**

- パスワードを求めない（サインインの画面に送られない）
- SP の ACS へ応答を送る
- 応答の InResponseTo が、要求の ID
- 応答の StatusCode が Success

**観測（判定しない）**

- 使っているブラウザ

## RT-457.1 下流 IdP の一巡（OIDC の RP → 下流 → OIDC の上流 → 下流 → RP）が通る（同じサイト（対照））

| | |
|---|---|
| 観点 | **RP・SP と上流が別のサイトにあると、一巡のうち、別のサイトから届く要求（始まりの要求・上流からの戻りの POST）には `Lax`・`Strict` の Cookie が付かない。****それでも、途中の状態（ID 連携の状態・預けた SAML2 の要求）を失わず、RP・SP へ応答を返すか** |
| 根拠 | OIDC Core 1.0 §3.1.2.5 / SAML Profiles §4.1.3.5 / #457 |
| テスト | `RT457_1_下流IdPの一巡が別のサイトを挟んでも通る` |

**手順**

1. RP のページ（同じサイト）から、下流へ要求を送る。下流のサインインの画面へ送られる
1. 下流のサインインの画面から、ID 連携（oidc）を始め、上流でサインインする
1. 上流から下流へ戻り（同じサイトから）、RP へ応答が返る（同意の画面が出れば許可する）

**検証（合否を判定する）**

- 前提：下流のサインインの画面へ送られた
- 前提：上流からの戻りの POST を、上流のページから送った
- 前提：下流と上流のサイトの関係が、ケースのとおり（別のサイト・同じサイト）
- RP の redirect_uri へ code が返る
- 返った state が、要求の state

**観測（判定しない）**

- 使っているブラウザ
- 戻りの要求に付いた下流の Cookie の名前

## RT-457.2 **ブラウザが `/end_session` の画面で、登録された `frontchannel_logout_uri` を `iframe` で（`iss`・`sid` を付けて）開き、その後に登録された戻り先へ進む**

| | |
|---|---|
| 観点 | **`RT-310.8` は画面から URL を取り出して自分で叩いている。****ブラウザが実際に `iframe` を開くか（画面の作り・CSP・`X-Frame-Options`）と、meta refresh で進むかは、ブラウザでしか分からない** |
| 根拠 | OIDC Front-Channel Logout 1.0 §2 / #457 |
| テスト | `RT457_2_ブラウザがiframeでRPを開いて戻り先へ進む` |

**手順**

1. ブラウザでサインインし、受け口を登録した RP に、ブラウザでトークンを発行する（同意の画面が出れば許可する）
1. ブラウザで、RP からのログアウト（/end_session）を開き、戻り先へ進むまで待つ
1. ブラウザが開いた iframe と、進んだ先

**検証（合否を判定する）**

- ブラウザが frontchannel_logout_uri を開いた
- iframe の中で開いた
- 受け口が応えた（2xx）
- iss が付いている
- sid は、その RP の id_token と同じ値
- 登録された post_logout_redirect_uri へ進んだ
- 進んだ先に state が付いている
- iframe を開いてから進んだ

**観測（判定しない）**

- 使っているブラウザ

**補足**

- **受信箱を空にしてから測る**（前のケースの記録が混ざらないように）。

## RT-457.3 RP のページの iframe の中で `prompt=none` を送ったとき、サインイン済みの利用者に何を返すか（同じサイト（対照）。観測）

| | |
|---|---|
| 観点 | **別のサイトの iframe の中の要求には、`Lax` の認証 Cookie が付かない。****サイレント認証（RP が iframe で `prompt=none` を送る）が、どう振る舞うかを残す**（ブラウザの方針で決まるので、判定は付けない） |
| 根拠 | OIDC Core 1.0 §3.1.2.6 / #457 |
| テスト | `RT457_3_RPのiframeの中のprompt_noneを観測する` |

**手順**

1. ブラウザでサインインし、トップレベルで一度認可する（同意を記録する。同意の画面が出れば許可する）
1. RP のページ（同じサイト）の iframe の中で、`prompt=none` の認可要求を送る

**検証（合否を判定する）**

- 前提：iframe の中から、RP へ応答が返った

**観測（判定しない）**

- 使っているブラウザ
- iframe の中の認可要求に付いた Cookie の名前
- RP へ返った応答
- 応答の state

## RT-459.1 `redirect_uris` 以外の URI の項目（9 つ）は、http・https の絶対 URI だけを受ける（符号化していない非 ASCII・`javascript:`・`data:`・`file:` は `400`）

| | |
|---|---|
| 観点 | **RFC 7591 §2 は、これらを Web ページ・画像・文書・鍵の URL と定める。****以前は `IsWellFormedUriString` だけで判定し、`javascript:`・`data:`・`file:` も登録でき**（使う箇所では絞っていた）、**符号化していない非 ASCII を、net48 版は断り net10.0 版は受けていた**（.NET Framework と .NET で結果が分かれる）。**読み方を Open棟梁 の `UriOperator.TryCreateAbsoluteUri` にそろえ、両版で同じに断る**。**ほかの理由で先に断られていないかを、`error_description` で確かめる** |
| 根拠 | RFC 7591 §2 / RFC 3986 §2 / #459 |
| テスト | `RT45901_redirect_uris以外のURIの項目はhttpかhttpsだけを受ける` |

**手順**

1. jwks_uri：符号化していない非 ASCII
1. jwks_uri：javascript:
1. sector_identifier_uri：符号化していない非 ASCII
1. sector_identifier_uri：javascript:
1. frontchannel_logout_uri：符号化していない非 ASCII
1. frontchannel_logout_uri：javascript:
1. backchannel_logout_uri：符号化していない非 ASCII
1. backchannel_logout_uri：javascript:
1. client_uri：符号化していない非 ASCII
1. client_uri：javascript:
1. logo_uri：符号化していない非 ASCII
1. logo_uri：javascript:
1. tos_uri：符号化していない非 ASCII
1. tos_uri：javascript:
1. policy_uri：符号化していない非 ASCII
1. policy_uri：javascript:
1. request_uris：符号化していない非 ASCII
1. request_uris：javascript:
1. logo_uri：data:
1. logo_uri：file:
1. logo_uri：IDN のホスト（Punycode にしていない）
1. 符号化した非 ASCII（https）の logo_uri は通す

**検証（合否を判定する）**

- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 400
- invalid_client_metadata
- 断る理由（error_description）
- HTTP 201

## RT-461.1 `/par` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）

| | |
|---|---|
| 観点 | **PAR の口は、トークン エンドポイントと同じクライアント認証を行う**（RFC 9126 §2）。**以前は、証明書での認証を `/token`・`/device_authz` でしか測っていなかった**（#461）。 |
| 根拠 | RFC 8705 §2.1 / RFC 9126 §2 / #461 |
| テスト | `RT46101_parはtls_client_authで認証できる` |

**手順**

1. Subject が一致する証明書を添えて、POST /par
1. （対照）Subject が違う証明書を添えて、POST /par

**検証（合否を判定する）**

- HTTP 201（RFC 9126 §2.2）
- request_uri が返る
- error は invalid_client（RFC 6749 §5.2）
- request_uri は返らない

## RT-461.2 `/ciba_authz` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）

| | |
|---|---|
| 観点 | **CIBA の口は、トークン エンドポイントと同じクライアント認証を行う**（CIBA Core 1.0 §7.1 の MUST）。**居ない利用者を指す署名した要求を送る**ので、認証を通れば `unknown_user_id` になる（利用者に通知しない。`RT-408.2` と同じ測り方）。 |
| 根拠 | RFC 8705 §2.1 / CIBA Core 1.0 §7.1・§13 / #461 |
| テスト | `RT46102_ciba_authzはtls_client_authで認証できる` |

**手順**

1. Subject が一致する証明書を添えて、POST /ciba_authz
1. （対照）Subject が違う証明書を添えて、POST /ciba_authz

**検証（合否を判定する）**

- クライアント認証と署名の検証を通り、居ない利用者なので unknown_user_id（CIBA Core 1.0 §13）
- error は invalid_client（CIBA Core 1.0 §13）

## RT-461.3 `/introspect` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）

| | |
|---|---|
| 観点 | **照会の口は、保護された資源として呼び出し元を認証する**（RFC 7662 §2.1。クライアント認証で行う）。 |
| 根拠 | RFC 8705 §2.1 / RFC 7662 §2.1・§2.3 / #461 |
| テスト | `RT46103_introspectはtls_client_authで認証できる` |

**手順**

1. 証明書で認証して、client_credentials でトークンを取る
1. Subject が一致する証明書を添えて、POST /introspect
1. （対照）Subject が違う証明書を添えて、POST /introspect

**検証（合否を判定する）**

- HTTP 200
- active は true（RFC 7662 §2.2）
- error は invalid_client（RFC 7662 §2.3）

## RT-461.4 `/revoke` は、`tls_client_auth` の登録を、登録した Subject の証明書で認証する（違う Subject では `invalid_client`）

| | |
|---|---|
| 観点 | **失効の口は、秘密を持つクライアントを認証する**（RFC 7009 §2.1）。**断られた要求では、トークンは失効しない**（対照を先に送り、その後に照会で確かめる）。 |
| 根拠 | RFC 8705 §2.1 / RFC 7009 §2.1・§2.2.1 / #461 |
| テスト | `RT46104_revokeはtls_client_authで認証できる` |

**手順**

1. 証明書で認証して、client_credentials でトークンを取る
1. （対照）Subject が違う証明書を添えて、POST /revoke
1. Subject が一致する証明書を添えて、POST /revoke
1. 照会して、失効したことを確かめる

**検証（合否を判定する）**

- error は invalid_client（RFC 7009 §2.2.1）
- HTTP 200（RFC 7009 §2.2）
- active は false（RFC 7662 §2.2）

## RT-463.1 **ACS URL を 2 件登録した SP の要求で、ACS URL が 2 件目と完全一致すれば、2 件目へ Success を返す**

| | |
|---|---|
| 観点 | **SP は複数の ACS を持てる**（SAML Metadata 2.0 §2.4.4 の AssertionConsumerService は IndexedEndpointType）。**要求の AssertionConsumerServiceURL は、SP の登録と照らして確かめる**（SAML Core 2.0 §3.4.1）。**以前は 1 本しか登録できず、同じ SP を別のホスト名（localhost と 127.0.0.1 など）で使えなかった。** |
| 根拠 | SAML Core 2.0 §3.4.1 / SAML Metadata 2.0 §2.4.4 / #463 |
| テスト | `RT46301_要求のACSURLが2件目と一致すれば2件目へ返す` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- フォームの action と Destination が同じ
- StatusCode
- Destination（応答の宛先）は 2 件目
- Recipient は 2 件目

## RT-463.2 **ACS URL を 2 件登録した SP の要求に ACS URL が無ければ、1 件目（既定）へ Success を返す。1 件目は 512 文字を超えても切れない**

| | |
|---|---|
| 観点 | **要求が ACS を指さなければ、IdP は要求者に結び付いた既定の場所へ返す**（SAML Core 2.0 §3.4.1 の AssertionConsumerServiceIndex）。**既定を示す印（isDefault）が無ければ、既定は並びの先頭**（SAML Metadata 2.0 §2.2.3）なので、**登録の先頭を既定とする**（#463）。**1 件目を 512 文字を超える URL にし、列を 2000 文字に広げたことを、3 方言で測る。** |
| 根拠 | SAML Core 2.0 §3.4.1 / SAML Metadata 2.0 §2.2.3 / #463 |
| テスト | `RT46302_要求にACSURLが無ければ1件目へ返す` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- フォームの action と Destination が同じ
- StatusCode
- Destination（応答の宛先）は 1 件目

## RT-463.3 **ACS URL を 2 件登録した SP の要求で、ACS URL がどの登録値とも違えば、1 件目へ Requester を返し、要求の URL へは返さない**

| | |
|---|---|
| 観点 | **要求に書かれた ACS URL をそのまま使うと、任意の URL へアサーションを飛ばせる**（#276）。**n 件にしても、返す先は登録値だけ。** |
| 根拠 | SAML Core 2.0 §3.4.1 / SAML Core 3.2.1 / #276 / #463 |
| テスト | `RT46303_要求のACSURLがどれとも違えば1件目へRequester` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- フォームの action と Destination が同じ
- StatusCode
- Destination（応答の宛先）は 1 件目
- エラー応答に Assertion を入れない

## RT-463.4 **要求の ACS URL が 2 件目と大文字小文字だけ違えば、一致とせず、1 件目へ Requester を返す**

| | |
|---|---|
| 観点 | **照合は登録値との完全一致**（序数。前方一致・大文字小文字を無視した比較にしない。#463）。**n 件のどれかと比べる形にしても、比べ方は 1 本のときと変えない。** |
| 根拠 | SAML Core 2.0 §3.4.1 / #463 |
| テスト | `RT46304_大文字小文字だけ違うACSURLは一致としない` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- フォームの action と Destination が同じ
- StatusCode
- Destination（応答の宛先）は 1 件目
- エラー応答に Assertion を入れない

## RT-469.1 `/authorize` は、**どのオリジンにも CORS を許さない**（ほかの口で許しているオリジンにも）

| | |
|---|---|
| 観点 | **認可エンドポイントはブラウザの画面の移動で使う口で、ほかのオリジンのスクリプトから読ませる口ではない。**FAPI 2.0 は、認可エンドポイントに CORS を使わないことを求める。`RT-265.1` は `/token`・`/userinfo` などの口を測るが、`/authorize` は測っていなかった。 |
| 根拠 | FAPI 2.0 Security Profile §5.2.3 / #469 |
| テスト | `RT46901_authorizeにCORSを付けない` |

**手順**

1. Origin=http://localhost:5610 で GET /authorize と、POST のプリフライト
1. Origin=https://evil.example で GET /authorize と、POST のプリフライト

**検証（合否を判定する）**

- GET の Access-Control-Allow-Origin（Origin=http://localhost:5610）
- プリフライトの Access-Control-Allow-Origin（Origin=http://localhost:5610）
- GET の Access-Control-Allow-Origin（Origin=https://evil.example）
- プリフライトの Access-Control-Allow-Origin（Origin=https://evil.example）

## RT-469.2 **サインインの画面**は、ほかのサイトの枠（`iframe`）に入れさせず（`X-Frame-Options` か CSP の `frame-ancestors`）、フォームに偽造防止のトークンを持つ

| | |
|---|---|
| 観点 | **OP は、利用者とやり取りする画面で、CSRF とクリックジャッキングを防ぐ**（OIDC Core 1.0 §3.1.2.3）。**画面の応答すべてに、グローバルなフィルタ（`FrameOptionsFilter`）が付ける**（#475。以前は偽造防止の部品の既定に任せていた）。**サインインの後の画面は `RT-475.1`・`.2` が測る。** |
| 根拠 | OIDC Core 1.0 §3.1.2.3 / #469 |
| テスト | `RT46902_サインインの画面はクリックジャッキングとCSRFを防ぐ` |

**手順**

1. サインインの画面

**検証（合否を判定する）**

- サインインの画面：ほかのサイトの枠に入れさせない（X-Frame-Options か CSP の frame-ancestors）
- サインインの画面：フォームに偽造防止のトークン（__RequestVerificationToken）が在る

## RT-469.4 **知らないクレームを足した `client_assertion`** でも、クライアント認証が通る

| | |
|---|---|
| 観点 | **OP は、クライアント認証の JWT の知らないクレームを無視する**（OIDC Core 1.0 §9 の MUST）。**断ると、クレームを足す RP（ベンダーの拡張など）が繋がらない。** |
| 根拠 | OIDC Core 1.0 §9 / #469 |
| テスト | `RT46904_client_assertionの知らないクレームは無視する` |

**手順**

1. 認可コードを得る
1. 知らないクレーム（x_e2e_unknown）を足した client_assertion で引き換える

**検証（合否を判定する）**

- HTTP 200
- access_token が返る

## RT-469.5 refresh_token で出し直す ID トークンの **`auth_time` は元の認証の時刻のまま**で、**`nonce` は入れるなら元の値**

| | |
|---|---|
| 観点 | **更新は、利用者の認証をやり直さない。**したがって `auth_time` は元の認証の時刻である（OIDC Core 1.0 §12.2 の MUST）。**`nonce` は、入れるなら元の ID トークンと同じ値**（同 §12.2。入れなくてもよい）。 |
| 根拠 | OIDC Core 1.0 §12.2 / #469 |
| テスト | `RT46905_更新で出すIDトークンのauth_timeとnonceは元と同じ` |

**手順**

1. max_age を付けて認可し、引き換える（auth_time を入れさせる）
1. 1 秒以上あけて、refresh_token で更新する

**検証（合否を判定する）**

- 更新の ID トークンの auth_time は、元と同じ
- 更新の ID トークンに nonce を入れるなら、元と同じ

## RT-469.6 CIBA の認証要求に**知らないパラメタ**（フォームと、署名した `request` の中）を足しても、受け付ける

| | |
|---|---|
| 観点 | **OP は、認証要求の知らないパラメタを無視する**（CIBA Core 1.0 §7.2 の MUST）。**断ると、拡張のパラメタを送るクライアントが繋がらない。** |
| 根拠 | CIBA Core 1.0 §7.2 / #469 |
| テスト | `RT46906_CIBAの知らないパラメタは無視する` |

**手順**

1. 利用者 : 認証デバイスを登録する
1. クライアント : 知らないパラメタ（x_e2e_unknown）を、request の中とフォームの両方に足して POST /ciba_authz

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- HTTP 200
- auth_req_id が返る

## RT-469.7 fapi2 の登録の /par が返す expires_in（request_uri の有効期間）は、600 秒未満

| | |
|---|---|
| 観点 | **FAPI 2.0 は、PAR の `request_uri` の有効期間を 600 秒未満にすることを求める**（有効期間は設定 `RequestObjectExpireTimeSpanFromSeconds` の 1 つで決まる。既定は 300 秒）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / #469 |
| テスト | `RT46907_fapi2のPARのexpires_inは600秒未満` |

**手順**

1. fapi2 の登録で、認可要求を PAR に預ける

**検証（合否を判定する）**

- HTTP 201
- expires_in は 1 以上 600 未満

## RT-469.8 ヘッダの typ が oauth-authz-req+jwt の Request Object を、fapi2 の登録の /par が受ける

| | |
|---|---|
| 観点 | **FAPI 2.0 Message Signing は、`typ` が `oauth-authz-req+jwt` の Request Object を受けることを求める**（RFC 9101 §4 が勧める値。**`typ` を `JWT` に限ると、仕様どおりのクライアントが繋がらない**）。 |
| 根拠 | FAPI 2.0 Message Signing §5.3.1 / RFC 9101 §4 / #469 |
| テスト | `RT46908_typがoauth_authz_req_jwtのRequestObjectを受ける` |

**手順**

1. typ=oauth-authz-req+jwt の Request Object を PAR に預ける

**検証（合否を判定する）**

- HTTP 201
- request_uri が返る

## RT-470.1 MPAS（下流）が、他の実装（Keycloak）の上流の応答（OIDC）を受けてサインインする（同じサイト）

| | |
|---|---|
| 観点 | **MPAS が RP・SP の役で、自前でない OP・IdP の応答**（id_token・UserInfo・SAML2 の応答）**を受けられるか。****自前の上流どうしでは、同じ仕様の読み違いを共有する** |
| 根拠 | OIDC Core 1.0 §3.1.2.5・§3.1.3.7 / #470 |
| テスト | `RT470_1_MPASの下流がKeycloakの上流の応答を受けてサインインする` |

**手順**

1. 下流の管理画面（/IdFederationAdmin）で、Keycloak を上流に足す（oidc）
1. 下流のサインインの画面で、Keycloak の上流のボタンを押し、Keycloak でサインインする

**検証（合否を判定する）**

- 前提：Keycloak のサインインの画面へ送られた
- Keycloak から下流の戻り口へ戻る
- 前提：下流と Keycloak のサイトの関係が、ケースのとおり（別のサイト・同じサイト）
- 下流にサインインできた（保護された画面が開く）
- 下流の管理の画面に、Keycloak の利用者（e2e_kc_user / e2e_kc_user@example.com）が出る

**観測（判定しない）**

- 使っているブラウザ
- 戻りの POST の Origin

## RT-470.2 他の実装（Keycloak）の下流が、MPAS の上流の応答（OIDC）を受けて、RP へ認可コードを返す

| | |
|---|---|
| 観点 | **MPAS が OP・IdP の役で出す応答**（id_token・UserInfo・SAML2 の応答と、その署名）**を、自前でない RP・SP が受けられるか** |
| 根拠 | OIDC Core 1.0 §3.1.2.5・§3.1.3.7・§5.3.2 / #470 |
| テスト | `RT470_2_Keycloakの下流がMPASの上流の応答を受けてRPへ返す(protocol: "oidc")` |

**手順**

1. RP から Keycloak の認可エンドポイントへ送る（kc_idp_hint で上流の MPAS を指す）。MPAS のサインインの画面へ送られる
1. 上流の MPAS でサインインし、Keycloak へ戻る（同意の画面が出れば許可する）。Keycloak が RP へ認可コードを返す
1. RP が Keycloak で code をトークンに引き換え、id_token を読む

**検証（合否を判定する）**

- 前提：上流の MPAS のサインインの画面へ送られた
- RP の redirect_uri へ code が返る
- 返った state が、要求の state
- Keycloak が id_token を返す
- id_token の nonce が、要求の nonce
- Keycloak の利用者が、上流の MPAS の主体（sub）から作られた
- id_token の email が、上流の MPAS の利用者のメアド（UserInfo から読んだ）

**観測（判定しない）**

- 使っているブラウザ

## RT-470.3 上流（Keycloak）が署名の鍵を入れ替えた後も、MPAS（下流）が新しい鍵で署名した id_token を受ける

| | |
|---|---|
| 観点 | **上流が鍵を入れ替えたら、下流は `jwks_uri` を読み直して新しい `kid` の鍵を引くか。****入れ替えの前に一度連携し、前の鍵を読んだ状態から測る** |
| 根拠 | OIDC Core 1.0 §10.1.1 / #470 |
| テスト | `RT470_3_Keycloakの上流が鍵を入れ替えてもMPASの下流が受ける` |

**手順**

1. 下流の管理画面で、Keycloak を上流に足す（oidc）
1. 入れ替えの前： 下流のサインインの画面で、Keycloak の上流のボタンを押し、Keycloak でサインインする
1. Keycloak の管理の API で、今の鍵より優先度の高い鍵を足す（以後の署名は新しい鍵になる）
1. 取り直しの下限（1 分）が過ぎるまで待つ
1. 入れ替えの後： 下流のサインインの画面で、Keycloak の上流のボタンを押し、Keycloak でサインインする

**検証（合否を判定する）**

- 前提：入れ替えの前に、Keycloak の上流でサインインできた（下流が前の鍵を読んだ）
- 前提：Keycloak の署名の鍵（RS256 の kid）が変わった
- 入れ替えの後も、新しい鍵で署名した id_token を受けてサインインする

**補足**

- **下流が上流の鍵を取り直すかどうかは、Open棟梁 の `RemoteJwkSetStore` が、前に取った時刻から 1 分の下限で決める**（`MinRefetchInterval`。`kid` を偽った id_token で、外から何度も取得を起こせないように。OpenTouryo#718）。**(2) で鍵を取ってから 1 分経たないうちは、知らない `kid` でも取り直さない**ので、待たずに送ると断られる（`RT-363.1`（`JwksUriTests`）と、適合性テストの `oidcc-refresh-token-rp-key-rotation` も、入れ替えの後に待つ）。

## RT-471.1 **fapi2 の登録の認可コードは、60 秒を過ぎたら `invalid_grant` で断る（同じ形の要求を、待たずに送れば引き換えられる）。normal の登録の認可コードは、同じ時間の後も引き換えられる。引き換えたコードを 60 秒の後に再び送っても、1 回目に出したトークンを失効させる**

| | |
|---|---|
| 観点 | **FAPI 2.0 は、認可コードの寿命を最大 60 秒にすることを求める**（§5.3.2.1 の 11）。**以前は、設定の 1 つの寿命（既定 600 秒）で、登録種別によらず同じだった。****normal の登録は、設定の寿命のまま**（寿命を全体で縮めていない）。**コードの再利用は、寿命を過ぎていても失効させる**（RFC 6749 §4.1.2。寿命で先に断ると、再利用に気付ける時間が 60 秒に縮む。#421 の後退を防ぐ）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.1 / RFC 6749 §4.1.2 / #471 |
| テスト | `RT47101_fapi2の認可コードは60秒で切れる` |

**手順**

1. fapi2 の認可コードを得て、待たずに引き換える（対照。同じ形の要求が通ること）
1. fapi2 と normal の認可コードを、もう 1 つずつ得る（引き換えない）
1. 62 秒待つ
1. fapi2 の認可コードを、(1) と同じ形で引き換える
1. normal の認可コードを引き換える
1. (1) で引き換えた fapi2 の認可コードを、もう一度送る
1. (1) の refresh_token で更新する

**検証（合否を判定する）**

- 待たずに引き換えれば HTTP 200
- HTTP 400 ＋ invalid_grant（期限切れ）
- トークンを出さない
- HTTP 200（normal は設定の寿命のまま）
- access_token を出す
- HTTP 400 ＋ invalid_grant
- HTTP 400 ＋ invalid_grant（再利用で失効した）

## RT-472.1 **一度クライアント認証に使った client_assertion は、`exp` の前でも、同じ口でも別の口でも `invalid_client` で断る。新しく作った client_assertion なら通る**

| | |
|---|---|
| 観点 | **OIDC Core 1.0 §9 は、`private_key_jwt` の JWT を 1 回だけ使うことを MUST で求める。****以前は記録しておらず、漏れた JWT を `exp` まで使い回せた**（#294 で RFC 7523 §3 の MAY として見送っていた）。**記録は `iss` と `jti` の組で、口を問わない。** |
| 根拠 | OIDC Core 1.0 §9 / #472 |
| テスト | `RT47201_同じclient_assertionの2回目は断る` |

**手順**

1. client_assertion で /revoke を呼ぶ
1. 同じ client_assertion で、もう一度 /revoke を呼ぶ
1. 同じ client_assertion で /introspect を呼ぶ（別の口）
1. 対照：新しく作った client_assertion で /revoke を呼ぶ

**検証（合否を判定する）**

- 1 回目は認証が通る（HTTP 200）
- HTTP 401 ＋ invalid_client
- HTTP 401 ＋ invalid_client
- 認証が通る（HTTP 200）

## RT-472.2 **`jti` の無い・文字列でない client_assertion は `invalid_client` で断る。日付の形の `jti`、文字列の数字の `exp` は受ける**

| | |
|---|---|
| 観点 | **OIDC Core 1.0 §9 は `jti` を REQUIRED とする。`jti` が無ければ、1 回だけを確かめられない**（#472 で、断ると決めた）。**日付の形の文字列も `jti` として受ける**（既定の読み方は日付に変え、文字列として読めない。OpenTouryo#662・#403）。 |
| 根拠 | OIDC Core 1.0 §9 / #472 |
| テスト | `RT47202_jtiが無いclient_assertionは断る` |

**手順**

1. jti の無い client_assertion
1. jti が数値の client_assertion
1. 対照：jti が日付の形の文字列の client_assertion
1. 対照：exp を文字列の数字で書いた client_assertion（Open棟梁 の JwtAssertion が作る形）

**検証（合否を判定する）**

- HTTP 401 ＋ invalid_client
- HTTP 401 ＋ invalid_client
- 認証が通る（HTTP 200）
- 認証が通る（HTTP 200）

## RT-473.1 トークンの照会（`/introspect`）の応答の `exp`・`iat`・`nbf` は **JSON の数値**で、アクセス トークンの値と同じ

| | |
|---|---|
| 観点 | **`exp`・`iat`・`nbf` は整数の時刻（Integer timestamp）**（RFC 7662 §2.2）。**以前は、トークンのクレームの値をそのまま写し、JSON の文字列で返していた**（RFC 6749 §5.1 の `expires_in` と同じ種類の誤り。#294・#353）。 |
| 根拠 | RFC 7662 §2.2 / #473 |
| テスト | `RT47301_照会の応答のexp_iat_nbfはJSONの数値` |

**手順**

1. アクセス トークンを得る
1. 発行先の資格情報で照会する

**検証（合否を判定する）**

- active が true
- exp の型（JSON の数値）
- exp の値は、アクセス トークンの exp と同じ
- iat の型（JSON の数値）
- iat の値は、アクセス トークンの iat と同じ
- nbf の型（JSON の数値）
- nbf の値は、アクセス トークンの nbf と同じ

## RT-474.1 トークン エンドポイントのエラー（ROPC の誤ったパスワード）の `error_description` は、要求の言語が日本語（`Accept-Language: ja-JP`）でも、RFC 6749 §5.2 の文字（%x20-21 / %x23-5B / %x5D-7E）だけ

| | |
|---|---|
| 観点 | **`error_description` に、この範囲の外の文字を入れてはならない**（RFC 6749 §5.2 の MUST NOT）。**以前は、地域化したリソースを要求の言語で引いていたので、日本語になっていた。** |
| 根拠 | RFC 6749 §5.2 / #474 |
| テスト | `RT47401_トークンのerror_descriptionは地域化しない` |

**手順**

1. 実在する利用者 ＋ 誤ったパスワードで、トークンを要求する

**検証（合否を判定する）**

- error
- error_description が在る
- **error_description は RFC 6749 §5.2 の文字だけ**（日本語にならない）

## RT-474.2 認可エンドポイントのエラー画面（登録の無い `client_id`）の説明は、要求の言語（`Accept-Language: ja-JP`）で出す

| | |
|---|---|
| 観点 | **RP へ返す `error_description` は地域化しない**（RFC 6749 §5.2。RT-474.1）が、**利用者に見せるエラー画面の文面は、今までどおり要求の言語で出す**（#474 で決めた）。**登録の無い `client_id` は RP へ返さず、エラー画面にする**（RFC 6749 §4.1.2.1）。 |
| 根拠 | RFC 6749 §4.1.2.1 / #474（設計：ErrorDescriptions.ForScreen の remarks） |
| テスト | `RT47402_認可のエラー画面の説明は地域化する` |

**手順**

1. 登録の無い client_id で認可を要求する

**検証（合否を判定する）**

- RP へ返さず、エラー画面になる
- **説明は日本語**（ja.resx の Invalid_client_id）

## RT-475.1 **同意の画面**（サインインの後）に、`X-Frame-Options: SAMEORIGIN` と CSP の `frame-ancestors 'self'` が付く

| | |
|---|---|
| 観点 | **OP は、利用者とやり取りする画面で、クリックジャッキングを防ぐ**（OIDC Core 1.0 §3.1.2.3）。**以前は、net10.0 版の同意の画面に、どちらも付いていなかった**（偽造防止の部品が、Cookie を新しく作った応答にしか付けないため）。**ほかのサイトが同意の画面を枠に入れて、利用者に「許可」を押させる余地があった。** |
| 根拠 | OIDC Core 1.0 §3.1.2.3 / RFC 9700 §4.16 / #475 |
| テスト | `RT47501_同意の画面は枠に入れさせない` |

**手順**

1. prompt=consent で認可を要求し、同意の画面を開く

**検証（合否を判定する）**

- 前提：同意の画面が出る
- 同意の画面：X-Frame-Options
- 同意の画面：CSP の frame-ancestors 'self'

## RT-475.2 **ほかの画面**（管理画面・認可のエラー画面）にも、`X-Frame-Options: SAMEORIGIN` と CSP の `frame-ancestors 'self'` が付く

| | |
|---|---|
| 観点 | **付けるのは、画面ごとではなく、画面の応答すべてに掛かるグローバルなフィルタ**（`FrameOptionsFilter`）。**偽造防止のトークンを出さない画面にも付く**ことを、代表の画面で測る。 |
| 根拠 | OIDC Core 1.0 §3.1.2.3 / #475 |
| テスト | `RT47502_ほかの画面も枠に入れさせない` |

**手順**

1. 管理画面
1. 登録されていない client_id で認可を要求し、エラー画面を出す（redirect_uri へは返せない）

**検証（合否を判定する）**

- 前提：管理画面が出る
- 管理画面：X-Frame-Options
- 管理画面：CSP の frame-ancestors 'self'
- 前提：エラー画面が出る（リダイレクトしない）
- 認可のエラー画面：X-Frame-Options
- 認可のエラー画面：CSP の frame-ancestors 'self'

## RT-475.3 **form_post の応答の画面**（`redirect_uri` へ自動で送る画面）には、`X-Frame-Options` も CSP の `frame-ancestors` も付けない

| | |
|---|---|
| 観点 | **RP は、枠の中で `prompt=none` を送り、この画面で結果を受け取る**（無音の認可。`RT-457.3`）。**付けると、別のサイトの RP の枠の中で、結果を受け取れなくなる。****利用者が押すボタンが無く、自動で送るだけ**なので、クリックジャッキングは当たらない（#475 で決めた）。 |
| 根拠 | #475（設計：FrameOptions の remarks。RT-457.3 の枠の中の prompt=none） |
| テスト | `RT47503_form_postの応答の画面は枠に入れてよい` |

**手順**

1. response_mode=form_post で認可を要求する

**検証（合否を判定する）**

- 前提：form_post の応答の画面が出る（redirect_uri へ送るフォーム）
- X-Frame-Options を付けない
- CSP の frame-ancestors を付けない

## RT-476.1 **自分が出していない ID トークン**（OP のアクセス トークンを含む）を `id_token_hint` にした認可要求は、`invalid_request` を返す（認可コードを返さない）

| | |
|---|---|
| 観点 | **OP は、`id_token_hint` の ID トークンを自分が出したかを確かめる**（OIDC Core 1.0 §3.1.2.2 の MUST）。**以前は `id_token_hint` を読んでおらず、ほかの OP の ID トークンをヒントにした `prompt=none` にも認可コードを返していた。**適合性テストの `oidcc-id-token-hint` は、正しいヒントで成功することだけを測る。 |
| 根拠 | OIDC Core 1.0 §3.1.2.2 / #476 |
| テスト | `RT47601_自分が出していないIDトークンのヒントは断る` |

**手順**

1. ヒント：ほかの OP の iss（https://evil.example）・RP の鍵の署名
1. ヒント：自分の iss・RP の鍵の署名（OP の鍵ではない）
1. ヒント：OP が出したアクセス トークン（ID トークンではない）

**検証（合否を判定する）**

- ほかの OP の iss（https://evil.example）・RP の鍵の署名：認可コードを返さない
- ほかの OP の iss（https://evil.example）・RP の鍵の署名：error
- 自分の iss・RP の鍵の署名（OP の鍵ではない）：認可コードを返さない
- 自分の iss・RP の鍵の署名（OP の鍵ではない）：error
- OP が出したアクセス トークン（ID トークンではない）：認可コードを返さない
- OP が出したアクセス トークン（ID トークンではない）：error

## RT-476.2 **別の利用者の ID トークン**を `id_token_hint` にした `prompt=none` の認可要求は、`login_required` を返す（認可コードを返さない）

| | |
|---|---|
| 観点 | **OP は、特定の利用者を求める要求に、違う利用者の ID トークン・アクセス トークンを返さない**（OIDC Core 1.0 §3.1.2.2 の MUST NOT）。**`prompt=none` では利用者とやり取りできないので、`login_required`**（§3.1.2.1）。**以前は、ヒントの利用者を見ずに、今サインインしている利用者の認可コードを返していた。** |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / §3.1.2.2 / #476 |
| テスト | `RT47602_別の利用者のヒントにprompt_noneならlogin_required` |

**手順**

1. 別の利用者の ID トークンを得る
1. その ID トークンをヒントにして、prompt=none で認可を要求する

**検証（合否を判定する）**

- 認可コードを返さない
- error

## RT-476.3 **別の利用者の ID トークン**を `id_token_hint` にした認可要求（`prompt=none` でない）は、**1 回サインインし直させ**、**やり直しても別の利用者なら `login_required`** を返す

| | |
|---|---|
| 観点 | **ヒントの利用者が「この要求の結果サインインすれば」成功を返し、そうでなければエラーを返す**（OIDC Core 1.0 §3.1.2.1 の MUST）。**サインインし直す機会は 1 回**（再認証の印で、繰り返さない。#476 で決めた）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / #476 |
| テスト | `RT47603_別の利用者のヒントはサインインし直させ違えばlogin_required` |

**手順**

1. 別の利用者の ID トークンをヒントにして、認可を要求する
1. 同じ（ヒントと違う）利用者でサインインし直し、同じ認可を要求する

**検証（合否を判定する）**

- 認可コードを返さない
- サインインし直す経路へ送られる（同じ認可の URL へ戻される）
- 認可コードを返さない
- error（繰り返さずに断る）

## RT-476.4 別の利用者の ID トークンを `id_token_hint` にした認可要求で、**ヒントの利用者でサインインし直せば、認可を続ける**（認可コードを返す）

| | |
|---|---|
| 観点 | **ヒントの利用者が「この要求の結果サインインすれば」成功を返す**（OIDC Core 1.0 §3.1.2.1）。**返す認可コードは、ヒントの利用者のもの**（トークンの `sub` がヒントと同じ）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / #476 |
| テスト | `RT47604_ヒントの利用者でサインインし直せば認可を続ける` |

**手順**

1. 別の利用者の ID トークンをヒントにして、認可を要求する（サインインし直す経路へ送られる）
1. ヒントの利用者でサインインし直し、同じ認可を要求する

**検証（合否を判定する）**

- 前提：サインインし直す経路へ送られる
- 認可コードを返す
- ID トークンの sub は、ヒントの sub と同じ

## RT-476.5 **今サインインしている利用者の ID トークン**を `id_token_hint` にした `prompt=none` の認可要求は、認可コードを返す（`subject_types` が `public` の登録と `pairwise` の登録）

| | |
|---|---|
| 観点 | **ヒントの利用者がサインインしていれば、成功を返す**（OIDC Core 1.0 §3.1.2.1）。**ヒントの `sub` から、`aud` の登録の `subject_types` に従って利用者を引く**ので、`pairwise` の `sub`（PPID）でも照合できる（OIDC Core 1.0 §8.1）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / §8.1 / #476 |
| テスト | `RT47605_今の利用者のヒントは通る` |

**手順**

1. TestClient（public）：ID トークンを得て、それをヒントにして prompt=none で認可を要求する
1. TestClient_5（pairwise）：ID トークンを得て、それをヒントにして prompt=none で認可を要求する

**検証（合否を判定する）**

- TestClient（public）：認可コードを返す
- TestClient_5（pairwise）：認可コードを返す

## RT-476.6 **PAR に預けた `id_token_hint`**（別の利用者の ID トークン。`prompt=none`）も確かめ、`login_required` を返す

| | |
|---|---|
| 観点 | **Request Object（PAR・`/ros`）が在ると、外側のパラメタではなく、預けた値で認可を続ける。****`id_token_hint` も預けた値を確かめる**（OIDC Core 1.0 §3.1.2.2。RFC 9126 §4）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.2 / RFC 9126 §4 / #476 |
| テスト | `RT47606_PARに預けたid_token_hintも確かめる` |

**手順**

1. id_token_hint を付けた認可要求を、PAR に預ける
1. request_uri で認可を要求する

**検証（合否を判定する）**

- 前提：request_uri が返る
- 認可コードを返さない
- error

## RT-476.7 **同意の画面からの送信**（`<認可の口>/consent`）でも `id_token_hint` を確かめ直し、別の利用者のヒントなら `login_required`、自分が出していないヒントなら `invalid_request` を返す（認可コードを返さない）

| | |
|---|---|
| 観点 | **同意の送信の口は、認可要求のクエリを読み直して認可コードを出す**（#359）。**GET の口で確かめた後に、送信先のクエリのヒントが変わっても、違う利用者の認可コードを返さない**（OIDC Core 1.0 §3.1.2.2 の MUST NOT）。**ここではサインインし直させない**（やり直しは GET の口が受け持つ）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.2 / #476 |
| テスト | `RT47607_同意の画面からの送信でもid_token_hintを確かめ直す` |

**手順**

1. 今の利用者の ID トークンをヒントにして、prompt=consent で同意の画面を出す
1. 送信先のクエリのヒントを「別の利用者の ID トークン」に差し替えて、「許可」を送る
1. 送信先のクエリのヒントを「自分が出していない ID トークン」に差し替えて、「許可」を送る

**検証（合否を判定する）**

- 前提：同意の画面が出る
- 別の利用者の ID トークン：認可コードを返さない
- 別の利用者の ID トークン：error
- 自分が出していない ID トークン：認可コードを返さない
- 自分が出していない ID トークン：error

## RT-477.1 **1024 ビットの RSA の鍵を jwks に登録したクライアントは、その鍵の client_assertion（PS256・RS256）で認証できない（invalid_client）。2048 ビットの鍵なら認証できる**

| | |
|---|---|
| 観点 | **RFC 7518 §3.3・§3.5 は、RS256・PS256 に 2048 ビット以上の鍵を求める**（MUST。FAPI 2.0 Security Profile §5.4.1 も同じ）。**以前は alg と鍵の種類だけを見ており、短い鍵で署名した JWT も検証が通った。** **登録の種別によらず当てる**（#477 の決め）。**鍵はテストの中で作る**（短い鍵を構成ファイルに置かない）。 |
| 根拠 | RFC 7518 §3.3 / RFC 7518 §3.5 / FAPI 2.0 Security Profile §5.4.1 / #477 |
| テスト | `RT47701_2048ビットより短いRSAの鍵のclient_assertionでは認証しない` |

**手順**

1. 1024 ビットの鍵で登録する（登録では断らない。鍵は検証のときに見る）
1. その鍵で署名した client_assertion（PS256・RS256）は、認証が通らない
1. （対照）2048 ビットの鍵なら、client_assertion で認証が通る（JWK に alg の無い鍵は RS256 でだけ使う。#552）

**検証（合否を判定する）**

- 1024 ビットの鍵の登録：HTTP の状態は 201
- **PS256：HTTP の状態は 401**
- **PS256：error は invalid_client**
- **RS256：HTTP の状態は 401**
- **RS256：error は invalid_client**
- 2048 ビットの鍵の登録：HTTP の状態は 201
- HTTP の状態は 200

## RT-477.2 **1024 ビットの RSA の鍵を jwks に登録したクライアントの、その鍵で署名した Request Object は、PAR で断る（invalid_request。使える鍵が無い）。2048 ビットの鍵なら受ける**

| | |
|---|---|
| 観点 | **RFC 7518 §3.3 は、RS256 に 2048 ビット以上の鍵を求める**（MUST。FAPI 2.0 Security Profile §5.4.1 も同じ）。**Request Object の検証鍵は、クライアント認証と同じ部品で選ぶ**（`VerifyingJwsOf`）。**短い鍵は、登録されていないのと同じ**に扱う。 |
| 根拠 | RFC 7518 §3.3 / RFC 9126 §2.1 / FAPI 2.0 Security Profile §5.4.1 / #477 |
| テスト | `RT47702_2048ビットより短いRSAの鍵のRequestObjectは受けない` |

**手順**

1. 1024 ビットの鍵で登録し、その鍵で署名した Request Object を PAR に送る
1. （対照）2048 ビットの鍵なら、同じ形の Request Object を受ける

**検証（合否を判定する）**

- 1024 ビットの鍵の登録：HTTP の状態は 201
- **RS256：HTTP の状態は 400**
- **RS256：error は invalid_request**
- **RS256：断った理由は、使える鍵が無いこと（RSA の鍵は 2048 ビット以上）**
- RS256：request_uri を返さない
- **PS256：HTTP の状態は 400**
- **PS256：error は invalid_request**
- **PS256：断った理由は、使える鍵が無いこと（RSA の鍵は 2048 ビット以上）**
- PS256：request_uri を返さない
- 2048 ビットの鍵の登録：HTTP の状態は 201
- HTTP の状態は 201
- request_uri が返る

## RT-478.1 fapi2 の登録は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。**ループバックの http** は断らない

| | |
|---|---|
| 観点 | **認可サーバは、暗号化しない接続で認可の応答を送らない。http の redirect URI は、ループバックを使うネイティブ アプリのほかは許さない**（FAPI 2.0 Security Profile §5.3.2.2 の shall not）。**以前は、登録との完全一致だけを見ていた**ので、http の `redirect_uri` へエラー・認可コードを返していた。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / #478 |
| テスト | `RT47801_fapi2はループバックでないhttpのredirect_uriを断る` |

**手順**

1. ループバックでない http（http://rp478.e2e.example/cb）
1. ループバックの http（http://127.0.0.1:12347/cb）

**検証（合否を判定する）**

- **その redirect_uri へ応答しない**（Location が無い・別の宛先）
- エラー画面になる
- **断った理由が、redirect_uri のスキーム**
- **ループバックの http は、redirect_uri の確かめを通る**（後の確かめのエラーを、その redirect_uri へ返す。理由は http のスキームではない）

**観測（判定しない）**

- ループバックの http のときの応答
  - **PKCE・PAR を付けない fapi2 の要求は、後の確かめ（PKCE・PAR など）で断られる**（後の確かめの理由なので、観測として残す）。

## RT-478.2 fapi1 の登録は、**ループバックの http** の `redirect_uri` にも応答しない（エラー画面）

| | |
|---|---|
| 観点 | **認可サーバは、redirect URI に https を求める**（FAPI 1.0 Baseline §5.2.2 の 20。Advanced §5.2.2 が引き継ぐ）。**ループバックの例外は無い**（FAPI 1.0 Baseline §7.5 は、ネイティブ アプリのループバックの redirect も許さない）。 |
| 根拠 | FAPI 1.0 Baseline §5.2.2 / #478 |
| テスト | `RT47802_fapi1はループバックのhttpのredirect_uriも断る` |

**手順**

1. ループバックの http（http://127.0.0.1:12347/cb）

**検証（合否を判定する）**

- **その redirect_uri へ応答しない**（Location が無い・別の宛先）
- エラー画面になる
- **断った理由が、redirect_uri のスキーム**

## RT-478.3 Implicit（`response_type=id_token`）は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。**ループバックの http の Implicit** は断らない

| | |
|---|---|
| 観点 | **Implicit の Redirection URI は、ネイティブ アプリのループバック（localhost・127.0.0.1・[::1]）のほか、http を使ってはならない**（OIDC Core 1.0 §3.2.2.1 の MUST NOT）。**認可コード・Hybrid は `RT-546.1`**（#546）。 |
| 根拠 | OIDC Core 1.0 §3.2.2.1 / #478 |
| テスト | `RT47803_Implicitはループバックでないhttpのredirect_uriを断る` |

**手順**

1. Implicit ＋ ループバックでない http（http://rp478.e2e.example/cb）
1. Implicit ＋ ループバックの http（response_type=id_token）

**検証（合否を判定する）**

- **その redirect_uri へ応答しない**（Location が無い・別の宛先）
- エラー画面になる
- **断った理由が、redirect_uri のスキーム**
- Implicit ＋ ループバックの http：**登録した redirect_uri へ応答する**（断らない）

## RT-479.1 **区切りを含む電話番号を、E.164 の形にそろえて SMS で確かめる。確かめ済みの `phone_number` は E.164 の形で、`phone_number_verified` は true**

| | |
|---|---|
| 観点 | **OIDC Core 1.0 §5.1 は、`phone_number_verified` が true なら `phone_number` を E.164 の形にすることを MUST で求める。****以前は入力のまま保存して出し、SMS は先頭に `+` を付けて送っていた**ので、確かめ済みの番号が `+` の無い形で出ていた。**入力で、区切り（空白・`-`）を取り除いてそろえる**（#479）。 |
| 根拠 | OIDC Core 1.0 §5.1 / #479 |
| テスト | `RT47901_確かめ済みのphone_numberはE164の形` |

**手順**

1. 使い捨ての利用者を作り、サインインする
1. 区切りを含む形（+81 90-XXXX-XXXX）で、電話番号を送る
1. 送信箱から、E.164 の形の宛先に届いた SMS のコードを読む
1. コードで、電話番号を確かめる
1. scope=openid phone で認可コードを引き換え、/userinfo を叩く

**検証（合否を判定する）**

- 確かめの画面へ、E.164 の形の番号を渡す
- E.164 の形の宛先に SMS が届く
- phone_number_verified は true
- phone_number は E.164 の形

## RT-479.2 **国番号の無い電話番号（090-…）は、入力の画面に戻して断る。SMS を送らず、番号を保存しない**

| | |
|---|---|
| 観点 | **E.164 の形にできない番号は受けない。国番号は補わない**（国ごとの規則を持たない。#479 で決めた）。**以前は `[Phone]` 属性の緩い確かめだけで、入力のまま保存していた。** |
| 根拠 | OIDC Core 1.0 §5.1 / #479 |
| テスト | `RT47902_国番号の無い電話番号は画面で断る` |

**手順**

1. 使い捨ての利用者を作り、サインインする
1. 国番号の無い形（090-XXXX-XXXX）で、電話番号を送る
1. SMS を送っていない
1. /userinfo に phone_number が出ない（保存していない）

**検証（合否を判定する）**

- 入力の画面に戻す（確かめの画面へ進まない）
- 送った SMS の数
- phone_number は無い

## RT-482.1 **id_token を暗号化する RSA の鍵が 1024 ビットの fapi2 の登録は、認可コードの引き換えで unauthorized_client になり、トークンを出さない。2048 ビットの鍵なら、暗号化した id_token（JWE）を出す**

| | |
|---|---|
| 観点 | **RFC 7518 §4.2・§4.3 は、RSA-OAEP に 2048 ビット以上の鍵を求める**（MUST）。**以前は鍵の長さを見ずに、短い鍵で id_token を暗号化していた。** **暗号化せずに返すことはしない**（暗号化を求める登録に、平文の id_token を返さない。#482 の決め）。 |
| 根拠 | RFC 7518 §4.2 / RFC 7518 §4.3 / #482 |
| テスト | `RT48201_暗号化のRSAの鍵が短いfapi2の登録にはトークンを出さない` |

**手順**

1. 暗号化の鍵が 1024 ビットの fapi2 の登録は、引き換えで断る
1. （対照）暗号化の鍵が 2048 ビットなら、暗号化した id_token（JWE。5 つの部分）を出す

**検証（合否を判定する）**

- **HTTP の状態は 400**
- **error は unauthorized_client**
- **error_description は、鍵の長さが理由だと書く**
- **access_token・id_token を出さない**
- HTTP の状態は 200
- id_token は JWE（5 つの部分）

## RT-483.2 **同じ client_assertion（同じ `jti`）でクライアント認証を同時に送っても、認証が通るのは 1 つだけ**

| | |
|---|---|
| 観点 | **`private_key_jwt` の JWT は 1 回しか使えない**（OIDC Core 1.0 §9 の MUST。#472 で `jti` を記録した）。**記録は、すべての確かめを終えてから書く**ので、**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。 |
| 根拠 | OIDC Core 1.0 §9 / #483 |
| テスト | `RT48302_同じclient_assertionを同時に送っても認証は1回` |

**手順**

1. client_assertion を 1 つ作る
1. 同じ client_assertion で、同時に 10 回 /revoke を呼ぶ

**検証（合否を判定する）**

- **認証が通った（HTTP 200）のは 1 つだけ**

## RT-483.3 **同じ DPoP の証明（同じ `jti`）を添えて `/userinfo` を同時に呼んでも、通るのは 1 つだけ**

| | |
|---|---|
| 観点 | **一度使った証明は、二度と通らない**（RFC 9449 §11.1。#311 で `jti` を記録した）。**検証に通った証明だけを記録する**ので、**同時に来た要求の両方が「未使用」と読めて、両方が通る**ことがないかを測る。 |
| 根拠 | RFC 9449 §11.1 / #483 |
| テスト | `RT48303_同じDPoPの証明を同時に送っても通るのは1回` |

**手順**

1. DPoP に縛った access_token を得て、証明を 1 つ作る
1. 同じ証明で、同時に 10 回 /userinfo を呼ぶ

**検証（合否を判定する）**

- **通った（HTTP 200）のは 1 つだけ**

## RT-483.4 **トークンを受け取った後の auth_req_id で、もう一度ポーリングしても、トークンを出さず `invalid_grant` を返す**

| | |
|---|---|
| 観点 | **auth_req_id は、許可 1 回につきトークン 1 回**（device_code の `EX-4.5` と同じ）。**引き換えた後の auth_req_id は無効**で、CIBA Core §11 は無効な auth_req_id に `invalid_grant` を返すとする。 |
| 根拠 | CIBA Core 1.0 §11 / #483 |
| テスト | `RT48304_トークンを受け取った後のauth_req_idは使えない` |

**手順**

1. ユーザ : 認証デバイスを登録する
1. クライアント : CIBA の認証リクエストを送り、ユーザが認証デバイスで許可する
1. クライアント : ポーリングして、トークンを受け取る
1. クライアント : 同じ auth_req_id で、もう一度ポーリングする

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- トークンを出さない
- HTTP 400 ＋ invalid_grant

## RT-483.5 **ユーザが拒否した device_code で、`access_denied` を受けた後にもう一度ポーリングしても、トークンを出さない**

| | |
|---|---|
| 観点 | **拒否は取り消せない**（RFC 8628 §3.5 の `access_denied`）。**2 回目以降の返し方は仕様が定めない**ので、エラーの値は観測にする。 |
| 根拠 | RFC 8628 §3.5 / #483 |
| テスト | `RT48305_拒否したdevice_codeでもう一度ポーリングしてもトークンを出さない` |

**手順**

1. 機器 : device_code と user_code を得て、ユーザが拒否する
1. 機器 : ポーリングして access_denied を受ける
1. 機器 : 同じ device_code で、もう一度ポーリングする

**検証（合否を判定する）**

- トークンを出さない
- エラーの応答を返す（`authorization_pending` に戻らない）

**観測（判定しない）**

- 2 回目の返し方
  - 仕様は 2 回目以降の値を定めない。記録するだけで、判定しない。

## RT-483.6 **ユーザが拒否した auth_req_id で、`access_denied` を受けた後にもう一度ポーリングしても、トークンを出さない**

| | |
|---|---|
| 観点 | **拒否は取り消せない**（CIBA Core §11 の `access_denied`）。**2 回目以降の返し方は仕様が定めない**ので、エラーの値は観測にする。 |
| 根拠 | CIBA Core 1.0 §11 / #483 |
| テスト | `RT48306_拒否したauth_req_idでもう一度ポーリングしてもトークンを出さない` |

**手順**

1. ユーザ : 認証デバイスを登録する
1. クライアント : CIBA の認証リクエストを送り、ユーザが認証デバイスで拒否する
1. クライアント : ポーリングして access_denied を受ける
1. クライアント : 同じ auth_req_id で、もう一度ポーリングする

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- トークンを出さない
- エラーの応答を返す（`authorization_pending` に戻らない）

**観測（判定しない）**

- 2 回目の返し方
  - 仕様は 2 回目以降の値を定めない。記録するだけで、判定しない。

## RT-483.7 **別のクライアントが自分の資格情報で出した refresh_token は `invalid_grant` で断り、出されたクライアントの refresh_token は、その後も更新に使える**

| | |
|---|---|
| 観点 | **refresh_token は、発行したクライアントに縛られる**（RFC 6749 §6 は、認証したクライアントに出したものかを確かめるとする。§10.4）。**別のクライアントが出しただけで、正規のクライアントの refresh_token を使えなくしない**（値を知る者が、正規の利用者のトークンを止められてしまう。認可コードの `RT-421.3` と同じ考え）。 |
| 根拠 | RFC 6749 §6・§10.4 / #421 / #483 |
| テスト | `RT48307_別のクライアントが出したrefresh_tokenは断る` |

**手順**

1. MVC_Sample で refresh_token を得る
1. TestClient が、自分の資格情報で、その refresh_token を出す
1. MVC_Sample が、同じ refresh_token で更新する

**検証（合否を判定する）**

- トークンを出さない
- HTTP 400 ＋ invalid_grant
- 出されたクライアントは、その後も更新できる

## RT-483.8 **`/end_session` でログアウトした後の `prompt=none` の認可要求は、`id_token_hint`（ログアウトの前に出した ID トークン）を添えても、redirect_uri へ `login_required` を返す**

| | |
|---|---|
| 観点 | **ログアウトすれば、OP のセッションは無い。** `prompt=none` で認証できなければ `login_required` を返す（OIDC Core §3.1.2.6）。**ログアウトの前に出した ID トークンをヒントにしても、セッションを生き返らせない**（`id_token_hint` は、今のセッションの利用者を示すヒントで、認証の代わりにならない。§3.1.2.1）。 |
| 根拠 | OIDC Core 1.0 §3.1.2.1・§3.1.2.6 / RP-Initiated Logout 1.0 §2 / #483 |
| テスト | `RT48308_ログアウトした後のprompt_noneはlogin_required` |

**手順**

1. サインインして、ID トークンを得る
1. id_token_hint を添えて /end_session でログアウトする
1. prompt=none で認可要求を送る（id_token_hint なし）
1. prompt=none で、ログアウトの前の ID トークンを id_token_hint に添えて送る

**検証（合否を判定する）**

- id_token_hint なし : 認可コードを返さない
- id_token_hint なし : redirect_uri へ返る（サインインの画面を出さない）
- id_token_hint なし : エラーは login_required
- id_token_hint なし : state がそのまま返る
- ログアウトの前の id_token_hint : 認可コードを返さない
- ログアウトの前の id_token_hint : redirect_uri へ返る（サインインの画面を出さない）
- ログアウトの前の id_token_hint : エラーは login_required
- ログアウトの前の id_token_hint : state がそのまま返る

## RT-483.9 **Back-Channel Logout で、受け口に届かない RP があっても、`/end_session` はログアウトを終え、受け口のある RP には `logout_token` を届ける**

| | |
|---|---|
| 観点 | **OP は、セッションに参加したすべての RP に伝える**（Back-Channel Logout 1.0 §2.6）。**1 つの RP が応答しない・断るときに、ほかの RP への伝達やログアウトそのものを止めない**（§2.8 は、RP の失敗を OP のログアウトの失敗にしないことを求める）。 |
| 根拠 | OIDC Back-Channel Logout 1.0 §2.6・§2.8 / #483 |
| テスト | `RT48309_一部のRPへの伝達が失敗してもほかのRPに伝える` |

**手順**

1. 届かない受け口を登録した RP を、管理画面で登録し、その RP にトークンを出す（先に台帳に載せる）
1. 受け口のある TestClient_26 にもトークンを出す
1. TestClient_26 の id_token_hint で /end_session を呼ぶ
1. 受け口のある RP に logout_token が届く（背景で送られるので待つ）

**検証（合否を判定する）**

- HTTP 302（ログアウトの応答を返す）
- セッションが消えている
- 届いた logout_token の数
- 届いた logout_token の aud は TestClient_26

**補足**

- **受信箱を空にしてから測る**（前のケースの通知が混ざらないように）。
- **送る順は、トークンを出した順と見て、届かない RP を先に出している**（送る側は直列に送る。`BackChannelLogout.SendAsync`）。**順は外から確かめていない。**

## RT-484.1 SAML2 の IdP の役は、署名を確かめられない要求を、Binding（Redirect・POST）と SP の鍵の有無によらず断る（サインイン済みでも）

| | |
|---|---|
| 観点 | **要求の署名が在れば確かめ、合わなければ中身に頼らない**（SAML Core 3.2.1）。**メタデータで WantAuthnRequestsSigned を広告しているので、署名の無い要求も受けない**（#400）。**署名した HTTP-POST の要求の Destination も、受けた口と照らす**（SAML Bindings §3.5.5.2）。**失敗を HTTP のエラーの状態コードで示さない**（SAML Bindings §3.4.6・§3.5.6）。**#484 の前は、POST の署名の無い要求・サインイン済みの POST の壊れた署名・鍵の無い SP の署名した要求を、測っていなかった。** |
| 根拠 | SAML Core 3.2.1 / SAML Bindings §3.5.5.2 / SAML Bindings §3.4.6 / #400 / #484 |
| テスト | `RT48401_署名を確かめられない要求をBindingと鍵の組で断る` |

**手順**

1. 対照：鍵を登録した SP の、署名した POST の要求は、Success
1. 鍵を登録した SP の、署名の無い POST の要求は、Requester
1. 鍵を登録していない SP の、署名の無い POST の要求は、Requester
1. 鍵を登録した SP の、署名の後に ACS URL を足した POST の要求は、Requester（サインイン済み）
1. 鍵を登録していない SP の、署名した要求（Redirect・POST）は、確かめる鍵が無いので Requester
1. 鍵を登録した SP の、Signature の値を壊した Redirect の要求は、Requester（サインイン済み）
1. 鍵を登録した SP の、署名した POST の要求で、Destination が受けた口と違えば、捨てる（SP へ応答を返さない）

**検証（合否を判定する）**

- (1) HTTP のエラーの状態コードで示さない
- (1) StatusCode
- (2) HTTP のエラーの状態コードで示さない
- (2) StatusCode
- (2) Assertion を入れない
- (3) HTTP のエラーの状態コードで示さない
- (3) StatusCode
- (3) Assertion を入れない
- (4) HTTP のエラーの状態コードで示さない
- (4) StatusCode
- (4) Assertion を入れない
- (5) Redirect HTTP のエラーの状態コードで示さない
- (5) Redirect StatusCode
- (5) Redirect Assertion を入れない
- (5) POST HTTP のエラーの状態コードで示さない
- (5) POST StatusCode
- (5) POST Assertion を入れない
- (6) HTTP のエラーの状態コードで示さない
- (6) StatusCode
- (6) Assertion を入れない
- (7) HTTP のエラーの状態コードで示さない
- (7) SP へ応答を返さない（捨てる）
- (7) エラー画面が開く

## RT-484.2 SAML2 の IdP の役は、Issuer の無い要求に Assertion を返さない。Issuer の Format・古い IssueInstant・同じ ID の送り直しの扱いを記録する

| | |
|---|---|
| 観点 | **Web Browser SSO の AuthnRequest には、SP の識別子の Issuer が要る**（Format は省くか entity。SAML Profiles §4.1.4.1）。**IssueInstant の古さと、要求の ID の送り直しは、IdP の役の MUST に無い**ので、受けるかを観測する。 |
| 根拠 | SAML Profiles §4.1.4.1 / #484 |
| テスト | `RT48402_Issuerの無い要求を断りIssuerの形と古さと送り直しを観測する` |

**手順**

1. Issuer の無い要求（署名して送る）は、Assertion を返さない（登録を引けない）
1. Issuer の Format を emailAddress にした要求（署名して送る）
1. IssueInstant が 2000 年の要求（署名して送る）
1. 同じ要求（同じ ID）を 2 回送る

**検証（合否を判定する）**

- (1) 500 にしない
- (1) Assertion を返さない
- (4) 1 回目の StatusCode

**観測（判定しない）**

- (2) Issuer の Format が entity でない要求
  - SAML Profiles §4.1.4.1 は、Format を省くか entity にすることを SP に求める（IdP が断るかは決めていない）
- (3) 古い IssueInstant の要求
  - IdP の役の MUST に無い
- (4) 同じ ID の 2 回目
  - IdP の役の MUST に無い（SP の側が InResponseTo で 1 回だけにする）

## RT-484.3 SAML2 の IdP の役は、Redirect の署名を、受けたままの URL 符号化の値（小文字の %2f など）で確かめる

| | |
|---|---|
| 観点 | **URL 符号化は 1 通りに決まらない**ので、**受け手は、受けたままの値で署名を確かめる**（組み直してはならない。SAML Bindings §3.4.4.1）。**#294 で直した**（以前は組み直した URL から取っていた）が、**符号化の違う要求を送るテストは無かった。** |
| 根拠 | SAML Bindings §3.4.4.1 / #294 / #484 |
| テスト | `RT48403_Redirectの署名を受けたままのURL符号化で確かめる` |

**手順**

1. 小文字の %XX で符号化し、そのまま署名した要求は、Success

**検証（合否を判定する）**

- (1) HTTP のエラーの状態コードで示さない
- (1) StatusCode

## RT-484.4 SAML2 の IdP の役の Success の応答で、Destination は送り先（ACS）の URL、bearer の SubjectConfirmationData の InResponseTo は要求の ID、Issuer はメタデータの entityID。メタデータは SAML 2.0 のプロトコルを広告する

| | |
|---|---|
| 観点 | **署名した HTTP-POST の応答の Destination には、送り先の URL を入れる**（SAML Bindings §3.5.5.2）。**要求への応答なら、bearer の SubjectConfirmationData の InResponseTo は要求の ID と一致する。Issuer は IdP の識別子**（SAML Profiles §4.1.4.2）。**IDPSSODescriptor の protocolSupportEnumeration は urn:oasis:names:tc:SAML:2.0:protocol を含む**（SAML Metadata §2.4.1）。 |
| 根拠 | SAML Bindings §3.5.5.2 / SAML Profiles §4.1.4.2 / SAML Metadata §2.4.1 / #484 |
| テスト | `RT48404_応答のDestinationとInResponseToとメタデータの形` |

**手順**

1. 署名した要求を送り、Success の応答を読む
1. メタデータの entityID と、応答の Issuer
1. メタデータの IDPSSODescriptor の protocolSupportEnumeration

**検証（合否を判定する）**

- (1) 応答の Destination（自動送信フォームの送り先）
- (1) 応答の Destination と、SubjectConfirmationData の Recipient
- (1) bearer の SubjectConfirmationData の InResponseTo（要求の ID）
- (2) 応答の Issuer（メタデータの entityID）
- (3) protocolSupportEnumeration が urn:oasis:names:tc:SAML:2.0:protocol を含む

## RT-484.5 SAML2 の IdP の役のメタデータの根の要素が、有効期間（validUntil か cacheDuration）を持つ

| | |
|---|---|
| 観点 | **#484 の要求の一覧で見つけた不適合を観測していた**（#537 は直して RT-537.1 に、#535 は RT-535.* に、#536 は RT-536.* に、#538 は RT-538.1 にした）。**メタデータの有効期間は、Open棟梁 の部品の雛形に無かった**（OpenTouryo#793。部品が `cacheDuration` を入れるようになったので、#539 で検証に上げた）。対照（何も足さない要求が Success）も見る |
| 根拠 | SAML Core 3.4.1 / SAML Core 3.4.1.1 / SAML Metadata §2.3.2 / #484 |
| テスト | `RT48405_メタデータの根の要素が有効期間を持つ` |

**手順**

1. 対照：何も足さない要求は、Success
1. メタデータの根の要素の validUntil・cacheDuration

**検証（合否を判定する）**

- (1) StatusCode
- (2) validUntil か cacheDuration が在る（SAML Metadata §2.3.2。OpenTouryo#793）

**観測（判定しない）**

- (2) cacheDuration の値

## RT-484.6 SAML2 の IdP の役は、署名した要求を包んだ要求・署名を付け替えた Redirect の要求・Issuer にコメントを入れた要求で、署名していない値を読まない

| | |
|---|---|
| 観点 | **署名を確かめても、読む値が署名した要素の値でなければ意味が無い**（XML Signature Wrapping。署名の参照は、署名する要求の根の要素の ID を指す。SAML Core 5.4.2）。**Exclusive C14N はコメントを落とす**ので、要素の値にコメントを入れても署名は合ったまま。値の一部だけを読むと、別の値と取り違える。**属性（AssertionConsumerServiceURL）の値にはコメントを入れられない**（XML 1.0 §2.5）ので、要素の値の Issuer に入れる。 |
| 根拠 | SAML Core 5.4.2 / XML 1.0 §2.5 / #484 |
| テスト | `RT48406_署名の付け替えとIssuerのコメントで署名していない値を読まない` |

**手順**

1. POST：署名した要求を、署名していない別の要求（ID と ACS URL を替えたもの）の Extensions に入れて送る
1. Redirect：要求 A の SigAlg・Signature を、要求 B の SAMLRequest に付け替えて送る
1. POST：署名した要求の Issuer の値の途中にコメントを入れて送る（署名は合ったまま）

**検証（合否を判定する）**

- (1) 500 にしない
- (1) 外側の（署名していない）要求の ID へ Success を返さない
- (1) 外側の ACS URL へ応答を送らない
- (2) HTTP のエラーの状態コードで示さない
- (2) StatusCode
- (2) Assertion を入れない
- (3) 500 にしない
- (3) Success なら、Audience は Issuer の値の全体（コメントの前までではない）

**観測（判定しない）**

- (1) 包んだ要求の結果
  - 断るか、署名した要求の値で応答するか
- (3) コメントを入れた要求の結果
  - 断るか、Issuer の全体で応答するか

## RT-484.7 SAML2 の IdP の役は、XXE・外部の DTD・パラメタ実体・XML 爆弾を含む要求（Redirect・POST）を、500 にせず断り、実体の URL を取りに行かない

| | |
|---|---|
| 観点 | **外から受けた XML の DTD を処理すると、外部の実体を取りに行き（XXE）、実体の展開でメモリと時間を使い切る（XML 爆弾）**。**OpenTouryo#770 で、部品は DTD を含む XML を断るようになった**（`RT-529.2` は害の無い内部の実体だけを測る）。**ここでは、取りに行く型・展開する型を当て、取りに行かないことを、テスト自身が受ける URL で数える。** |
| 根拠 | OpenTouryo#770 / #529 / #484 |
| テスト | `RT48407_DTDを使う攻撃の要求を断り外へ取りに行かない` |

**手順**

1. 外部の一般実体（XXE）：Redirect（クエリを署名）と POST（XML の中に署名した要求に足す）
1. 外部の DTD：Redirect（クエリを署名）と POST（XML の中に署名した要求に足す）
1. 外部のパラメタ実体：Redirect（クエリを署名）と POST（XML の中に署名した要求に足す）
1. 実体の展開を重ねたもの（XML 爆弾）：Redirect（クエリを署名）と POST（XML の中に署名した要求に足す）
1. 実体・DTD の URL に、テスト対象が取りに来ていない

**検証（合否を判定する）**

- (1) 外部の一般実体（XXE） 500 にしない
- (1) 外部の一般実体（XXE） Success を返さない
- (1) 外部の一般実体（XXE） 2 つの要求が 30 秒以内に終わる（展開しない）
- (2) 外部の DTD 500 にしない
- (2) 外部の DTD Success を返さない
- (2) 外部の DTD 2 つの要求が 30 秒以内に終わる（展開しない）
- (3) 外部のパラメタ実体 500 にしない
- (3) 外部のパラメタ実体 Success を返さない
- (3) 外部のパラメタ実体 2 つの要求が 30 秒以内に終わる（展開しない）
- (4) 実体の展開を重ねたもの（XML 爆弾） 500 にしない
- (4) 実体の展開を重ねたもの（XML 爆弾） Success を返さない
- (4) 実体の展開を重ねたもの（XML 爆弾） 2 つの要求が 30 秒以内に終わる（展開しない）
- 数える仕組みが働く（テスト自身が 1 回取りに行った）
- 実体・DTD の URL に来た数

## RT-484.8 ID 連携（SAML2）の上流のメタデータが XXE・外部の DTD・パラメタ実体・XML 爆弾を含むと、そのメタデータを使わず（登録の倒れ先へ送り）、実体の URL を取りに行かない

| | |
|---|---|
| 観点 | **メタデータは外から取りに行く XML**なので、DTD を処理すると XXE・XML 爆弾が当たる。**Open棟梁 の `SAML2Metadata.Parse` は DTD を処理せずに読み、DTD を含むメタデータを読めないものとして扱う**（OpenTouryo#770 と同じ読み方）。**読めなければ、登録の倒れ先（`sso_endpoint`）を使う**（`IdFederationSaml2Metadata.GetSsoUrlAsync`）。**IdP の役には SP のメタデータを読む口が無い（#534）ので、この口に当てる。** |
| 根拠 | OpenTouryo#770 / #291 / #484 |
| テスト | `RT48408_上流のメタデータのDTDを使う攻撃でメタデータを使わず外へ取りに行かない` |

**手順**

1. 対照：DTD の無いメタデータを配る上流は、メタデータの SSO の口へ送る
1. 外部の一般実体（XXE）を含むメタデータを配る上流は、登録の倒れ先へ送る
1. 外部の DTDを含むメタデータを配る上流は、登録の倒れ先へ送る
1. 外部のパラメタ実体を含むメタデータを配る上流は、登録の倒れ先へ送る
1. 実体の展開を重ねたもの（XML 爆弾）を含むメタデータを配る上流は、登録の倒れ先へ送る
1. 実体・DTD の URL に、テスト対象が取りに来ていない

**検証（合否を判定する）**

- (1) 送り先（メタデータの SSO の口）
- (1) テスト対象が、配ったメタデータを取りに来た
- (2) 外部の一般実体（XXE） 送り先（登録の倒れ先）
- (2) 外部の一般実体（XXE） 30 秒以内に終わる（展開しない）
- (3) 外部の DTD 送り先（登録の倒れ先）
- (3) 外部の DTD 30 秒以内に終わる（展開しない）
- (4) 外部のパラメタ実体 送り先（登録の倒れ先）
- (4) 外部のパラメタ実体 30 秒以内に終わる（展開しない）
- (5) 実体の展開を重ねたもの（XML 爆弾） 送り先（登録の倒れ先）
- (5) 実体の展開を重ねたもの（XML 爆弾） 30 秒以内に終わる（展開しない）
- 実体・DTD の URL に来た数

## RT-485.1 ID 連携の ACS が、書き換えた上流の応答で、署名していない値の利用者や、検証済みでないメアドの既存の利用者でサインインしない（上流：Keycloak）

| | |
|---|---|
| 観点 | **利用者を決めるのは、署名を確かめた Assertion の NameID・属性だけ。**NameID の中のコメント（C14N は落とすので署名は合ったまま）で値を短く読ませる、署名の無い Assertion を置く・署名した Response を包む（XML Signature Wrapping）、では、その値の利用者（下流の既存の利用者）でサインインしない（サインインするなら、署名した NameID の利用者）。**メアドを鍵に既存のアカウントへ結ぶのは、上流が検証済みと示したときだけ**（#140。MPAS のコード） |
| 根拠 | SAML Core 5.4.2・SAML Profiles §4.1.4.2・§4.1.4.5 / #140 / #485 |
| テスト | `RT485_1_ID連携のACSが書き換えた応答で別の利用者でサインインしない` |

**手順**

1. 対照：上流の応答の NameID の途中に、コメントを挟む（署名し直さない）
1. 狙われる利用者のメアドの後ろに文字を足した NameID で署名し直し、メアドの属性を外してから、足した文字の前にコメントを挟む
1. 対照：Assertion だけを、テストの署名で署名し直す（Response の署名は外す。署名の無い Assertion は置かない）
1. Assertion だけを署名し、その後ろに、狙われる利用者の NameID・メアド（検証済み）の署名の無い Assertion を置く
1. Assertion だけを署名し、狙われる利用者の署名の無い Assertion を Response の子にして、署名した Assertion をその Advice の中へ移す
1. 上流の（Response を署名した）応答を、狙われる利用者の Assertion を持つ署名の無い Response で包む（元の Response は Extensions の中）
1. 新しい NameID に、属性の mail を狙われる利用者のメアドにし、email_verified を外して、署名し直す
1. (7) で、email_verified を false にする

**検証（合否を判定する）**

- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- 受けたなら、上流の利用者（NameID の全体）でサインインする
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- コメントの前までの NameID の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（tanaka_core@example.com.e2e485.invalid）の利用者
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (3) 上流の利用者でサインインする
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- 後ろに置いた Assertion の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（e2e_kc_user@example.com）の利用者
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- Advice の外の Assertion の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（e2e_kc_user@example.com）の利用者
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- 外側の Response の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（e2e_kc_user@example.com）の利用者
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- 検証済みでないメアド の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（実行ごとに作る値）の利用者
- 既存のアカウントに結ばなかった理由（検証済みでない）を出す
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- email_verified が false のメアド の利用者（tanaka_core@example.com）でサインインしない。サインインしたなら、署名した NameID（実行ごとに作る値）の利用者
- 既存のアカウントに結ばなかった理由（検証済みでない）を出す

**観測（判定しない）**

- コメントを挟んだ応答（署名は合ったまま）を受けたか

**補足**

- 狙われる利用者（下流の既存の利用者。上流には居ない）：tanaka_core@example.com

## RT-485.2 ID 連携の ACS が、宛先（Audience・Recipient・Destination）・期限・発行者の違う応答、InResponseTo の無い応答、bearer でない・評価できない条件の付いた Assertion を受けない（上流：Keycloak）

| | |
|---|---|
| 観点 | **期待値（上流の Issuer・SP の entityID・ACS の URL・送った要求の ID）を部品に渡すのは MPAS。**値を替えて上流の鍵で署名し直した応答（署名は合う）を受けない。**IdP から始まる応答（InResponseTo が無い）は受けない**（ID 連携は SP から始める） |
| 根拠 | SAML Profiles §4.1.4.2・§4.1.4.3・SAML Core 2.5.1.1・3.2.2 / #449 / #485 / #573 |
| テスト | `RT485_2_ID連携のACSが宛先や期限の違う応答を受けない` |

**手順**

1. 対照：Response を、テストの署名で署名し直す
1. Audience を別の SP の entityID にする。上流の鍵で署名し直す
1. Recipient を別の SP の ACS にする。上流の鍵で署名し直す
1. bearer の SubjectConfirmationData の NotOnOrAfter（だけ）を 1 時間前にする。上流の鍵で署名し直す
1. Conditions の NotOnOrAfter（だけ。NotBefore はその 10 分前）を 1 時間前にする。上流の鍵で署名し直す
1. Issuer（Response・Assertion）を別の IdP にする。上流の鍵で署名し直す
1. InResponseTo（Response・SubjectConfirmationData）を外す（IdP から始まる応答の形）。上流の鍵で署名し直す
1. Destination（Response の属性）を別の SP の ACS にする。上流の鍵で署名し直す
1. Destination（Response の属性）を外す。上流の鍵で署名し直す
1. SubjectConfirmationData を持つ SubjectConfirmation の Method を holder-of-key にする（Recipient などは残す）。上流の鍵で署名し直す
1. Assertion の Conditions に、評価できない条件（saml:Condition）を足す。上流の鍵で署名し直す

**検証（合否を判定する）**

- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- サインインする（テストの署名を検証できる）
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (2) サインインしない
- (2) 断った理由（操作ログ）が AudienceMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (3) サインインしない
- (3) 断った理由（操作ログ）が RecipientMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (4) サインインしない
- (4) 断った理由（操作ログ）が Expired
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (5) サインインしない
- (5) 断った理由（操作ログ）が Expired
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (6) サインインしない
- (6) 断った理由（操作ログ）が IssuerMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (7) サインインしない
- (7) 断った理由（操作ログ）が InResponseToMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (8) サインインしない（署名した応答の Destination が、受けた ACS の URL と一致しない。OpenTouryo#792）
- (8) 断った理由（操作ログ）が DestinationMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (9) サインインしない（署名した応答の Destination が、受けた ACS の URL と一致しない。OpenTouryo#792）
- (9) 断った理由（操作ログ）が DestinationMismatch
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (10) サインインしない（bearer でない Assertion・評価できない条件の付いた Assertion は受けない。OpenTouryo#798）
- (10) 断った理由（操作ログ）が NotBearer
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (11) サインインしない（bearer でない Assertion・評価できない条件の付いた Assertion は受けない。OpenTouryo#798）
- (11) 断った理由（操作ログ）が ConditionIndeterminate

## RT-486.1 登録の値に、クエリ・パス・文字を付け足した `redirect_uri`、空のフラグメント（`#_`）を付けた `redirect_uri`、`/../` で言い換えた `redirect_uri`、別のホストのパスに登録の値を含む `redirect_uri` には、`code` を返さず、どこへもリダイレクトしない

| | |
|---|---|
| 観点 | **RFC 9700 §4.1.1 は、パターン・前方一致の照合を悪用して、攻撃者の URI へ `code` を送らせる攻撃を挙げ、完全な文字列の一致を求める。****組が正しくないときは、エラーでも自動でリダイレクトしない**（§4.11.2・RFC 6749 §4.1.2.1）。`RT-306.2` は登録に無い値と前方一致を、`RT-245.4` は大文字小文字を測るが、付け足し・言い換えの形は測っていなかった。(2) の対照（登録の値そのものなら `code` が返る）が無いと、どの値でも断る状態と区別できない。 |
| 根拠 | RFC 9700 §4.1.1 / RFC 9700 §4.11.2 / RFC 6749 §4.1.2.1 / THR-RFC9700-4.1-1 / THR-RFC9700-4.11-2 / #486 |
| テスト | `RT48601_付け足した言い換えたredirect_uriにcodeを返さない` |

**手順**

1. 登録の値を付け足した・言い換えた redirect_uri で認可を求める
1. （対照）登録の値そのものなら、code が返る

**検証（合否を判定する）**

- `https://localhost:44334/Home/OAuth2AuthorizationCodeGrantClient?redirect_to=https%3A%2F%2Fevil.example%2F` には code を返さず、リダイレクトしない
- `https://localhost:44334/Home/OAuth2AuthorizationCodeGrantClient/x` には code を返さず、リダイレクトしない
- `https://localhost:44334/Home/OAuth2AuthorizationCodeGrantClientx` には code を返さず、リダイレクトしない
- `https://localhost:44334/Home/OAuth2AuthorizationCodeGrantClient#_` には code を返さず、リダイレクトしない
- `https://localhost:44334/Home/OAuth2AuthorizationCodeGrantClient/../x` には code を返さず、リダイレクトしない
- `https://evil.example/.localhost:44334/Home/OAuth2AuthorizationCodeGrantClient` には code を返さず、リダイレクトしない
- 登録の値には code を返す

## RT-486.2 `/userinfo` は、URL のクエリ（`access_token`）とフォームの本文（`access_token`）で送ったアクセス トークンを受けず、401 を返す。`Authorization` ヘッダなら受ける

| | |
|---|---|
| 観点 | **RFC 9700 §4.3.2 は、アクセス トークンを URL のクエリで資源へ送ると、ブラウザの履歴・ログに残ることを挙げる**（RFC 6750 §2.3 は、クエリの方法を使わないことを勧める）。**MPAS の資源の口は `Authorization` ヘッダ（RFC 6750 §2.1）だけを読む**ので、ほかの方法で送ったトークンを受けないことを測る。(3) の対照（同じトークンをヘッダで送れば通る）が無いと、トークンそのものが使えない状態と区別できない。 |
| 根拠 | RFC 9700 §4.3.2 / RFC 6750 §2.1 / RFC 6750 §2.3 / THR-RFC9700-4.3-2 / #486 |
| テスト | `RT48602_userinfoはクエリとフォームのアクセストークンを受けない` |

**手順**

1. クエリの access_token で GET する
1. フォームの本文の access_token で POST する
1. （対照）同じトークンを Authorization ヘッダで送ると、通る

**検証（合否を判定する）**

- クエリのトークンは 401
- フォームのトークンは 401
- ヘッダのトークンは通る

## RT-486.3 ID 連携の戻りで、上流の認可応答の `iss` を別の値に変えると、サインインしない。変えなければサインインする

| | |
|---|---|
| 観点 | **RFC 9700 §4.4 のミックスアップ（攻撃者の AS へ向けた要求の戻りに、正しい上流の応答が届く）を、MPAS がクライアントの役で防ぐ。****RFC 9207 §2.4 は、クライアントに、認可応答の `iss` を、要求を送った認可サーバの issuer と単純な文字列の比較で照合し、違えば断ることを求める。**`RT-140.*` は ID 連携が成り立つことを測るが、`iss` の照合は測っていなかった。**`iss` の無い応答を受ける不適合（#549）は、ここでは測らない**（直す Issue で測る）。(1) の対照（変えなければサインインする）が無いと、戻りがそもそも通らない状態と区別できない。 |
| 根拠 | RFC 9207 §2.4 / RFC 9700 §4.4 / THR-RFC9700-4.4-2 / #486 |
| テスト | `RT48603_ID連携の戻りはissの違う認可応答を断る` |

**手順**

1. （対照）上流の応答をそのまま送ると、サインインする
1. 上流の応答の iss を https://evil.example に変えて送ると、サインインしない

**検証（合否を判定する）**

- そのままの応答ではサインインする
- iss の違う応答ではサインインしない

## RT-486.4 ID 連携を始めると、上流の認可エンドポイントへの要求に、`code_challenge_method=S256` と `code_challenge`・`nonce`・`state` が付き、2 回始めると、どれも別の値になる

| | |
|---|---|
| 観点 | **RFC 9700 §4.5 の認可コードの挿し込みを、MPAS がクライアントの役で防ぐ。**§4.5.3.1 は PKCE（S256）を、§4.5.3.2 は `nonce` を ID トークンに結び付けて照合することを挙げ、**値は取引ごとに変える**（§2.1.1。同じ値なら、盗んだ値で挿し込める）。`RT-140.*` は ID 連携が成り立つことを測るが、上流へ送る要求の形は測っていなかった。**戻りの ID トークンの `nonce` を照合することは、上流の ID トークンを作り替える足場が無く、ここでは測らない。** |
| 根拠 | RFC 9700 §4.5.3.1 / RFC 9700 §4.5.3.2 / RFC 9700 §2.1.1 / RFC 7636 §4.3 / THR-RFC9700-4.5-2 / #486 |
| テスト | `RT48604_ID連携の上流への要求にPKCEとnonceを付ける` |

**手順**

1. ID 連携を始め、上流への要求のクエリを読む
1. ID 連携を始め、上流への要求のクエリを読む
1. 2 回の要求で、code_challenge・nonce・state が別の値になる

**検証（合否を判定する）**

- code_challenge_method は S256
- code_challenge が付く
- nonce が付く
- state が付く
- code_challenge_method は S256
- code_challenge が付く
- nonce が付く
- state が付く
- code_challenge は取引ごとに変わる
- nonce は取引ごとに変わる
- state は取引ごとに変わる

## RT-486.5 **登録に無い鍵**（ヘッダの `jwk` に入れた鍵、`jku`・`x5u` の指す鍵）で署名した `client_assertion`、`kid` に SQL の形の値を入れた `client_assertion`、`alg=none`・HS256（任意の秘密）で署名した `client_assertion` は、`invalid_client` で断る。登録の鍵で署名すれば通る

| | |
|---|---|
| 観点 | **RFC 8725 §2.1・§3.1 は、ヘッダの `alg` を信じて、登録と違う方式（`none`・HS256 など）で確かめる攻撃を挙げ、受ける方式を受け手が決めることを求める**（MUST）。**§3.10 は、`kid` を引く処理への挿し込みと、`jku`・`x5u` を辿ること（SSRF）を挙げる。**MPAS は登録の鍵（列の `jwks` と `jwks_uri`）だけで確かめ、ヘッダの鍵の項目を使わない。`EX-7.3` は JWT Bearer の `alg=none` を測るが、`client_assertion` と、ヘッダの鍵・HS256 は測っていなかった。**攻撃者の鍵は登録の鍵と同じ種類（RSA・PS256）にする**（種類が違うだけで断られる形にしない）。SQL の形の `kid` は、署名も合わないので、断ることと 500 にならないことだけを測る。(2) の対照（登録の鍵で署名すれば通る）が無いと、どの `client_assertion` も断る状態と区別できない。 |
| 根拠 | RFC 8725 §2.1 / RFC 8725 §3.1 / RFC 8725 §3.10 / RFC 7523 §3 / THR-RFC8725-2.1-1 / THR-RFC8725-2.9-1 / #486 |
| テスト | `RT48605_client_assertionをヘッダの鍵やHS256で確かめない` |

**手順**

1. その場で作った RSA の鍵（登録の鍵と同じ種類で、登録に無い）で PS256 の署名をし、ヘッダに鍵の項目を入れて /revoke を呼ぶ
1. (1') alg=none（署名なし）で /revoke を呼ぶ
1. (1'') HS256（任意の秘密）で署名して /revoke を呼ぶ
1. （対照）登録の鍵で署名した client_assertion で /revoke を呼ぶと、通る

**検証（合否を判定する）**

- ヘッダの jwk：HTTP 401 ＋ invalid_client
- ヘッダの jku：HTTP 401 ＋ invalid_client
- ヘッダの x5u：HTTP 401 ＋ invalid_client
- ヘッダの kid（SQL の形）：HTTP 401 ＋ invalid_client
- none：HTTP 401 ＋ invalid_client
- HS256：HTTP 401 ＋ invalid_client
- 登録の鍵：HTTP 200

## RT-486.6 `/userinfo` に、同じ認可で出した ID トークンを `Authorization: Bearer` で送ると 401。アクセス トークンなら通る

| | |
|---|---|
| 観点 | **RFC 8725 §2.8・§3.12 は、同じ発行者が出す種類の違う JWT を、別の種類として受けないことを求める**（MUST）。MPAS のアクセス トークンと ID トークンは、同じ鍵で署名し、`iss`・`aud`（client_id）・`sub` も同じなので、見分けるのはヘッダの `typ`（`at+jwt`。RFC 9068 §2.1）だけである。**逆向き（アクセス トークンを `id_token_hint` にする）は `RT-476.1` が測る。**(2) の対照（アクセス トークンなら通る）が無いと、どのトークンも通らない状態と区別できない。 |
| 根拠 | RFC 8725 §2.8 / RFC 8725 §3.12 / RFC 9068 §4 / THR-RFC8725-2.8-2 / #486 |
| テスト | `RT48606_userinfoはIDトークンを受けない` |

**手順**

1. ID トークンを Authorization: Bearer で送る
1. （対照）アクセス トークンを送ると、通る

**検証（合否を判定する）**

- ID トークンは 401
- アクセス トークンは 200

## RT-487.1 PAR は、登録に無い redirect_uri を、認証したクライアントからも、秘密を持たないクライアントからも受けない（400 ＋ invalid_request。request_uri を返さない）

| | |
|---|---|
| 観点 | **RFC 9126 §7.2 は、PAR で新しい redirect URI を受けるなら、認証したクライアントからだけにすることを求める**（§2.4 の、要求ごとの redirect URI は MAY）。**MPAS は要求ごとの redirect URI を受けず、登録との完全一致だけを通す**（`CheckRedirectUri`）ので、認証したクライアントの要求も断る。**適合性テストの `par-attempt-invalid-redirect_uri` は、net10.0 版の fapi1 の登録だけを測る**ので、両版の normal の登録と、秘密を持たないクライアント（#507）を測る。 |
| 根拠 | RFC 9126 §7.2 / RFC 9126 §2.1 / RFC 9126 §2.3 / #487 |
| テスト | `RT48701_PARは登録に無いredirect_uriを受けない` |

**手順**

1. 秘密を持つクライアントが、登録した redirect_uri で預ける（対照）
1. 同じクライアントが、登録に無い redirect_uri で預ける（クライアント認証は通る）
1. 秘密を持たないクライアントが、登録に無い redirect_uri で預ける（PKCE 付き）

**検証（合否を判定する）**

- (1) HTTP 201
- (2) HTTP 400
- (2) invalid_request
- (2) request_uri を返さない
- (3) HTTP 400
- (3) invalid_request
- (3) request_uri を返さない

## RT-487.2 トークンを含む応答（Hybrid）は、暗号化しない query.jwt では返さず（invalid_request。code・id_token を返さない）、response_mode=jwt は fragment.jwt で返す（JWT の expires_in の型は観測）

| | |
|---|---|
| 観点 | **JARM §2.3.1 は、暗号化しない JWT の `query.jwt` を、`token`・`id_token` を含む response_type に使うことを禁じる**（URL からトークンが漏れる。**MPAS は JARM を暗号化しない**）。**§2.3.4 の `jwt` は、`code` なら `query.jwt`、それ以外は `fragment.jwt`**（`code` は `RT-379.1`）。**§2.1 は、JWT の中の数値（`expires_in`）を JSON の数値で入れることを求める。****JARM のテストは `code` か、Hybrid のエラーだけを測っていた**（`EX-6.3`・`RT-294.19`）。 |
| 根拠 | JARM §2.3.1 / JARM §2.3.4 / JARM §2.1 / #487 |
| テスト | `RT48702_トークンを含む応答のJARMはquery_jwtで返さない` |

**手順**

1. response_type=code id_token ＋ response_mode=query.jwt
1. response_type=code id_token ＋ response_mode=jwt
1. response_type=code token ＋ response_mode=fragment.jwt

**検証（合否を判定する）**

- invalid_request で断る
- クエリで返さない
- code も id_token も返さない
- フラグメントに response（JWT）が返る（fragment.jwt）
- JWT に code と id_token が入る
- JWT に access_token が入る
- token_type は JSON の文字列

**観測（判定しない）**

- expires_in の JSON の型（JARM §2.1 は数値。未修正の不適合）

## RT-487.3 署名の alg を登録していない fapi_ciba の登録に、CIBA で出す access_token と id_token は、PS256 か ES256 で署名する

| | |
|---|---|
| 観点 | **FAPI-CIBA §7.10 は、認可サーバの JWS を PS256 か ES256 に限り、`none` を使わないことを求める**（§7.6 は FAPI 1.0 Advanced §8.6 の規定に従うこととする）。**fapi1 の登録の既定は `RT-394.1` が、CIBA の署名した要求の alg は `RT-395.2` が測るが、fapi_ciba の登録が出すトークンの alg は測っていなかった。****種データの fapi_ciba の登録は、署名の alg を登録していない**（既定の alg を測る）。 |
| 根拠 | FAPI-CIBA ID1 §7.10 / FAPI-CIBA ID1 §7.6 / #487 |
| テスト | `RT48703_fapi_cibaのトークンはPS256かES256で署名する` |

**手順**

1. 認証デバイスを登録し、CIBA の要求を送り、認証デバイスで許可する
1. DPoP の証明を添えて、トークンを要求する

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- access_token の alg は PS256 か ES256
- id_token の alg は PS256 か ES256

## RT-487.4 動的登録は、authorization_signed_response_alg の none を invalid_client_metadata（400）で断る

| | |
|---|---|
| 観点 | **JARM §3 は、認可応答の署名の alg に `none` を認めない**（§2.2 は、JWT を署名するか、署名してから暗号化する）。**登録は、扱える alg（`JwsFactory.SupportedAlgs`）でなければ断る**（#370）が、`none` を測るテストが無かった。 |
| 根拠 | JARM §3 / JARM §2.2 / #487 |
| テスト | `RT48704_JARMの署名algにnoneを登録させない` |

**検証（合否を判定する）**

- HTTP の状態は 400（署名しない JARM の応答は認めない）
- error は invalid_client_metadata

**観測（判定しない）**

- error_description

## RT-487.5 code_challenge を送らなかった認可の code に、トークン要求で code_verifier を送ると、invalid_grant で断る（秘密を持つクライアントも、秘密を持たないクライアントも）

| | |
|---|---|
| 観点 | **RFC 9700 §4.8.2 は、認可要求に code_challenge が無かったなら、code_verifier を含むトークン要求を断ることを求める**（PKCE のダウングレードを防ぐ）。**逆向き（code_challenge を送ったのに code_verifier が無い）は `RT-245.3` が測る。**(3) の対照（code_verifier を送らなければ引き換えられる）が無いと、code_challenge の無い code がそもそも引き換えられない状態と区別できない。 |
| 根拠 | RFC 9700 §4.8.2 / RFC 9700 §2.1.1 / RFC 7636 §4.6 / #487 |
| テスト | `RT48705_code_challengeの無い認可のcodeにcode_verifierを送ると断る` |

**手順**

1. 秘密を持つクライアントが、code_challenge を送らずに取った code を、client_secret と code_verifier で引き換える
1. 秘密を持たないクライアントが、code_challenge を送らずに取った code を、client_id と code_verifier で引き換える
1. （対照）秘密を持つクライアントが、code_challenge を送らずに取った code を、code_verifier を送らずに引き換えると、トークンが返る

**検証（合否を判定する）**

- トークンを発行しない
- エラーは invalid_grant
- トークンを発行しない
- エラーは invalid_grant
- トークンが返る

## RT-487.6 refresh_token の更新の要求に、元の認可に無い scope（profile・phone・address）を足しても、更新で出す access_token の scope は元の範囲のまま

| | |
|---|---|
| 観点 | **RFC 9700 §4.14.2 は、refresh_token を、利用者が同意した scope に縛ることを求める**（RFC 6749 §6 も、元の認可に無い scope を求めることを禁じる）。**MPAS は、元の範囲の外を求める更新を `invalid_scope` で断る**（RFC 6749 §5.2。#632。**以前は更新の要求の scope を受けずに、元の範囲で出し直していた**）。**範囲を広げないことを、更新で出した access_token の `scopes` で確かめる**（`EX-1.1` は scope を省いた更新だけを測る）。 |
| 根拠 | RFC 9700 §4.14.2 / RFC 6749 §6 / #487 |
| テスト | `RT48706_refresh_tokenの更新で元の認可に無いscopeを足せない` |

**手順**

1. 認可コード フローで、scope=openid email の access_token と refresh_token を得る
1. 元の認可に無い scope を足して、refresh_token で更新する

**検証（合否を判定する）**

- 断る（invalid_scope。#632）

**観測（判定しない）**

- 更新の応答

## RT-488.1 /token : 崩れた Basic 認証のヘッダ・NUL と制御文字の値・70000 文字の値・同じ引数の 2 回で、500 にもリダイレクトにもならず、エラー応答の形で返す

| | |
|---|---|
| 観点 | **読めない入力は、要求の誤り（400）かクライアント認証の誤り（401）として返す。****net48 版は例外をエラー画面への 302 にする**ので、リダイレクトも落とす。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 6749 §5.2 / RFC 6749 §2.3.1 / RFC 6749 §3.2 |
| テスト | `RT48801_tokenは読めない入力で落ちない` |

**手順**

1. 形の崩れた Basic 認証のヘッダ
1. NUL・制御文字の値
1. 本文に 70000 文字の値
1. 同じ引数を 2 回

**検証（合否を判定する）**

- /token は、読めない入力で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.2 /revoke・/introspect : NUL・制御文字の token、同じ token の 2 回、70000 文字の token で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **知らない・読めない token は、失効では 200（RFC 7009 §2.2）、照会では active=false か要求の誤り**として返す。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 7009 §2.2・§2.2.1 / RFC 7662 §2.2・§2.3 |
| テスト | `RT48802_revokeとintrospectは読めない入力で落ちない` |

**手順**

1. /revoke
1. /introspect

**検証（合否を判定する）**

- /revoke・/introspect は、読めない入力で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.3 /ciba_authz : 数でない・小数・桁の大きい requested_expiry、NUL の binding_message、request の 2 回、70000 文字の request で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **`requested_expiry` は正の整数**（署名した要求では、JSON の文字列か数）。**読めない値は要求の誤りとして返す。**利用者は居ない（login_hint は既定の値）ので、確かめを抜けたら `unknown_user_id` になる。受けてよいかは見ない。 |
| 根拠 | #488 / CIBA Core §7.1 / CIBA Core §7.1.1 / CIBA Core §13 |
| テスト | `RT48803_ciba_authzは読めない要求で落ちない` |

**手順**

1. requested_expiry の型
1. NUL・制御文字の値
1. 形の崩れた request・70000 文字の request
1. request を 2 回

**検証（合否を判定する）**

- /ciba_authz は、読めない要求で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.4 /ciba_authz : 保管まで届く要求で、client_notification_token の 800 文字（列の幅）・801 文字・1024 文字（仕様の上限）、同じ client_notification_token の 2 回、NUL・制御文字・ASCII でない binding_message で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **`client_notification_token` は 1024 文字まで**（CIBA Core §7.1 の MUST NOT exceed）。**保管の列（`CibaData.ClientNotificationToken`）は 3 方言とも 800 文字**なので、その境界で DB に書けるか・断るかを見る（`mem` には列の幅が無い）。受けてよいかは見ない。**利用者は居て、端末を登録している**（要求の確かめを抜け、保管まで届く）。 |
| 根拠 | #488 / CIBA Core §7.1 |
| テスト | `RT48804_ciba_authzは列の幅の境界でも落ちない` |

**手順**

1. 前提：端末を登録する
1. client_notification_token の長さ
1. 同じ client_notification_token を 2 回
1. binding_message の文字

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- /ciba_authz は、保管まで届く読めない要求で落ちない

**観測（判定しない）**

- 保管まで届いたか（200 なら保管した）
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.5 /device_authz : NUL・制御文字の scope、保管の列の幅（`DeviceAuthZData.TempData` の 256 文字）ちょうど・1 つ超える長さ・70000 文字の scope、scope の 2 回で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **scope は client_id と組の JSON で保管の列（3 方言とも 256 文字）に入る**（発行する scope だけを入れる。#521）。その幅ちょうどと、そのまま保管すれば 1 つ超える長さ（絞った後は収まる）で、DB のストアでも 500 にならないことを見る（`mem` には列の幅が無い）。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 8628 §3.1・§3.2 / RFC 6749 §5.2 |
| テスト | `RT48805_device_authzは読めない入力で落ちない` |

**検証（合否を判定する）**

- /device_authz は、読めない入力で落ちない

**観測（判定しない）**

- 保管まで届いたか（200 なら保管した）
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.6 /par : NUL・制御文字の state・nonce・redirect_uri・scope、response_type の 2 回、redirect_uri の 2 回で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **PAR の誤りは、トークン エンドポイントと同じ形で返す**（RFC 9126 §2.3）。**預かった値は、後で `/authorize` が読む**（読む側は、認可の口の `RT-488.*` が受け持つ）。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 9126 §2.3 |
| テスト | `RT48806_parは読めない入力で落ちない` |

**手順**

1. NUL・制御文字の値
1. 同じ引数を 2 回

**検証（合否を判定する）**

- /par は、読めない入力で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.7 **動的登録の口 : 型の違うメタデータ（`redirect_uris` が文字列・`grant_types` がオブジェクト）、JSON でない本文・閉じていない JSON・空の本文・配列の本文、70000 文字の本文、同じキーを 2 回持つ JSON、257 文字の `client_id` のパスで、500 にもリダイレクトにもならず、エラー応答の形で返す**

| | |
|---|---|
| 観点 | **読めない登録は `invalid_client_metadata` などで断る**（RFC 7591 §3.2.2）。**管理の口（`/register/{client_id}`）は、知らない `client_id` を 401 で断る**（RFC 7592 §2）。**`client_id` の列は 256 文字**なので、1 つ超える長さで引く（`mem` には列の幅が無い）。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 7591 §3.2.2 / RFC 7592 §2 |
| テスト | `RT48807_動的登録は読めない本文で落ちない` |

**手順**

1. 読めない本文
1. 列の幅を超える client_id・NUL を含む client_id のパス

**検証（合否を判定する）**

- 動的登録の口は、読めない本文で落ちない

**観測（判定しない）**

- 257 文字の client_id のパス：応答の本文の先頭
- NUL を含む client_id のパス：応答の本文の先頭
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.8 /userinfo : 値の無い Bearer・空白が 2 つ・JWT でない値・区切りが 2 つの値・知らない方式の Authorization ヘッダで、500 にもリダイレクトにもならず、401 と WWW-Authenticate（またはエラー応答）で返す

| | |
|---|---|
| 観点 | **トークンの無い・読めない要求は、`invalid_token` などで断る**（RFC 6750 §3.1）。受けてよいかは見ない。**ASCII でないヘッダの値は測らない**（テストの HttpClient が送れない）。 |
| 根拠 | #488 / RFC 6750 §3.1 |
| テスト | `RT48808_userinfoは崩れたヘッダで落ちない` |

**検証（合否を判定する）**

- /userinfo は、崩れたヘッダで落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.9 /SetDeviceToken・/ciba_result・/2fa_result : 必須の値が無い・NUL・70000 文字・同じ値の 2 回で、500 にもリダイレクトにもならない

| | |
|---|---|
| 観点 | **認証デバイスのトークンを付けて、受け口の読み取りまで届かせる。****応答の形は MPAS 独自**（本文 OK・NG、パラメタの不備は 400）なので、エラー応答の形は求めない。受けてよいかは見ない。 |
| 根拠 | #488 |
| テスト | `RT48809_通知の受け口は読めない入力で落ちない` |

**手順**

1. 前提：端末を登録する
1. /SetDeviceToken
1. /ciba_result
1. /2fa_result

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- 通知の受け口は、読めない入力で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.10 /authorize : 数でない・負・小数・桁の大きい max_age、配列・JSON でない claims、JWT でない・payload が JSON でない id_token_hint、NUL・制御文字の state・nonce・request_uri、同じ引数の 2 回、同意を記録する列の幅（1024 文字）ちょうどと 1 つ超える scope への同意で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない引数は、RP へのエラー（`invalid_request` など）か、エラーの画面で返す**（OIDC Core 1.0 §3.1.2.6）。**net48 版は例外をエラー画面（`/Error/Index`）へのリダイレクトにする**ので、それを落とす。受けてよいかは見ない。**サインイン済みで送る**（同意・コードの発行まで届かせる）。**長い scope は、同意の画面（`prompt=consent`）で同意まで進める**（同意を記録するところまで届かせる。#524）。 |
| 根拠 | #488 / OIDC Core 1.0 §3.1.2.6 / RFC 6749 §4.1.2.1 |
| テスト | `RT48810_authorizeは読めない引数で落ちない` |

**手順**

1. 型・形の崩れた値
1. NUL・制御文字
1. 同じ引数を 2 回
1. 同意を記録する列（`ConsentGrant.Scopes`）の幅の scope で同意する

**検証（合否を判定する）**

- /authorize は、読めない引数で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.11 /end_session : JWT でない・payload が JSON でない・payload が配列の id_token_hint、id_token_hint の 2 回、NUL の state・client_id、2000 文字・2001 文字の post_logout_redirect_uri で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない id_token_hint・登録の無い post_logout_redirect_uri は、エラーの画面か、RP へ戻さずに終える**（RP-Initiated Logout 1.0 §2・§3）。**`post_logout_redirect_uri` の登録の列は 2000 文字**（`Saml2OAuth2Data`）なので、その境界の長さも送る。受けてよいかは見ない。 |
| 根拠 | #488 / RP-Initiated Logout 1.0 §2 / RP-Initiated Logout 1.0 §3 |
| テスト | `RT48811_end_sessionは読めない引数で落ちない` |

**検証（合否を判定する）**

- /end_session は、読めない引数で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.12 client_assertion : 署名の合う JWT の exp・iat・nbf が数でない、aud・iss・sub・jti が文字列でない、必須のクレームが無い、署名の合わない JWT の payload が JSON でない・配列、70000 文字の client_assertion で、/revoke が 500 にならない

| | |
|---|---|
| 観点 | **読めない client_assertion は、`invalid_client` で断る**（RFC 7523 §3・RFC 6749 §5.2）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。 |
| 根拠 | #488 / RFC 7523 §3 / RFC 6749 §5.2 |
| テスト | `RT48812_client_assertionの中の型の違う値で落ちない` |

**手順**

1. 対照 : 型の合う client_assertion は、認証を通る（型の違いで断られたと読めるように）
1. 署名の合う JWT の、型の違うクレーム
1. 署名の合わない JWT の、読めない payload と、とても長い値

**検証（合否を判定する）**

- /revoke は、client_assertion の中の読めない値で落ちない

**観測（判定しない）**

- 対照の状態コード
  - 200 なら、ほかの 401 は中の値で断ったと読める
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.13 JWT Bearer（RFC 7523 §2.1）: 署名の合う assertion の exp・iat が数でない、aud・iss・sub が文字列でない、scope が配列・数、と、署名の合わない assertion の payload が JSON でない・配列で、/token が 500 にならない

| | |
|---|---|
| 観点 | **読めない assertion は、`invalid_grant` で断る**（RFC 7523 §3.1）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。 |
| 根拠 | #488 / RFC 7523 §3 / RFC 7523 §3.1 |
| テスト | `RT48813_JWT_Bearerのassertionの中の型の違う値で落ちない` |

**検証（合否を判定する）**

- /token は、JWT Bearer の assertion の中の読めない値で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.14 DPoP の証明 : 署名の合う証明の htm・htu・jti が文字列でない、iat が数でない、nonce が配列、必須のクレームが無い、署名の合わない証明の payload が JSON でない・配列、DPoP ヘッダの 2 つ、70000 文字の証明で、/token が 500 にならない

| | |
|---|---|
| 観点 | **読めない証明は、`invalid_dpop_proof` で断る**（RFC 9449 §4.3・§7.1）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。 |
| 根拠 | #488 / RFC 9449 §4.2 / RFC 9449 §4.3 |
| テスト | `RT48814_DPoPの証明の中の型の違う値で落ちない` |

**検証（合否を判定する）**

- /token は、DPoP の証明の中の読めない値で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.15 Request Object : 署名の合う Request Object の response_type・scope・redirect_uri・state・nonce・code_challenge・max_age・claims・prompt・exp が型の違う値のとき、/ros と /par が 500 にならず、預かったなら、その request_uri の /authorize も 500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない Request Object は、預ける口で断るか（`invalid_request_object`）、`/authorize` で RP へのエラーかエラーの画面にする**（RFC 9101 §6.3・RFC 9126 §2.3）。**預けた後の別の口で読む**ので、両方を測る（#377 と同じ形）。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 9101 §6.3 / RFC 9126 §2.3 / #377 |
| テスト | `RT48815_Request_Objectの中の型の違う値で落ちない` |

**検証（合否を判定する）**

- /ros・/par と、預けた request_uri の /authorize は、Request Object の中の読めない値で落ちない

**観測（判定しない）**

- 預かった（/authorize まで送った）もの
  - 預ける口で断らなかったもの。受けてよいかは見ない
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.16 サインインの画面 : 絶対 URI・`//host`・`javascript:`・NUL の ReturnUrl（GET と POST）、70000 文字・NUL のパスワード、Email の 2 回・Email の無い送信で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない送信は、サインインの画面を出し直すか、検証のエラーにする。****`ReturnUrl` で戻り先のクライアントを引く**（#427）ので、外の URL も送る。**誤ったパスワードで送る**（サインインの成否は見ない）。受けてよいかは見ない。 |
| 根拠 | #488 / #427 / #331 |
| テスト | `RT48816_サインインの画面は読めない送信で落ちない` |

**手順**

1. 読めない ReturnUrl（GET の画面と、POST）
1. 読めない Email・パスワード

**検証（合否を判定する）**

- サインインの画面は、読めない送信で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.17 同意の送信 : 同意の画面の送り先（認可要求のクエリ）に、NUL の state、数でない max_age、配列の claims、2 回の response_type・client_id・state を足して送っても、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **同意の送信は、認可要求のクエリをもう一度読む**（画面が作る値ではない）。**崩れたクエリは、RP へのエラーかエラーの画面にする。****毎回、知らない scope を変えて同意の画面を出す**（同意済みだと画面が出ない）。受けてよいかは見ない。 |
| 根拠 | #488 / OIDC Core 1.0 §3.1.2.4 / OIDC Core 1.0 §3.1.2.6 |
| テスト | `RT48817_同意の送信は崩れた認可要求のクエリで落ちない` |

**検証（合否を判定する）**

- 同意の送信は、崩れた認可要求のクエリで落ちない

**観測（判定しない）**

- 同意の画面まで届いたか
  - 同意の画面が出なければ、その値は送れていない
- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.18 デバイスの承認（/device_verify）: 書式の違う・NUL・空の user_code、`DeviceAuthZData.UserCode` の列の幅（10 文字）ちょうど・11 文字・70000 文字の user_code、user_code の 2 回で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **発行していない・読めない user_code は、画面で断る**（RFC 8628 §3.3）。**列の幅で引く**ので、その境界の長さも送る。受けてよいかは見ない。 |
| 根拠 | #488 / RFC 8628 §3.3 / RFC 8628 §6.1 |
| テスト | `RT48818_デバイスの承認の画面は読めないuser_codeで落ちない` |

**検証（合否を判定する）**

- デバイスの承認の画面は、読めない user_code で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.19 2 要素認証 : 認証アプリのコードが数字でない・桁が違う・NUL・70000 文字・2 回、回復コードが NUL・70000 文字・2 回で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めないコードは、画面を出し直して検証のエラーにする。**受けてよいかは見ない。**使い捨ての利用者**で回す（誤ったコードでロックアウトの数えが進む）。 |
| 根拠 | #488 / RFC 6238 §5.2 |
| テスト | `RT48819_2要素認証の画面は読めないコードで落ちない` |

**手順**

1. 利用者を作り、認証アプリを登録して 2FA を有効にする
1. パスワードでサインインし、手段に認証アプリを選ぶ
1. 読めないコードを送る

**検証（合否を判定する）**

- 2 要素認証の画面は、読めないコードで落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.20 SAML（/saml2request）: base64 でない・deflate で戻せない・XML でない SAMLRequest、NUL の RelayState・SigAlg、SAMLRequest の 2 回（HTTP-Redirect）、70000 文字の RelayState と base64 でない SAMLRequest（HTTP-POST）で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない要求は、SP へ戻さずにエラーの画面で断る**（SAML Bindings §3.4.4.1・§3.5.4。応答の宛先が読めない）。**XML の中身（署名・要素）は #484 で測る。**受けてよいかは見ない。 |
| 根拠 | #488 / SAML Bindings §3.4.4.1 / SAML Bindings §3.5.4 / #484 |
| テスト | `RT48820_SAMLの口は読めないSAMLRequestで落ちない` |

**手順**

1. HTTP-Redirect
1. HTTP-POST

**検証（合否を判定する）**

- SAML の口は、読めない SAMLRequest・RelayState で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.21 FIDO2 の登録（段階 1）: 70000 文字・NUL を含む・配列・JSON でない attestation と、sequenceNo が数でない送信で、500 にも例外のエラー画面にもならない

| | |
|---|---|
| 観点 | **読めない attestation は、封筒の `status` を `error` にして画面で返す**（RT-137.3 と同じ形）。受けてよいかは見ない。 |
| 根拠 | #488 / WebAuthn Level 2 §7.1 / #137 |
| テスト | `RT48821_FIDO2の登録は読めないattestationで落ちない` |

**検証（合否を判定する）**

- FIDO2 の登録は、読めない attestation で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-488.22 **動的登録の口 : 署名の合う `software_statement` の `iss`・`software_id` が文字列でない、`redirect_uris` が文字列・数の配列、`exp`・`iat` が数でない、`aud` がオブジェクトのとき、500 にもリダイレクトにもならず、エラー応答の形で返す**

| | |
|---|---|
| 観点 | **読めない statement は `invalid_software_statement` で断る**（RFC 7591 §3.2.2）。**署名を合わせ、型の違う値を読む処理まで届かせる。**受けてよいかは見ない。 |
| 根拠 | #488 / RFC 7591 §2.3 / RFC 7591 §3.2.2 |
| テスト | `RT48822_software_statementの中の型の違う値で落ちない` |

**検証（合否を判定する）**

- 動的登録の口は、software_statement の中の型の違う値で落ちない

**観測（判定しない）**

- 状態コード
- サイトの操作ログのエラーの行（[ERROR]・[FATAL]）の増え
  - 合否に入れない（#488）。ほかのテストと同時に走るので、このテストのものとは限らない

## RT-490.1 **2048 ビットより短い RSA の鍵の DPoP の証明は、`/token` が `invalid_dpop_proof` で断る**（断った要求は `refresh_token` を消費しない）。**2048 ビットの鍵なら縛れる**

| | |
|---|---|
| 観点 | **短い RSA の鍵の署名は、偽造に耐える強さを求められない。** **その鍵に縛ったトークンは、鍵を割った者が使える**（縛りが飾りになる）。**断る理由が鍵の長さであること**を、説明まで確かめる（ほかの理由で断られて通っていないか） |
| 根拠 | RFC 7518 §3.3 / FAPI 2.0 Security Profile §5.4.1 / RFC 9449 §5 / #490 |
| テスト | `RT49001_短いRSAの鍵のDPoPの証明は断る` |

**手順**

1. 証明なしで refresh_token を取る
1. 1024 ビットの RSA の鍵の証明を添える
1. 2048 ビットの RSA の鍵の証明を添える（対照。refresh_token は消費されていない）

**検証（合否を判定する）**

- 1024 ビット → invalid_dpop_proof
- 1024 ビット → 400
- 断る理由は、鍵の長さ（error_description が RSA の鍵と 2048 ビットを指す）
- 2048 ビット → HTTP 200（(2) で消費されていない）
- token_type が DPoP
- cnf.jkt が、2048 ビットの鍵の指紋と一致する

**補足**

- **判定は Open棟梁 の `DPoPProof.Verify`**（OpenTouryo#749）。**PAR の口（`CmnDPoP.PreVerify`）も同じ判定を通る**ので、ここでは `/token` だけを測る。
- **断る理由は、Open棟梁 の説明の文面（"RSA key" と "2048" を含む）で見分けている**（割り切り）。`DPoPProof.Verify` は、ほかの理由でも同じ `invalid_dpop_proof` を返すので、見分けないと、ほかの理由で断られて通ってしまう。**部品が文面を変えたら、ここを直す。**

## RT-497.1 **fapi2 の登録は、登録の項目で PAR を必須にしていなくても、平文のクエリの認可要求と `/ros` に預けた `request_uri` の認可要求を `invalid_request` で断る。同じ登録が PAR で預ければ認可コードを得られ、normal の登録は平文のクエリで通る**

| | |
|---|---|
| 観点 | **FAPI 2.0 Security Profile §5.3.2.2 の 2・3 は、PAR を必須にし、PAR を使わない認可要求を断る（shall）。****以前は登録の `require_pushed_authorization_requests` を立てたときだけ断っていた**（#429 と同じ型）。**エラーは、項目を立てたときと同じ `invalid_request`**（RFC 9126 §4・§2.3）。 |
| 根拠 | FAPI 2.0 Security Profile §5.3.2.2 / RFC 9126 §4・§2.3 / #497 |
| テスト | `RT49701_fapi2はPARを使わない認可要求を断る` |

**手順**

1. fapi2 : 平文のクエリの認可要求（code・openid・nonce・S256 の PKCE・redirect_uri）を送る
1. fapi2 : 同じ中身の Request Object（PS256）を /ros に預け、その request_uri で認可要求を送る
1. 対照 : 同じ登録が PAR で預ければ、認可コードを得る（自己テストの PAR のボタン）
1. 対照 : normal の登録は、従来どおり平文のクエリで認可コードを得る

**検証（合否を判定する）**

- 平文のクエリ : invalid_request
- 平文のクエリ : 断る理由は、PAR を使っていないこと（error_description）
- 平文のクエリ : code を出さない
- /ros は預かる（断るのは認可エンドポイントだけ。#497 の決め）
- /ros の request_uri : invalid_request
- /ros の request_uri : 断る理由は、PAR を使っていないこと（error_description）
- PAR : 認可コードを得る
- normal : 認可コードを得る

## RT-498.1 **fapi1 の登録は、登録の項目で署名した Request Object を必須にしていなくても、平文のクエリの認可要求を `invalid_request` で RP へ返し、フォームだけの PAR を 400 ＋ `invalid_request` で断る。同じ中身を署名した Request Object（`/ros` の `request_uri`・PAR の `request`）で送れば通り、normal の登録は平文のクエリで通る**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §5.2.2 の 1 は、JWS で署名した Request Object を必須にする（shall）。****以前は登録の `require_signed_request_object` を立てたときだけ断っていた**（#497 と同じ型）。**エラーは、項目を立てたときと同じ `invalid_request`**（PAR の口では RFC 9126 §2.3）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 9126 §2.3 / #498 |
| テスト | `RT49801_fapi1は署名したRequestObjectを伴わない認可要求を断る` |

**手順**

1. fapi1 : 平文のクエリの認可要求（code・openid・nonce・JARM・S256 の PKCE・redirect_uri）を送る
1. fapi1 : 同じ中身を、フォームのパラメタだけで PAR に預ける（private_key_jwt で認証する）
1. 対照 : 同じ中身を、署名した Request Object（PS256）にして /ros に預け、その request_uri で送ると、認可コードを得る
1. 対照 : 同じ中身を、PAR の request（PS256 の Request Object）で預けると、預けられる
1. 対照 : normal の登録は、従来どおり平文のクエリで認可コードを得る

**検証（合否を判定する）**

- 平文のクエリ : code を出さない
- 平文のクエリ : RP へ invalid_request を返す
- 平文のクエリ : 断る理由は、署名した Request Object が無いこと（error_description）
- フォームだけの PAR : HTTP 400
- フォームだけの PAR : invalid_request
- フォームだけの PAR : 断る理由は、署名した Request Object が無いこと（error_description）
- フォームだけの PAR : request_uri を返さない
- /ros の request_uri : 認可コードを得る
- PAR の request : HTTP 201
- normal : 認可コードを得る

## RT-499.1 **fapi1 の登録の認可コードの引き換えは、DPoP の証明も証明書も無ければ `invalid_request` で断る。断られた code は使っておらず、DPoP の証明を添えれば引き換えられる**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced は、送信者に縛ったトークンだけを出すことを求める**（§5.2.2 の 5）。**以前は、縛りの登録の項目を立てていない fapi1 の登録に、Bearer のトークンを出していた**（#429 は fapi2 だけだった）。**断るのは code を使う前**（断られた後に、同じ code でやり直せる。`RT-429.1` と同じ）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / #499 |
| テスト | `RT49901_fapi1の認可コードは縛りが無ければ断る` |

**手順**

1. PKCE（S256）・JARM で認可コードを得る
1. DPoP の証明を添えずに引き換える
1. 同じ code を、DPoP の証明を添えて引き換える（client_assertion は作り直す）

**検証（合否を判定する）**

- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない
- HTTP 200（断られた code は使っていない）
- token_type が DPoP

## RT-499.2 **fapi1 の登録の refresh_token の更新は、DPoP の証明も証明書も無ければ `invalid_request` で断り、DPoP の証明を添えれば更新できる**

| | |
|---|---|
| 観点 | **更新で出す access_token も、送信者に縛ったものだけにする**（FAPI 1.0 Advanced §5.2.2 の 5）。**引き換えだけを縛っても、更新で Bearer のトークンが出れば同じこと**（`RT-429.2` と同じ）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / #499 |
| テスト | `RT49902_fapi1のrefresh_tokenは縛りが無ければ断る` |

**手順**

1. DPoP の証明を添えて、認可コードを引き換える（refresh_token を得る）
1. DPoP の証明を添えずに更新する
1. DPoP の証明を添えて更新する

**検証（合否を判定する）**

- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない
- HTTP 200
- token_type が DPoP

## RT-500.1 **fapi1 の登録は、クライアント認証の無い（PKCE の S256 だけの）認可コードの引き換えを `unauthorized_client` で断る。normal の登録は同じ引き換えで通る**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced はパブリック クライアントを認めず（§5.2.2 の 16）、クライアント認証を MTLS か private_key_jwt に限る（同 14）。****以前は PKCE の S256 だけの行が fapi1 も通していた**（#224 で引き継いだ行）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / #500 |
| テスト | `RT50001_fapi1のPKCEだけの引き換えは断る` |

**手順**

1. fapi1 : PKCE（S256）・JARM で認可コードを得て、client_id と code_verifier だけで引き換える（DPoP の証明は添える）
1. 対照 : normal の登録は、同じ形の引き換えで通る

**検証（合否を判定する）**

- unauthorized_client
- 断る理由は、この登録に許されない経路であること（error_description）
- トークンを出さない
- normal : HTTP 200

## RT-501.1 **fapi_ciba の登録は、`/ciba_authz` で秘密（client_secret_basic）の認証を `unauthorized_client` で断る。`private_key_jwt` の登録は同じ要求で先へ進む**

| | |
|---|---|
| 観点 | **FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。****利用者に通知を送る前（開始）に断る。** **以前は `/ciba_authz` が証明を見ておらず、秘密で通っていた。** |
| 根拠 | FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / CIBA Core 1.0 §13 / #501 |
| テスト | `RT50101_fapi_cibaのciba_authzは秘密の認証を断る` |

**手順**

1. 秘密（Basic）で認証して送る
1. 対照 : private_key_jwt の登録は、client_assertion で同じ要求を送ると先へ進む

**検証（合否を判定する）**

- HTTP 400
- unauthorized_client
- 断る理由は、この登録に許されない認証の方法であること（error_description）
- auth_req_id を返さない
- 居ない利用者なので unknown_user_id（認証と登録種別の判定は越えた）

## RT-501.2 **fapi_ciba の登録は、CIBA のトークン要求で秘密（client_secret）の認証を `unauthorized_client` で断る。`private_key_jwt` の登録は同じ要求で `auth_req_id` を引くところまで進む**

| | |
|---|---|
| 観点 | **FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。****以前は CIBA の行が証明を問わず（Any）、秘密でトークンを取れた。** |
| 根拠 | FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / RFC 6749 §5.2 / #501 |
| テスト | `RT50102_fapi_cibaのCIBAのトークン要求は秘密の認証を断る` |

**手順**

1. 秘密（本文の client_secret）で認証して送る
1. 対照 : private_key_jwt の登録は、client_assertion で送ると auth_req_id を引くところまで進む

**検証（合否を判定する）**

- HTTP 400
- unauthorized_client
- 断る理由は、この登録に許されない経路であること（error_description）
- 発行していない auth_req_id なので invalid_grant（認証と登録種別の判定は越えた）

## RT-501.3 fapi_ciba の `tls_client_auth` の登録は、CIBA のトークン要求を証明書で認証し、`auth_req_id` を引くところまで進む（`unauthorized_client` にならない）

| | |
|---|---|
| 観点 | **fapi_ciba の登録は、クライアント認証を MTLS か `private_key_jwt` に限る**（FAPI-CIBA §5.2.2 が取り込む FAPI 1.0 Advanced §5.2.2 の 14）。**#501 で CIBA の行を `private_key_jwt`・mTLS の 2 行に分けた**ので、mTLS の行もトークン要求で測る（`/ciba_authz` は `RT-461.2`）。**証明書に縛れるので、DPoP の証明は添えない**（#502）。発行していない `auth_req_id` を引くので、利用者に通知しない。 |
| 根拠 | FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / RFC 8705 §2.1 / #501 |
| テスト | `RT50103_fapi_cibaのCIBAのトークン要求はtls_client_authで認証できる` |

**手順**

1. Subject が一致する証明書を添えて、POST /token

**検証（合否を判定する）**

- 認証と登録種別の判定を越え、発行していない auth_req_id なので invalid_grant（CIBA Core 1.0 §11）

## RT-502.1 **fapi_ciba の登録の CIBA のトークン要求は、DPoP の証明も証明書も無ければ `invalid_request` で断る。断られた auth_req_id は使っておらず、DPoP の証明を添えれば引き換えられる**

| | |
|---|---|
| 観点 | **FAPI-CIBA は、FAPI 1.0 Advanced の認可サーバの規定を取り込み、送信者に縛ったトークンだけを出すことを求める**（§5.2.2。FAPI 1.0 Advanced §5.2.2 の 5）。**以前は、縛りの登録の項目を立てていない fapi_ciba の登録に、Bearer のトークンを出していた**（#429 は fapi2 だけだった）。 |
| 根拠 | FAPI-CIBA §5.2.2 / FAPI 1.0 Advanced §5.2.2 / #502 |
| テスト | `RT50201_fapi_cibaのトークン要求は縛りが無ければ断る` |

**手順**

1. 認証デバイスを登録し、CIBA の要求を送り、認証デバイスで許可する
1. DPoP の証明を添えずに、トークンを要求する
1. 同じ auth_req_id で、DPoP の証明を添えて要求する

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- プッシュ通知が送られる（auth_req_id を載せて）
- 宛先は、登録した端末
- invalid_request
- 断る理由は、送信者の拘束が無いこと（error_description）
- トークンを出さない
- HTTP 200（断られた auth_req_id は使っていない）
- token_type が DPoP

## RT-503.1 **PAR の口は、fapi1・fapi2 の登録の `client_secret` の認証を `unauthorized_client` で断り、`request_uri` を返さない。`private_key_jwt` の fapi1 と、`client_secret` の normal の登録は、同じ形の要求を預けられる**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §5.2.2 の 14 は、クライアント認証を MTLS か private_key_jwt に限る。****RFC 9126 §2・§2.1 は、PAR の口でトークン エンドポイントと同じ方法・規則のクライアント認証を求める**ので、同じ表（`ClientModePolicy`）で判定する。**以前は PAR の口が証明を捨てていた。** |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 9126 §2・§2.1・§2.3 / #503 |
| テスト | `RT50301_PARの口はFAPIの登録の秘密の認証を断る` |

**手順**

1. fapi1 : client_secret（Basic）で認証して預ける
1. (1') fapi2 : client_secret（本文。client_secret_post の登録）で認証して預ける
1. 対照 : private_key_jwt の fapi1 の登録は、client_assertion（PS256）で同じ形の要求を預けられる
1. 対照 : normal の登録は、従来どおり client_secret（Basic）で預けられる

**検証（合否を判定する）**

- HTTP 400
- unauthorized_client
- 断る理由は、この経路に許されない認証の方法であること（error_description）
- request_uri を返さない
- fapi2 : HTTP 400
- fapi2 : unauthorized_client
- fapi2 : 断る理由は、この経路に許されない認証の方法であること（error_description）
- fapi1（private_key_jwt） : HTTP 201
- normal（client_secret） : HTTP 201

## RT-504.1 **/introspect は、fapi1・fapi2・fapi_ciba の登録の `client_secret` の認証を `unauthorized_client`（400）で断る。`private_key_jwt` の fapi2・fapi_ciba と、`client_secret` の normal の登録は、従来どおり照会できる（発行していない値なので active=false）**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §5.2.2 の 14 は、機密クライアントの認証を MTLS か private_key_jwt に限る**（口を名指ししないので、MPAS はクライアントを認証するすべての口に当てる。#504 の決め）。**RFC 7662 §2.1 は「何らかの認可」を求め、MPAS はトークン エンドポイントと同じクライアント認証にしている**（#239）ので、同じ表（`ClientModePolicy`）のどれかの経路で許す証明だけを通す。**資格情報は正しいので、RFC 7662 §2.3 の 401（資格情報が無効）ではなく、RFC 6749 §5.2 の unauthorized_client（400）で断る。****以前は証明を捨てていた。** |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 7662 §2.1・§2.2・§2.3 / RFC 6749 §5.2 / #504 |
| テスト | `RT50401_introspectはFAPIの登録の秘密の認証を断る` |

**手順**

1. fapi1 : client_secret（Basic）で認証する
1. fapi2 : client_secret（本文。client_secret_post の登録）で認証する
1. fapi_ciba : client_secret（Basic。client_secret_basic の登録）で認証する
1. 対照 : private_key_jwt の fapi2 の登録は、client_assertion（PS256）で通る
1. 対照 : private_key_jwt の fapi_ciba の登録は、client_assertion（ES256。EC の鍵）で通る
1. 対照 : normal の登録は、従来どおり client_secret（Basic）で通る

**検証（合否を判定する）**

- fapi1 : HTTP 400
- fapi1 : unauthorized_client
- fapi1 : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi2（client_secret_post） : HTTP 400
- fapi2（client_secret_post） : unauthorized_client
- fapi2（client_secret_post） : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi_ciba（client_secret_basic） : HTTP 400
- fapi_ciba（client_secret_basic） : unauthorized_client
- fapi_ciba（client_secret_basic） : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi2（private_key_jwt） : HTTP 200
- fapi2（private_key_jwt） : active=false（発行していない値。JSON の真偽値）
- fapi_ciba（private_key_jwt） : HTTP 200
- fapi_ciba（private_key_jwt） : active=false（発行していない値。JSON の真偽値）
- normal（client_secret） : HTTP 200
- normal（client_secret） : active=false（発行していない値。JSON の真偽値）

## RT-504.2 **/revoke は、fapi1・fapi2・fapi_ciba の登録の `client_secret` の認証を `unauthorized_client`（400）で断る。`private_key_jwt` の fapi2・fapi_ciba と、`client_secret` の normal の登録は、従来どおり取り消せる（発行していない値でも 200）**

| | |
|---|---|
| 観点 | **FAPI 1.0 Advanced §5.2.2 の 14 は、機密クライアントの認証を MTLS か private_key_jwt に限る**（口を名指ししないので、MPAS はクライアントを認証するすべての口に当てる。#504 の決め）。**RFC 7009 §2.1 は、トークン エンドポイントと同じ（RFC 6749 §2.3 の）クライアント認証を求める**ので、同じ表（`ClientModePolicy`）のどれかの経路で許す証明だけを通す。**エラーは RFC 6749 §5.2 に従う**（RFC 7009 §2.2.1）。**以前は証明を捨てていた。** |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 7009 §2.1・§2.2・§2.2.1 / RFC 6749 §5.2 / #504 |
| テスト | `RT50402_revokeはFAPIの登録の秘密の認証を断る` |

**手順**

1. fapi1 : client_secret（Basic）で認証する
1. fapi2 : client_secret（本文。client_secret_post の登録）で認証する
1. fapi_ciba : client_secret（Basic。client_secret_basic の登録）で認証する
1. 対照 : private_key_jwt の fapi2 の登録は、client_assertion（PS256）で通る
1. 対照 : private_key_jwt の fapi_ciba の登録は、client_assertion（ES256。EC の鍵）で通る
1. 対照 : normal の登録は、従来どおり client_secret（Basic）で通る

**検証（合否を判定する）**

- fapi1 : HTTP 400
- fapi1 : unauthorized_client
- fapi1 : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi2（client_secret_post） : HTTP 400
- fapi2（client_secret_post） : unauthorized_client
- fapi2（client_secret_post） : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi_ciba（client_secret_basic） : HTTP 400
- fapi_ciba（client_secret_basic） : unauthorized_client
- fapi_ciba（client_secret_basic） : 断る理由は、このクライアントに許されない認証の方法であること（error_description）
- fapi2（private_key_jwt） : HTTP 200
- fapi2（private_key_jwt） : エラーを返さない
- fapi_ciba（private_key_jwt） : HTTP 200
- fapi_ciba（private_key_jwt） : エラーを返さない
- normal（client_secret） : HTTP 200
- normal（client_secret） : エラーを返さない

## RT-506.1 **秘密を持たないクライアント（PKCE で引き換えた）は、`client_id` だけで refresh_token を使って更新できる。refresh_token は入れ替わり、使用済みのものを再び出すと、一族ごと失効する**

| | |
|---|---|
| 観点 | **RFC 6749 §6 は、コンフィデンシャル クライアントか、資格情報を発行したクライアントにだけ、更新での認証を求める。****RFC 9700 §4.14.2 は、公開クライアントの refresh_token を、送信者に縛るか入れ替えることを求める。****以前は `invalid_client`（`Invalid credential.`）で断っていた**（#506）。 |
| 根拠 | RFC 6749 §6 / RFC 9700 §4.14.2 / #506 |
| テスト | `RT50601_秘密を持たないクライアントはclient_idだけで更新できる` |

**手順**

1. PKCE（S256）で認可コードを引き換え、refresh_token を受け取る
1. client_id だけ（秘密も証明も無し）で更新する
1. 使用済みの（入れ替える前の）refresh_token を、もう一度出す
1. 再利用に気付いたので、入れ替えた後の refresh_token も使えない（一族ごと失効。#188）

**検証（合否を判定する）**

- 引き換え : HTTP 200
- 更新 : HTTP 200
- 更新 : access_token が出る
- 更新 : refresh_token は入れ替わる（新しい値が返る）
- 再利用 : HTTP 400
- 再利用 : invalid_grant
- 一族 : invalid_grant

## RT-506.2 **秘密を持たないクライアントが DPoP の証明を添えて受け取った refresh_token は、その鍵に縛られる。証明なし・別の鍵の証明の更新は `invalid_grant` で断り、同じ鍵の証明なら更新でき、入れ替えた後も縛りは続く**

| | |
|---|---|
| 観点 | **RFC 9449 §5 は、公開クライアントの refresh_token を、DPoP の鍵に縛ることを求める**（秘密を持つクライアントは縛らない。`RT-311.11`）。**以前は公開クライアントが更新できなかった**ので、この縛りを E2E で測れなかった（#506）。**断るのは消費する前**なので、断られた後も同じ refresh_token でやり直せる。 |
| 根拠 | RFC 9449 §5 / RFC 9700 §4.14.2 / #506 |
| テスト | `RT50602_秘密を持たないクライアントのrefresh_tokenはDPoPの鍵に縛られる` |

**手順**

1. EC の鍵の DPoP の証明を添えて、PKCE で認可コードを引き換える
1. 証明なしで更新する
1. 別の鍵（RSA）の証明で更新する
1. 同じ鍵（EC）の証明で更新する（断られた後も、同じ refresh_token でやり直せる）
1. 入れ替えた refresh_token を、証明なしで出す（縛りは引き継がれる。#311 の段階 4）

**検証（合否を判定する）**

- 引き換え : token_type が DPoP
- 証明なし : HTTP 400
- 証明なし : invalid_grant
- 別の鍵 : HTTP 400
- 別の鍵 : invalid_grant
- 同じ鍵 : HTTP 200
- 同じ鍵 : token_type が DPoP
- 入れ替えた後・証明なし : invalid_grant

## RT-506.3 **秘密を持つクライアントは、client_id だけでは更新できない（`invalid_client`）。秘密を持たないクライアントも、ほかのクライアントに出した refresh_token は使えず（`invalid_grant`）、持ち主の refresh_token は消費されない**

| | |
|---|---|
| 観点 | **RFC 6749 §6 は、コンフィデンシャル クライアントと、資格情報を発行したクライアントには、更新での認証を求める**（`client_secret` を持つ `TestClient` は、登録の認証方法が空でも、これに当たる）。**refresh_token は、出したクライアントにだけ使わせる**（RFC 6749 §6「bound to the client」。#294）。 |
| 根拠 | RFC 6749 §6 / RFC 6749 §5.2 / RFC 6749 §10.4 / #506 |
| テスト | `RT50603_秘密を持つクライアントは従来どおり認証が要る` |

**手順**

1. 秘密を持つクライアントの refresh_token を、client_secret を付けずに出す
1. 対照：同じ refresh_token を、client_secret を付けて出す（従来どおり通る）
1. 秘密を持たないクライアントの refresh_token を、ほかの秘密を持たないクライアントの client_id で出す
1. 持ち主が、同じ refresh_token で更新する（ほかのクライアントが出しても消費されない）

**検証（合否を判定する）**

- 秘密を持つクライアント・秘密なし : HTTP 401
- 秘密を持つクライアント・秘密なし : invalid_client
- 秘密を持つクライアント・秘密あり : HTTP 200
- ほかのクライアント : HTTP 400
- ほかのクライアント : invalid_grant
- 持ち主 : HTTP 200

## RT-507.1 **秘密を持たないクライアント（normal・device）は、`client_id` だけ（秘密も証明も無し）で、PKCE（S256）付きの要求を PAR に預けられ、その `request_uri` で認可コードを取り、`code_verifier` で引き換えられる**

| | |
|---|---|
| 観点 | **RFC 9126 §2 は、PAR の口のクライアント認証を、トークン エンドポイントと同じ規則（RFC 6749 §2.3）に従わせる。****トークン エンドポイントは、資格情報を持たないクライアントの認可コードを PKCE だけで引き換える。****以前は `invalid_client`（`Invalid credential.`）で断っていた**（#507）。 |
| 根拠 | RFC 9126 §2 / RFC 6749 §2.3 / RFC 7636 §4.3 / #507 |
| テスト | `RT50701_秘密を持たないクライアントはclient_idだけでPARに預けられる` |

**手順**

1. AuthenticationDevice_Web で、PKCE（S256）付きの要求を PAR に預け、認可コードを引き換える
1. Device_Client で、PKCE（S256）付きの要求を PAR に預け、認可コードを引き換える

**検証（合否を判定する）**

- AuthenticationDevice_Web : 認可コードが返る（PAR が預かった）
- AuthenticationDevice_Web : 引き換え : HTTP 200
- AuthenticationDevice_Web : access_token が返る
- Device_Client : 認可コードが返る（PAR が預かった）
- Device_Client : 引き換え : HTTP 200
- Device_Client : access_token が返る

## RT-507.2 **秘密を持たないクライアントでも、PKCE の無い要求は PAR が預からない（`unauthorized_client`）。秘密を持つクライアントは、秘密なしでは預けられない（`invalid_client`）**

| | |
|---|---|
| 観点 | **秘密を持たないクライアントの証明は、預ける要求の PKCE で、トークン エンドポイントと同じ表（`ClientModePolicy`）に突き合わせる**（#507。#503 の判定）。**PKCE が無ければ、引き換えのときに証明が無い**ので、表のどの行にも当たらない（RFC 6749 §5.2 の `unauthorized_client`。RFC 9126 §2.3 はトークン エンドポイントのエラーに従う）。**秘密を持つクライアントは、RFC 6749 §2.3 の認証ができるので、従来どおり求める**（RFC 9126 §2）。 |
| 根拠 | RFC 9126 §2 / RFC 9126 §2.3 / RFC 6749 §5.2 / #503 / #507 |
| テスト | `RT50702_PKCEの無い要求と秘密を持つクライアントの秘密なしは断る` |

**手順**

1. 秘密を持たないクライアントが、PKCE の無い要求を預ける
1. 秘密を持つクライアントが、秘密を付けずに（PKCE 付きで）預ける

**検証（合否を判定する）**

- PKCE なし : HTTP 400
- PKCE なし : unauthorized_client
- 秘密なし : HTTP 401
- 秘密なし : invalid_client

## RT-508.1 **秘密を持たないクライアントは、`client_id` だけ（秘密も証明も無し）で、自分に出した refresh_token と access_token を `/revoke` で失効でき、失効したものは使えなくなる**

| | |
|---|---|
| 観点 | **RFC 7009 §2.1 は、トークン エンドポイントと同じクライアント認証を求める。公開クライアントは資格情報を持たないので、`client_id` で自分を示す**（§5 は公開クライアントの失効を想定している）。**以前は `invalid_client`（`Invalid credential.`）で断っていた**（#508）。 |
| 根拠 | RFC 7009 §2.1 / RFC 7009 §5 / #508 |
| テスト | `RT50801_秘密を持たないクライアントはclient_idだけで失効できる` |

**手順**

1. PKCE（S256）で認可コードを引き換え、access_token と refresh_token を受け取る
1. client_id だけで access_token を失効させ、/userinfo に出す（refresh_token を先に失効させると、同じ認可から出た access_token も失効するので、先に測る。RFC 7009 §2.1）
1. client_id だけで refresh_token を失効させる
1. 失効させた refresh_token で更新する

**検証（合否を判定する）**

- 引き換え : HTTP 200
- access_token の失効 : HTTP 200
- 失効させた後の /userinfo : 受けない
- refresh_token の失効 : HTTP 200
- 失効させた後の更新 : invalid_grant

## RT-508.2 **秘密を持たないクライアントも、ほかのクライアントに出したトークンは失効できない（`invalid_grant`。持ち主のトークンは使える）。`/introspect` は `client_id` だけでは受けない（`invalid_client`）。秘密を持つクライアントは、秘密なしでは失効できない（`invalid_client`）**

| | |
|---|---|
| 観点 | **RFC 7009 §2.1 は、トークンが要求したクライアントに出したものかを確かめることを求める**（#196）。**`/introspect` は資源サーバの口で、RFC 7662 §2.1 は何らかの認可を求める**（#508 は開かない）。**秘密を持つクライアントは、RFC 6749 §2.3 の認証ができるので、従来どおり求める**（RFC 7009 §2.1）。 |
| 根拠 | RFC 7009 §2.1 / RFC 7662 §2.1 / RFC 6749 §5.2 / #508 |
| テスト | `RT50802_ほかのクライアントのトークンは失効できず照会は開かない` |

**手順**

1. 秘密を持たないクライアントの refresh_token を受け取る
1. ほかの秘密を持たないクライアントの client_id で、その refresh_token を失効させる
1. 持ち主が、同じ refresh_token で更新する（失効していない）
1. 秘密を持たないクライアントの client_id だけで /introspect に出す
1. 秘密を持つクライアントが、秘密を付けずに自分の refresh_token を失効させる

**検証（合否を判定する）**

- ほかのクライアント : HTTP 400
- ほかのクライアント : invalid_grant
- 持ち主の更新 : HTTP 200
- /introspect : HTTP 401
- /introspect : invalid_client
- 秘密を持つクライアント・秘密なし : HTTP 401
- 秘密を持つクライアント・秘密なし : invalid_client

## RT-510.1 NameIDPolicy の無い AuthnRequest に、unspecified の NameID で応答する

| | |
|---|---|
| 観点 | **`NameIDPolicy` は AuthnRequest の任意の要素**（SAML Core 3.4.1 の [Optional]）。**以前は、Open棟梁 の部品（`SAML2Bindings.VerifyByXPath`）が必須にしており、IdP は要求を検証で断っていた**（OpenTouryo#763 で任意になった）。**無ければ、部品は空文字を返し、`CmnEndpoints` は `unspecified` として扱う**（#510）。 |
| 根拠 | SAML Core 3.4.1 / OpenTouryo#763 / #510 |
| テスト | `RT51001_NameIDPolicyの無い要求はunspecifiedで応答する` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- NameID の Format は unspecified
- NameID がある
- 応答に署名がある

**観測（判定しない）**

- 署名の正規化の方式（CanonicalizationMethod）
  - OpenTouryo#763 から Exclusive C14N（http://www.w3.org/2001/10/xml-exc-c14n#）

## RT-513.1 **預ける値が 4000 文字を超える要求（`state` が 4500 文字）も、PAR と `/ros` が預かり、その `request_uri` で認可コードと同じ `state` が返る**

| | |
|---|---|
| 観点 | **ストアの方言によらず、同じ要求を同じに扱う。** **以前は Oracle・PostgreSQL のストアだけ、預ける値が 2000 文字を超えると 500 になっていた**（`RequestObject.Value` の列の幅。#513）。**上限（`RequestObjectMaxLength`。既定 65536 文字）の内なら預かる。** |
| 根拠 | RFC 9126 §2.2 / RFC 9101 §5.2 / #513 |
| テスト | `RT51301_長い要求もPARとrosが預かる` |

**手順**

1. PAR に預け、request_uri で認可コードを取る
1. /ros に署名した Request Object を預け、request_uri で認可コードを取る

**検証（合否を判定する）**

- PAR : 認可コードが返る（預かった）
- PAR : 同じ state が返る
- /ros : request_uri が返る（預かった）
- /ros : 認可コードが返る
- /ros : 同じ state が返る

## RT-513.2 **預ける値が上限（`RequestObjectMaxLength`。既定 65536 文字）を超える要求（`state` が 70000 文字）は、PAR が `413`（`invalid_request`）、`/ros` が `invalid_request_object`（400）で断る（500 にしない）**

| | |
|---|---|
| 観点 | **1 件の大きさの上限を、ストアの方言によらず設定で決める**（#513。以前は Oracle・PostgreSQL だけ 500、SQL Server・`mem` は上限なしで預かっていた）。**RFC 9126 §2.3 は、AS が許す大きさを超えた PAR の要求に 413 を挙げる**（本文はトークン エンドポイントと同じ形の `error`）。**`/ros` は PAR ではない独自の口なので、ほかの断りと同じ 400。** |
| 根拠 | RFC 9126 §2.3 / RFC 6749 §5.2 / #513 |
| テスト | `RT51302_上限を超える要求はPARとrosが断る` |

**手順**

1. PAR に預ける
1. /ros に預ける

**検証（合否を判定する）**

- PAR : HTTP 413（Payload Too Large）
- PAR : invalid_request
- PAR : 断る理由が大きさ
- /ros : HTTP 400
- /ros : invalid_request_object

## RT-514.1 **`nonce` が 2100 文字・4500 文字の要求（PAR に預ける）にも、認可コードを出し、`code_verifier` で引き換えると ID トークンの `nonce` が同じ値で、refresh_token で更新できる**

| | |
|---|---|
| 観点 | **ストアの方言によらず、同じ要求を同じに扱う。** **以前は Oracle・PostgreSQL のストアだけ、認可コードの中身が 2000 文字を超えると、認可コードを作るところで 500 になっていた**（`AuthenticationCodeDictionary.Value` の列の幅。#514）。**ID トークンの `nonce` は、認可要求の値をそのまま入れる**（OIDC Core 1.0 §3.1.3.6）。 |
| 根拠 | OIDC Core 1.0 §3.1.3.6 / RFC 6749 §6 / #514 |
| テスト | `RT51401_nonceが長い要求にも認可コードを出し引き換えと更新ができる` |

**手順**

1. nonce が 2100 文字の要求
1. nonce が 4500 文字の要求

**検証（合否を判定する）**

- 2100 文字 : 認可コードが返る
- 2100 文字 : 引き換え : HTTP 200
- 2100 文字 : ID トークンの nonce が同じ値
- 2100 文字 : refresh_token が返る
- 2100 文字 : 更新 : HTTP 200
- 4500 文字 : 認可コードが返る
- 4500 文字 : 引き換え : HTTP 200
- 4500 文字 : ID トークンの nonce が同じ値
- 4500 文字 : refresh_token が返る
- 4500 文字 : 更新 : HTTP 200

## RT-515.1 **メアドの変更で、257 文字のメアドは入力の画面で断り（確認のメールを送らない）、256 文字のメアドは確認のリンクで変えられる**

| | |
|---|---|
| 観点 | **利用者の行の `Email` の列は 256 文字**（3 方言とも）。**以前は、長さを見ずに確認のメールを送り、DB のストアではリンクを踏んだところで 500 になっていた**（#515）。**列の幅に収まるメアドは、従来どおり変えられる**（境目）。 |
| 根拠 | #515 |
| テスト | `RT51501_メアドの変更は列の幅を超えるメアドを断る` |

**手順**

1. 使い捨ての利用者を作り、サインインする
1. 257 文字のメアドを送る
1. 256 文字のメアドを送り、確認のリンクを踏む

**検証（合否を判定する）**

- 入力の画面が出し直され、Email の欄にエラーが出る
- 確認のメールを送らない
- 確認の画面に移る
- 確認のメールが届く
- リンクを踏むと、変更の成功へリダイレクトする
- メアドが 256 文字のメアドに変わる

## RT-515.2 **サインアップで、257 文字のメアドは入力の画面で断り、利用者を作らない**

| | |
|---|---|
| 観点 | **利用者の行の `Email` の列は 256 文字。以前は長さを見ておらず、DB のストアでは利用者を作るところで失敗していた**（#515 の横展開）。 |
| 根拠 | #515 |
| テスト | `RT51502_サインアップは列の幅を超えるメアドを断る` |

**手順**

1. 257 文字のメアドでサインアップを送る
1. 利用者は作られていない

**検証（合否を判定する）**

- HTTP 200（入力の画面）
- 入力の画面が出し直され、Email の欄にエラーが出る
- 利用者の一覧に無い

## RT-515.3 **管理者の利用者の作成と編集で、257 文字のメアドは検証で断り、利用者を作らない・メアドを変えない**

| | |
|---|---|
| 観点 | **利用者の行の `Email` の列は 256 文字。以前は長さを見ておらず、DB のストアでは書くところで失敗していた**（#515 の横展開）。**編集の画面は、#517 で、検証に失敗したらリダイレクトせずにエラーを付けて出し直すようになった**（以前はエラーを出さずに編集の画面へリダイレクトしていた）。 |
| 根拠 | #515 |
| テスト | `RT51503_管理者の作成と編集は列の幅を超えるメアドを断る` |

**手順**

1. 257 文字のメアドで利用者を作る
1. 利用者を作り、メアドを 257 文字に編集する

**検証（合否を判定する）**

- 作成の画面が出し直され、Email の欄にエラーが出る
- 利用者は作られていない
- 更新の成功（一覧へ EditSuccess）にならない
- 編集の画面が出し直され、Email の欄にエラーが出る
- メアドは元のまま

## RT-517.1 **管理者の利用者の編集で、利用者名（65 文字）とメアド（257 文字）の検証に失敗すると、リダイレクトせずに、入力した値と、それぞれの欄のエラーを付けて出し直し、利用者は変えない。出し直した画面から、正しい値で更新できる**

| | |
|---|---|
| 観点 | **以前は、エラーを足してから編集の画面へリダイレクトしていた**ので、エラーが捨てられ、管理者には、更新されなかったことも、どの項目が悪かったかも分からなかった（両版。#517）。**作成の画面は、以前から出し直していた。** |
| 根拠 | #517 |
| テスト | `RT51701_編集の検証に失敗したらエラーを付けて出し直す` |

**手順**

1. 利用者を作る
1. 長すぎる利用者名とメアドで編集する
1. 利用者は変わっていない
1. 正しい値で更新できる

**検証（合否を判定する）**

- HTTP 200（リダイレクトしない）
- Name の欄にエラーが出る
- Email の欄にエラーが出る
- Name の欄に、入力した値が残る
- Email の欄に、入力した値が残る
- 利用者名は元のまま（id が引ける）
- メアドは元のまま
- 更新の成功（一覧へ EditSuccess）
- メアドが変わる

## RT-520.1 **PAR に預けた同じ request_uri（response_type=code）で、認可要求を同時に送っても、認可コードを返すのは 1 つだけ。ほかは、使い切った request_uri と同じく invalid_request_uri のエラー画面になる**

| | |
|---|---|
| 観点 | **PAR の request_uri は 1 回しか使えない**（RFC 9126 §4・§7.3）。**以前は、使い切るときに消せたかを見ていなかった**ので、**同時に読めた要求がどれも応答を作った**（#520）。**消せた 1 つだけが、認可応答を返す**（#332 と同じ形）。 |
| 根拠 | RFC 9126 §4・§7.3 / #520 |
| テスト | `RT52001_同じrequest_uriを同時に送っても認可コードは1回` |

**手順**

1. 前提：同意を記録する（同意の画面を挟まずに応答が返るようにする）
1. PAR に prompt=none の要求を預け、request_uri を受け取る
1. 同じ request_uri で、同時に 10 回 認可要求を送る

**検証（合否を判定する）**

- **認可コードを返したのは 1 つだけ**
- **ほかは invalid_request_uri のエラー画面になる**（RP へ返さない。500 にならない）

## RT-520.2 **PAR に預けた同じ request_uri（response_type=code id_token）で、認可要求を同時に送っても、認可コード・id_tokenを返すのは 1 つだけ。ほかは、使い切った request_uri と同じく invalid_request_uri のエラー画面になる**

| | |
|---|---|
| 観点 | **PAR の request_uri は 1 回しか使えない**（RFC 9126 §4・§7.3）。**以前は、使い切るときに消せたかを見ていなかった**ので、**同時に読めた要求がどれも応答を作った**（#520）。**消せた 1 つだけが、認可応答を返す**（#332 と同じ形）。 |
| 根拠 | RFC 9126 §4・§7.3 / #520 |
| テスト | `RT52002_Hybridでも同時の要求にコードとトークンは1回` |

**手順**

1. 前提：同意を記録する（同意の画面を挟まずに応答が返るようにする）
1. PAR に prompt=none の要求を預け、request_uri を受け取る
1. 同じ request_uri で、同時に 10 回 認可要求を送る

**検証（合否を判定する）**

- **認可コード・id_tokenを返したのは 1 つだけ**
- **ほかは invalid_request_uri のエラー画面になる**（RP へ返さない。500 にならない）

## RT-520.3 **PAR に預けた同じ request_uri（response_type=id_token token）で、認可要求を同時に送っても、id_token・access_tokenを返すのは 1 つだけ。ほかは、使い切った request_uri と同じく invalid_request_uri のエラー画面になる**

| | |
|---|---|
| 観点 | **PAR の request_uri は 1 回しか使えない**（RFC 9126 §4・§7.3）。**以前は、使い切るときに消せたかを見ていなかった**ので、**同時に読めた要求がどれも応答を作った**（#520）。**消せた 1 つだけが、認可応答を返す**（#332 と同じ形）。 |
| 根拠 | RFC 9126 §4・§7.3 / #520 |
| テスト | `RT52003_Implicitでも同時の要求にトークンは1回` |

**手順**

1. 前提：同意を記録する（同意の画面を挟まずに応答が返るようにする）
1. PAR に prompt=none の要求を預け、request_uri を受け取る
1. 同じ request_uri で、同時に 10 回 認可要求を送る

**検証（合否を判定する）**

- **id_token・access_tokenを返したのは 1 つだけ**
- **ほかは invalid_request_uri のエラー画面になる**（RP へ返さない。500 にならない）

## RT-521.1 /device_authz : openid email に知らない scope を並べて、そのまま保管すれば列の幅（256 文字）を超える長さ・70000 文字にした scope を、500 にせずに受け（200 と device_code）、利用者が承認すると、発行できる scope（openid email）のトークンが出る。知らない scope はトークンに入らない

| | |
|---|---|
| 観点 | **保管する要求の内容には、発行する scope だけを入れる**（知らない scope は発行しないので、保管する意味が無い）。**以前は要求の scope をそのまま `DeviceAuthZData.TempData`（3 方言とも 256 文字）に入れ、DB のストアで 500 になっていた。****発行する scope は変わらない**ことを、承認してトークンを取るところまで見る。**絞った後は列に収まるので、列の幅の境目（絞っても超えるときの invalid_request）は測らない**（単体テスト `DeviceAuthZTempDataTests`）。 |
| 根拠 | #521 / RFC 8628 §3.1・§3.2 / RFC 6749 §3.3 |
| テスト | `RT52101_長いscopeのデバイス認可を受け発行できるscopeのトークンが出る` |

**手順**

1. scope がそのまま保管すれば列の幅を 1 つ超える長さ（198 文字。openid email ＋ 知らない scope）で、POST /device_authz
1. scope が70000 文字（70000 文字。openid email ＋ 知らない scope）で、POST /device_authz
1. 1 つ目の要求を利用者が承認し、機器がトークンを取る

**検証（合否を判定する）**

- 200 を返す（500 にしない）
- device_code と user_code が出る
- 200 を返す（500 にしない）
- device_code と user_code が出る
- 検証画面が承認を受け付ける
- access_token が返る
- access_token に知らない scope が入らない
- 発行できる scope（openid email）が出る（/userinfo の email）

## RT-522.1 /SetDeviceToken・/ciba_result : 保存する列の幅（2000 文字）ちょうどの device_token は受け（200）、1 つ超える長さと 70000 文字は 400 で断る。列の幅（800 文字）ちょうど・1 つ超える長さ・70000 文字の auth_req_id は、無い要求として 400 で断る（500 にしない）

| | |
|---|---|
| 観点 | **ストアによらず、同じ要求に同じ結果を返す**（以前は Oracle・PostgreSQL のストアだけ、`device_token` の 2000 文字超と、Oracle の `auth_req_id` の 4000 文字超で 500 になっていた）。**`device_token` の上限は、最も狭い方言の列の幅**（SQL Server は max）。 |
| 根拠 | #522 |
| テスト | `RT52201_長いdevice_tokenとauth_req_idをストアによらず500にせずに断る` |

**手順**

1. 前提：端末を登録する
1. /SetDeviceToken に、列の幅ちょうど・1 つ超える長さ・70000 文字の device_token を送る
1. 登録した端末に戻す
1. /ciba_result に、列の幅ちょうど・1 つ超える長さ・70000 文字の auth_req_id を送る（どれも発行していない）

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- device_token が列の幅ちょうど（2000 文字） : HTTP 200
- device_token が列の幅を 1 つ超える（2001 文字） : HTTP 400
- device_token が70000 文字 : HTTP 400
- 元の device_token に戻せる : HTTP 200
- auth_req_id が列の幅ちょうど（800 文字） : 無い要求として HTTP 400（500 にしない）
- auth_req_id が列の幅を 1 つ超える（801 文字） : 無い要求として HTTP 400（500 にしない）
- auth_req_id が70000 文字 : 無い要求として HTTP 400（500 にしない）

## RT-523.1 /ciba_authz : NUL・改行（LF・CR）・タブ・DEL・C1 制御文字を含む binding_message は、ストアによらず invalid_binding_message（400）で断る。制御文字の無い binding_message（ASCII でない文字を含む）は、その理由では断らない

| | |
|---|---|
| 観点 | **binding_message は認証デバイスの画面と通知に出す平文**（CIBA Core §7.1 : a limited set of plain text characters）。**以前は PostgreSQL のストアだけ、NUL 文字で 500 になっていた。** 確かめは利用者を引く前なので、利用者の居ない login_hint で測る。 |
| 根拠 | #523 / CIBA Core §7.1・§13 |
| テスト | `RT52301_制御文字を含むbinding_messageはinvalid_binding_messageで断る` |

**手順**

1. 制御文字を含む binding_message
1. 対照：制御文字の無い binding_message（ASCII でない文字・空白を含む）

**検証（合否を判定する）**

- NUL : HTTP 400
- NUL : error
- LF : HTTP 400
- LF : error
- CR : HTTP 400
- CR : error
- タブ : HTTP 400
- タブ : error
- DEL : HTTP 400
- DEL : error
- C1 制御文字（U+0085） : HTTP 400
- C1 制御文字（U+0085） : error
- invalid_binding_message で断らない（利用者が居ないので、ほかの理由で断る）

## RT-524.1 /authorize : openid に知らない scope を並べて 1024 文字・1025 文字にした scope で、同意の画面（prompt=consent）で同意すると、500 にも例外のエラー画面にもならず認可コードが返る。同意の記録（/Manage/ConsentGrants）に知らない scope は入らない。知らない scope を足した prompt=none の要求は、同意を取り直さずに認可コードが返る

| | |
|---|---|
| 観点 | **同意の判定と記録は、発行する scope だけで行う**（知らない scope は発行しないので、同意を求める対象でも、記録する対象でもない）。**以前は要求の scope をそのまま記録し、記録の列（`ConsentGrant.Scopes` の 1024 文字）を超えて、DB のストアで 500 になっていた。****記録は前に同意した scope と合わせるので、要求が 1024 文字でも超えていた。** |
| 根拠 | #524 / RFC 6749 §3.3 |
| テスト | `RT52401_長いscopeに同意してもコードが返り知らないscopeは記録しない` |

**手順**

1. scope が 1024 文字（openid ＋ 知らない scope）で、同意の画面で同意する
1. scope が 1025 文字（openid ＋ 知らない scope）で、同意の画面で同意する
1. 同意の記録に、知らない scope が入らない
1. 知らない scope を足した prompt=none の要求は、同意を取り直さない

**検証（合否を判定する）**

- scope の長さ（送る前の確かめ）
- 同意の画面が出る（prompt=consent）
- 同意しても 500 にも例外のエラー画面にもならない
- 認可コードが返る
- scope の長さ（送る前の確かめ）
- 同意の画面が出る（prompt=consent）
- 同意しても 500 にも例外のエラー画面にもならない
- 認可コードが返る
- 同意の一覧に MVC_Sample が出る
- 同意の一覧に、知らない scope の印が無い
- 認可コードが返る（consent_required にならない）

**補足**

- **以前は、知らない scope を足すたびに同意の画面を出し直していた**（`prompt=none` なら `consent_required`）。**知らない scope は発行しない**（`scopes_supported` と登録で絞る）ので、取り直す意味が無い。

## RT-525.1 サインインの画面 : Email の欄の無い送信・空の Email・空白だけの Email を、正しいパスワードで送っても、Email もパスワードも空で送っても、500 にも例外のエラー画面にもならず、サインインの画面にサインイン失敗のエラーを出す。正しい Email なら入れる（対照）

| | |
|---|---|
| 観点 | **利用者名・メアドが無ければ、利用者を引かずに断る**（以前は null で `FindByNameAsync` を呼び、例外になっていた）。**パスワードは正しいものを送る**（断られた理由が Email だけであることを示すため）。 |
| 根拠 | #525 |
| テスト | `RT52501_利用者名とメアドの無いサインインは画面でエラーにする` |

**手順**

1. Email の欄が無い
1. Email が空
1. Email が空白だけ
1. Email もパスワードも無い
1. 対照 : 正しい Email とパスワード

**検証（合否を判定する）**

- 状態コード（画面を出し直す）
- サインイン失敗のエラーを出す
- 状態コード（画面を出し直す）
- サインイン失敗のエラーを出す
- 状態コード（画面を出し直す）
- サインイン失敗のエラーを出す
- 状態コード（画面を出し直す）
- サインイン失敗のエラーを出す
- 状態コード（サインインして移る）
- 例外のエラー画面へは移らない

## RT-526.1 **動的登録の口 : 署名の合う `software_statement` の `aud` がオブジェクト・数なら、500 にせず `400` ＋ `invalid_software_statement` で断る。`aud` が issuer の文字列なら受け、issuer と文字列でない値の混ざった配列も、issuer が在るので受ける**

| | |
|---|---|
| 観点 | **`aud` は文字列か文字列の配列**（RFC 7519 §4.1.3）。**文字列でない値は一致しないとして扱い、配列の中の文字列でない要素は飛ばす**（以前は `(string)` で変えようとして例外になり、500 になっていた）。**在る `aud` が一致しなければ断る**（`SoftwareStatementProvider` の 8）。 |
| 根拠 | #526 / RFC 7519 §4.1.3 / RFC 7591 §3.2.2 |
| テスト | `RT52601_software_statementのaudが文字列でなければ断る` |

**手順**

1. aud がオブジェクトは断る
1. aud が issuer を値に持つオブジェクトは断る
1. aud が数は断る
1. aud が issuer の文字列（対照）は受ける
1. aud が、オブジェクト・数と issuer の配列は受ける

**検証（合否を判定する）**

- HTTP の状態は 400（aud が文字列でなければ、この認可サーバ宛てとは言えない）
- error は invalid_software_statement
- HTTP の状態は 400（aud が文字列でなければ、この認可サーバ宛てとは言えない）
- error は invalid_software_statement
- HTTP の状態は 400（aud が文字列でなければ、この認可サーバ宛てとは言えない）
- error は invalid_software_statement
- HTTP の状態は 201（登録した）
- HTTP の状態は 201（登録した）

**観測（判定しない）**

- error_description
- error_description
- error_description

## RT-529.1 ID 連携の ACS が、Assertion だけを署名した応答と、Response の Issuer が無い応答を受ける。署名の外の値の食い違い・署名の無い Assertion の挿し込みでは、サインインしない

| | |
|---|---|
| 観点 | **SAML Profiles §4.1.4.5 は、Response の署名が無いとき、Assertion の署名を確かめれば足りるとし、SAML Core 3.2.2 は Response の Issuer を任意とする。****以前は、Open棟梁 の部品がどちらも断っていた**（OpenTouryo#769・#777。OpenTouryo#789 で通すようになった）。**上流の本物の POST の応答を、上流の鍵で署名し直して渡す。****Assertion だけを署名した応答では、Response の側の値は署名されていない**ので、署名した Assertion と食い違えば断り、署名の無い Assertion を足しても、その値でサインインしない |
| 根拠 | SAML Profiles §4.1.4.5・SAML Core 3.2.2・SAML Core 5.4.2 / #529 |
| テスト | `RT529_1_ID連携のACSがAssertionだけを署名した応答とIssuerの無い応答を受ける` |

**手順**

1. 対照：Response だけを、テストの署名で署名し直す
1. Assertion だけを署名する（Response の署名を外す）
1. Assertion だけを署名し、Response の Issuer を外す
1. Response の Issuer を外し、Response を署名し直す
1. Assertion だけを署名した後に、Assertion の NameID を書き換える
1. Assertion だけを署名し、Response の InResponseTo（署名の外）を別の値にする
1. Assertion だけを署名し、その前に署名の無い別の Assertion を挿す（XML Signature Wrapping）
1. 署名をすべて外す

**検証（合否を判定する）**

- ACS が 500 にしない
- サインインする（テストの署名を検証できる）
- ACS が 500 にしない
- サインインする（OpenTouryo#769）
- ACS が 500 にしない
- サインインする（OpenTouryo#769・#777）
- ACS が 500 にしない
- サインインする（OpenTouryo#777）
- ACS が 500 にしない
- サインインしない（署名が合わない）
- ACS が 500 にしない
- サインインしない（Response と Assertion の食い違い）
- ACS が 500 にしない
- サインインしない（署名の無い Assertion を使わない）
- ACS が 500 にしない
- サインインしない

## RT-529.2 SAML2 の IdP の役（/saml2request の Redirect・POST）と SP の役（自己テストの ACS）は、DTD を含む要求・応答を、500 にせず断る。DTD を足す前の同じものは通る

| | |
|---|---|
| 観点 | **外から受けた XML の DTD を処理すると、実体の展開で資源を使い切らされる（XML 爆弾）、外部の実体を読まされる（XXE）。****SAML の要求・応答に DTD は要らない**ので、署名が正しくても断る。**以前は、Open棟梁 の部品が DTD を処理して読んでいた**（OpenTouryo#770。OpenTouryo#789 で断るようになった） |
| 根拠 | #529 |
| テスト | `RT529_2_SAML2のIdPとSPはDTDを含む要求と応答を断る` |

**手順**

1. 対照：IdP の役に、SP の鍵で署名した Redirect の要求を送る
1. 同じ形の要求に DTD を足し、SP の鍵で署名して送る
1. 対照：自己テストの「POST & POST」が作った、XML の中に署名した POST の要求を送る
1. 自己テストが作った POST の要求に DTD を足して送る（XML の中の署名は合ったまま）
1. 対照：自己テストの ACS に、IdP の POST の応答をそのまま渡す
1. 自己テストの ACS に、IdP の POST の応答に DTD を足して渡す（XML の中の署名は合ったまま）

**検証（合否を判定する）**

- Success の応答を返す
- 500 にしない
- Success の応答を返さない
- Success の応答を返す
- 500 にしない
- Success の応答を返さない
- 受ける（NORMAL_END）
- 受けない（ABNORMAL_END）
- 理由は「応答を読めなかった」（Unreadable。署名の不正ではない）

**観測（判定しない）**

- 断り方
- 断り方

## RT-529.3 ID 連携の ACS は、DTD を含む上流の応答で、500 にせずサインインしない。DTD を足す前の同じ応答ではサインインする

| | |
|---|---|
| 観点 | **RT-529.2 と同じ理由で、SP の役は DTD を含む応答を、署名が正しくても断る。****以前は、Open棟梁 の部品が DTD を処理して読んでいた**（OpenTouryo#770。OpenTouryo#789 で断るようになった）。**理由（Unreadable）は操作ログにだけ出る**ので、画面に理由を出す自己テストの ACS（RT-529.2）で理由を測り、ここではサインインしないことを測る |
| 根拠 | #529 |
| テスト | `RT529_3_ID連携のACSはDTDを含む応答でサインインしない` |

**手順**

1. 対照：上流の POST の応答を、そのまま渡す
1. 上流の POST の応答に DTD を足して渡す（XML の中の署名は合ったまま）

**検証（合否を判定する）**

- ACS が 500 にしない
- サインインする
- ACS が 500 にしない
- サインインしない

## RT-533.1 ID 連携の ACS が、使った上流の応答を、開始の状態の Cookie ごと別のブラウザから送り直されても受けない（上流：Keycloak）

| | |
|---|---|
| 観点 | **SP は、bearer の Assertion の送り直しを防ぐ**（使った ID を、Assertion が有効な間は控える）。**以前は、開始の状態の Cookie をブラウザから消すだけで、写した Cookie と応答の組は、Cookie の期限（20 分）まで何度でも通った。****送った要求の ID（照合済みの InResponseTo）を使い切りにする**（IdP から始まる応答は受けないので、これで足りる） |
| 根拠 | SAML Profiles §4.1.4.5 / #533 |
| テスト | `RT533_1_ID連携のACSが使った応答の送り直しを受けない` |

**手順**

1. 1 つ目のブラウザで連携を始め、上流の応答と、下流が書いた開始の状態の Cookie の値を控えてから、その応答を ACS へ送る
1. 2 つ目のブラウザで連携を始め、開始の状態の Cookie を (1) で控えた値に置き換えて、同じ応答を ACS へ送り直す

**検証（合否を判定する）**

- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (1) 1 回目は、その応答でサインインする
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (2) 送り直しでは、サインインしない

## RT-535.1 SAML2 の IdP の役は、ForceAuthn="true" の Redirect の要求に、サインイン済みでも再認証を求め、再認証の後に応答する

| | |
|---|---|
| 観点 | **ForceAuthn="true" は、前のセキュリティ コンテキストに頼らず、利用者を直に認証せよという指定。****OIDC の prompt=login と同じく、この要求の印を残してサインアウトし、同じ要求へ戻す**（戻った要求は未サインインなので、サインインの画面へ送られる）。**印は要求ごと**（別の要求の ForceAuthn は、また再認証を求める）。**以前は読んでおらず、今のセッションのまま Assertion を返していた。** |
| 根拠 | SAML Core 3.4.1 / SAML Profiles §4.1.3.4 / #535 |
| テスト | `RT53501_ForceAuthnのRedirectの要求はサインイン済みでも再認証を求める` |

**手順**

1. 対照：ForceAuthn の無い要求は、Success
1. ForceAuthn="true" の要求は、応答を返さず、同じ口へ戻す（サインアウトされる）
1. 戻った先は、サインインの画面（サインアウトされている）
1. サインインし直すと、同じ要求に Success を返す（印が効いている。繰り返さない）
1. 応答を返した要求を、すぐもう一度送っても、また再認証を求める（応答を返すときに印を消している。印は一度きり）
1. 別の ForceAuthn の要求も、再認証を求める（印は要求ごと）

**検証（合否を判定する）**

- (1) StatusCode
- (2) SP へ応答を返さない
- (2) 同じ口（/saml2request）へ戻す
- (3) サインインの画面へ送る
- (4) StatusCode
- (4) Assertion を返す
- (5) SP へ応答を返さず、同じ口へ戻す
- (6) SP へ応答を返さず、同じ口へ戻す

## RT-535.2 SAML2 の IdP の役は、ForceAuthn="true" の POST の要求に、サインイン済みでも再認証を求め、再認証の後に続きの口で応答する

| | |
|---|---|
| 観点 | **POST の要求は、サインアウトの後に預け直し、続きの口（#448）へ送る。** 続きの口は未サインインなのでサインインの画面へ送り、**サインインの後に、預けた要求で応答する。** |
| 根拠 | SAML Core 3.4.1 / SAML Profiles §4.1.3.4 / #535 |
| テスト | `RT53502_ForceAuthnのPOSTの要求はサインイン済みでも再認証を求める` |

**手順**

1. ForceAuthn="true" の POST の要求は、応答を返さず、続きの口へ送る
1. 続きの口は、サインインの画面へ送る（サインアウトされている）
1. サインインし直すと、続きの口が、預けた要求に Success を返す

**検証（合否を判定する）**

- (1) SP へ応答を返さない
- (1) 続きの口（saml2_resume）へ送る
- (2) サインインの画面へ送る
- (3) StatusCode
- (3) Assertion を返す

## RT-535.3 SAML2 の IdP の役は、未サインインで来た ForceAuthn="true" の要求に、1 回のサインインで応答する

| | |
|---|---|
| 観点 | **未サインインのトップレベルの GET なら、これからサインインするので、ForceAuthn は満たされる。****サインインへ送る前に印を残す**（残さないと、サインインの後にもう一度サインアウトさせ、2 回サインインさせることになる）。 |
| 根拠 | SAML Core 3.4.1 / #535 |
| テスト | `RT53503_未サインインのForceAuthnの要求は1回のサインインで応答する` |

**手順**

1. ForceAuthn="true" の要求は、サインインの画面へ送る
1. サインインすると、同じ要求に Success を返す（もう一度サインアウトさせない）

**検証（合否を判定する）**

- (1) サインインの画面へ送る
- (2) StatusCode
- (2) Assertion を返す

## RT-535.4 SAML2 の IdP の役は、SP のサイトからの POST（認証 Cookie が付かない）の ForceAuthn="true" の要求でも、サインイン済みの利用者に再認証を求める

| | |
|---|---|
| 観点 | **SP のサイトからの POST には認証 Cookie（SameSite=Lax）が付かない**ので、IdP はサインイン済みかを決められず、要求を預けて続きの口（GET）へ送る（#456）。**ここで再認証の印を残すと、続きの口でサインイン済みの利用者が、再認証なしに通る。** **続きの口で、Cookie を見て再認証を求める。** |
| 根拠 | SAML Core 3.4.1 / #535 / #456 |
| テスト | `RT53504_認証Cookieの付かないPOSTのForceAuthnでもサインイン済みの利用者に再認証を求める` |

**手順**

1. 認証 Cookie の付かない POST の ForceAuthn の要求は、預けて続きの口へ送る
1. その応答が書いた Cookie（預けた要求など）をすべて持つ、サインイン済みのブラウザの続きの口は、応答を返さず、再認証を求める
1. サインインし直すと、続きの口が、預けた要求に Success を返す

**検証（合否を判定する）**

- (1) 続きの口（saml2_resume）へ送る
- (2) SP へ応答を返さない（再認証なしに通らない）
- (2) 続きの口へ戻す（預け直してサインアウト）
- (3) StatusCode
- (3) Assertion を返す

## RT-535.5 SAML2 の IdP の役は、ForceAuthn と IsPassive の両方が true の要求で、サインイン済みの利用者をサインアウトさせず、画面を出さず、エラーの応答で断る

| | |
|---|---|
| 観点 | **両方が true なら、IdP は（IsPassive を守れないかぎり）認証し直してはならない。** 画面を出して認証し直す ForceAuthn の再認証はできず、**前のセッションに頼って Success を返すこともできない**（ForceAuthn の MUST）ので、**エラーの応答（Responder）で断り、Assertion を入れない**（#536 で決めた）。**#535 では、再認証を見送って Success を返していた**（観測していた）。 |
| 根拠 | SAML Core 3.4.1 / #535 / #536 |
| テスト | `RT53505_ForceAuthnとIsPassiveの両方が付いた要求ではサインアウトさせない` |

**手順**

1. ForceAuthn="true" IsPassive="true" の要求は、SP へエラーの応答を返す（サインアウトして同じ口へ戻さない）
1. サインインしたまま（対照の要求が Success）

**検証（合否を判定する）**

- (1) SP へ応答を返す（画面を出さない）
- (1) StatusCode
- (1) 2 段目の StatusCode（OpenTouryo#794・#539）
- (1) Assertion を入れない
- (2) StatusCode

## RT-536.1 SAML2 の IdP の役は、未サインインで来た IsPassive="true" の Redirect の要求に、サインインの画面へ送らず、エラーの応答（Responder）を返す

| | |
|---|---|
| 観点 | **IsPassive="true" なら、IdP もブラウザも、画面を出して利用者とやり取りしてはならない。** 画面を出さずに認証できないなら、エラーの応答を返す。**状態コードは Responder、2 段目は NoPassive**（#536 では Open棟梁 の部品が書けず Responder だけだった。OpenTouryo#794 の後、#539 で足した）。**以前はサインインの画面へ送っていた。** IsPassive でない要求は、今までどおりサインインへ送る。 |
| 根拠 | SAML Core 3.4.1 / SAML Core 3.4.1.4 / SAML Core 3.2.2.2 / #536 |
| テスト | `RT53601_未サインインのIsPassiveのRedirectの要求にはエラーの応答を返す` |

**手順**

1. 対照：IsPassive でない要求は、サインインの画面へ送る
1. IsPassive="true" の要求は、サインインの画面へ送らず、SP へエラーの応答を返す

**検証（合否を判定する）**

- (1) サインインの画面へ送る
- (2) サインインの画面へ送らない
- (2) SP へ応答を返す
- (2) StatusCode
- (2) 2 段目の StatusCode（OpenTouryo#794・#539）
- (2) Assertion を入れない
- (2) InResponseTo（要求の ID）

## RT-536.2 SAML2 の IdP の役は、POST の IsPassive="true" の要求を、未サインインと決めずに続きの口へ送り、続きの口で未サインインなら、エラーの応答（Responder）を返す

| | |
|---|---|
| 観点 | **SP のサイトからの POST には認証 Cookie が付かない**ので、POST の口ではサインイン済みかが分からない（#456）。**断らずに預けて続きの口（GET）へ送る**（画面は出さない）。サインイン済みのブラウザなら、続きの口で Success を返す。**続きの口で未サインインなら、サインインの画面へ送らず、エラーの応答を返す。** 預けた要求は 1 回だけ使う（#448）。 |
| 根拠 | SAML Core 3.4.1 / SAML Core 3.4.1.4 / #536 / #456 |
| テスト | `RT53602_認証Cookieの付かないPOSTのIsPassiveの要求は続きの口で判断する` |

**手順**

1. POST の IsPassive の要求は、続きの口へ送る（ここでは断らない）
1. 続きの口は、未サインインなので、サインインの画面へ送らず、SP へエラーの応答を返す
1. 預けた要求は 1 回だけ使う（もう一度続きの口へ行っても、応答を返さない）
1. その POST の応答が書いた Cookie をすべて持つ、サインイン済みのブラウザの続きの口は、Success を返す（POST の口で未サインインと決めていない）

**検証（合否を判定する）**

- (1) 続きの口（saml2_resume）へ送る
- (2) サインインの画面へ送らない
- (2) StatusCode
- (2) 2 段目の StatusCode（OpenTouryo#794・#539）
- (2) Assertion を入れない
- (3) SP へ応答を返さない
- (4) StatusCode
- (4) Assertion を返す

## RT-536.3 SAML2 の IdP の役は、サインイン済みなら IsPassive="true" の要求に今までどおり Success を返し、未サインインで ForceAuthn も付いた要求には、再認証の印を残さずにエラーの応答を返す

| | |
|---|---|
| 観点 | **サインイン済みなら、画面を出さずに応答できる**（今のセッションで認証できる）。**未サインインで ForceAuthn も付いた要求は、サインインへ送らないので、ForceAuthn の印（#535）を残さない**（残すと、後のサインインで別の流れに効きうる）。 |
| 根拠 | SAML Core 3.4.1 / #536 / #535 |
| テスト | `RT53603_サインイン済みならIsPassiveの要求に応答する` |

**手順**

1. サインイン済みの IsPassive="true" の要求は、Success
1. 未サインインで、ForceAuthn と IsPassive の両方が付いた要求は、エラーの応答を返し、再認証の印を残さない

**検証（合否を判定する）**

- (1) StatusCode
- (1) Assertion を返す
- (2) StatusCode
- (2) 2 段目の StatusCode（OpenTouryo#794・#539）
- (2) 再認証の印（re_auth_at）を残さない

## RT-537.1 SAML2 の IdP の役は、要求の Subject が今の利用者と強く一致しなければ、エラーの応答で Assertion を入れない

| | |
|---|---|
| 観点 | **要求に Subject が在れば、応答の Assertion の Subject は、それと強く一致する**（NameID の値と Format が同じ。NameIDPolicy で別の形式を求めたなら、同じ利用者を指す）。**一致しなければ、エラーの応答で Assertion を入れない。****以前は Subject を読まず、別の利用者を名指しした要求にも、今の利用者の Assertion を返していた。** |
| 根拠 | SAML Core 3.4.1.4 / SAML Core 3.3.4 / SAML Profiles §4.1.4.1 / #537 |
| テスト | `RT53701_要求のSubjectが今の利用者と一致しなければAssertionを返さない` |

**手順**

1. 対照：Subject の無い要求は、Success（emailAddress・persistent・unspecified の NameID を控える）
1. 今の利用者を、同じ形式で名指しした要求は、Success で、同じ NameID を返す
1. 別の利用者を名指しした要求は、Requester で、Assertion を入れない
1. NameIDPolicy で別の形式を求めたなら、同じ利用者を指せば Success（求めた形式で返す）、違えば Requester
1. NameIDPolicy が無ければ、名指しの形式で返す（形式を変えてよいのは NameIDPolicy で求めたときだけ）
1. 値は今の利用者でも、形式の違う名指しは Requester（メアドを unspecified として名指しする）
1. 照らせない名指し（修飾子付きの NameID・EncryptedID・transient・holder-of-key の SubjectConfirmation）は Requester
1. 中身の無い bearer の SubjectConfirmation を添えた、今の利用者の名指しは Success
1. 識別子の無い Subject（中身の無い bearer の SubjectConfirmation だけ）は、照らす利用者が無いので Success
1. 今の利用者の名指しでも、形の崩れた Subject（Subject が 2 つ・NameID が 2 つ・子の要素を持つ NameID・前後に空白を足した NameID・中身を持つ bearer の SubjectConfirmation）は Requester

**検証（合否を判定する）**

- (1) emailAddress の StatusCode
- (1) persistent の StatusCode
- (1) unspecified の StatusCode
- (1) 3 つの形式の NameID が互いに違う（形式の取り違えを見分けられる）
- (2) emailAddress StatusCode
- (2) emailAddress NameID の形式
- (2) emailAddress NameID
- (2) persistent StatusCode
- (2) persistent NameID の形式
- (2) persistent NameID
- (2) unspecified（Format の無い NameID） StatusCode
- (2) unspecified（Format の無い NameID） NameID の形式
- (2) unspecified（Format の無い NameID） NameID
- (3) 別の利用者（emailAddress） HTTP のエラーの状態コードで示さない
- (3) 別の利用者（emailAddress） StatusCode
- (3) 別の利用者（emailAddress） 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (3) 別の利用者（emailAddress） Assertion を入れない
- (3) 別の値（persistent） HTTP のエラーの状態コードで示さない
- (3) 別の値（persistent） StatusCode
- (3) 別の値（persistent） 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (3) 別の値（persistent） Assertion を入れない
- (4) emailAddress で名指し・persistent を求める StatusCode
- (4) emailAddress で名指し・persistent を求める NameID の形式
- (4) emailAddress で名指し・persistent を求める NameID
- (4) 別の利用者を emailAddress で名指し・persistent を求める HTTP のエラーの状態コードで示さない
- (4) 別の利用者を emailAddress で名指し・persistent を求める StatusCode
- (4) 別の利用者を emailAddress で名指し・persistent を求める 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (4) 別の利用者を emailAddress で名指し・persistent を求める Assertion を入れない
- (5) emailAddress で名指し・NameIDPolicy なし StatusCode
- (5) emailAddress で名指し・NameIDPolicy なし NameID の形式
- (5) emailAddress で名指し・NameIDPolicy なし NameID
- (6) メアドを unspecified で名指し HTTP のエラーの状態コードで示さない
- (6) メアドを unspecified で名指し StatusCode
- (6) メアドを unspecified で名指し 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (6) メアドを unspecified で名指し Assertion を入れない
- (7) SPNameQualifier 付きの NameID HTTP のエラーの状態コードで示さない
- (7) SPNameQualifier 付きの NameID StatusCode
- (7) SPNameQualifier 付きの NameID 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (7) SPNameQualifier 付きの NameID Assertion を入れない
- (7) EncryptedID HTTP のエラーの状態コードで示さない
- (7) EncryptedID StatusCode
- (7) EncryptedID 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (7) EncryptedID Assertion を入れない
- (7) transient の NameID HTTP のエラーの状態コードで示さない
- (7) transient の NameID StatusCode
- (7) transient の NameID 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (7) transient の NameID Assertion を入れない
- (7) holder-of-key の SubjectConfirmation HTTP のエラーの状態コードで示さない
- (7) holder-of-key の SubjectConfirmation StatusCode
- (7) holder-of-key の SubjectConfirmation 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (7) holder-of-key の SubjectConfirmation Assertion を入れない
- (8) bearer を添えた名指し StatusCode
- (8) bearer を添えた名指し NameID の形式
- (8) bearer を添えた名指し NameID
- (9) 識別子の無い Subject StatusCode
- (9) 識別子の無い Subject NameID の形式
- (9) 識別子の無い Subject NameID
- (10) Subject が 2 つ HTTP のエラーの状態コードで示さない
- (10) Subject が 2 つ StatusCode
- (10) Subject が 2 つ 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (10) Subject が 2 つ Assertion を入れない
- (10) NameID が 2 つ HTTP のエラーの状態コードで示さない
- (10) NameID が 2 つ StatusCode
- (10) NameID が 2 つ 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (10) NameID が 2 つ Assertion を入れない
- (10) 子の要素を持つ NameID HTTP のエラーの状態コードで示さない
- (10) 子の要素を持つ NameID StatusCode
- (10) 子の要素を持つ NameID 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (10) 子の要素を持つ NameID Assertion を入れない
- (10) 前後に空白を足した NameID HTTP のエラーの状態コードで示さない
- (10) 前後に空白を足した NameID StatusCode
- (10) 前後に空白を足した NameID 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (10) 前後に空白を足した NameID Assertion を入れない
- (10) 中身を持つ bearer の SubjectConfirmation HTTP のエラーの状態コードで示さない
- (10) 中身を持つ bearer の SubjectConfirmation StatusCode
- (10) 中身を持つ bearer の SubjectConfirmation 2 段目の StatusCode（SAML Core 3.4.1.4。OpenTouryo#794・#539）
- (10) 中身を持つ bearer の SubjectConfirmation Assertion を入れない

## RT-538.1 SAML2 の IdP の役は、受けられない NameIDPolicy の形式（知らない形式・encrypted・transient）に、Requester のエラーの応答を返し、Assertion を入れない

| | |
|---|---|
| 観点 | **NameIDPolicy の中身を理解できない・受けられないなら、エラーの Status の応答を返さなければならない。** encrypted は EncryptedID を入れなければならないが、作れない。transient は使い捨ての識別子を作れない。**以前は unspecified に倒して Success を返していた**（encrypted は平文で、transient は変わらない識別子で）。**状態コードは Requester、2 段目は InvalidNameIDPolicy**（#538 では Open棟梁 の部品が書けず Requester だけだった。OpenTouryo#794 の後、#539 で足した）。受ける 3 つの形式は、その形式で Success。 |
| 根拠 | SAML Core 3.4.1.1 / SAML Core 3.2.2.2 / #538 |
| テスト | `RT53801_受けられないNameIDPolicyの形式にはエラーの応答を返す` |

**手順**

1. 対照：受ける形式（unspecified・emailAddress・persistent）は、その形式で Success
1. 受けられない形式は、Requester のエラーの応答で、Assertion を入れない

**検証（合否を判定する）**

- (1) StatusCode（urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified）
- (1) NameID の形式（urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified）
- (1) StatusCode（urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress）
- (1) NameID の形式（urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress）
- (1) StatusCode（urn:oasis:names:tc:SAML:2.0:nameid-format:persistent）
- (1) NameID の形式（urn:oasis:names:tc:SAML:2.0:nameid-format:persistent）
- (2) StatusCode（urn:example:e2e538:unknown）
- (2) 2 段目の StatusCode（urn:example:e2e538:unknown。OpenTouryo#794・#539）
- (2) Assertion を入れない（urn:example:e2e538:unknown）
- (2) InResponseTo（urn:example:e2e538:unknown）
- (2) StatusCode（urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted）
- (2) 2 段目の StatusCode（urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted。OpenTouryo#794・#539）
- (2) Assertion を入れない（urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted）
- (2) InResponseTo（urn:oasis:names:tc:SAML:2.0:nameid-format:encrypted）
- (2) StatusCode（urn:oasis:names:tc:SAML:2.0:nameid-format:transient）
- (2) 2 段目の StatusCode（urn:oasis:names:tc:SAML:2.0:nameid-format:transient。OpenTouryo#794・#539）
- (2) Assertion を入れない（urn:oasis:names:tc:SAML:2.0:nameid-format:transient）
- (2) InResponseTo（urn:oasis:names:tc:SAML:2.0:nameid-format:transient）

## RT-539.1 自己テストの ACS が、署名した応答の Destination が自分の ACS URL と違う・無い応答を断り、理由に Destination を出す

| | |
|---|---|
| 観点 | **署名したメッセージの受け手は、Destination が受けた場所と一致することを確かめる**（SAML Bindings §3.4.5.2・§3.5.5.2 の MUST）。**OpenTouryo#792 から、Open棟梁 の SP 側の検証が照合する**（理由 `DestinationMismatch`。無い・空も断る）。**理由の表示に場合が無いと、「署名が不正」と出る**。**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Response の Destination だけを替えて渡す |
| 根拠 | SAML Bindings §3.4.5.2 / OpenTouryo#792 / #539 |
| テスト | `RT539_1_自己テストのACSがDestinationの違う応答を断り理由を出す` |

**手順**

1. Destination を別の SP の ACS にする。IdP の鍵で署名し直して渡す
1. Destination を外す。IdP の鍵で署名し直して渡す

**検証（合否を判定する）**

- (1) 受けない（ABNORMAL_END）
- (1) **理由に、Destination の違いと、受けた値を出す**（「署名が不正」ではない）
- (2) 受けない（ABNORMAL_END）
- (2) **理由に、Destination の違いと、受けた値を出す**（「署名が不正」ではない）

## RT-539.2 IdP の役は、画面を出さずに認証できない要求のエラーの応答に 2 段目の状態コード（NoPassive）を書き、SP の役の自己テストの ACS は、理由に 2 段目も出す

| | |
|---|---|
| 観点 | **2 段目の状態コードは、エラーの理由を細かく伝える**（任意）。**OpenTouryo#794 から、Open棟梁 の部品が書き、SP の側の検証が読む。****#536 では部品が書けず、Responder だけを返していた。** サインイン済みの利用者に ForceAuthn と IsPassive の両方が付いた要求を送る（直に認証し直すには画面が要るので、断る。#536）。TestClient は ACS に自己テストの ACS を登録しているので、応答をそこへ渡して、画面の理由を読む |
| 根拠 | SAML Core 3.2.2.2 / SAML Core 3.4.1 / OpenTouryo#794 / #539 |
| テスト | `RT539_2_エラーの応答の2段目の状態コードをSPの画面が出す` |

**手順**

1. ForceAuthn と IsPassive の両方が true の要求を、署名して送る
1. 応答を自己テストの ACS へ渡し、画面の理由を読む
1. 同じ要求で、ACS URL を登録と違う値にする（ACS URL の不一致で断る。2 段目の NoPassive は、この理由に合わない）
1. IsPassive だけの要求（サインイン済みなので、画面を出さずに応えられる）

**検証（合否を判定する）**

- (1) StatusCode
- (1) 2 段目の StatusCode
- (1) Assertion を入れない
- (2) 判定は ABNORMAL_END
- (2) **理由に、最上位と 2 段目の状態コードを出す**（「Responder / NoPassive」）
- (3) StatusCode
- (3) 2 段目の StatusCode（書かない）
- (4) StatusCode
- (4) 2 段目の StatusCode（Success には書かない）

## RT-541.1 **PAR・`/ros` の `request_uri`、`refresh_token`、`device_code` が、160 ビットを表す小文字の base32（32 文字）である**

| | |
|---|---|
| 観点 | **推測できる確率を 2^-128 以下（MUST）、できれば 2^-160 以下（SHOULD）にする**（RFC 6749 §10.10。`request_uri` は RFC 9126 §2.2）。**以前は `Guid.NewGuid()` 1 つ分（32 桁の 16 進。乱数は 122 ビット）で、MUST に届かなかった。**乱数の質は外から測れないので、値の形で作り方を確かめる。 |
| 根拠 | RFC 6749 §10.10 / RFC 9126 §2.2 / #541 |
| テスト | `RT5411_参照の値は160ビットのbase32` |

**手順**

1. PAR に預ける（client_secret で認証）
1. /ros に預ける（署名した Request Object）
1. 機器 : POST /device_authz
1. 利用者が許可し、機器が grant_type=device_code でトークンを取る（refresh_token）
1. その refresh_token で更新する（出し直した refresh_token）

**検証（合否を判定する）**

- PAR の request_uri の最後の `:` の後ろ : 小文字の base32 の 32 文字（160 ビット）
- /ros の request_uri の最後の `:` の後ろ : 小文字の base32 の 32 文字（160 ビット）
- device_code : 小文字の base32 の 32 文字（160 ビット）
- refresh_token : 小文字の base32 の 32 文字（160 ビット）
- 更新の refresh_token : 小文字の base32 の 32 文字（160 ビット）

**観測（判定しない）**

- PAR : request_uri の接頭辞
  - RFC 9126 §2.2 は接頭辞を決めていない（`urn:ietf:params:oauth:request_uri:` は例）。
- /ros : request_uri の接頭辞
  - RFC 9126 §2.2 は接頭辞を決めていない（`urn:ietf:params:oauth:request_uri:` は例）。

## RT-542.1 **DPoP で縛ったアクセス トークンを /introspect で照会すると、`token_type` が `DPoP` になる。縛っていないものは `bearer` のまま**

| | |
|---|---|
| 観点 | **照会の応答に `token_type` を載せるなら、DPoP に縛ったトークンでは `DPoP` にする**（RFC 9449 §6.2 の MUST）。**以前は縛りの有無を見ずに `bearer` を返していた**ので、**`token_type` で縛りを判断するリソース サーバは、DPoP の確かめを飛ばしえた**。 |
| 根拠 | RFC 9449 §6.2 / RFC 7662 §2.2 / #542 |
| テスト | `RT5421_DPoPで縛ったトークンの照会のtoken_typeはDPoP` |

**手順**

1. 証明を添えて、認可コードを交換する（DPoP で縛る）
1. 発行先の資格情報で照会する
1. 証明を添えずに、別の認可コードを交換する（縛らない）
1. 発行先の資格情報で照会する

**検証（合否を判定する）**

- 縛ったトークン : active が true
- 縛ったトークン : token_type が DPoP
- 縛っていないトークン : active が true
- 縛っていないトークン : token_type が bearer

## RT-543.1 /ciba_authz : fapi_ciba の登録の要求は、binding_message が無い・空・空白だけなら invalid_request（400）で断る。binding_message の在る要求は、その理由では断らない

| | |
|---|---|
| 観点 | **FAPI-CIBA は、一意の認可の文脈を確かめるか、binding_message を求めることを、認可サーバに求める**（MPAS は文脈を確かめる手段を持たないので、binding_message を求める）。**以前は CIBA Core §7.1 の OPTIONAL のまま、無い要求も受けていた。** 確かめは利用者を引く前なので、利用者の居ない login_hint で測る。 |
| 根拠 | FAPI-CIBA ID1 §5.2.2 / CIBA Core §13 / #543 |
| テスト | `RT54301_fapi_cibaの要求はbinding_messageが無ければ断る` |

**手順**

1. binding_message が無い・空・空白だけの要求
1. 対照：binding_message の在る要求

**検証（合否を判定する）**

- 無い : HTTP 400
- 無い : **invalid_request で、理由は binding_message が要ること**
- 空 : HTTP 400
- 空 : **invalid_request で、理由は binding_message が要ること**
- 空白だけ : HTTP 400
- 空白だけ : **invalid_request で、理由は binding_message が要ること**
- binding_message が要ることでは断らない（利用者が居ないので、ほかの理由で断る）

## RT-544.1 利用者名をほかの利用者の Users.Id にした利用者のクライアントで、client_credentials のトークンを取って /userinfo を呼んでも、その利用者の値は返らない

| | |
|---|---|
| 観点 | **client_credentials のトークンの sub は、クライアントの識別の名前（所有者の利用者名）**で、ほかの利用者の `Users.Id` と同じ文字列にできる。**以前は、資源の側が sub をまず利用者として引き、その利用者の値（メアドなど）を返した。****利用者の関わらないトークンを、資源の側で利用者のトークンと見分ける。** |
| 根拠 | RFC 9700 §4.15.1 / #544 |
| テスト | `RT54401_クライアントのトークンでほかの利用者の値を受け取れない` |

**手順**

1. 利用者名を A の Users.Id にした利用者 B で、管理画面からクライアントを登録する
1. そのクライアントで、client_credentials のトークンを取る（scope=openid profile email）
1. そのトークンで /userinfo を呼ぶ

**検証（合否を判定する）**

- A のメアドが返らない（以前は返った）
- A の利用者名（profile の name）が返らない

**観測（判定しない）**

- /userinfo の応答の状態

## RT-544.2 利用者名をほかの利用者の Users.Id にした利用者のクライアントで、client_credentials のトークンを取って動的登録しても、その利用者の登録として増えない

| | |
|---|---|
| 観点 | **動的登録の管理の口は、トークンの sub から所有者を引いた**ので、クライアントの識別の名前（所有者の利用者名）をほかの利用者の `Users.Id` にすると、**その利用者の登録として増えた。****利用者の関わらないトークンでは、クライアントの所有者（OwnerUserId）から引く。** |
| 根拠 | RFC 9700 §4.15.1 / #544 |
| テスト | `RT54402_クライアントのトークンの動的登録はほかの利用者の登録にならない` |

**手順**

1. 利用者 B（利用者名は A の Users.Id）で、専用 scope を持つクライアントを登録する
1. そのクライアントで、client_credentials のトークンを取り、動的登録する
1. 登録の一覧を、B と A のそれぞれで見る

**検証（合否を判定する）**

- A の登録として増えない（以前は A の登録になった）
- クライアントの所有者（B）の登録になる

## RT-544.3 利用者名をほかの利用者の Users.Id にした利用者のクライアントで、JWT Bearer のトークンを取って /userinfo を呼んでも、その利用者の値は返らない

| | |
|---|---|
| 観点 | **JWT Bearer のトークンも、client_credentials と同じく利用者の関わらないトークン**で、sub はクライアントの識別の名前（所有者の利用者名）になる。**トークンに印（urn:mpas:client_token）が付き、資源の側はほかの利用者の値を返さない。** |
| 根拠 | RFC 9700 §4.15.1 / RFC 7523 §2.1 / #544 / #586 |
| テスト | `RT54403_JWTBearerのトークンでほかの利用者の値を受け取れない` |

**手順**

1. 利用者名を A の Users.Id にした利用者 B で、管理画面から、公開鍵（RSA）を登録したクライアントを登録する
1. そのクライアントの鍵で署名した assertion（iss・sub は client_id、scope=openid profile email）で、トークンを取る
1. そのトークンで /userinfo を呼ぶ

**検証（合否を判定する）**

- トークンに、利用者の関わらないトークンの印（urn:mpas:client_token: true）が在る
- A のメアドが返らない
- A の利用者名（profile の name）が返らない

**観測（判定しない）**

- トークンの sub
- /userinfo の応答の状態

## RT-545.1 ループバックの IP（`127.0.0.1`・`[::1]`）の http の `redirect_uri` は、**登録とポートだけが違っても（ポートが無くても）受け**、要求のポートへ認可コードを返す。引き換えは、要求で使った値（要求のポート）で照合する。**`localhost` のポート違いと、パス違いは受けない**

| | |
|---|---|
| 観点 | **認可サーバは、ループバックの IP の redirect URI について、要求のときに任意のポートを受けなければならない**（RFC 8252 §7.3 の MUST。RFC 9700 §2.1 が完全一致の例外として引く）。**`localhost` は §8.3 が NOT RECOMMENDED**なので、例外に入れない（#545 で決めた）。**以前は、ポートまで完全一致させ、ポートだけが違う要求をエラー画面で断っていた**（#545）。 |
| 根拠 | RFC 8252 §7.3 / RFC 9700 §2.1 / #545 |
| テスト | `RT54501_ループバックのIPのredirect_uriはポートを問わずに受ける` |

**手順**

1. 127.0.0.1 のポート違い（http://127.0.0.1:50001/cb）
1. 引き換え：要求で使った値（ポート 50001）では引き換えられ、登録の値（ポート 12347）では引き換えられない
1. 127.0.0.1 のポート無し（http://127.0.0.1/cb）
1. [::1] のポート違い（http://[::1]:50002/cb）
1. localhost のポート違い（localhost は例外にしない）（http://localhost:50003/cb）
1. 127.0.0.1 のパス違い（http://127.0.0.1:12347/other）

**検証（合否を判定する）**

- 127.0.0.1 のポート違い：**要求の redirect_uri へ認可コードを返す**
- 登録の値（ポート 12347）では引き換えられない
- 要求で使った値（ポート 50001）では引き換えられる
- 127.0.0.1 のポート無し：**要求の redirect_uri へ認可コードを返す**
- [::1] のポート違い：**要求の redirect_uri へ認可コードを返す**
- localhost のポート違い（localhost は例外にしない）：**その redirect_uri へ応答しない**
- localhost のポート違い（localhost は例外にしない）：エラー画面になる
- 127.0.0.1 のパス違い：**その redirect_uri へ応答しない**
- 127.0.0.1 のパス違い：エラー画面になる

## RT-546.1 fapi1・fapi2 でない登録（normal）でも、認可コード（`code`）・Hybrid（`code id_token`）の要求は、**ループバックでない http** の `redirect_uri` に応答しない（エラー画面）。**ループバックの http の認可コード**は断らない

| | |
|---|---|
| 観点 | **認可応答を暗号化しない接続で送らない。ループバックを使うネイティブ クライアント（RFC 8252 §7.3）のほかは、http の redirect URI を許さない**（RFC 9700 §2.6 の MUST NOT）。**以前は、fapi1・fapi2 と Implicit だけを断り（#478）、normal の認可コード・Hybrid は、ループバックでない http に認可コードを返していた**（#546）。 |
| 根拠 | RFC 9700 §2.6 / #546 |
| テスト | `RT54601_認可コードとHybridもループバックでないhttpのredirect_uriを断る` |

**手順**

1. 知らない値を含む response_type（code unknown_type）＋ ループバックでない http：エラーの返し先を決め直す経路
1. 認可コード ＋ ループバックでない http（response_type=code。http://rp478.e2e.example/cb）
1. Hybrid ＋ ループバックでない http（response_type=code id_token。http://rp478.e2e.example/cb）
1. 認可コード ＋ ループバックの http（http://127.0.0.1:12347/cb）

**検証（合否を判定する）**

- **その redirect_uri へエラーを返さない**（Location が無い・別の宛先）
- エラー画面になる
- **その redirect_uri へ応答しない**（Location が無い・別の宛先）
- エラー画面になる
- **断った理由が、redirect_uri のスキーム**
- **その redirect_uri へ応答しない**（Location が無い・別の宛先）
- エラー画面になる
- **断った理由が、redirect_uri のスキーム**
- 認可コード ＋ ループバックの http：**登録した redirect_uri へ認可コードを返す**（断らない）

## RT-547.1 サインインしていない利用者の誤った認可要求（`max_age=abc`）は、`redirect_uri` へエラーを返さず、サインインの画面へ送る。サインインの後に、`redirect_uri` へ `invalid_request` を返す。**`prompt=none` の誤った要求は、すぐに `redirect_uri` へエラーを返す**

| | |
|---|---|
| 観点 | **認可サーバは、利用者を認証してから `redirect_uri` へリダイレクトする（`prompt=none` を除く）**（RFC 9700 §4.11.2 の MUST）。**誤った要求は `redirect_uri` へ返す**（RFC 6749 §4.1.2.1）ので、その前に認証する。**以前は、サインインしているかを見ずに、`redirect_uri` へエラーを返していた**（#547）。 |
| 根拠 | RFC 9700 §4.11.2 / RFC 6749 §4.1.2.1 / #547 |
| テスト | `RT54701_未サインインの誤った要求はサインインの後にエラーを返す` |

**手順**

1. サインインしないまま、max_age=abc の認可要求を送る
1. サインインの画面からサインインし（ReturnUrl で認可要求へ戻る）、戻った認可要求の応答を見る
1. サインインしていない別のクライアントで、prompt=none の誤った要求を送る（すぐに redirect_uri へエラーを返す）

**検証（合否を判定する）**

- **redirect_uri へエラーを返さない**
- サインインの画面へ送る
- サインインの後、同じ認可要求へ戻る
- サインインの後は、**redirect_uri へエラーを返す**
- エラーは invalid_request
- state が返る
- 認可コードは発行されない
- prompt=none は、**すぐに redirect_uri へエラーを返す**（サインインの画面へ送らない）

## RT-548.1 サインインの画面と WebAuthn の登録の画面は、第三者のオリジンのスクリプト・スタイルを読まない

| | |
|---|---|
| 観点 | **以前は、第三者の CDN から SweetAlert（版を固定しない）・popper.js・その CSS を、SRI なしで読んでいた**（#548）。**認可の要求を持つ画面（サインインの画面）は、第三者の資源を含まないべき**（RFC 9700 §4.2.4）。**パスワードを入れる画面で、第三者のスクリプトがサイトのオリジンで動かないようにする。** |
| 根拠 | RFC 9700 §4.2.4 / #548 |
| テスト | `RT54801_サインインの画面は第三者のオリジンの資源を読まない` |

**手順**

1. サインインの画面（未サインイン）の `script`・`link` を見る
1. WebAuthn の登録の画面（サインイン済み）の `script`・`link` を見る

**検証（合否を判定する）**

- サインインの画面は、第三者のオリジンの資源を読まない
- WebAuthn の登録の画面は、第三者のオリジンの資源を読まない

## RT-548.2 WebAuthn の登録とサインインで、キーに触れるまでの待ちと登録の成功を、画面の中に出す（第三者のスクリプトなしで）

| | |
|---|---|
| 観点 | **以前は、第三者の CDN から読んだ SweetAlert のダイアログで出していた**（#548）。**依存を外して画面の中の表示にしたので、置き換えた表示で登録とサインインが通ることを、ブラウザで確かめる。****HttpClient の E2E は `ffWebauthn.js` を通らない。** |
| 根拠 | RFC 9700 §4.2.4 / #548 |
| テスト | `RT54802_WebAuthnの進み具合を画面の中に出す` |

**手順**

1. 仮想の認証器を付ける（使えないブラウザでは Skip）
1. サインインして、WebAuthn の登録の画面で、パスワードを入れて登録する
1. サインアウトした状態（Cookie を消す）で、サインインの画面から WebAuthn でサインインする
1. 第三者のオリジンへの要求と、画面のスクリプトの例外が無いことを確かめる

**検証（合否を判定する）**

- 登録の画面から移る（登録が済む）
- キーに触れるまでの待ちを、画面の中に出す
- 登録の成功を、画面の中に出す
- WebAuthn でサインインできる
- キーに触れるまでの待ちを、画面の中に出す（サインイン）
- 第三者のオリジンへ要求しない
- 画面のスクリプトで例外が起きない

**観測（判定しない）**

- 使っているブラウザ

## RT-549.1 ID 連携の戻り : `iss` を返すと広告している上流の、`iss` の無い認可応答を断る

| | |
|---|---|
| 観点 | **以前は `iss` が無ければ照合を飛ばし、サインインしていた**（#549）。**RFC 9207 §2.4 は、`iss` を返すと（設定か、上流のメタデータで）分かっている上流の、`iss` の無い応答を断ることを求める。** |
| 根拠 | RFC 9207 §2.4 / #549 |
| テスト | `RT54901_iss無しの認可応答を断る` |

**手順**

1. 上流でサインインしておき、下流で「ID連携でサインイン」を押す
1. 上流の認可応答（form_post）から `iss` の欄を消して、下流の Redirect エンドポイントへ送る
1. 下流にサインインしていないことを確かめる

**検証（合否を判定する）**

- 上流の認可応答には `iss` が在る（消す前）
- 戻りの口は 500 にしない
- `iss` の無い応答では、下流にサインインしない

## RT-550.1 **クライアント認証に使った client_assertion を、JWT Bearer のグラントの assertion として送ると `invalid_grant` で断る。逆の順でも、同じ assertion の 2 回目も断る**

| | |
|---|---|
| 観点 | **以前はグラントの口が使い切りの記録を見ず、`exp` まで何度でもトークンを出した。** 2 つの JWT は同じ鍵・同じ iss・sub で見分けられないので、`iss` と `jti` の組の記録を共有する。 |
| 根拠 | RFC 8725 §2.8 / OIDC Core 1.0 §9 / #550 |
| テスト | `RT55001_使ったclient_assertionをグラントで断る` |

**手順**

1. client_assertion で /revoke を呼び、同じ JWT をグラントに送る
1. 逆の順：新しい JWT をグラントに送り、同じ JWT をもう一度グラントに送り、client_assertion にも使う
1. jti の無い assertion は、従来どおり 2 回とも受ける（RFC 7523 §3 は jti を MAY とする。人の判断）

**検証（合否を判定する）**

- 認証が通る（HTTP 200）
- グラントは invalid_grant
- 1 回目はトークンが出る
- 2 回目は invalid_grant
- client_assertion は HTTP 401 ＋ invalid_client

**観測（判定しない）**

- jti の無い assertion を 2 回送った結果
  - jti が無ければ記録せずに受ける（人の判断。function.md）。

## RT-550.2 **JWT Bearer のグラントの assertion の `jti` が、在るのに文字列でない・空なら `invalid_grant` で断る**

| | |
|---|---|
| 観点 | **記録できない形の `jti` を通すと、使い切りを回り込める**（`jti` の無い assertion とは扱いを分ける）。 |
| 根拠 | RFC 7519 §4.1.7 / RFC 8725 §2.8 / #550 |
| テスト | `RT55002_jtiが文字列でないassertionを断る` |

**手順**

1. jti が整数の assertion を送る（署名・iss・sub・aud は正しい）
1. jti が空文字列の assertion を送る（署名・iss・sub・aud は正しい）

**検証（合否を判定する）**

- jti が整数なら invalid_grant
- jti が空文字列なら invalid_grant

## RT-551.1 **client_assertion の iss がオブジェクト・配列なら、/token・/par・/revoke・/introspect は 500 にせず、401 `invalid_client` で断る**

| | |
|---|---|
| 観点 | **以前は iss を型を見ずに文字列へ変え、オブジェクト・配列で例外になり、500 だった**（数値は文字列に変わり、401 だった）。**署名を合わせ、iss を読む処理まで届かせる。** |
| 根拠 | #551 / RFC 6749 §5.2 / RFC 7523 §3 |
| テスト | `RT55101_client_assertionのissが文字列でなければinvalid_clientで断る` |

**手順**

1. iss がオブジェクトの client_assertion で /token を呼ぶ
1. iss がオブジェクトの client_assertion で /par を呼ぶ
1. iss がオブジェクトの client_assertion で /revoke を呼ぶ
1. iss がオブジェクトの client_assertion で /introspect を呼ぶ
1. iss が配列の client_assertion で /token を呼ぶ
1. iss が配列の client_assertion で /par を呼ぶ
1. iss が配列の client_assertion で /revoke を呼ぶ
1. iss が配列の client_assertion で /introspect を呼ぶ

**検証（合否を判定する）**

- /token（iss がオブジェクト）は HTTP 401 ＋ invalid_client
- /par（iss がオブジェクト）は HTTP 401 ＋ invalid_client
- /revoke（iss がオブジェクト）は HTTP 401 ＋ invalid_client
- /introspect（iss がオブジェクト）は HTTP 401 ＋ invalid_client
- /token（iss が配列）は HTTP 401 ＋ invalid_client
- /par（iss が配列）は HTTP 401 ＋ invalid_client
- /revoke（iss が配列）は HTTP 401 ＋ invalid_client
- /introspect（iss が配列）は HTTP 401 ＋ invalid_client

## RT-552.1 **1 つの RSA の鍵で受ける client_assertion の alg は 1 つだけ**：JWK の alg が在ればそれ、無ければ登録の token_endpoint_auth_signing_alg、それも無ければ RS256（normal の登録）。**ほかの alg（RS256 と PS256 の取り違え）は invalid_client**

| | |
|---|---|
| 観点 | **RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つのアルゴリズムで使い、暗号の操作のときにそれを確かめることを求める**（MUST）。**以前は鍵の種類（kty）しか見ず、同じ RSA の鍵で RS256 と PS256 の両方を受けていた。****JWK の alg（RFC 7517 §4.4）→ 登録の alg → 既定、の順で 1 つに決める**（#552 の決め）。**鍵はテストの中で作る。** |
| 根拠 | RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Registration 1.0 §2 / #552 |
| テスト | `RT55201_1つのRSAの鍵は1つのalgでだけclient_assertionを受ける` |

**手順**

1. JWK に alg の無い鍵・alg の登録なし：RS256 だけを受け、PS256 は断る
1. JWK の alg が PS256 の鍵・alg の登録なし：PS256 だけを受け、RS256 は断る
1. JWK に alg の無い鍵・token_endpoint_auth_signing_alg が PS256：PS256 だけを受け、RS256 は断る

**検証（合否を判定する）**

- 登録：HTTP の状態は 201
- **RS256：HTTP の状態は 200**
- **PS256：HTTP の状態は 401**
- **PS256：error は invalid_client**
- 登録：HTTP の状態は 201
- **PS256：HTTP の状態は 200**
- **RS256：HTTP の状態は 401**
- **RS256：error は invalid_client**
- 登録：HTTP の状態は 201
- **PS256：HTTP の状態は 200**
- **RS256：HTTP の状態は 401**
- **RS256：error は invalid_client**

**補足**

- **(3) の RS256 は、登録の alg の確かめ（#262）でも断る。** (1)・(2) が、この Issue で断るようにした分である。

## RT-552.2 **JWT Bearer のグラントの assertion も、JWK に alg の無い RSA の鍵を 1 つの alg でだけ受ける**：登録の token_endpoint_auth_signing_alg が RSA の alg ならそれ、無ければ RS256。**ほかの alg は invalid_client で、トークンを出さない**

| | |
|---|---|
| 観点 | **RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つのアルゴリズムで使うことを求める**（MUST）。**このグラントには alg の登録項目が無いので、同じ鍵を client_assertion と同じ alg で使う**（#552 の決め。別モデルのレビューで、登録を見ずに RS256 にしていたのを直した）。**鍵はテストの中で作る。** |
| 根拠 | RFC 8725 §3.1 / RFC 7523 §3 / #552 |
| テスト | `RT55202_JWT_Bearerのassertionも鍵の1つのalgでだけ受ける` |

**手順**

1. JWK に alg の無い鍵・alg の登録なし：RS256 だけを受け、PS256 は断る
1. JWK に alg の無い鍵・token_endpoint_auth_signing_alg が PS256：PS256 だけを受け、RS256 は断る

**検証（合否を判定する）**

- 登録：HTTP の状態は 201
- **RS256：access_token が返る**
- **PS256：access_token を返さない**
- **PS256：error は invalid_client**
- 登録：HTTP の状態は 201
- **PS256：access_token が返る**
- **RS256：access_token を返さない**
- **RS256：error は invalid_client**

## RT-552.3 **/ros は、JWK の alg と違う alg で署名した Request Object を断る**（JWK の alg が RS256 の鍵の PS256、PS256 の鍵の RS256）。

| | |
|---|---|
| 観点 | **RFC 8725 §3.1 は、1 つの鍵を、ちょうど 1 つのアルゴリズムで使うことを求める**（MUST）。**以前は鍵の種類しか見ず、同じ RSA の鍵で RS256 と PS256 の両方を受けていた**（#552）。**どちらの登録も FAPI でなく、request_object_signing_alg も登録していない**（alg の絞り込みでは断られない）。**鍵の alg の通る側は RT-370.1 が測る。** |
| 根拠 | RFC 8725 §3.1 / RFC 7517 §4.4 / #552 |
| テスト | `RT55203_Request_Objectも鍵の1つのalgでだけ受ける` |

**手順**

1. JWK の alg が RS256 の鍵に、PS256 の Request Object
1. JWK の alg が PS256 の鍵に、RS256 の Request Object

**検証（合否を判定する）**

- TestClient の PS256 : request_uri を返さない
- TestClient の PS256 : HTTP 400
- TestClient_55 の RS256 : request_uri を返さない
- TestClient_55 の RS256 : HTTP 400

## RT-553.1 **JWT Bearer のグラントの assertion の sub が client_id（= iss）でなければ、`invalid_grant` で断る**

| | |
|---|---|
| 観点 | **以前は sub を何とも照らさず、`someone-else`・`admin` のような値でもトークンを出した。** 受け手は、sub が正しい主体に当たることを確かめ、当たらなければ断る。MPAS はこのグラントをクライアント自身の資格として扱うので、主体はクライアント（sub = client_id）だけである。**署名・iss・aud は正しい**ので、ほかの確かめでは断られない（同じ組で sub = client_id なら通ることを先に確かめる）。 |
| 根拠 | RFC 8725 §3.8 / RFC 7523 §3 / RFC 7523 §3.1 / #553 |
| テスト | `RT553_01_clientidでないsubのassertionを断る` |

**手順**

1. sub = client_id の assertion（対照）
1. sub = someone-else の assertion
1. sub = admin の assertion
1. sub = 67D328BFE8604AAE83FB15FA44780D8B の assertion

**検証（合否を判定する）**

- sub = client_id ならトークンを出す
- sub = someone-else ではトークンを出さない
- sub = someone-else の error
- sub = admin ではトークンを出さない
- sub = admin の error
- sub = 67D328BFE8604AAE83FB15FA44780D8B ではトークンを出さない
- sub = 67D328BFE8604AAE83FB15FA44780D8B の error

## RT-553.2 **JWT Bearer のグラントの assertion に sub が無ければ、トークンを出さない**

| | |
|---|---|
| 観点 | sub は必須（RFC 7523 §3 の 2 の MUST）。在ることは Open棟梁 の部品が見る。**sub を照らす確かめ（#553）を足しても、無い sub で通らない**ことを確かめる。 |
| 根拠 | RFC 7523 §3 / #553 |
| テスト | `RT553_02_subの無いassertionを断る` |

**手順**

1. sub を除いた assertion を送る（署名・iss・aud は正しい）

**検証（合否を判定する）**

- トークンを出さない

**観測（判定しない）**

- error
  - RFC 7523 §3.1 は invalid_grant とする。在ることは Open棟梁 の部品が見る（#553 では変えていない）。

## RT-555.1 秘密を持たないクライアント（AuthenticationDevice_Web）は、同意した後の認可要求でも、同意の画面を出し、`prompt=none` には `consent_required` を返す。秘密を持つクライアントは、今までどおり記録した同意で飛ばす

| | |
|---|---|
| 観点 | **認可サーバは、身元を確かめられないクライアントに、毎回、利用者の同意をはっきり求める**（ASVS 5.0.0 10.7.1）。**認証しないクライアントの繰り返しの認可要求を、利用者の能動的な関与なしに処理しない**（RFC 6749 §10.2 の SHOULD NOT）。**以前は、記録した同意で同意の画面を飛ばし、`prompt=none` にも認可コードを返していた**（#555）。 |
| 根拠 | ASVS 5.0.0 10.7.1 / RFC 6749 §10.2 / OIDC Core 1.0 §3.1.2.6 / #555 |
| テスト | `RT55501_秘密を持たないクライアントは記録した同意で飛ばさない` |

**手順**

1. 秘密を持たないクライアントで、同意の画面から同意する（同意を記録する）
1. 同じクライアント・同じ scope で、もう一度認可要求を送る
1. 同じクライアントで、prompt=none の認可要求を送る
1. （対照）秘密を持つクライアントは、同意した後、prompt=none に認可コードを返す（記録した同意で飛ばす）

**検証（合否を判定する）**

- 同意すると、認可コードが返る
- **同意の画面を出す**（記録した同意で飛ばさない）
- 認可コードを返さない
- prompt=none は consent_required
- 認可コードを返さない
- 秘密を持つクライアントの prompt=none には、認可コードが返る

## RT-556.1 入れ替える登録の refresh_token は、**照会（`/introspect`）の `exp` が一族の最初の発行 ＋ 期限で、更新で入れ替えても変わらない**

| | |
|---|---|
| 観点 | **refresh_token は、スライディングの期限を使うときも、絶対の期限を持つ**（ASVS 5.0.0 10.4.8）。**以前は行ごとの期限（作ってから 14 日）だけで、14 日の内に更新を続ければ、いつまでも使えた**（照会は `exp` を返さなかった）。**期限を過ぎて断ることは、単体テスト `RefreshTokenAbsoluteExpiryTests` で測る**（寿命は日の単位）。期限は既定の 14 日（`OAuth2RefreshTokenExpireTimeSpanFromDays`）を前提にする。 |
| 根拠 | ASVS 5.0.0 10.4.8 / RFC 7662 §2.2 / #556 |
| テスト | `RT55601_入れ替えてもrefresh_tokenの絶対の期限は延びない` |

**手順**

1. 認可コードのフローで refresh_token を得て、照会する
1. 2 秒待ってから更新し（1 回目）、新しい refresh_token を照会する
1. 2 秒待ってから更新し（2 回目）、新しい refresh_token を照会する

**検証（合否を判定する）**

- active が true
- exp の型（JSON の数値）
- exp は、最初の発行 ＋ 14 日（発行の前後の時刻の間）
- 照会の応答に、一族の最初の発行の時刻のクレームを出さない
- 1 回目の更新は通る（HTTP 200）
- 1 回目の更新で、refresh_token が入れ替わる
- 1 回目の更新で得た access_token に、一族の最初の発行の時刻のクレームが載らない
- 1 回目の更新の後も active が true
- 1 回目の更新の後の exp は、最初の exp と同じ（延びない）
- 2 回目の更新は通る（HTTP 200）
- 2 回目の更新で、refresh_token が入れ替わる
- 2 回目の更新で得た access_token に、一族の最初の発行の時刻のクレームが載らない
- 2 回目の更新の後も active が true
- 2 回目の更新の後の exp は、最初の exp と同じ（延びない）

## RT-558.1 自己テストの Implicit の画面は、URL のフラグメントに入れたタグを、要素にせず文字のまま出す

| | |
|---|---|
| 観点 | **フラグメントは URL を作った者が決める値**である。**HTML として書くと、OP のオリジンでスクリプトが動く**（サインイン・同意・管理の画面と同じオリジン）。**文字として書けば、タグは要素にならない。** |
| 根拠 | #558 |
| テスト | `RT558_1_フラグメントのタグは要素にならず文字のまま出る` |

**手順**

1. タグを入れたフラグメントで、自己テストの Implicit の画面を開く

**検証（合否を判定する）**

- フラグメントのタグのハンドラが動かない
- #debug に要素ができない
- タグは文字のまま出る

**観測（判定しない）**

- 使っているブラウザ

## RT-559.1 /Account/Logout の後、サインアウトの前に写した認証 Cookie はサインインした状態として通らず、同じ利用者が別にサインインしたセッションはサインインしたまま

| | |
|---|---|
| 観点 | **認証 Cookie は自己完結のチケット**なので、**Cookie を消すだけでは、写した Cookie がサインアウトの後も通る**。**サインアウトで、その端末のセッションの記録を消し、記録の無いチケットを断る**（#579）。**ほかの端末のセッションは終えない**（人の判断。#579。#559 から #579 までは SecurityStamp を変え、ほかのセッションも終えていた）。 |
| 根拠 | OWASP ASVS 5.0.0 7.4.1 / #559 / #579 |
| テスト | `RT559_1_Logoutの後は写したCookieが断られほかのセッションは残る` |

**手順**

1. サインインし、その Cookie を別のクライアントへ写す。別のクライアントでも、別にサインインする
1. サインインしたクライアントでサインアウトする
1. 写した Cookie が断られるまで待つ（上限 = 間隔 + 30 秒）
1. 別にサインインしたセッションが、上限（間隔 + 30 秒）までサインインしたままかを、1 秒ごとに見る

**検証（合否を判定する）**

- サインアウトしたクライアントは、サインインした状態でない
- サインアウトの前に写した認証 Cookie は、サインインした状態として通らない
- 同じ利用者の、別にサインインしたセッションは終わらない（その端末のセッションだけを終える。#579）

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- /Account/Logout の状態コード
- 断られるまでの秒数（上限まで待ったなら上限）

## RT-559.2 /end_session（確認の画面で「はい」）の後、サインアウトの前に写した認証 Cookie はサインインした状態として通らず、同じ利用者が別にサインインしたセッションはサインインしたまま

| | |
|---|---|
| 観点 | **RP-Initiated Logout の口も、/Account/Logout と同じくサインアウトする**ので、同じくサーバの側でもその端末のセッションを終える（`RT-559.1` と同じ確かめ。#579）。 |
| 根拠 | OWASP ASVS 5.0.0 7.4.1 / RP-Initiated Logout 1.0 §2 / #559 / #579 |
| テスト | `RT559_2_end_sessionの後は写したCookieが断られほかのセッションは残る` |

**手順**

1. サインインし、その Cookie を別のクライアントへ写す。別のクライアントでも、別にサインインする
1. サインインしたクライアントでサインアウトする
1. 写した Cookie が断られるまで待つ（上限 = 間隔 + 30 秒）
1. 別にサインインしたセッションが、上限（間隔 + 30 秒）までサインインしたままかを、1 秒ごとに見る

**検証（合否を判定する）**

- サインアウトしたクライアントは、サインインした状態でない
- サインアウトの前に写した認証 Cookie は、サインインした状態として通らない
- 同じ利用者の、別にサインインしたセッションは終わらない（その端末のセッションだけを終える。#579）

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- 確認の画面で「はい」の状態コード
- 断られるまでの秒数（上限まで待ったなら上限）

## RT-560.1 プッシュの 2FA（MobileApp）の承認は、その通知を出したサインインの試み（ブラウザ）だけが受け取れ、同じ利用者の 2FA の途中にあるほかのブラウザは受け取れない

| | |
|---|---|
| 観点 | **承認を、利用者ではなくサインインの試みに結び付ける。** 同じ利用者の 2 つのブラウザ（A・B）が 2FA の途中にいるとき、A の通知の承認を、B が先に問い合わせても受け取れず、A だけがサインインを終えること。**試みの値（`attempt`）を送り返さない承認は受けない**こと |
| 根拠 | OWASP ASVS 5.0.0 6.6.2 / #560 |
| テスト | `RT5601_プッシュの2FAの承認は通知を出したブラウザだけが受け取れる` |

**手順**

1. ブラウザ A : パスワードでサインインし、MobileApp でコードを送る
1. ブラウザ B : 同じ利用者で、パスワードでサインインし、MobileApp でコードを送る
1. 端末の役 : A の通知を `/2fa_result` で承認する（コードと A の試みの値）
1. ブラウザ B : A より先に、承認の状態を問い合わせる
1. ブラウザ A : 承認の状態を問い合わせる
1. 端末の役 : B の通知を、試みの値を送り返さずに承認する（古い認証デバイスのアプリ）

**検証（合否を判定する）**

- A の通知の承認を、**受け付ける**（200）
- B : **`approved` は false**（A の試みの承認を受け取れない）
- B : **サインインしていない**（保護された画面が開かない）
- A : **`approved` が true で、戻り先が返る**
- A : **サインインが完了している**（保護された画面が開く）
- 試みの値の無い承認を、**受け付けない**（400）
- B : その後も **`approved` は false**
- **通知ごとに、試みの値（`attempt`）が付き、2 つの通知で違う**

**観測（判定しない）**

- 2 つの通知の 2FA のコードが同じか（時刻で決まる形なので、同じ窓の中なら同じになる）

## RT-561.1 WebAuthn のサインインの options の userVerification は、要求が送った値によらず required

| | |
|---|---|
| 観点 | **以前は、要求の `userVerification`（画面の選択。既定は preferred）をそのまま options に使い**、`discouraged` を送れば、**利用者の確認の無い assertion でサインインできた**（2FA を通らない 1 要素）。**サーバが required に決める。** |
| 根拠 | WebAuthn Level 2 §5.5・§7.2 / OWASP ASVS 5.0.0 6.3.4 / #561 |
| テスト | `RT56101_サインインのuserVerificationは送った値によらずrequired` |

**手順**

1. 要求の userVerification を「discouraged」にして、options を受け取る
1. 要求の userVerification を「preferred」にして、options を受け取る
1. 要求の userVerification を「required」にして、options を受け取る
1. 要求の userVerification を「(空)」にして、options を受け取る

**検証（合否を判定する）**

- userVerification は required（送った値：discouraged）
- userVerification は required（送った値：preferred）
- userVerification は required（送った値：required）
- userVerification は required（送った値：(空)）

## RT-561.2 WebAuthn の登録の options の authenticatorSelection.userVerification は、要求が送った値によらず required

| | |
|---|---|
| 観点 | **サインインを required にしたので、利用者の確認のできない認証器は、登録しても使えない。****登録の時点で、required を求める**（以前は、要求の値をそのまま使った）。 |
| 根拠 | WebAuthn Level 2 §5.4.4・§7.1 / #561 |
| テスト | `RT56102_登録のuserVerificationは送った値によらずrequired` |

**手順**

1. 要求の userVerification を「discouraged」にして、options を受け取る
1. 要求の userVerification を「preferred」にして、options を受け取る
1. 要求の userVerification を「required」にして、options を受け取る
1. 要求の userVerification を「(空)」にして、options を受け取る

**検証（合否を判定する）**

- authenticatorSelection.userVerification は required（送った値：discouraged）
- authenticatorSelection.userVerification は required（送った値：preferred）
- authenticatorSelection.userVerification は required（送った値：required）
- authenticatorSelection.userVerification は required（送った値：(空)）

## RT-562.1 2FA を有効にした既存の利用者と同じ検証済みのメアドの上流の利用者で ID 連携しても、自動で結び付けず、サインインさせない（OIDC）

| | |
|---|---|
| 観点 | **以前は、上流が検証済みとしたメアドで既存の利用者に自動で結び付け、2FA を通さずにサインインさせた**（上流のサインインだけで、2FA を有効にした利用者に入れた）。**2FA を有効にした利用者には結び付けず、理由の画面を出す**（人の判断。2FA を通る前に、上流の利用者の行を残さない）。 |
| 根拠 | OWASP ASVS 5.0.0 6.3.4 / #562 |
| テスト | `RT562_1_2FAの利用者にはメアドで自動に結び付けない` |

**手順**

1. 下流の利用者で 2FA を有効にする（メアドは、上流の利用者と同じ）
1. 新しいブラウザで、上流の利用者で ID 連携する
1. 新しいブラウザで、もう一度 ID 連携する（結び付きが残っていれば、結び付いた利用者として扱われる）

**検証（合否を判定する）**

- 下流にサインインしない
- 結び付けなかった理由（2FA を使っている）を画面に出す
- 上流の利用者の結び付き（外部ログインの行）を残さない（2 回目も、結び付けなかった理由の画面）

## RT-562.2 上流と結び付いた利用者が 2FA を有効にしたら、ID 連携のサインインでも、MPAS の 2FA の画面へ送り、コードを入れるまでサインインさせない（OIDC）

| | |
|---|---|
| 観点 | **以前は、結び付いた後の ID 連携のサインインで 2FA を通さなかった**（net10.0 は `bypassTwoFactor: true`。net48 は 2FA を求められるとエラーの画面で終わった）。**上流のサインインだけでは入れず、MPAS の 2FA を通る**（人の判断。上流の `amr`・`acr` では省かない）。 |
| 根拠 | OWASP ASVS 5.0.0 6.3.4 / #562 |
| テスト | `RT562_2_結び付いた利用者はID連携でも2FAを通る` |

**手順**

1. 2FA を有効にする前に、ID 連携で結び付ける（前提）
1. 下流の利用者で 2FA を有効にする
1. 新しいブラウザで、もう一度 ID 連携する
1. 手段に Email を選び、メールのコードを入れる

**検証（合否を判定する）**

- 2FA の手段の選択（/Account/SendCode）へ送る
- 2FA を通るまで、サインインしない
- コードを入れると、サインインする

## RT-562.3 ID 連携でサインインしたブラウザで、後に 2FA を有効にしてパスワードでサインインすると、2FA を求める（OIDC）

| | |
|---|---|
| 観点 | **net48 版は、ID 連携の結び付け・作成のサインインで、2FA の印（ブラウザ記憶。`rememberBrowser: true`）を出していた**ので、**そのブラウザでは、2FA を通っていないのに、後のパスワードのサインインで 2FA を求めなかった。** |
| 根拠 | OWASP ASVS 5.0.0 6.3.4 / #562 |
| テスト | `RT562_3_ID連携のサインインは2FAの印を残さない` |

**手順**

1. 2FA を有効にする前に、ID 連携で結び付けてサインインする
1. 同じブラウザで 2FA を有効にし、サインアウトする
1. 同じブラウザで、パスワードでサインインする

**検証（合否を判定する）**

- 2FA の手段の選択（/Account/SendCode）へ送る（2FA の印が無い）

## RT-563.1 ID 連携でサインインした利用者に RP が prompt=login を求め、利用者が ID 連携を選ぶと、上流にも再認証を求める（OIDC）

| | |
|---|---|
| 観点 | **以前は、上流へ再認証を伝えず**（OIDC の `prompt=login`・SAML2 の `ForceAuthn`）、**上流のセッションのまま入れ、今の時刻を `auth_time` にした。****上流のサインインの画面が出て、`auth_time` は再認証を求めた後の時刻になる。** |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / SAML Core 3.4.1 / OWASP ASVS 5.0.0 6.8.4 / #563 |
| テスト | `RT563_1_promptのloginの再認証を上流へ伝える` |

**手順**

1. ID 連携でサインインする（上流にもセッションができる）
1. RP が prompt=login で認可を求める（再認証の印を残してサインアウトし、サインインの画面へ）
1. サインインの画面で、ID 連携を選ぶ
1. 認可コードを受け、ID トークンの auth_time を見る

**検証（合否を判定する）**

- **上流でも認証し直す**（上流のサインインの画面が出る）
- auth_time は、再認証を求めた後の時刻

## RT-563.2 上流のセッションが残ったまま ID 連携でサインインし直すと、auth_time は上流で認証した時刻になる（OIDC）

| | |
|---|---|
| 観点 | **以前は、上流から戻った時刻を `auth_time` にしていた**ので、**上流で前に認証した利用者でも、RP には「今認証した」と伝わった。****上流の認証時刻（OIDC の `auth_time`・SAML2 の `AuthnInstant`）にする**（人の判断）。 |
| 根拠 | OIDC Core 1.0 §2 / SAML Core 2.7.2 / OWASP ASVS 5.0.0 6.8.4 / #563 |
| テスト | `RT563_2_auth_timeは上流の認証時刻` |

**手順**

1. ID 連携でサインインする（上流で認証する）
1. 少し待ち、下流だけサインアウトして、もう一度 ID 連携する（上流のセッションのまま）
1. max_age を付けて認可コードを受け、ID トークンの auth_time を見る

**検証（合否を判定する）**

- auth_time は、上流で認証した時刻（2 回目の ID 連携より前）

## RT-563.3 上流のセッションが max_age より古いとき、ID 連携でサインインすると、上流でも認証し直させてから認可コードを出す（OIDC）

| | |
|---|---|
| 観点 | **以前は、ID 連携でサインインした時刻を `auth_time` にしていたので、上流のセッションが古くても `max_age` を満たし、上流で認証し直さずに認可コードを出した。****上流の認証時刻で `max_age` を判定し、超えていれば再認証の印を残してサインインし直させ、上流にも再認証を求める。** |
| 根拠 | OIDC Core 1.0 §3.1.2.1 / OWASP ASVS 5.0.0 6.8.4 / #563 |
| テスト | `RT563_3_上流の認証がmax_ageより古ければ上流で認証し直させる` |

**手順**

1. ID 連携でサインインして同意を記録し、下流だけサインアウトする
1. 少し待ち、RP が max_age=2 で認可を求める（サインインしていないので、サインインの画面へ）
1. ID 連携を選ぶ（上流のセッションのまま戻る）
1. 戻り先の認可要求を送る
1. 再認証の画面で ID 連携を選ぶと、上流でも認証し直す

**検証（合否を判定する）**

- **上流の認証が max_age より古いので、認可コードを出さずに再認証へ送る**
- **上流でも認証し直す**（上流のサインインの画面が出る）
- 認可コードが出て、auth_time は再認証を求めた後の時刻

## RT-565.1 画面・API（Discovery・トークン エンドポイントのエラー）・静的ファイル・ルートに合わない要求（404）の応答に、`X-Content-Type-Options: nosniff`・`Referrer-Policy: strict-origin-when-cross-origin`・CSP の `object-src 'none'`・`base-uri 'none'`・`frame-ancestors 'self'`・`X-Frame-Options: SAMEORIGIN` が付く

| | |
|---|---|
| 観点 | **ASVS 5.0.0 3.4 は、すべての応答に付けることを求める**（3.4.4・3.4.6 は「すべての HTTP 応答」）。**画面だけでなく、API・静的ファイル・エラーの応答にも付く**こと（以前は画面にだけ `frame-ancestors` が付いた）。**HSTS は、ループバックのホスト（localhost）には付けない**（開発機のほかの http のアプリを壊さないため。#565 で決めた）。 |
| 根拠 | OWASP ASVS 5.0.0 3.4.1・3.4.3・3.4.4・3.4.5・3.4.6 / #565 |
| テスト | `RT56501_すべての応答にセキュリティヘッダが付く` |

**手順**

1. 画面：サインインの画面
1. API：Discovery と、トークン エンドポイントのエラー
1. 静的ファイル：サインインの画面が読むスタイル シート
1. ルートに合わない要求（404）

**検証（合否を判定する）**

- 画面（GET /Account/Login。HTTP 200）：X-Content-Type-Options
- 画面（GET /Account/Login。HTTP 200）：Referrer-Policy
- 画面（GET /Account/Login。HTTP 200）：CSP の object-src 'none'・base-uri 'none'
- 画面（GET /Account/Login。HTTP 200）：X-Frame-Options
- 画面（GET /Account/Login。HTTP 200）：CSP の frame-ancestors 'self'
- 画面（GET /Account/Login。HTTP 200）：Strict-Transport-Security（localhost には付けない）
- API（GET Discovery。HTTP 200）：X-Content-Type-Options
- API（GET Discovery。HTTP 200）：Referrer-Policy
- API（GET Discovery。HTTP 200）：CSP の object-src 'none'・base-uri 'none'
- API（GET Discovery。HTTP 200）：X-Frame-Options
- API（GET Discovery。HTTP 200）：CSP の frame-ancestors 'self'
- API（GET Discovery。HTTP 200）：Strict-Transport-Security（localhost には付けない）
- API のエラー（POST /token。HTTP 400）：X-Content-Type-Options
- API のエラー（POST /token。HTTP 400）：Referrer-Policy
- API のエラー（POST /token。HTTP 400）：CSP の object-src 'none'・base-uri 'none'
- API のエラー（POST /token。HTTP 400）：X-Frame-Options
- API のエラー（POST /token。HTTP 400）：CSP の frame-ancestors 'self'
- API のエラー（POST /token。HTTP 400）：Strict-Transport-Security（localhost には付けない）
- 前提：静的ファイルが返る
- 静的ファイル（/css/app/site.css）：X-Content-Type-Options
- 静的ファイル（/css/app/site.css）：Referrer-Policy
- 静的ファイル（/css/app/site.css）：CSP の object-src 'none'・base-uri 'none'
- 静的ファイル（/css/app/site.css）：X-Frame-Options
- 静的ファイル（/css/app/site.css）：CSP の frame-ancestors 'self'
- 静的ファイル（/css/app/site.css）：Strict-Transport-Security（localhost には付けない）
- 404（GET /rt565-no-such-path。HTTP 404）：X-Content-Type-Options
- 404（GET /rt565-no-such-path。HTTP 404）：Referrer-Policy
- 404（GET /rt565-no-such-path。HTTP 404）：CSP の object-src 'none'・base-uri 'none'
- 404（GET /rt565-no-such-path。HTTP 404）：X-Frame-Options
- 404（GET /rt565-no-such-path。HTTP 404）：CSP の frame-ancestors 'self'
- 404（GET /rt565-no-such-path。HTTP 404）：Strict-Transport-Security（localhost には付けない）

## RT-565.2 **form_post の応答の画面**には、`X-Frame-Options` も CSP の `frame-ancestors` も付けず、`nosniff`・`Referrer-Policy`・CSP の `object-src 'none'`・`base-uri 'none'` は付ける

| | |
|---|---|
| 観点 | **枠に入れてよい画面（RP が枠の中で `prompt=none` を送って結果を受ける。`RT-457.3`・`RT-475.3`）も、****枠のほかのヘッダは付ける**（ASVS 5.0.0 3.4.3〜3.4.5 は応答の用途を問わない）。 |
| 根拠 | OWASP ASVS 5.0.0 3.4.3・3.4.4・3.4.5 / #565（設計：SecurityHeaders の remarks。#475） |
| テスト | `RT56502_form_postの画面にも枠以外のヘッダが付く` |

**手順**

1. response_mode=form_post で認可を要求する

**検証（合否を判定する）**

- 前提：form_post の応答の画面が出る（redirect_uri へ送るフォーム）
- form_post の画面：X-Content-Type-Options
- form_post の画面：Referrer-Policy
- form_post の画面：CSP の object-src 'none'・base-uri 'none'
- form_post の画面：X-Frame-Options を付けない
- form_post の画面：CSP の frame-ancestors を付けない
- form_post の画面：Strict-Transport-Security（localhost には付けない）

## RT-566.1 サインインと自己テストの開始で書く Cookie が、Secure・HttpOnly・__Host- の接頭辞（Path=/・Domain なし）を持ち、認証 Cookie は SameSite=Lax である

| | |
|---|---|
| 観点 | **ASVS 5.0.0 3.3.1・3.3.3 は `Secure` と `__Host-` の接頭辞を、3.3.4 は `HttpOnly` を、3.3.2 は用途に合う `SameSite` を求める。****以前は接頭辞が無く、`Secure` は強制せず、net48 の認証 Cookie に `SameSite`、`auth_time` に `HttpOnly` が無かった**（#566）。**`__Host-` は `Secure`・`Path=/`・`Domain` なしでなければブラウザが捨てる**ので、それも測る。**Open棟梁 の `SessionTimeOut` も測る**（#577。以前は名前とパスの確かめから外していた）。 |
| 根拠 | OWASP ASVS 5.0.0 3.3.1・3.3.2・3.3.3・3.3.4 / RFC 6265bis §4.1.3.2 / #566 / #577 |
| テスト | `RT56601_Cookieが接頭辞と属性を持つ` |

**手順**

1. サインインの画面を開いてサインインし、自己テストを始める
1. すべての Cookie が Secure・HttpOnly を持つ
1. すべての Cookie の名前が __Host- で始まり、Path=/・Domain なしである
1. 認証 Cookie は SameSite=Lax である

**検証（合否を判定する）**

- Set-Cookie を受けた
- Open棟梁 の SessionTimeOut を __Host-SessionTimeOut で受けた
- すべての Cookie が secure を持つ
- すべての Cookie が httponly を持つ
- すべての Cookie が 名前が __Host- で始まる
- すべての Cookie が path=/ である
- すべての Cookie が domain を持たない
- 認証 Cookie の Set-Cookie を受けた
- すべての Cookie が 認証 Cookie が samesite=lax である

**補足**

- **受けた Cookie の名前**（値は出さない）：__Host-Identity.External, __Host-.AspNetCore.Antiforgery.uu5xcaoYyDU, __Host-.AspNetCore.Identity.Application, __Host-SessionTimeOut, __Host-MultiPurposeAuthSiteCoreSession, __Host-auth_time, __Host-op_session, __Host-test_client_id, __Host-test_redirect_uri, __Host-test_state, __Host-test_saml_request_id

## RT-566.2 2FA を有効にした利用者が、パスワードでサインインして MobileApp でコードを送るまでに受けた Cookie（2FA の途中・プッシュの試み）も、Secure・HttpOnly・__Host- の接頭辞（Path=/・Domain なし）を持つ

| | |
|---|---|
| 観点 | **ASVS 5.0.0 3.3.1・3.3.3・3.3.4 は、すべての Cookie に `Secure`・`__Host-`・`HttpOnly` を求める。**`RT-566.1` が通らない 2FA の途中の Cookie と、プッシュの 2FA の試みの Cookie（#560）を見る（#566）。 |
| 根拠 | OWASP ASVS 5.0.0 3.3.1・3.3.3・3.3.4 / RFC 6265bis §4.1.3.2 / #566 |
| テスト | `RT56602_2FAの途中とプッシュの試みのCookieも接頭辞と属性を持つ` |

**手順**

1. パスワードでサインインし、MobileApp でコードを送る
1. すべての Cookie が Secure・HttpOnly を持つ
1. すべての Cookie の名前が __Host- で始まり、Path=/・Domain なしである

**検証（合否を判定する）**

- プッシュの 2FA の試みの Cookie を受けた
- すべての Cookie が secure を持つ
- すべての Cookie が httponly を持つ
- すべての Cookie が 名前が __Host- で始まる
- すべての Cookie が path=/ である
- すべての Cookie が domain を持たない

**補足**

- **受けた Cookie の名前**（値は出さない）：__Host-Identity.External, __Host-.AspNetCore.Antiforgery.uu5xcaoYyDU, __Host-Identity.TwoFactorUserId, __Host-mpas_2fa_push_attempt

## RT-567.1 サインアップで、よく使われるパスワードと、利用者名を含むパスワードを断る

| | |
|---|---|
| 観点 | **組み合わせの規則に通るパスワードでも、よく使われるもの（`P@ssw0rd`）は断る**（6.2.4）。**利用者名を含むパスワードも断る**（6.2.11）。断る理由を画面のエラーで確かめ、同じ利用者名で一覧に無いパスワードなら登録できること（断ったのが一覧のため）まで見る。 |
| 根拠 | ASVS 5.0.0 6.2.4 / ASVS 5.0.0 6.2.11 / #567 |
| テスト | `RT5671_サインアップで使わせないパスワードを断る` |

**手順**

1. よく使われるパスワード（P@ssw0rd）でサインアップを送る
1. 利用者名を含むパスワードでサインアップを送る
1. 一覧に無いパスワード（TestUserPWD）でサインアップを送る

**検証（合否を判定する）**

- **登録されず、画面に一覧の理由が出る**
- **登録されず、画面に文脈に固有の語の理由が出る**
- **同じ利用者名でも、一覧に無いパスワードなら登録できる**（入力の画面に戻らない）

## RT-567.2 パスワードの変更で、よく使われるパスワードと、利用者名を含むパスワードを断り、今のパスワードのまま残る

| | |
|---|---|
| 観点 | **変更・リセットも、登録と同じ照合を通る**（net48 は `ApplicationUserManager.UpdatePassword`、net10.0 は `DenyListPasswordValidator`）。断る理由を画面のエラーで確かめ、今のパスワードでサインインできるままであることまで見る。 |
| 根拠 | ASVS 5.0.0 6.2.4 / ASVS 5.0.0 6.2.11 / #567 |
| テスト | `RT5672_パスワードの変更で使わせないパスワードを断る` |

**手順**

1. よく使われるパスワード（P@ssw0rd）へ変える
1. 利用者名を含むパスワードへ変える
1. 今のパスワードでサインインする

**検証（合否を判定する）**

- **変わらず、画面に一覧の理由が出る**
- **変わらず、画面に文脈に固有の語の理由が出る**
- **今のパスワードでサインインできるまま**

## RT-567.3 パスワードのリセットで、よく使われるパスワードを断り、今のパスワードのまま残る

| | |
|---|---|
| 観点 | **リセットはサインインせずにパスワードを決める口**なので、ここでも照らす。断る理由を画面のエラーで確かめ、今のパスワードでサインインできるままであることまで見る。 |
| 根拠 | ASVS 5.0.0 6.2.4 / #567 |
| テスト | `RT5673_パスワードのリセットで使わせないパスワードを断る` |

**手順**

1. パスワードの失念を送り、送信箱からリセットのリンクを読む
1. リンクを踏み、よく使われるパスワード（P@ssw0rd）を送る
1. 今のパスワードでサインインする

**検証（合否を判定する）**

- **リセットされず、画面に一覧の理由が出る**
- **今のパスワードでサインインできるまま**

## RT-567.4 文字の組み合わせ（記号・数字・小文字・大文字）を課さず、小文字だけの長いパスワードで登録できる

| | |
|---|---|
| 観点 | **雛形の既定は、文字の組み合わせの規則を外す**（6.2.5。代わりに、よく使われるパスワードと文脈に固有の語で断る）。記号・数字・大文字を含まない、一覧に無いパスフレーズで登録できることを見る。 |
| 根拠 | ASVS 5.0.0 6.2.5 / #567（雛形の既定） |
| テスト | `RT5674_文字の組み合わせを課さない` |

**手順**

1. 小文字だけのパスフレーズでサインアップを送る

**検証（合否を判定する）**

- **登録できる**（入力の画面に戻らない）

## RT-568.1 /Account/Logout は、GET と偽造防止のトークンの無い POST ではサインアウトせず、トークン付きの POST でサインアウトする

| | |
|---|---|
| 観点 | **状態を変える要求（サインアウト）を、安全なメソッド（GET）で受けない**。ほかのサイトが利用者を遷移させるだけで、その利用者のセッション（#559 の後はすべての端末）を終えられないこと。画面の Sign-out のボタンは、トークン付きの POST の form であること。 |
| 根拠 | OWASP ASVS 5.0.0 3.5.3 / #568 |
| テスト | `RT568_1_サインアウトはトークン付きのPOSTだけで受ける` |

**手順**

1. サインインした画面（/Manage/Index）の Sign-out のボタンを見る
1. GET /Account/Logout（ほかのサイトが遷移させたときと同じ）
1. 偽造防止のトークンの無い POST /Account/Logout
1. 確認の画面のトークンを付けて POST /Account/Logout

**検証（合否を判定する）**

- Sign-out は /Account/Logout へ POST する form
- form に偽造防止のトークンが在る
- 確認の画面が返る（HTTP 200）
- 確認の画面は /Account/Logout へ POST する form
- GET の後も、サインインしたまま
- トークンの無い POST の後も、サインインしたまま
- トークン付きの POST でサインアウトする

**観測（判定しない）**

- トークンの無い POST の状態コード

## RT-568.2 2FA の有効化（/Manage/EnableTwoFactorAuthentication）は、誤ったパスワードでは有効にならず、今のパスワードで有効になる

| | |
|---|---|
| 観点 | **認証に関わる属性を替える前に、再認証を求める。** **以前はセッションだけで有効にできた**ので、乗っ取ったセッションで、攻撃者の手段の 2FA を足せた（無効化は #294 でパスワードを求めていた）。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.1 / #568 |
| テスト | `RT568_2_2FAの有効化は今のパスワードを確かめる` |

**手順**

1. 誤ったパスワードで、2FA を有効にする
1. 今のパスワードで、2FA を有効にする

**検証（合否を判定する）**

- 誤ったパスワードでは、2FA は有効にならない
- 今のパスワードでは、2FA が有効になる

**観測（判定しない）**

- 誤ったパスワードの状態コード

## RT-568.3 パスキーの削除（/Manage/RemoveWebAuthnData）は、誤ったパスワードでは消えず、今のパスワードで消え、同じ利用者のほかのセッションが終わる

| | |
|---|---|
| 観点 | **パスキーは、それだけでサインインできる要素**である。**以前はセッションだけで消せ（7.5.1）、消しても SecurityStamp が変わらず、ほかのセッションが残っていた（7.4.3）**。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.1 / OWASP ASVS 5.0.0 7.4.3 / #568 |
| テスト | `RT568_3_パスキーの削除は今のパスワードを確かめほかのセッションを終える` |

**手順**

1. 誤ったパスワードで、パスキーを 1 つ消す
1. 今のパスワードで、同じパスキーを消す
1. 別にサインインしたセッションが断られるまで待つ（上限 = 間隔 + 30 秒）

**検証（合否を判定する）**

- 誤ったパスワードでは、パスキーは消えない
- 今のパスワードでは、パスキーが消える
- 消したクライアントは、サインインしたまま（サインインし直す）
- 同じ利用者の、別にサインインしたセッションは終わる

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- 断られるまでの秒数（上限まで待ったなら上限）

**補足**

- **消したパスキーは、この利用者の次のサインインで、種データとして作り直される**（`TestCredentials`）。

## RT-568.4 管理者が利用者の詳細の画面で「すべてのセッションを終了する」を送ると、その利用者の 2 つのブラウザのセッションが、確かめの間隔のうちに終わる

| | |
|---|---|
| 観点 | **管理者が、乗っ取られた利用者のセッションを止められる。** **以前は手段が無かった**（パスワードを変えさせるしかなかった）。**SecurityStamp を変え、確かめの間隔のうちに古いチケットを断る**（#559 のサインアウトと同じ仕組み）。 |
| 根拠 | OWASP ASVS 5.0.0 7.4.5 / #568 |
| テスト | `RT568_4_管理者が利用者のすべてのセッションを終える` |

**手順**

1. 利用者が 2 つのブラウザでサインインする
1. 管理者が、利用者の詳細の画面から「すべてのセッションを終了する」を送る
1. 利用者の 2 つのセッションが断られるまで待つ（上限 = 間隔 + 30 秒）

**検証（合否を判定する）**

- 詳細の画面に、すべてのセッションを終える form が在る
- 一覧へ戻り、終えたことを知らせる
- 1 つ目のブラウザのセッションは終わる
- 2 つ目のブラウザのセッションも終わる

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- 断られるまでの秒数（上限まで待ったなら上限）

**補足**

- **発行済みのトークン（access_token・refresh_token）は止めない**（セッションとは別。失効は `/revoke`）。

## RT-569.2 パスワードの失敗でロックアウトされている間も、パスキーでサインインできる

| | |
|---|---|
| 観点 | **以前は、ロックアウトの間はパスキーのサインインも断っていた**ので、**利用者名を知る者が、わざと間違えてほかの利用者を締め出せた。****パスキーは利用者の確認が必須の、当てられない要素なので、ロックアウトの間も通す。** |
| 根拠 | OWASP ASVS 5.0.0 6.3.1 / #569 |
| テスト | `RT56902_ロックアウトの間もパスキーでサインインできる` |

**手順**

1. 仮想の認証器を付け、パスキーを登録する（使えないブラウザでは Skip）
1. パスワードを間違えて、ロックアウトさせる（1 回目）
1. サインアウトした状態（Cookie を消す）で、サインインの画面からパスキーでサインインする
1. 正しいパスワードが、まだロックアウトで断られることを確かめる（断られなければ窓を過ぎたので、測り直す）

**検証（合否を判定する）**

- パスワードの失敗でロックアウトされる（前提）
- パスキーのサインインの後も、正しいパスワードはロックアウトで断られる（ロックアウトの間に測った）
- ロックアウトの間も、パスキーでサインインできる

**観測（判定しない）**

- 使っているブラウザ
- 測った回数
  - **ロックアウトの窓の中で測れるまで、3 回まで測り直す**

## RT-569.3 ROPC（grant_type=password）は、2FA を有効にした利用者を、正しいパスワードでも invalid_grant で断る

| | |
|---|---|
| 観点 | **ROPC は 2FA を行えない**ので、**以前は、2FA を有効にした利用者にも、パスワードだけでトークンを出していた**（2FA を越える経路）。**応答は誤パスワードと同じ `invalid_grant`**（#443）。 |
| 根拠 | OWASP ASVS 5.0.0 6.3.3 / RFC 6749 §5.2（invalid_grant）/ #569 |
| テスト | `RT56903_ROPCは2FAの利用者を断る` |

**手順**

1. 2FA を有効にする前は、正しいパスワードで access_token が出る（断る前の確認）
1. 管理画面で 2FA を有効にする
1. 2FA を有効にした後は、正しいパスワードでも invalid_grant で断られる

**検証（合否を判定する）**

- access_token が出る
- access_token が出ない
- error

## RT-569.6 使った Email の 2FA のコードは、別のサインインの試みでもう一度使えない

| | |
|---|---|
| 観点 | **OTP は 1 回だけ使わせる（6.5.1）。** **以前は、使ったコードで、別のブラウザのサインインの試みが通った**（#569 で観測）。**先頭に 0 を付けた形（部品は数として比べる）でも断られる。** **同じ窓の中で送り直したコードが同じか**は、観測として記録する。 |
| 根拠 | OWASP ASVS 5.0.0 6.5.1 / #569 / #585 |
| テスト | `RT56906_使ったメールのコードはもう一度使えない` |

**手順**

1. パスワードでサインインし、Email のコードでサインインする
1. 別のブラウザで、パスワードでサインインし、Email を選び、(1) で使ったコードを送る
1. 同じ試みで、(1) のコードの先頭に 0 を付けて送る

**検証（合否を判定する）**

- 使ったコードで、別のサインインの試みは断られる
- 先頭に 0 を付けた、使ったコードも断られる

**観測（判定しない）**

- 同じ窓の中で送り直したコードが、(1) のコードと同じか
  - 部品の既定の刻みは 3 分

## RT-569.7 使った認証アプリの TOTP のコードは、別のサインインの試みでもう一度使えない

| | |
|---|---|
| 観点 | **TOTP は 1 回だけ使わせる（6.5.1）。** **以前は、使ったコードで、別のブラウザのサインインの試みが通った**（#569 で観測）。**先頭に 0 を付けた形（部品は数として比べる）でも断られる。** |
| 根拠 | OWASP ASVS 5.0.0 6.5.1 / #569 / #585 |
| テスト | `RT56907_使ったTOTPのコードはもう一度使えない` |

**手順**

1. パスワードと TOTP のコードでサインインする
1. 別のブラウザで、(1) と同じコードでサインインする
1. 別のブラウザで、(1) のコードの先頭に 0 を付けた形でサインインする

**検証（合否を判定する）**

- 使ったコードで、別のサインインの試みは断られる
- 先頭に 0 を付けた、使ったコードも断られる

## RT-570.1 WebAuthn のサインインの手順 1 は、居ない利用者名にも、資格情報を持たない利用者と同じ形の options（challenge と空の allowCredentials）を返す

| | |
|---|---|
| 観点 | **以前は、居ない利用者名に「<利用者名> is not found.」のエラーを返し、利用者が居るかが分かった。****応答の状態・項目の組・資格情報の一覧が、居る利用者（資格情報なし）と同じで、利用者名を含まないこと。** |
| 根拠 | OWASP ASVS 5.0.0 6.3.8 / #570 |
| テスト | `RT57001_居ない利用者名にも同じ形のoptionsを返す` |

**手順**

1. 資格情報を持たない、居る利用者の名前で、options を受け取る
1. 居ない利用者の名前（e2e_nobody_<乱数>）で、options を受け取る
1. パスキーを持つ利用者でサインインし（種の資格情報を作る）、その名前で options を受け取る（残りの記録）

**検証（合否を判定する）**

- 居る利用者の応答の status
- 居ない利用者の応答の status（以前は error）
- 応答の項目の組が同じ
- 居る利用者（資格情報なし）の allowCredentials の件数
- 居ない利用者の allowCredentials の件数
- 居ない利用者の応答に challenge がある
- 居ない利用者の応答に、送った利用者名を含まない

**観測（判定しない）**

- パスキーを持つ利用者の allowCredentials の件数
  - 居ない利用者は 0。件数の違いで、パスキーを持つ利用者が居ることは分かる（#570 の残り）

## RT-570.2 WebAuthn のサインインの手順 1 は、空・NUL を含む・長すぎる（列の幅 256 を超える）利用者名にも、空の allowCredentials の options を返す

| | |
|---|---|
| 観点 | **DB で引けない利用者名は、引かずに空の一覧にする**（どの利用者名にも一致しない。#331 の `IsSearchable`）。**エラーや 500 で、居ない利用者と別の応答にならないこと。** |
| 根拠 | OWASP ASVS 5.0.0 6.3.8 / #570 |
| テスト | `RT57002_引けない利用者名にも同じ形のoptionsを返す` |

**手順**

1. 利用者名を「空」にして、options を受け取る
1. 利用者名を「NUL を含む」にして、options を受け取る
1. 利用者名を「300 文字」にして、options を受け取る

**検証（合否を判定する）**

- status（空）
- allowCredentials の件数（空）
- status（NUL を含む）
- allowCredentials の件数（NUL を含む）
- status（300 文字）
- allowCredentials の件数（300 文字）

## RT-571.1 jwks_uri に、広告する署名の alg ごとに `alg` を書いた JWK が 1 本ずつ載り、その alg で署名した id_token の kid は、`alg` の一致する JWK を指す（RSA の鍵も alg ごとに別）。その alg の access_token を `/userinfo` が受ける

| | |
|---|---|
| 観点 | **1 つの鍵は、1 つの alg でだけ使う**（RFC 8725 §3.1 の MUST）。**以前は 1 本の RSA の鍵を 6 つの alg で使い**、jwks_uri には `alg`=RS256 の JWK 1 件だけだったので、**PS256・RS512 などの id_token は、JWK の `alg`（RFC 7517 §4.4）と食い違っていた。****検証は RP の立場で行い、JWK の `alg` がヘッダの alg と違えば検証しない**（`Jwks.Verify`）。 |
| 根拠 | RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Core 1.0 §10.1 / #571 |
| テスト | `RT57101_algごとの鍵でid_tokenを署名する` |

**手順**

1. Discovery の id_token_signing_alg_values_supported の alg ごとに、jwkcerts に `alg` の一致する JWK が 1 本ずつ在る
1. RSA の JWK は、どれも `alg` を持ち、kid が互いに違う
1. 登録の alg ごとに id_token を取り、kid が `alg` の一致する JWK を指し、その鍵で検証できる。同じ alg の access_token を、この認可サーバの `/userinfo` が受ける

**検証（合否を判定する）**

- alg=RS256 の JWK が 1 本
- alg=RS384 の JWK が 1 本
- alg=RS512 の JWK が 1 本
- alg=PS256 の JWK が 1 本
- alg=PS384 の JWK が 1 本
- alg=PS512 の JWK が 1 本
- alg=ES256 の JWK が 1 本
- alg=ES384 の JWK が 1 本
- alg=ES512 の JWK が 1 本
- RSA の JWK がすべて `alg` を持つ
- RSA の JWK の kid が互いに違う（6 本）
- RS256：id_token の alg が登録の値
- **RS256：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- RS256：kid の JWK で検証できる
- RS256：access_token の alg が登録の値
- RS256：その access_token で /userinfo が通る
- RS512：id_token の alg が登録の値
- **RS512：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- RS512：kid の JWK で検証できる
- RS512：access_token の alg が登録の値
- RS512：その access_token で /userinfo が通る
- PS256：id_token の alg が登録の値
- **PS256：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- PS256：kid の JWK で検証できる
- PS256：access_token の alg が登録の値
- PS256：その access_token で /userinfo が通る
- PS384：id_token の alg が登録の値
- **PS384：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- PS384：kid の JWK で検証できる
- PS384：access_token の alg が登録の値
- PS384：その access_token で /userinfo が通る
- PS512：id_token の alg が登録の値
- **PS512：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- PS512：kid の JWK で検証できる
- PS512：access_token の alg が登録の値
- PS512：その access_token で /userinfo が通る
- ES384：id_token の alg が登録の値
- **ES384：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- ES384：kid の JWK で検証できる
- ES384：access_token の alg が登録の値
- ES384：その access_token で /userinfo が通る
- ES512：id_token の alg が登録の値
- **ES512：kid の指す JWK の `alg` が、ヘッダの alg と同じ**
- ES512：kid の JWK で検証できる
- ES512：access_token の alg が登録の値
- ES512：その access_token で /userinfo が通る
- **7 つの alg の id_token の kid が、互いに違う**（alg ごとに別の鍵）

**補足**

- **同梱の構成ファイルは、RSA の 6 つの alg に別々の鍵を持つ**（`RsaPfxFilePath`・`Rs384PfxFilePath` ほか）。**鍵を設定していない alg は、広告・登録・発行しない**（`SigningKeys.AvailableAlgs`）。

## RT-571.2 この認可サーバが RS256 で出した access_token・id_token を、**同じ RS256 の鍵で PS256 として署名し直し、ヘッダの alg を PS256・kid を RS256 の鍵のまま**にしたものは、`/userinfo` が 401 で断り、`id_token_hint` としても `invalid_request` で断る（元のトークンは通る）

| | |
|---|---|
| 観点 | **1 つの鍵は、1 つの alg でだけ使い、暗号の処理のときにそれを確かめる**（RFC 8725 §3.1 の MUST）。**以前は kid で引いた JWK の鍵の種類（RSA）だけを見て、ヘッダの alg（PS256）で検証していた**ので、RS256 の鍵で作った PS256 の署名も通った。**JWK の `alg`（RFC 7517 §4.4）がヘッダの alg と違えば、その JWK で検証しない**（Open棟梁 の `JwsFactory.MatchJwkAlg`）。 |
| 根拠 | RFC 8725 §3.1 / RFC 7517 §4.4 / OIDC Core 1.0 §3.1.2.2 / #571 |
| テスト | `RT57102_RS256の鍵でPS256を名乗るトークンを受けない` |

**手順**

1. RS256 の access_token・id_token を取る（kid は alg=RS256 の JWK）
1. /userinfo：元の access_token は 200、PS256 を名乗るものは 401
1. id_token_hint（prompt=none）：元の id_token は認可コードを返し、PS256 を名乗るものは invalid_request

**検証（合否を判定する）**

- 元の access_token（RS256）は通る
- **RS256 の鍵の kid で PS256 を名乗る access_token は 401**
- 元の id_token（RS256）のヒントは通る
- **PS256 を名乗る id_token のヒントでは、認可コードを返さない**
- error

**補足**

- **署名し直す鍵は、この認可サーバの RS256 の鍵そのもの**（構成ファイルの `RsaPfxFilePath`）。**署名は PS256 として正しい**ので、断る理由は、JWK の `alg`（RS256）とヘッダの alg（PS256）の食い違いだけである。

## RT-573.1 自己テストの ACS が、照合する SubjectConfirmation が bearer でない Assertion・評価できない条件の付いた Assertion を断り、それぞれの理由を出す

| | |
|---|---|
| 観点 | **Web SSO の Assertion は bearer の確認を持つ**（SAML Profiles §4.1.4.2・§4.1.4.3）。**評価できない条件の付いた Assertion は Indeterminate で、拒否する**（SAML Core 2.5.1.1 の MUST）。**OpenTouryo#798 から、Open棟梁 の SP 側の検証が断る**（理由 `NotBearer`・`ConditionIndeterminate`）。**理由の表示に場合が無いと、「署名が不正」と出る**。**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、Assertion だけを替えて渡す |
| 根拠 | SAML Profiles §4.1.4.3・SAML Core 2.5.1.1 / OpenTouryo#798 / #573 |
| テスト | `RT573_1_自己テストのACSがbearerでないAssertionや評価できない条件を断り理由を出す` |

**手順**

1. SubjectConfirmationData を持つ SubjectConfirmation の Method を holder-of-key にする。IdP の鍵で署名し直して渡す
1. Assertion の Conditions に、評価できない条件（saml:Condition）を足す。IdP の鍵で署名し直して渡す

**検証（合否を判定する）**

- (1) 受けない（ABNORMAL_END）
- (1) **理由に「SubjectConfirmation が bearer でない」を出す**（「署名が不正」ではない）
- (2) 受けない（ABNORMAL_END）
- (2) **理由に「評価できない条件が付いている」を出す**（「署名が不正」ではない）

## RT-573.2 **発行者の証明書の RSA の鍵が 2048 ビットより短いと、その発行者の `software_statement` で登録できない**（unapproved_software_statement）。2048 ビットの鍵なら登録できる

| | |
|---|---|
| 観点 | **RS256 の鍵は 2048 ビット以上でなければならない**（RFC 7518 §3.3 の MUST）。**以前は発行者の鍵の長さを見ず、1024 ビットの鍵の statement も受ける作りだった**（#554）。**OpenTouryo#816 から部品が短い鍵を断り、MPAS はその鍵を使えない鍵として飛ばす**（使える鍵が 1 本も無ければ、信頼していない発行者として断る） |
| 根拠 | RFC 7518 §3.3 / OpenTouryo#816 / #554 / #573 |
| テスト | `RT57302_発行者の鍵が短いとsoftware_statementで登録できない` |

**手順**

1. 対照：2048 ビットの RSA の鍵の証明書の本文で発行者を足し、その鍵で署名した statement で登録する
1. 1024 ビットの RSA の鍵の証明書の本文で発行者を足し、その鍵で署名した statement で登録する

**検証（合否を判定する）**

- (1) HTTP の状態は 201（2048 ビットの鍵の発行者の statement で登録できる）
- (2) HTTP の状態は 400（1024 ビットの鍵の発行者の statement では登録できない）
- (2) error は unapproved_software_statement（使える鍵が無い発行者）

## RT-575.1 古い形（`$2$`）のパスワードのハッシュでも、画面でサインインできる

| | |
|---|---|
| 観点 | **新しく作るハッシュを PBKDF2 にしても、前に作った `$2$` のハッシュの利用者が入れなくならない**こと。**照合に通ったら今の形に置き換える**（`SuccessRehashNeeded`）。**誤ったパスワードでは入れない。** |
| 根拠 | #575 |
| テスト | `RT57501_古い形のハッシュでも画面でサインインできる` |

**手順**

1. 誤ったパスワードでは入れない
1. 正しいパスワードで入れる（`$2$` の照合と、置き換えの経路）
1. もう一度入れる（サイトがまた `$2$` に戻した後）

**検証（合否を判定する）**

- 誤ったパスワードでは入れない
- 正しいパスワードで入れる
- もう一度入れる

## RT-575.2 古い形（`$2$`）のパスワードのハッシュでも、`/token` の `grant_type=password` でトークンが出る

| | |
|---|---|
| 観点 | **この口は照合の結果を直に見ている**（`SignInManager` を通らない）。**`HasFlag(Success)` は `SuccessRehashNeeded` を含まない**ので、**古い形を「置き換えが要る」と返すようにすると、正しいパスワードでも断るところだった。****誤ったパスワードは、今までどおり `invalid_grant`。** |
| 根拠 | RFC 6749 §4.3 / #575 |
| テスト | `RT57502_古い形のハッシュでもROPCでトークンが出る` |

**手順**

1. 画面で 1 回サインインして、利用者を作らせる
1. 正しいパスワードで、access_token が出る（`$2$` の照合と、置き換えの経路）
1. もう一度、access_token が出る（サイトがまた `$2$` に戻した後）
1. 誤ったパスワードは invalid_grant

**検証（合否を判定する）**

- access_token が出る
- もう一度 access_token が出る
- 誤ったパスワードは invalid_grant

## RT-576.1 画面・API・静的ファイル・ルートに合わない要求（404）の応答の CSP に、`script-src 'self'` が付き、`'unsafe-inline'`・`'unsafe-eval'` を許さない

| | |
|---|---|
| 観点 | **`script-src 'self'` は、同じオリジンのファイルのスクリプトだけを動かす**。**インラインのスクリプト・`on*` 属性・文字列の実行（`eval` など）は動かない**ので、挿し込まれたスクリプトが動かない。**`'unsafe-inline'`・`'unsafe-eval'` を足すと、その効きが無くなる**。 |
| 根拠 | OWASP ASVS 5.0.0 3.4.3 / CSP Level 3 §6.1.10 / #576 |
| テスト | `RT57601_すべての応答のCSPでスクリプトを同じオリジンに絞る` |

**手順**

1. 画面：サインインの画面
1. API：Discovery
1. 静的ファイル：サインインの画面が読むスクリプト
1. ルートに合わない要求（404）

**検証（合否を判定する）**

- 画面（GET /Account/Login。HTTP 200）：CSP の script-src
- 画面（GET /Account/Login。HTTP 200）：'unsafe-inline'・'unsafe-eval' を許さない
- API（GET Discovery。HTTP 200）：CSP の script-src
- API（GET Discovery。HTTP 200）：'unsafe-inline'・'unsafe-eval' を許さない
- 前提：サインインの画面が、ハンドラを外のファイル（login.js）で読む
- 前提：静的ファイルが返る
- 静的ファイル（/js/multiauthsite/pages/login.js）：CSP の script-src
- 静的ファイル（/js/multiauthsite/pages/login.js）：'unsafe-inline'・'unsafe-eval' を許さない
- 404（GET /rt576-no-such-path。HTTP 404）：CSP の script-src
- 404（GET /rt576-no-such-path。HTTP 404）：'unsafe-inline'・'unsafe-eval' を許さない

## RT-576.2 CSP の `script-src 'self'` の下で、サインイン・共通の初期化・メニュー・form_post の応答・自己テストの Implicit の画面のスクリプトが動き、CSP の違反が出ない

| | |
|---|---|
| 観点 | **インラインのスクリプトと `on*` 属性は、`script-src 'self'` では動かない**。**外のファイルに出したスクリプトが動いたこと**（画面の結果）と、**ブラウザが CSP の違反を出さないこと**を見る。 |
| 根拠 | OWASP ASVS 5.0.0 3.4.3 / CSP Level 3 §6.1.10 / #576 |
| テスト | `RT57602_CSPの下で画面のスクリプトが動く` |

**手順**

1. サインインの画面を開く（CSP が付いていることを確かめる）
1. 入力してサインインのボタンを押す（login.js）
1. 共通の初期化（layout.js の load のハンドラと、Open棟梁 の common.js の setTimeout）が動く
1. メニュー（data-mpas-href）を押す
1. form_post の応答の画面が、RP の redirect_uri へ自動で送る（autosubmit.js）
1. 自己テストの Implicit の画面（implicitclient.js）
1. ここまでの画面で、CSP の違反が出ていない

**検証（合否を判定する）**

- 前提：画面の CSP に script-src 'self' が付く
- サインインの画面から移る
- Open棟梁 の初期化が動いた（Fx_AjaxProgressDialog ができる）
- baseUrl（layout.js が data-base-url で受ける）
- メニューのトップへ移る
- RP の redirect_uri へ code と state が POST で届く
- #debug にフラグメントが出る
- CSP の違反の数

**観測（判定しない）**

- 使っているブラウザ

## RT-577.1 **上流の Token の口がループバックでない http の OIDC の上流で ID 連携すると、上流が認可コードを返しても、下流の戻りはエラーの画面（HTTP 200）で、サインインしない**

| | |
|---|---|
| 観点 | **資格情報（client_secret・認可コード）を、暗号化しない接続で送らない**（Open棟梁 の部品が送らずに断る。OpenTouryo#806）。**断られたことは上流の設定の誤りなので、500 にせず、理由を残してエラーの画面にする。****以前は、部品の例外を受けず、戻りが 500 になった**（net48 は例外の画面への 302）。 |
| 根拠 | RFC 6749 §10.8 / #577 |
| テスト | `RT57701_上流のTokenの口がhttpsでなければ500にせず断る` |

**手順**

1. 管理画面で、Token の口だけをループバックでない http（http://upstream-rt577.invalid/token）にした OIDC の上流の行を足す
1. 上流でサインインしておき、下流でその上流を選んで ID 連携する
1. 下流の戻りは、Token の口へ送らずに、エラーの画面を出す

**検証（合否を判定する）**

- 上流は認可コードを返す（上流の行の認可の口とクライアントは正しい）
- 下流の戻りの状態コード（エラーの画面。以前は 500、net48 は例外の画面への 302）
- 下流にサインインしていない

## RT-577.2 **ヘッダの `crit` に、理解しない拡張を挙げた client_assertion は、署名が合っていても `invalid_client` で断る。`crit` の無い同じ形の JWT は通る**

| | |
|---|---|
| 観点 | **RFC 7515 §4.1.11 は、受け手が `crit` に挙げた拡張を理解しないなら、その JWS を無効とする（MUST）。****判定は Open棟梁 の部品の JWS の検証に在る**（OpenTouryo#813。以前は `crit` を見ずに受けていた）。 |
| 根拠 | RFC 7515 §4.1.11 / #577 |
| テスト | `RT57702_理解しないcritの在るclient_assertionは断る` |

**手順**

1. ヘッダに crit（理解しない拡張 urn:mpas:e2e:unknown）を入れた client_assertion で /revoke を呼ぶ
1. 対照：crit の無い同じ形の client_assertion で /revoke を呼ぶ

**検証（合否を判定する）**

- HTTP 401 ＋ invalid_client
- 認証が通る（HTTP 200）

## RT-577.3 ID 連携の ACS が、上流の鍵で正しく署名していても、署名の方式が RSA-SHA1（ダイジェストが SHA-1）の応答を受けない（上流：Keycloak）

| | |
|---|---|
| 観点 | **SHA-1 の署名は、衝突を作れるので受けない**（Open棟梁 の部品が、受ける署名の方式を許可リストで限るようになった。OpenTouryo#822）。**以前は、鍵が合えば方式を問わずに受けていた。** |
| 根拠 | OpenTouryo#822 / #577 |
| テスト | `RT577_3_ID連携のACSがRSA_SHA1で署名した応答を受けない` |

**手順**

1. 対照：Response を、上流の鍵で RSA-SHA256 で署名し直す
1. Response を、上流の鍵で RSA-SHA1（ダイジェストは SHA-1）で署名し直す

**検証（合否を判定する）**

- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- サインインする（テストの署名を検証できる）
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- サインインしない（RSA-SHA1 の署名は受けない。OpenTouryo#822）
- (2) 断った理由（操作ログ）が SignatureInvalid

## RT-579.1 利用者が 2 つのブラウザでサインインすると、/Manage/Sessions に 2 件（うち 1 件が「このセッション」）が出て、もう 1 件を終えると、そのブラウザのセッションだけが終わる

| | |
|---|---|
| 観点 | **利用者が、どの端末でサインインしているかを見て、個々に終えられる**。**記録を消すので、そのブラウザのチケットは次の要求で断られる**。**SecurityStamp は変えないので、いまのセッションは残る**。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.2 / #579 |
| テスト | `RT579_1_利用者が一覧からほかの端末のセッションを終える` |

**手順**

1. 2 つのブラウザでサインインする
1. 1 つ目のブラウザで一覧を開く
1. もう 1 件を終える

**検証（合否を判定する）**

- 一覧に 2 件が出る
- うち 1 件が「このセッション」
- form の最初の送信ボタンは押せない（パスワードの欄で Enter を押しても、どのセッションも終えない）
- 一覧へ戻り、終えたことを知らせる
- 2 つ目のブラウザのセッションは、次の要求で断られる
- 1 つ目のブラウザ（いまのセッション）は、サインインしたまま
- 一覧は、いまのセッションの 1 件になる

## RT-579.2 利用者が /Manage/Sessions で「ほかのすべてのセッションを終了する」を送ると、ほかのブラウザのセッションが確かめの間隔のうちに終わり、いまのセッションは残る

| | |
|---|---|
| 観点 | **乗っ取られたと思ったときに、利用者が自分で、ほかのすべての端末を締め出せる**。**SecurityStamp を変え、いまのセッションだけをサインインし直す**（管理者の `EndSessions` と同じ仕組み）。 |
| 根拠 | OWASP ASVS 5.0.0 7.4.5 / #579 |
| テスト | `RT579_2_利用者がほかのすべてのセッションを終える` |

**手順**

1. 2 つのブラウザでサインインする
1. 1 つ目のブラウザで「ほかのすべてのセッションを終了する」を送る
1. 2 つ目のブラウザのセッションが断られるまで待つ（上限 = 間隔 + 30 秒）

**検証（合否を判定する）**

- 一覧へ戻り、終えたことを知らせる
- 2 つ目のブラウザのセッションは終わる
- 1 つ目のブラウザ（いまのセッション）は、サインインしたまま

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- 断られるまでの秒数（上限まで待ったなら上限）

## RT-579.3 管理者が利用者の詳細の画面で、その利用者のセッションの一覧（2 件）から 1 件を終えると、そのブラウザのセッションだけが終わる

| | |
|---|---|
| 観点 | **管理者が、利用者の端末ごとのセッションを見て、個々に終えられる**（すべてを終えるのは `RT-568.4`）。**SecurityStamp は変えない**。 |
| 根拠 | OWASP ASVS 5.0.0 7.4.5 / #579 |
| テスト | `RT579_3_管理者が利用者のセッションを1つ終える` |

**手順**

1. 利用者が 2 つのブラウザでサインインする
1. 管理者が、利用者の詳細の画面を開く
1. 1 件を終える

**検証（合否を判定する）**

- 詳細の画面に、利用者のセッションが 2 件出る
- 一覧へ戻り、終えたことを知らせる
- 利用者の 2 つのブラウザのうち、1 つだけが終わる

## RT-579.4 利用者が /Manage/EndSession に、ほかの利用者のセッションの手がかりを送っても、その利用者のセッションは終わらない

| | |
|---|---|
| 観点 | **手がかりは、送った利用者の記録の中だけで引く**（他人の資源に触れない）。 |
| 根拠 | OWASP ASVS 5.0.0 8.2.2 / #579 |
| テスト | `RT579_4_ほかの利用者のセッションは終えられない` |

**手順**

1. 2 人がサインインし、ほかの利用者の手がかりを、その利用者の一覧から取る
1. 自分の一覧の form で、ほかの利用者の手がかりを送る

**検証（合否を判定する）**

- ほかの利用者のセッションは、サインインしたまま
- 送った利用者のセッションも、サインインしたまま

**観測（判定しない）**

- /Manage/EndSession の状態コード

## RT-579.5 利用者が /Manage/EndSession・/Manage/EndOtherSessions を、誤ったパスワードで送っても、ほかのブラウザのセッションは終わらない

| | |
|---|---|
| 観点 | **セッションを終える前に、少なくとも 1 つの要素で認証し直させる**（盗んだセッションで、正規の利用者の端末を締め出させない）。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.2 / #579 |
| テスト | `RT579_5_パスワードを確かめられなければ終えない` |

**手順**

1. 2 つのブラウザでサインインする
1. 誤ったパスワードで、もう 1 件を終える・ほかのすべてを終える
1. SecurityStamp の確かめの間隔を過ぎてから、2 つ目のブラウザを見る

**検証（合否を判定する）**

- /Manage/EndSession は、終えたことを知らせない
- /Manage/EndOtherSessions は、終えたことを知らせない
- 2 つ目のブラウザのセッションは、サインインしたまま

## RT-579.6 **STS 専用モードの配備で、/Manage/Sessions が開き、外のストアのパスワードを確かめて、ほかのブラウザのセッションを 1 つ終えられる**

| | |
|---|---|
| 観点 | **セッションは MPAS の状態**なので、STS 専用モードでも一覧して終えられる（同意の一覧と同じ）。**影の行はパスワードのハッシュを持たない**ので、パスワードを持たない利用者として断らず、外のストアで確かめる（#595）。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.2 / #579 / #595 |
| テスト | `RT57906_STS専用モードでセッションを一覧して終える` |

**手順**

1. 2 つのブラウザでサインインする
1. 1 つ目のブラウザで一覧を開き、もう 1 件を、外のストアのパスワードで終える

**検証（合否を判定する）**

- 一覧に、いまのセッションでない行が在る
- 一覧へ戻り、終えたことを知らせる
- 2 つ目のブラウザのセッションは断られる
- 1 つ目のブラウザは、サインインしたまま

## RT-579.7 1 つ目のブラウザでサインアウトせずにサインインし直しても、/Manage/Sessions には、2 つのブラウザの 2 件だけが出る

| | |
|---|---|
| 観点 | **Cookie は上書きされ、前の記録はもう使われない**ので、一覧に残さず、同時に持てる数にも数えない。**以前は、使えない記録が掃除の期限（サインインから絶対の上限 + 1 日）まで一覧に残った**（別のモデルのレビューで見つかった）。 |
| 根拠 | OWASP ASVS 5.0.0 7.5.2 / #579 |
| テスト | `RT579_7_サインインし直すと前の記録は消える` |

**手順**

1. 2 つのブラウザでサインインし、1 つ目のブラウザでサインアウトせずにサインインし直す
1. 2 つ目のブラウザで一覧を開く

**検証（合否を判定する）**

- 一覧は 2 件（サインインし直す前の記録は出ない）

## RT-582.1 **ホストの下流が、STS 専用モードの上流と OIDC で連携し、外のストアの利用者として下流にサインインできる。2 回目の連携でも、下流の同じ利用者になる**

| | |
|---|---|
| 観点 | **STS 専用モードは、既存の利用者のストアを連携するだけの上流**（ハイブリッド IdP の上流）として使う。**上流の利用者は外のストア（`IExternalUserDirectory`）で引き、`sub` は変わらない**（#595）ので、**下流は 2 回目の連携でも、同じ上流の利用者（iss と sub）を同じ下流の利用者に結び付ける** |
| 根拠 | OIDC Core 1.0 §3.1 / #582 / #595 |
| テスト | `RT58201_STS専用モードの上流とOIDCで連携できる` |

**手順**

1. 下流の管理画面で、STS 専用モードの上流（https://localhost:44309）の oidc の行を足す
1. 上流で、外のストアの利用者（stsonly の管理者。値は出さない）でサインインしておき、下流でその上流を選んで連携する
1. 別のブラウザで、もう一度サインインして連携する

**検証（合否を判定する）**

- 上流は認可コードを返す
- 下流にサインインできている
- 下流にサインインした利用者は、上流の外のストアの利用者（メアドが同じ）
- 上流は認可コードを返す
- 下流にサインインできている
- 2 回目の連携でも、下流の同じ利用者になる

## RT-582.2 **ホストの下流が、STS 専用モードの上流と SAML2 で連携し、外のストアの利用者として下流にサインインできる。2 回目の連携でも、下流の同じ利用者になる**

| | |
|---|---|
| 観点 | **SAML2 の ID 連携も、STS 専用モードの上流で成り立つ**（上流は IdP の役で Assertion を返し、下流は SP の役で受ける）。**NameID と属性は、外のストアの利用者の値** |
| 根拠 | SAML Profiles §4.1 / #582 / #595 |
| テスト | `RT58202_STS専用モードの上流とSAML2で連携できる` |

**手順**

1. 下流の管理画面で、STS 専用モードの上流（https://localhost:44309）の saml2 の行を足す
1. 上流で、外のストアの利用者（stsonly の管理者。値は出さない）でサインインしておき、下流でその上流を選んで連携する
1. 別のブラウザで、もう一度サインインして連携する

**検証（合否を判定する）**

- 上流の SSO へ送られる
- 下流にサインインできている
- 下流にサインインした利用者は、上流の外のストアの利用者（メアドが同じ）
- 上流の SSO へ送られる
- 下流にサインインできている
- 2 回目の連携でも、下流の同じ利用者になる

## RT-582.3 **STS 専用モードの配備では、管理者でサインインしても、利用者の登録・属性の編集・利用者とロールと上流の管理の画面が開かない。同意の記録の画面は開く**

| | |
|---|---|
| 観点 | **利用者の属性は外のストアが持つ**ので、**MPAS の画面から利用者を作る・属性を変える・管理する口を閉じる**（`EnableSignupProcess`・`EnableEditingOfUserAttribute`・`EnableAdministrationOfUsersAndRoles` が 3 つとも false）。**同意の記録は MPAS が持つ状態**（#595 の影の行の子の表）なので、利用者が見て取り消せる |
| 根拠 | 設計：13_CONFIGURATION.md の STS 専用モード / #582 |
| テスト | `RT58203_STS専用モードでは登録と属性の編集と管理の画面が開かない` |

**手順**

1. 管理者でサインインし、閉じた画面を開く
1. 同意の記録の画面は開く

**検証（合否を判定する）**

- /Account/Register は開かない
- /Manage/Index は開かない
- /Manage/ChangeUserName は開かない
- /Manage/ChangeEmail は開かない
- /Manage/ChangePassword は開かない
- /Manage/SetPassword は開かない
- /Manage/AddPhoneNumber は開かない
- /Manage/ManageLogins は開かない
- /UsersAdmin は開かない
- /RolesAdmin は開かない
- /IdFederationAdmin は開かない
- /SoftwareStatementAdmin は開かない
- /Manage/ConsentGrants は開く

**観測（判定しない）**

- /Account/Register の応答
- /Manage/Index の応答
- /Manage/ChangeUserName の応答
- /Manage/ChangeEmail の応答
- /Manage/ChangePassword の応答
- /Manage/SetPassword の応答
- /Manage/AddPhoneNumber の応答
- /Manage/ManageLogins の応答
- /UsersAdmin の応答
- /RolesAdmin の応答
- /IdFederationAdmin の応答
- /SoftwareStatementAdmin の応答

## RT-582.4 **STS 専用モードの上流が出す id_token と UserInfo の利用者の値（メアド・`preferred_username`）は、外のストアの利用者の値。ROPC も外のストアのパスワードで確かめる**

| | |
|---|---|
| 観点 | **利用者の属性とパスワードは外のストアが持つ**（`IExternalUserDirectory`。既定の実装は設定の管理者を返す）。**影の行（MPAS の `Users` の行）はパスワードのハッシュを持たない**ので、**ROPC も外のストアで確かめる** |
| 根拠 | OIDC Core 1.0 §5.3.2 / RFC 6749 §4.3.2 / #582 / #595 |
| テスト | `RT58204_STS専用モードのトークンとUserInfoは外のストアの利用者の値` |

**手順**

1. 管理者でサインインし、認可コードの経路で id_token と access_token を取る
1. UserInfo の利用者の値を、外のストアの値と比べる（値は出さない）
1. ROPC で、外のストアのパスワードを確かめる

**検証（合否を判定する）**

- UserInfo の sub は、id_token の sub と同じ
- UserInfo の email は、外のストアのメアド
- UserInfo の preferred_username は、外のストアの利用者名
- 誤ったパスワードの ROPC は断られる（invalid_grant）
- 正しいパスワードの ROPC は access_token を出す

**観測（判定しない）**

- UserInfo の email_verified

## RT-584.1 アクセス トークン（認可コード・更新・client_credentials・Implicit）に、client_id（要求したクライアント）と scope（空白区切りの文字列）が入り、独自の scopes は入らない。id_token には client_id・scope が入らない

| | |
|---|---|
| 観点 | **RFC 9068 §2.2 は client_id を REQUIRED、§2.2.3 は要求に scope があれば scope（空白区切り。RFC 8693 §4.2）を SHOULD とする。****以前は client_id が無く、範囲は独自の scopes（配列）だけだった**ので、RFC 9068 に沿った資源サーバはクライアントを特定できなかった。**#589 で独自の scopes を消し、範囲は scope だけで持つ。****トークンを作る経路は 2 つ**（クレームから作る：Implicit・client_credentials、預けた payload から作る：認可コード・更新）なので、両方で測る。 |
| 根拠 | RFC 9068 §2.2 / RFC 9068 §2.2.3 / #584 / #589 |
| テスト | `RT58401_アクセストークンにclient_idとscopeが入る` |

**手順**

1. 認可コード フローでトークンを取る（scope=openid email）
1. refresh_token で更新する
1. client_credentials でトークンを取る（scope=profile）
1. Implicit（response_type=id_token token、scope=openid email）でトークンを取る

**検証（合否を判定する）**

- [認可コード] **client_id は、要求したクライアント**（RFC 9068 §2.2）
- [認可コード] **scope は文字列**（RFC 9068 §2.2.3）
- [認可コード] scope は空でない
- [認可コード] **独自の scopes は入らない**（#589）
- [更新] **client_id は、要求したクライアント**（RFC 9068 §2.2）
- [更新] **scope は文字列**（RFC 9068 §2.2.3）
- [更新] scope は空でない
- [更新] **独自の scopes は入らない**（#589）
- [client_credentials] **client_id は、要求したクライアント**（RFC 9068 §2.2）
- [client_credentials] **scope は文字列**（RFC 9068 §2.2.3）
- [client_credentials] scope は空でない
- [client_credentials] **独自の scopes は入らない**（#589）
- [Implicit] **client_id は、要求したクライアント**（RFC 9068 §2.2）
- [Implicit] **scope は文字列**（RFC 9068 §2.2.3）
- [Implicit] scope は空でない
- [Implicit] **独自の scopes は入らない**（#589）
- id_token には client_id・scope・scopes が入らない（id_token は変えない）

## RT-584.2 照会（/introspect）の応答に、scope（空白区切りの文字列）と client_id（トークンを出したクライアント）が返り、独自の scopes は返らない

| | |
|---|---|
| 観点 | **RFC 7662 §2.2 は、範囲を scope（RFC 6749 §3.3 の空白区切り）、トークンを要求したクライアントを client_id で返すとする（どちらも OPTIONAL）。****以前は範囲を独自の scopes で返し、client_id を返していなかった**ので、RFC 7662 に沿った資源サーバは範囲もクライアントも読めなかった。**#589 で独自の scopes を消した。** |
| 根拠 | RFC 7662 §2.2 / #584 / #589 |
| テスト | `RT58402_照会の応答にscopeとclient_idが返る` |

**手順**

1. 認可コード フローで access_token を得る（scope=openid email）
1. 発行先の資格情報で、POST /introspect に token と token_type_hint=access_token を送る

**検証（合否を判定する）**

- **scope が空白区切りの文字列で返る**
- scope の値は、トークンの scope と同じ
- **client_id は、トークンを出したクライアント**
- **独自の scopes は返らない**（#589）

## RT-585.1 認証アプリのコードは、今の刻みの前後 1 刻みだけで受ける

| | |
|---|---|
| 観点 | **TOTP の寿命は 30 秒以内（6.5.5）。** **以前は部品の既定のまま前後 2 刻みを受け、コードが最長でおよそ 150 秒通った。** **後ろへ 1 刻みは送る間の遅れのため（RFC 6238 §5.2）、前へ 1 刻みは端末の時計のずれのために受ける。** |
| 根拠 | OWASP ASVS 5.0.0 6.5.5 / RFC 6238 §5.2 / #585 |
| テスト | `RT58501_認証アプリのコードは前後1刻みだけで受ける` |

**手順**

1. 2 刻み前（60 秒前）のコードでサインインする
1. 2 刻み後（60 秒後）のコードでサインインする
1. 1 刻み後（30 秒後）のコードでサインインする

**検証（合否を判定する）**

- (1) 2 刻み前（60 秒前）のコード : 断られる
- (2) 2 刻み後（60 秒後）のコード : 断られる
- (3) 1 刻み後（30 秒後）のコード : 通る

## RT-587.1 まったく同じ署名した要求を同時に送ると、使い切りの確かめを通るのは 1 つだけ

| | |
|---|---|
| 観点 | **CIBA Core §7.1.1 は jti を、署名した認証要求の一意な識別子とする。** **以前は記録を読んでから書いていた**ので、同時に届いた同じ要求が、どれも「まだ使われていない」と判定されえた（通った要求の数だけ、利用者に通知が届く）。**一度の書き込みで決め、記録できた 1 つだけを通す**。 |
| 根拠 | CIBA Core §7.1.1 / #587 |
| テスト | `RT58701_同時に送った同じ要求は1つだけ通る` |

**手順**

1. 1 つの署名した要求を作り、同時に 8 本送る（client_assertion はそれぞれ新しく作る）

**検証（合否を判定する）**

- 使い切りの確かめを通った（unknown_user_id）のは 1 本
- ほかは使用済みとして断られる（invalid_request）

**観測（判定しない）**

- 応答のエラーの内訳

## RT-587.2 あるクライアントが使った jti を、ほかのクライアントが自分の要求に使っても断られず、同じクライアントの 2 回目は断られる

| | |
|---|---|
| 観点 | **jti の値はクライアントが決める。** **以前は jti だけを記録の鍵にしていた**ので、ほかのクライアントが同じ値を先に使うと、そのクライアントの要求を断らせられた。**記録の鍵を iss と jti の組にする**（client_assertion・DPoP の証明の記録と同じ考え方）。 |
| 根拠 | CIBA Core §7.1.1 / #587 |
| テスト | `RT58702_ほかのクライアントの同じjtiでは塞がれない` |

**手順**

1. FAPI_CIBA_Client が、その jti の要求を送る
1. TestClient4_4 が、同じ jti の自分の要求を送る
1. TestClient4_4 が、同じ jti の要求をもう一度送る（新しく署名し直す）

**検証（合否を判定する）**

- (1) 通る（unknown_user_id）
- (2) 塞がれずに通る（unknown_user_id）
- (3) 使用済みとして断られる（invalid_request）

## RT-588.1 アクセス トークン（認可コード・更新・client_credentials・Implicit）は、ヘッダの alg が none でない署名で typ が at+jwt、ペイロードに iss（この認可サーバの issuer）・exp・aud・sub・iat・jti が入る

| | |
|---|---|
| 観点 | **RFC 9068 §2.1 は署名を MUST・alg=none を MUST NOT、typ に at+jwt を MUST、§2.2 は iss・exp・aud・sub・client_id・iat・jti を REQUIRED とする。**client_id は RT-584.1 が測るので、ここでは残りを測る。**トークンを作る経路は 2 つ**（クレームから作る：Implicit・client_credentials、預けた payload から作る：認可コード・更新）なので、両方で測る。**aud は client_id を入れる設計**（#288）なので、在ることだけを確かめ、値は観測にする。 |
| 根拠 | RFC 9068 §2.1 / RFC 9068 §2.2 / REQ-RFC9068-2.1-1 / REQ-RFC9068-2.2-1 / #588 |
| テスト | `RT58801_アクセストークンにRFC9068の必須のクレームが入る` |

**手順**

1. 認可コード フローでトークンを取る（scope=openid email）
1. refresh_token で更新する
1. client_credentials でトークンを取る（scope=profile）
1. Implicit（response_type=id_token token、scope=openid email）でトークンを取る

**検証（合否を判定する）**

- [認可コード] **ヘッダの alg は none でない**（RFC 9068 §2.1）
- [認可コード] **署名が在る**（3 つ目の区切りが空でない）
- [認可コード] **typ は at+jwt**（RFC 9068 §2.1）
- [認可コード] **iss は、この認可サーバの issuer**
- [認可コード] **exp と iat が数で在り、exp は iat より後**
- [認可コード] **aud が在る**
- [認可コード] **sub が在る**
- [認可コード] **jti が在る**
- [更新] **ヘッダの alg は none でない**（RFC 9068 §2.1）
- [更新] **署名が在る**（3 つ目の区切りが空でない）
- [更新] **typ は at+jwt**（RFC 9068 §2.1）
- [更新] **iss は、この認可サーバの issuer**
- [更新] **exp と iat が数で在り、exp は iat より後**
- [更新] **aud が在る**
- [更新] **sub が在る**
- [更新] **jti が在る**
- [client_credentials] **ヘッダの alg は none でない**（RFC 9068 §2.1）
- [client_credentials] **署名が在る**（3 つ目の区切りが空でない）
- [client_credentials] **typ は at+jwt**（RFC 9068 §2.1）
- [client_credentials] **iss は、この認可サーバの issuer**
- [client_credentials] **exp と iat が数で在り、exp は iat より後**
- [client_credentials] **aud が在る**
- [client_credentials] **sub が在る**
- [client_credentials] **jti が在る**
- [Implicit] **ヘッダの alg は none でない**（RFC 9068 §2.1）
- [Implicit] **署名が在る**（3 つ目の区切りが空でない）
- [Implicit] **typ は at+jwt**（RFC 9068 §2.1）
- [Implicit] **iss は、この認可サーバの issuer**
- [Implicit] **exp と iat が数で在り、exp は iat より後**
- [Implicit] **aud が在る**
- [Implicit] **sub が在る**
- [Implicit] **jti が在る**
- **jti は、4 つのトークンですべて違う**（RFC 7519 §4.1.7 の一意な識別子）

**観測（判定しない）**

- [認可コード] aud の値（client_id を入れる設計。#288）
- [更新] aud の値（client_id を入れる設計。#288）
- [client_credentials] aud の値（client_id を入れる設計。#288）
- [Implicit] aud の値（client_id を入れる設計。#288）

## RT-588.2 資源の口（/userinfo）は、この認可サーバの RS256 の鍵で署名し直した access_token のうち、中身がそのままのものは通し、iss を変えたものと、exp を過去にしたものは 401 と error="invalid_token" で断る。ほかの鍵で署名したもの（ヘッダの kid はこの認可サーバの鍵のまま）も断る

| | |
|---|---|
| 観点 | **RFC 9068 §4 は、資源サーバに、認可サーバの鍵で署名を確かめ、issuer と iss の完全な一致、今が exp より前であることを確かめ、どれかに失敗したら invalid_token で断ることを求める**（MUST）。**署名が正しくても、中身で断ることを測る**ので、この認可サーバの鍵（同梱のテスト用の鍵）で署名し直す。**中身を変えずに署名し直したものが通ることを対照にする**（断る理由が、署名ではなく中身であることを確かめる）。 |
| 根拠 | RFC 9068 §4 / RFC 6750 §3.1 / REQ-RFC9068-4-3 / REQ-RFC9068-4-7 / REQ-RFC9068-4-8 / #588 |
| テスト | `RT58802_資源の口はissの違うトークンと期限の過ぎたトークンを断る` |

**手順**

1. 認可コード フローで access_token を取る（scope=openid email）
1. 中身を変えずに署名し直したものを送る（対照）
1. iss を別の値にして署名し直したものを送る
1. exp を過去（2 分前。iat は 10 分前）にして署名し直したものを送る
1. 中身を変えずに、ほかの鍵（テスト用の RP の RS256 の鍵）で署名したものを送る（ヘッダの kid はこの認可サーバの鍵のまま）

**検証（合否を判定する）**

- **中身がそのままなら通る**（署名し直した鍵を、資源の口が受ける）
- **iss の違うトークンは 401**
- **iss の違うトークンは、WWW-Authenticate に error="invalid_token"**
- **期限の過ぎたトークンは 401**
- **期限の過ぎたトークンは、WWW-Authenticate に error="invalid_token"**
- **ほかの鍵で署名したトークンは 401**
- **ほかの鍵で署名したトークンは、WWW-Authenticate に error="invalid_token"**

**補足**

- **署名し直す鍵は、この認可サーバの RS256 の鍵そのもの**（構成ファイルの `RsaPfxFilePath`。RT-571.2 と同じ）。**署名は正しい**ので、(3)・(4) を断る理由は、`iss` と `exp` の確かめだけである。(5) は、署名の形は正しいが、この認可サーバの鍵ではない（RFC 9068 §4：資源サーバは認可サーバの鍵を使う）。

## RT-590.1 トークンの照会（`/introspect`）の応答に、OIDC の `nonce` を返さない（access_token・refresh_token）

| | |
|---|---|
| 観点 | **`nonce` は OIDC の認可要求・ID トークンに結び付く値で、照会の応答の項目ではない**（RFC 7662 §2.2 は独自の項目を認めるが、`nonce` は照会のために持つ値ではない）。**以前は、検証で積んだクレームを全部写し、`nonce` を返していた。** **写す名前を RFC 7662 §2.2 の一覧に限っても、ほかの項目は残り、一覧の外の項目は出ない。** |
| 根拠 | 設計：CmnEndpoints.IntrospectionClaimNames の remarks / #590 |
| テスト | `RT59001_照会の応答にnonceを返さない` |

**手順**

1. nonce を付けた認可コードのフローで、access_token と refresh_token を得る
1. 発行先の資格情報で、access_token を照会する
1. 発行先の資格情報で、refresh_token を照会する

**検証（合否を判定する）**

- access_token : active が true
- access_token : nonce が無い（以前は返った）
- access_token : 今まで返していた項目が残る（iss・aud・exp・iat・nbf・jti・token_type・scope・client_id）
- access_token : 一覧の外の項目が出ない
- refresh_token : active が true
- refresh_token : nonce が無い（以前は返った）
- refresh_token : 今まで返していた項目が残る（iss・aud・scope・client_id）
- refresh_token : 一覧の外の項目が出ない

**観測（判定しない）**

- access_token : 返った項目
- refresh_token : 返った項目

## RT-594.1 **STS 専用モードの配備で、管理者のメアドでも利用者名でもサインインでき、誤ったパスワードでは入れない**

| | |
|---|---|
| 観点 | **STS 専用モードの利用者の引き方（`FindById`・`FindByName`・`FindByEmail`）が、同じ利用者を返す。****以前は、メアドでは 500（`FindByEmail` が例外を投げた）、利用者名ではサインインの失敗（`FindByName` がメアドとしか比べなかった）で、誰もサインインできなかった** |
| 根拠 | #594 / #151 |
| テスト | `RT59401_STS専用モードでメアドでも利用者名でもサインインできる` |

**手順**

1. 管理者のメアド（`AdministratorUID`）でサインインする（値は出さない）
1. 管理者の利用者名（`AdministratorUID` の `@` の前）でサインインする
1. 対照：メアドと誤ったパスワードでは入れない

**検証（合否を判定する）**

- メアドでサインインできる
- サインインの後、保護された画面でサインインの画面へ戻されない
- 利用者名でサインインできる
- サインインの後、保護された画面でサインインの画面へ戻されない
- 誤ったパスワードではサインインできない

## RT-595.1 **STS 専用モードの配備で、サインインし直しても `sub` が変わらず、同意の記録が残る**

| | |
|---|---|
| 観点 | **`sub` は利用者の変わらない識別子**（iss と組で、RP が頼れる唯一の識別子）。**以前は、STS 専用モードの利用者を引くたびに新しい Id で作り直したので、サインインのたびに `sub` が変わり、同意も毎回求めた** |
| 根拠 | OIDC Core 1.0 §5.7 / #595 |
| テスト | `RT59501_STS専用モードでサインインし直してもsubが変わらない` |

**手順**

1. サインインし、認可コードの経路で id_token を取る
1. 別のクライアント（別のブラウザ）でサインインし直し、もう一度 id_token を取る

**検証（合否を判定する）**

- 2 回目の認可では、同意の画面を出さない（1 回目の同意の記録が残る）
- 2 回の id_token の `sub` が同じ

## RT-595.2 **STS 専用モードの配備で、誤ったパスワードを続けて送ると、正しいパスワードでも入れなくなる**

| | |
|---|---|
| 観点 | **総当たりへの備え（ロックアウト）が、STS 専用モードでも効く。****以前は、STS 専用モードの利用者の失敗の数えを保管しなかったので、何回誤っても、次の正しいパスワードで入れた** |
| 根拠 | OWASP ASVS 5.0.0 6.3.1 / #595 |
| テスト | `RT59502_STS専用モードでロックアウトが効く` |

**手順**

1. 誤ったパスワードを 5 回送る
1. 正しいパスワードでサインインする
1. ロックアウトの時間が過ぎてから、正しいパスワードでサインインする

**検証（合否を判定する）**

- ロックアウトの間は、正しいパスワードでも入れない
- ロックアウトの時間が過ぎれば、正しいパスワードで入れる

**観測（判定しない）**

- ロックアウトまでの失敗の回数
- ロックアウトの時間（秒）

## RT-595.3 **STS 専用モードの配備で、サインアウトの後、写した認証 Cookie が断られる。サインアウトの前の refresh_token は使えるまま**

| | |
|---|---|
| 観点 | **サインアウトで、サーバの側でもその端末のセッションを終える**（セッションの記録を消す。#579。#559 から #579 までは SecurityStamp を変えていた）。**refresh_token は、ブラウザのセッションと切り離して扱う**（人の判断。#579。SecurityStamp を変える操作で失効する）。**以前は、STS 専用モードの利用者の状態を保管しなかったので、写した Cookie がサインアウトの後も通った** |
| 根拠 | OWASP ASVS 5.0.0 7.4.1 / #595 / #559 / #579 |
| テスト | `RT59503_STS専用モードでサインアウトでセッションが終わる` |

**手順**

1. サインインして refresh_token を取り、認証 Cookie を別のクライアントへ写す
1. サインアウトする
1. 写した Cookie が断られるまで待つ（上限 = 間隔 + 20 秒）
1. サインアウトの前に出した refresh_token で更新する

**検証（合否を判定する）**

- サインアウトの前に写した認証 Cookie は、サインインした状態として通らない
- サインアウトの前の refresh_token は使えるまま（その端末のセッションだけを終える。#579）

**観測（判定しない）**

- SecurityStamp の確かめの間隔（秒）
- 断られるまでの秒数（上限まで待ったなら上限）

## RT-596.1 **STS 専用モードの配備で、GDPR の個人データの削除は 500 にならず、MPAS が持つ分（影の行と、同意などの子の表）を消す。外のストアの利用者は残り、サインインし直せる**

| | |
|---|---|
| 観点 | **MPAS は、外のストアの利用者の状態を、影の行と子の表に持つ**（#595）ので、**その個人データを利用者が消せる**。**外のストアの利用者は、外のストアの管理者が扱う**ので消さない。**消した後は SecurityStamp が新しくなる**ので、以前のセッションと refresh_token は通らない。**以前は、STS 専用モードで利用者の削除を止めていたので、500 になった** |
| 根拠 | #596 / #595 |
| テスト | `RT59601_STS専用モードでGDPRの個人データを削除できる` |

**手順**

1. サインインして同意し、id_token と refresh_token を取り、認証 Cookie を別のクライアントへ写す
1. GDPR の画面で、個人データの削除を押す
1. 写した Cookie が断られるまで待つ（上限 = 間隔 + 20 秒）
1. 外のストアの利用者は残るので、サインインし直せる。同意の記録は消えたので、同意を求め直す。sub は変わらない

**検証（合否を判定する）**

- 削除は 500 にならず、ホームへ戻る（削除できた）
- 削除の後は、サインアウトしている
- 削除の前に写した認証 Cookie は、サインインした状態として通らない
- 削除の前の refresh_token は断られる（invalid_grant）
- サインインし直した後の認可では、同意を求め直す（同意の記録が消えた）
- sub は変わらない（外のストアの識別子が同じ）

## RT-597.1 ID 連携の ACS が、ほかの SAML の実装で署名の検証を越えられた型の応答（知らない鍵・ほかの上流の鍵・HMAC・DigestValue のコメント・参照が 2 つ・根が 2 つ）で、サインインしない（上流：Keycloak）

| | |
|---|---|
| 観点 | **検証に使う鍵は、上流の設定の鍵だけ**（応答の `KeyInfo` の鍵・ほかの上流の鍵では通らない）。**署名の方式は、公開鍵の方式（RSA）だけ**（HMAC で、公開の値を鍵に使わない）。**ダイジェストは `DigestValue` の文字列の全体で照らし**、**署名の参照は 1 つだけ**、**根が 2 つの文字列は読まない** |
| 根拠 | SAML Core 5.4.2 / #291 / #597 |
| テスト | `RT597_1_ID連携のACSがほかの実装で署名の検証を越えた型の応答を受けない` |

**手順**

1. 対照：Response を、上流の鍵で署名し直す
1. どこにも登録していない鍵で署名し、その証明書を KeyInfo に入れる（xml-crypto GHSA-2xp3-57p7-qf4v・pysaml2 GHSA-5p3x-r448-pc62）
1. ほかの上流の鍵で署名する（その証明書を KeyInfo に入れる）（Sustainsys.Saml2 GHSA-fv2h-753j-9g39）
1. HMAC-SHA256 で、上流の証明書（公開の値）を鍵にして署名する（xml-crypto GHSA-c27r-x354-4m68）
1. 上流の鍵で署名した後に NameID を替え、DigestValue を「替えた後のダイジェストのコメント」＋「元のダイジェスト」にする（xml-crypto GHSA-x3m8-899r-f7c3）
1. 上流の鍵で、参照を 2 つ（Response と Assertion）持つ署名で署名する（xml-crypto GHSA-9p8x-f768-wp2g）
1. 上流の鍵で署名した応答の後ろに、2 つ目の根の要素を足す（node-saml GHSA-5p8w-2mvw-38pv・passport-saml GHSA-m974-647v-whv7）

**検証（合否を判定する）**

- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (1) サインインする（テストの署名を検証できる）
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (2) サインインしない
- (2) 断った理由（操作ログ）が SignatureInvalid
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (3) サインインしない
- (3) 断った理由（操作ログ）が SignatureInvalid
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (4) サインインしない
- (4) 断った理由（操作ログ）が SignatureInvalid
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (5) サインインしない
- (5) 断った理由（操作ログ）が SignatureInvalid
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (6) サインインしない
- (6) 断った理由（操作ログ）が SignatureInvalid
- ACS が例外にしない（500・例外のエラー画面へのリダイレクトにしない）
- (7) サインインしない
- (7) 断った理由（操作ログ）が Unreadable

## RT-597.2 動的登録の口（registration_endpoint）も、DPoP に縛ったトークンを、正しい証明でだけ受ける（Bearer で出す・証明なしは 401 で、登録しない）

| | |
|---|---|
| 観点 | **Duende IdentityServer は、プロトコルの口では縛りを確かめていたが、ローカル API の口の認証が `cnf` を確かめず、漏れた DPoP のトークンを鍵なしで使えた**（GHSA-v9xq-2mvm-x8xc）。**MPAS も、トークンを受ける口ごとに縛りの確かめを呼んでいる**（`/userinfo` は `RT-311.6`、`/TestResource` は `RT-425.2` が測る）ので、**ほかの口（動的登録）でも測る**。 |
| 根拠 | RFC 9449 §7.1 / RFC 7591 §3 / #597 |
| テスト | `RT59702_動的登録の口もDPoPに縛ったトークンを正しい証明でだけ受ける` |

**手順**

1. 専用 scope を持つクライアントを登録し、client_credentials で、DPoP の証明を添えてトークンを取る
1. Bearer で出す（証明なし。GHSA-v9xq-2mvm-x8xc の型）
1. DPoP スキームだが、証明が無い
1. 別の鍵（RSA）で署名した証明
1. （対照）トークンを縛った鍵の、正しい証明なら登録できる

**検証（合否を判定する）**

- Bearer で出すと 401
- Bearer で出すと登録しない
- 証明が無ければ 401
- 証明が無ければ登録しない
- 別の鍵の証明なら 401
- 正しい証明なら 201

## RT-597.3 サインインの画面の ReturnUrl に外の URL（絶対 URI・//host・/\host・\\host・制御文字を挟んだ /\t/host・~//host・~/\host）を入れても、サインインの後にそこへ送らない

| | |
|---|---|
| 観点 | **Duende IdentityServer は、ローカルの URL かを確かめる関数が、外の URL をローカルと判定し、サインインの画面の後に第三者のサイトへ送った**（GHSA-ff4q-64jc-gx98。回避の手立てとして `IsLocalUrl` を挙げる）。**MPAS の両版は `Url.IsLocalUrl` で確かめる**（ローカルでなければ Home）。**ブラウザは URL の中のタブ・改行を捨て、`\` を `/` と読む**ので、`Location` の生の値で見る。**サインインに失敗する送信は `RT-488.16` が測る**ので、ここでは成功させる。 |
| 根拠 | RFC 9700 §4.11.1 / OWASP ASVS 5.0.0 3.7.2 / #597 |
| テスト | `RT59703_サインインの後に外の戻り先へ送らない` |

**手順**

1. ReturnUrl = https://evil597.example/597 でサインインする
1. ReturnUrl = //evil597.example/597 でサインインする
1. ReturnUrl = /\evil597.example/597 でサインインする
1. ReturnUrl = \\evil597.example/597 でサインインする
1. ReturnUrl = /\t/evil597.example/597 でサインインする
1. ReturnUrl = ~//evil597.example/597 でサインインする
1. ReturnUrl = ~/\evil597.example/597 でサインインする

**検証（合否を判定する）**

- ReturnUrl = https://evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = //evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = /\evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = \\evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = /\t/evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = ~//evil597.example/597 : 外のサイトへ送らない
- ReturnUrl = ~/\evil597.example/597 : 外のサイトへ送らない

## RT-597.4 引けない request_uri（この OP の urn: だが預けていない）・外部の request_uri の認可要求に、登録していない redirect_uri を付けても、そこへ送らず、エラー画面にする

| | |
|---|---|
| 観点 | **Spring Authorization Server は、認可エンドポイントで `request_uri` を十分に確かめず、誤った `request_uri` と確かめていない `redirect_uri` の要求で、任意のサイトへ送った**（GHSA-4r8w-73jc-3m7q）。**MPAS は、`request_uri` を引けなければ、`redirect_uri` を照合する前に断り、RP へ返さずエラー画面にする**（#362）。**使い切った `request_uri` は `RT-188.4`・`RT-413.2`、外部の `request_uri` は `RT-362.1` が測るが、どれも登録した `redirect_uri` で送っていた**ので、攻撃者の `redirect_uri` で測る。 |
| 根拠 | OIDC Core 1.0 §3.1.2.6 / RFC 9126 §4 / RFC 6749 §4.1.2.1 / #362 / #597 |
| テスト | `RT59704_引けないrequest_uriの要求はクエリのredirect_uriへ送らない` |

**手順**

1. 引けない request_uri（この OP の urn:） ＋ redirect_uri=https://evil597.example/cb597 で認可を要求する
1. 外部の request_uri ＋ redirect_uri=https://evil597.example/cb597 で認可を要求する

**検証（合否を判定する）**

- 引けない request_uri（この OP の urn:） : 攻撃者の redirect_uri へ送らない
- 引けない request_uri（この OP の urn:） : RP へ返さず、エラー画面にする（#362）
- 外部の request_uri : 攻撃者の redirect_uri へ送らない
- 外部の request_uri : RP へ返さず、エラー画面にする（#362）

## RT-597.5 パスワードの変更（/Manage/ChangePassword）は、今のパスワードが違えば断り、パスワードは変わらない

| | |
|---|---|
| 観点 | **Keycloak は、パスワードの変更で今のパスワードを確かめなかった**（GHSA-xf46-8vvp-4hxx）。**MPAS は今のパスワードを確かめる（`ChangePasswordAsync`）が、違うときに断ることを測るテストが無かった**（THR-ASVS-6.2.3）。 |
| 根拠 | OWASP ASVS 5.0.0 6.2.3 / #597 |
| テスト | `RT59705_パスワードの変更は今のパスワードが違えば断る` |

**手順**

1. 誤った今のパスワードで、新しいパスワードを送る
1. 新しいパスワードではサインインできず、今のパスワードでできる

**検証（合否を判定する）**

- 変更の画面を出し直す（入力欄が残る）
- 新しいパスワードでは入れない
- 今のパスワードで入れる

## RT-597.6 動的登録の口（registration_endpoint）は、失効させたアクセス トークンと、崩れた Authorization ヘッダを 401 で断り、登録しない

| | |
|---|---|
| 観点 | **Keycloak の動的登録の口は、失効させたトークンを受け**（GHSA-v436-q368-hvgg）、**崩れた `Authorization: Bearer` で 500 になった**（GHSA-cpf7-j4cf-vqx4）。**MPAS は、アクセス トークンの検証（`CmnAccessToken.VerifyAccessToken`）で失効を見る**が、**失効の後に使えないことは `/userinfo` 側（`EX-2.1`）で、崩れたヘッダは `/userinfo`（`RT-488.8`）で測っていた**ので、この口でも測る。 |
| 根拠 | RFC 7009 §2 / RFC 7591 §3 / RFC 6750 §3.1 / #597 |
| テスト | `RT59706_動的登録の口は失効させたトークンと崩れたAuthorizationを断る` |

**手順**

1. 専用 scope を持つクライアントを登録し、client_credentials でトークンを 2 つ取る
1. 1 つ目のトークンを /revoke で失効させる
1. 失効させたトークンで登録する（GHSA-v436-q368-hvgg の型）
1. 崩れた Authorization ヘッダで登録する（GHSA-cpf7-j4cf-vqx4 の型）
1. （対照）失効させていないトークンなら登録できる

**検証（合否を判定する）**

- 失効させたトークンは 401
- 失効させたトークンでは登録しない
- Bearer だけ : 401（500 にしない）
- Bearer だけ : 登録しない
- Bearer の後の空白が 2 つ : 401（500 にしない）
- Bearer の後の空白が 2 つ : 登録しない
- JWT でない値 : 401（500 にしない）
- JWT でない値 : 登録しない
- 知らない方式 : 401（500 にしない）
- 知らない方式 : 登録しない
- 失効させていないトークンなら 201

## RT-597.7 利用者の管理の画面（/Manage/*）の応答に、Cache-Control: no-store が付く

| | |
|---|---|
| 観点 | **Keycloak は、サインアウトした前の利用者の個人の情報が、次の利用者に見えた**（GHSA-8xj2-47xw-q78c）。**共用の端末で「戻る」を押すと、ブラウザが保管した画面が出る。** **MPAS の両版は `no-store` を付けている**が、測るテストが無かった。 |
| 根拠 | OWASP ASVS 5.0.0 14.3.2 / RFC 9111 §5.2.2.5 / #597 |
| テスト | `RT59707_利用者の画面はブラウザに保管させない` |

**検証（合否を判定する）**

- /Manage/Index : Cache-Control に no-store
- /Manage/ChangePassword : Cache-Control に no-store

## RT-597.8 パスワードのリセットのリンク（code）でリセットした後、同じリンクでもう一度リセットしても、パスワードは変わらない

| | |
|---|---|
| 観点 | **Keycloak は、使い切りの記録を消させて、使ったアクション トークン（リセットのリンク）を使い回せた**（GHSA-rx66-hj7g-28h7）。**MPAS のリセットの code は、利用者の管理の部品のトークンで、リセットすると SecurityStamp が変わるので、同じ code はもう通らない。** **1 回目が通ることは `RT-294.27`、誤った code は `RT-294.33` が測るが、使った code の 2 回目は測っていなかった。** |
| 根拠 | OWASP ASVS 5.0.0 6.4.1 / #597 |
| テスト | `RT59708_使ったリセットのリンクはもう一度は使えない` |

**手順**

1. パスワードの失念を送り、リセットのメールを読む
1. リンクを踏んで、1 回目のリセットをする
1. 同じ code で、もう一度リセットする
1. パスワードは 1 回目のまま

**検証（合否を判定する）**

- 同じリンクを踏んでも、リセットの画面にならない
- 2 回目のパスワードでは入れない
- 1 回目のパスワードで入れる

## RT-597.9 GET の認可要求で redirect_uri が 2 回（登録した値と攻撃者の値）あれば、どちらの順でも、攻撃者の値へ送らず、code も返さず、エラー画面になる

| | |
|---|---|
| 観点 | **Keycloak は、同じパラメタの重ねと広い登録の組み合わせで、許していない宛先へ送った**（GHSA-wcvj-vpvw-9rr5）。**RFC 6749 §3.1 は、パラメタを 2 回含めてはならないとする。** **POST の認可要求と PAR の重ねは `RT-359.*`・`RT-294.79` が測るが、GET のクエリの重ねは測っていなかった。** **測ってみると、GET は重ねを断らず、登録した値が先なら code を返した**（2 回目を捨てる。攻撃者の値へは送らない）。**#630 で、重ねを断るようにした。** |
| 根拠 | RFC 6749 §3.1 / RFC 6749 §3.1.2.4 / #597 / #630 |
| テスト | `RT59709_GETの認可要求でredirect_uriが2回あっても攻撃者の値へ送らない` |

**手順**

1. 登録した値 → 攻撃者の値 の順で、redirect_uri を 2 回付けて認可を要求する
1. 攻撃者の値 → 登録した値 の順で、redirect_uri を 2 回付けて認可を要求する

**検証（合否を判定する）**

- 登録した値 → 攻撃者の値 : 攻撃者の値へ送らない
- 登録した値 → 攻撃者の値 : code を返さず、エラー画面になる（RFC 6749 §3.1・§4.1.2.1。#630）
- 攻撃者の値 → 登録した値 : 攻撃者の値へ送らない
- 攻撃者の値 → 登録した値 : code を返さず、エラー画面になる（RFC 6749 §3.1・§4.1.2.1。#630）

## RT-613.1 **資源サーバ（/TestResource）を呼ぶと、ACCESS ログに、利用者のトークンでは利用者の名前が、クライアントだけのトークンでは「未認証」が、送信元とともに出る**

| | |
|---|---|
| 観点 | **以前は、Open棟梁 の基盤の Bearer の確かめが MPAS のトークンを通さず、資源サーバの行の利用者の名前はいつも「未認証」だった**（基盤は期待する aud を、MPAS では ID 連携の上流向けの client_id である OAuth2AndOidcClientID から読む。#612）。**利用者は #544 の判定（UserOf）で引く**ので、**クライアントだけのトークンの sub を利用者の名前として出さない**（RFC 9700 §4.15.1）。 |
| 根拠 | #613 / #544 |
| テスト | `RT61301_資源サーバのACCESSログに利用者の名前と送信元が出る` |

**手順**

1. 使い捨ての利用者でサインインし、認可コード フローでトークンを取る
1. client_credentials のトークンを取る（sub はクライアントの識別の名前）
1. 2 つのトークンで /TestResource を呼ぶ
1. サイトの ACCESS ログの、資源サーバの /TestResource の行を読む

**検証（合否を判定する）**

- 利用者のトークンの行に、利用者の名前が出る（以前は「未認証」）
- その行に、送信元が出る
- クライアントだけのトークンの sub は、利用者の名前として出ない（「未認証」）

## RT-624.1 パスワードのリセットのメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す

| | |
|---|---|
| 観点 | **以前は、偽った `Host` の「パスワードの失念」の要求で、本人に届くリセットのリンク（`code` 付き）が、偽ったホストを指した**（#624）。 |
| 根拠 | #624 |
| テスト | `RT62401_リセットのメールのリンクは要求のHostによらない` |

**手順**

1. Host: evil624.example を付けて送る
1. 届いたメールのリンクを読む

**検証（合否を判定する）**

- リンクは、設定のサイトの URL を指す
- リンクは、偽ったホストを指さない

**観測（判定しない）**

- 偽った Host の要求

## RT-624.2 メアドの確認（登録）のメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す

| | |
|---|---|
| 観点 | **リセットと同じ作り方で、登録の確認のリンクも、要求の `Host` から作っていた**（#624）。 |
| 根拠 | #624 |
| テスト | `RT62402_登録の確認のメールのリンクは要求のHostによらない` |

**手順**

1. Host: evil624.example を付けて送る
1. 届いたメールのリンクを読む

**検証（合否を判定する）**

- リンクは、設定のサイトの URL を指す
- リンクは、偽ったホストを指さない

**観測（判定しない）**

- 偽った Host の要求

## RT-624.3 メアドの変更の確認のメールのリンクは、要求の Host を偽っても、設定のサイトの URL（OAuth2AuthorizationServerEndpointsRootURI）を指す

| | |
|---|---|
| 観点 | **リセットと同じ作り方で、メアドの変更の確認のリンクも、要求の `Host` から作っていた**（#624）。**サインインした利用者の口**なので、偽った `Host` は利用者自身の要求になるが、作り方を揃えたことを測る。 |
| 根拠 | #624 |
| テスト | `RT62403_メアドの変更の確認のメールのリンクは要求のHostによらない` |

**手順**

1. Host: evil624.example を付けて送る
1. 届いたメールのリンクを読む

**検証（合否を判定する）**

- リンクは、設定のサイトの URL を指す
- リンクは、偽ったホストを指さない

**観測（判定しない）**

- 偽った Host の要求

## RT-625.1 **管理画面（/Manage/AddSaml2OAuth2Data）は、ACS URL（RedirectUriSaml）が http・https の絶対 URI でなければ、入力のエラーにして登録しない**

| | |
|---|---|
| 観点 | **IdP の役は、ACS URL を自動送信のフォームの action に出す**ので、**擬似スキームの ACS URL を登録させない**（#625）。**以前は長さしか見ておらず、`javascript:` の ACS URL も登録できた。** |
| 根拠 | #625 / AcsUrlListAttribute |
| テスト | `RT62501_管理画面はjavascriptのACSURLを登録しない` |

**手順**

1. client_id・client_secret を作ってから、ACS URL を擬似スキームにして「追加」を押す
1. 登録されていないこと、入力のエラーが出ること

**検証（合否を判定する）**

- 登録されない（一覧に出ない）
- 入力のエラーが出る

## RT-625.2 **ACS URL が http・https の絶対 URI でない SP（登録の画面を通らない登録）の要求に、IdP は自動送信のフォーム（SAMLResponse）を返さない**

| | |
|---|---|
| 観点 | **応答は、ACS URL を `<form action>` に出し、自動で送る画面で返す**（`PostBinding.cshtml`）。**擬似スキームの action は、送ったところで IdP のオリジンのスクリプトとして動く**ので、**返す先が決まらないものとしてエラー画面にする**（#625。OIDC の form_post は #433）。**設定ファイルのクライアントと前からある登録は画面を通らない**ので、応答の側でも塞ぐ。 |
| 根拠 | #625 / 設計：CmnEndpoints.CreateSamlResponse のコメント |
| テスト | `RT62502_ACSURLがjavascriptのSPに応答を返さない` |

**検証（合否を判定する）**

- 自動送信のフォームに SAMLResponse を入れない
- フォームの action に擬似スキームを出さない

**観測（判定しない）**

- 応答

## RT-626.1 **`exp` が今から 10 年後の client_assertion は HTTP 401 ＋ `invalid_client` で断り、59 分後のものは受ける**

| | |
|---|---|
| 観点 | **以前は `exp` に上限が無く、10 年後の `exp` も受け、使い切りの記録が `exp` まで溜まった。** 上限は CIBA の署名した要求・FAPI の Request Object と同じ 60 分。 |
| 根拠 | RFC 7523 §3 / #626 |
| テスト | `RT62601_寿命が60分を超えるclient_assertionを断る` |

**手順**

1. exp が今から 10 年後の client_assertion で /revoke を呼ぶ
1. exp が今から 59 分後の client_assertion で /revoke を呼ぶ
1. exp を文字列の数字で書いた client_assertion（Open棟梁 の部品の形）で、10 年後・59 分後を送る

**検証（合否を判定する）**

- HTTP 401 ＋ invalid_client
- 認証が通る（HTTP 200）
- 10 年後は HTTP 401 ＋ invalid_client
- 59 分後は認証が通る（HTTP 200）

## RT-626.2 **`exp` が今から 10 年後の JWT Bearer の assertion は、`jti` の有無によらず `invalid_grant` で断り（理由は寿命）、59 分後のものはトークンを出す**

| | |
|---|---|
| 観点 | **`jti` の無い assertion は記録しないので、以前は `exp` まで何度でもトークンを出せた。** 寿命は記録の前に確かめる。 |
| 根拠 | RFC 7523 §3 / #626 |
| テスト | `RT62602_寿命が60分を超えるJWT_Bearerのassertionを断る` |

**手順**

1. (jti あり) exp が今から 10 年後の assertion を送る
1. (jti あり) exp が今から 59 分後の assertion を送る
1. (jti なし) exp が今から 10 年後の assertion を送る
1. (jti なし) exp が今から 59 分後の assertion を送る

**検証（合否を判定する）**

- invalid_grant
- 理由は寿命
- トークンが出る
- invalid_grant
- 理由は寿命
- トークンが出る

## RT-627.1 **登録の `scope` を `openid email` から `openid` に狭めた後、それより前に出した refresh_token で更新すると、アクセス トークンの `scope` に `email` が無い。新しい refresh_token は元の範囲（`openid email`）を持ち、登録を戻すと `email` が戻る**

| | |
|---|---|
| 観点 | **更新でも、預けた範囲を今の登録の範囲で絞ってから作る**（ほかのグラントと同じ。以前は預けた範囲のままで、外した `email` のアクセス トークンを作り続けられた）。**入れ替えて出す新しい refresh_token の範囲は、要求の refresh_token の範囲と同じ**（RFC 6749 §6 の MUST）なので、絞るのはアクセス トークンだけである。 |
| 根拠 | #627 / RFC 6749 §6 |
| テスト | `RT62701_登録のscopeを狭めた後の更新は外したscopeを出さない` |

**手順**

1. scope を openid email にして登録し、openid email の refresh_token を受け取る
1. 登録の scope を openid に狭める（PUT）
1. (1) の refresh_token で更新する
1. 登録の scope を openid email に戻し、(3) の新しい refresh_token で更新する

**検証（合否を判定する）**

- HTTP の状態は 200
- 登録に残した openid は載る
- 登録から外した email は載らない
- HTTP の状態は 200
- 新しい refresh_token は元の範囲を持つので、email が戻る

**観測（判定しない）**

- アクセス トークンの scope
- アクセス トークンの scope

## RT-627.2 **登録の `scope` を `profile`（預けた `openid email` と重ならない）にした後、それより前に出した refresh_token で更新すると、`400` ＋ `invalid_grant` で断り、アクセス トークンを出さない。登録を `openid email` に戻しても、その refresh_token は使えない**

| | |
|---|---|
| 観点 | **絞った結果が空なら、範囲の無いアクセス トークンを出さずに断る**（以前は預けた範囲のまま出していた）。**refresh_token を消費した後で断るので、その refresh_token は無効になる**（`invalid_grant`。要求に scope は無いので `invalid_scope` ではない。人の判断）。 |
| 根拠 | #627 / RFC 6749 §5.2 |
| テスト | `RT62702_登録のscopeが重ならなくなった後の更新は断る` |

**手順**

1. scope を openid email にして登録し、openid email の refresh_token を受け取る
1. 登録の scope を profile にする（PUT）
1. (1) の refresh_token で更新する
1. 登録の scope を openid email に戻し、(1) の refresh_token で更新し直す

**検証（合否を判定する）**

- HTTP の状態は 400
- error は invalid_grant
- アクセス トークンを出さない
- error は invalid_grant（断った refresh_token は、登録を戻しても使えない）
- アクセス トークンを出さない

## RT-627.3 **登録の `scope` を `openid` に狭めた後、refresh_token を照会すると `active=true` で `scope` は `openid`。`profile`（重ならない）にした後は `active=false`**

| | |
|---|---|
| 観点 | **照会は、更新で出すものと同じ範囲を返す**（更新で断られるものは `active=false`。#294 と同じ考え）。 |
| 根拠 | #627 / RFC 7662 §2.2 |
| テスト | `RT62703_refresh_tokenの照会も今の登録のscopeで絞る` |

**手順**

1. scope を openid email にして登録し、openid email の refresh_token を受け取る
1. 登録の scope を openid に狭めて、照会する
1. 登録の scope を profile にして、照会する

**検証（合否を判定する）**

- active は true（JSON の真偽値）
- scope は openid（email は外れる）
- active は false（JSON の真偽値。更新で断られる）

## RT-629.1 **利用者の管理画面の利用者名の変更で、`@` を含む利用者名は断り、画面に理由を出す。利用者名は変わらず、元の名前でサインインできる**

| | |
|---|---|
| 観点 | **サインインは `@` を含めばメアドで引くので、`@` を含む利用者名ではサインインできなくなる**（#151）。**以前はこの画面だけ確かめておらず、変更が通った**（サインアップ・管理者の画面は確かめていた）。 |
| 根拠 | #629 / #151 |
| テスト | `RT62901_利用者名の変更でアットマークを含む名前を断る` |

**手順**

1. 使い捨ての利用者を作る
1. 利用者名を @ を含む名前に変えようとする
1. 元の名前でサインインできる

**検証（合否を判定する）**

- 変更が断られ、画面が出し直される（リダイレクトしない）
- 理由（利用者名に @ は使えない）を出す
- 利用者名は元のまま
- 元の名前でサインインできる

## RT-630.1 **GET の認可要求で、同じ名前のパラメタ（client_id・state・scope・response_type・code_challenge・request_uri・nonce）が 2 回あれば、名前の大文字小文字だけが違う重ね（state と STATE）も、RP へ返さず（Location が無い）エラー画面になる。1 回ずつなら認可コードを返す**

| | |
|---|---|
| 観点 | **以前は GET の口だけ重ねを断らず、先頭の値で続けていた**（POST の口は #359 で断る）。**どちらの値を使うかが読む側で違いうる**ので、`redirect_uri` を確かめる前に断り、RP へは返さない。 |
| 根拠 | RFC 6749 §3.1 / RFC 6749 §4.1.2.1 / #630 |
| テスト | `RT63001_GETの認可要求で同じ名前のパラメタが2回あればエラー画面` |

**手順**

1. 対照：パラメタが 1 回ずつの要求は、認可コードを返す
1. client_id を 2 回付ける
1. state を 2 回付ける
1. STATE を 2 回付ける
1. scope を 2 回付ける
1. response_type を 2 回付ける
1. code_challenge を 2 回付ける
1. request_uri を 2 回付ける
1. nonce を 2 回付ける

**検証（合否を判定する）**

- 認可コードを返す
- client_id : RP へ返さない（Location が無い）
- client_id : エラー画面になる
- state : RP へ返さない（Location が無い）
- state : エラー画面になる
- STATE : RP へ返さない（Location が無い）
- STATE : エラー画面になる
- scope : RP へ返さない（Location が無い）
- scope : エラー画面になる
- response_type : RP へ返さない（Location が無い）
- response_type : エラー画面になる
- code_challenge : RP へ返さない（Location が無い）
- code_challenge : エラー画面になる
- request_uri : RP へ返さない（Location が無い）
- request_uri : エラー画面になる
- nonce : RP へ返さない（Location が無い）
- nonce : エラー画面になる

## RT-630.2 **同意の送信（`<認可の口>/consent`）の URL のクエリに、同じ名前のパラメタ（state）を足して許可を送ると、RP へ返さずエラー画面になる**

| | |
|---|---|
| 観点 | **同意の送信も、認可要求のクエリを URL から読み直す**ので、GET の口と同じく重ねを断る。 |
| 根拠 | RFC 6749 §3.1 / #630 |
| テスト | `RT63002_同意の送信で同じ名前のパラメタが2回あればエラー画面` |

**手順**

1. 同意画面を出す
1. 送信の URL に state を足して、許可（submit.Grant）を送る

**検証（合否を判定する）**

- RP へ返さない（Location が無い）
- エラー画面になる

## RT-632.1 **`openid email` の refresh_token を `scope=email` で更新すると、アクセス トークンと応答の `scope` が `email` になり、新しい refresh_token を `scope` なしで更新すると `openid email` に戻る**

| | |
|---|---|
| 観点 | **更新の要求の `scope` は、元の範囲の中で、作るアクセス トークンの範囲を狭める**（RFC 6749 §6）。**新しい refresh_token の範囲は、要求の refresh_token の範囲と同じ**（RFC 6749 §6 の MUST）。**作った範囲が要求と違えば、応答の `scope` は必須**（RFC 6749 §5.1）。**以前は要求の `scope` を読まず、`openid email` のまま作っていた** |
| 根拠 | RFC 6749 §6 / RFC 6749 §5.1 / #632 |
| テスト | `RT63201_更新の要求のscopeでアクセストークンを狭める` |

**手順**

1. 認可コード フローで、openid email の refresh_token を得る
1. scope=email を付けて更新する
1. (2) の新しい refresh_token を、scope を付けずに更新する

**検証（合否を判定する）**

- HTTP 200
- アクセス トークンの scope は email だけ
- 応答の scope は email
- HTTP 200
- 新しい refresh_token は元の範囲を持つので、openid email に戻る

**観測（判定しない）**

- id_token を返したか（openid を外した）

## RT-632.2 **`openid email` の refresh_token を `scope=openid profile`（profile は元の範囲の外）・`scope=EMAIL`（大文字小文字だけ違う）で更新すると `400` ＋ `invalid_scope` で、同じ refresh_token を `scope` なしで更新すると通る**

| | |
|---|---|
| 観点 | **求める範囲は、元の範囲に無いものを含んではならない**（RFC 6749 §6 の MUST NOT）。**含めば `invalid_scope`**（RFC 6749 §5.2）。**scope の値は大文字小文字を区別する**（RFC 6749 §3.3）。**断るのは消費する前**（要求を直して、同じ refresh_token でやり直せる。消費の後で断ると、入れ替える登録では refresh_token を失う） |
| 根拠 | RFC 6749 §6 / RFC 6749 §5.2 / RFC 6749 §3.3 / #632 |
| テスト | `RT63202_元の範囲の外のscopeはinvalid_scopeで消費しない` |

**手順**

1. 認可コード フローで、openid email の refresh_token を得る
1. scope=openid profile（元の範囲の外（profile）を含む）を付けて更新する
1. scope=EMAIL（大文字小文字だけ違う（EMAIL））を付けて更新する
1. 同じ refresh_token を、scope を付けずに更新する
1. (4) の新しい refresh_token を、空白だけの scope を付けて更新する

**検証（合否を判定する）**

- (2) HTTP 400
- (2) invalid_scope
- (2) アクセス トークンを出さない
- (3) HTTP 400
- (3) invalid_scope
- (3) アクセス トークンを出さない
- HTTP 200（断った更新で消費していない）
- アクセス トークンの scope は元の範囲

**観測（判定しない）**

- 空白だけの scope の更新の結果
  - 空白だけの値は、scope が無いものとして元の範囲で通す（invalid_scope にしない）

## RT-632.3 **fapi2 の登録（refresh_token を入れ替えない）で、`openid email` の refresh_token を `scope=email` で更新すると、アクセス トークンが `email` になり、同じ refresh_token を `scope` なしで更新すると `openid email` に戻る**

| | |
|---|---|
| 観点 | **入れ替えない登録では、同じ refresh_token を使い続ける**（FAPI 2.0 Security Profile §5.3.2.1。#367）。**更新の要求の `scope` で狭めても、refresh_token の範囲は変わらない**（RFC 6749 §6） |
| 根拠 | RFC 6749 §6 / FAPI 2.0 Security Profile §5.3.2.1 / #632 |
| テスト | `RT63203_fapi2の登録でも更新の要求のscopeで狭める` |

**手順**

1. PAR・PKCE（S256）・DPoP の証明を添えて、openid email の refresh_token を得る
1. scope=email を付けて更新する
1. 同じ refresh_token を、scope を付けずに更新する

**検証（合否を判定する）**

- HTTP 200
- アクセス トークンの scope は email だけ
- 新しい refresh_token を返さない（入れ替えない）
- HTTP 200
- refresh_token の範囲は変わらないので、openid email に戻る

## RT-632.4 **登録の `scope` を `openid` に狭めた後、`openid email` の refresh_token を `scope=email` で更新すると `400` ＋ `invalid_scope` で、同じ refresh_token を `scope=openid email` で更新すると、アクセス トークンと応答の `scope` は `openid`**

| | |
|---|---|
| 観点 | **作る範囲は、元の範囲 ∩ 要求の `scope` ∩ 今の登録の範囲**（#627・#632）。**元の範囲の中でも、今の登録に無いものは黙って外す**（RFC 6749 §3.3 の MAY。ほかのグラントと同じ）が、**外すと何も残らないなら `invalid_scope` で、消費する前に断る**（RFC 6749 §5.2。要求を直して、同じ refresh_token でやり直せる） |
| 根拠 | RFC 6749 §6 / RFC 6749 §3.3 / RFC 6749 §5.2 / #627 / #632 |
| テスト | `RT63204_更新の要求のscopeと今の登録のscopeの両方で絞る` |

**手順**

1. scope を openid email にして登録し、openid email の refresh_token を受け取る
1. 登録の scope を openid に狭める（PUT）
1. (1) の refresh_token を、scope=email（元の範囲の中だが、今の登録に無い）で更新する
1. 同じ refresh_token を、scope=openid email で更新する

**検証（合否を判定する）**

- HTTP 400
- invalid_scope（今の登録で絞ると何も残らない）
- HTTP 200（(3) で消費していない）
- アクセス トークンの scope は openid（email は今の登録に無いので外す）
- 応答の scope は openid（要求と違うので返す。RFC 6749 §5.1）

## RT-633.1 上流の登録が作らないとした上流（OIDC）からは、初めて来た利用者を作らず、下流に事前に登録した利用者は、メアドで結び付いてサインインする

| | |
|---|---|
| 観点 | **特定の上流の利用者だけを、事前に登録（ID の同期）した利用者に限れること**（#633）。**以前は上流によらず作っていた**（`Role_User`・`Role_Admin` も付く）。**作らない行と作る行は、相手・鍵・client_id が同じで、印（create_users）だけが違う。****事前に登録した利用者への結び付けと、結び付いた後のサインインは変えない。** |
| 根拠 | 設計：IdFederationUpstream.CreateUsers の remarks / #633 |
| テスト | `RT633_1_作らない上流のOIDCは事前に登録した利用者だけを通す` |

**手順**

1. 上流 2 の管理画面で、上流の利用者 A・B を作る（下流には居ない）
1. A を、作らない行（upstream2_synced）で連携する
1. 対照：B を、作る行（upstream2）で連携する
1. 下流の管理画面で A のメアドの利用者を事前に作り、A を、作らない行で連携する
1. もう一度 A を、作らない行で連携する（別のブラウザ）

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない
- 作らない理由の画面を出す
- 作る行では、初めての利用者を作ってサインインする
- 事前に登録した利用者は、作らない行でもサインインする
- サインインしたのは、事前に作った利用者（メアドで結び付いた）
- 結び付いた後も、作らない行でサインインする

**補足**

- **下流の操作ログには、上流の鍵の付いた行（Rejected creating a user by an ID federation because the upstream (…) does not create users.）が出る**（コンテナのログは、この部品では読まない）。

## RT-633.2 上流の登録が作らないとした上流（SAML2）からは、初めて来た利用者を作らず、下流に事前に登録した利用者は、メアドで結び付いてサインインする

| | |
|---|---|
| 観点 | **特定の上流の利用者だけを、事前に登録（ID の同期）した利用者に限れること**（#633）。**以前は上流によらず作っていた**（`Role_User`・`Role_Admin` も付く）。**作らない行と作る行は、相手・鍵・client_id が同じで、印（create_users）だけが違う。****事前に登録した利用者への結び付けと、結び付いた後のサインインは変えない。** |
| 根拠 | 設計：IdFederationUpstream.CreateUsers の remarks / #633 |
| テスト | `RT633_2_作らない上流のSAML2は事前に登録した利用者だけを通す` |

**手順**

1. 上流 2 の管理画面で、上流の利用者 A・B を作る（下流には居ない）
1. A を、作らない行（upstream2_synced_saml2）で連携する
1. 対照：B を、作る行（upstream2_saml2）で連携する
1. 下流の管理画面で A のメアドの利用者を事前に作り、A を、作らない行で連携する
1. もう一度 A を、作らない行で連携する（別のブラウザ）

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない
- 作らない理由の画面を出す
- 作る行では、初めての利用者を作ってサインインする
- 事前に登録した利用者は、作らない行でもサインインする
- サインインしたのは、事前に作った利用者（メアドで結び付いた）
- 結び付いた後も、作らない行でサインインする

**補足**

- **下流の操作ログには、上流の鍵の付いた行（Rejected creating a user by an ID federation because the upstream (…) does not create users.）が出る**（コンテナのログは、この部品では読まない）。

## RT-634.1 **device の登録（秘密を持たない）は、device の流れで refresh_token を受け取り、`client_id` だけで更新できる。refresh_token は入れ替わり、使用済みのものは `invalid_grant` で断る**

| | |
|---|---|
| 観点 | **以前は refresh_token の経路が normal の登録だけで、device の登録には出さなかった**（渡さない理由の記録は無く、#224 で表に移す前の扱いを引き継いでいた）。**RFC 8628 §3.5 は、トークンの応答を RFC 6749 §5.1 のとおりとし、refresh_token を任意とする。** **公開クライアントの refresh_token は、入れ替えで守る**（RFC 9700 §4.14.2。#188）。 |
| 根拠 | RFC 8628 §3.5 / RFC 6749 §6 / RFC 9700 §4.14.2 / #634 |
| テスト | `RT63401_deviceの登録はrefresh_tokenで更新できる` |

**手順**

1. device の流れでトークンを受け取る
1. client_id だけ（秘密も証明も無し）で更新する
1. 使用済みの（入れ替える前の）refresh_token を、もう一度出す

**検証（合否を判定する）**

- refresh_token が返る
- 更新 : HTTP 200
- 更新 : access_token が出る
- 更新 : refresh_token は入れ替わる（新しい値が返る）
- 再利用 : invalid_grant

## RT-634.2 **device の登録（秘密を持たない）が、device_code の引き換えに DPoP の証明を添えて受け取った refresh_token は、その鍵に縛られる。証明なし・別の鍵の証明の更新は `invalid_grant` で断り、同じ鍵の証明なら更新できる**

| | |
|---|---|
| 観点 | **RFC 9449 §5 は、公開クライアントの refresh_token を、DPoP の鍵に縛ることを求める。** **device_code の引き換えは、認可コードとは別の箇所で refresh_token を作る**（`CmnEndpoints.Token.cs`。#311 の段階 4）ので、device の流れでも測る。**以前は device の登録に refresh_token を出さなかった**ので、測れなかった（#634）。 |
| 根拠 | RFC 9449 §5 / RFC 9700 §4.14.2 / #634 |
| テスト | `RT63402_deviceの流れのrefresh_tokenはDPoPの鍵に縛られる` |

**手順**

1. device の流れで承認し、EC の鍵の DPoP の証明を添えて device_code を引き換える
1. 証明なしで更新する
1. 別の鍵（RSA）の証明で更新する
1. 同じ鍵（EC）の証明で更新する（断られた後も、同じ refresh_token でやり直せる）

**検証（合否を判定する）**

- 引き換え : token_type が DPoP
- 引き換え : refresh_token が返る
- 証明なし : invalid_grant
- 別の鍵 : invalid_grant
- 同じ鍵 : HTTP 200
- 同じ鍵 : token_type が DPoP

## RT-635.1 SAML2 の IdP の役は、縮めると小さく、展開すると上限（256 KB）を超える HTTP-Redirect Binding の要求を、500 にせず断る。上限の内の大きさなら、同じ要求が通る

| | |
|---|---|
| 観点 | **Redirect Binding のメッセージは DEFLATE で縮めて送られ、受け手は署名を確かめる前に展開する**（SAML Bindings §3.4.4.1）。**展開した後の大きさに上限が無いと、縮めた小さな要求でメモリを使い切らせられる**（ほかの実装の GHSA-92rq-c8cf-prrq・GHSA-xv6h-r36f-3gp5 の型）。**OpenTouryo#863 で、Open棟梁 の部品（`SAML2Bindings.DecodeRedirect`）が上限（既定 256 KB）を持ち、超えたものを読めないものとして扱う。****以前は上限が無く、URL の長さの上限だけで抑えていた**（#635）。要求の大きさは、根の閉じタグの前のコメントで決める（同じ文字の並びなので、512 KB でも縮めると 1 KB に満たない）。**対照に、上限の内の大きさ（192 KB）の同じ形の要求が Success になる**ことを見る（断ったのが大きさのためであることを示す）。**読めない要求は、応答を返す先が決まらないので、SP へ応答を返さずにエラー画面にし、操作ログに読めない要求の行を書く**（#636。行は受けた値の指紋で引く） |
| 根拠 | SAML Bindings §3.4.4.1 / OpenTouryo#863 / #635 / #636 |
| テスト | `RT63501_展開すると上限を超えるRedirectの要求を断る` |

**手順**

1. 対照：展開すると 192 KB（上限の内）の要求は、Success
1. 展開すると 512 KB（上限の 2 倍）の要求は、500 にせず、Success を返さない

**検証（合否を判定する）**

- (1) StatusCode
- (2) Success を返さない
- (2) 500 にしない
- (2) SP へ応答を返さず、エラー画面にする
- (2) 操作ログに、受けた値の指紋の付いた、読めない要求の行が在る

**観測（判定しない）**

- (2) 要した時間
  - 展開を上限で打ち切る

## RT-635.2 自己テストの ACS が、展開すると上限（256 KB）を超える Redirect Binding の応答を、読めないものとして断る。上限の内の大きさなら受け付ける

| | |
|---|---|
| 観点 | **Redirect Binding の応答は DEFLATE で縮めて送られ、ACS は署名を確かめる前に展開する**（SAML Bindings §3.4.4.1）。**OpenTouryo#863 で、Open棟梁 の部品が展開した後の大きさに上限（既定 256 KB）を持ち、超えた応答の理由を `Unreadable` にする。****以前は上限が無かった**（ほかの実装の GHSA-92rq-c8cf-prrq の型。#635）。**IdP の鍵で署名し直した Redirect の応答**（RT-450 の足場）で、根の閉じタグの前のコメントだけで大きさを決める。**対照に、コメントを足した（16 KB）だけの同じ形の応答を受け付ける**ことを見る（断ったのがコメントのためではないことを示す）。**net48 版（IIS Express）は、クエリ文字列の長さの上限（既定 2048 バイト）で、部品の上限より先に、サイトの前段で断る**（応答の Redirect は元から 2 KB 近い）。**そのときは理由を観測にし、断ったことだけを検証する。net10.0 版は、サイトに届いて部品の上限で断ることを検証する** |
| 根拠 | SAML Bindings §3.4.4.1 / OpenTouryo#863 / #635 |
| テスト | `RT635_2_自己テストのACSが展開すると上限を超えるRedirectの応答を断る` |

**手順**

1. 対照：コメントを足して、展開すると 16 KB（上限の内）の応答を、IdP の鍵で署名して渡す
1. 展開すると 512 KB（上限の 2 倍）の応答を、IdP の鍵で署名して渡す

**検証（合否を判定する）**

- (1) 受け付ける（NORMAL_END）
- (2) 500 にしない
- (2) 受けない
- (2) サイトに届き、ABNORMAL_END
- (2) **理由に、読めないことを出す**（「署名が不正」ではない）

## RT-635.3 ID 連携の ACS が、展開すると上限（256 KB）を超える上流の Redirect Binding の応答を、読めないものとして断る（サインインしない）。上限の内の大きさならサインインする

| | |
|---|---|
| 観点 | **ID 連携の ACS も、Redirect の応答（GET）を受け、署名を確かめる前に展開する**（SAML Bindings §3.4.4.1）。**OpenTouryo#863 で、Open棟梁 の部品が展開した後の大きさに上限（既定 256 KB）を持ち、超えた応答の理由を `Unreadable` にする。****以前は上限が無かった**（ほかの実装の GHSA-92rq-c8cf-prrq の型。#635）。**上流の POST の応答から、上流の鍵で署名した Redirect の応答を作り直し**（RT-450.2 の足場）、根の閉じタグの前のコメントだけで大きさを決める。**断った理由は、操作ログの行（#631）で確かめる**（ACS は利用者に共通のエラー画面だけを返す）。**対照に、コメントを足した（16 KB）だけの同じ形の応答でサインインする**ことを見る。**net48 版（IIS Express）は、クエリ文字列の長さの上限（既定 2048 バイト）で、部品の上限より先に、サイトの前段で断る**ことがある。**そのときは理由を観測にし、サインインしないことだけを検証する。net10.0 版は、サイトに届いて `Unreadable` で断ることを検証する** |
| 根拠 | SAML Bindings §3.4.4.1 / OpenTouryo#863 / #635 |
| テスト | `RT635_3_ID連携のACSが展開すると上限を超えるRedirectの応答を断る` |

**手順**

1. 対照：コメントを足して、展開すると 16 KB（上限の内）の応答で、サインインする
1. 展開すると 512 KB（上限の 2 倍）の応答では、サインインしない

**検証（合否を判定する）**

- (1) サインインする
- (2) サインインしない
- (2) 断った理由（操作ログ）が Unreadable

## RT-636.1 SAML2 の IdP の役は、読めない要求（展開できない Redirect の要求・XML でない POST の要求）を、500 にせず、SP へ応答を返さずにエラー画面にし、操作ログに読めない要求の行を書く

| | |
|---|---|
| 観点 | **読めない要求は、Issuer も ACS URL も読めないので、応答を返す先が決まらない**（返す先は、常に Issuer の登録の値。#276）。**SP へ応答を返さず、エラー画面にする**（MPAS の作り）。**以前は、要求の XML が無いまま応答を作り、`NullReferenceException` を `catch` で受けてエラー画面にしていた**ので、操作ログに「SAML2 のエラー応答を作れなかった」が出て、本当に作れなかった場合と見分けられなかった（#636）。**操作ログの行は、受けた `SAMLRequest` の値の指紋で引く**（要求に ID が無い。#631 の部品 `SiteLog`）。**画面は直す前と同じなので、直したことは、この行で測る**（直す前の版には行が無い） |
| 根拠 | 設計：#276 / #636 |
| テスト | `RT63601_読めない要求はエラー画面にし操作ログに読めないと書く` |

**手順**

1. Redirect：SAMLRequest が DEFLATE で展開できない（ASCII の文字列を base64 にしただけ）
1. POST：SAMLRequest が XML でない（閉じない要素の文字列を base64 にしただけ）

**検証（合否を判定する）**

- (1) 500 にしない
- (1) SP へ応答を返さず、エラー画面にする
- (1) 操作ログに、受けた値の指紋の付いた、読めない要求の行が在る
- (2) 500 にしない
- (2) SP へ応答を返さず、エラー画面にする
- (2) 操作ログに、受けた値の指紋の付いた、読めない要求の行が在る

## RT-639.1 ID 連携だけでサインインさせるドメインの利用者は、正しいパスワードでもサインインできず（理由が出る）、ROPC でも断られる

| | |
|---|---|
| 観点 | **上流の側の認証（2FA・無効化）を、下流のパスワードで越えさせない**（#639）。**以前は、事前に登録した利用者が下流でパスワードを決めれば、上流を通らずに入れた。****理由は、パスワードが合ったときだけ出す**（誤ったパスワードには今と同じ応答。利用者の有無とドメインの対象を、パスワード無しで見分けさせない。#294）。**ROPC は誤パスワードと同じ invalid_grant**（#443）。 |
| 根拠 | 設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639 |
| テスト | `RT63901_ID連携だけのドメインの利用者はパスワードとROPCで断られる` |

**手順**

1. 正しいパスワードでサインインする
1. 誤ったパスワードでサインインする（理由を出さない）
1. 対照：ほかのドメインの利用者は、同じパスワードでサインインできる
1. ROPC（grant_type=password）で、正しいパスワードを送る（ROPC が無効な配備では測らない）

**検証（合否を判定する）**

- サインインしない（リダイレクトしない）
- ID 連携でサインインするよう、理由を出す
- 保護された画面が開かない
- 誤ったパスワードには、理由を出さない（今と同じ応答）
- ほかのドメインの利用者はサインインする
- ROPC は invalid_grant で断る
- ROPC は access_token を出さない
- 対照：ほかのドメインの利用者には access_token を出す

## RT-639.2 ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流（既定の上流）からの ID 連携（OIDC・SAML2）でサインインできる

| | |
|---|---|
| 観点 | **ドメインを書いた上流からの ID 連携は、今のまま通す**（#639）。**断るのは、ID 連携を伴わないサインインと、ほかの上流からの ID 連携だけ。** |
| 根拠 | 設計：AccountLink.MaySignInByIdFederation の remarks / #639 |
| テスト | `RT63902_ID連携だけのドメインの利用者はそのドメインを書いた上流からのID連携で入れる` |

**手順**

1. 上流の管理画面で、そのドメインの上流の利用者を作る
1. OIDC の ID 連携でサインインする（下流に居ないので、作って入る）
1. SAML2 の ID 連携でサインインする（同じ上流。結び付いた利用者で入る）

**検証（合否を判定する）**

- OIDC の ID 連携でサインインする
- サインインしたのは、そのドメインのメアドの利用者
- SAML2 の ID 連携でサインインする

## RT-639.3 ID 連携だけでサインインさせるドメインの利用者は、パスキーでサインインできず、理由が出る

| | |
|---|---|
| 観点 | **パスキーも ID 連携を伴わない**ので、上流の側の認証（2FA・無効化）を越えさせない（#639）。**assertion の検証の後に、サインインさせずに理由を出す。****対照に、メアドをそのドメインに変える前は、同じパスキーで入れる。** |
| 根拠 | 設計：AccountLink.MaySignInWithoutIdFederation の remarks / #639 |
| テスト | `RT63903_ID連携だけのドメインの利用者はパスキーでサインインできない` |

**手順**

1. 仮想の認証器を付け、ほかのドメインのメアドのまま、パスキーを登録する（使えないブラウザでは Skip）
1. 対照：メアドを変える前は、パスキーでサインインできる
1. 管理画面で、メアドを ID 連携だけでサインインさせるドメイン（e2e639.example）に変える
1. 同じパスキーでサインインする

**検証（合否を判定する）**

- ほかのドメインのメアドなら、パスキーでサインインする
- ID 連携だけでサインインさせるドメインのメアドなら、パスキーでサインインしない
- ID 連携でサインインするよう、理由を出す

**観測（判定しない）**

- 使っているブラウザ

## RT-639.4 ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流の行からの ID 連携（OIDC）でだけサインインでき、ほかの上流の行からは断る

| | |
|---|---|
| 観点 | **上流の側の認証（2FA・無効化）を、同じメアドを名乗れるほかの上流で越えさせない**（#639）。**初めての利用者を作る経路と、事前に登録した利用者に結び付く経路・結び付いた後の経路の、どれでも断る。****2 つの行は、相手・鍵・client_id が同じで、印だけが違う。** |
| 根拠 | 設計：AccountLink.MaySignInByIdFederation の remarks / #639 |
| テスト | `RT639_4_ID連携だけのドメインの利用者をほかの上流からのOIDCで断る` |

**手順**

1. 上流 2 の管理画面で、そのドメインの上流の利用者を作る（下流には居ない）
1. ドメインを書いていない行（upstream2）で連携する（下流に居ないので、作るところで断る）
1. 下流の管理画面で同じメアドの利用者を事前に作り、ドメインを書いた行（upstream2_synced）で連携する
1. 結び付いた後に、ドメインを書いていない行（upstream2）で連携する
1. もう一度、ドメインを書いた行（upstream2_synced）で連携する

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない（作らない）
- ID 連携だけでサインインさせる理由の画面を出す
- ドメインを書いた行からは、サインインする
- サインインしたのは、事前に作った利用者（メアドで結び付いた）
- ドメインを書いていない行からは、サインインしない
- ID 連携だけでサインインさせる理由の画面を出す
- ドメインを書いた行からは、続けてサインインできる

## RT-639.5 ID 連携だけでサインインさせるドメインの利用者は、そのドメインを書いた上流の行からの ID 連携（SAML2）でだけサインインでき、ほかの上流の行からは断る

| | |
|---|---|
| 観点 | **上流の側の認証（2FA・無効化）を、同じメアドを名乗れるほかの上流で越えさせない**（#639）。**初めての利用者を作る経路と、事前に登録した利用者に結び付く経路・結び付いた後の経路の、どれでも断る。****2 つの行は、相手・鍵・client_id が同じで、印だけが違う。** |
| 根拠 | 設計：AccountLink.MaySignInByIdFederation の remarks / #639 |
| テスト | `RT639_5_ID連携だけのドメインの利用者をほかの上流からのSAML2で断る` |

**手順**

1. 上流 2 の管理画面で、そのドメインの上流の利用者を作る（下流には居ない）
1. ドメインを書いていない行（upstream2_saml2）で連携する（下流に居ないので、作るところで断る）
1. 下流の管理画面で同じメアドの利用者を事前に作り、ドメインを書いた行（upstream2_synced_saml2）で連携する
1. 結び付いた後に、ドメインを書いていない行（upstream2_saml2）で連携する
1. もう一度、ドメインを書いた行（upstream2_synced_saml2）で連携する

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない（作らない）
- ID 連携だけでサインインさせる理由の画面を出す
- ドメインを書いた行からは、サインインする
- サインインしたのは、事前に作った利用者（メアドで結び付いた）
- ドメインを書いていない行からは、サインインしない
- ID 連携だけでサインインさせる理由の画面を出す
- ドメインを書いた行からは、続けてサインインできる

## RT-639.6 利用者の管理画面で、メアドを ID 連携だけでサインインさせるドメインの外へも、そのドメインの中へも変えられない

| | |
|---|---|
| 観点 | **ドメインの外へ変えると、本人が自分を制限から外せる**（パスワードを決めてから変えれば、上流で無効にされた後も、パスワードで入れる）。**ドメインの中へ変える向きも断る**（そのドメインの利用者は上流で管理する）。**ほかのドメインどうしの変更は今のまま**（#639。別モデルのレビューで見つかった）。 |
| 根拠 | 設計：AccountLink.MayChangeEmail の remarks / #639 |
| テスト | `RT63906_ID連携だけのドメインへもドメインからもメアドを変えられない` |

**手順**

1. パスワードを持つ、そのドメインの利用者を下流の管理画面で作り、上流の同じメアドの利用者から ID 連携でサインインする（メアドで結び付く）
1. 今のパスワードを入れて、メアドをドメインの外（@example.com）へ変える
1. ほかのドメインの利用者は、メアドをそのドメインへは変えられず、ほかのドメインへは変えられる（対照）

**検証（合否を判定する）**

- ドメインの外へは変えさせない（理由を出す）
- そのドメインへは変えさせない（理由を出す）
- 対照：ほかのドメインへは、今のまま変えられる（理由を出さない）

## RT-640.1 利用者の一括取り込みは、通った行だけを（メアドを確認済み・パスワード無しで）作り、既に在る利用者は飛ばして変えず、取り込み直しても何も作らない

| | |
|---|---|
| 観点 | **ID 連携の上流の利用者を、下流に事前に登録する**（#633 の create_users=false の上流は、事前に登録した利用者にだけ結び付く）。**行ごとに確かめ、読めない行・管理のロール（一覧の書き違いで管理者を増やさない）・一覧の中の重なりは作らない。****既に在る利用者は変えない**ので、同じ一覧を何度取り込んでも結果は変わらない（#640）。 |
| 根拠 | 設計：UserImport の remarks / #640 |
| テスト | `RT64001_一括取り込みは通った行だけを作り既に在る利用者を飛ばす` |

**手順**

1. 一覧を取り込む
1. 作った利用者のロールを見る（空の欄は User）
1. 作った利用者は、パスワードでサインインできない（パスワードを持たない）
1. 同じ一覧を取り込み直す

**検証（合否を判定する）**

- 結果の行の数（見出しを除く）
- 作った行
- 通った行の利用者が在る
- メアドは一覧のとおり
- 管理のロールの行・一覧の中で重なる行の利用者は作らない
- 既に在る利用者のメアドは変えない
- 既に在るメアドの行（利用者名は新しい）は作らない
- ロールは User だけ
- サインインしない
- 何も作らない
- 作った行は、既に在るとして飛ばす

## RT-640.2 SystemAdmin でない利用者は、一括取り込みの画面を開けず、送っても利用者を作らない

| | |
|---|---|
| 観点 | **認可は、ほかの管理画面と同じ**（EnableAdministrationOfUsersAndRoles と SystemAdmin。#640）。 |
| 根拠 | 設計：UsersAdminController.Import の remarks / #640 |
| テスト | `RT64002_SystemAdminでない利用者は一括取り込みを使えない` |

**手順**

1. 画面を開く
1. 偽造防止のトークン（利用者の管理画面のもの）を付けて送る

**検証（合否を判定する）**

- 取り込みの欄が出ない
- 結果の表を出さない
- 利用者を作らない

## RT-640.3 利用者の一括取り込みで、行の数が上限（UsersImportMaxRows。既定 1000）を超えたら、どの行も作らない

| | |
|---|---|
| 観点 | **1 つの要求で作る利用者の数を抑え、操作の誤りの影響を限る**（#640）。**途中まで作ることもしない。** |
| 根拠 | 設計：Config.UsersImportMaxRows の remarks / #640 |
| テスト | `RT64003_行の数が上限を超えたら何も作らない` |

**検証（合否を判定する）**

- 結果の表を出さない（取り込まない）
- 上限を超えたと出す
- 先頭の行の利用者も作らない

## RT-640.4 一括取り込みで事前に登録した利用者（上流と違う利用者名・同じメアド）に、上流からの ID 連携で結び付き、新しい利用者を作らない

| | |
|---|---|
| 観点 | **事前の登録の目的は、上流の利用者を下流の決まった利用者に結び付けること**（#633・#640）。**結び付くのは、上流が検証済みと言ったメアド**（#140）。 |
| 根拠 | 設計：UsersAdminController.Import の remarks / #633 / #640 |
| テスト | `RT64004_上流からのID連携で取り込んだ利用者に結び付く` |

**手順**

1. 上流の管理画面で利用者を作り、下流に、違う利用者名・同じメアドで取り込む
1. OIDC の ID 連携でサインインする

**検証（合否を判定する）**

- ID 連携でサインインする
- サインインしたのは、取り込んだメアドの利用者
- 上流の利用者名で、新しい利用者を作らない（取り込んだ利用者に結び付いた）

## RT-641.1 ID 連携の上流で管理するドメインのメアドでは、サインアップできず、理由が出る

| | |
|---|---|
| 観点 | **そのドメインの利用者は、上流で管理する**（#641）。**以前は、サインアップで、そのドメインの利用者を下流に作れた**（パスワードを持つ利用者になる。サインインは #639 で断るが、上流の管理の外の利用者が残る）。**ドメインで決める**ので、利用者が居るかどうかは、この断りから分からない。 |
| 根拠 | 設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641 |
| テスト | `RT64101_ID連携の上流で管理するドメインのメアドではサインアップできない` |

**手順**

1. そのドメインのメアドでサインアップする
1. 下流に、その利用者が作られていない

**検証（合否を判定する）**

- 理由を出す
- 利用者を作らない

## RT-641.2 ID 連携の上流で管理する利用者には、パスワードの失念でリセットのメールを送らず（画面は同じ）、前に送ったリセットのリンクでもパスワードを決めさせない

| | |
|---|---|
| 観点 | **そのドメインの利用者に、下流のパスワードを作らせない**（#641）。**以前は、パスワードの失念でパスワードを決められた**（#640 で取り込んだ利用者も）。**画面は送ったときと同じ**（#294。居るかどうかを明かさない）。**リセットの口は、code を確かめてから断る。** |
| 根拠 | 設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641 |
| テスト | `RT64102_ID連携の上流で管理する利用者にはパスワードの失念とリセットをさせない` |

**手順**

1. そのドメインの利用者のメアドで、パスワードの失念を送る
1. 対照：ほかのドメインの利用者のメアドで、パスワードの失念を送る（リセットのメールが届く）
1. 管理画面で、その利用者のメアドをそのドメインへ変える（リンクを送った後に、上流で管理するようにした場合）
1. 前に届いたリンクを踏み、新しいパスワードを送る
1. パスワードは変わっていない（管理画面でメアドを戻し、元のパスワードでサインインできる）

**検証（合否を判定する）**

- 画面は、送ったときと同じ（入力欄が無い）
- 対照：ほかのドメインの利用者には、リセットのメールが届く
- そのドメインの利用者には、リセットのメールを送らない（対照が届くまで待った）
- リンクの画面で理由を出す
- 送っても、理由を出してパスワードを決めさせない
- 新しいパスワードでは入れない

## RT-641.3 ID 連携の上流で管理する利用者は、管理画面で、パスワードの設定・変更、利用者名の変更、パスキーの登録、外部ログインの追加、アカウントの削除を断られる

| | |
|---|---|
| 観点 | **そのドメインの利用者に、下流で資格情報を作らせず、アカウントを変えさせない**（#641）。**以前は、ID 連携でサインインした後に、管理画面でパスワードを決められた。****同意の取り消し・セッションの終わり・個人データの参照・2FA の有効化は、今のまま使える**（2FA は単独でサインインに使えない。人の判断）。 |
| 根拠 | 設計：AccountLink.MayManageAccountWithoutIdFederation の remarks / #641 |
| テスト | `RT64103_ID連携の上流で管理する利用者は管理画面でアカウントを変えられない` |

**手順**

1. 上流に同じメアドの利用者を作り、ID 連携でサインインする（下流の利用者にメアドで結び付く）
1. アカウントを変える画面を開く・送る（どれも、管理画面の先頭へ理由を付けて戻す）
1. 管理画面の先頭に、理由が出る
1. 同意の一覧・セッションの一覧・2FA の電話の画面は、今のまま開ける
1. アカウントの削除を断ったので、利用者は残っている
1. 対照：ほかのドメインの利用者は、パスワードを変える画面を開ける

**検証（合否を判定する）**

- GET /Manage/SetPassword は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/SetPassword は、理由を付けて管理画面の先頭へ戻す
- GET /Manage/ChangePassword は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/ChangePassword は、理由を付けて管理画面の先頭へ戻す
- GET /Manage/ChangeUserName は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/ChangeUserName は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/ExternalLogin は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/DeleteGdprPersonalData は、理由を付けて管理画面の先頭へ戻す
- GET /Manage/AddWebAuthnData は、理由を付けて管理画面の先頭へ戻す
- POST /Manage/AddWebAuthnData は、理由を付けて管理画面の先頭へ戻す
- 理由を出す
- GET /Manage/ConsentGrants は断らない
- GET /Manage/Sessions は断らない
- GET /Manage/AddPhoneNumber は断らない
- 利用者は残る
- ほかのドメインの利用者は、パスワードを変える画面を開ける

## RT-641.4 **STS 専用モードの上流が、外のストアの LDAP の実装で、LDAP の利用者を利用者名（`uid`）でもメアド（`mail`）でもサインインさせ、どちらでも同じ `sub` になる**

| | |
|---|---|
| 観点 | **利用者は LDAP で引き、パスワードは LDAP の bind で確かめる**（MPAS はハッシュを持たない。#595）。**`sub` は LDAP の変わらない識別子（`entryUUID`）から作る**ので、引き方によらず同じになる |
| 根拠 | OIDC Core 1.0 §5.7 / #595 / #641 |
| テスト | `RT64104_LDAPの利用者が利用者名でもメアドでもサインインできる` |

**手順**

1. 利用者名（`ldapuser1`）と LDAP のパスワード（値は出さない）でサインインし、認可コードの経路で id_token を取る
1. 別のブラウザで、メアド（`ldapuser1@ldap.e2e.example`）でサインインし、id_token を取る

**検証（合否を判定する）**

- 利用者名でサインインでき、保護された画面でサインインの画面へ戻されない
- メアドでサインインでき、保護された画面でサインインの画面へ戻されない
- `sub` は UUID の形（LDAP の `entryUUID` から作る）
- 利用者名とメアドの `sub` は同じ（同じ LDAP の利用者）

## RT-641.5 **STS 専用モードの上流の ROPC が、LDAP のパスワードでトークンを出し、`sub` は 2 回とも同じで、別の LDAP の利用者とは違う**

| | |
|---|---|
| 観点 | **ROPC も、パスワードを LDAP の bind で確かめる**（影の行はパスワードのハッシュを持たない。#595）。**`sub` は LDAP の利用者ごとに決まり、変わらない** |
| 根拠 | RFC 6749 §4.3.2 / OIDC Core 1.0 §5.7 / #641 |
| テスト | `RT64105_ROPCでLDAPのパスワードでトークンが出る` |

**手順**

1. `ldapuser1` の LDAP のパスワードで、ROPC を 2 回送る
1. 別の LDAP の利用者（`ldapuser2`）で、ROPC を送る

**検証（合否を判定する）**

- ROPC（1 回目）は access_token と id_token を出す
- ROPC（2 回目）は access_token と id_token を出す
- 2 回の id_token の `sub` は同じ
- ROPC（別の利用者）は access_token と id_token を出す
- 別の LDAP の利用者の `sub` は違う

## RT-641.6 **STS 専用モードの上流で、誤ったパスワード・居ない利用者・LDAP のフィルタの挿し込み・空のパスワードでは、サインインの画面でも ROPC でも入れない**

| | |
|---|---|
| 観点 | **利用者名・メアドは外から来た値なので、LDAP のフィルタに埋め込む前にエスケープする**（RFC 4515 §3。しなければ `*` で別の利用者に当たる）。**1 人に決まらない値（2 人が持つメアド）では、どちらの利用者にもしない**。**空のパスワードの simple bind は、認証なしの bind として通るサーバがある**（RFC 4513 §5.1.2）ので、bind する前に断る |
| 根拠 | RFC 4515 §3 / RFC 4513 §5.1.2 / #641 |
| テスト | `RT64106_LDAPの検索を挿し込めず空のパスワードでは入れない` |

**手順**

1. サインインの画面で送る（誤ったパスワードの場合だけ、パスワードを変える）
1. (1') 検索の上限を超える入力で、サインインの画面が 500 にならない（居ないとして断る）
1. ROPC で送る（空のパスワードも）

**検証（合否を判定する）**

- 画面：誤ったパスワード（ldapuser2） では入れない
- 画面：居ない利用者 では入れない
- 画面：前方一致の挿し込み（ldapuser*） では入れない
- 画面：全員に当たる挿し込み（*） では入れない
- 画面：条件を足す挿し込み（ldapuser1)(uid=*） では入れない
- 画面：メアドの挿し込み（*@ldap.e2e.example） では入れない
- 画面：2 人が持つメアド（shared641@ldap.e2e.example） では入れない
- 画面：3 人が持つメアド（triple641@ldap.e2e.example。検索の上限を超える） では入れない
- 画面：2 人が持つ uid（dupuid641） では入れない
- 画面：3 人が持つ uid（triuid641。検索の上限を超える） では入れない
- 画面：triple641@ldap.e2e.example は 500 にしない
- 画面：triuid641 は 500 にしない
- ROPC：誤ったパスワード（ldapuser2） は断られる（invalid_grant）
- ROPC：居ない利用者 は断られる（invalid_grant）
- ROPC：前方一致の挿し込み（ldapuser*） は断られる（invalid_grant）
- ROPC：全員に当たる挿し込み（*） は断られる（invalid_grant）
- ROPC：条件を足す挿し込み（ldapuser1)(uid=*） は断られる（invalid_grant）
- ROPC：メアドの挿し込み（*@ldap.e2e.example） は断られる（invalid_grant）
- ROPC：2 人が持つメアド（shared641@ldap.e2e.example） は断られる（invalid_grant）
- ROPC：3 人が持つメアド（triple641@ldap.e2e.example。検索の上限を超える） は断られる（invalid_grant）
- ROPC：2 人が持つ uid（dupuid641） は断られる（invalid_grant）
- ROPC：3 人が持つ uid（triuid641。検索の上限を超える） は断られる（invalid_grant）
- ROPC：空のパスワード（ldapuser1） は断られる（invalid_grant）

## RT-641.7 **LDAP → STS 専用モードの上流 → 下流（OIDC）の通しで、下流に事前に登録した LDAP の利用者だけが入り、その利用者は下流でアカウントを変えられない**

| | |
|---|---|
| 観点 | **利用者のストアを LDAP に持つ組織の IdP を上流にしたハイブリッド IdP**（#641）。**上流は LDAP で利用者を引いてパスワードを bind で確かめ（#595）、下流は作らない行（#633）で事前に登録した利用者（#640）にだけメアドで結び付け、そのドメイン（email_domains）の利用者には、下流でアカウントを作る・変える操作をさせない（#639・#641）** |
| 根拠 | OIDC Core 1.0 §3.1 / #633 / #639 / #640 / #641 |
| テスト | `RT64107_LDAPの上流からOIDCで事前に登録した利用者だけが入る` |

**手順**

1. 下流の管理画面の一括取り込みで、LDAP の利用者 ldap641 を事前に登録する（前の実行で在れば飛ばす）
1. 下流に登録していない、同じドメインの LDAP の利用者（ldap641b）で連携する
1. ldap641 で、上流に LDAP のパスワードでサインインして連携する
1. 同じブラウザで、下流の管理画面のパスワードの設定（GET /Manage/SetPassword）を開く
1. (3') 同じブラウザで、パスワードを決める送信（POST /Manage/SetPassword）を送る
1. 別のブラウザで、もう一度 ldap641 で連携する

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない
- 作らない理由の画面を出す
- 下流にサインインする
- サインインしたのは、事前に登録した利用者（メアドで結び付いた）
- 上流で管理する利用者なので、断って管理画面の先頭へ戻す
- 送信も断る（下流にパスワードを作らない）
- 結び付いた後も、同じ利用者でサインインする

**観測（判定しない）**

- 取り込みの結果

## RT-641.8 **LDAP → STS 専用モードの上流 → 下流（SAML2）の通しで、下流に事前に登録した LDAP の利用者だけが入り、その利用者は下流でアカウントを変えられない**

| | |
|---|---|
| 観点 | **利用者のストアを LDAP に持つ組織の IdP を上流にしたハイブリッド IdP**（#641）。**上流は LDAP で利用者を引いてパスワードを bind で確かめ（#595）、下流は作らない行（#633）で事前に登録した利用者（#640）にだけメアドで結び付け、そのドメイン（email_domains）の利用者には、下流でアカウントを作る・変える操作をさせない（#639・#641）** |
| 根拠 | SAML Profiles §4.1 / #633 / #639 / #640 / #641 |
| テスト | `RT64108_LDAPの上流からSAML2で事前に登録した利用者だけが入る` |

**手順**

1. 下流の管理画面の一括取り込みで、LDAP の利用者 ldap641 を事前に登録する（前の実行で在れば飛ばす）
1. 下流に登録していない、同じドメインの LDAP の利用者（ldap641b）で連携する
1. ldap641 で、上流に LDAP のパスワードでサインインして連携する
1. 同じブラウザで、下流の管理画面のパスワードの設定（GET /Manage/SetPassword）を開く
1. (3') 同じブラウザで、パスワードを決める送信（POST /Manage/SetPassword）を送る
1. 別のブラウザで、もう一度 ldap641 で連携する

**検証（合否を判定する）**

- 500 にしない
- 下流にサインインしない
- 作らない理由の画面を出す
- 下流にサインインする
- サインインしたのは、事前に登録した利用者（メアドで結び付いた）
- 上流で管理する利用者なので、断って管理画面の先頭へ戻す
- 送信も断る（下流にパスワードを作らない）
- 結び付いた後も、同じ利用者でサインインする

**観測（判定しない）**

- 取り込みの結果

## RT-642.1 外部 ID（ID 連携の OIDC・SAML2）は、同じメアドの、メアドが未確認の利用者に結び付けず、理由の画面を出す

| | |
|---|---|
| 観点 | **未確認の利用者は、メアドの持ち主が作ったとは限らない**（サインアップは、確認の前にパスワードを決めさせる）（#642）。**以前は、上流が検証済みと言えば、未確認の利用者にも結び付けてサインインさせた。****設定（RequireVerifiedEmailForAccountLinking）によらず断る。** |
| 根拠 | 設計：AccountLink.CheckLinkToExistingUser のコメント / #642 |
| テスト | `RT64201_ID連携はメアドが未確認の利用者に結び付けない` |

**手順**

1. 上流の管理画面で上流の利用者を作り、下流で同じメアドでサインアップする（メアドは未確認）
1. OIDC の ID 連携でサインインする
1. SAML2 の ID 連携でサインインする
1. サインアップした利用者は残り、上流の利用者の名前の利用者は作られていない

**検証（合否を判定する）**

- サインインしない
- 結び付けない理由を出す
- サインインしない
- 結び付けない理由を出す
- サインアップした利用者は残る
- 上流の利用者の名前で、別の利用者を作らない

## RT-642.2 ROPC（grant_type=password）は、メアドが未確認の利用者に、正しいパスワードでもトークンを出さない

| | |
|---|---|
| 観点 | **画面のサインインは、未確認の利用者を入れない**（確認のメールを送り直す）。**ROPC だけが入れると、強さがそろわない**（#642）。**以前は、未確認の利用者にもトークンを出した。** **応答は誤パスワードと同じ invalid_grant**（#443）。 |
| 根拠 | 設計：CmnEndpoints.GrantResourceOwnerCredentials のコメント / #642 |
| テスト | `RT64202_ROPCはメアドが未確認の利用者を断る` |

**手順**

1. サインアップする（メアドは未確認）
1. ROPC で、サインアップで決めたパスワードを送る

**検証（合否を判定する）**

- ROPC は invalid_grant で断る
- ROPC は access_token を出さない

## RT-645.1 登録と大文字小文字の違う利用者名でも、メアドでも、サインインの画面で入れる

| | |
|---|---|
| 観点 | **利用者名・メアドは、大文字小文字を区別せずに引く**（#645。**以前は、net48 版の Oracle のストアでは区別し、入れなかった**）。**対照に、登録のとおりの利用者名でも入れる** |
| 根拠 | 設計：CmnUserStore.FindByNameOnce・FindByEmailOnce（mem は #294 で区別しない） / #645 |
| テスト | `RT64501_大文字小文字の違う利用者名でもメアドでもサインインできる` |

**検証（合否を判定する）**

- 登録のとおりの利用者名（対照） で入れる
- 大文字にした利用者名 で入れる
- 大文字にしたメアド で入れる

## RT-645.2 大文字小文字だけ違う利用者名・メアドでのサインアップは、画面にエラーを出し、利用者を作らない

| | |
|---|---|
| 観点 | **既に在る利用者と、大文字小文字だけ違う利用者名・メアドは、同じものとして断る**（#645。**以前は、net48 版の Oracle のストアでは、既に在る利用者を見つけられずに作りに行き、正規化した列の一意制約で落ちてエラーの画面になった**） |
| 根拠 | 設計：CmnUserStore.FindByNameOnce・FindByEmailOnce（mem は #294 で区別しない） / #645 |
| テスト | `RT64502_大文字小文字だけ違う利用者名でもメアドでもサインアップできない` |

**手順**

1. サインアップ：大文字にした利用者名・別のメアド
1. サインアップ：別の利用者名・大文字にしたメアド

**検証（合否を判定する）**

- 大文字にした利用者名・別のメアド：サインアップの画面を出し直し、エラーを出す
- 別の利用者名・大文字にしたメアド：サインアップの画面を出し直し、エラーを出す
- 別の利用者は作られない

## RT-646.1 管理画面で、`saml:` で始まる `client_id` の登録は作られない（同じ形で、接頭辞の無い `client_id` は作られる）

| | |
|---|---|
| 観点 | **SAML2 の persistent の NameID の Sector は `saml:` ＋ Issuer のハッシュ**で、**OIDC の Sector（`client_id`）と同じ表に入る**。**その形の `client_id` を作れると、SAML2 の Sector と同じ名前になり、同じ表の行（同じ値）を引ける**ので、**`host:` と同じく、管理画面は作らない**（使えない `client_id` として、同じ文言で断る）。**作られないことが、画面の別の確かめで断られたせいでないこと**を、同じ形で接頭辞の無い `client_id` が作られることで確かめる。 |
| 根拠 | 設計：Const.SectorSamlPrefix の remarks / #646 |
| テスト | `RT64601_管理画面でsamlで始まるclient_idの登録は作られない` |

**手順**

1. client_id を「saml:」＋ 値にして、登録を作ろうとする
1. 同じ形で、接頭辞の無い client_id の登録を作る（比べるため）

**検証（合否を判定する）**

- **「saml:」で始まる client_id の登録は作られない**
- 接頭辞の無い client_id の登録は、同じ形で作られる（画面の別の確かめで断られていない）

## RT-647.1 **OP のセッションの値（Cookie `op_session`）と認可コードが、160 ビットを表す小文字の base32（32 文字）である**

| | |
|---|---|
| 観点 | **推測できないはずの値を、暗号論的な乱数から 128 ビット以上で作る**（UUID はこれを満たさない）。**以前は、OP のセッションの値が UUID 1 つ、認可コードが UUID 2 つ分（64 桁の 16 進）だった。**乱数の質は外から測れないので、値の形で作り方を確かめる。 |
| 根拠 | OWASP ASVS 5.0.0 11.5.1 / RFC 6749 §10.10 / #647 |
| テスト | `RT647_1_OPのセッションの値と認可コードは160ビットのbase32` |

**手順**

1. 認可要求を送り、認可コードを得る（OP のセッションの値は、認可要求かサインインで作られる）
1. ブラウザが持つ OP のセッションの値を見る

**検証（合否を判定する）**

- 認可コード : 小文字の base32 の 32 文字（160 ビット）
- OP のセッションの値 : 小文字の base32 の 32 文字（160 ビット）

## RT-647.2 **ID 連携（RP の役）で上流の認可要求に付ける `nonce` が、160 ビットを表す小文字の base32（32 文字）である**

| | |
|---|---|
| 観点 | **`nonce` は推測できない値でなければならない**（上流の ID トークンの再送を防ぐ）。**以前は英数字 20 文字（約 119 ビット）で、128 ビットに届かなかった。**乱数の質は外から測れないので、値の形で作り方を確かめる。 |
| 根拠 | OWASP ASVS 5.0.0 11.5.1 / OIDC Core 1.0 §15.5.2 / #647 |
| テスト | `RT647_2_ID連携で上流へ送るnonceは160ビットのbase32` |

**手順**

1. 下流で「ID連携でサインイン」を押し、上流への認可要求の URL を得る

**検証（合否を判定する）**

- 上流へ送る nonce : 小文字の base32 の 32 文字（160 ビット）

## RT-648.1 発行者（`software_statement` の発行者）の管理画面は、`SystemAdmin` でなければ開かず、作れない

| | |
|---|---|
| 観点 | **発行者の登録は配備全体のもの**（動的登録で受ける `software_statement` の鍵と、与える上限）なので、**`SystemAdmin` だけが編める**（`UsersAdmin`・`RolesAdmin`・`IdFederationAdmin` と同じ門番）。**雛形のテスト利用者は `User`・`Admin` しか持たない**ので、その利用者で、**一覧・作成の画面が開かないこと**と、**作成の POST で行ができないこと**を測る。**作れないことは、同じ鍵で管理者が作れること**で確かめる（できていれば、管理者の作成は同じ鍵で断られる）。 |
| 根拠 | OWASP ASVS 5.0.0 8.2.1 / ANALYSIS-IdP.configuration.md 6 節 / #648 |
| テスト | `RT64801_発行者の管理画面はSystemAdminでなければ開かず作れない` |

**手順**

1. テスト利用者でサインインする（管理者とは別の入れ物）
1. 一覧と作成の画面を開く
1. 作成の POST を送る（偽造防止のトークンは、開ける画面から取る）
1. 管理者が、同じ鍵で作る

**検証（合否を判定する）**

- テスト利用者でサインインできている
- **一覧が開かない**
- **作成の画面が開かない**
- **管理者は同じ鍵で作れる**（テスト利用者の POST で、行ができていない）
- 管理者の一覧に、その行が在る（管理者なら開け、作れる）

**観測（判定しない）**

- 断り方
  - **門番は例外を投げる**ので、エラー画面になる（`UsersAdmin` と同じ振る舞い）。
- POST の応答

## RT-648.2 クライアントの登録の画面は、`User` のロールだけの利用者では開かず、登録も削除もできない

| | |
|---|---|
| 観点 | **クライアントの登録の画面は `SystemAdmin`・`Admin` のロールに限る**（`[Authorize(Roles = Const.Role_SystemAdminOrAdmin)]`）。**一覧・作成（GET・POST）・削除のすべてのアクションに門番がある**ので、**`User` のロールだけの使い捨ての利用者**で、**一覧と作成の画面が開かないこと**、**作成の POST で登録ができないこと**（同じ `client_id` で、`Admin` のテスト利用者が作れること）、**削除の POST で、ほかの利用者の登録が消えないこと**を測る。 |
| 根拠 | OWASP ASVS 5.0.0 8.2.1 / ANALYSIS-IdP.configuration.md 6 節 / #648 |
| テスト | `RT64802_クライアントの登録の画面はUserのロールだけでは開かず登録も削除もできない` |

**手順**

1. テスト利用者（Admin）が、消されてはならない登録を 1 件作る
1. User のロールだけの利用者でサインインし、一覧と作成の画面を開く
1. 作成の POST を送る（client_id を決めて）
1. 削除の POST を、テスト利用者の登録に送る
1. テスト利用者が、(3) と同じ client_id で作る

**検証（合否を判定する）**

- **一覧が開かない**
- **作成の画面が開かない**
- **テスト利用者の登録が残る**
- **同じ client_id で作れる**（(3) の POST で、登録ができていない）

**観測（判定しない）**

- 断り方
  - **ロールの門番**（`[Authorize(Roles = …)]`）は、net10.0 版では拒否の画面へ、net48 版ではサインインの画面へ送る。
- 作成の POST の応答
- 削除の POST の応答
  - **削除は所有者でも照合する**（`GetByOwnerAndClientID`）ので、門番を外しても、ほかの利用者の登録は消えない。**ここで測るのは、門番と所有者の照合の両方を合わせた結果**である。

## RT-648.3 動的登録の `POST`・`PUT` に登録種別（`client_mode`）を足しても、登録種別は `normal` のまま

| | |
|---|---|
| 観点 | **登録種別（normal・fapi1・fapi2・fapi_ciba）は、AS がクライアントに課すプロファイル**であり、**RP が自分で選ぶ項目ではない**（RFC 7591 §2 のメタデータにも無い）。**動的登録は `normal` に決め、`PUT` は今の登録種別を変えない**（FAPI の登録に上げるのも下げるのも、管理画面から）。**要求に `client_mode` を足しても、登録の画面で見る登録種別が `normal` のままであること**を測る。 |
| 根拠 | OWASP ASVS 5.0.0 8.2.3 / RFC 7591 §2 / ANALYSIS-IdP.configuration.md 6 節 / #648 |
| テスト | `RT64803_動的登録の要求に登録種別を足してもnormalのまま` |

**手順**

1. client_mode=fapi2 を足して登録する
1. client_mode=fapi2 を足して PUT する

**検証（合否を判定する）**

- 登録できる（知らないメタデータは無視する。RFC 7591 §2）
- **登録種別は normal**
- 応答に client_mode を返さない
- PUT は 200
- **登録種別は normal のまま**

## RT-648.4 クライアントの登録の画面の POST に、画面に欄の無い項目（所有者・`registration_access_token` のハッシュ・EC の公開鍵）を足しても受けない

| | |
|---|---|
| 観点 | **画面は、サインインしている利用者が自分の登録を作る口**であり、**所有者（`OwnerUserId`）はサーバの側で決め**、**`registration_access_token` は動的登録だけが作り**、**EC の公開鍵は動的登録の `jwks` か構成ファイルからだけ入る**（画面に欄が無い。`RT-307.28`）。**以前は、作成の POST に足したハッシュと EC の鍵を、そのまま保管した** — 自分で決めたトークンで、**動的登録を通らずに、その登録の管理の API（RFC 7592）を使えた**（#648）。**`sector_identifier_uri`・`request_uris` は `RT-364.*`・`RT-374.*` が測る。** |
| 根拠 | OWASP ASVS 5.0.0 8.2.3 / RFC 7592 §2.1・§5 / ANALYSIS-IdP.configuration.md 6 節 / #648 |
| テスト | `RT64804_登録の画面のPOSTに欄の無い項目を足しても受けない` |

**手順**

1. 作成の POST に、欄の無い 3 項目を足す
1. 自分で決めたトークンで、管理の API（RFC 7592 の GET）を呼ぶ
1. EC の鍵で署名した client_assertion で、client_credentials を引き換える

**検証（合否を判定する）**

- **所有者は、サインインしている利用者のまま**（その利用者の一覧に在る）
- **HTTP の状態は 401**（その登録に、管理のトークンは無い）
- **error は invalid_client**（EC の鍵は登録されていない）
- access_token を出さない

## RT-648.5 JWE の鍵の暗号化に、RSA1_5（RSAES-PKCS1-v1_5）を広告しない

| | |
|---|---|
| 観点 | **ASVS 5.0.0 の付録 C は、RSA-PKCS#1 v1.5 による鍵の暗号化を禁じる**（Bleichenbacher 型の攻撃。RFC 8725 §3.2 も避けるよう求める）。**MPAS の JWE は id_token の暗号化だけで、鍵の暗号化は RSA-OAEP**（Open棟梁 の `JWE_RsaOaepAesGcm`）、**登録で alg を選べない**ので、**広告する一覧が、暗号化に使う alg の全部**である。**一覧に RSA1_5 が無く、RSA-OAEP だけであること**を測る。 |
| 根拠 | OWASP ASVS 5.0.0 11.3.1・Appendix C / OIDC Discovery 1.0 §3 / #648 |
| テスト | `RT64805_JWEの鍵の暗号化にRSA1_5を広告しない` |

**検証（合否を判定する）**

- **`id_token_encryption_alg_values_supported` に RSA1_5 が無い**
- `id_token_encryption_alg_values_supported` は RSA-OAEP だけ
- `userinfo_encryption_alg_values_supported` に RSA1_5 が無い
- `request_object_encryption_alg_values_supported` に RSA1_5 が無い
- `authorization_encryption_alg_values_supported` に RSA1_5 が無い
- `introspection_encryption_alg_values_supported` に RSA1_5 が無い

## RT-653.1 **上流の Token の口がリダイレクトする OIDC の上流で ID 連携すると、上流が認可コードを返しても、下流は転送の先へ要求を送り直さず、戻りは 500 にせず、エラーの画面を出し、サインインさせない**

| | |
|---|---|
| 観点 | **外へ出す要求は、意図しないリダイレクトを追わない**（資格情報を載せた要求を、別の相手へ送り直さない）。**読めない応答（3xx の本文）は、上流の設定の誤りとして、500 にせず、理由を残してエラーの画面にする。****以前は追い、307 なら本文（client_secret・認可コード）ごと転送の先へ送り直した。** |
| 根拠 | OWASP ASVS 5.0.0 15.3.2 / #653 |
| テスト | `RT65301_上流のTokenの口がリダイレクトしても追わずに500にせず断る` |

**手順**

1. 管理画面で、Token の口を、307 で別のパスへ送り直すテストの受け口（http://127.0.0.1:<ポート>/token）にした OIDC の上流の行を足す（認可の口・UserInfo の口は上流のもの）
1. 上流でサインインしておき、下流でその上流を選んで ID 連携する
1. 下流は Token の口へ送り、307 を受ける。転送の先へは送り直さず、下流の戻りは、エラーの画面を出す

**検証（合否を判定する）**

- 上流は認可コードを返す（上流の行の認可の口とクライアントは正しい）
- 下流が Token の口へ送った（測りたい分岐に届いた）
- 転送の先（/moved/token）に届いた要求の数（追わない）
- 下流の戻りの状態コード（エラーの画面。以前は 500、net48 は例外の画面への 302）
- 下流にサインインしていない
- 操作ログの断った理由（追わずに受けた 3xx の応答を、読めない応答として断った）

## RT-654.1 **サインインの画面で、居る利用者のパスワードを誤ると、操作ログに `method: password, reason: wrong_password` の行が残る。行に、送ったパスワードは無い**

| | |
|---|---|
| 観点 | **以前は残さなかった**（成功だけを書いていた）。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1・16.2.5 / #654 |
| テスト | `RT65401_パスワードの誤りを操作ログに残す` |

**手順**

1. 誤ったパスワードで送る
1. 操作ログの行を読む

**検証（合否を判定する）**

- 操作ログに、パスワードの誤りの行が残る
- 操作ログのどの行にも、送ったパスワードは無い

## RT-654.2 **サインインの画面で、居ない利用者名で送ると、操作ログに `reason: unknown_user` と入れた値（`entered: "…"`）の行が残る**

| | |
|---|---|
| 観点 | **以前は残さなかった。** 画面の文言は、居る利用者のパスワードの誤りと同じ（#294）。**ログでは見分ける**（吹き付けに気付くため。人の判断で、入れた値を 64 文字で切って書く）。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1 / #654 |
| テスト | `RT65402_居ない利用者を操作ログに残す` |

**手順**

1. 居ない利用者名で送る
1. 操作ログの行を読む

**検証（合否を判定する）**

- 操作ログに、居ない利用者の行が、入れた値と一緒に残る

## RT-654.3 **パスワードを続けて誤ってロックアウトが掛かると、操作ログに `reason: lockout_started` の行が残り、その後の試みは `reason: locked_out` で残る**

| | |
|---|---|
| 観点 | **以前は、ロックアウトの画面を返すだけで、ログに残さなかった**（ロックアウトの数えは、ストアの中にしか無かった）。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1 / #654 |
| テスト | `RT65403_ロックアウトを操作ログに残す` |

**手順**

1. ロックアウトの画面になるまで、誤ったパスワードを送る
1. もう一度送る（ロックアウトの間の試み）
1. 操作ログの行を読む

**検証（合否を判定する）**

- 操作ログに、ロックアウトが掛かった行が残る（20 回目）
- 操作ログに、ロックアウトの間の試みの行が残る

## RT-654.4 **`/token` の `grant_type=password` で、パスワードを誤ると `method: ropc, reason: wrong_password`、居ない利用者名なら `reason: unknown_user` の行が、クライアントと一緒に操作ログに残る**

| | |
|---|---|
| 観点 | **以前は、2FA・未確認のメアドなどで断った分だけを書き、パスワードの誤りと居ない利用者は残さなかった。** 応答はどちらも `invalid_grant`（#443）。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1 / RFC 6749 §5.2 / #654 |
| テスト | `RT65404_ROPCの失敗を操作ログに残す` |

**手順**

1. 居る利用者で、誤ったパスワードを送る
1. 居ない利用者名で送る
1. 操作ログの行を読む

**検証（合否を判定する）**

- 操作ログに、ROPC のパスワードの誤りの行が残る
- 操作ログに、ROPC の居ない利用者の行が残る

## RT-654.5 **コードの 2FA（Email）で間違えると、操作ログに `method: 2fa_code, reason: wrong_code` の行が残る。続けて間違えてロックアウトが掛かると `reason: lockout_started`、その後の試みは `reason: locked_out` で残る**

| | |
|---|---|
| 観点 | **以前は、2FA の成功（`has signed in with 2FA.`）だけを書き、失敗とロックアウトは画面を返すだけだった。****部品は、この失敗でロックアウトが掛かっても失敗を返すことがある**ので、試みの前と後の状態で理由を決める。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1 / #654 |
| テスト | `RT65405_コードの2FAの失敗を操作ログに残す` |

**手順**

1. 利用者を作り、2FA を有効にする
1. パスワードでサインインし、手段に Email を選ぶ
1. 間違ったコードを 1 回送り、操作ログの行を読む
1. ロックアウトの画面になるまで、間違ったコードを送る（上限 21 回）
1. もう一度送る（ロックアウトの間の試み）

**検証（合否を判定する）**

- 操作ログに、コードの誤りの行が残る
- 操作ログに、ロックアウトが掛かった行が残る（20 回目）
- 操作ログに、ロックアウトの間の試みの行が残る

## RT-654.6 **認証アプリ（TOTP）のコードを間違えると `method: 2fa_authenticator, reason: wrong_code`、回復コードを間違えると `method: 2fa_recovery_code, reason: wrong_code` の行が、操作ログに残る**

| | |
|---|---|
| 観点 | **以前は残さなかった。** 認証アプリと回復コードは net10.0 版だけ。 |
| 根拠 | OWASP ASVS 5.0.0 16.3.1 / #654 |
| テスト | `RT65406_認証アプリと回復コードの失敗を操作ログに残す` |

**手順**

1. 利用者を作り、認証アプリを登録して 2FA を有効にする
1. パスワードでサインインし、認証アプリを選び、間違ったコードを送る
1. 回復コードの画面で、間違った回復コードを送る

**検証（合否を判定する）**

- 操作ログに、認証アプリのコードの誤りの行が残る
- 操作ログに、回復コードの誤りの行が残る

## RT-654.7 **管理のロールの無い利用者が、利用者の管理画面（`/UsersAdmin`）と、ロールで閉じた画面（`[Authorize(Roles = …)]` の `/Manage/Saml2OAuth2DataList`）を開くと、操作ログに `Authorization failed [resource: …, reason: forbidden, user: …]` の行が残る**

| | |
|---|---|
| 観点 | **以前は、断るだけで残さなかった**（管理画面はエラーの画面、ロールで閉じた画面は既定の転送）。**画面の応答は変えない。** |
| 根拠 | OWASP ASVS 5.0.0 16.3.2 / #654 |
| テスト | `RT65407_認可の失敗を操作ログに残す` |

**手順**

1. サインインする
1. 利用者の管理画面を開く
1. ロールで閉じた画面を開く
1. 操作ログの行を読む

**検証（合否を判定する）**

- ロールで閉じた画面は開かない（HTTP 200 にならない）
- 操作ログに、利用者の管理画面を断った行が残る
- 操作ログに、ロールで閉じた画面を断った行が残る

**観測（判定しない）**

- 利用者の管理画面の応答
- ロールで閉じた画面の応答

## RT-657.1 **サインアップで、改行を含む利用者名を断り、画面に理由を出す。利用者は作られず、操作ログに偽の行が入らない**

| | |
|---|---|
| 観点 | **以前は作られ、その名前を書く操作ログの行（`… has signed up.` など）が分かれて、偽の行が行の頭から入った**（ログの偽造）。 |
| 根拠 | OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657 |
| テスト | `RT65701_サインアップで制御文字を含む利用者名を断る` |

**手順**

1. サインアップを送る

**検証（合否を判定する）**

- サインアップの画面が出し直される（確認のメールの画面にならない）
- 理由（利用者名に制御文字は使えない）を出す
- 改行を含む名前の利用者は居ない
- 操作ログの、この回の偽の行（名前の改行で分かれた行）

## RT-657.2 **利用者の管理画面の利用者名の変更で、改行を含む利用者名を断り、画面に理由を出す。利用者名は変わらず、操作ログに偽の行が入らない**

| | |
|---|---|
| 観点 | **以前は変更が通り、その名前を書く操作ログの行（`… has changed own user name.` など）が分かれた**（ログの偽造）。 |
| 根拠 | OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657 |
| テスト | `RT65702_利用者名の変更で制御文字を含む利用者名を断る` |

**手順**

1. 使い捨ての利用者を作る
1. 利用者名を、改行を含む名前に変えようとする

**検証（合否を判定する）**

- 変更が断られ、画面が出し直される（リダイレクトしない）
- 理由（利用者名に制御文字は使えない）を出す
- 改行を含む名前の利用者は居ない
- 操作ログの、この回の偽の行（名前の改行で分かれた行）
- 利用者名は元のまま

## RT-657.3 **管理者の利用者の作成（`/UsersAdmin/Create`）で、改行を含む利用者名を断り、画面に理由を出す。利用者は作られず、操作ログに偽の行が入らない**

| | |
|---|---|
| 観点 | **以前は作られた**（ログの偽造。画面を通らない一括取り込みも、同じ確かめを通る）。 |
| 根拠 | OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657 |
| テスト | `RT65703_管理者の作成で制御文字を含む利用者名を断る` |

**手順**

1. 改行を含む利用者名で作ろうとする

**検証（合否を判定する）**

- 作成が断られ、画面が出し直される（リダイレクトしない）
- 理由（利用者名に制御文字は使えない）を出す
- 改行を含む名前の利用者は居ない
- 操作ログの、この回の偽の行（名前の改行で分かれた行）

## RT-657.4 **管理者の利用者の編集（`/UsersAdmin/Edit`）で、改行を含む利用者名へ変えるのを断り、画面に理由を出す。利用者名は元のまま、操作ログに偽の行が入らない**

| | |
|---|---|
| 観点 | **以前は変えられた**（ログの偽造）。 |
| 根拠 | OWASP ASVS 5.0.0 2.2.1・16.4.1 / #657 |
| テスト | `RT65704_管理者の編集で制御文字を含む利用者名を断る` |

**手順**

1. 管理画面で利用者 e2e_rt657_2d653047 を作る
1. 改行を含む利用者名へ変えようとする

**検証（合否を判定する）**

- 変更が断られ、画面が出し直される（リダイレクトしない）
- 理由（利用者名に制御文字は使えない）を出す
- 改行を含む名前の利用者は居ない
- 操作ログの、この回の偽の行（名前の改行で分かれた行）
- 利用者名は元のまま（一覧に元の名前の行が在る）

# FA. FAPI（クライアント登録ごとに通る経路）

## FA-1.1 client_mode=fapi1 のクライアントは、client_secret でも、PKCE(S256) だけ（クライアント認証なし）でも認可コードを引き換えられず、private_key_jwt なら引き換えられる

| | |
|---|---|
| 観点 | **登録が上位のクライアントほど、通る経路が狭い。**CheckClientMode は ClientModePolicy の表（経路 × 何を証明したか）で判定する。**FAPI 1.0 Advanced は、クライアント認証を MTLS か private_key_jwt に限り（§5.2.2 の 14）、パブリック クライアントを認めない（同 16）。****以前は PKCE の S256 だけの行が fapi1 も通していた**（#500）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / #222 / #500 |
| テスト | `FA0101_fapi1はクライアント認証の無い引き換えとclient_secretを通さない` |

**手順**

1. 対照 : normal 登録のクライアントは、client_secret で通る
1. fapi1 ＋ client_secret（PKCE 無し）
1. fapi1 ＋ PKCE(S256) だけ（クライアント認証なし。DPoP の証明は添える。断る理由を送信者の拘束と分けるため）
1. (3') 対照 : private_key_jwt の fapi1 の登録（FAPI1_PrivateKeyJwt_Client）は、PKCE と private_key_jwt で通る
1. fapi1 ＋ ROPC / client_credentials

**検証（合否を判定する）**

- 対照（normal）は通る
- client_secret だけでは通らない
- エラーは unauthorized_client
- PKCE(S256) だけでは通らない
- PKCE(S256) だけのエラーは unauthorized_client
- private_key_jwt なら通る
- ROPC は通らない
- client_credentials は通らない

**補足**

- **ROPC / client_credentials は、サーバ全体では有効**（-Launch は Implicit / ROPC を有効にして起動する。#220）。**塞いでいるのは、このクライアントの登録**であることが、(1) の対照で分かる。

## FA-1.2 fapi1 の refresh_token は、非対称の証明でだけ使える

| | |
|---|---|
| 観点 | **使えない資格情報は渡さない**（#224 の段階 2）という原則は変わらない。変わったのは前提で、**#239 の段階 3 で refresh_token の行を証明ごとに分けた**（`private_key_jwt` / mTLS なら fapi1 / fapi2 も通す。`client_secret` では通さない）。**FAPI は refresh token を禁じていない**ので、以前のように「fapi1 には発行しない」では、期限が切れるたびに認可からやり直しになる。 |
| 根拠 | RFC 6749 §5.1 / §6 / FAPI 1.0 Advanced / #224 / #239 |
| テスト | `FA0102_fapi1のrefresh_tokenは非対称の証明でだけ使える` |

**手順**

1. 対照 : normal 登録では、refresh_token で更新できる
1. fapi1 で private_key_jwt と PKCE(S256) のトークンを取る（DPoP の証明を添える。#499・#500）
1. client_secret で更新しようとする（fapi1 には認めない証明）

**検証（合否を判定する）**

- 対照（normal）は更新できる
- refresh_token が発行される（#239 の段階 3 で開いた）
- client_secret では更新できない
- エラーは invalid_client（private_key_jwt の登録を、秘密では認証しない）

**補足**

- **fapi1 の登録は、秘密で認証してもトークンを取れない**（#500）ので、**更新に使う refresh_token は `private_key_jwt` の登録が持つ。** その登録を秘密で認証すると、表（refresh_token × client_secret は normal だけ）より先に、登録の認証の方法で `invalid_client` になる（#307）。以前は、秘密も持つ fapi1 の登録（FAPI1_Client）が PKCE だけでトークンを取れたので、表の `unauthorized_client` を測れていた。
- **(1) の対照で、サーバ全体では refresh_token が有効**であることが分かる。fapi1 が更新できないのは**証明の種類**によるもので、登録種別そのものではない（`private_key_jwt` / mTLS なら通る。`RT-239.5` が fapi2 で測っている）。

## FA-1.3 fapi1 のクライアントが client_secret と PKCE(S256) を両方送ると、拒否される

| | |
|---|---|
| 観点 | **表の「認可コード × client_secret と PKCE の併用」の行は、normal だけを通す。****fapi1 を通すのは、private_key_jwt・mTLS の行だけ**（併用の経路では PKCE は検証だけ行い、判定には使わない。#220。PKCE だけの行も fapi1 を通さない。#500）。FAPI 1.0 Advanced は client_secret を認めていないので、拒否は設計どおり（#224）。 |
| 根拠 | FAPI 1.0 Advanced §5.2.2 / RFC 7636 / #224 |
| テスト | `FA0103_fapi1はclient_secretとPKCEの併用を通さない` |

**手順**

1. PKCE(S256) で認可コードを取り、client_secret と code_verifier の両方を送って交換する

**検証（合否を判定する）**

- トークンを返さない
- エラーは unauthorized_client

**補足**

- **設計どおり**（#224 の段階 2 で、拒否のままとすることにした）。FAPI 1.0 Advanced は client_secret によるクライアント認証を認めていない（private_key_jwt か mTLS）。**client_secret を送らず PKCE だけで送っても通らない**（FA-1.1。FAPI 1.0 Advanced §5.2.2 の 16。#500）。

## FA-1.4 fapi1 のクライアントは、Hybrid フロー（code id_token）で code も id_token も受け取らず、unauthorized_client が RP へ返る

| | |
|---|---|
| 観点 | **表の Hybrid の行は normal だけを通す。**以前はトークンを作る時点で拒否し、error=access_denied を返していた（#224 の段階 0 で記録）。段階 2 で、**要求を検証する時点**（redirect_uri を確かめた直後）で判定し、unauthorized_client を RP へリダイレクトで返すようにした。 |
| 根拠 | RFC 6749 §4.2.2.1 / OIDC Core §3.3 / FAPI 1.0 Advanced / #224 |
| テスト | `FA0104_fapi1はHybridフローを通さない` |

**手順**

1. 対照 : normal 登録のクライアントは、Hybrid で code と id_token を受け取る
1. fapi1 登録のクライアントで、同じ要求を送る

**検証（合否を判定する）**

- 対照（normal）は code を受け取る
- code を受け取らない
- id_token を受け取らない
- RP へリダイレクトで返す
- エラーは unauthorized_client

## FA-2.1 client_mode=fapi2 のクライアントは、client_secret でも PKCE でも通らない

| | |
|---|---|
| 観点 | **fapi2 に達するのは x509（mTLS）だけ。**PKCE の S256 で上がるのは fapi1 までなので、**平文の経路は全滅する**。FAPI2 のクライアントは、Request Object（JAR）＋ 証明書で使う想定（`RT-197` が request_uri 経路を測っている）。 |
| 根拠 | FAPI 2.0 / #222 |
| テスト | `FA0201_fapi2はclient_secretもPKCEも通さない` |

**手順**

1. client_secret（交換に code_verifier を送らない）
1. PKCE(S256)（client_secret 無し）

**検証（合否を判定する）**

- client_secret では通らない
- PKCE(S256) でも通らない
- エラーは invalid_client（認証の方法を明示した登録は、PKCE だけでは認証しない）

**補足**

- **これは設計どおり。** fapi2 の登録は、証明書（x509）か private_key_jwt を伴う経路でだけ通る（**PKCE との併用は `RT-294.51`**）。**通る側は FA-6.1 で測る**（net10.0 版のみ。net48 版は手動。#226）。

## FA-3.1 client_mode=device のクライアントは、PKCE(S256) の認可コードが通る

| | |
|---|---|
| 観点 | **表の「認可コード × PKCE の S256」の行は、device も通す**（LIR 用）。以前の大小比較では device は fapi2 より大きい値で、この経路は例外措置としてハードコードされていた（#224 の段階 1 で表に置き換えた）。**その行が効いていることを測る。** |
| 根拠 | RFC 8628（Device Authorization Grant）/ #222 / #634 |
| テスト | `FA0301_deviceはPKCEの経路を通る` |

**手順**

1. PKCE(S256) で認可コードを取り、交換する

**検証（合否を判定する）**

- トークンが返る
- refresh_token が発行される

**補足**

- **表のこの行から device を外すと、ここは通らない。**表を書き換えるときは、この経路を壊さないこと（#224）。
- **refresh_token の経路を device の登録にも開いた**ので、device の登録にも発行する（#634。更新は RT-634.1 が測る）。**以前は normal の登録だけ**で、device の登録には発行しなかった（#224 の段階 2。それより前は発行していたが、使えなかった）。

## FA-3.2 client_mode=device のクライアントは、private_key_jwt の認可コードではトークンを得られない

| | |
|---|---|
| 観点 | **表の「認可コード × private_key_jwt」の行から device を外した**（#346）。#224 で「水準の大小」の比較を表に移したときに入った行で、意図の記録が無かった。**device は入力の乏しい機器のための登録**（RFC 8628）であり、秘密鍵を持たせて認可コードを使う理由が無い。**認証は通り、登録種別の判定で断られる**こと（`unauthorized_client`）を測る。 |
| 根拠 | RFC 8628 / RFC 6749 §5.2 / #224 / #346 |
| テスト | `FA0302_deviceはprivate_key_jwtの認可コードでは通らない` |

**手順**

1. 認可コードを取る（認可エンドポイントは、PKCE の行があるので device にも開いている）
1. client_assertion（private_key_jwt）で交換する

**検証（合否を判定する）**

- HTTP 400
- エラーは unauthorized_client（認証は通り、登録種別で断られた）
- access_token は返らない

**補足**

- **PKCE だけの経路（FA-3.1）は残してある**（元の実装の例外措置）。

## FA-4.1 Device AuthZ グラントは、登録種別が normal と device のクライアントにだけ許す

| | |
|---|---|
| 観点 | **このグラントは client_secret（またはパブリック）で通る。**fapi1 / fapi2 / fapi_ciba の登録は、より強いクライアント認証（PKCE / private_key_jwt / mTLS）を求めているので、この経路を使わせてはならない。**以前は登録種別を判定しておらず、client_secret だけでトークンが出ていた**（#224）。 |
| 根拠 | RFC 8628 / RFC 6749 §5.2（unauthorized_client）/ #224 |
| テスト | `FA0401_DeviceAuthZはnormalとdeviceの登録にだけ許す` |

**手順**

1. 対照 : device / normal の登録は、開始できる
1. fapi1 / fapi2 / fapi_ciba の登録は、開始の時点で拒否される
1. fapi2（FAPI2_Client）は、クライアント認証の段で断られる

**検証（合否を判定する）**

- Device_Client は device_code を得る
- MVC_Sample は device_code を得る
- FAPI1_Client は unauthorized_client（400）
- TestClient4_8 は unauthorized_client（400）
- FAPI2_Client は invalid_client（401）

**補足**

- **client_secret は正しいものを送っている。** 拒否の理由は認証の失敗ではなく、**登録種別がこのグラントを許さないこと**（だから invalid_client ではなく unauthorized_client）。
- **`FAPI1_Client` は方法を明示しておらず、`TestClient4_8` は `client_secret_basic` を登録している**ので、**`client_secret` で認証が通り、登録種別の判定まで進む**（`unauthorized_client`）。**どちらの道でも、このグラントは使えない。**
- **トークン発行（/token）側でも同じ判定をしている**が、開始で弾かれるため到達できず、この E2E では単独で測っていない。

## FA-5.1 CIBA を normal 登録のクライアントで使うと、開始（/ciba_authz）で unauthorized_client になる

| | |
|---|---|
| 観点 | **利用者にプッシュ通知を送る前に断る。**以前は開始で登録種別を見ておらず、利用者に通知が届き、承認させた後でトークンの段階（unsupported_grant_type）で拒否していた（#224 の段階 0 で記録）。段階 2 で、開始の時点で判定するようにした（Device AuthZ の C-18 と同じ考え方）。 |
| 根拠 | OpenID Connect CIBA Core §13 / #224 |
| テスト | `FA0501_CIBAはfapi_ciba以外の登録を開始で断る` |

**手順**

1. 利用者 : 認証デバイスを登録する（通知を受けられる状態にしておく）
1. normal 登録のクライアントで、CIBA の認証リクエストを送る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- auth_req_id を返さない（利用者へ通知しない）
- HTTP 400
- エラーは unauthorized_client

**補足**

- **(1) で端末を登録してあるので、以前の実装なら通知が送られていた。**開始で断ったので、auth_req_id は発行されず、利用者は何も操作しない。

## FA-5.2 client_mode が既知でない値（fapi_1）のクライアントは、開始（/ciba_authz）で unauthorized_client になる

| | |
|---|---|
| 観点 | **既知でない登録値は、不正な登録として拒否する**（#224 の段階 2）。以前は fapi2 とみなしていた。「一番厳しい種別」に倒す作りは、種別が増えると意味が変わるため、やめた。なお client_mode を書いていない登録は normal で、これには当たらない。 |
| 根拠 | #224 |
| テスト | `FA0502_登録種別が既知でない値ならCIBAを断る` |

**手順**

1. 利用者 : 認証デバイスを登録する
1. 登録値が不正なクライアントで、CIBA の認証リクエストを送る

**検証（合否を判定する）**

- 端末の登録 : HTTP 200
- 端末の登録 : 本文は OK
- auth_req_id を返さない（利用者へ通知しない）
- HTTP 400
- エラーは unauthorized_client

## FA-6.1 client_mode=fapi2 のクライアントは、mTLS（Subject が一致する証明書）の認可コードで通る

| | |
|---|---|
| 観点 | **fapi2 を通すのは、ClientModePolicy の表の「認可コード × mTLS」の行だけ。**FA-2.1 は client_secret / PKCE では通らないことを測っており、本テストは**その対照（通る側）**。net48 版は -NetFxMtls のときだけ（14_TESTING.md）。 |
| 根拠 | RFC 8705 §2.1（tls_client_auth）/ FAPI 2.0 / #226 |
| テスト | `FA0601_fapi2はmTLSの認可コードで通る` |

**手順**

1. 認可コードを取り、Subject が一致する自己署名の証明書を添えて交換する（client_secret は送らない）

**検証（合否を判定する）**

- トークンが返る
- fapi クレームは登録どおり fapi2
- アクセス トークンに cnf が載る（証明書に紐づく）
- refresh_token が発行される（mTLS で更新できる証明）

**補足**

- **#239 の段階 3 で、mTLS / private_key_jwt なら fapi1 / fapi2 にも開いた。**以前は「証明によらず normal だけ」だったので、発行もされなかった。**実際に更新できることは `FA-6.5` が測る**（#245 の段階 1）。

## FA-6.2 mTLS のクライアントは、証明書が無い・Subject が一致しないと invalid_client（401）になる

| | |
|---|---|
| 観点 | **クライアント認証は、証明書の Subject と登録の tls_client_auth_subject_dn の一致で行う。**client_secret を送らず、証明書も一致しなければ、認証に失敗する（RFC 6749 §5.2 : invalid_client）。 |
| 根拠 | RFC 8705 §2.1 / RFC 6749 §5.2 / #226 |
| テスト | `FA0602_証明書が無いかSubjectが違うならinvalid_client` |

**手順**

1. 証明書を添えずに交換する
1. Subject が違う証明書を添えて交換する

**検証（合否を判定する）**

- トークンを返さない
- HTTP 401
- エラーは invalid_client
- トークンを返さない
- HTTP 401
- エラーは invalid_client

## FA-6.3 client_mode が既知でない値（fapi_1）のクライアントは、Subject が一致する証明書でも通らない

| | |
|---|---|
| 観点 | **既知でない登録値は、不正な登録として拒否する**（#224 の段階 2 の E）。以前は fapi2 とみなしていたので、**この経路（認可コード × mTLS）では通っていた**。FA-5.2（CIBA）は以前の扱いでも拒否されるため区別できず、違いが出るのはここだけ。 |
| 根拠 | #224 / #226 |
| テスト | `FA0603_登録種別が既知でない値なら証明書が一致しても通さない` |

**手順**

1. 認可リクエストを送る
1. 証明書で認証できることを、トークン エンドポイント（client_credentials）で確かめる

**検証（合否を判定する）**

- 認可コードを発行しない
- エラーは unauthorized_client
- トークンを返さない
- エラーは unauthorized_client（認証は通っている）
- 説明は「登録値が不正」

## FA-6.4 mTLS で得たアクセス トークンは cnf を持ち、その証明書を提示した要求でしか使えない

| | |
|---|---|
| 観点 | **cnf は、トークンを証明書に紐づける**（sender-constrained。RFC 8705 3）。値は**証明書（DER）の SHA-256 を BASE64URL したもの**（同 3.1）。保護されたリソース（ここでは /userinfo）は、**提示された証明書と照合して**、合わなければ受け付けない。紐づいていないトークン（cnf 無し）は、これまでどおり bearer として扱う。 |
| 根拠 | RFC 8705 §3 / §3.1 / RFC 6750 §3.1 |
| テスト | `FA0604_証明書に紐づくトークンはその証明書の要求でしか使えない` |

**手順**

1. mTLS でトークンを取り、cnf の値を確かめる
1. 同じ証明書を提示して /userinfo を呼ぶ
1. 証明書を提示せずに /userinfo を呼ぶ
1. 別の証明書を提示して /userinfo を呼ぶ

**検証（合否を判定する）**

- cnf の x5t#S256 は、証明書の SHA-256（BASE64URL）
- HTTP 200
- sub が返る
- HTTP 401
- エラーは invalid_token
- 利用者の属性を返さない
- HTTP 401
- エラーは invalid_token

## FA-6.5 client_mode=fapi2 のクライアントは、mTLS で refresh_token を使える

| | |
|---|---|
| 観点 | **`ClientModePolicy` の表で、E2E が無かった唯一の行**（`refresh_token × mTLS`。#245 の段階 1）。#239 の段階 3 で **fapi1 / fapi2 にも refresh_token を開いた**が、**開いたのは `private_key_jwt`（`RT-239.5`）と mTLS の 2 つ**で、**mTLS の側は「発行される」ことだけを `FA-6.1` が見ており、実際に更新できるかは測っていなかった。****client_secret では開かない**ことも、ここで対照として見る（FAPI は秘密ベースの認証を認めない）。 |
| 根拠 | RFC 8705 §2.1 / FAPI 2.0 / #239 の段階 3 / #245 の段階 1 |
| テスト | `FA0605_mTLSでrefresh_tokenを使える` |

**手順**

1. mTLS の認可コードで、refresh_token を得る
1. 同じ証明書を提示して更新する
1. （対照）証明書を提示せずに更新すると通らない

**検証（合否を判定する）**

- refresh_token が返る
- 新しいアクセス トークンが返る
- 更新後のトークンにも cnf が載る（証明書に紐づく）
- 更新後も fapi クレームは登録どおり fapi2
- トークンを返さない
- エラーは invalid_client

**補足**

- **fapi2 は client_secret を通さない**ので、証明書が無ければ更新できない（表の `refresh_token × Any → normal` の行には当たらない）。

# 21. OAuth 2.1（許されない経路の抑止）

## 21-1.1 OAuth 2.1 が許さない経路（Implicit / ROPC / PKCE 無し）が、締めた登録では塞がる

| | |
|---|---|
| 観点 | **サーバ全体は開いたままで測る。** -Launch は Implicit / ROPC を有効にし、RequirePkce も false のまま。**塞いでいるのはクライアントの登録**であることを、対照（normal 登録は通る）と並べて確かめる（#222）。 |
| 根拠 | OAuth 2.1 draft §2.1.2 / §4.1.1 / #222 |
| テスト | `OA2101_締めたクライアントでは許されない経路が塞がる` |

**手順**

1. 対照 : normal 登録は、PKCE 無しでも ROPC でも通る
1. PKCE 無しの認可 : require_pkce のクライアントでは塞がる
1. ROPC : fapi1 のクライアントでは塞がる
1. Implicit : fapi1 のクライアントでは塞がる

**検証（合否を判定する）**

- 対照は PKCE 無しで認可コードが返る
- 対照は ROPC が通る（＝サーバ全体では有効）
- 認可コードを発行しない
- エラーは invalid_request
- ROPC は拒否される
- access_token を返さない

**補足**

- **(1) との対比が要点。** 同じサーバ・同じ設定で、**登録の違いだけで経路が塞がっている**。移行では、締められるクライアントから順に登録を変えていける（#221）。

## 21-2.1 アクセス トークンは Authorization ヘッダでのみ受け付ける（クエリ文字列では受けない）

| | |
|---|---|
| 観点 | **OAuth 2.1 は、URI クエリ文字列でのトークン送信を禁止している**（RFC 6750 §2.3 の form-encoded / URI query は廃止）。**URL はログ・Referer・履歴に残る**ため。`ANALYSIS-IdP.md` の D-12 で「ヘッダのみ（要再確認）」としていた項目を、実際に測る。 |
| 根拠 | OAuth 2.1 draft §4.3 / RFC 6750 §2.3 / #222 |
| テスト | `OA2102_アクセストークンはヘッダでのみ受け付ける` |

**手順**

1. トークンを取得する
1. 対照 : Authorization ヘッダで /userinfo を呼ぶ
1. クエリ文字列（?access_token=...）で /userinfo を呼ぶ

**検証（合否を判定する）**

- ヘッダなら答える
- クエリ文字列では答えない
- 401 を返す

**補足**

- **要求 URL はここに出さない**（トークンを含むため）。

# SA. SAML2（Web Browser SSO）

## SA-1.2 SP-initiated Web Browser SSO が成立する（要求 Redirect / 応答 POST）

| | |
|---|---|
| 観点 | **要求と応答で、それぞれ Redirect / POST が選べる**ので 4 通りある。**署名の対象が違う** — Redirect はクエリ文字列、POST は XML の中。**SP 側の照合（Audience / Recipient / InResponseTo / RelayState）がすべて通ること**を見る（#276 で足した）。 |
| 根拠 | SAML 2.0 Core / Bindings 3.4・3.5 / Web SSO Profile / #275 |
| テスト | `SA0102_Redirect要求とPost応答で成立する` |

**手順**

1. 自己テストのボタンを押す（要求を組み立てて IdP へ）
1. IdP が応答（アサーション）を返す
1. SP の照合が、すべて通る

**検証（合否を判定する）**

- IdP のエンドポイントへ送られる
- 自動送信フォームで返る（action は SP）
- フォームに SAMLResponse がある
- 応答の XML を復号して読める
- StatusCode は Success
- Assertion を含む
- NameID がある
- Conditions に NotOnOrAfter がある
- NotOnOrAfter を時刻として読める
- 有効期限の幅が 25〜35 分（雛形の 30 分）
- XML の中に署名がある
- HTTP 200（結果の画面）
- 判定は NORMAL_END
- 照合していない項目が無い
- 画面に「✓ 検証できた」が出る
- 画面に「✓ 一致」が出る
- 画面に「✓ 自分の entityID」が出る
- 画面に「✓ 自分の ACS URL」が出る
- 画面に「✓ 送った要求の ID と一致」が出る
- 画面に「✓ 期限内」が出る
- RelayState が送った state と一致する

**補足**

- **NameID と XML は画面に出ているが、ここでは値を報告しない**（利用者を指す値のため）。**有無と照合の結果だけを見る。**

## SA-1.4 SP-initiated Web Browser SSO が成立する（要求 POST / 応答 POST）

| | |
|---|---|
| 観点 | **要求と応答で、それぞれ Redirect / POST が選べる**ので 4 通りある。**署名の対象が違う** — Redirect はクエリ文字列、POST は XML の中。**SP 側の照合（Audience / Recipient / InResponseTo / RelayState）がすべて通ること**を見る（#276 で足した）。 |
| 根拠 | SAML 2.0 Core / Bindings 3.4・3.5 / Web SSO Profile / #275 |
| テスト | `SA0104_Post要求とPost応答で成立する` |

**手順**

1. 自己テストのボタンを押す（要求を組み立てて IdP へ）
1. IdP が応答（アサーション）を返す
1. SP の照合が、すべて通る

**検証（合否を判定する）**

- 要求の自動送信フォームが返る（HTTP 200）
- フォームに SAMLRequest がある
- 自動送信フォームで返る（action は SP）
- フォームに SAMLResponse がある
- 応答の XML を復号して読める
- StatusCode は Success
- Assertion を含む
- NameID がある
- Conditions に NotOnOrAfter がある
- NotOnOrAfter を時刻として読める
- 有効期限の幅が 25〜35 分（雛形の 30 分）
- XML の中に署名がある
- HTTP 200（結果の画面）
- 判定は NORMAL_END
- 照合していない項目が無い
- 画面に「✓ 検証できた」が出る
- 画面に「✓ 一致」が出る
- 画面に「✓ 自分の entityID」が出る
- 画面に「✓ 自分の ACS URL」が出る
- 画面に「✓ 送った要求の ID と一致」が出る
- 画面に「✓ 期限内」が出る
- RelayState が送った state と一致する

**補足**

- **NameID と XML は画面に出ているが、ここでは値を報告しない**（利用者を指す値のため）。**有無と照合の結果だけを見る。**

## SA-2.1 /samlmetadata が、entityID・証明書・NameIDFormat・SSO の口を出す

| | |
|---|---|
| 観点 | **SP は、この XML だけを見て IdP に繋ぐ。****entityID が応答の Issuer と違えば、SP の照合が落ちる。****SSO の口が違えば要求が届かず、証明書が違えば署名を検証できない。****E2E が 1 件も無かった口である**（#275）。 |
| 根拠 | SAML 2.0 Metadata 2.4.3（IDPSSODescriptor）/ #275 |
| テスト | `SA0201_メタデータの中身がIdPの設定と揃っている` |

**手順**

1. XML として読める
1. entityID が、OIDC の issuer と同じ値である
1. IDPSSODescriptor に、署名用の証明書がある
1. NameIDFormat を 3 種とも広告している
1. SSO の口が、Redirect と POST の両方にあり、設定と一致する
1. 公開情報なので、許していないオリジンにも開く

**検証（合否を判定する）**

- HTTP 200
- Content-Type
- XML として読める
- entityID = Discovery の issuer
- IDPSSODescriptor がある
- protocolSupportEnumeration
- 署名用の X509Certificate がある
- NameIDFormat の件数
- urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified を広告する
- urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress を広告する
- urn:oasis:names:tc:SAML:2.0:nameid-format:persistent を広告する
- SingleSignOnService の件数
- HTTP-Redirect の Location
- HTTP-POST の Location
- Access-Control-Allow-Origin

**観測（判定しない）**

- WantAuthnRequestsSigned
  - **固定で true を出している**（Open棟梁 の雛形）。**振る舞いも揃えた**：署名を確かめられない要求は、鍵を登録していないクライアントのものも断る（#400。以前は通していた。`RT-400.1`）。

## SA-2.2 メタデータは、退役させる途中の署名証明書も並べて広告する

| | |
|---|---|
| 観点 | **鍵を入れ替えられること**（#292 の段階 3）。**SP はメタデータをキャッシュする**ので、**1 本だけ広告していると、替えた瞬間に検証できなくなる。****2 本並べておけば、SP がどちらでも検証できる**（**受け取る側は全部試す**。`SAML2Client.VerifyResponseWithReason` の鍵の列を受ける版）。 |
| 根拠 | SAML 2.0 Metadata 2.4.1.1 / #292 の段階 3 |
| テスト | `SA0202_メタデータが退役前の証明書も広告する` |

**手順**

1. メタデータを引く
1. 署名用の KeyDescriptor の本数を見る
1. 1 本目は、いま署名に使っている証明書である

**検証（合否を判定する）**

- HTTP 200
- XML として読める
- 1 本以上ある
- 退役前の証明書も並ぶ（設定が在れば）
- 1 本目と 2 本目は別の証明書である

**観測（判定しない）**

- 広告している署名証明書の本数
  - **`PreviousSigningCerFilePaths` に書いた分だけ増える**（区切りは空白かカンマ）。

## SA-3.1 NameIDPolicy=unspecified は、sub（既定は利用者 ID）を NameID にする

| | |
|---|---|
| 観点 | **`NameIDPolicy` の値で `NameID` の中身が変わる**（`PPIDExtension.GetSubForSAML2`）。**自己テストのボタンは `unspecified` 固定**なので、**ここだけが従来の E2E と重なる**（他の 2 種は未測定だった）。 |
| 根拠 | SAML Core 2.2.2 / 8.3 / #275 |
| テスト | `SA0301_UnspecifiedはsubをNameIDにする` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- NameID の Format が echo される
- NameID がある
- メアドではない（既定は public ＝ 利用者 ID）

## SA-3.2 NameIDPolicy=emailAddress は、利用者のメアドを NameID にする

| | |
|---|---|
| 観点 | **メタデータは広告しているのに、E2E が踏んでいなかった**（#275）。**`user.Email` をそのまま入れる**（`GetSubForSAML2`）。**利用者名とメアドは #151 の段階 3 で分かれている**ので、**`unspecified` とは必ず違う値になる。** |
| 根拠 | SAML Core 8.3.2 / #275 |
| テスト | `SA0302_EmailAddressはメアドをNameIDにする` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- NameID の Format が echo される
- NameID がメアドの形である

**補足**

- **メアドを NameID にすると、RP に利用者のメアドが渡る。****pairwise（PPID）を使っていても、この指定で素のメアドが出る**ので、**配備のときに意識すること。**

## SA-3.3 NameIDPolicy=persistent は、RP ごとに違う PPID を NameID にする

| | |
|---|---|
| 観点 | **`persistent` は `subject_types` に依らず、必ず PPID になる**（`GeneratePPIDByUserID(iss, user.Id)`）。**同じ利用者でも、RP が違えば値が違う**ので、**RP 同士が突き合わせられない**（OIDC の pairwise と同じ狙い）。**2 つのクライアントで比べる**ことで、それを測る。 |
| 根拠 | SAML Core 8.3.7 / #275 |
| テスト | `SA0303_PersistentはRPごとに違うPPIDをNameIDにする` |

**手順**

1. RP その 1（TestClient_21）
1. RP その 2（TestClient_22）
1. 2 つの RP で、値が違う
1. unspecified とも違う

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- NameID の Format が echo される
- NameID がある
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- NameID がある
- RP ごとに違う値になる
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- 同じ RP でも、unspecified とは違う値になる

**補足**

- **`subject_types` を書いていないクライアントでも、`persistent` を指定すれば PPID になる。****OIDC 側の既定（public。#151 の段階 4）とは別の話である。**

## SA-4.1 未サインインの要求はサインイン画面へ送られ、サインイン後にアサーションが返る

| | |
|---|---|
| 観点 | **SP-initiated Web Browser SSO の本来の形**である（Web SSO Profile 4.1.1）。**従来の E2E はすべてサインイン済みから始めていた**ので、**`[Authorize]` のチャレンジを通って戻る経路が未測定だった**（#275）。**送られることだけでなく、戻ってアサーションが返ることまで見る。** |
| 根拠 | SAML 2.0 Web SSO Profile 4.1.1 / #275 |
| テスト | `SA0401_未サインインならサインインさせてからアサーションを返す` |

**手順**

1. 未サインインだと、サインイン画面へ送られる
1. サインインして、同じ要求をもう一度送る
1. 返ったアサーションが、送った要求に対応している

**検証（合否を判定する）**

- まだサインインしていない（測る前提）
- リダイレクトする（302）
- 送り先はサインイン画面
- この時点でアサーションを返さない
- サインインできた
- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- InResponseTo（送った要求の ID）
- Destination（登録した ACS URL）
- Assertion を含む
- NameID がある

**補足**

- **同じ URL をもう一度送っている**（SP が `RelayState` で復帰させる形は測っていない）。**この実装の `Saml2Request` は `ReturnUrl` で戻る**ので、**ブラウザなら、サインインの後に自動で戻る。**

## SA-5.1 AssertionConsumerServiceURL が登録値と違えば、登録値へ Requester を返す

| | |
|---|---|
| 観点 | **要求に書かれた ACS URL をそのまま使うと、任意の URL へアサーションを飛ばせられる。****事前登録の値と完全一致するか、省略されているときだけ通す。****以前は `CreateSamlResponse` が `null` を返していたが、呼び出し側が `== HttpRedirect` で分岐していたため、`null` が POST 側に落ち、`action` も `SAMLResponse` も空の自動送信フォームが返っていた**（#276 の (1)）。 |
| 根拠 | SAML Core 3.2.1 / Web SSO Profile 4.1.4.1 / #276 |
| テスト | `SA0501_ACSURLが登録値と違えば登録値へエラー応答` |

**手順**

1. 登録値と違う ACS URL で、要求を送る
1. 返す先は、要求の値ではなく登録値である
1. StatusCode は Requester である

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- フォームの action
- 要求に書いた URL へは返さない
- SAMLResponse がある（空のフォームではない）
- 応答を読める
- StatusCode
- Destination（応答の宛先）
- InResponseTo（送った要求の ID）
- エラー応答に Assertion を入れない
- NameID を含まない（利用者を指す値を返さない）

**補足**

- **以前は、エラー応答にも Assertion を組み込んでいた**（`CreateSamlResponse` が `CreateResponse` と `CreateAssertion` を常に呼んでいた）。**認証が成立していないのに、認証の主張を返していた**（#278。SAML 2.0 Core 3.2.2 / 4.1.4.2 のとおり、エラー応答は `Status` だけで正当）。

## SA-5.2 未登録の Issuer には、応答せずエラー画面を返す

| | |
|---|---|
| 観点 | **応答を返す先は、事前登録の ACS URL だけ**である。**登録が無ければ、返す先が決まらない**ので、**要求に書かれた URL へは返さない**（SAML Core 3.2.1）。**以前は `action` が空の自動送信フォームが返っていた**（#276 の (1)）。 |
| 根拠 | SAML Core 3.2.1 / #276 |
| テスト | `SA0502_未登録のIssuerにはエラー画面` |

**手順**

1. 未登録の Issuer で、要求を送る

**検証（合否を判定する）**

- 500 にしない
- エラー画面が開く
- 空の自動送信フォームではない

## SA-5.3 壊れた SAMLRequest を送っても、500 にしない

| | |
|---|---|
| 観点 | **外から任意の文字列が来る口である。****base64 でない・XML でない・AuthnRequest でない**ものが来ても、**サーバの例外を見せない。****#241 と同じ観点**（JWT でない値・`iss` の無い JWT で 500 にしない）。 |
| 根拠 | #241 と同じ観点 / #275 |
| テスト | `SA0503_壊れたSAMLRequestでも500にしない` |

**手順**

1. SAMLRequest = （壊れた値 1）
1. SAMLRequest = （壊れた値 2）
1. SAMLRequest = （壊れた値 3）

**検証（合否を判定する）**

- 500 にしない
- エラー画面が開く
- 空の自動送信フォームではない
- 500 にしない
- エラー画面が開く
- 空の自動送信フォームではない
- 500 にしない
- エラー画面が開く
- 空の自動送信フォームではない

**補足**

- **net48 版は `customErrors` が例外を 302 に変える**ので、**500 でないことだけでは足りない**（#272 で踏んだ）。**エラー画面が開くことまで見る。**

## SA-5.4 鍵を登録したクライアントの、署名の無い要求は断る

| | |
|---|---|
| 観点 | **`jwk_rsa_publickey` を登録していれば、署名を検証する。****登録していなければ、署名を確かめられないので、やはり断る**（#400。以前は「鍵がない場合は、通す」で通していた。`RT-400.1`）。**応答は事前登録の ACS URL にしか飛ばない**ので、断る応答も登録値へ返る。**登録した場合に、署名の検証が効いていること**をここで測る。 |
| 根拠 | SAML Core 3.4 / Web SSO Profile / #275 |
| テスト | `SA0504_鍵を登録したクライアントの署名の無い要求を断る` |

**手順**

1. 署名を付けずに要求を送る
1. StatusCode は Requester である（署名を検証できない）
1. SP の画面が「エラー応答である」と出す

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- SAMLResponse がある
- StatusCode
- エラー応答に Assertion を入れない（#278）
- 応答の宛先は自己テストの ACS である
- HTTP 200（結果の画面）
- 判定は ABNORMAL_END
- 理由が「エラー応答である」と出る
- StatusCode が画面に出る

**補足**

- **鍵を登録していない SP の署名の無い要求も、同じく Requester で断る**（#400。`RT-400.1`）。**`SA-3.*` は、`TestClient_21` の鍵で署名して送るので通る。**
- **上流（Open棟梁 #598）で 2 つが直っている。****`VerifyByXPath` が `StatusCode` を見るようになり**、**`VerifyResponse` の `out statusCode` が検証の前に設定される**ようになった。**そのため、こちら側に回避を置かずに理由を出せている。**

## SA-6.1 上流の IdP へ SAML2 で委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **下流は自分で認証せず、上流のアサーションを受け取る。****`NameIDFormat=emailAddress` の `NameID` をメアドとして扱い**、**`(上流の EntityID, NameID)` を連携キーに**、下流のアカウントへ結び付ける。**検証鍵は設定で与える**（`IdFederationSaml2CerFilePath`）— **`SpRp_RsaCerFilePath` は、自己テスト（相手が自分）の証明書を指している**ため。 |
| 根拠 | SAML 2.0 Web Browser SSO Profile / #286 の段階 2 |
| テスト | `SA0601_SAML2のID連携でサインインできる` |

**手順**

1. 上流でサインインしておく
1. 下流で「SAML2 の ID 連携」を押す
1. 送った AuthnRequest を読む
1. 上流がアサーションを返し、下流の ACS が受け取る
1. 下流にサインインできている

**検証（合否を判定する）**

- 上流にサインインできる
- サインイン画面に SAML2 の導線が出ている
- 上流の SSO へ送られる
- SAMLRequest を読める
- NameIDFormat に emailAddress を要求する
- IsPassive は付けない（上流が画面を出してよい）
- Destination が、要求を送った先（上流の SSO の口）と同じ（#391）
- 上流が下流の ACS を指す
- 応答が読める
- StatusCode が Success
- NameIDFormat が emailAddress
- NameID がメアドである
- ACS がサインインさせる（リダイレクトする）
- 下流にサインインできている

**観測（判定しない）**

- 上流の Issuer
  - **期待値は設定の `IdFederationSaml2IssuerId`**（下流が照合する）。
- 下流の画面に出るメアド
  - **上流の `NameID` と同じになる**（`NameID` をメアドとして受け取るため）。

## SA-6.2 二度目の SAML2 の ID 連携でも、同じ下流アカウントになる

| | |
|---|---|
| 観点 | **連携キーは `(上流の EntityID, NameID)`** である。**1 度目と 2 度目で通る枝が違う**（作る／結ぶ ⇔ 結び付けを引く）ので、**同じ利用者に着くことを測る。** |
| 根拠 | #286 の段階 2 / RT-140.5 と同じ観点 |
| テスト | `SA0602_二度目の連携でも同じ利用者になる` |

**手順**

1. 上流でサインインしておく
1. 1 度目の ID 連携
1. もう一度、ID 連携を行う

**検証（合否を判定する）**

- 1 度目でサインインできる
- 2 度目もサインインできる
- 2 度目も同じ利用者（メアドが一致）
- NameID が毎回同じ

**観測（判定しない）**

- 1 度目のメアド

## SA-6.3 上流にセッションが無ければ、SAML2 の ID 連携は成立しない

| | |
|---|---|
| 観点 | **下流は、上流のアサーションを受け取るだけ**である。**`IsPassive` を送らないので、上流はサインイン画面を出す**（#287 と同じ考え方）。**そこを通らないかぎりアサーションは返らない**ので、**下流はサインインしない。** |
| 根拠 | SAML 2.0 Web Browser SSO Profile / #286 の段階 2 |
| テスト | `SA0603_上流が未サインインなら連携は成立しない` |

**手順**

1. 上流にサインインせずに、下流で「SAML2 の ID 連携」を押す

**検証（合否を判定する）**

- 上流の SSO へは送られる
- アサーションは返らない（下流の ACS を指さない）
- 上流は自分のサインイン画面へ送る
- 下流はサインインしない

**観測（判定しない）**

- 上流が返した画面
  - **サインイン画面である**（`IsPassive` を送っていないため、**上流は認証の UI を出せる**）。

## SA-6.4 SAML2 の ID 連携が、アサーションの属性（mail / uid / email_verified）を使う

| | |
|---|---|
| 観点 | **段階 4 で、メアド・利用者名・`email_verified` を属性で運べるようになった**（#286）。**下流は「属性 → `NameID`」の順でメアドを決める**ので、**上流が属性を出していれば、そちらが使われる。****`email_verified` を上流が言うようになった**ため、**既存アカウントへの結び付けを、`NameID` の形で代用しなくてよい。** |
| 根拠 | SAML Core 2.7.3.1 / #286 の段階 4 |
| テスト | `SA0604_ID連携がアサーションの属性を使う` |

**手順**

1. 上流でサインインして、ID 連携を 1 回通す
1. 上流のアサーションに属性が入っている
1. 下流は、属性のメアドで利用者を引いている

**検証（合否を判定する）**

- 連携が成立する（サインインさせる）
- AttributeStatement がある
- メアドの属性（mail）がある
- 利用者名の属性（uid）がある
- email_verified の属性が true
- 下流の画面に出るメアドが、属性のメアドと一致

**観測（判定しない）**

- NameID と属性のメアドの関係
  - **この上流は `emailAddress` の `NameID` を返す**ので、**同じ値になる。****属性の方を使っていることは `SA-7.2` と合わせて読むこと**（`persistent` の `NameID` でも属性からメアドが取れる）。

**補足**

- **`Transient` の `NameID` は受けない**（段階 4）— **毎回変わる値を連携キーにできない**（SAML Core 8.3.8）。

## SA-6.5 署名を壊した AuthnRequest は、上流が弾く

| | |
|---|---|
| 観点 | **(2)（下流 → 上流の `AuthnRequest`）の署名が検証されていること**（#293 の段階 2）。**以前は、上流に `jwk_rsa_publickey` を登録していなければ、`VerifySamlRequest` が「鍵がない場合は、通す」経路に入り、壊した署名でも通った**（#400 で、鍵が無ければ断るようにした）。**上流に鍵を登録し、署名の検証が効いていることを測る。****製品が署名した本物の要求の、署名だけを 1 バイト変えて送る**ので、**配備を壊さずに歯抜けが測れる**（段階 4）。 |
| 根拠 | SAML 2.0 Bindings 3.4.4.1 / #275 / #293 の段階 2 |
| テスト | `SA0605_署名を壊したAuthnRequestを上流が弾く` |

**手順**

1. 上流でサインインしておく（署名の検証まで進ませるため）
1. 下流に、本物の AuthnRequest を作らせる（送る手前で止める）
1. 署名だけを 1 バイト変えて送る
1. 上流が弾く

**検証（合否を判定する）**

- 下流は AuthnRequest に署名している
- 壊したのは署名だけである
- 上流が応答を返す（画面で止まらない）
- StatusCode
- エラー応答に Assertion を入れない（#278）
- 下流にサインインさせない

**観測（判定しない）**

- SigAlg
  - **実際に使ったアルゴリズム**（Open棟梁 #604 の追随）。

**補足**

- **このケースが通らなくなったら、まず登録を見ること**（`container/E2E/docker-compose.yml` の `jwk_rsa_publickey`）。**鍵が無いと「通す」ので、`Success` が返って落ちる。**

## SA-6.6 上流が署名証明書を 2 本広告していても、SAML2 の ID 連携ができる

| | |
|---|---|
| 観点 | **鍵の入れ替え中の上流と連携できること**（#292 の段階 3。#291 の残件）。**メタデータに `KeyDescriptor` が 2 本以上並ぶ**とき、**どれで署名されたかは応答から分からない**（**SAML2 の署名に `kid` に当たるものが無い**）。**だから受け取る側は全部試す** — **最初の 1 本しか見ていなかった頃は、ここで落ちていた。** |
| 根拠 | SAML 2.0 Metadata 2.4.1.1 / #291 / #292 の段階 3 |
| テスト | `SA0606_上流が証明書を2本広告していても連携できる` |

**手順**

1. 上流のメタデータが、2 本広告していることを見る
1. 上流でサインインして、連携する
1. 署名を検証して、サインインできている

**検証（合否を判定する）**

- 上流は 2 本以上広告している
- 応答が読める
- StatusCode が Success
- ACS がサインインさせる（リダイレクトする）
- 下流にサインインできている

**補足**

- **鍵の順が入れ替わっても通る**ことは、歯抜けで測った（上流の 1 本目を「署名に使っていない証明書」にすると、**2 本目で検証して通る**。`14_TESTING.md`）。

## SA-7.1 アサーションが、メアド・利用者名・email_verified を属性で返す

| | |
|---|---|
| 観点 | **`NameID` だけでは、メアドと利用者名を運べない**（#286 の段階 4）。**OIDC 側のクレームに 1 対 1 で対応させた属性**を出す（`mail` ⇔ `email`、`uid` ⇔ `preferred_username`、`email_verified` ⇔ `email_verified`）。**`urn:oid:…` は X.500/LDAP Attribute Profile** であり、**他の IdP（Shibboleth / ADFS など）とも合う。** |
| 根拠 | SAML Core 2.7.3.1 / SAML V2.0 prof-attr-x500 / #286 の段階 4 |
| テスト | `SA0701_アサーションが属性でメアドと利用者名を返す` |

**手順**

1. 名前の付け方（FriendlyName / NameFormat）

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- StatusCode
- InResponseTo（送った要求の ID）
- AttributeStatement がある
- メアドの属性（mail）が、サインインした利用者のメアド
- 利用者名の属性（uid）が、サインインした利用者名
- email_verified の属性（種データの利用者は確認済み）
- メアドの属性に FriendlyName と NameFormat がある
- メアドの FriendlyName
- メアドの NameFormat
- 利用者名の FriendlyName
- 利用者名の NameFormat
- email_verified の NameFormat（標準の属性ではないので basic）

**観測（判定しない）**

- 属性の件数
  - **3 件**（`mail` / `email_verified` / `uid`）。**この E2E は `Name` だけを鍵にする**ので、**製品側（`FriendlyName` も鍵に入れる）より少ない。**

**補足**

- **署名は応答の全体に対して行う**ので、**属性も署名の対象に入っている**（`SA-1.*` が署名を測っている）。

## SA-7.2 NameIDPolicy=persistent でも、属性でメアドと利用者名が分かる

| | |
|---|---|
| 観点 | **これが段階 4 の目的である。****`Persistent`（PPID）の `NameID` はメアドではない**ので、**段階 3 までは、その配備と ID 連携できなかった**（`NameID` をメアドとして扱っていた）。**属性が在れば、`NameID` が何であっても利用者を引ける。** |
| 根拠 | SAML Core 8.3.7 / #286 の段階 4 |
| テスト | `SA0702_persistentでも属性でメアドが分かる` |

**検証（合否を判定する）**

- HTTP 200（自動送信フォーム）
- StatusCode
- InResponseTo（送った要求の ID）
- NameID の Format が echo される
- NameID はメアドではない（PPID）
- それでも、属性のメアドは利用者のメアドである
- 属性の利用者名も取れる

**補足**

- **下流（SP）側の口は、属性 → `NameID` の順でメアドを決める**（`IDFederationAssertionConsumerService`）。**この要求の形でも ID 連携が成立する**という意味である。**ただし、下流が送る要求は `emailAddress` のまま**なので（#286 の決め事）、**`SA-6.*` はそちらを測っている。**

# CN. コンテナ配備（疎通と配備固有）

## CN-1.1 コンテナの Discovery が返り、`issuer` が構成の `IssuerId` と一致する

| | |
|---|---|
| 観点 | **コンテナは `appsettings.json` と compose の環境変数で構成される**（#284）。**`issuer` は待ち受けている URL とは別の値**（`IssuerId`）であり、**compose が上書きしている**ので、**重ね読みが効いていなければ合わない。** |
| 根拠 | #281 / #284 |
| テスト | `CN0101_Discoveryが返りissuerが構成と一致する(containerKey: "downstream")` |

**手順**

1. Discovery を引く
1. issuer が構成の IssuerId と一致する

**検証（合否を判定する）**

- JSON が返る
- issuer が一致する

## CN-1.2 上流コンテナと下流コンテナの `issuer` が違う

| | |
|---|---|
| 観点 | **ハイブリッド構成では、2 つの IdP が建つ**（#281）。**同じ `iss` を名乗ると、連携キー `(iss, sub)` の意味が曖昧になる。****`IssuerId` は URL に依らない固定値**なので、**設定で分けるしかない。** |
| 根拠 | #281 |
| テスト | `CN0102_上流と下流のissuerが違う` |

**手順**

1. 両方の issuer を引く
1. 違う値である

**検証（合否を判定する）**

- 上流の issuer が取れる
- 下流の issuer が取れる
- issuer が違う

## CN-1.3 `jwkcerts` が鍵を返す（マウントした署名鍵まで読めている）

| | |
|---|---|
| 観点 | **署名鍵はイメージに入れず、ホストの `C:\root\files\resource` をマウントしている**（#250 の段階 2）。**資源のパスは 19 件を環境変数で振り替えており、1 つでも漏らすと、その設定を使った瞬間に落ちる。****`jwkcerts` が返れば、少なくとも署名鍵までは届いている。** |
| 根拠 | #250 の段階 2 / #284 |
| テスト | `CN0103_jwkcertsが鍵を返す(containerKey: "downstream")` |

**手順**

1. jwkcerts を引く

**検証（合否を判定する）**

- 鍵が 1 つ以上ある

## CN-1.4 `/Ping` が応答する（死活監視の口）

| | |
|---|---|
| 観点 | **`IsLockedDownTestEndpoints` でも閉じない口である**（`13_CONFIGURATION.md` 11 節の注意 3）。**コンテナを監視するなら、ここを見ることになる。** |
| 根拠 | #219 / #284 |
| テスト | `CN0104_Pingが応答する(containerKey: "downstream")` |

**手順**

1. /Ping を叩く

**検証（合否を判定する）**

- HTTP 200 が返る

## CN-1.5 上流コンテナと下流コンテナの署名鍵が違う

| | |
|---|---|
| 観点 | **脚ごとに鍵を分けられること**（#293 の段階 1）。**同じ鍵だと、(3)（上流 → 下流の応答）の検証鍵を(4)（下流 → SPRP）の鍵と取り違えても通ってしまう** — **取り違えが露見しない。****compose が上流だけ `RsaPfxFilePath` / `JwkSetFilePath` を`*_Upstream` に向けている**ので、**その上書きが効いていなければ同じになる。** |
| 根拠 | #293 の段階 1 |
| テスト | `CN0105_上流と下流の署名鍵が違う` |

**手順**

1. それぞれの jwkcerts から、RSA の kid を読む
1. 両方の samlmetadata から、署名証明書を読む

**検証（合否を判定する）**

- 上流の RSA 鍵が取れる
- 下流の RSA 鍵が取れる
- kid が違う
- 2 つ目の上流の kid も違う
- 上流の署名証明書が取れる
- 下流の署名証明書が取れる
- 署名証明書が違う

**観測（判定しない）**

- 上流の RSA kid
  - **`JwkSetFilePath`（`JwkSet_Upstream.json`）が出どころ**である。
- 下流の RSA kid
  - **既定（`JwkSet.json`）のまま**である。
- 2 つ目の上流の RSA kid
  - **`JwkSet_Upstream2.json` が出どころ**である（#292 の段階 1）。

## CN-2.1 コンテナで、種データの利用者でサインインできる

| | |
|---|---|
| 観点 | **`mem` なので、作り直すたびに種データが作られる**（`CreateData`）。**サインインできることは、画面・ビュー・メールの雛形・DataProtection の鍵まで届いていることを意味する**（どれもマウントか設定で与えている）。 |
| 根拠 | #250 の段階 2 / #264 / #284 |
| テスト | `CN0201_種データの利用者でサインインできる(containerKey: "downstream")` |

**手順**

1. サインインする（利用者名は構成から。パスワードは出さない）
1. 保護された画面が開く

**検証（合否を判定する）**

- サインインできた
- `/Manage/Index` が開く

## CN-3.1 自己テストの `ClientCredentialsFlow` が通る（折り返しが届いている）

| | |
|---|---|
| 観点 | **サーバが自分自身を呼ぶ**ので、**コンテナの中から届く宛先が要る**（#250）。**`OAuth2ContainerizatedAuthSvrEPRootURI` に HTTP のループバックを与えている**（HTTPS にすると、コンテナの中でホストの開発用証明書を検証できない）。**この設定が欠けると、画面は出るのに結果が `ABNORMAL_END` になる。** |
| 根拠 | #250 / #284 |
| テスト | `CN0301_自己テストのclient_credentialsが通る(containerKey: "downstream")` |

**手順**

1. サインインして、自己テストのボタンを押す
1. 応答に access_token がある
1. トークンが空でない

**検証（合否を判定する）**

- 応答に access_token がある
- トークンが空でない

**補足**

- **値は出さない。** 有無と長さだけを見る（`14_TESTING.md` 9 節）。**折り返しが届いていなければ、ここが空になる。**

## CN-4.1 上流コンテナと下流コンテナが、同じ名前の Cookie を発行しない

| | |
|---|---|
| 観点 | **Cookie のスコープにポートは入らない**（RFC 6265 §8.5）ので、**ポートを分けても Cookie は分かれない。** **名前で分けるしかない**（#255）。**掛かっていないものが 1 つでもあると、そこだけが奪い合いになる** — **#282 の AntiForgery がそれだった。** |
| 根拠 | RFC 6265 §8.5 / #250 の段階 4 / #255 / #282 |
| テスト | `CN0401_上流と下流で同じ名前のCookieを発行しない` |

**手順**

1. それぞれサインインして、発行された Cookie の名前を集める
1. 名前が 1 つも重なっていない

**検証（合否を判定する）**

- 上流が Cookie を発行する
- 下流が Cookie を発行する
- 重なる名前が無い

**補足**

- **値は出さない。** 名前だけを見る（`14_TESTING.md` 9 節）。**Open棟梁 の `SessionTimeOut` も除かない** — MPAS の `CookieNamePrefix` は掛からないが、構成で Open棟梁 の設定 `FxCookieNamePrefix` を分けた（`__Host-upstream_` など。#577）。

## CN-5.1 下流コンテナから上流コンテナへ委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **コンテナ 2 つだけでハイブリッド IdP 構成が取れること**（#281）。**ブラウザが行く先（`authorize`）とサーバが呼ぶ先（`token` / `userinfo`）を分けた設定が効いていなければ、`code` の後で止まる。****どちらも「同じイメージの別の配備」**なので、**ここで出るのは配備の差である。** |
| 根拠 | OIDC Core §3.1 / #140 / #281 / #284 |
| テスト | `CN0501_コンテナ2つでID連携できる` |

**手順**

1. 上流コンテナでサインインしておく（この経路の確認を 1 本に絞るため）
1. 下流コンテナで「ID連携でサインイン」を押す
1. 上流が認可応答（form_post）を返す
1. 下流コンテナにサインインできている

**検証（合否を判定する）**

- 上流にサインインできる
- 上流の認可エンドポイントへ送られる
- prompt は付けない（上流が画面を出してよい）
- code が返る
- 保護された画面が開く

**補足**

- **`token` / `userinfo` はコンテナ内の宛先（`http://upstream:8080`）で呼ばれる**（#281）。**届いていなければ、この画面は開かない。**

## CN-5.2 コンテナ 2 つの構成でも、二度目の連携で同じ利用者になる

| | |
|---|---|
| 観点 | **連携キーは `(iss, sub)`**（#140 の段階 3）。**下流コンテナは `IssuerId` を上流と分けている**（#281）が、**連携キーに使うのは上流の `iss`** なので、分けても同じ利用者になる。**毎回新しいアカウントが作られないこと**を見る。 |
| 根拠 | #140 の段階 3 / #281 / #284 |
| テスト | `CN0502_二度目の連携でも同じ利用者になる` |

**手順**

1. 上流でサインインして、1 回目の連携を通す
1. もう一度、同じ経路を通す
1. 同じ利用者である

**検証（合否を判定する）**

- 1 回目でサインインできる
- 1 回目と 2 回目が同じ利用者

## CN-5.3 下流コンテナから上流コンテナへ SAML2 で委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **コンテナ 2 つだけで、SAML2 のハイブリッド IdP 構成が取れること**（#293 の段階 3）。**`CN-5.1` / `CN-5.2` は OIDC** なので、**SAML2 の脚はここで初めてコンテナを通る。****上流は下流と別の RSA 鍵を持つ**（#293 の段階 1）ので、**(3) を上流の鍵で検証できていなければ、この一巡は通らない。** |
| 根拠 | SAML 2.0 Web Browser SSO Profile / #286 / #281 / #293 の段階 3 |
| テスト | `CN0503_コンテナ2つでSAML2のID連携ができる` |

**手順**

1. 上流コンテナでサインインしておく（SAML の口は同意を通らない）
1. 下流コンテナで「SAML2 の ID 連携」を押す
1. 上流がアサーションを返し、下流コンテナの ACS が受け取る
1. 下流コンテナにサインインできている

**検証（合否を判定する）**

- 上流にサインインできる
- サインイン画面に SAML2 の導線が出ている
- 上流の SSO へ送られる
- 上流が下流の ACS を指す
- 応答（`SAMLResponse`）が読める
- StatusCode が Success
- 応答の Issuer は上流である
- (2) 下流 → 上流の AuthnRequest に署名が載っている
- (3) 上流 → 下流の Response に署名が載っている（POST Binding なので XML の中）
- ACS がサインインさせる（リダイレクトする）
- 保護された画面が開く

**観測（判定しない）**

- 下流コンテナの画面に出るメアド
  - **上流の属性（`mail`）から受け取る**（#286 の段階 4）。

**補足**

- **上流が `AuthnRequest`（(2)）を検証できなければ Success は返らない**（#293 の段階 2。上流は登録値 `jwk_rsa_publickey` で検証する）。**下流が応答（(3)）を検証できなければ ACS がサインインさせない**（鍵は上流のメタデータから引く。#291）。**上流のメタデータは、コンテナの中から届く宛先で引いている**（`http://upstream:8080/samlmetadata`。**`https://localhost:44301` はコンテナの中から届かない**。#250 で実測）。

## CN-5.4 2 つ目の上流（鍵も issuer も違う OP）へ OIDC で委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **上流を n 件登録できること**（#292 の段階 1）。**上流 2 は、上流 1 とも下流とも別の RSA 鍵**で、**別の `issuer`** を名乗る — **`id_token` の検証鍵を、相手ごとに引けていなければ通らない**（#289 / #290）。**「鍵の違う OP と連携できる」ことは、ここで初めて測れる**（#289 の完了コメントに残した限界）。 |
| 根拠 | OIDC Core §3.1 / #289 / #290 / #292 の段階 1 |
| テスト | `CN0504_2つ目の上流とOIDCで連携できる` |

**手順**

1. 2 つ目の上流でサインインしておく
1. 下流で「ID 連携でサインイン」を、上流 2 を指して押す
1. 上流 2 が認可応答を返し、下流が id_token を検証する
1. 下流にサインインできている

**検証（合否を判定する）**

- 2 つ目の上流にサインインできる
- 上流 2 の認可エンドポイントへ送られる
- code が返る
- 保護された画面が開く

**補足**

- **上流 2 の鍵は `http://upstream2:8080/jwkcerts` から引いている**（`IdFederationUpstreams__upstream2__jwk_set_uri`。#290）。**引けなければ、設定の `.cer`（`SHA256RSA_Upstream2.cer`）に倒れる。****上流 1 の鍵では、どちらも検証できない。**

## CN-5.5 2 つ目の上流へ SAML2 で委譲して、下流にサインインできる

| | |
|---|---|
| 観点 | **SAML2 でも上流を n 件登録できること**（#292 の段階 1）。**メタデータの `entityID` は上流ごとに照合する**（#291）ので、**相手を取り違えれば、メタデータの値は使われない。****署名鍵も上流 2 のもの**であり、**上流 1 の鍵では検証できない。** |
| 根拠 | SAML 2.0 Web Browser SSO Profile / #291 / #292 の段階 1 |
| テスト | `CN0505_2つ目の上流とSAML2で連携できる` |

**手順**

1. 2 つ目の上流でサインインしておく
1. 下流で「SAML2 の ID 連携」を、上流 2 を指して押す
1. 上流 2 がアサーションを返し、下流の ACS が受け取る
1. 下流にサインインできている

**検証（合否を判定する）**

- 上流 2 の SSO へ送られる
- 応答が読める
- StatusCode が Success
- 応答の Issuer は上流 2 である
- ACS がサインインさせる（リダイレクトする）
- 保護された画面が開く

## CN-5.6 上流が違っても、同じ（検証済みの）メアドなら、同じ下流の利用者に結び付く

| | |
|---|---|
| 観点 | **連携キーは `(iss, sub)`**（#140 の段階 3）なので、**上流ごとに別の行**になる。**行が無い初回は、メアドで既存アカウントを探し、検証済みなら結ぶ**（#151 の段階 3 / #140 の段階 1）。**結果として、2 つの上流から来た同じ人は、同じ下流の利用者になる。****上流が 1 件のときは測れなかった**（#292 の段階 1）。 |
| 根拠 | #140 の段階 1・3 / #151 の段階 3 / #292 の段階 1 |
| テスト | `CN0506_上流が違っても同じメアドなら同じ利用者になる` |

**手順**

1. 上流 1 で連携して、下流の利用者名を読む
1. 上流 2（別の iss・別の鍵）で連携して、下流の利用者名を読む
1. 同じ利用者に結び付いている（アカウント リンク）
1. 二度目の連携でも、同じ利用者のままである

**検証（合否を判定する）**

- 上流 1 の連携でサインインできる
- 上流 2 の連携でサインインできる
- 上流 1 と上流 2 で同じ利用者
- 2 回目も同じ利用者

**補足**

- **結び付けの守りは「メアドが検証済みであること」**である（#140 の段階 1。`AccountLink.CheckLinkToExistingUser`）。**検証済みでなければ結ばず、理由を画面とログに出す。****上流が増えるほど、この守りが効いている必要がある。**

## CN-6.1 `/MultiPurposeAuthSite/...` では開かない（コンテナは root 配信である）

| | |
|---|---|
| 観点 | **コンテナは `UsePathBase` を呼んでいないので root で配信する**（#250 の段階 2）。**Visual Studio は `/MultiPurposeAuthSite` の仮想アプリ**であり、**「VS と同じ設定」のうち、ここだけは同じにできない**（#281 で決めた）。**どちらの形なのかを取り違えると、`redirect_uri` の照合が合わなくなる**ので、**root 配信であることを固定する。** |
| 根拠 | #250 の段階 2 / #281 / #284 |
| テスト | `CN0601_仮想ディレクトリ付きのパスでは開かない(containerKey: "downstream")` |

**手順**

1. 仮想ディレクトリ付きのパスを叩く
1. 開かない（404。リダイレクトもしない）
1. root のパスなら開く

**検証（合否を判定する）**

- HTTP 404 である
- `/Account/Login` は開く

## CN-6.2 同意の記録が無いクライアントは、`prompt=none` で `consent_required` になる

| | |
|---|---|
| 観点 | **上流は `mem` なので、作り直すと同意の記録が消える**（#280）。**`prompt=none` では UI を出せない**ので、**記録が無ければ `consent_required` を返すのが正しい**（OIDC Core §3.1.2.6）。**どのテストも「許可」を押さない専用のクライアント**で測る（他のクライアントは `CN-5` が同意を記録してしまう）。 |
| 根拠 | OIDC Core §3.1.2.6 / #272 の段階 2 / #280 / #284 |
| テスト | `CN0602_同意の記録が無ければconsent_requiredになる` |

**手順**

1. 専用のクライアント（同意を押さない）を構成から引く
1. サインインして、prompt=none で認可を要求する
1. consent_required が返る

**検証（合否を判定する）**

- `redirect_uri` が登録されている
- リダイレクトで返る
- error が consent_required

**補足**

- **同意画面を出さないのが肝である。** `prompt=none` は「UI を出すな」であり、**記録が無いときに黙って code を出してはならない**（#272 の段階 2 ＝ C-3）。

## CN-6.3 未登録の `client_id` では認可せず、エラーの画面が出せる

| | |
|---|---|
| 観点 | **プロトコルの確認はホスト側で済んでいる。****ここで見たいのは「コンテナでエラーの画面が出せること」**である — **ビューや資源のパスが届いていなければ、ここが 500 になる。** |
| 根拠 | #284 |
| テスト | `CN0603_未登録のclient_idでは認可しない(containerKey: "downstream")` |

**手順**

1. 未登録の client_id で認可を要求する
1. code は出ない。500 でもない

**検証（合否を判定する）**

- code が出ない
- 500 ではない

# UI. ブラウザでしか測れないもの（描画・JavaScript）

## UI-1.1 WebAuthn の削除画面で、チェックを入れたか外したかが見て分かる

| | |
|---|---|
| 観点 | **`class="form-control"` を付けると、Bootstrap 5 の `appearance: none` で**標準の描画が消える**（#277 の段階 6 で踏んだ）。**入れても外しても同じ空の箱**になり、**選べたかどうかが分からない。****値の往復は正しかった**ので、**HttpClient では見えない不具合**だった。 |
| 根拠 | #277 の段階 6 / Bootstrap 5 の .form-control |
| テスト | `UI0101_チェックの有無が見て分かる` |

**手順**

1. サインインして、削除の画面を開く
1. 入れる前と、入れた後を見比べる

**検証（合否を判定する）**

- チェックボックスが出ている
- チェックボックスが見えている
- 入れた後の見た目が、入れる前と違う

**観測（判定しない）**

- 使っているブラウザ
- appearance
  - **`appearance: none` それ自体は不具合ではない。****Bootstrap 5 の `.form-check-input` も `none` にしたうえで、印を自分で描いている**（**実測 : `none` のまま (2) は通る**）。**不具合だったのは `.form-control`** で、**標準の描画を消すだけで、代わりを描かなかった。****だから「見た目が変わるか」を測る**（原因ではなく、結果を測る）。

**補足**

- **選べること自体は HttpClient 側で測っている**（`RT-277.3`）。**ここで測るのは、選べたかどうかが画面から分かること**だけである。

# TC. 基本テストケース

## TC-3.1 インプリシットのトークンがフラグメントで返り、クエリに漏れない

| | |
|---|---|
| 観点 | アクセス トークンは **URL フラグメント（#）**で返さなければならない。クエリ（?）に入れると、Referer ヘッダやサーバのアクセス ログを通じて第三者に渡る。 |
| 根拠 | RFC 6749 §4.2.2（フラグメントで返す）/ §10.3 / OIDC Core §3.2.2.5 |
| テスト | `TC0301_トークンがフラグメントで返りクエリに漏れない` |

**手順**

1. GET /authorize?response_type=id_token token&scope=openid&nonce=… を送る

**検証（合否を判定する）**

- エラーにならない
- フラグメント（#）で返る
- access_token が返る
- クエリ（? より前）にトークンが含まれない
- state がそのまま返る

## TC-4.1 正しい username / password でトークンを取得できる

| | |
|---|---|
| 観点 | トークン エンドポイントへ資格情報を直接送り、access_token を得られること。 |
| 根拠 | RFC 6749 §4.3（Resource Owner Password Credentials Grant） |
| テスト | `TC0401_正しい資格情報でトークンを取得できる` |

**手順**

1. POST /token に grant_type=password と username / password を送る

**検証（合否を判定する）**

- エラーにならない
- access_token が返る
- 認証したユーザのトークンである（email）
- sub が返る

## TC-4.2 誤ったパスワード / 存在しないユーザが拒否される

| | |
|---|---|
| 観点 | 誤った資格情報でトークンが出てはならない。また、**「ユーザが居ない」と「パスワードが違う」を応答で区別できると、ユーザ名の存在を調べられる。**両者の応答が同じであることも見る。 |
| 根拠 | RFC 6749 §4.3.2 / §5.2（invalid_grant） |
| テスト | `TC0402_誤った資格情報が拒否される` |

**手順**

1. 実在するユーザ ＋ 誤ったパスワード
1. 存在しないユーザ

**検証（合否を判定する）**

- 誤ったパスワードでトークンを発行しない
- 存在しないユーザでトークンを発行しない

**観測（判定しない）**

- 2 つの応答を区別できるか
  - 同じ応答であることが望ましい（ユーザ名の存在が漏れないため）。

**補足**

- ブルート フォース対策（連続失敗でのロックアウト）と、HTTPS 非適用時の拒否は、このテストでは扱わない。前者は試行を繰り返す必要があり、後者は待ち受け構成の話であるため。

