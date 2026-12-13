# ANALYSIS-IdP.testcase.md — テストの役割と、足りないテスト

対象: `root/programs/Tests`（E2E・単体テスト）と `container/CTS`（適合性テスト） / 最終更新: 2026-12-14（#487）

**どのテストが何を受け持ち、どこに足りないところがあるか**を書く。
テストの構成・回し方は [`../Tests/README.md`](../Tests/README.md) と [`../../14_TESTING.md`](../../14_TESTING.md)、個々のケースは [`../Tests/TESTCASES.md`](../Tests/TESTCASES.md)（生成物）が一次情報である。
入口は [`../ANALYSIS-IdP.md`](../ANALYSIS-IdP.md)。突き合わせる相手は [`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md)（標準からのズレ）と [`ANALYSIS-IdP.configuration.md`](ANALYSIS-IdP.configuration.md)（設定と登録）。

---

## 1. テストの群と、その役割

| 群 | 場所 | 数（2026-11-30） | 受け持つこと | 正の根拠 |
|---|---|---:|---|---|
| **SM** | `E2ETests/Tests/SmokeTests.cs` | 6 | サイトに届くか・サインイン・認可コード フロー。**ここが倒れたら、ほかの合否は読まない** | 仕様 |
| **TC**（Basic） | `E2ETests/Tests/Basic/` | 17 | OAuth 2.0 / OIDC の基本の検証項目（state・redirect_uri・code の使い捨て・PKCE・id_token・UserInfo） | 仕様の節 |
| **EX**（Extended） | `E2ETests/Tests/Extended/` | 43 | 拡張仕様（refresh_token・失効・照会・Device・Hybrid・response_mode・JWT Bearer・CIBA） | 仕様の節 |
| **FA**（Fapi） | `E2ETests/Tests/Fapi/` | 15 | **経路 × 証明 → 登録種別**（`ClientModePolicy` の表の全行）と mTLS | 仕様・`ClientModePolicy` |
| **21**（OAuth21） | `E2ETests/Tests/OAuth21/` | 2 | OAuth 2.1 で残るものと、廃止したものの既定 | 仕様 |
| **RT**（Issues） | `E2ETests/Tests/Issues/` | 約 550 | **Issue ごとの回帰**（`RT-<Issue>`）。不具合の再発と、Issue で決めた振る舞い | Issue ＋ 仕様の節 |
| **SA**（Saml） | `E2ETests/Tests/Saml/` | 25 | SAML2 の IdP の役（Binding の組み合わせ・署名・Audience） | SAML の仕様 |
| **CN**（Container） | `E2ETests/Tests/Container/` | 17 | ID 連携（RP・SP の役）。上流はコンテナの IdP | Issue |
| Obsolete | `E2ETests/Tests/Obsolete/` | 3 | 既定で無効なフロー（Implicit・ROPC）。**`-Launch` では有効にして必ず測る** | 仕様 |
| **UI** | `E2ETests/Tests/WebUI/` | 2 | ブラウザでしか測れない画面の振る舞い | Issue |
| 単体テスト | `UnitTests/` | 81 | 外から叩けない部品（URL の判定・上限・DDL・鍵の表・XML の組み立て） | `[Basis]` |
| **適合性テスト** | `container/CTS/` | 25 プラン＋動的登録の組 | **OpenID Foundation の Conformance Suite。OIDC・FAPI の外部の正**（`QUALITY.md` 2 節） | Conformance Suite |

- 数は `this.Report(` の呼び出しと `[Fact]`・`[Theory]` を数えた（E2E の群ごとの根拠の内訳は `QUALITY.md` 6 節の表）
- **E2E は両版（net48・net10.0）に同じテストを流す。** 片方を起動していなければ Skip になり、通ったことにはならない（`14_TESTING.md`）

---

## 2. 不具合の種類と、技法・判定の基準

**テストの受け持ちは、群（置き場所。1 節）ではなく、どの種類の不具合を見つけるかで決める**（#469）。
2.1 節で、これまでの不具合を種類で分けて見つかり方を数え、2.2 節で、種類ごとに見つける技法と判定の基準を決める。

### 2.1 不具合の種類と、見つけた手段（実績）

**これまでの不具合を種類で分け、どの手段で見つかったかを数えた**（2026-12-04）。

- **対象**：2026-02 以降に `bug` のラベルで起票した Issue（85 件）と、`Found-By:` を付けたコミットが直した Issue（72 件）の和、117 件
- **種類**：本文の現象で、1 件に 1 つ（主なもの）を付けた。**仕分けは人の読みで、機械の判定ではない**
- **見つけた手段**：直したコミットの `Found-By:`（`QUALITY.common.md` 5 節）。**`Found-By:` は 2026-11-09（#335）より後のコミットにしか無い**ので、それより前の 45 件は「記録なし」。手段が 2 つ書かれたものは両方に数えた。
  **`Found-By: none`（機能の追加などバグの修正でない `fixed`。#480 から）は数えない。** 適合性テスト・相互運用は、#480 から独自の語 `individual:conformance`・`individual:interop` で書く。
  それより前のコミット（下の表で「適合性テスト」と注記した `test-added` など）は書き換えず、この節の読みで数える

| 種類 | 件数 | 見つけた手段（`Found-By:`） | Issue |
|---|---:|---|---|
| **断るべき要求を受ける**（MUST・MUST NOT の確かめの抜け。検証を飛ばす分岐） | 30 | test-added 11（**すべて適合性テスト**）・記録なし 11・spec-check 4・review-other-model 2・review-same-model 1・type-review 1 | #186・#190・#193・#194・#197・#198・#263・#265・#276・#314・#323・#362・#364・#365・#366・#376・#380・#381・#382・#383・#387・#388・#392・#398・#400・#405・#422・#431・#433・#446 |
| **出力の形が仕様と違う**（型・値の無い項目・alg と kid・ヘッダ・状態コード・Binding） | 28 | 記録なし 10・test-added 7（**すべて適合性テスト**）・upstream 5・review-same-model 3・downstream 2・review-other-model 1・spec-check 1 | #182・#183・#184・#191・#196・#201・#252・#254・#278・#352・#353・#354・#355・#360・#368・#378・#379・#384・#389・#390・#391・#394・#403・#404・#443・#445・#452・#453 |
| **受けるべき要求を断る**（alg・鍵の出どころ・符号化・順不同・口ごとの値の組み合わせ） | 16 | test-added 6（適合性テスト 5・E2E 1）・記録なし 6・upstream 2・review-other-model 1・type-review 1 | #180・#200・#237・#238・#247・#267・#359・#361・#363・#371・#393・#395・#408・#410・#412・#423 |
| **機能・組み合わせの不足**（プロファイルの求めるものを満たせない） | 4 | test-added 3（**すべて適合性テスト**）・review-other-model 1 | #346・#367・#369・#370 |
| **状態遷移・並行の誤り**（使い切り・再利用・同時の要求・サインインをまたぐ要求） | 4 | 記録なし 3・type-review 1 | #199・#322・#332・#448 |
| **環境・配置による差**（DB の方言・OS・同じホストに 2 つ・別のサイト（`SameSite`）・設定の組み合わせ） | 20 | 記録なし 12・test-failure 4・upstream 3・review-other-model 1・test-added 1（E2E）・type-review 1 | #206・#208・#243・#255・#269・#282・#283・#299・#327・#328・#329・#341・#407・#434・#437・#440・#449・#455・#456・#459 |
| **読めない入力で落ちる**（500。型の違う値・JWT でない値） | 4 | 記録なし 3・review-other-model 1・review-same-model 1 | #185・#210・#241・#377 |
| **テストの足場・環境**（製品の不具合ではない） | 10 | test-failure 8・test-added 1（適合性テストの環境）・type-review 1 | #373・#385・#409・#447・#454・#457・#460・#461・#466・#467 |
| 対象外（機能の追加。`Found-By:` が付いていたので和に入った） | 1 | test-failure 1 | #292 |

**読み取れること**

- **適合性テスト（#350・#416）で見つかった 27 件は、すべて「断るべきを受ける」「出力の形」「受けるべきを断る」「機能の不足」の 4 種類に入る。** 外部の基準が、仕様の文面に照らす種類をまとめて見つけた
- **E2E の回帰テスト（RT）が新しい不具合を見つけたのは 2 件だけ**（`test-added` の #408・#449）。**RT は、直した不具合の再発を止める受け皿で、見つける力の主役ではない**
- **「環境・配置による差」は、通し（3 方言・Linux の CI・ブラウザ）で見つかる。** 構成を増やして回すことが、見つける手段になっている（`test-failure`）
- **「状態遷移・並行」と「読めない入力」は、適合性テストでも通しでも見つかっていない**（記録のあるものは、どれもレビュー）。決まったテストの手段を持っていない
- **相手の実装（`upstream`・`downstream`）で見つかった 12 件のうち 7 件が「出力の形」**（自己テストは、作る側と確かめる側が同じ部品なので気付けない。`QUALITY.md` 4 節）


**記録の仕方**（#469 の作業 7 で決めた）：**バグの Issue に、種類のラベル（`kind:` で始まる 8 つ）を 1 つ付ける**（主なもの）。

| ラベル | 種類 |
|---|---|
| `kind: 断るべきを受ける` | 断るべき要求を受ける |
| `kind: 出力の形` | 出力の形が仕様と違う |
| `kind: 受けるべきを断る` | 受けるべき要求を断る |
| `kind: 機能の不足` | 機能・組み合わせの不足 |
| `kind: 状態遷移・並行` | 状態遷移・並行の誤り |
| `kind: 環境・配置` | 環境・配置による差 |
| `kind: 読めない入力` | 読めない入力で落ちる |
| `kind: テストの足場` | テストの足場・環境（製品の不具合ではない） |

- **付けるのは、本文を読んで種類が決まったとき**（起票したときか、直すとき）。外の人の起票には、人が付ける。エージェントが起票するときは、文面と一緒にラベルを示して承認を得る
- 上の表の 116 件（対象外の 1 件を除く）と、#469 で起票した #471〜#479 には、2026-12-04 に付けた
- **数え方**：`gh issue list --repo OpenTouryoProject/MultiPurposeAuthSite --state all --label "kind: 出力の形" --search "created:>=2026-12-01" --json number`（期間で区切って、種類ごとの件数の推移を見る）。見つけた手段は、直したコミットの `Found-By:`（`QUALITY.common.md` 6 節の集計）と、Issue 番号で突き合わせる
- **種類を足す・分けるときは、この節の表とラベルを一緒に直す**

### 2.2 種類ごとの技法・受け持つテスト・判定の基準

**判定の基準が、テストを書いた者の仕様の読みから独立しているほど、見つける力が強い。** 適合性テストが効いたのは、基準が外にあったからである（2.1 節）。
自前のテストは、コードと同じ読み違いを共有しうる（`QUALITY.common.md` 2 節）。そのため、基準は仕様の文面・他の実装・別の構成との対照に置く。

| 不具合の種類 | 技法 | 受け持つテスト | 判定の基準 |
|---|---|---|---|
| **断るべき要求を受ける** | **要求ごとの否定のテスト**：MUST・MUST NOT 1 つに違反 1 つを入れた要求を送り、断ることと断る理由を確かめる。プロファイル（none・fapi1・fapi2・CIBA）× 違反の決定表で作る。**広告していない機能（適合性テストでは SKIPPED）を断ることも、ここで測る** | E2E の否定のテスト（#469 で足す）。適合性テストのモジュールで測れている要求は、適合性テスト。**SAML の XML への攻撃**（署名の付け替え・XXE・外部の DTD・パラメタ実体・XML 爆弾・コメントの挿入）は、IdP の役の `/saml2request` に `RT-484.6`・`.7`、ID 連携の上流のメタデータに `RT-484.8`、SP の役の ACS に `RT-485.1`・`RT-529.*`（#484） | **要求の一覧**（5 節。仕様の文面から 1 行 1 要求で抜き出したもの）。**XML への攻撃は MUST の一覧から出ないので、既知の攻撃の型**（署名の参照先は SAML Core 5.4.2、DTD は OpenTouryo#770）：**断ること・読んだ値が署名した要素の値であること・500 にならないこと・実体の URL を取りに行かないこと**（テストが受ける URL で数える。`LocalHttpProbe`） |
| **出力の形が仕様と違う** | **すべての応答の形の判定**：必須の欄・JSON の型・値の無い欄を出さない・alg と kid・ヘッダを、テストごとではなく、すべての応答で確かめる | E2E の共通の部品 `Tests/E2ETests/Infrastructure/ResponseShape.cs`（#469）。**すべての JSON の応答**に口ごとの規則（ID `SH-…`）を当て、外れたらそのテストを落とす。起票済みの不適合は、Issue 番号を付けて除外の一覧（`Known`）で外す（直ったら消す）。**リダイレクトの応答（認可エンドポイントのエラー・JARM）と、ID トークンの `alg`・`kid` は、まだ見ていない**。**IdP が出す SAML2 の応答**（HTTP-POST の自動送信フォーム）には、要求を知らなくても決まる形の規則（`Saml2ResponseShape.cs`。`SH-SAML-1`〜`7`。#484）を当てる（要求・登録との照合は個別のテスト） | **仕様が定める形**（RFC・OIDC・SAML の節） |
| **受けるべき要求を断る** | **相互運用**：他の実装（IdP・RP のライブラリ）を相手に一巡を回す | **Keycloak を ID 連携の上流・下流に入れた一巡**（`RT-470.*`。`Tests/WebUI/KeycloakInteropTests.cs`。#470）：MPAS（下流）が Keycloak（上流）の OIDC・SAML2 の応答を受けること（別のサイトからも）、Keycloak（下流）が MPAS（上流）の応答を受けること、Keycloak の鍵の入れ替えの後も受けること。**RP のライブラリ（他の実装の RP）を相手にするのは OpenTouryo#752**。適合性テストの正常のモジュール | **他の実装**（その実装が通ること） |
| **機能・組み合わせの不足** | **ペアワイズ**：プロファイル × 署名の alg × クライアント認証 × 送信者の拘束 × response_mode の組み合わせを、2 つずつの組がすべて現れるように選ぶ | FA を広げる。適合性テストのプランのバリアント | **要求の一覧**（5 節） |
| **状態遷移・並行の誤り** | **状態遷移のテスト**：使い切りの値（`code`・`refresh_token`・`request_uri`・`auth_req_id`・`device_code`）を、発行 → 使用 → 再使用 → 期限切れ → 別のクライアント、と遷移させる。同時の要求も | E2E（EX・RT）。**状態 × 出来事の表は 2.3 節**（#483） | **仕様の状態の定め**（RFC 6749 §4.1.2・RFC 9126 §7.3 など） |
| **環境・配置による差** | **環境の組み合わせ**：同じテストを、net48・net10.0、Windows・Linux、3 方言の DB、同じサイト・別のサイト、ASCII でない値、で流す | CI の構成（`e2e-windows`・`e2e-linux`・`-UserStoreType`）・ブラウザの E2E（UI） | **構成どうしの対照**（ある構成だけ結果が違えば落とす） |
| **読めない入力で落ちる** | **境界値と型の違う入力**：配列・オブジェクト・JWT でない値・NUL 文字・列の幅を超える長さを、外から値を受ける口に入れる | E2E（RT）・単体テスト。**口 × 値の種類の表は 2.4 節**（#488） | **500 にならず、エラー応答の形で返す**（RFC 6749 §5.2 など） |
| 回帰 | **RT**：直した不具合と、Issue で決めた振る舞いを残す | RT（`RT-<Issue>`） | **Issue** |

- **RT は回帰の受け皿で、見つける力の主役ではない**（2.1 節。新しい不具合を見つけたのは 2 件）。数が増えても、新しい種類の不具合は見つからない
- **「テストの足場・環境」は製品の不具合ではない**ので、この表に入れない。通しのぶれは、落ちたときの手掛かり（`PageDiagnostics` など）と回し直しで扱う

### 2.3 状態遷移の表（#483）

**使い切りの値・セッション・鍵を、「状態 × 出来事」で網羅し、各マスに受け持つテストを書く**（2.2 節の「状態遷移・並行の誤り」の行）。
判定の基準は、仕様の状態の定め（各行の根拠）。**仕様が定めない所（猶予の秒数など）は、観測にする。**

- ✅ 在る（テストの ID）。`-ShortLifetimes` の付いたものは、寿命を短くした構成でだけ回る（`14_TESTING.md`「有効期限と `-ShortLifetimes`」。`TESTCASES.md` には載らない）
- ➕ 足す（#483 で `RT-483.*` を足す。**#483 で、すべて埋めた**）
- ❌ 測って、仕様と合わなかった（起票した Issue。テストには入れていない）
- — 測らない（理由）

#### 使い切りの値

| 対象（根拠） | 使用 → 再使用 | 期限切れ | 別のクライアント・別の値 | 同時に 2 回 | ほか |
|---|---|---|---|---|---|
| `code`（RFC 6749 §4.1.2・§10.5、RFC 7636 §4.6） | ✅ `TC-2.2`・`RT-421.1`（出したトークンも止める）・`RT-421.2` | ✅ `RT-188.1`（`-ShortLifetimes`）・`RT-471.1`（fapi2 の 60 秒） | ✅ 別のクライアント `RT-421.3`、別の `redirect_uri` `RT-186.2`・`.3`、別の `code_verifier` `RT-421.6`・`RT-197.6`、別の DPoP の鍵 `RT-311.10` | ✅ `RT-332.1` | — |
| `refresh_token`（RFC 6749 §6・§10.4、RFC 9700 §4.14.2、FAPI 2.0 SP §5.3.2.1 の 9） | ✅ 入れ替える `RT-367.2`・`RT-421.5`（一族を止める）、入れ替えない（fapi2）`RT-367.1` | ✅ `RT-188.2`（`-ShortLifetimes`） | ✅ 取り消し `EX-2.2`・`EX-1.4`・`RT-421.4`、別の DPoP の鍵 `RT-506.2`（公開クライアント）・`RT-311.11`（秘密を持つクライアントは縛らない）、別のクライアントが出した `refresh_token` `RT-483.7` | ✅ `RT-332.2` | — |
| `request_uri`（RFC 9126 §4・§7.3） | ✅ `RT-188.4`・`RT-420.1`（エラーを返した後も使い切り）・`RT-413.1`（サインインの画面では消さない） | ✅ `RT-188.3`（`-ShortLifetimes`） | ✅ 別のクライアント `RT-420.2` | ✅ `RT-520.1`〜`.3`（Code・Hybrid・Implicit。#483 で net10.0 版の不具合を見つけ、#520 で直した） | — |
| `device_code`（RFC 8628 §3.4・§3.5） | ✅ `EX-4.5` | ✅ `RT-483.10`（`-ShortLifetimes`） | ✅ 別のクライアント `RT-387.*` | ✅ `RT-332.3` | ✅ 承認の前 `EX-4.2`、拒否 `EX-4.4`、速すぎる `RT-305.1`、拒否の後にもう一度ポーリング `RT-483.5` |
| `auth_req_id`（CIBA Core 1.0 §11） | ✅ `RT-483.4` | ✅ `RT-483.11`（`-ShortLifetimes`） | ✅ 別のクライアント `RT-387.*`、他の要求に波及しない `EX-8.3`、別の利用者の承認 `EX-8.4` | ✅ `RT-332.4` | ✅ 拒否 `EX-8.2`、速すぎる `RT-305.2`、拒否の後にもう一度ポーリング `RT-483.6` |
| `client_assertion` の `jti`（OIDC Core 1.0 §9、RFC 7523 §3） | ✅ 同じ口・別の口 `RT-472.1` | ✅ `exp` の後 `EX-7.4`・`RT-245.5` | — 別のクライアント（`iss` と組で記録する。`RT-472.*`） | ✅ `RT-483.2` | ✅ CIBA の要求の `jti` `RT-234.3` |
| DPoP の証明の `jti`（RFC 9449 §11.1） | ✅ `/userinfo`・`/token` `RT-311.8` | — 証明の寿命（`iat`）は秒の窓で、仕様が値を定めない（観測にもしない） | ✅ 別の鍵は塞がない `RT-311.9` | ✅ `RT-483.3`（`/userinfo`） | — |

#### OP のセッション（OIDC Core 1.0 §3.1.2.1、RP-Initiated Logout 1.0 §2・§3、Front-Channel Logout 1.0、Back-Channel Logout 1.0 §2.6）

| 出来事 | テスト |
|---|---|
| サインイン → `/end_session`（GET・POST・`id_token_hint` あり・無し） | ✅ `RT-232.2`〜`.7`・`RT-455.*` |
| `sid` が RP ごと・セッションごとに変わる | ✅ `RT-310.1`〜`.3` |
| Back-Channel・Front-Channel で伝える（伝えない RP を含む） | ✅ `RT-310.5`・`.6`・`.8`・`.9` |
| **Back-Channel の伝達で、一部の RP が失敗しても、ほかの RP に伝え、ログアウトは終わる** | ✅ `RT-483.9` |
| **ログアウトした後の `prompt=none`**（`login_required`） | ✅ `RT-483.8`（サインインしていない状態は `RT-247.4`） |
| **ログアウトした後の `id_token_hint`**（古いセッションの ID トークン） | ✅ `RT-483.8` |

#### 署名の鍵

| 出来事 | テスト |
|---|---|
| `JwkSet.json` を入れ替えると、`/jwkcerts` が読み直す | ✅ `RT-303.2` |
| 置き換えの最中に重なった要求が 500 にならない | ✅ 単体テスト `SigningJwkSetTests`（#407）。— E2E ではファイルの置き換えの瞬間を作れない |
| クライアントの鍵（`jwks_uri`）の入れ替え | ✅ `RT-309.3`・`RT-363.1` |
| 上流の鍵の入れ替え（MPAS が RP の役） | ✅ `RT-470.3`（#470） |

- **SAML の Single Logout は持たない**（function.md）ので、対象にしない
- **同時に 2 回は、4 つのストア（`mem`・`sql`・`ora`・`npg`）で回す**（使い切りの判定は、ストアの書き込みに依る）

### 2.4 読めない入力の表（#488）

**外から値を受ける口と、口が読む値（引数・ヘッダ・JWT と JSON の中の値）に、型の違う値・形の崩れた値・文字・長さ・数の崩れを入れ、各マスに受け持つテストを書く**（2.2 節の「読めない入力で落ちる」の行）。
判定は、**落ちないこと・形が崩れないこと**だけを見る。**受けてよいか（断るべきを受ける）は見ない**（#469・#486・#487 の行）。

- **判定**：500 にならない。JSON の口はエラー応答の形（`ResponseShape`）。画面の口は、エラーの画面か入力の画面。**net48 版は例外を「エラー画面への 302」にする**ので、**口ごとに「断るならこう返す」を決め、そこにエラー画面への 302 が来たら落とす**。サイトの操作ログの例外の行の増加は、**合否に入れず観測**にする（既定の配置のときだけ読む）
- **値の選び方**：全部を掛け合わせず、**型ごとに代表を 1 つ**選ぶ。文字列の所には「配列・オブジェクト・数値」の 3 つ、数値の所には「文字列・小数・桁の大きい数」の 3 つ、JWT の所には「JWT でない・区切りが 2 つ・base64url でない部分・payload が JSON でない・payload が配列」、文字は「NUL・制御文字・ASCII でない文字」
- **長さ**：**値が入る DB の列の幅ちょうどと、1 つ超える長さ**。とても長い値は、**本文（フォーム・JSON）に 70000 文字**（`RequestObjectMaxLength` の既定 65536 を超え、サーバの上限の下）を 1 回だけ送る。**クエリは列の幅の境界まで**（サーバの上限（net48 はクエリ文字列 2048 文字・net10.0 は要求行 8 KB）を超える長さは、MPAS のコードに届かない）。**長さの境界は、`mem` と 3 方言の DB で回す**
- **数**：同じ引数を 2 回（RFC 6749 §3.1・§3.2 は 1 回まで）、必須の引数が無い
- 印：✅ 在る（テストの ID）、➕ 足す（#488 で `RT-488.*`。**#488 で、すべて埋めた**）、❌ 仕様と合わない（500 など。起票した Issue。テストからは外した）、— 測らない（理由）

#### 口の引数（クエリ・フォーム・ヘッダ）

| 口 | 型の違い | 形の崩れ | 文字（NUL・制御・非 ASCII） | 長さ（列の幅・70000） | 数（2 回・無い） |
|---|---|---|---|---|---|
| **トークン**（`/token`。`grant_type`・`code`・`refresh_token`・`code_verifier`・`device_code`・`auth_req_id`・`scope`。Basic 認証のヘッダ） | — フォームの値は文字列だけ（型は JWT の中で見る。下の表） | ✅ `RT-185.1`（不正な入力）・`RT-294.46`（`scope` 無し）・`RT-488.1`（Basic 認証のヘッダが base64 でない・`:` が無い・値が無い） | ✅ `RT-331.3`（NUL の利用者名。ROPC）・`RT-488.1`（各値に NUL・制御文字） | ✅ `RT-331.9`（5000 文字で引く）・`RT-488.1`（本文 70000 文字） | ✅ `RT-488.1`（`grant_type`・`code` を 2 回） |
| **取り消し・照会**（`/revoke`・`/introspect`。`token`・`token_type_hint`） | — 同上 | ✅ `RT-239.4`（署名の壊れた `client_assertion`） | ✅ `RT-488.2`（`token`・`token_type_hint` に NUL・制御文字） | ✅ `RT-331.9`・`RT-488.2`（70000 文字） | ✅ `RT-488.2`（`token` を 2 回） |
| **CIBA**（`/ciba_authz`。`login_hint`・`binding_message`・`client_notification_token`・`requested_expiry`・`request`） | ✅ `RT-337.1`・`RT-337.2`（文字列でない値）・`RT-294.47`・`RT-488.3`（`requested_expiry` が数でない・小数・桁の大きい数・負） | ✅ `RT-294.47`（payload がオブジェクトでない）・`RT-488.3`（`request` が JWT でない） | ✅ `RT-488.3`（`binding_message`・`login_hint`・`client_notification_token`・`request` に NUL）・`RT-488.4`（保管まで届く要求の `binding_message` に NUL・制御文字・ASCII でない文字）・`RT-523.1`（制御文字を含む `binding_message` は `invalid_binding_message`。以前は PostgreSQL で NUL が 500 だった。#523） | ✅ `RT-488.4`（`client_notification_token` の 800 文字・801 文字・1024 文字（CIBA Core §7.1 の上限）。4 つのストアで 200）・`RT-488.3`（`request` 70000 文字） | ✅ `RT-488.3`（`request` を 2 回）・`RT-488.4`（同じ `client_notification_token` を 2 回） |
| **デバイスの認可**（`/device_authz`。`client_id`・`scope`）と、ポーリング | — フォームの値は文字列だけ | ✅ `EX-4.7`（発行していない `device_code`） | ✅ `RT-488.5`（`scope`・`client_id` に NUL・制御文字） | ✅ `RT-488.5`（`client_id` と `scope` の JSON が、保管の列 `DeviceAuthZData.TempData` の幅（3 方言とも 256 文字）ちょうど）・1 つ超える長さ・70000 文字（`RT-488.5`・`RT-521.1`。以前は DB のストアで 500 だった。#521） | ✅ `RT-488.5`（`scope` を 2 回） |
| **PAR**（`/par`。認可要求の値・`request`・`DPoP` ヘッダ） | ✅ `RT-377.1`・`RT-294.90`（`claims` がオブジェクトでない） | ✅ `RT-365.3`（壊れた DPoP の証明）・`RT-368.1` | ✅ `RT-404.1`（非 ASCII）・`RT-488.6`（`state`・`nonce`・`redirect_uri`・`scope`・`response_type`・`code_challenge` に NUL・制御文字） | ✅ `RT-513.1`・`RT-513.2`（70000 文字）・`RT-514.1` | ✅ `RT-488.6`（`response_type`・`redirect_uri` を 2 回） |
| **`/ros`**（本文の Request Object） | ✅ `RT-377.2`・`RT-294.92`・`RT-488.15`（中の値の型の違い。下の表） | ✅ `RT-241.1`（JWT でない本文）・`RT-233.3` | ✅ `RT-404.1` | ✅ `RT-513.1`・`RT-513.2` | — 本文は 1 つ |
| **認可**（`/authorize`。`response_type`・`scope`・`redirect_uri`・`state`・`nonce`・`max_age`・`claims`・`request_uri`・`id_token_hint`・`prompt`） | ✅ `RT-294.91`（`claims` が null）・`RT-488.10`（`max_age` が数でない・負・小数・桁の大きい数、`claims` が配列・文字列の JSON、知らない `prompt`） | ✅ `RT-446.1`（`request`）・`RT-488.10`（`id_token_hint` が JWT でない・区切りが 2 つ・payload が JSON でない・配列、`claims` が JSON でない） | ✅ `RT-488.10`（`state`・`nonce`・`request_uri`・`response_type`・`redirect_uri` に NUL、`state` に制御文字） | ✅ `RT-331.9`（`request_uri`）・`RT-359.8`（POST 8192）。✅ `RT-488.10`・`RT-524.1`（**`scope` の 1024 文字・1025 文字**で同意まで進める。以前は DB のストアで 500 だった。#524） | ✅ `RT-488.10`（`response_type`・`client_id` を 2 回） |
| **ログアウト**（`/end_session`。`id_token_hint`・`post_logout_redirect_uri`・`state`・`client_id`） | — クエリの値は文字列だけ | ✅ `RT-488.11`（`id_token_hint` が JWT でない・payload が JSON でない・配列） | ✅ `RT-488.11`（`state`・`client_id` に NUL） | ✅ `RT-488.11`（`post_logout_redirect_uri` の 2000 文字・2001 文字。**`/end_session` は保管しないので、列の幅には当たらない**。net48 版は IIS のクエリ文字列の上限（2048）で、MPAS に届く前に断る） | ✅ `RT-488.11`（`id_token_hint` を 2 回） |
| **UserInfo**（`/userinfo`。`Authorization` ヘッダ・`DPoP` ヘッダ） | — | ✅ `RT-488.8`（`Bearer` だけ・空白が 2 つ・JWT でない値・区切りが 2 つ・base64url でない部分・知らない方式・証明の無い `DPoP`） | — ASCII でないヘッダの値は、テストの HttpClient が送れない | — ヘッダの長さはサーバの上限で決まる | — ヘッダは 1 つ |
| **動的登録**（`/register`・`/register/{client_id}`。本文の JSON） | ✅ `RT-430.4`（`client_name` が文字列でない）・`RT-364.3`・`RT-488.7`（`redirect_uris` が文字列・`grant_types` がオブジェクト・`token_endpoint_auth_method` が配列） | ✅ `RT-307.19`（壊れた `software_statement`）・`RT-488.7`（JSON でない本文・閉じていない JSON・空の本文・配列の本文） | ✅ `RT-430.4`（制御文字）・`RT-488.7`（NUL の `client_name`、NUL を含むパス） | ✅ `RT-269.1`（2000 文字を超える登録）・`RT-488.7`（本文 70000 文字・**パスの `client_id` の 257 文字**。net48 版は IIS の `maxUrlLength` が MPAS に届く前に断る） | ✅ `RT-488.7`（同じキーを 2 回持つ JSON） |
| **SAML**（`/saml2request`。`SAMLRequest`・`RelayState`・`SigAlg`・`Signature`） | — 値は文字列だけ（XML の中の攻撃は `RT-484.6`・`.7`。#484） | ✅ `SA-5.3`（壊れた `SAMLRequest`）・`RT-488.20`（base64 でない・deflate で戻せない・XML でない・閉じていない XML。HTTP-Redirect と HTTP-POST） | ✅ `RT-488.20`（`RelayState`・`SigAlg` に NUL） | ✅ `RT-488.20`（`RelayState` の本文 70000 文字（POST）） | ✅ `RT-488.20`（`SAMLRequest` を 2 回） |
| **通知の受け口**（`/SetDeviceToken`・`/ciba_result`・`/2fa_result`） | — フォームの値は文字列だけ | ✅ `RT-488.9`（必須の値が無い、`result` が真偽でない） | ✅ `RT-488.9`（NUL） | ✅ `RT-488.9`（70000 文字）。✅ `RT-522.1`（`device_token` は列の幅 2000 文字を超えたら 400、`auth_req_id` は列の幅 800 文字を超えたら無い要求として 400。以前は Oracle・PostgreSQL で 500 だった。#522） | ✅ `RT-488.9`（2 回） |
| **Discovery・`jwks_uri`・SAML のメタデータ** | — 外から値を受けない | — | — | — | — |

#### 画面の送信

| 画面 | 型・形 | 文字 | 長さ | 数 |
|---|---|---|---|---|
| **サインイン**（`Email`・`Password`・`ReturnUrl`） | ✅ `RT-488.16`（`ReturnUrl` が絶対 URI・`//host`・`javascript:`。GET の画面と POST）・`RT-525.1`（`Email` の無い・空の送信。#525 で直した） | ✅ `RT-331.3`（NUL の利用者名）・`RT-488.16`（NUL のパスワード・`ReturnUrl`） | ✅ `RT-331.3`（列の幅を大きく超える名前）・`RT-488.16`（`Password` 70000 文字、`ReturnUrl` 2000 文字） | ✅ `RT-488.16`（`Email` を 2 回） |
| **同意**（同意の画面の POST） | ✅ `RT-488.17`（送り先の認可要求のクエリに、数でない `max_age`・配列の `claims` を足して送る） | ✅ `RT-488.17`（NUL の `state`） | ✅ `RT-488.10`・`RT-524.1`（`scope` の 1024 文字・1025 文字。同意の記録。#524） | ✅ `RT-488.17`（`response_type`・`client_id`・`redirect_uri`・`state` を 2 回） |
| **管理**（利用者・ロール・クライアント・ID 連携・software_statement） | ✅ `RT-257.*`（検証の誤り）・`RT-331.10`・`RT-517.*` | ✅ `RT-430.5`（見えない文字） | ✅ `RT-515.*`（メアド 257 文字）・`RT-331.10` | — 画面が作る値 |
| **2FA**（認証アプリのコード・回復コード） | ✅ `RT-488.19`（コードが数字でない・5 桁・7 桁。net10.0 版だけ） | ✅ `RT-488.19`（NUL） | ✅ `RT-488.19`（70000 文字） | ✅ `RT-488.19`（コードを 2 回） |
| **デバイスの承認**（`/device_verify`。`user_code`） | ✅ `RT-488.18`（小文字と記号・空・無い） | ✅ `RT-488.18`（NUL） | ✅ `RT-488.18`（10 文字・11 文字（`DeviceAuthZData.UserCode` の幅 10）・70000 文字） | ✅ `RT-488.18`（`user_code` を 2 回） |
| **FIDO2**（attestation・assertion） | ✅ `RT-137.3`（壊れた attestation）・`RT-488.21`（配列・JSON でない attestation、数でない `sequenceNo`。net10.0 版だけ） | ✅ `RT-488.21`（NUL を含む attestation） | ✅ `RT-488.21`（70000 文字） | — |

#### 口が読む JWT と JSON の中の値

| 値 | 型の違い（クレーム） | 形の崩れ | 測る口 |
|---|---|---|---|
| **`client_assertion`** | ✅ `RT-472.2`（`jti` が無い・文字列でない、`exp` が文字列の数字）・`RT-488.12`（`exp`・`iat`・`nbf` が数でない、`aud`・`iss`・`sub`・`jti` が文字列でない、`exp`・`jti` が無い。署名は合わせる） | ✅ `RT-241.2`・`RT-241.3`・`RT-488.12`（payload が JSON でない・配列・文字列の JSON、70000 文字） | `/revoke`（`/token` と同じ読み口） |
| **Request Object**（PAR の `request`・`/ros`） | ✅ `RT-377.1`・`RT-377.2`・`RT-294.92`・`RT-488.15`（`response_type`・`scope`・`redirect_uri`・`state`・`nonce`・`code_challenge`・`max_age`・`claims`・`prompt`・`exp`・`client_id` の型の違い。**預かったものは、その `request_uri` の `/authorize` まで送る**） | ✅ `RT-241.1` | `/par`・`/ros` → `/authorize` |
| **CIBA の署名した要求** | ✅ `RT-294.47`・`RT-337.*` | ✅ `RT-294.47` | `/ciba_authz` |
| **JWT Bearer の `assertion`** | ✅ `RT-488.13`（`exp`・`iat` が数でない、`aud`・`iss`・`sub`・`scope`・`jti` が文字列でない。署名は合わせる） | ✅ `RT-294.45`・`RT-488.13`（payload が JSON でない・配列） | `/token` |
| **DPoP の証明** | ✅ `RT-488.14`（`htm`・`htu`・`jti`・`ath` が文字列でない、`iat` が数でない・桁の大きい数、`nonce` が配列、`htm`・`iat` が無い。署名は合わせる）。— ヘッダの `jwk` の型の違いは測らない（テストの部品がヘッダを作る） | ✅ `RT-365.3`・`RT-488.14`（payload が JSON でない・配列、ヘッダを 2 つ、70000 文字。70000 文字はサーバのヘッダの上限で、MPAS に届く前に断る） | `/token` |
| **`id_token_hint`** | — 署名の合う `id_token_hint` は OP の鍵でしか作れない（型の違うクレームを署名して送れない） | ✅ `RT-488.10`・`RT-488.11`（JWT でない・payload が JSON でない・配列） | `/authorize`・`/end_session` |
| **登録のメタデータ** | ✅ `RT-430.4`・`RT-364.3`・`RT-488.7` | ✅ `RT-488.7`（JSON でない・閉じていない・配列の本文） | `/register` |
| **`software_statement`** | ✅ `RT-488.22`（`iss`・`software_id` が文字列でない、`redirect_uris` が文字列・数の配列、`exp`・`iat` が数でない、`aud` がオブジェクト。署名は合わせる）・`RT-526.1`（`aud` がオブジェクト・数なら `invalid_software_statement`。#526 で直した） | ✅ `RT-307.19` | `/register` |
| **`logout_token`・ID 連携の応答** | — **MPAS が RP・SP の役で受ける値**は、上流の応答の扱い（`RT-485.*`。書き換えた SAML の応答）と Open棟梁 の部品の単体テスト（OpenTouryo#756）が受け持つ | — | — |

- **外から叩けない部品**（Open棟梁 の JWT・JSON の読み口）は、Open棟梁 の単体テストが受け持つ（OpenTouryo#756）。**MPAS の側では、部品を呼ぶ口を E2E で測る**
- **測って合わなかったものは、テストに入れずに起票する**（`kind: 読めない入力`）。起票したら、そのマスに ❌ と Issue の番号を書く

---

## 3. 適合性テストとの棲み分け

**適合性テストは OIDC・FAPI の外部の正である。** ただし、届かない所がある。**E2E は、適合性テストが届かない所を受け持つ。**

| 適合性テストが届かない所 | 理由 | 受け持つテスト |
|---|---|---|
| **net48 版** | 適合性テストの相手は net10.0 版だけ | E2E の全部（両版に流す） |
| **SAML2・ID 連携（RP・SP の役）** | プランが無い・仕掛けが要る | SA・CN |
| **管理画面・構成ファイルの登録・3 方言の DB** | 適合性テストは Discovery と動的登録で登録を作る | RT（`ManageClientRegistration`）・`-UserStoreType` の通し |
| **MPAS が広告していない機能を使う要求**（`request` の値渡し・署名の無い Request Object など） | 広告に合わせてモジュールが SKIPPED になる | **E2E で、断ることを測る**（6 節で、足りないものが見つかった） |
| **新しい RFC に合わせて、適合性テストと違う受け方にしたもの**（RFC 10070 のクライアント認証の `aud`） | Conformance Suite 5.3.4 は改訂前の受け方を求める | `RT-398.*`・`RT-371.*`。**`aud` を一時的に緩めた手元の版で、後ろの判定を確かめる手順**がある（`container/CTS/README.md`） |
| **自動では回せない操作**（利用者の拒否・鍵の入れ替え・同じ `request_uri` を 2 回） | ブラウザの自動操作で表せない | `RT-413.1`・`RT-413.2`。OP の鍵の入れ替えは `RT-303.2`（`JwkSet.json` が変われば `/jwkcerts` が読み直す。**入れ替えの前後で発行したトークンの検証までは測っていない**） |
| **独自拡張**（`/ros`・独自の scope・`client_mode`・テスト用の口） | 標準に無い | RT・FA |
| **時間の窓・負荷**（ロックアウト・レート制限・ポーリング） | 適合性テストは測らない | RT（`-ShortLifetimes` などの特別な構成を含む） |

**新しいテストをどこに置くか**：**まず、見つけたい（再発を止めたい）不具合の種類を決め、2.2 節の表の「受け持つテスト」に置く。**

1. **断るべき要求を受ける**：要求の一覧（5 節）に行があるかを見て、E2E の否定のテストに足す。行が無ければ、先に要求の一覧に足す
2. **出力の形が違う**：個々のテストに書かず、共通の形の判定（`ResponseShape`）に規則を足す（すべての応答に効く）
3. **受けるべき要求を断る**：相互運用の相手（CN）で一巡を回す（#470）
4. **機能・組み合わせの不足**：FA の組み合わせに足す
5. **状態遷移・並行の誤り**：EX・RT に、遷移の 1 つずつを足す
6. **環境・配置による差**：新しいテストより先に、**同じテストを流す構成を足す**（CI の構成・`-UserStoreType`・ブラウザの E2E）
7. **読めない入力で落ちる**：外から叩けるなら RT、叩けない部品なら単体テスト
8. **Issue で直した・決めた振る舞い**は、どの種類でも RT（`RT-<Issue>`）に残す。**仕様の基本の項目**は TC・EX
- **適合性テストで測れているものを、E2E で重ねて測る必要は無い。** ただし net48 版の差は E2E でしか見えないので、両版で振る舞いが分かれうるものは E2E に置く。**SKIPPED のモジュールの要求は、測れていない**（4 節）

---

## 4. 適合性テストの結果の読み方（E2E との関係）

**今の基準（`container/CTS/ResultBaseline.csv`）の FAILED・TIMEOUT は、どれも OP の不適合ではないと仕分けてある**（`container/CTS/README.md`「設定（`config\*.json`）と、ブラウザの自動操作」）。

| FAILED・TIMEOUT | 仕分け | E2E での補い |
|---|---|---|
| FAPI 1.0 Advanced（`private_key_jwt`）の大半・`oidcc-dynamic` のトークン エンドポイントへ進むもの | **落ちるのが正しい**（RFC 10070 §4 の `aud`。#398） | `RT-398.*`。後ろの判定は手元の版で確かめた（#415） |
| `oidcc-userinfo-rs256` | **見送った機能**（署名した UserInfo。#414） | — |
| `…-user-rejects-authentication`・`…-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`・`oidcc-server-rotate-keys` | **自動では回せない** | `RT-413.1`・`RT-413.2`・`RT-303.2`（鍵の入れ替えは一部だけ） |

**SKIPPED は「測っていない」である。** 広告に従って飛ばされたモジュール（`request` の値渡し・署名の無い Request Object など）は、**MPAS が正しく断っているかを、適合性テストは確かめていない。**

---

## 5. 要求の一覧とテスト

**仕様の MUST・MUST NOT・SHALL を 1 行 1 要求で抜き出し、それぞれを測るテストを対応させる**（[`ANALYSIS-IdP.requirement.md`](ANALYSIS-IdP.requirement.md)。#469 で作った）。
6 節（function.md の行）は**標準からのズレ**の側から測るテストを確かめるが、ズレていないと思っている所は確かめられない。5 節は、仕様の文面の側から漏れを探す。
**登録種別ごとに掛かり方が変わる要件**（FAPI のプロファイル）は、口 × 登録種別の表 [`ANALYSIS-IdP.profile.md`](ANALYSIS-IdP.profile.md)（#496）で、守るテストを確かめる。1 行 1 要求の本節では、ある種別に掛かっていても別の種別に掛かっていないこと（#497〜#502）が見えないためである。

- 各要求に、**適合性テストのモジュール・E2E・単体テスト・測らない（理由）**のどれかを対応させる
- **SKIPPED になるモジュールの要求は、適合性テストで測っていない**として扱う（4 節）
- 「無い」となった要求は、今の振る舞いが仕様どおりなら否定のテストを足し（2.2 節）、不適合なら起票する
- **#487 で、PAR（RFC 9126）・DPoP（RFC 9449）・JARM・FAPI-CIBA（ID1）・RFC 9700 の MUST を足した**（requirement.md の 6〜10 節。107 行）。**まず適合性テストのモジュール（`fapi2-*-dpop`・`fapi2-ms-*-jarm`・`fapi1-adv-*-par`・`fapi-ciba-id1`）に当て、測れていない行だけを E2E で測った**（`RT-487.1`〜`.6`）。**DPoP の証明の確かめは Open棟梁 の部品に在る**ので、`DPoPProofTests`（OpenTouryo）を指した。**不適合は 9 行・8 件**（#541〜#547・OpenTouryo#797。#541 は 2 行）。**RFC 9700 の 4 件（#544〜#547）は、どれも適合性テストのプランが測らない要求だった**（#546 は、#478 で FAPI の登録と Implicit だけに入れた断りの残り）
- **SAML 2.0 は、適合性テストが無い**ので、列を「確かめる所」（MPAS のコードか、Open棟梁 の部品か）に替える。**部品で確かめる行は、部品の判定を OpenTouryo#753 が測り、MPAS が期待値を渡す所を E2E（`RT-485.*`）で測る**（#485。SP の役）。**IdP の役は、E2E（`RT-484.*`）と、すべての応答に当てる形の規則（`Saml2ResponseShape`）で測る**（#484。要求の `Subject` は #537、`ForceAuthn` は #535、`IsPassive` は #536、`NameIDPolicy` は #538 で直した（`RT-537.1`・`RT-535.*`・`RT-536.*`・`RT-538.1`）。部品の不適合（メタデータの有効期間 OpenTouryo#793・2 段目の状態コード OpenTouryo#794）は、部品が直り、#539 で `RT-484.5`・`RT-539.2` に測る）

---

## 6. function.md の各行と、テスト

**[`ANALYSIS-IdP.function.md`](ANALYSIS-IdP.function.md) の行ごとに、それを測るテストがあるかを突き合わせた**（2026-11-30）。
「無い」と分かった行は、**今の振る舞いが標準どおりならテストを足し、不適合なら起票する**（#399 の決め）。

| function.md の行 | 測っているテスト | 判定 |
|---|---|---|
| Implicit・ROPC の既定 | `RT-314.*`（`-NoImplicit`）・Obsolete | 在る |
| `client_assertion` の `aud`（RFC 10070） | `RT-398.1`・`RT-398.2`・`RT-371.*`・`RT-423.3` | 在る |
| 1 つの要求に複数の認証の方法（E-15） | 無い | **残っている不適合（記録に留めている）。** 測ると落ちるので足さない |
| `client_secret_jwt` | 無い | 未対応の機能。足さない（広告の `token_endpoint_auth_methods_supported` に出ないことは、Discovery のテストの範囲） |
| PKCE の `plain` | `RT-220.1`・`RT-220.2`・`RT-366.*` | 在る |
| 公開クライアントの PKCE | `RT-294.51`・`RT-294.52` | 在る |
| `user_code` の大文字小文字（E-17） | 無い | **残っている不適合（記録に留めている）。** 測ると mem・Oracle・PostgreSQL で落ちるので足さない |
| 動的登録の URL の確かめ（`redirect_uris`・`post_logout_redirect_uris`・ほかの URI の項目） | `RT-433`・`RT-426.3`・`RT-437.1`・`RT-307.4`・`RT-459.1` | 在る。**URL の読み方（OS・版によらない）は、単体テスト `ClientDisplayTests`・`FrontChannelLogoutTests`・`OutboundUrlPolicyTests`**（#459） |
| 承認の画面に出すもの（D-18） | `RT-427.*`・`RT-430.*` | 在る |
| **`request` パラメタ（値渡し）** | **`RT-446.1`**（#446 で足した。適合性テストでは SKIPPED） | 在る。**#399 で不適合を見つけ、#446 で直した**（OIDC Core 1.0 §6.1 の MUST。以前は `request_not_supported` を返さず、黙って無視していた） |
| `claims` パラメタ | 無い | 未対応の機能（Request Object・PAR の中で受けるが、反映しない。function.md に書いた）。反映しないことを測るテストは足さない（任意の機能で、広告どおり） |
| `prompt=select_account` | `RT-272.9`（**同意の画面を出すこと**を測る） | 在る。**#273 で直すときに期待値が変わる** |
| 署名した UserInfo | 無い（適合性テストの `oidcc-userinfo-rs256` が落ちる） | 見送った機能。足さない |
| `alg=none` を受けない | TC-6（id_token）・`RT-374.2`（Request Object） | 在る |
| Session Management | `RT-232.1`・`RT-310.*`（Discovery に出さないこと） | 在る |
| FAPI 1.0 Advanced の Hybrid | `FA-1.4` | 在る |
| FAPI-CIBA の poll | `EX-8`・`FA-5.1` | 在る |
| FAPI 2.0 の送信者の拘束 | `RT-429.*` | 在る |
| FAPI 2.0 の PAR の必須 | `RT-497.1`（fapi2 は項目によらず）・`RT-346.2`（登録の項目） | 在る。**#497 で足した** |
| FAPI 1.0 Advanced の署名した Request Object の必須 | `RT-498.1`（fapi1 は項目によらず）・`RT-346.3`（登録の項目） | 在る。**#498 で足した** |
| FAPI 1.0 Advanced・FAPI-CIBA の送信者の拘束 | `RT-499.*`（fapi1）・`RT-502.1`（fapi_ciba） | 在る。**#499・#502 で足した** |
| FAPI 1.0 Advanced・FAPI-CIBA のクライアント認証（MTLS か `private_key_jwt`） | `RT-500.1`（fapi1 の PKCE だけ）・`RT-501.*`（fapi_ciba の `client_secret`）・`RT-503.1`（fapi1 の `/par` の `client_secret`）・`RT-504.*`（`/introspect`・`/revoke` の `client_secret`）・`FA-1.1` | 在る。**#500・#501・#503・#504 で足した** |
| `refresh_token` の入れ替え・縛り | `RT-311.11`・`RT-367.1` | 在る |
| 公開クライアントの `refresh_token` の更新と縛り | `RT-506.*` | 在る。**#506 で足した**（以前は公開クライアントが更新できず、縛りを測れなかった） |
| 公開クライアントの失効（`/revoke`） | `RT-508.*`・`RT-294.49` | 在る。**#508 で足した** |
| 公開クライアントの PAR（`/par`） | `RT-507.*` | 在る。**#507 で足した** |
| 預ける要求の数の上限（`/par`・`/ros`・外部の `request_uri`） | `RT-511.1`（既定の通しでは Skip。小さい上限で単独で回す）・単体テスト `RequestObjectDepositTests` | 在る。**#511 で足した** |
| 預ける要求の大きさ（`/par`・`/ros`。ストアの方言によらない） | `RT-513.*`・単体テスト `RequestObjectDepositTests` | 在る。**#513 で足した** |
| 長い要求の認可コード・refresh_token（ストアの方言によらない） | `RT-514.1` | 在る。**#514 で足した** |
| 列の幅を超えるメアドを、入力の画面で断る（ストアの方言によらない） | `RT-515.1`〜`.3` | 在る。**#515 で足した** |
| 管理者の利用者の編集で、検証に失敗したらエラーを付けて出し直す | `RT-517.1` | 在る。**#517 で足した** |
| ID 連携・外部ログインで受けた長いメアド・名前を、理由の画面で断る | 単体テスト `UserIdentifierTests`（E2E は無い。長い値を返す上流が無い。画面の経路は #516 で手で確かめた） | 在る（部品の境目だけ）。**#516 で足した** |
| ID 連携・外部ログインで受けた長い連携の鍵（`sub`・`NameID`）を、理由の画面で断る | 単体テスト `UserIdentifierTests`（E2E は無い。長い鍵を返す上流が無い。手でも届かない） | 在る（部品の境目だけ）。**#518 で足した** |
| fapi2 の登録の、id_token を暗号化する RSA の鍵が 2048 ビットより短ければ、トークンを出さない | `RT-482.1` | 在る。**#482 で足した** |
| **SAML2 の返す先（ACS URL）**（#463 で n 件にした） | `SA-5.1`（1 件の登録。要求の ACS URL が違えば登録値へ `Requester`）・**`RT-463.1`〜`.4`**（2 件の登録。一致・省略・不一致・大文字小文字だけの違い） | 在る。**#463 で足した** |
| `AssertionConsumerServiceIndex` | 無い | 未対応の機能。足さない（任意の機能） |
| SAML2 の `Audience` | `RT-389.1`・`RT-445.1` | 在る（`RT-389.2` は #445 で外した） |
| **SAML2 の応答の Binding**（#445） | **`RT-445.1`**（#445 で足した） | 在る。**#445 で直した**（応答を Redirect で受ける `SA-1.1`・`SA-1.3`・`RT-246.4`・`RT-246.7`・`RT-389.2` は外した） |
| **SP の役の ACS が、Redirect の応答（GET）を検証する経路**（自己テスト・ID 連携。外部の上流が Redirect で返すときのために残る） | **`RT-450.1`**（自己テストの ACS）・**`RT-450.2`**（ID 連携の ACS）。**本物の POST の応答から、XML の中の署名を外し、その IdP の鍵でクエリを署名した Redirect の応答を作り直して渡す** | 在る。**#450 で足した**（#445 で、Redirect で返す IdP が無くなり、測れていなかった）。正しい応答を受けること、署名の後の書き換え（`RelayState`・`SAMLResponse`・`Signature`）と別の開始の応答（`InResponseTo`）を受けないことを見る |
| **SAML2 の応答の `NotBefore`**（SP の役。OpenTouryo#733） | **`RT-453.2`**（自己テストの ACS に、`NotBefore` を未来にして署名し直した Redirect の応答を渡す） | 在る。**#453 で足した**（断るのは Open棟梁 の部品。MPAS は理由の表示を測る）。ID 連携の ACS は測っていない（判定は同じ部品） |
| **SAML2 の `NameIDPolicy` の無い要求**（SAML Core 3.4.1 の任意の要素。OpenTouryo#763） | **`RT-510.1`**（`unspecified` で応答する。署名の正規化の方式は観測） | 在る。**#510 で足した**（以前は部品が必須にして断っていた） |
| **SP の役で、`Assertion` だけを署名した応答・`Response` の `Issuer` が無い応答**（SAML Profiles §4.1.4.5・SAML Core 3.2.2。OpenTouryo#769・#777） | **`RT-529.1`**（ID 連携の ACS。上流の応答を上流の鍵で署名し直す。署名の外の値の食い違い・署名の無い `Assertion` の挿し込みでは、サインインしない） | 在る。**#529 で足した**（以前は部品が断っていた。上流の MPAS は `Response` だけを署名するので、通しでは踏まない） |
| **DTD を含む SAML の要求・応答**（XML 爆弾・XXE。OpenTouryo#770） | **`RT-529.2`**（IdP の役の `/saml2request` の Redirect・POST、自己テストの ACS）・**`RT-529.3`**（ID 連携の ACS）・**`RT-484.7`**（`/saml2request` に、外部の実体・外部の DTD・パラメタ実体・XML 爆弾。取りに行かないことを数える）・**`RT-484.8`**（ID 連携の上流のメタデータ） | 在る。**#529 で足した**（以前は部品が DTD を処理して読んでいた。500 にせず断る）。**取りに行く型・展開する型は #484 で足した** |
| **id_token の at_hash・c_hash・s_hash のハッシュ**（alg ごと） | **`RT-453.1`**（RS256 を対照に、RS512・PS384・PS512・ES384・ES512）、`EX-5.1`・`EX-5.3`・`RT-360.*`（RS256） | 在る。**#453 で直した**（history の A-19。以前は alg によらず SHA-256。RS384 のクライアントは E2E に無いので測っていない。**暗号化した id_token（fapi2）の中の JWS が 384・512 の場合も測っていない**（ハッシュは JWS・JWE の分岐の前に、中の JWS と同じ alg から作る。中の JWS の alg は `RT-355.1` が PS256 で測っている）） |
| **未サインインの利用者への SAML2 の POST の要求**（#448） | **`RT-448.1`**（自己テストで作った署名した要求を、別の未サインインのブラウザで送る。サインインの後の応答と、2 回目に応答しないこと） | 在る。**#448 で直した**（以前はサインインの後に要求が消えていた） |
| **SP のサイトから POST で届く SAML2 の要求で、サインイン済みの利用者に SSO する**（#456） | **`RT-456.1`**（ブラウザで、別のサイトのページから POST する。同じサイトを対照に） | 在る。**#456 で直した**（history の A-21。以前は認証 Cookie が付かず、net10.0 版はパスワードを求めた。`RT-448.1` は HttpClient なので測れていなかった）。**net48 は、Chrome の Lax+POST の例外（2 分）を外すため、テストの中で Cookie を `SameSite=Lax` の明示に置き換えて測る。** Chrome 以外のブラウザは測っていない |
| **ID 連携の戻りの状態**（#449） | **`RT-449.1`**（ブラウザで、別のサイトからの戻り）・**`RT-449.2`・`.3`**（連携を始めていないブラウザ・別の開始の応答・書き換えた `RelayState`） | 在る。**#449 で直した**（以前は状態をセッションに置き、上流が別のサイトだと戻りで読めず、状態が無い戻りの照合を飛ばしていた） |
| **RP のサイトから POST した `/end_session`**（#455） | **`RT-455.1`**（ブラウザで、別のサイトのページから POST する。同じサイトを対照に）・**`RT-455.2`**（送り直しのページ） | 在る。**#455 で直した**（history の A-20。以前は認証 Cookie が付かず、ログアウトせずに RP へ戻していた。`RT-232.3` は HttpClient なので測れていなかった）。**net48 は、Chrome の Lax+POST の例外（2 分）を外すため、テストの中で Cookie を `SameSite=Lax` の明示に置き換えて測る。** Chrome 以外のブラウザは測っていない |
| **ID 連携の ACS が受ける、書き換えた上流の SAML の応答**（SP の役。#485） | **`RT-485.1`**（NameID の中のコメント・署名の無い Assertion・Advice へ移した署名した Assertion・包んだ Response、検証済みでないメアドで既存のアカウントに結ばない）・**`RT-485.2`**（`Audience`・`Recipient`・期限・`Issuer` を替えて署名し直した応答、`InResponseTo` の無い応答。`Destination` は観測）。**上流を MPAS と Keycloak の両方にして、両版で流す** | 在る。**#485 で足した。** 使った応答の送り直しを受ける（#533。`RT-533.1` を足して直した）、`Destination` を照らさない（OpenTouryo#792。部品）を起票した（部品が直り、#539 で `RT-485.2` の (8)・(9)・`RT-539.1` に測る）。別のサイトからの戻り・別のブラウザの開始は `RT-449.*`・`RT-457.1`・`RT-470.1` が測る |
| **IdP の役の `/saml2request` が受ける、書き換えた・攻撃する SAML の要求**（#484） | **`RT-484.1`**（署名の組：POST の署名の無い要求・サインイン済みの POST の書き換え・Redirect の壊れた署名・鍵の無い SP の署名した要求・POST の `Destination` の違い）・**`RT-484.2`**（`Issuer` の無い要求）・**`RT-484.3`**（符号化の違う Redirect の要求）・**`RT-484.4`**（応答の `Destination`・`InResponseTo`・`Issuer`、メタデータ）・**`RT-484.6`**（署名した要求を包む・Redirect の署名の付け替え・`Issuer` のコメント）・**`RT-484.7`**（DTD を使う攻撃）・**`RT-537.1`**（別の利用者・形式の違う名指し・照らせない名指しの `Subject`）・**`RT-535.*`**（`ForceAuthn` の再認証。Redirect・POST・認証 Cookie の付かない POST・未サインイン）・**`RT-536.*`**（`IsPassive`。未サインインの Redirect・認証 Cookie の付かない POST・サインイン済み） | 在る。・**`RT-538.1`**（受けられない `NameIDPolicy` の形式） | 在る。**#484 で足した**（`Subject` は #537、`ForceAuthn` は #535、`IsPassive` は #536、`NameIDPolicy` は #538 で直して足した）。**SP のメタデータを読む口は無い**（#534） |
| **下流 IdP（Hybrid-IdP）の一巡**（RP・SP → 下流 → 上流 → 下流 → RP・SP。#457） | **`RT-457.1`**（ブラウザで、一巡の始まりと上流からの戻りを別のサイトから送る。両版 × 下流が受ける要求（OIDC・SAML2 の POST）× 上流との連携（OIDC・SAML2）の 8 件と、同じサイトの対照 2 件） | 在る。**#457 で足した**（不具合は無かった。ID 連携の状態の Cookie を `Lax` にすると落ちることを確かめた）。上流のサイトそのものは `localhost` のままで、自動送信のページだけを別のサイトから返す |
| **Front-Channel Logout の iframe を、ブラウザが開く**（#457） | **`RT-457.2`**（ブラウザで `/end_session` を開き、iframe の中で `frontchannel_logout_uri` を `iss`・`sid` 付きで開くこと、その後に戻り先へ進むこと） | 在る。**#457 で足した**（`RT-310.8` は HttpClient で、画面から URL を取り出して自分で叩いていた）。RP は同じサイトにあるので、RP の側の Cookie が iframe の中で付くか（サードパーティ Cookie）は測っていない |
| **RP の iframe の中の `prompt=none`（サイレント認証）**（#457） | **`RT-457.3`**（観測。判定しない） | 在る。**別のサイトの iframe では認証 Cookie（`Lax`）が付かず、サインイン済みでも `login_required` を返す**（両版。同じサイトの iframe では `code`）。function.md の 2.1 節 |

## 7. configuration.md の確かめと、テスト

| configuration.md で確かめを送ったもの | 測っているテスト | 判定 |
|---|---|---|
| 管理画面で保存しても、画面に欄の無い列が残る（EC の鍵） | `RT-307.28` | 在る |
| 同（`sector_identifier_uri`） | `RT-364.4` の (4) | 在る |
| **同（`request_uris`）** | **無かった** | **#399 で `RT-399.1` を足した**（フォームに値を足して送っても変わらないことも測る。両版で通る） |
| `Enable*GrantType` で閉じたグラントと、登録の組み合わせ | `RT-314.*`（Implicit を閉じた構成） | 在る（ほかのグラントを閉じた構成は、特別な起動の指定が要るので足さない） |
| 構成ファイルの真偽値を `bool.TryParse` で読み、読めなければ false になる | 無い | **構成ファイルの書き方の問題**で、E2E の構成ファイルを替えないと測れない。`ANALYSIS-IdP.implementation.md` で扱う |

---

## 8. 本書の直し方

- **function.md・configuration.md に行を足したら、6 節・7 節に、測るテストを書く**（無ければ「無い」と判定）
- **requirement.md に要求を足したら、その行に測るテストを書く**（5 節。無ければ「測らない」と理由）
- **2.1 節の数は、リリースごとに数え直す**（対象の Issue と `Found-By:` を集め直し、新しい Issue に種類を付ける）
- テストを足したら `TESTCASES.md` を作り直す（`14_TESTING.md` 10 節）
