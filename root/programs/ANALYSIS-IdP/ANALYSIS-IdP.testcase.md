# ANALYSIS-IdP.testcase.md — テストの役割と、足りないテスト

対象: `root/programs/Tests`（E2E・単体テスト）と `container/CTS`（適合性テスト） / 最終更新: 2026-12-04（#469）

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

## 2. 不具合の種類と、見つけた手段（実績）

**これまでの不具合を種類で分け、どの手段で見つかったかを数えた**（#469。2026-12-04）。テストの受け持ちを決める材料にする。

- **対象**：2026-02 以降に `bug` のラベルで起票した Issue（85 件）と、`Found-By:` を付けたコミットが直した Issue（72 件）の和、117 件
- **種類**：本文の現象で、1 件に 1 つ（主なもの）を付けた。**仕分けは人の読みで、機械の判定ではない**
- **見つけた手段**：直したコミットの `Found-By:`（`QUALITY.common.md` 5 節）。**`Found-By:` は 2026-11-09（#335）より後のコミットにしか無い**ので、それより前の 45 件は「記録なし」。手段が 2 つ書かれたものは両方に数えた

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

---

## 3. どこにフォーカスするか（適合性テストとの棲み分け）

**適合性テストは OIDC・FAPI の外部の正である。** ただし、届かない所がある。**E2E は、適合性テストが届かない所を受け持つ。**

| 適合性テストが届かない所 | 理由 | 受け持つテスト |
|---|---|---|
| **net48 版** | 適合性テストの相手は net10.0 版だけ | E2E の全部（両版に流す） |
| **SAML2・ID 連携（RP・SP の役）** | プランが無い・仕掛けが要る | SA・CN |
| **管理画面・構成ファイルの登録・3 方言の DB** | 適合性テストは Discovery と動的登録で登録を作る | RT（`ManageClientRegistration`）・`-UserStoreType` の通し |
| **MPAS が広告していない機能を使う要求**（`request` の値渡し・署名の無い Request Object など） | 広告に合わせてモジュールが SKIPPED になる | **E2E で、断ることを測る**（5 節で、足りないものが見つかった） |
| **新しい RFC に合わせて、適合性テストと違う受け方にしたもの**（RFC 10070 のクライアント認証の `aud`） | Conformance Suite 5.3.4 は改訂前の受け方を求める | `RT-398.*`・`RT-371.*`。**`aud` を一時的に緩めた手元の版で、後ろの判定を確かめる手順**がある（`container/CTS/README.md`） |
| **自動では回せない操作**（利用者の拒否・鍵の入れ替え・同じ `request_uri` を 2 回） | ブラウザの自動操作で表せない | `RT-413.1`・`RT-413.2`。OP の鍵の入れ替えは `RT-303.2`（`JwkSet.json` が変われば `/jwkcerts` が読み直す。**入れ替えの前後で発行したトークンの検証までは測っていない**） |
| **独自拡張**（`/ros`・独自の scope・`client_mode`・テスト用の口） | 標準に無い | RT・FA |
| **時間の窓・負荷**（ロックアウト・レート制限・ポーリング） | 適合性テストは測らない | RT（`-ShortLifetimes` などの特別な構成を含む） |

**新しいテストをどこに置くか**

1. **仕様の基本の項目**なら TC・EX、**登録種別と経路の組み合わせ**なら FA に足す
2. **Issue で直した・決めた振る舞い**なら RT（`RT-<Issue>`）
3. **外から叩けない部品の判定**なら単体テスト
4. **適合性テストで測れているものを、E2E で重ねて測る必要は無い。** ただし net48 版の差は E2E でしか見えないので、両版で振る舞いが分かれうるものは E2E に置く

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

## 5. function.md の各行と、テスト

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
| `refresh_token` の入れ替え・縛り | `RT-311.11`・`RT-367.1` | 在る |
| **SAML2 の返す先（ACS URL）**（#463 で n 件にした） | `SA-5.1`（1 件の登録。要求の ACS URL が違えば登録値へ `Requester`）・**`RT-463.1`〜`.4`**（2 件の登録。一致・省略・不一致・大文字小文字だけの違い） | 在る。**#463 で足した** |
| `AssertionConsumerServiceIndex` | 無い | 未対応の機能。足さない（任意の機能） |
| SAML2 の `Audience` | `RT-389.1`・`RT-445.1` | 在る（`RT-389.2` は #445 で外した） |
| **SAML2 の応答の Binding**（#445） | **`RT-445.1`**（#445 で足した） | 在る。**#445 で直した**（応答を Redirect で受ける `SA-1.1`・`SA-1.3`・`RT-246.4`・`RT-246.7`・`RT-389.2` は外した） |
| **SP の役の ACS が、Redirect の応答（GET）を検証する経路**（自己テスト・ID 連携。外部の上流が Redirect で返すときのために残る） | **`RT-450.1`**（自己テストの ACS）・**`RT-450.2`**（ID 連携の ACS）。**本物の POST の応答から、XML の中の署名を外し、その IdP の鍵でクエリを署名した Redirect の応答を作り直して渡す** | 在る。**#450 で足した**（#445 で、Redirect で返す IdP が無くなり、測れていなかった）。正しい応答を受けること、署名の後の書き換え（`RelayState`・`SAMLResponse`・`Signature`）と別の開始の応答（`InResponseTo`）を受けないことを見る |
| **SAML2 の応答の `NotBefore`**（SP の役。OpenTouryo#733） | **`RT-453.2`**（自己テストの ACS に、`NotBefore` を未来にして署名し直した Redirect の応答を渡す） | 在る。**#453 で足した**（断るのは Open棟梁 の部品。MPAS は理由の表示を測る）。ID 連携の ACS は測っていない（判定は同じ部品） |
| **id_token の at_hash・c_hash・s_hash のハッシュ**（alg ごと） | **`RT-453.1`**（RS256 を対照に、RS512・PS384・PS512・ES384・ES512）、`EX-5.1`・`EX-5.3`・`RT-360.*`（RS256） | 在る。**#453 で直した**（history の A-19。以前は alg によらず SHA-256。RS384 のクライアントは E2E に無いので測っていない。**暗号化した id_token（fapi2）の中の JWS が 384・512 の場合も測っていない**（ハッシュは JWS・JWE の分岐の前に、中の JWS と同じ alg から作る。中の JWS の alg は `RT-355.1` が PS256 で測っている）） |
| **未サインインの利用者への SAML2 の POST の要求**（#448） | **`RT-448.1`**（自己テストで作った署名した要求を、別の未サインインのブラウザで送る。サインインの後の応答と、2 回目に応答しないこと） | 在る。**#448 で直した**（以前はサインインの後に要求が消えていた） |
| **SP のサイトから POST で届く SAML2 の要求で、サインイン済みの利用者に SSO する**（#456） | **`RT-456.1`**（ブラウザで、別のサイトのページから POST する。同じサイトを対照に） | 在る。**#456 で直した**（history の A-21。以前は認証 Cookie が付かず、net10.0 版はパスワードを求めた。`RT-448.1` は HttpClient なので測れていなかった）。**net48 は、Chrome の Lax+POST の例外（2 分）を外すため、テストの中で Cookie を `SameSite=Lax` の明示に置き換えて測る。** Chrome 以外のブラウザは測っていない |
| **ID 連携の戻りの状態**（#449） | **`RT-449.1`**（ブラウザで、別のサイトからの戻り）・**`RT-449.2`・`.3`**（連携を始めていないブラウザ・別の開始の応答・書き換えた `RelayState`） | 在る。**#449 で直した**（以前は状態をセッションに置き、上流が別のサイトだと戻りで読めず、状態が無い戻りの照合を飛ばしていた） |
| **RP のサイトから POST した `/end_session`**（#455） | **`RT-455.1`**（ブラウザで、別のサイトのページから POST する。同じサイトを対照に）・**`RT-455.2`**（送り直しのページ） | 在る。**#455 で直した**（history の A-20。以前は認証 Cookie が付かず、ログアウトせずに RP へ戻していた。`RT-232.3` は HttpClient なので測れていなかった）。**net48 は、Chrome の Lax+POST の例外（2 分）を外すため、テストの中で Cookie を `SameSite=Lax` の明示に置き換えて測る。** Chrome 以外のブラウザは測っていない |
| **下流 IdP（Hybrid-IdP）の一巡**（RP・SP → 下流 → 上流 → 下流 → RP・SP。#457） | **`RT-457.1`**（ブラウザで、一巡の始まりと上流からの戻りを別のサイトから送る。両版 × 下流が受ける要求（OIDC・SAML2 の POST）× 上流との連携（OIDC・SAML2）の 8 件と、同じサイトの対照 2 件） | 在る。**#457 で足した**（不具合は無かった。ID 連携の状態の Cookie を `Lax` にすると落ちることを確かめた）。上流のサイトそのものは `localhost` のままで、自動送信のページだけを別のサイトから返す |
| **Front-Channel Logout の iframe を、ブラウザが開く**（#457） | **`RT-457.2`**（ブラウザで `/end_session` を開き、iframe の中で `frontchannel_logout_uri` を `iss`・`sid` 付きで開くこと、その後に戻り先へ進むこと） | 在る。**#457 で足した**（`RT-310.8` は HttpClient で、画面から URL を取り出して自分で叩いていた）。RP は同じサイトにあるので、RP の側の Cookie が iframe の中で付くか（サードパーティ Cookie）は測っていない |
| **RP の iframe の中の `prompt=none`（サイレント認証）**（#457） | **`RT-457.3`**（観測。判定しない） | 在る。**別のサイトの iframe では認証 Cookie（`Lax`）が付かず、サインイン済みでも `login_required` を返す**（両版。同じサイトの iframe では `code`）。function.md の 2.1 節 |

## 6. configuration.md の確かめと、テスト

| configuration.md で確かめを送ったもの | 測っているテスト | 判定 |
|---|---|---|
| 管理画面で保存しても、画面に欄の無い列が残る（EC の鍵） | `RT-307.28` | 在る |
| 同（`sector_identifier_uri`） | `RT-364.4` の (4) | 在る |
| **同（`request_uris`）** | **無かった** | **#399 で `RT-399.1` を足した**（フォームに値を足して送っても変わらないことも測る。両版で通る） |
| `Enable*GrantType` で閉じたグラントと、登録の組み合わせ | `RT-314.*`（Implicit を閉じた構成） | 在る（ほかのグラントを閉じた構成は、特別な起動の指定が要るので足さない） |
| 構成ファイルの真偽値を `bool.TryParse` で読み、読めなければ false になる | 無い | **構成ファイルの書き方の問題**で、E2E の構成ファイルを替えないと測れない。`ANALYSIS-IdP.implementation.md` で扱う |

---

## 7. 本書の直し方

- **function.md・configuration.md に行を足したら、5 節・6 節に、測るテストを書く**（無ければ「無い」と判定）
- **2 節の数は、リリースごとに数え直す**（対象の Issue と `Found-By:` を集め直し、新しい Issue に種類を付ける）
- テストを足したら `TESTCASES.md` を作り直す（`14_TESTING.md` 10 節）
